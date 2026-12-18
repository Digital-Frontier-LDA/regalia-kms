"""Nothing in deploy/ or the units writes one of this host's own /etc files by its /etc name (#61, the dm-verity design).

/ is a tmpfs on a verity-/usr host and /etc is made from the image at every boot (units/00-regalia-etc.tmpfiles.conf):
this host's own files live on /var and are written there (deploy/baremetal/hostpaths.py). The scanner is
tests/etc_writes.py. Every refusal names the file, the line and the path.

The MUTANT CONTROL: each regression below is planted into a copy of the real file (or a real file with a line
added) and must be refused BY NAME; each no-op must pass. Without it, a scanner that finds nothing would pass."""
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import etc_writes  # noqa: E402

ROOT = etc_writes.ROOT


def text(rel):
    return (ROOT / rel).read_text()


def mutate(rel, old, new):
    source = text(rel)
    if old is None:
        return {rel: source + new}
    assert source.count(old) == 1, "%s: the mutant's anchor %r is not exactly once in it" % (rel, old)
    return {rel: source.replace(old, new)}


def add_to_section(rel, section, line):
    source = text(rel)
    assert source.count("[%s]\n" % section) == 1
    return {rel: source.replace("[%s]\n" % section, "[%s]\n%s\n" % (section, line))}


# (name, overrides, the per-host /etc path the finding must name, the file it must be found in)
MUTANTS = [
    # the real regressions: each writer back to the /etc name
    ("enrol node.json", lambda: mutate("deploy/baremetal/enrol.py", '_install(journal, "config", stored(NODE_JSON)', '_install(journal, "config", NODE_JSON'),
     "/etc/regalia/node.json", "deploy/baremetal/enrol.py"),
    ("enrol chrony.conf", lambda: mutate("deploy/baremetal/enrol.py", '_install(journal, "config", stored(CHRONY_CONF)', '_install(journal, "config", CHRONY_CONF'),
     "/etc/chrony/regalia.conf", "deploy/baremetal/enrol.py"),
    ("enrol resolv.conf (regalia-kms-r1s.14)", lambda: mutate("deploy/baremetal/enrol.py", '_install(journal, "config", stored(RESOLV_CONF)', '_install(journal, "config", RESOLV_CONF'),
     "/etc/resolv.conf", "deploy/baremetal/enrol.py"),
    ("enrol WG-SERVICE key", lambda: mutate("deploy/baremetal/enrol.py", 'wg_key(journal, "wg_service", stored(wg_service_key), run)', 'wg_key(journal, "wg_service", wg_service_key, run)'),
     "/etc/regalia/wg-service.key", "deploy/baremetal/enrol.py"),
    ("rejoin etcd.conf.yml", lambda: mutate("deploy/baremetal/rejoin.py", "host.write(etcdconf.STORED_CONFIG, text)", "host.write(etcdconf.CONFIG_PATH, text)"),
     "/etc/regalia/etcd.conf.yml", "deploy/baremetal/rejoin.py"),
    ("etcdconf's stored name", lambda: mutate("deploy/baremetal/etcdconf.py", "STORED_CONFIG = hostpaths.persistent(CONFIG_PATH)", "STORED_CONFIG = CONFIG_PATH"),
     "/etc/regalia/etcd.conf.yml", "deploy/baremetal/rejoin.py"),
    ("authtime chrony-conf --install", lambda: mutate("deploy/baremetal/authtime.py", "def install_chrony_conf(names, path=STORED_CHRONY_CONF):", "def install_chrony_conf(names, path=CHRONY_CONF):"),
     "/etc/chrony/regalia.conf", "deploy/baremetal/authtime.py"),
    ("seal-hsm-pin credstore", lambda: mutate("deploy/seal-hsm-pin.sh", 'CREDSTORE="${REGALIA_CREDSTORE:-/var/lib/regalia-etc/credstore.encrypted}"', 'CREDSTORE="${REGALIA_CREDSTORE:-/etc/credstore.encrypted}"'),
     "/etc/credstore.encrypted", "deploy/seal-hsm-pin.sh"),
    # planted writes of every kind the scanner reads
    ("python Path(...).open('w') (review)", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted():\n    with Path("/etc/regalia/node.json").open("w") as f:\n        f.write("x")\n'),
     "/etc/regalia/node.json", "deploy/baremetal/node.py"),
    ("python an assigned Path's open(mode='w') (review)", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted():\n    p = Path("/etc/regalia-kms/config.json")\n    with p.open(mode="w") as f:\n        f.write("x")\n'),
     "/etc/regalia-kms/config.json", "deploy/baremetal/node.py"),
    ("python open(file=..., mode='w') (review)", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted():\n    with open(file="/etc/regalia/site.json", mode="w") as f:\n        f.write("x")\n'),
     "/etc/regalia/site.json", "deploy/baremetal/node.py"),
    ("python gzip.open(path, 'wb'), a module's open (review)", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted():\n    import gzip\n    with gzip.open("/etc/regalia/node.json", "wb") as f:\n        f.write(b"x")\n'),
     "/etc/regalia/node.json", "deploy/baremetal/node.py"),
    ("python an aliased module's open(filename=..., mode='at') (review)", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted():\n    import lzma as xz\n    with xz.open(filename="/etc/regalia/site.json", mode="at") as f:\n        f.write("x")\n'),
     "/etc/regalia/site.json", "deploy/baremetal/node.py"),
    ("shell a command-local assignment does not persist (review)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None, '\nDEST=/etc/regalia/node.json\nDEST=/tmp/out /usr/bin/true\nprintf x > "$DEST"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell assignments in command order (review)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None, '\nDEST=/etc/regalia/node.json; echo x > "$DEST"; DEST=/tmp/out\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("python open w", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted():\n    with open("/etc/regalia/site.json", "w") as f:\n        f.write("x")\n'),
     "/etc/regalia/site.json", "deploy/baremetal/node.py"),
    ("python os.open O_CREAT through a constant", lambda: mutate("deploy/baremetal/node.py", None, '\n\nPLANTED = "/etc/ssh/ssh_host_ed25519_key"\n\n\ndef _planted():\n    os.open(PLANTED, os.O_WRONLY | os.O_CREAT, 0o600)\n'),
     "/etc/ssh/ssh_host_ed25519_key", "deploy/baremetal/node.py"),
    ("python another module's constant + a name", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted(name):\n    from deploy.baremetal import enrol\n    os.replace("/tmp/x", enrol.CONFIG_DIR + name)\n'),
     "/etc/regalia/...", "deploy/baremetal/node.py"),
    ("python f-string, append", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted(n):\n    open(f"/etc/regalia-kms/{n}.json", "a").close()\n'),
     "/etc/regalia-kms/...", "deploy/baremetal/node.py"),
    ("python a parameter's default", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted(data, path="/etc/default/prometheus-node-exporter"):\n    shutil.copy(data, path)\n'),
     "/etc/default/prometheus-node-exporter", "deploy/baremetal/node.py"),
    ("python argv tee", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted(run):\n    run(["tee", "/etc/nftables.d/regalia-kms.nft"])\n'),
     "/etc/nftables.d/regalia-kms.nft", "deploy/baremetal/node.py"),
    ("python argv sh -c", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted(run):\n    run(["sh", "-c", "nft list ruleset > /etc/nftables.d/regalia-kms.nft"])\n'),
     "/etc/nftables.d/regalia-kms.nft", "deploy/baremetal/node.py"),
    ("python systemd-creds encrypt", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted(run):\n    run(["systemd-creds", "encrypt", "--name=x", "-", "/etc/credstore.encrypted/x.cred"])\n'),
     "/etc/credstore.encrypted/x.cred", "deploy/baremetal/node.py"),
    ("python host.write", lambda: mutate("deploy/baremetal/takeover.py", None, '\n\ndef _planted(host):\n    host.write("/etc/regalia/etcd.conf.yml", "x")\n'),
     "/etc/regalia/etcd.conf.yml", "deploy/baremetal/takeover.py"),
    ("shell redirection", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None, '\necho x > /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install through a variable", lambda: mutate("deploy/baremetal/recovery-key.sh", None, '\nDEST=/etc/chrony\ninstall -m 0644 conf "$DEST/regalia.conf"\n'),
     "/etc/chrony/regalia.conf", "deploy/baremetal/recovery-key.sh"),
    ("unit ReadWritePaths", lambda: add_to_section("deploy/baremetal/units/regalia-sync.service", "Service", "ReadWritePaths=-/etc/regalia"),
     "/etc/regalia", "deploy/baremetal/units/regalia-sync.service"),
    ("unit BindPaths", lambda: add_to_section("deploy/baremetal/units/regalia-admission.service", "Service", "BindPaths=/etc/credstore.encrypted"),
     "/etc/credstore.encrypted", "deploy/baremetal/units/regalia-admission.service"),
    ("unit ConfigurationDirectory", lambda: add_to_section("deploy/systemd/regalia-kms.service", "Service", "ConfigurationDirectory=regalia-kms"),
     "/etc/regalia-kms", "deploy/systemd/regalia-kms.service"),
    ("unit ExecStartPre sh -c", lambda: add_to_section("deploy/baremetal/units/regalia-wg-apply.service", "Service",
                                                       "ExecStartPre=/bin/sh -c 'umask 077; wg genkey > /etc/regalia/wg-service.key'"),
     "/etc/regalia/wg-service.key", "deploy/baremetal/units/regalia-wg-apply.service"),
    ("drop-in ExecStartPost", lambda: add_to_section("deploy/baremetal/units/chrony.service.d/regalia.conf", "Service",
                                                     "ExecStartPost=/usr/bin/cp /run/chrony/x /etc/chrony/regalia.conf"),
     "/etc/chrony/regalia.conf", "deploy/baremetal/units/chrony.service.d/regalia.conf"),
    ("tmpfiles makes a per-host file", lambda: mutate("deploy/baremetal/units/regalia.tmpfiles.conf", None, "f /etc/regalia/node.json 0644 root root -\n"),
     "/etc/regalia/node.json", "deploy/baremetal/units/regalia.tmpfiles.conf"),
    ("tmpfiles link to the wrong place", lambda: mutate("deploy/baremetal/units/00-regalia-etc.tmpfiles.conf",
                                                        "L /etc/regalia - - - - /var/lib/regalia-etc/regalia", "L /etc/regalia - - - - /run/regalia-etc"),
     "/etc/regalia", "deploy/baremetal/units/00-regalia-etc.tmpfiles.conf"),
    ("tmpfiles copy instead of link", lambda: mutate("deploy/baremetal/units/00-regalia-etc.tmpfiles.conf",
                                                     "L+ /etc/credstore.encrypted - - - - /var/lib/regalia-etc/credstore.encrypted",
                                                     "C /etc/credstore.encrypted - - - - /var/lib/regalia-etc/credstore.encrypted"),
     "/etc/credstore.encrypted", "deploy/baremetal/units/00-regalia-etc.tmpfiles.conf"),
    # /etc/systemd/system (regalia-kms-r1s.8): what README.md had the operator do, each planted in deploy code
    ("shell systemctl enable --now (r1s.8)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None, '\nsystemctl enable --now regalia-audit-ship@sync nftables.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell sudo systemctl mask (r1s.8)", lambda: mutate("deploy/baremetal/recovery-key.sh", None, '\nsudo systemctl mask chronyd-restricted.service\n'),
     "/etc/systemd/system", "deploy/baremetal/recovery-key.sh"),
    ("shell a drop-in installed under /etc/systemd/system (r1s.8)", lambda: mutate("deploy/baremetal/recovery-key.sh", None,
        '\nD=/etc/systemd/system/regalia-kms.service.d\ninstall -D -m 0644 firewall.conf "$D/firewall.conf"\n'),
     "/etc/systemd/system/regalia-kms.service.d/firewall.conf", "deploy/baremetal/recovery-key.sh"),
    ("python argv systemctl enable (r1s.8)", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _planted(run):\n    run(["systemctl", "--quiet", "enable", "regalia-sync.service"])\n'),
     "/etc/systemd/system", "deploy/baremetal/node.py"),
    ("python a drop-in written (r1s.8)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted():\n    with open("/etc/systemd/system/regalia-kms.service.d/credentials.conf", "w") as f:\n        f.write("x")\n'),
     "/etc/systemd/system/regalia-kms.service.d/credentials.conf", "deploy/baremetal/node.py"),
    ("unit ExecStartPost systemctl enable (r1s.8)", lambda: add_to_section("deploy/baremetal/units/regalia-sync.service", "Service",
                                                                         "ExecStartPost=/usr/bin/systemctl enable regalia-admission.service"),
     "/etc/systemd/system", "deploy/baremetal/units/regalia-sync.service"),
    ("tmpfiles a wants link under /etc (r1s.8)", lambda: mutate("deploy/baremetal/units/regalia.tmpfiles.conf", None,
        "L /etc/systemd/system/multi-user.target.wants/regalia-sync.service - - - - /usr/lib/systemd/system/regalia-sync.service\n"),
     "/etc/systemd/system/multi-user.target.wants/regalia-sync.service", "deploy/baremetal/units/regalia.tmpfiles.conf"),
    ("generator writes /etc instead of its output directory (r1s.8)", lambda: mutate("deploy/baremetal/generators/regalia-kms-credentials",
        'mkdir -p "$out/regalia-kms.service.d"', 'out=/etc/systemd/system; mkdir -p "$out/regalia-kms.service.d"'),
     "/etc/systemd/system/regalia-kms.service.d", "deploy/baremetal/generators/regalia-kms-credentials"),
    # --root=/ is THIS host's own root (regalia-kms-r1s.10): the systemctl writes this host's /etc/systemd/system
    ("shell systemctl --root=/ writes this host's own /etc (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl --root=/ enable x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("python argv systemctl --root=/ writes this host's own /etc (r1s.10)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted(run):\n    run(["systemctl", "--root=/", "enable", "x.service"])\n'),
     "/etc/systemd/system", "deploy/baremetal/node.py"),
    # a systemctl verb in a variable (regalia-kms-r1s.11): the verb is read after the variable is expanded
    ("shell a systemctl verb in a variable (r1s.11)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\naction=enable; systemctl "$action" x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell a literal systemctl verb (r1s.11)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl enable x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # a command substitution inside double quotes EXECUTES (regalia-kms-r1s.7): its commands and redirections are
    # code, not data (df4f54e caught them; the quote-aware split must not lose them)
    ("shell a $(...) inside double quotes (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx="$(echo a > /etc/regalia/node.json)"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell a $(systemctl enable) inside double quotes (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx="$(systemctl enable x.service)"\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell a $(cp) inside double quotes (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx="$(cp /tmp/a /etc/regalia/node.json)"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell backticks inside double quotes (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx="`echo a > /etc/regalia/node.json`"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # the seal-hsm-pin control: a $(...) whose own argument is a DOUBLE-QUOTED per-host path (deploy/seal-hsm-pin.sh:472
    # is tmp="$(mktemp "$CREDSTORE/.seal-XXXXXX")"); the nested quotes must not break the word or hide the write
    ("shell a mktemp inside $(...) with a quoted path (r1s.7, seal-hsm-pin)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ntmp="$(mktemp "/etc/credstore.encrypted/.seal-XXXXXX")" || fail "cannot create"\n'),
     "/etc/credstore.encrypted/.seal-XXXXXX", "deploy/baremetal/tpm-lockout.sh"),
    # cp / install write by ROLE (regalia-kms-r1s.7): -d/--directory write EVERY operand, -t names the destination
    # (attached or combined), a value option may follow the operands, and a quoted option is still that option
    ("shell install -d writes every operand (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall -d /etc/regalia /tmp/other\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp -t/ an attached target (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp -t/etc/regalia /tmp/x\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp -at a combined target (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp -at /etc/regalia /tmp/x\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install -Dt a combined target (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall -Dt /etc/regalia /tmp/x\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install with a value option after the operands (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall /tmp/x /etc/regalia/node.json -m 0644\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell a quoted --target-directory= (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp "--target-directory=/etc/regalia" /tmp/x\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("python argv cp --target-directory= (r1s.7)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted(run):\n    run(["cp", "--target-directory=/etc/regalia", "/tmp/x"])\n'),
     "/etc/regalia", "deploy/baremetal/node.py"),
    # a copytree's destination is the SECOND positional argument (the last is a flag such as symlinks) (r1s.7)
    ("python shutil.copytree with a third argument (r1s.7)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted():\n    import shutil\n    shutil.copytree("/tmp/src", "/etc/regalia", True)\n'),
     "/etc/regalia", "deploy/baremetal/node.py"),
    # a multi-line double-quoted string: the line its closing quote is on may carry real code between two quoted
    # regions, so quote pairing must not cross a line boundary (the write on that line is still code) (r1s.7)
    ("shell a multi-line double-quoted string (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx="line 1\nline 2"; echo a > /etc/regalia/node.json; echo "done"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a MOVE writes both its source and its destination (unlike a copy, which reads its source) (regalia-kms-r1s.7)
    ("shell mv writes its source (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nmv /etc/regalia/node.json /tmp/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("python shutil.move writes its source (r1s.7)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted():\n    import shutil\n    shutil.move("/etc/regalia/node.json", "/tmp/node.json")\n'),
     "/etc/regalia/node.json", "deploy/baremetal/node.py"),
    # --root naming THIS host's own root in every spelling (regalia-kms-r1s.10): empty, a multiple-slash "/",
    # the two-word form, and a value that is not known statically (a variable: not provably another tree, so it
    # counts) all write this host's /etc/systemd/system
    ("shell systemctl --root= (empty) is this host's own /etc (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl --root= enable x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell systemctl --root=/// is this host's own /etc (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl --root=/// enable x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell systemctl --root / (two words) is this host's own /etc (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl --root / enable x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("python argv systemctl --root with a non-literal value (r1s.10)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted(run, target_root):\n    run(["systemctl", "--root", target_root, "enable", "x.service"])\n'),
     "/etc/systemd/system", "deploy/baremetal/node.py"),
    # an attached -t keeps its path's leading slash (regalia-kms-r1s.7): -t/etc/x names /etc/x, not etc/x
    ("python argv cp -t/ an attached target (r1s.7)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted(run):\n    run(["cp", "-t/etc/regalia", "/tmp/x"])\n'),
     "/etc/regalia", "deploy/baremetal/node.py"),
    # a multi-line "$( ... )": each line of its body is its own command (regalia-kms-r1s.7), as df4f54e read it
    ("shell a multi-line \"$( ... )\" (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx="$(\n  echo hi\n  cp /tmp/a /etc/regalia/node.json\n)"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a $( that does not close on its line: its body runs to the line's end, its last character kept (regalia-kms-r1s.7)
    ("shell an unclosed $( keeps its last character (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx=$(echo a > /etc/regalia/node.json\n  echo done)\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # install's -p, -s are FLAGS, not value options: the word after them is an operand (regalia-kms-r1s.7); a short
    # cluster is read letter by letter (-dm 0755 is -d then -m 0755; -at/x and -t$D/x name their target)
    ("shell install -d -p writes every operand (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall -d -p /etc/regalia\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install with -s before its destination (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall /tmp/a -s /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install -dm a combined -d cluster (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall -dm 0755 /etc/regalia /tmp/other\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp -at/ a combined attached target (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp -at/etc/regalia /tmp/x\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp -t$D an attached target through a variable (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia\ncp -t$D/node.json /tmp/x\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # an option after an operand leaves the roles unsure (an abbreviated --mod takes a value): every operand counts
    ("shell install with an abbreviated value option after the operands (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall /tmp/a /etc/regalia/node.json --mod 0644\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # an UNBALANCED double quote is no quote: what follows it is code, a ';' in it a separator (regalia-kms-r1s.7)
    ("shell an unbalanced double quote before a $(...) (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\necho \" ; cp /tmp/a /etc/regalia/node.json $(foo)\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a case pattern's ')' inside "$( ... )" does not close the substitution: its arms are code (regalia-kms-r1s.7)
    ("shell a case inside \"$( ... )\" (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx=\"$(case $a in foo) echo a; cp /tmp/a /etc/regalia/node.json;; esac)\"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a backslash inside single quotes is a plain character, so x='\' closes its quote (POSIX); and a multi-line
    # single-quoted string holding a " must not hide the lines after it: each line is also read on its own (r1s.7)
    ("shell a backslash inside single quotes closes them (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx=\'\\\' ; y="\na"; cp /tmp/a /etc/regalia/node.json; echo "b"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell a multi-line single-quoted string holding a double quote (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx=\'line 1\nline 2 "\nline 3\'\ncp /tmp/a /etc/regalia/node.json\necho "done"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a shell's -c script and eval's words are RUN: quoted, they are still code (df4f54e read them so) (regalia-kms-r1s.7)
    ("shell sh -c with a double-quoted redirection (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsh -c \"echo a > /etc/regalia/node.json\"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell chroot ... bash -c with a single-quoted cp (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nchroot / bash -c \'cp /tmp/a /etc/regalia/node.json\'\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell eval with a double-quoted redirection (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\neval \"echo a > /etc/regalia/node.json\"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a leading VAR=val assignment (or wrapper) before eval: eval's words are still run as code (regalia-kms-r1s.7)
    ("shell FOO=1 eval with a double-quoted redirection (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nFOO=1 eval \"echo a > /etc/regalia/node.json\"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell FOO=1 eval with a double-quoted cp after a ; (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nFOO=1 eval \"echo a; cp /tmp/a /etc/regalia/node.json\"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # -- ends option parsing: every later word is an operand, a '-'-led source too (regalia-kms-r1s.7)
    ("shell cp -- with a source that looks like -t (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp -- -tmp /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp -- with a source that looks like -S (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp -- -S /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install -d -- with an operand that looks like -m (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall -d -- -m /etc/regalia\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    # a short-flag cluster ending in c after a shell (-ec, -xc, -euc) is -c: its script is code (regalia-kms-r1s.7)
    ("shell sh -ec with a double-quoted redirection (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsh -ec \"echo a > /etc/regalia/node.json\"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell bash -xc with a double-quoted cp after a ; (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nbash -xc \"echo a; cp /tmp/a /etc/regalia/node.json\"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a redirection is not a copy operand: strip unquoted redirections before choosing operands (regalia-kms-r1s.7)
    ("shell cp with a trailing redirection (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp /tmp/a /etc/regalia/node.json >/dev/null\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp with spaced redirection and 2>&1 (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp /tmp/a /etc/regalia/node.json > /dev/null 2>&1\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install with a trailing stderr redirection (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall -m 0644 /tmp/a /etc/regalia/node.json 2>/dev/null\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # GNU long-option abbreviations (--target-dir, --target-dir=, --dir) are accepted by cp and install (regalia-kms-r1s.7)
    ("shell cp with abbreviated --target-dir (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp --target-dir /etc/regalia /tmp/a\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp with abbreviated --target-dir= (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp --target-dir=/etc/regalia /tmp/a\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install with abbreviated --target-dir (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall --target-dir /etc/regalia /tmp/a\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install with abbreviated --dir (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall --dir /etc/regalia /tmp/other\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("python argv cp with abbreviated --target-dir (r1s.7)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted(run):\n    run(["cp", "--target-dir", "/etc/regalia", "/tmp/a"])\n'),
     "/etc/regalia", "deploy/baremetal/node.py"),
    # a -c script with escaped double quotes: the whole -c argument is read as shell code (regalia-kms-r1s.7)
    ("shell sh -c with escaped double quotes (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsh -c "printf \\"%s\\" x; cp /tmp/a /etc/regalia/node.json"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell bash -c with escaped double quotes holding a semicolon (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nbash -c "printf \\"%s\\" \\"a; b\\"; echo x > /etc/regalia/node.json"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # an unresolved --root value may be "/" at runtime: fail-safe, it counts as possibly this host's root (regalia-kms-r1s.10)
    ("shell systemctl --root= with an unresolved variable (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl --root="$TARGET" enable x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell systemctl --root (two words) with an unresolved variable (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl --root "$TARGET" enable x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell systemctl --root=/mnt overridden by an unresolved --root= (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl --root=/mnt --root="$TARGET" enable x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # assignments inside a child shell (sh -c, $( ), a subshell) do not change the parent's variables; eval does (r1s.7)
    ("shell sh -c assignment does not overwrite parent variable (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json; sh -c \'D=/tmp/out\'; printf x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell $(...) assignment does not overwrite parent variable (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json; x="$(D=/tmp/out; echo hi)"; printf x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell subshell assignment does not overwrite parent variable (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json; ( echo hi; D=/tmp/out; echo bye ); printf x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell eval assignment persists in parent variable scope (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/tmp/out; eval \'D=/etc/regalia/node.json\'; printf x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a command's redirection is opened before its body runs, so a body assignment cannot hide the redirection (r1s.7)
    ("shell eval's redirection is opened before its body assigns (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json; eval \'D=/tmp/out\' > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell sh -c's redirection is opened before its body assigns (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json; sh -c \'D=/tmp/out\' > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell subshell's redirection is opened before its body assigns (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json; ( D=/tmp/out ) > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a redirection target with escaped whitespace is one word: strip it whole before choosing copy operands (r1s.7)
    ("shell cp with a redirection target containing an escaped space (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp /tmp/a /etc/regalia/node.json >/tmp/log\\ file\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # a declaration's redirection is opened before the declaration changes the variable (r1s.7)
    ("shell export's redirection is opened before export assigns (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json; export D=/tmp/out > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # pipeline stages run in child shells, so assignments (including eval) do not reach the parent (r1s.7)
    ("shell pipeline stage eval assignment does not overwrite parent variable (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json; eval \'D=/tmp/out\' | cat; printf x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # an unquoted expansion splits on whitespace before systemctl reads its options (r1s.10)
    ("shell systemctl with --root=/ in an unquoted multi-word variable (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nOPT=\'--root=/ --quiet\'; systemctl enable $OPT x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # an unresolved word before -- could be an option such as -t: every operand is a possible destination (r1s.7)
    ("shell cp with an option in a variable (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nOPT=-t; cp "$OPT" /etc/regalia /tmp/a\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("python argv cp with a non-literal option (r1s.7)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted(run, opt):\n    run(["cp", opt, "/etc/regalia", "/tmp/a"])\n'),
     "/etc/regalia", "deploy/baremetal/node.py"),
    # a quoted -c flag to a shell is still -c (r1s.7)
    ("shell sh with a double-quoted -c flag (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsh "-c" \'echo x > /etc/regalia/node.json\'\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell sh with a single-quoted -c flag (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsh \'-c\' \'echo x > /etc/regalia/node.json\'\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # when shell nesting exceeds the scanner's limit, report the unscannable line rather than passing clean (r1s.7)
    ("shell nesting past the scanner's limit is reported (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\n' + '( ' * 17 + 'echo x > /etc/regalia/node.json' + ' )' * 17 + '\n'),
     "(nesting limit)", "deploy/baremetal/tpm-lockout.sh"),
    # a starred argument shifts later positional indices: judge every candidate from the starred arg onward (r1s.7)
    ("python shutil.copytree with a starred argument before dst (r1s.7)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted():\n    import shutil\n    shutil.copytree("/tmp/src", *(), "/etc/regalia")\n'),
     "/etc/regalia", "deploy/baremetal/node.py"),
    # an assignment-only command with no command word: POSIX lets the shell assign before opening its redirection (r1s.7)
    ("shell assignment-only command assigns before opening its redirection (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell assignment-only command overwrites variable before opening its redirection (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/tmp/out; D=/etc/regalia/node.json > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # fail closed: unclosed quotes, unclosed substitutions, and unterminated heredocs are reported as unparsed (r1s.7)
    ("shell unclosed double quote at EOF is reported as unparsed (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\necho "never closes\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell unclosed single quote at EOF is reported as unparsed (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\necho 'never closes\n"),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell unclosed $( at end of logical line is reported as unparsed (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx=$(echo never closes\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell unclosed backtick at end of logical line is reported as unparsed (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx=`echo never closes\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell unterminated <<EOF heredoc is reported as unparsed (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncat <<EOF\nhello\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell unterminated <<-EOF heredoc is reported as unparsed (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncat <<-EOF\n\thello\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # here-document bodies must still be scanned for /etc writes (r1s.7)
    ('shell heredoc inside "$(...)" writing to /etc is reported (r1s.7)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx="$(sh <<EOF\necho a > /etc/regalia/node.json\nEOF\n)"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell heredoc with backslash-escaped delimiter writing to /etc is reported (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsh <<\\EOF\necho a > /etc/regalia/node.json\nEOF\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell heredoc with hyphenated delimiter writing to /etc is reported (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsh <<END-OF-FILE\necho a > /etc/regalia/node.json\nEND-OF-FILE\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # shipped shell constructs (regalia-kms-jm0l): one mutant per construct, each failing at 622a077
    ("shell case arm writing command on pattern line (jm0l, 1ry4)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase "$1" in\n    on) rm -f /etc/regalia/node.json ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell heredoc body run as shell inside "$(...)" with multi-line quote (jm0l)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nout="$(bash <<\'EOF\'\nx="line 1\nline 2"; tee /etc/regalia/node.json </dev/null; echo "done"\nEOF\n)"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell function body writing through $1 at call site (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nwrite_to() {\n    echo x > "$1"\n}\nwrite_to /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell single-line function definition body naming /etc write (uncalled, jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nput() { rm -f /etc/regalia/node.json; }\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell array literal and indexed expansion (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ntargets=(/etc/regalia/node.json /tmp/safe)\necho x > "${targets[0]}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell array append and [@] expansion with distinct paths (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ntargets=(/tmp/safe)\ntargets+=(/etc/regalia/site.json)\ncp /dev/null "${targets[@]}"\n'),
     "/etc/regalia/site.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell input process substitution writing command (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nwhile read -r line; do :; done < <(tee /etc/regalia/node.json </dev/null)\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell for-loop variable binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in /etc/regalia/node.json; do\n    echo x > "$f"\ndone\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell inline python3 -c body writing to /etc (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\npython3 -c \'open("/etc/regalia/node.json", "w").write("x")\'\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell find -delete writing to /etc (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfind /etc/regalia -name node.json -delete\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    # case header/pattern command substitutions must still be carved out and scanned (jm0l review)
    ('shell case header "$(...)" command substitution (jm0l)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase "$(rm -f /etc/regalia/node.json)" in\n    *) ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell case header $(...) command substitution (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase $(rm -f /etc/regalia/node.json) in\n    *) ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell case header backtick command substitution (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase `rm -f /etc/regalia/node.json` in\n    *) ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell case pattern "$(...)" command substitution (jm0l)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase "$1" in\n    "$(rm -f /etc/regalia/node.json)") echo ok ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # for-loop binding must union with prior values, ignore empty item lists, and keep :- defaults on empty items (jm0l review)
    ("shell for-loop unions with prior variable binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nf=/etc/regalia/node.json\nif false; then for f in /tmp/safe; do :; done; fi\necho x > "$f"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell empty for-loop does not clobber prior variable binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nf=/etc/regalia/node.json\nfor f in ; do :; done\necho x > "$f"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell for-loop empty item still evaluates :- default (jm0l)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in ""; do echo x > "${f:-/etc/regalia/node.json}"; done\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # array assignment on a command must not skip scalar assignments or the rest of the command (jm0l review)
    ("shell array assignment followed by scalar assignment (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(foo) b=/etc/regalia/node.json\necho x > "$b"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell top-level local array and scalar assignment scanned conservatively (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nlocal a=(foo) b=/etc/regalia/node.json\necho x > "$b"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell array-assignment prefix before writing command scanned conservatively (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(foo) rm -f /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # unparseable inline python3 -c must report (unparsed) instead of raising (jm0l review)
    ('shell python3 -c with $1 reports unparsed (jm0l)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\npython3 -c "x = $1"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ('shell python3 -c with $@ reports unparsed (jm0l)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\npython3 -c "print($@)"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ('shell python3 -c import $X with path reports unparsed (jm0l)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nX=/etc/foo; python3 -c "import $X"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell python3 -c syntax error def f(): reports unparsed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\npython3 -c 'def f():'\n"),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # nested shell heredocs past the depth cap must report (unparsed) (jm0l review)
    ("shell heredoc nesting past the depth cap reports unparsed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\n" + "\n".join("sh <<'E%d'" % i for i in range(17)) + "\necho ok\n"
        + "\n".join("E%d" % i for i in range(16, -1, -1)) + "\n"),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # for-loop and array bindings must preserve unset/empty default expansion (jm0l review 2, finding 1)
    ("shell conditional for-loop preserves :- default (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then for f in /tmp/safe; do :; done; fi\necho x > "${f:-/etc/regalia/node.json}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell for-loop empty item preserves - default (jm0l)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in ""; do echo x > "${f-/etc/regalia/node.json}"; done\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional array append preserves :- default (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then a+=(/tmp/safe); fi; echo x > "${a:-/etc/regalia/node.json}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # array append and array assignment must union into scalar view, never clobbering prior scalar bindings (jm0l review 2, finding 2)
    ("shell array append preserves prior scalar binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=/etc/regalia/node.json\na+=(/tmp/safe)\necho x > "$a"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional multi-word array assignment preserves prior scalar binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=/etc/regalia/node.json\nif false; then a=(/tmp/safe /tmp/other); fi\necho x > "$a"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # process substitutions in case headers must be carved out and scanned (jm0l review 2, finding 3)
    ("shell case header <(...) process substitution (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase <(echo>/etc/regalia/node.json) in\n    *) ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell case header >(...) process substitution (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase >(tee /etc/regalia/node.json) in\n    *) ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # python3 -c body with NUL byte raises ValueError in ast.parse and must report (unparsed) (jm0l review 2, nit 4)
    ("shell python3 -c with NUL byte reports unparsed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\npython3 -c 'x = \"\x00\"'\n"),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # for-loop and array bindings must not suppress systemctl writes (jm0l review 3, finding 1)
    ("shell conditional for-loop --runtime does not suppress systemctl enable (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then for flag in --runtime; do :; done; fi\nsystemctl $flag enable foo.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional array --runtime does not suppress systemctl enable (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then a=(--runtime); fi; systemctl $a enable foo.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional for-loop --root=/mnt does not suppress systemctl enable (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then for r in /mnt; do :; done; fi\nsystemctl --root="$r" enable foo.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell prior r=/ unioned with for-loop /mnt does not suppress systemctl enable (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nr=/\nif false; then for r in /mnt; do :; done; fi\nsystemctl --root="$r" enable foo.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # 32-entry cap in _expand_all must not evict :- defaults (jm0l review 3, finding 2)
    ("shell 32 for-loop values do not evict :- default (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then for f in ' + ' '.join('v%02d' % i for i in range(1, 33)) + '; do :; done; fi\necho x > "${f:-/etc/regalia/node.json}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell 32 array appends do not evict [@]:- default (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then ' + ' '.join('a+=(v%02d);' % i for i in range(1, 33)) + ' fi\necho x > "${a[@]:-/etc/regalia/node.json}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell 32 array assignments do not evict :- default (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then ' + ' '.join('a=(v%02d);' % i for i in range(1, 33)) + ' fi\necho x > "${a:-/etc/regalia/node.json}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # conditional for-loop or array binding with .. must not collapse per-host prefix (jm0l review 3, finding 3)
    ("shell conditional for-loop .. does not collapse per-host prefix (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then for f in ../../tmp/safe; do :; done; fi\necho x > "/etc/regalia/$f/node.json"\n'),
     "/etc/regalia/...", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional array .. with $a does not collapse per-host prefix (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then a=(../../tmp/safe); fi\necho x > "/etc/regalia/$a/node.json"\n'),
     "/etc/regalia/...", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional array .. with ${a[@]} does not collapse per-host prefix (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nif false; then a=(../../tmp/safe); fi\necho x > "/etc/regalia/${a[@]}/node.json"\n'),
     "/etc/regalia/...", "deploy/baremetal/tpm-lockout.sh"),
    # a=(...) must union into ("array", a) instead of replacing prior elements (jm0l review 3, nit 4)
    ("shell conditional array reassignment preserves prior elements in ${a[@]} (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(/etc/regalia/node.json)\nif false; then a=(/tmp/safe); fi\necho x > "${a[@]}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional array reassignment preserves prior element in ${a[0]} (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(/etc/regalia/node.json)\nif false; then a=(/tmp/safe); fi\necho x > "${a[0]}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # FLOOR must update floor_vars from stripped (not post-array-extraction remainder) (jm0l review 4, finding 1)
    ("shell conditional multi-word array + scalar assignment preserves FLOOR binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nb=/etc/regalia/node.json\nif false; then a=(foo bar) b=/tmp/safe; fi\necho x > "$b"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional local multi-word array + scalar assignment preserves FLOOR binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nb=/etc/regalia/node.json\nif false; then local a=(foo bar) b=/tmp/safe; fi\necho x > "$b"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional array append + scalar assignment preserves FLOOR binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nb=/etc/regalia/node.json\nif false; then a+=(foo) b=/tmp/safe; fi\necho x > "$b"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # FLOOR parity: lone case arms and single-line functions must not clobber prior FLOOR bindings (jm0l review 814, finding 1)
    ("shell lone case arm assignment does not clobber FLOOR binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json\ncase "$1" in\n    off) D=/tmp/safe ;;\nesac\necho x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell single-line function assignment does not clobber FLOOR binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json\nf() { D=/tmp/safe; }\necho x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell lone case arm assignment does not suppress FLOOR systemctl --root (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nr=/\ncase "$1" in\n    off) r=/mnt ;;\nesac\nsystemctl --root="$r" enable foo.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # array reassignment followed by ${a[0]} must see every historical value at that index (jm0l review 814, finding 2)
    ("shell array reassignment followed by indexed expansion ${a[0]} (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(/tmp/safe)\na=(/etc/regalia/node.json)\necho x > "${a[0]}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # case pattern with unquoted substitution or whitespace before ')' must not hide the arm's command (jm0l review 814, finding 3)
    ("shell case pattern with unquoted command substitution before arm command (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase "$1" in\n    $(echo on)) rm -f /etc/regalia/node.json ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell case pattern with whitespace before closing paren (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase "$1" in\n    on ) rm -f /etc/regalia/node.json ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # double-quoted python3 -c must substitute every value of multi-valued variables (jm0l review 814, finding 5)
    ("shell double-quoted python3 -c substitutes every value of multi-valued variable (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in /tmp/safe /etc/regalia/node.json; do\n    python3 -c "open(\'$f\', \'w\').write(\'x\')"\ndone\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # unclosed array assignment must fail closed as (unparsed) instead of blanking the line (jm0l review 814, nit 1)
    ("shell unclosed array assignment fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(foo rm -f /etc/regalia/node.json\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # product and list caps must fail safe instead of silently dropping writing combinations (jm0l review 814-8e73617)
    ("shell cp -t with for-loop destination past 256-combo cap (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor d in /tmp/safe /etc/regalia/node.json; do\n'
        '  for a in ' + ' '.join(str(i) for i in range(1, 13)) + '; do\n'
        '    for b in ' + ' '.join(str(i) for i in range(1, 13)) + '; do\n'
        '      cp -t "$d" "$a" "$b"\n'
        '    done\n'
        '  done\n'
        'done\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell install -d with multi-valued operands past 256-combo cap (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor x in /tmp/safe /etc/regalia; do\n'
        '  for y in ' + ' '.join(str(i) for i in range(1, 13)) + '; do\n'
        '    for z in ' + ' '.join(str(i) for i in range(1, 13)) + '; do\n'
        '      install -d "$x" "$y" "$z"\n'
        '    done\n'
        '  done\n'
        'done\n'),
     "/etc/regalia", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp multi-valued operands past 256-combo cap over-report conservatively (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\narr=(-t -a)\na=(' + ' '.join(str(i) for i in range(1, 13)) + ')\nb=(' + ' '.join(str(i) for i in range(1, 13)) + ')\nd=(/etc/regalia/node.json)\n'
        'opt="${arr[@]}"\nx="${a[@]}"\ny="${b[@]}"\ncp "$opt" "$x" "$y" "${d[0]}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell systemctl with multi-valued args past 256-combo cap (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor verb in status enable; do\n'
        '  for a in ' + ' '.join(str(i) for i in range(1, 13)) + '; do\n'
        '    for b in ' + ' '.join(str(i) for i in range(1, 13)) + '; do\n'
        '      systemctl "$verb" "$a" "$b"\n'
        '    done\n'
        '  done\n'
        'done\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell python3 -c over >128 variable candidates fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor p in /tmp/safe /etc/regalia/node.json; do\n'
        '  for a in ' + ' '.join(str(i) for i in range(1, 10)) + '; do\n'
        '    for b in ' + ' '.join(str(i) for i in range(1, 10)) + '; do\n'
        '      python3 -c "open(\'$p\', \'w\').write(\'$a$b\')"\n'
        '    done\n'
        '  done\n'
        'done\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell array literal past 128 elements fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(' + ' '.join('/tmp/v%03d' % i for i in range(1, 129)) + ' /etc/regalia/node.json)\n'
        'echo x > "${a[@]}"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell array snapshot cap past 32 reassignments fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\n' + '\n'.join('a=(/tmp/v%02d)' % i for i in range(1, 17))
        + '\na=(/etc/regalia/node.json)\n'
        + '\n'.join('a=(/tmp/v%02d)' % i for i in range(18, 35))
        + '\necho x > "${a[0]}"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell for-loop past 128 items fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in ' + ' '.join('/tmp/v%03d' % i for i in range(1, 129)) + ' /etc/regalia/node.json; do\n'
        '  echo x > "$f"\n'
        'done\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell word expansion product past 128 choices fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor a in ' + ' '.join('/tmp/a%02d' % i for i in range(1, 12)) + ' /etc/regalia; do\n'
        '  for b in ' + ' '.join(str(i) for i in range(1, 13)) + '; do\n'
        '    echo x > "$a/$b"\n'
        '  done\n'
        'done\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional scalar assignments past 32 values fail closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase "$1" in\n'
        + ''.join('  c%02d) d=/tmp/v%02d ;;\n' % (i, i) for i in range(1, 33))
        + '  c33) d=/etc/regalia/node.json ;;\n'
        + 'esac\necho x > "$d"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell python3 -c expression product past cap fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\npython3 -c \'def f(): '
        + '; '.join('a = "/tmp/a%d"' % i for i in range(1, 9))
        + '; a = "/etc/regalia"; open(f"{a}/node.json", "w")\'\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # word expansion product past 128 choices must still refuse a dropped /etc/regalia first-expansion choice (jm0l)
    ("shell mv word expansion product with /etc/regalia past 128-choice cap (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor x in ' + ' '.join('/tmp/x%02d' % i for i in range(1, 12)) + ' /etc/regalia; do\n'
        '  for f in ' + ' '.join('f%02d' % i for i in range(1, 13)) + '; do\n'
        '    mv "$x/$f" "/tmp/out/$f"\n'
        '  done\n'
        'done\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # word expansion product cap must fail closed even with a .. tail or unnormalized /etc// prefix (jm0l review 814-324ab25)
    ("shell word expansion product past cap with .. tail fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor a in ' + ' '.join('/etc/a%02d' % i for i in range(1, 13)) + '; do\n'
        '  for b in ' + ' '.join('x%02d' % i for i in range(1, 13)) + '; do\n'
        '    echo x > "$a/$b/../../regalia/node.json"\n'
        '  done\n'
        'done\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell word expansion product past cap with unnormalized /etc//regalia prefix fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor a in ' + ' '.join('/etc/a%02d' % i for i in range(1, 12)) + ' /etc//regalia; do\n'
        '  for b in ' + ' '.join('x%02d' % i for i in range(1, 13)) + '; do\n'
        '    echo x > "$a/$b"\n'
        '  done\n'
        'done\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # _pop_for_loop must unconditionally union prior value on done even for literal-list loops (jm0l review 814-d07592f, MUST 1)
    ("shell for-loop in multi-line if preserves prior for-loop binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in /etc/regalia/node.json; do :; done\n'
        'if false; then\n'
        '  for f in /tmp/safe; do :; done\n'
        'fi\n'
        'echo x > "$f"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell nested for-loop in multi-line if preserves outer for-loop binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in /etc/regalia/node.json; do\n'
        '  if false; then\n'
        '    for f in /tmp/safe; do :; done\n'
        '  fi\n'
        '  echo x > "$f"\n'
        'done\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell for-loop in uncalled function preserves prior for-loop binding (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in /etc/regalia/node.json; do :; done\n'
        'unused_fn() {\n'
        '  for f in /tmp/safe; do :; done\n'
        '}\n'
        'echo x > "$f"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # _expand_all depth and array-index length caps must fail closed via _cap (jm0l review 814-d07592f, MUST 2)
    ("shell default expansion nesting past depth 8 fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\necho x > "${u0:-${u1:-${u2:-${u3:-${u4:-${u5:-${u6:-${u7:-${u8:-/etc/regalia/node.json}}}}}}}}}"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell numeric array index past 10 chars fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(/etc/regalia/node.json)\necho x > "${a[00000000000]}"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # truncated flags must be checked even when the variable or array binding is absent (jm0l review 814-504278f, MUST 1)
    ("shell unquoted capped for-loop yielding empty fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(/etc/regalia/node.json)\nfor f in ${a[00000000000]}; do\n  echo x > "$f"\ndone\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell truncated empty prior for-loop survives following for-loop (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(/etc/regalia/node.json)\nfor f in ${a[00000000000]}; do :; done\nif false; then\n  for f in /tmp/safe; do :; done\nfi\necho x > "$f"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell truncated empty-string array for-loop survives following for-loop (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(' + '"" ' * 129 + '/etc/regalia/node.json)\nfor f in ${a[@]}; do :; done\nif false; then\n  for f in /tmp/safe; do :; done\nfi\necho x > "$f"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell subscript on truncated non-array scalar fails closed (jm0l)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nb=(/etc/regalia/node.json)\na="${b[00000000000]}"\necho x > "${a[0]}"\n'),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # vs-main gaps and systemctl -- (regalia-kms-wrsh)
    ("shell cp -- with trailing unquoted expansion (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp -- /tmp/a /etc/regalia/node.json $EXTRA\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell IFS change before unquoted variable to systemctl (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nIFS=:\nOPT='Description=foo --runtime'\nsystemctl set-property x.service $OPT\n"),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp abbreviated value option --suf before -t (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp --suf -t /tmp/a /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp with trailing nullglob operand (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nshopt -s nullglob\ncp /tmp/a /etc/regalia/node.json /tmp/nonexistent-*\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell background eval assignment does not overwrite parent variable (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nD=/etc/regalia/node.json\neval 'D=/tmp/out;' &\necho x > \"$D\"\n"),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp with redirection target as command substitution (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp /tmp/a /etc/regalia/node.json > $(echo /tmp/out)\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell unset before systemctl unquoted variable (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nOPT=--runtime\nunset OPT\nsystemctl enable $OPT x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell temporary binding before eval writing through variable (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json eval \'echo x > "$D"\'\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell systemctl option parsing stops at -- (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nU=--runtime\nsystemctl enable -- "$U" x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # review-wrsh-45c0d04 reproducers: MUST 1-5 and SHOULD 1 (regalia-kms-wrsh)
    ("shell unknown IFS does not drop systemctl variable verb (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nIFS="$UNKNOWN"\nCMD=enable\nsystemctl $CMD x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp with double-quoted command-substitution redirection target (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp /tmp/a /etc/regalia/node.json > "/tmp/$(echo out)"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp with mixed-quote command-substitution redirection target (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp /tmp/a /etc/regalia/node.json > /tmp/foo"$(echo bar)"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # background-list isolation mutants (`D=/tmp/out && true &`, `{ D=/tmp/out; } &`, and
    # `D=/etc/regalia/node.json; { D=/tmp/x; } & echo x > "$D"`) move to the second wrsh slice (background-list scope)
    ("shell unset array before ${a[@]} in systemctl for-loop (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(--runtime)\nunset a\nfor cmd in enable; do\n  systemctl "$cmd" ${a[@]} x.service\ndone\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell truncated for-IFS loop does not drop systemctl write (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\na=(" + "'' " * 129 + "':')\nfor IFS in ${a[@]}; do\n  OPT='Description=foo --runtime'\n  systemctl set-property x.service $OPT\ndone\n"),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell unset inside conditional branch does not drop prior write (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json\nif false; then\n  unset D\nfi\necho x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # review-wrsh-50bb637 reproducers: MUST 1 and MUST 2 (regalia-kms-wrsh)
    ("shell |& pipe stage assignment does not overwrite parent variable (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json\ntrue |& D=/tmp/out\necho x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell systemctl capped argv stops --runtime option parsing at -- (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17)\n'
        'b=(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17)\n'
        'CMD=enable\n'
        'systemctl "$CMD" "${a[@]}" "${b[@]}" -- --runtime x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell systemctl capped argv stops --root= option parsing at -- (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17)\n'
        'b=(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17)\n'
        'CMD=enable\n'
        'systemctl "$CMD" "${a[@]}" "${b[@]}" -- --root=/mnt x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # review-wrsh-24161a5 reproducers: MUST 1 (shared background list scope) and MUST 2 (} <redir> closes brace group)
    ("shell background AND-list shares variable scope across its parts (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json && echo x > "$D" &\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell background brace-group shares variable scope across its parts (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\n{ D=/etc/regalia/node.json; echo x > "$D"; } &\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell background brace-group for-loop shares loop variable scope (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\n{ for f in /etc/regalia/node.json; do echo x > "$f"; done; } &\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell redirected brace-group closes before foreground assignment and & (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\n{ true; } >/dev/null; D=/etc/regalia/node.json; sleep 1 &\necho x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # review-wrsh-28fb4d2 reproducers: MUST 1 (done ... &), MUST 2 (brace group &), MUST 3 (non-background &)
    ("shell done && cp ... & scans commands after done (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in a; do\n  :\ndone && cp /tmp/a /etc/regalia/node.json &\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell done | tee ... & scans pipeline stages after done (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in a; do\n  :\ndone | tee /etc/regalia/node.json &\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell background command inside brace group preserves earlier foreground assignment (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\n{ D=/etc/regalia/node.json; sleep 1 & }\necho x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell bitwise & inside arithmetic (( ... )) does not isolate earlier assignment (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json && if (( 1 & 1 )); then echo x > "$D"; fi\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell & inside ${X//&/-} parameter expansion does not isolate earlier assignment (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/etc/regalia/node.json && Y=${X//&/-} && echo x > "$D"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # review-wrsh-f3a18b4 reproducers: MUST 1 (quoted '&', quoted "&", and Python argv "&" in copy operands)
    ("shell cp with single-quoted '&' operand reports destination (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\ncp /tmp/a '&' /etc/regalia/node.json\n"),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell cp with double-quoted "&" operand reports destination (wrsh)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp /tmp/a "&" /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('python argv cp with literal "&" element reports destination (wrsh)', lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _planted(run):\n    run(["cp", "/tmp/a", "&", "/etc/regalia/node.json"])\n'),
     "/etc/regalia/node.json", "deploy/baremetal/node.py"),
    # review-815-2313c66 reproducers: MUST 1 (may_be_unset must not shift or clobber array slots)
    ("shell conditional unset does not clobber array slot 0 write (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx=/etc/regalia/node.json\nif false; then unset x; fi\nb=("$x")\necho x > "${b[0]}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional unset does not clobber array scalar write (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx=/etc/regalia/node.json\nif false; then unset x; fi\nb=("$x")\necho x > "$b"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional unset does not shift subsequent array slot write (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx=/tmp/a\nif false; then unset x; fi\nb=("$x" /etc/regalia/node.json)\necho x > "${b[1]}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell conditional unset array does not shift subsequent array slot write (wrsh)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\na=(/tmp/a)\nif false; then unset a; fi\nb=("${a[0]}" /etc/regalia/node.json)\necho x > "${b[1]}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # review-815-938ffa04 reproducer: MUST-1 (indexed read must also retain old flattened-position reports)
    ("shell indexed array read retains flattened-position report from multi-choice prior slot (wrsh)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nx=/tmp/a\ncase "$1" in a) x=/etc/regalia/node.json;; esac\nb=("$x" /tmp/s)\necho x > "${b[1]}"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # unindexed array numeric index may be out of range, leaving the prefix empty before a /etc suffix (wrsh)
    ("shell unindexed array out-of-range slot keeps the suffix write (wrsh)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nx=/tmp/a\na=($x)\necho x > "${a[7]}/etc/regalia/node.json"\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # command substitutions: words after $(...)/backticks stay attached, and assigned values are unknown (regalia-kms-wrsh.1)
    ('shell cp with double-quoted $(...) source reports destination (wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp "$(cat src)" /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell install with double-quoted $(...) source reports destination (wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ninstall -m 0644 "$(cat src)" /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell mv with double-quoted $(...) source reports destination (wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nmv "$(cat src)" /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell cp with backtick source reports destination (wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp "`cat src`" /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell cp with unquoted $(...) source reports destination (wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp $(cat src) /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell mv with unquoted backtick source reports destination (wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nmv `cat src` /etc/regalia/node.json\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell assignment from double-quoted $(...) is unknown in /etc prefix redirection (wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nX="$(cat f)"; echo x > "/etc/regalia/$X"\n'),
     "/etc/regalia/...", "deploy/baremetal/tpm-lockout.sh"),
    ('shell assignment from double-quoted $(...) is unknown before .. in /etc path (wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nX="$(cat f)"; echo x > "/etc/regalia/$X/../x"\n'),
     "/etc/regalia/...", "deploy/baremetal/tpm-lockout.sh"),
    ('shell assignment from double-quoted $(...) is unknown as cp argument (guard, wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nX="$(cmd)"; cp "$X" /etc/regalia/node.json /tmp/safe\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell assignment from backticks is unknown as cp argument (guard, wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nX=`cmd`; cp "$X" /etc/regalia/node.json /tmp/safe\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ('shell assignment from unquoted $(...) is unknown as systemctl argument (wrsh.1)', lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nX=$(cmd); systemctl "$X" enable x.service\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # review-814-7b3e873 reproducers: MUST-1 (for/select inline scripts), MUST-2 (writer-named function header),
    # SHOULD-1 (for-loop after | and with $(...) item list) (regalia-kms-wrsh.2)
    ("shell for-in item list containing bash -c reports FLOOR parity (wrsh.2)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nfor x in bash -c 'rm -f /etc/regalia/node.json'; do :; done\n"),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell select-in item list containing bash -c reports FLOOR parity (wrsh.2)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nselect x in bash -c 'rm -f /etc/regalia/node.json'; do :; done\n"),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell function named like writer mkdir reports FLOOR parity (wrsh.2)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nmkdir () { echo /etc/regalia/node.json; }\n"),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell for-loop downstream of pipe binds loop variable (wrsh.2)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nprintf x | for f in /etc/regalia/node.json; do rm "$f"; done\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell for-loop with $(...) item list invalidates prior variable binding (wrsh.2)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nf=/tmp/safe\nfor f in $(find /etc/regalia -name '*.json'); do rm \"$f\"; done\n"),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell piped for-loop with $(...) item list invalidates prior variable binding (wrsh.2)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nf=/tmp/safe\nprintf x | for f in $(find /etc/regalia -name '*.json'); do rm \"$f\"; done\n"),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # review-wrsh2-5b81c4c9 reproducers: MUST-A (cp on same line before for-$(...) or writer-named function),
    # MUST-B (writer-named function with subshell body) (regalia-kms-wrsh.2)
    ("shell cp before for-loop with $(...) item list still invalidates prior variable binding (wrsh.2)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nf=/tmp/safe\ncp a b; for f in $(find /etc/regalia -name '*.json'); do rm \"$f\"; done\n"),
     "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    ("shell cp before writer-named function header still reports FLOOR parity (wrsh.2)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\ncp a b; mkdir () { echo /etc/regalia/node.json; }\n"),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell function named like writer mkdir with subshell body reports FLOOR parity (wrsh.2)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nmkdir () ( echo /etc/regalia/node.json )\n"),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # case arm first command pinning mutants (regalia-kms-1ry4)
    ("shell top-level one-line case arm cp (1ry4)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase x in a) cp /tmp/a /etc/regalia/node.json;; esac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell multi-line case arm a|b) install (1ry4)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase "$1" in\n  a|b) install -m 0644 /tmp/a /etc/regalia/node.json ;;\nesac\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell case arm with optional leading paren (a) systemctl (1ry4)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase x in (a) systemctl enable foo.service;; esac\n'),
     "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell two case arms on one line first arm mv (1ry4)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase x in a) mv /tmp/a /etc/regalia/x;; b) cp /tmp/b /etc/regalia/y;; esac\n'),
     "/etc/regalia/x", "deploy/baremetal/tpm-lockout.sh"),
    ("shell two case arms on one line second arm cp (1ry4)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncase x in a) mv /tmp/a /etc/regalia/x;; b) cp /tmp/b /etc/regalia/y;; esac\n'),
     "/etc/regalia/y", "deploy/baremetal/tpm-lockout.sh"),
    ("shell case arm inside multi-line function body (1ry4)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nf() {\n  case x in a) cp /tmp/a /etc/regalia/node.json;; esac\n}\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell case arm inside single-line function body (1ry4)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nf() { case x in a) cp /tmp/a /etc/regalia/node.json;; esac; }\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # temporary-binding RHS expansion and array slot-0 override before inline scripts (regalia-kms-wrsh.4)
    ("shell temporary binding expands left-to-right before bash -c (wrsh.4)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/tmp/old\nD=/etc/regalia/node.json E=$D bash -c \'echo x > "$E"\'\n'),
     "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell scalar temporary binding replaces array slot 0 before bash -c (wrsh.4)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nD=(/tmp/safe)\nD=/etc/regalia/node.json bash -c \'echo x > "${D[0]}"\'\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # #816 review reproducers: a temporary binding's array snapshot stays the base an in-body a+=(...) extends
    # (regalia-kms-wrsh.4), and a piped for-loop's earlier value stays visible in the body (regalia-kms-wrsh.2)
    ("shell temporary-bound array append reports the appended slot 0 before bash -c (wrsh, #816 review)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nA=()\nA=/tmp/safe bash -c \'unset A; A+=(/etc/regalia/node.json); touch "${A[0]}"\'\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell temporary-bound array append keeps the appended slot 1 (wrsh, #816 review)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nA=()\nA=/tmp/safe bash -c \'A+=(/etc/regalia/node.json); touch "${A[1]}"\'\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell piped for-loop keeps the loop variable's earlier value in the body (wrsh, #816 review)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nf=(/etc/regalia/node.json)\nprintf x | for f in "$1"; do touch "$f"; done\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # #816 round-3 review reproducers: += extends every current array snapshot instead of picking one base
    ("shell temporary-bound array append preserves earlier multi-slot snapshot (wrsh, #816 review r3: dedup last)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nA=(/tmp/old /tmp/tail); A=(/tmp/safe); A=/tmp/safe bash -c \'A+=(/etc/regalia/node.json); touch "${A[2]}"\'\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell temporary-bound array append preserves base after duplicate assign (wrsh, #816 review r3: duplicate assign)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nA=(); A=/tmp/safe bash -c \'A=(/tmp/safe); A+=(/etc/regalia/node.json); touch "${A[1]}"\'\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell temporary-bound array append tracks all bases across repeated appends (wrsh, #816 review r3: repeated append)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nA=(/tmp/step); A=(); A=/tmp/safe bash -c \'A+=(/tmp/step); unset A; A+=(/etc/regalia/node.json); touch "${A[0]}"\'\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell temporary-bound array append preserves baseline through nested shells (wrsh, #816 review r3: nested shells)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\n' r"""A=(); A=/tmp/safe bash -c 'A+=(/tmp/step); A=/tmp/next bash -c "A+=(/etc/regalia/node.json); touch \"\${A[2]}\""'""" '\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell temporary-bound array append preserves caller base after eval (wrsh, #816 review r3: eval caller)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nA=(); A=/tmp/safe eval \'A+=(/tmp/step)\'; A+=(/etc/regalia/node.json); touch "${A[2]}"\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # capped systemctl fallback skips option values of --root/--image (regalia-kms-wrsh.7)
    ("shell systemctl capped argv: --root's value --runtime is not a flag (wrsh.7)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\na=(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17)\n'
        'b=(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17)\n'
        'CMD=enable\n'
        'systemctl --root --runtime --root=/ "$CMD" x.service "${a[@]}" "${b[@]}"\n'),
      "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # an unset unquoted --root value may supply NO word, so --runtime may be that value (regalia-kms-wrsh.9)
    ("shell systemctl capped argv: an unset unquoted --root value supplies no word (wrsh.9)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nset +u; unset ROOT_VALUE; CMD=enable\n'
        'A=(regalia-admission.service); A=(regalia-authtime.service); A=(regalia-sync.service)\n'
        'systemctl --root $ROOT_VALUE --runtime --root=/ "$CMD" "${A[0]}" "${A[0]}" "${A[0]}" "${A[0]}" "${A[0]}" "${A[0]}"\n'),
      "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # the same reading in the UNCAPPED path: an unset unquoted --root value supplies NO word, so the --runtime that
    # follows is the option's value and the later --root=/ selects this host (regalia-kms-wrsh.9)
    ("shell systemctl: an unset unquoted --root value supplies no word (uncapped, wrsh.9)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nset +u; unset ROOT_VALUE\n'
        'systemctl --root $ROOT_VALUE --runtime --root=/ enable x.service\n'),
      "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # two consecutive unset unquoted words after bare --root both supply NO word, so --runtime becomes the option's
    # value and the later --root=/ selects this host (regalia-kms-wrsh.9)
    ("shell systemctl: two unset unquoted words after --root supply no word (uncapped, wrsh.9)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nset +u; unset A B\n'
        'systemctl --root $A $B --runtime --root=/ enable x.service\n'),
      "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # unset unquoted words after two bare --root options both supply NO word, so both --runtime words become option
    # values and the later --root=/ selects this host (regalia-kms-wrsh.9)
    ("shell systemctl: unset words after two --root options supply no word (uncapped, wrsh.9)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nset +u; unset A B\n'
        'systemctl --root $A --runtime --root $B --runtime --root=/ enable x.service\n'),
      "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    # POSIXLY_CORRECT=1: GNU option parsing stops at the first operand, so a value option after the operands
    # (--suf, an abbreviated --suffix) and the word after it are both operands install -d creates (wrsh.5)
    ("shell install -d with POSIXLY_CORRECT and an option after the operands (wrsh.5)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nPOSIXLY_CORRECT=1 install -d /tmp/review --suf /etc/systemd/system/review.d\n'),
      "/etc/systemd/system/review.d", "deploy/baremetal/tpm-lockout.sh"),
    # an assigned IFS (a plain IFS=... statement, not a temporary binding such as `IFS= read`) splits an unquoted
    # for-list expansion on IFS: the loop variable may take a value no whitespace split produced (wrsh.5)
    ("shell an assigned IFS does not drop a systemctl for-list write (wrsh.5)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        "\nopt=--root=/\nIFS=:\nopts='--root=/mnt:--'\nfor opt in $opts; do systemctl \"$opt\" enable x.service; done\n"),
      "/etc/systemd/system", "deploy/baremetal/tpm-lockout.sh"),
    ("shell an assigned IFS does not drop a for-list redirection write (wrsh.5)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        "\neval 'D=/etc/regalia/node.json'\nIFS=:\npaths=/tmp/out:/etc/regalia/node.json\nfor D in $paths; do echo x > \"$D\"; done\n"),
      "(unparsed)", "deploy/baremetal/tpm-lockout.sh"),
    # under an assigned IFS the unknown for-list value is added after the loop cap, so it can never evict a
    # concrete item the cap kept: with 127 expanded words the concrete path sits at exactly the loop cap (wrsh.5, review)
    ("shell an assigned IFS keeps a concrete for-list path at the loop cap (wrsh.5, review)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        "\np='" + ' '.join('/tmp/p%03d' % i for i in range(1, 128)) + "'\nIFS=:\n"
        'for f in $p /etc/regalia/node.json; do echo x > "$f"; done\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # the unknown for-list item under an assigned IFS must not enter the loop frame, whose items union with the
    # in-body values on `done`: at the loop cap it would evict an in-body value the post-loop value must keep
    # (wrsh.5, review)
    ("shell an assigned IFS keeps the in-body value after the loop at the cap (wrsh.5, review)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        "\np='" + ' '.join('/tmp/p%03d' % i for i in range(1, 128)) + "'\nIFS=:\n"
        'for v in $p; do a=(/etc/regalia/node.json); v=${a[0]}; done\necho x > "$v"\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # numeric read of a derived array spans shifted flattened positions (regalia-kms-wrsh.8)
    ("shell numeric read of a derived array spans the shifted flattened positions (wrsh.8)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nA=(/tmp/x /tmp/y); A=(/tmp/z); A+=(/tmp/new); B=("${A[2]}" /etc/regalia/node.json); touch "${B[2]}"\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # choice-list caps keep concrete (complete) values ahead of incomplete ones so an unknown item cannot evict
    # a concrete path at the cap (regalia-kms-wrsh.10)
    ("shell a command-substitution for-list keeps the in-body value at the cap (wrsh.10)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        "\np='" + ' '.join('/tmp/p%03d' % i for i in range(1, 128)) + "'\n"
        'for v in $p; do :; done\n'
        'for v in $(printf x); do a=(/etc/regalia/node.json); v=${a[0]}; done\n'
        'echo x > "$v"\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    # the remaining cap cuts of the same class: the scalar array fallback and the numeric array read's flattened
    # span must keep the concrete path the partition moved (regalia-kms-wrsh.10, review)
    ("shell an array assignment keeps the concrete path at the scalar cap (wrsh.10, review A)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nfor a in "$u" ' + ' '.join('/tmp/p%03d' % i for i in range(1, 128)) + '; do :; done\n'
        'a=(/etc/regalia/node.json)\n'
        'touch "$a"\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
    ("shell a numeric array read keeps the concrete path the partition moved ahead (wrsh.10, review C)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nA=("$u" /etc/regalia/node.json ' + ' '.join('/tmp/p%03d' % i for i in range(1, 127)) + ')\n'
        'A=(/tmp/p127)\n'
        'B=("${A[i]}" /tmp/safe)\n'
        'touch "${B[1]}"\n'),
      "/etc/regalia/node.json", "deploy/baremetal/tpm-lockout.sh"),
]

# each must leave the scan clean: reads, mentions, the /var names, and writes to /etc paths that are not per-host
NO_OPS = [
    ("python read", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _noop():\n    with open("/etc/regalia/node.json") as f:\n        return f.read()\n')),
    ("python comment and docstring", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _noop():\n    """writes /etc/regalia/node.json? no"""\n    # open("/etc/regalia/node.json", "w")\n    return 0\n')),
    ("python the /var name", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _noop():\n    from deploy.baremetal import hostpaths\n    with open(hostpaths.persistent("/etc/regalia/node.json"), "w") as f:\n        f.write("x")\n')),
    ("python systemd-creds decrypt to /dev/null", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _noop(run):\n    run(["systemd-creds", "decrypt", "/etc/credstore.encrypted/x", "/dev/null"])\n')),
    ("shell read and comment", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None, '\ncat /etc/regalia/node.json >/dev/null  # > /etc/regalia/node.json\n')),
    ("unit ReadOnlyPaths", lambda: add_to_section("deploy/baremetal/units/regalia-sync.service", "Service", "ReadOnlyPaths=/etc/regalia")),
    ("blank line", lambda: mutate("deploy/baremetal/enrol.py", None, "\n")),
    ("python Path(...).open() to read, a module's open to read (review)", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _noop():\n    with Path("/etc/regalia/node.json").open() as f:\n        return f.read(), Path("/etc/regalia/site.json").open("r")\n')),
    ("python gzip.open to read (review)", lambda: mutate("deploy/baremetal/node.py", None, '\n\ndef _noop():\n    import gzip\n    with gzip.open("/etc/regalia/node.json", "rb") as f:\n        return f.read()\n')),
    ("shell a command-local /etc assignment, a /tmp write (review)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None, '\nDEST=/tmp/out\nDEST=/etc/regalia/node.json /usr/bin/true\nprintf x > "$DEST"\n')),
    ("shell an assignment after the write, to a /etc name (review)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None, '\nDEST=/tmp/out; echo x > "$DEST"; DEST=/etc/regalia/node.json\n')),
    # systemctl that writes nothing under /etc (r1s.8): starting, reloading, a runtime enablement, another tree, a read
    ("shell systemctl start, daemon-reload, --runtime, --root=, a read (r1s.8)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl start regalia-audit-ship@sync\nsystemctl daemon-reload\nsystemctl enable --runtime x.service\n'
        'chroot "$R" systemctl --root=/ preset-all\nsystemctl --root=/mnt enable x.service\ncat /etc/systemd/system/x.service >/dev/null\n')),
    ("python argv systemctl restart, a drop-in under /run (r1s.8)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _noop(run):\n    run(["systemctl", "restart", "regalia-sync.service"])\n'
        '    with open("/run/systemd/system/regalia-kms.service.d/x.conf", "w") as f:\n        f.write("x")\n')),
    # a copy READS its source (regalia-kms-r1s.7): the destination is what it writes, the source is not
    ("python shutil.copyfile reads its source, it writes its destination (r1s.7)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _noop():\n    import shutil\n    shutil.copyfile("/etc/regalia/node.json", "/tmp/x")\n')),
    ("shell cp and install read their source, they write their destination (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\ncp /etc/regalia/node.json /tmp/node.json\ninstall -m 0644 /etc/regalia/node.json /tmp/node.json\n')),
    ("shell a quoted operator is data, not a redirection (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nprintf \'%s\\n\' \'example > /etc/regalia/node.json\'\n')),
    ("shell a quoted ; and | are data, not separators (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\necho "a; b | c > /etc/regalia/node.json"\n')),
    ("shell a single-quoted ; and | are data, not separators (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nprintf \'%s\' \'a; b | c > /etc/regalia/node.json\'\n')),
    ("shell a double-quoted string with no $ and no backtick is data (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nx="echo a > /etc/regalia/node.json"\n')),
    # --root=/mnt is ANOTHER tree (regalia-kms-r1s.10): its /etc/systemd/system is not this host's
    ("shell systemctl --root=/mnt is another tree (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl --root=/mnt enable x.service\n')),
    ("shell systemctl --root= resolved to /mnt is another tree (r1s.10)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nTARGET=/mnt; systemctl --root="$TARGET" enable x.service\n')),
    ("python argv systemctl --root=/mnt is another tree (r1s.10)", lambda: mutate("deploy/baremetal/node.py", None,
        '\n\ndef _noop(run):\n    run(["systemctl", "--root=/mnt", "enable", "x.service"])\n')),
    # FLOOR judges systemctl words unexpanded, as main df4f54ef does, so a --runtime arriving through a variable
    # (formerly `mode=--runtime; systemctl enable "$mode" x` from r1s.11) is reported conservatively (regalia-kms-wrsh)
    ("shell a literal systemctl --runtime (r1s.11)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        '\nsystemctl enable --runtime x.service\n')),
    # closed multi-line single quotes and terminated heredocs stay clean (r1s.7)
    ("shell closed multi-line single-quoted string passes (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\nx='line 1\nline 2'\n")),
    ("shell terminated <<EOF and <<-EOF heredocs pass (r1s.7)", lambda: mutate("deploy/baremetal/tpm-lockout.sh", None,
        "\ncat <<EOF\nhello\nEOF\ncat <<-TAB\n\thello\n\tTAB\n")),
    # a comment with an apostrophe or quote after a double-quoted $(...) whose inner double-quoted string holds an
    # apostrophe (the recovery-key.sh:332/:392 shape) must not count toward quote balance (r1s.7)
    ("shell comment with apostrophe after double-quoted command substitution passes (r1s.7)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nA="$(ask "the installer\'s prompt")"\n# wipes a keyslot\'s key material\necho ok  # single " in comment\n')),
    # valid multi-line double-quoted python3 -c with escaped quotes must not report (unparsed) (jm0l review 814, finding 4)
    ('shell python3 -c multi-line double-quoted with escaped quotes passes (jm0l)', lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\npython3 -c "x=\\"a\\"\ny=1"\n')),
    # clean-pass NO_OPS guards for each new shell construct (jm0l review 814, finding 6)
    ("shell case arm writing only to /tmp passes (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\ncase "$1" in\n    on) echo x > /tmp/safe ;;\n    *) cat /etc/regalia/node.json >/dev/null ;;\nesac\n')),
    ('shell heredoc body writing only to /tmp passes (jm0l)', lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nout="$(bash <<\'EOF\'\nx="line 1\nline 2"; tee /tmp/safe </dev/null; echo "done"\nEOF\n)"\n')),
    ("shell function writing only to /tmp passes (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nwrite_safe() {\n    echo x > "$1"\n}\nwrite_safe /tmp/safe\n')),
    ("shell array copy source and /tmp write pass (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\ntargets=(/etc/regalia/node.json /tmp/safe)\ncp "${targets[0]}" /tmp/out\necho x > "${targets[1]}"\n')),
    ("shell process substitution reading /etc and writing /tmp passes (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nwhile read -r line; do :; done < <(cat /etc/regalia/node.json; echo x > /tmp/safe)\n')),
    ("shell for-loop writing only to /tmp passes (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in /tmp/a /tmp/b; do\n    echo x > "$f"\ndone\n')),
    ("shell python3 -c reading /etc and writing /tmp passes (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\npython3 -c \'open("/etc/regalia/node.json").read(); open("/tmp/safe", "w").write("x")\'\n')),
    ("shell find without -delete on /etc passes (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nfind /etc/regalia -name node.json -print\n')),
    # valid multi-line array literal must not report (unparsed) (jm0l review 814, nit 1)
    ("shell multi-line array literal passes (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\na=(\n  /tmp/safe\n  /tmp/other\n)\n')),
    # word expansion product of 36 choices (under 128-choice cap) with non-etc prefix passes cleanly (jm0l)
    ("shell mv word expansion product of 36 choices under 128-choice cap passes (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nfor x in /tmp/x1 /tmp/x2 /tmp/x3 /tmp/x4 /tmp/x5 /tmp/x6; do\n'
        '  for f in a b c d e f; do\n'
        '    mv "$x/$f" "/tmp/out/$f"\n'
        '  done\n'
        'done\n')),
    # two separate for-f loops each under the cap (union over it) writing only /tmp pass via loop scoping (jm0l)
    ("shell two separate for-f loops under cap writing /tmp pass (jm0l)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nfor f in ' + ' '.join('/tmp/a%03d' % i for i in range(1, 81)) + '; do\n'
        '  echo x > "$f"\n'
        'done\n'
        'for f in ' + ' '.join('/tmp/b%03d' % i for i in range(1, 81)) + '; do\n'
        '  echo x > "$f"\n'
        'done\n')),
    # |& pipeline with no /etc write stays clean (regalia-kms-wrsh)
    ("shell |& pipeline writing only to /tmp passes (wrsh)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\ncmd |& tee /tmp/log\n')),
    # background list writing only to /tmp stays clean (regalia-kms-wrsh)
    ("shell background list writing only to /tmp passes (wrsh)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/tmp/a && echo x > "$D" &\n{ D=/tmp/b; echo x > "$D"; } &\n{ for f in /tmp/c; do echo x > "$f"; done; } &\n')),
    # command substitutions writing only to /tmp or mktemp stay clean (regalia-kms-wrsh.1)
    ('shell assignment from $(mktemp) writing to its path passes (wrsh.1)', lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nX="$(mktemp)"; echo x > "$X"\n')),
    ('shell cp with $(...) and backtick sources to /tmp passes (wrsh.1)', lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\ncp "$(cat /tmp/src)" /tmp/dst\ncp "`cat /tmp/src`" /tmp/dst\n')),
    # temporary bindings before bash -c writing only to /tmp stay clean (regalia-kms-wrsh.4)
    ("shell temporary bindings before bash -c writing only to /tmp pass (wrsh.4)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nD=/tmp/old\nD=/tmp/new E=$D bash -c \'echo x > "$E"\'\n'
        'A=(/tmp/safe)\nA=/tmp/other bash -c \'echo x > "${A[0]}"\'\n'
        'B=(/tmp/safe)\nB=/etc/regalia/node.json bash -c \'echo x > /tmp/ok\'\necho x > "${B[0]}"\n')),
    # capped systemctl fallback still honors a real --runtime flag after a --root value (regalia-kms-wrsh.7)
    ("shell systemctl capped argv with real --runtime after --root value passes (wrsh.7)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\na=(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17)\n'
        'b=(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17)\n'
        'CMD=enable\n'
        'systemctl --root / --runtime --root=/ "$CMD" x.service "${a[@]}" "${b[@]}"\n')),
    # POSIXLY_CORRECT=1 with only /tmp operands: the option after the operands and the word after it count as
    # operands too, but neither is under /etc (wrsh.5)
    ("shell install -d with POSIXLY_CORRECT and an option after the operands, only /tmp, passes (wrsh.5)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nPOSIXLY_CORRECT=1 install -d /tmp/review --suf /tmp/other.d\n')),
    # IFS as a temporary binding only (IFS= in front of a command) is not an assigned IFS, and the for-list writes
    # only /tmp (wrsh.5)
    ("shell IFS as a temporary binding only and a for-list writing only /tmp passes (wrsh.5)", lambda: mutate(
        "deploy/baremetal/tpm-lockout.sh", None,
        '\nwhile IFS= read -r line; do echo "$line"; done\nfor f in $FILES; do echo x > "/tmp/$f"; done\n')),
]


class EtcWrites(unittest.TestCase):
    def test_nothing_writes_a_per_host_etc_path_by_its_etc_name(self):
        found = etc_writes.scan()
        self.assertEqual(found, [], "\n" + "\n".join(etc_writes.describe(f) for f in found))

    def test_shipped_build_rootfs_scans_clean(self):
        rel = "deploy/baremetal/image/build-rootfs.sh"
        found = etc_writes.scan(overrides={rel: text(rel)})
        self.assertEqual([f for f in found if f.path == "(unparsed)"], [],
                         "\n" + "\n".join(etc_writes.describe(f) for f in found))
        self.assertEqual(found, [], "\n" + "\n".join(etc_writes.describe(f) for f in found))

    def test_build_rootfs_632_shape_fixture_scans_clean(self):
        script = (
            'W=/tmp/work\n'
            'OUT=""\n'
            'case "$1" in --out) OUT=/tmp/out ;; esac\n'
            + ''.join(
                'for f in ' + ' '.join('g%d_f%02d' % (g, i) for i in range(1, 11)) + '; do :; done\n'
                for g in range(1, 8)
            )
            + 'for f in rootfs.tar rootfs-listing.txt usr.erofs usr.verity rootfs-build.json; do\n'
            '  mv "$W/stage/$f" "$OUT/$f"\n'
            'done\n'
        )
        found = etc_writes.scan_shell(script, "build-rootfs-632-fixture.sh")
        self.assertEqual([f for f in found if f.path == "(unparsed)"], [],
                         "\n" + "\n".join(etc_writes.describe(f) for f in found))
        self.assertEqual(found, [], "\n" + "\n".join(etc_writes.describe(f) for f in found))

    def test_the_scan_reads_every_kind_of_file(self):
        """A scan that read nothing would pass: it must see the deploy package, the scripts, the units and tmpfiles."""
        kinds = {}
        for rel, kind in etc_writes.deploy_files().items():
            kinds.setdefault(kind, []).append(rel)
        self.assertGreater(len(kinds.get("python", [])), 50)
        for rel in ("deploy/seal-hsm-pin.sh", "deploy/baremetal/image/build-rootfs.sh", "deploy/baremetal/initrd/wg-boot",
                    "deploy/baremetal/generators/regalia-kms-credentials"):
            self.assertIn(rel, kinds.get("shell", []))
        for rel in ("deploy/systemd/regalia-kms.service", "deploy/baremetal/units/regalia-sync.service",
                    "deploy/baremetal/units/chrony.service.d/regalia.conf", "deploy/baremetal/units/regalia-etc-factory.service",
                    "deploy/baremetal/initrd/regalia-unlock.service"):
            self.assertIn(rel, kinds.get("unit", []))
        self.assertIn("deploy/baremetal/units/00-regalia-etc.tmpfiles.conf", kinds.get("tmpfiles", []))

    def test_each_mutant_is_refused_by_name(self):
        for name, overrides, path, where in MUTANTS:
            with self.subTest(mutant=name):
                found = etc_writes.scan(overrides=overrides())
                self.assertTrue(found, "the mutant %r passed the scan" % name)
                named = [f for f in found if f.path == path and f.file == where]
                self.assertTrue(named, "the mutant %r was refused, but not by %s in %s: %s" % (
                    name, path, where, [etc_writes.describe(f) for f in found]))
                self.assertIn(path, etc_writes.describe(named[0]))
                self.assertIn("%s:%d" % (where, named[0].line), etc_writes.describe(named[0]))

    def test_each_no_op_passes(self):
        for name, overrides in NO_OPS:
            with self.subTest(no_op=name):
                found = etc_writes.scan(overrides=overrides())
                self.assertEqual(found, [], "the no-op %r was refused: %s" % (name, [etc_writes.describe(f) for f in found]))

    def test_main_s_writers_are_each_found(self):
        """The scan against the writers as they were before this change (origin/main e9df7fa1, the /etc names):
        every one is found. Inlined, so the test needs no git."""
        before = {
            "deploy/baremetal/enrol.py": [('_install(journal, "config", stored(CHRONY_CONF)', '_install(journal, "config", CHRONY_CONF'),
                                          ('_install(journal, "config", stored(NODE_JSON)', '_install(journal, "config", NODE_JSON'),
                                          ('wg_key(journal, "wg_service", stored(wg_service_key), run)', 'wg_key(journal, "wg_service", wg_service_key, run)')],
            "deploy/baremetal/rejoin.py": [("host.write(etcdconf.STORED_CONFIG, text)", "host.write(etcdconf.CONFIG_PATH, text)")],
            "deploy/baremetal/authtime.py": [("def install_chrony_conf(names, path=STORED_CHRONY_CONF):", "def install_chrony_conf(names, path=CHRONY_CONF):")],
            "deploy/seal-hsm-pin.sh": [("${REGALIA_CREDSTORE:-/var/lib/regalia-etc/credstore.encrypted}", "${REGALIA_CREDSTORE:-/etc/credstore.encrypted}")],
        }
        overrides = {}
        for rel, edits in before.items():
            source = text(rel)
            for old, new in edits:
                self.assertEqual(source.count(old), 1, old)
                source = source.replace(old, new)
            overrides[rel] = source
        found = {(f.file, f.path) for f in etc_writes.scan(overrides=overrides)}
        for expected in [("deploy/baremetal/enrol.py", "/etc/regalia/node.json"), ("deploy/baremetal/enrol.py", "/etc/chrony/regalia.conf"),
                         ("deploy/baremetal/enrol.py", "/etc/regalia/wg-service.key"), ("deploy/baremetal/rejoin.py", "/etc/regalia/etcd.conf.yml"),
                         ("deploy/baremetal/authtime.py", "/etc/chrony/regalia.conf"), ("deploy/seal-hsm-pin.sh", "/etc/credstore.encrypted"),
                         ("deploy/seal-hsm-pin.sh", "/etc/credstore.encrypted/.seal-XXXXXX")]:
            self.assertIn(expected, found)

    def test_redir_strip_double_quote_cannot_backtrack(self):
        # CodeQL py/redos: inside _REDIR_STRIP's double-quoted alternative, `\\.`
        # and the plain-character class must be disjoint on `\` so an unterminated
        # quote like `<"\!\!...` cannot backtrack exponentially. Check structurally
        # on the compiled pattern (no timing, no hang) and verify an unclosed
        # escaped quote does not match by falling back to the plain-char branch.
        pattern = etc_writes._REDIR_STRIP.pattern
        classes = re.findall(r"\(\?:\\\\\.\|\[\^([^\]]+)\]\)", pattern)
        self.assertTrue(classes, "expected a double-quoted escape loop in _REDIR_STRIP")
        for negated in classes:
            self.assertIn(r"\\", negated, "plain-char class %r must exclude backslash" % negated)
        self.assertIsNone(etc_writes._REDIR_STRIP.search('<"\\"'))
        match = etc_writes._REDIR_STRIP.search('> "a\\"b" /tmp/c')
        self.assertIsNotNone(match)
        self.assertEqual(match.group(0), '> "a\\"b"')

    def test_unparsed_findings_name_their_reason(self):
        cases = [
            ('echo "never closes\n', "unclosed double quote"),
            ("echo 'never closes\n", "unclosed single quote"),
            ("x=$(echo never closes\n", "unclosed command substitution"),
            ("x=`echo never closes\n", "unclosed backtick"),
            ("cat <<EOF\nhello\n", "unterminated here-document"),
            ("cat <<-EOF\n\thello\n", "unterminated here-document"),
            ("a=(foo rm -f /etc/regalia/node.json\n", "unclosed array assignment"),
        ]
        for snippet, expected_reason in cases:
            with self.subTest(reason=expected_reason, snippet=snippet):
                found = etc_writes.scan_shell(snippet, "test.sh")
                unparsed = [f for f in found if f.path == "(unparsed)" and f.entry == "(unparsed)"]
                self.assertTrue(unparsed, "expected (unparsed) finding for %r, got %r" % (snippet, found))
                self.assertTrue(any(expected_reason in f.how for f in unparsed),
                                "expected reason %r in %r" % (expected_reason, unparsed))

    def test_conditional_unset_never_removes_a_finding(self):
        cases = [
            ("scalar $x", "x=/etc/regalia/node.json\n", 'echo x > "$x"\n', "x"),
            ("array ${b[0]} via $x", "x=/etc/regalia/node.json\n", 'b=("$x")\necho x > "${b[0]}"\n', "x"),
            ("array ${b[0]}", "b=(/etc/regalia/node.json /tmp/s)\n", 'echo x > "${b[0]}"\n', "b"),
            ("array ${b[1]} via $x", "x=/tmp/a\n", 'b=("$x" /etc/regalia/node.json)\necho x > "${b[1]}"\n', "x"),
            ("array ${b[1]}", "b=(/tmp/a /etc/regalia/node.json)\n", 'echo x > "${b[1]}"\n', "b"),
            ("unindexed array ${a[7]} suffix", "x=/tmp/a\n", 'a=($x)\necho x > "${a[7]}/etc/regalia/node.json"\n', "x"),
            ("array scalar $b", "x=/etc/regalia/node.json\n", 'b=("$x")\necho x > "$b"\n', "x"),
            ("array ${b[@]}", "b=(/etc/regalia/node.json /tmp/s)\n", 'rm -f "${b[@]}"\n', "b"),
            ("for-loop over array", "b=(/tmp/s /etc/regalia/node.json)\n", 'for f in "${b[@]}"; do echo x > "$f"; done\n', "b"),
            ("cp destination", "d=/etc/regalia/node.json\n", 'cp /tmp/a "$d"\n', "d"),
            ("systemctl verb", "v=enable\n", 'systemctl "$v" x.service\n', "v"),
        ]
        for label, prefix, suffix, var in cases:
            with self.subTest(case=label):
                base = {(f.path, f.entry, f.how) for f in etc_writes.scan_shell(prefix + suffix, "test.sh")}
                self.assertTrue(base, "baseline %r produced no finding" % label)
                with_unset = {(f.path, f.entry, f.how) for f in etc_writes.scan_shell(
                    prefix + "if false; then unset %s; fi\n" % var + suffix, "test.sh")}
                self.assertTrue(base <= with_unset,
                                "conditional unset of %s dropped findings for %r: %r -> %r" % (var, label, base, with_unset))

    def test_python_syntax_error_fails_closed(self):
        with self.assertRaises(AssertionError):
            etc_writes.scan(overrides=mutate("deploy/baremetal/node.py", None, "\ndef _broken(:\n"))

    def test_systemctl_mixed_keep_drop_readings(self):
        snippet = 'CMD=enable\nsystemctl --root $A --runtime --root $B --runtime --root "$C" --root=/ "$CMD" x.service\n'
        found = etc_writes.scan_shell(snippet, "test.sh")
        self.assertTrue(
            any(f.path == etc_writes.SYSTEMD_ETC and f.how == "systemctl enable" for f in found),
            "expected mixed keep/drop systemctl finding, got %r" % (found,),
        )
        many_status = ["--root", None, "--runtime"] * 9 + ["--root", None, "--root=/", "status", "x.service"]
        self.assertIsNone(etc_writes.systemctl_writes(many_status))
        many_enable = ["--root", None, "--runtime"] * 9 + ["--root", None, "--root=/", "enable", "x.service"]
        self.assertEqual(etc_writes.systemctl_writes(many_enable), "(unparsed)")

    def test_for_loop_proc_subst_with_space_before_cmdsubst(self):
        for label, snippet in [
            ("space_inside_proc_subst", 'for f in <(printf x) $(printf %s /etc/regalia/node.json); do touch "$f"; done\n'),
            ("no_space_control", 'for f in <(:) $(printf %s /etc/regalia/node.json); do touch "$f"; done\n'),
        ]:
            with self.subTest(case=label):
                found = etc_writes.scan_shell(snippet, "test.sh")
                self.assertTrue(found, "expected finding for %s, got %r" % (label, found))

    def test_multiline_and_unclosed_proc_subst(self):
        cases = [
            ("multiline", 'for f in <(printf x\n) $(printf %s /etc/regalia/node.json); do touch "$f"; done\n', "unclosed process substitution"),
            ("nested", 'for f in <(cat <(printf x\n)\n) $(printf %s /etc/regalia/node.json); do touch "$f"; done\n', "unclosed process substitution"),
            ("quoted_parens", 'for f in <(printf \')\'\nprintf ")"\n) $(printf %s /etc/regalia/node.json); do touch "$f"; done\n', "unclosed process substitution"),
            ("comment_paren", 'for f in <(printf x # )\n) $(printf %s /etc/regalia/node.json); do touch "$f"; done\n', "unclosed process substitution"),
            ("unclosed_in", "echo hi <(printf x\n", "unclosed process substitution"),
            ("unclosed_out", "echo hi >(cat\n", "unclosed process substitution"),
        ]
        for label, snippet, expected_how in cases:
            with self.subTest(case=label):
                found = etc_writes.scan_shell(snippet, "test.sh")
                self.assertTrue(
                    any(f.path == "(unparsed)" and f.how == expected_how for f in found),
                    "expected (unparsed) %r for %s, got %r" % (expected_how, label, found),
                )

        for label, snippet in [
            ("double_quoted", 'echo "<(not a proc subst"\n'),
            ("single_quoted", "echo '<(not a proc subst'\n"),
            ("comment_only", "# <(not a proc subst\n"),
        ]:
            with self.subTest(case=label):
                found = etc_writes.scan_shell(snippet, "test.sh")
                self.assertFalse(
                    any("unclosed process substitution" in f.how for f in found),
                    "unexpected unclosed process substitution for %s: %r" % (label, found),
                )

    def test_proc_subst_sentinel_block_and_deploy_controls(self):
        # Sentinel's three BLOCK cases (each pinned to its exact fail-closed reason)
        unparsed_cases = [
            ("case_multiline", 'for f in <(\n case x in a) ;; esac\n) /etc/regalia/node.json; do touch "$f"; done\n', "unclosed process substitution"),
            ("case_singleline", "echo <(case x in a) echo ok;; esac)\n", "process substitution with case pattern"),
            ("ansi_c_quote", "echo <(printf $'\\')')\n", "process substitution with $'...' quoting"),
        ]
        for label, snippet, expected_how in unparsed_cases:
            with self.subTest(case=label):
                found = etc_writes.scan_shell(snippet, "test.sh")
                self.assertTrue(
                    any(f.path == "(unparsed)" and f.how == expected_how for f in found),
                    "expected (unparsed) %r for %s, got %r" % (expected_how, label, found),
                )

        # Already-caught regression control: nested quotes inside "$(...)" inside <(...)
        nested_q = 'for f in <(echo "$(echo ")")") $(printf %s /etc/regalia/node.json); do touch "$f"; done\n'
        with self.subTest(case="already_caught_nested_q"):
            self.assertTrue(etc_writes.scan_shell(nested_q, "test.sh"), "expected finding for nested quotes in proc subst")

        # Quoted / ANSI-C '<(' outside a real process substitution must NOT trigger false positive
        for label, snippet in [
            ("nested_quote_literal_lt", 'echo "$(echo "<(x")"\n'),
            ("ansi_c_literal_lt", "echo $'\\'<('\n"),
        ]:
            with self.subTest(case=label):
                found = etc_writes.scan_shell(snippet, "test.sh")
                self.assertFalse(
                    any("process substitution" in f.how for f in found),
                    "unexpected process substitution finding for %s: %r" % (label, found),
                )

        # Controls covering the real deploy/ process-substitution shapes (must stay clean)
        deploy_controls = [
            ("build_rootfs_180", 'mapfile -t PROVIDES < <(sed -n \'s/^PROVIDES //p\' <<< "$SPEC")\n'),
            ("build_rootfs_397", 'mapfile -t STAGING_UNITS < <(chroot "$ROOT" dpkg -L ${STAGING_PACKAGES//,/ } | sed -n \'s|^/usr/lib/systemd/system/\\([^/]*\\)$|\\1|p\' | sort -u)\n'),
            ("build_rootfs_404", 'while read -r u; do :; done < <(cd "$ROOT/etc/systemd/system" && find . -type l -printf \'%P\\n\' | sort)\n'),
            ("repo_git_67", 'while read -r u; do :; done < <(printf \'%s\\n\' "$path/.git" "$path"; d="$path"; while [ "$d" != / ]; do d="$(dirname "$d")"; printf \'%s\\n\' "$d"; done)\n'),
            ("recovery_key_289", 'cryptsetup luksAddKey --batch-mode --key-file <(printf \'%s\' "$1") "$DEV" <(printf \'%s\' "$2") </dev/null >/dev/null 2>&1\n'),
            ("seal_hsm_pin_435", 'while read -r u; do :; done < <(opensc-tool -l 2>/dev/null | grep -E \'^[0-9]+[[:space:]]+Yes[[:space:]]\' || true)\n'),
            ("fd3_cat", 'cmd --out "$SIGNED" 3< <(cat "$TEST_ROOT_PK8")\n'),
            ("fd3_gpg", 'cmd --credentials-fd 3 3< <(gpg --decrypt creds.json.gpg)\n'),
        ]
        for label, snippet in deploy_controls:
            with self.subTest(case=label):
                found = etc_writes.scan_shell(snippet, "test.sh")
                self.assertFalse(
                    any("process substitution" in f.how for f in found),
                    "deploy control %s triggered false positive: %r" % (label, found),
                )

    def test_proc_subst_inside_cmdsubst_and_backticks(self):
        # Each case is pinned to its exact fail-closed reason (all 5 fail on 834bf84a)
        unparsed_cases = [
            ("sentinel_dq_multiline_comment", 'x="$(for f in <(\n printf x # )\n) $(printf %s /etc/regalia/node.json); do touch "$f"; done)"\n', "multi-line process substitution"),
            ("backtick_comment_inline", "echo `printf x # comment`\n", "command substitution with comment"),
            ("singleline_cmdsubst_case", "echo $(echo <(case x in a) echo ok;; esac))\n", "process substitution with case pattern"),
            ("backtick_case", "echo `echo <(case x in a) echo ok;; esac)`\n", "process substitution with case pattern"),
            ("two_level_nested", 'x="$(echo "$(echo <(case x in a) ;; esac))")"\n', "process substitution with case pattern"),
        ]
        for label, snippet, expected_how in unparsed_cases:
            with self.subTest(case=label):
                found = etc_writes.scan_shell(snippet, "test.sh")
                self.assertTrue(
                    any(f.path == "(unparsed)" and f.how == expected_how for f in found),
                    "expected (unparsed) %r for %s, got %r" % (expected_how, label, found),
                )

        # Already-caught control: unquoted comment is blanked by _extract_heredocs so _unclosed_substitutions catches it
        with self.subTest(case="already_caught_unquoted_cmdsubst_comment"):
            found = etc_writes.scan_shell("echo $(printf x # )\n)\n", "test.sh")
            self.assertTrue(
                any(f.path == "(unparsed)" and f.how == "unclosed command substitution" for f in found),
                "expected already-caught 'unclosed command substitution', got %r" % (found,),
            )

        # Harmless control: _extract_heredocs blanks '# )' inside "$(...)", leaving balanced printf x
        with self.subTest(case="dq_multiline_cmdsubst_comment_harmless"):
            found = etc_writes.scan_shell('x="$(printf x # )\n)"\n', "test.sh")
            self.assertEqual(found, [], "expected no findings for harmless dq_multiline_cmdsubst_comment, got %r" % (found,))

        clean_controls = [
            ("dq_literal_in_cmdsubst", 'echo "$(echo "<(literal")"\n'),
            ("sq_literal_in_cmdsubst", "echo $(echo '<(literal')\n"),
            ("hash_inside_quotes_in_cmdsubst", "echo $(printf ' # not a comment')\n"),
            ("param_len_in_cmdsubst", 'echo "$(echo "${#arr[@]}")"\n'),
        ]
        for label, snippet in clean_controls:
            with self.subTest(case=label):
                found = etc_writes.scan_shell(snippet, "test.sh")
                self.assertFalse(
                    any("process substitution" in f.how or "comment" in f.how for f in found),
                    "unexpected (unparsed) finding for %s: %r" % (label, found),
                )

    def test_cr5_capped_systemctl_unresolved_root(self):
        a_vals = " ".join("v%d" % i for i in range(20))
        b_vals = " ".join("w%d" % i for i in range(20))
        prefix = "a=(%s)\nb=(%s)\n" % (a_vals, b_vals)
        found = etc_writes.scan_shell(prefix + 'systemctl --root=/mnt "$X" enable x.service "${a[@]}" "${b[@]}"\n', "test.sh")
        self.assertTrue(found, "expected finding for capped systemctl with unresolved later word, got []")
        self.assertEqual(
            etc_writes.scan_shell(prefix + 'systemctl --root=/mnt "$X" status x.service "${a[@]}" "${b[@]}"\n', "test.sh"),
            [],
        )
        self.assertEqual(
            etc_writes.scan_shell(prefix + 'systemctl --root=/mnt --quiet enable x.service "${a[@]}" "${b[@]}"\n', "test.sh"),
            [],
        )
        # Array with an unresolved element must still count as possible --root
        self.assertTrue(
            etc_writes.scan_shell("a=(%s \"$U\")\nb=(%s)\nsystemctl --root=/mnt --quiet enable x.service \"${a[@]}\" \"${b[@]}\"\n" % (a_vals, b_vals), "test.sh"),
            "expected finding for capped systemctl with array containing unresolved element",
        )
        # Array containing --root=/ must still be reported
        self.assertTrue(
            etc_writes.scan_shell("a=(%s --root=/)\nb=(%s)\nsystemctl --root=/mnt --quiet enable x.service \"${a[@]}\" \"${b[@]}\"\n" % (a_vals, b_vals), "test.sh"),
            "expected finding for capped systemctl with array containing --root=/",
        )

    def test_cr5_inline_masked_child_script(self):
        found = etc_writes.scan_shell('bash -c "echo $(printf x); echo \\"\\$(touch /etc/regalia/node.json)\\""\n', "test.sh")
        self.assertTrue(found, "expected finding for escaped cmdsubst inside masked bash -c, got []")
        self.assertEqual(
            etc_writes.scan_shell('bash -c "echo $(printf x); echo \\"\\$(touch /tmp/safe)\\""\n', "test.sh"),
            [],
        )

    def test_cr5_temp_ifs_eval(self):
        found = etc_writes.scan_shell("p=/tmp/a:/etc/regalia/node.json; IFS=: eval 'for f in $p; do touch \"$f\"; done'\n", "test.sh")
        self.assertTrue(found, "expected finding for temporary IFS before eval, got []")
        self.assertEqual(
            etc_writes.scan_shell("p=/tmp/a:/etc/regalia/node.json; IFS=: eval 'for f in $p; do echo \"$f\"; done'\n", "test.sh"),
            [],
        )
        self.assertEqual(
            etc_writes.scan_shell("p=/tmp/a:/etc/regalia/node.json; IFS=: eval 'true'; for f in $p; do touch \"$f\"; done\n", "test.sh"),
            [],
        )

    def test_cr5_temp_scalar_array_index0(self):
        found = etc_writes.scan_shell("A=/etc/regalia/node.json bash -c 'touch \"${A[0]}\"'\n", "test.sh")
        self.assertTrue(found, "expected finding for temporary scalar read via ${A[0]}, got []")
        self.assertEqual(
            etc_writes.scan_shell("A=/tmp/safe bash -c 'touch \"${A[0]}\"'\n", "test.sh"),
            [],
        )
        self.assertEqual(
            etc_writes.scan_shell("A=/etc/regalia/node.json bash -c 'true'; touch \"${A[0]}\"\n", "test.sh"),
            [],
        )

    def test_jt67_custom_ifs_expanded_choices(self):
        # Custom IFS splitting unquoted array/variable can expose --root=/ after --root=/mnt
        found_arr = etc_writes.scan_shell('IFS=:\na=("foo:--root=/")\nsystemctl --root=/mnt enable x.service ${a[@]}\n', "test.sh")
        self.assertTrue(found_arr, "expected finding for unquoted array under custom IFS exposing --root=/, got []")
        # Unknown IFS must also fail closed
        found_unk = etc_writes.scan_shell('IFS="$U"\na=("foo:--root=/")\nsystemctl --root=/mnt enable x.service ${a[@]}\n', "test.sh")
        self.assertTrue(found_unk, "expected finding for unquoted array under unknown IFS, got []")
        # Custom IFS splitting out a writing verb as the first operand
        found_verb = etc_writes.scan_shell('IFS=:\nv="enable:x.service"\nsystemctl $v\n', "test.sh")
        self.assertTrue(found_verb, "expected finding when custom IFS splits out systemctl write verb, got []")
        # Harmless controls: quoted expansion does not word-split; read-only verb never writes; after -- ends options
        self.assertEqual(
            etc_writes.scan_shell('IFS=:\na=("foo:--root=/")\nsystemctl --root=/mnt enable x.service "${a[@]}"\n', "test.sh"),
            [],
        )
        self.assertEqual(
            etc_writes.scan_shell('IFS=:\na=("foo:--root=/")\nsystemctl --root=/mnt status x.service ${a[@]}\n', "test.sh"),
            [],
        )
        self.assertEqual(
            etc_writes.scan_shell('IFS=:\na=("foo:--root=/")\nsystemctl --root=/mnt enable x.service -- ${a[@]}\n', "test.sh"),
            [],
        )

    def test_jt67_scalar_overwrite_array_slot0(self):
        # Plain scalar assignment after array assignment overwrites slot 0 in bash
        found_etc = etc_writes.scan_shell('a=(/tmp/x)\na=/etc/regalia/node.json\ntouch "${a[0]}"\n', "test.sh")
        self.assertTrue(
            any(f.path == "/etc/regalia/node.json" for f in found_etc),
            "expected /etc/regalia/node.json after scalar overwrite of array slot 0, got %r" % (found_etc,),
        )
        found_root = etc_writes.scan_shell('a=(/tmp/x)\na="--root=/"\nsystemctl --root=/mnt enable x.service "${a[0]}"\n', "test.sh")
        self.assertTrue(found_root, "expected finding after scalar overwrite of array slot 0 with --root=/, got []")
        found_unk = etc_writes.scan_shell('a=(/tmp/x)\na="$U"\nsystemctl --root="${a[0]}" enable x.service\n', "test.sh")
        self.assertTrue(found_unk, "expected finding after scalar overwrite of array slot 0 with unknown $U, got []")
        # Higher elements remain intact
        found_slot1 = etc_writes.scan_shell('a=(/tmp/x /etc/regalia/node.json)\na=/tmp/safe\ntouch "${a[1]}"\n', "test.sh")
        self.assertTrue(
            any(f.path == "/etc/regalia/node.json" for f in found_slot1),
            "expected slot 1 to remain tracked after scalar overwrite of slot 0, got %r" % (found_slot1,),
        )
        # Harmless control: safe array overwritten with safe scalar
        self.assertEqual(
            etc_writes.scan_shell('a=(/tmp/x)\na=/tmp/y\ntouch "${a[0]}"\n', "test.sh"),
            [],
        )

    def test_no8b_ansic_quoting_in_substitution(self):
        # Direct boundary checks on _skip_substitution_checked for ANSI-C $'...' quoting
        closed_with_escaped_quote = "$(printf $'a\\')' ok)"
        self.assertEqual(
            etc_writes._skip_substitution_checked(closed_with_escaped_quote, 0),
            (len(closed_with_escaped_quote), True),
        )
        closed_with_escaped_backslash = "$(printf $'a\\\\')"
        self.assertEqual(
            etc_writes._skip_substitution_checked(closed_with_escaped_backslash, 0),
            (len(closed_with_escaped_backslash), True),
        )
        unclosed_escaped_quote = "$(printf $'a\\')"
        self.assertEqual(
            etc_writes._skip_substitution_checked(unclosed_escaped_quote, 0),
            (len(unclosed_escaped_quote), False),
        )
        unclosed_trailing_backslash = "$(printf $'abc\\"
        self.assertEqual(
            etc_writes._skip_substitution_checked(unclosed_trailing_backslash, 0),
            (len(unclosed_trailing_backslash), False),
        )

        # End-to-end: escaped \' + ) inside $'...' inside "$(...)" must not terminate $(...) early
        found_write = etc_writes.scan_shell('x="$(printf $\'a\\\')\'; touch /etc/regalia/node.json)"\n', "test.sh")
        self.assertTrue(
            any(f.path == "/etc/regalia/node.json" for f in found_write),
            "expected /etc/regalia/node.json finding after ANSI-C quote in cmdsubst, got %r" % (found_write,),
        )
        # Unclosed ANSI-C quote inside $(...) must fail closed as unclosed command substitution
        found_unclosed = etc_writes.scan_shell('x="$(printf $\'a\\\')"\n', "test.sh")
        self.assertTrue(
            any(f.path == "(unparsed)" and f.how == "unclosed command substitution" for f in found_unclosed),
            "expected (unparsed) unclosed command substitution, got %r" % (found_unclosed,),
        )
        # Under D-20261218-235, any unquoted $'...' in a command reports (unparsed) 'ANSI-C quoting not supported'
        found_harmless = etc_writes.scan_shell('x="$(printf $\'a\\\')\'; echo ok)"\n', "test.sh")
        self.assertTrue(
            any(f.path == "(unparsed)" and f.how == "ANSI-C quoting not supported" for f in found_harmless),
            "expected ANSI-C quoting not supported for unquoted $'...' in cmdsubst, got %r" % (found_harmless,),
        )

    def test_no8b_double_dollar_before_single_quote(self):
        # Unquoted $$ (PID) before '...' is a plain single-quoted string, not ANSI-C $'...'
        pid_plain = "$(echo $$'a\\')"
        self.assertEqual(
            etc_writes._skip_substitution_checked(pid_plain, 0),
            (len(pid_plain), True),
        )
        # Without consuming $$, 'a\' ') ' is misread as ANSI-C quote ending early at ')'
        pid_bypass = "$(echo $$'a\\' ')'; echo ok)"
        self.assertEqual(
            etc_writes._skip_substitution_checked(pid_bypass, 0),
            (len(pid_bypass), True),
        )
        # Triple $$$' IS $$ (PID) followed by ANSI-C $'...'
        triple_dollar = "$(echo $$$'a\\')' ok)"
        self.assertEqual(
            etc_writes._skip_substitution_checked(triple_dollar, 0),
            (len(triple_dollar), True),
        )
        # End-to-end: $$'a\' ')' inside "$(...)" must not hide a trailing /etc write
        found = etc_writes.scan_shell('x="$(echo $$\'a\\\' \')\'; touch /etc/regalia/node.json)"\n', "test.sh")
        self.assertTrue(
            any(f.path == "/etc/regalia/node.json" for f in found),
            "expected /etc/regalia/node.json after $$'...' in cmdsubst, got %r" % (found,),
        )
        # Harmless, but it holds the pair: refused too (D-20261218-281)
        self.assertEqual(self.not_refused(['x="$(echo $$\'a\\\' \')\'; echo ok)"\n']), [])

    def test_no8b_double_dollar_in_comment_and_proc_subst(self):
        # _has_unquoted_comment: $$'a\' closes at the second quote, so a trailing # comment is unquoted
        found_comment = etc_writes.scan_shell('echo `printf $$\'a\\\' # comment`\n', "test.sh")
        self.assertTrue(
            any(f.path == "(unparsed)" and f.how == "command substitution with comment" for f in found_comment),
            "expected (unparsed) 'command substitution with comment' after $$'...' in backticks, got %r" % (found_comment,),
        )
        self.assertFalse(etc_writes._has_unquoted_comment("echo $$$'a\\' # inside ansic'"))
        self.assertEqual(self.not_refused(['echo `printf $$\'a\\\' ok`\n']), [])

        # _unparsed_proc_subst: $$'a\' closes at the second quote, so a trailing <(case ...) is visible
        found_ps = etc_writes.scan_shell('echo $$\'a\\\' <(case x in a) echo ok;; esac)\n', "test.sh")
        self.assertTrue(
            any(f.path == "(unparsed)" and f.how == "process substitution with case pattern" for f in found_ps),
            "expected (unparsed) 'process substitution with case pattern' after $$'...', got %r" % (found_ps,),
        )
        self.assertEqual(self.not_refused(['echo $$\'a\\\' ok\n']), [])

    def test_cr834_ansic_quoted_spans_regression(self):
        # Thread PRRT_kwDOUcLtQM7GI4AH (regression vs e1ed73be): escaped ' in $'...' must not hide trailing write
        found = etc_writes.scan_shell('x="$(printf $\'a\\\'\'; touch /etc/regalia/node.json; echo \'\')"\n', "test.sh")
        self.assertTrue(
            any(f.path == "/etc/regalia/node.json" for f in found)
            and any(f.path == "(unparsed)" and f.how == "ANSI-C quoting not supported" for f in found),
            "expected /etc/regalia/node.json and ANSI-C quoting not supported, got %r" % (found,),
        )
        # Under D-20261218-235, even the echo-only $'...' form fails closed as (unparsed)
        found_echo = etc_writes.scan_shell('x="$(printf $\'a\\\'\'; echo safe; echo \'\')"\n', "test.sh")
        self.assertTrue(
            any(f.path == "(unparsed)" and f.how == "ANSI-C quoting not supported" for f in found_echo),
            "expected ANSI-C quoting not supported, got %r" % (found_echo,),
        )

    def test_cr834_nonws_ifs_empty_fields(self):
        # Thread PRRT_kwDOUcLtQM7GI4AK: consecutive ':' produces an empty field ("--root", "", "enable", "x.service")
        found = etc_writes.scan_shell('IFS=:\nv="--root::enable:x.service"\nsystemctl $v\n', "test.sh")
        self.assertTrue(found, "expected finding for IFS=: empty root field before enable, got []")
        # Clean counter-examples: read-only verb, quoted expansion
        self.assertEqual(
            etc_writes.scan_shell('IFS=:\nv="--root::status:x.service"\nsystemctl $v\n', "test.sh"),
            [],
        )
        self.assertEqual(
            etc_writes.scan_shell('IFS=:\nv="--root::enable:x.service"\nsystemctl "$v"\n', "test.sh"),
            [],
        )

    def test_cr834_unknown_ifs_hidden_verb(self):
        # Thread PRRT_kwDOUcLtQM7GI4AR: unknown IFS splitting out a writing verb must fail closed
        found = etc_writes.scan_shell('IFS="$U"\nv="enable:x.service"\nsystemctl $v\n', "test.sh")
        self.assertTrue(found, "expected finding for writing verb split by unknown IFS, got []")
        found_with_root = etc_writes.scan_shell('IFS="$U"\nv="--root=/:enable"\nsystemctl --root=/mnt $v x.service\n', "test.sh")
        self.assertTrue(found_with_root, "expected finding for --root=/ and verb split by unknown IFS, got []")
        # Clean counter-examples: no writing verb substring, --runtime, or quoted
        self.assertEqual(
            etc_writes.scan_shell('IFS="$U"\nv="status:x.service"\nsystemctl $v\n', "test.sh"),
            [],
        )
        self.assertEqual(
            etc_writes.scan_shell('IFS="$U"\nv="enable:x.service"\nsystemctl --runtime $v\n', "test.sh"),
            [],
        )
        self.assertEqual(
            etc_writes.scan_shell('IFS="$U"\nv="enable:x.service"\nsystemctl "$v"\n', "test.sh"),
            [],
        )

    def test_cr834_double_dollar_open_paren_in_dquotes(self):
        # Thread PRRT_kwDOUcLtQM7GI3_3: "$$(" is PID + literal '(', not "$("
        found = etc_writes.scan_shell('echo "$$(" ; echo x >/etc/systemd/system/x.service ; echo ")"\n', "test.sh")
        self.assertTrue(
            any(f.path == "/etc/systemd/system/x.service" or f.path == "/etc/systemd/system" for f in found),
            "expected finding after double-quoted $$(, got %r" % (found,),
        )
        # Triple $$$( IS PID + $(...)
        found_triple = etc_writes.scan_shell('echo "$$$(touch /etc/regalia/node.json)"\n', "test.sh")
        self.assertTrue(
            any(f.path == "/etc/regalia/node.json" for f in found_triple),
            "expected finding inside double-quoted $$$(...), got %r" % (found_triple,),
        )
        # Clean counter-example
        self.assertEqual(
            etc_writes.scan_shell('echo "$$(" ; echo x >/tmp/safe ; echo ")"\n', "test.sh"),
            [],
        )

    def test_d219_inline_script_ansic(self):
        # D-20261218-219 / D-20261218-235: unquoted $'...' in inline scripts fails closed as ANSI-C quoting not supported
        for cmd in (
            'x="$(bash -c $\'echo \\\'a\\\'; touch /etc/regalia/node.json\')"\n',
            'bash -c $\'echo \\\'a\\\'; touch /etc/regalia/node.json\'\n',
            'eval $\'echo \\\'a\\\'; touch /etc/regalia/node.json\'\n',
            'bash -c $\'\\x74ouch /etc/regalia/node.json\'\n',
            'bash -c $\'\\164ouch\'\n',
            'bash -c $\'\\u0074\'\n',
            'bash -c $\'\\cA\'\n',
            'eval $\'\\x41\'\n',
            'x="$(bash -c $\'echo \\\'a\\\'; echo ok\')"\n',
        ):
            found = etc_writes.scan_shell(cmd, "test.sh")
            self.assertTrue(
                any(f.path == "(unparsed)" and f.how == "ANSI-C quoting not supported" for f in found),
                "expected ANSI-C quoting not supported for %r, got %r" % (cmd, found),
            )

    def test_d219_inline_python_ansic(self):
        # D-20261218-219 / D-20261218-235: unquoted $'...' in python3 -c fails closed
        for cmd in (
            'python3 -c $\'open(\\\'/etc/regalia/node.json\\\', \\\'w\\\').close()\'\n',
            'python3 -c $\'\\x70rint(1)\'\n',
            'python3 -c $\'print(\\\'ok\\\')\'\n',
        ):
            found = etc_writes.scan_shell(cmd, "test.sh")
            self.assertTrue(
                any(f.path == "(unparsed)" and f.how == "ANSI-C quoting not supported" for f in found),
                "expected ANSI-C quoting not supported for %r, got %r" % (cmd, found),
            )

    def test_d230_ansi_c_concat_and_u_inline(self):
        # D-20261218-230 / D-20261218-235: leading, middle, trailing concat across bash/eval/python/u_inline
        for cmd in (
            'bash -c \'\'$\'touch /etc/regalia/node.json\'\n',
            'eval \'\'$\'touch /etc/regalia/node.json\'\n',
            'bash -c \'echo ok\'$\'\\n\'\'touch /etc/regalia/node.json\'\n',
            'eval \'echo ok\'$\'\\n\'\'touch /etc/regalia/node.json\'\n',
            'bash -c $\'echo ok;\'\';touch /etc/regalia/node.json\'\n',
            'eval $\'echo ok;\'\';touch /etc/regalia/node.json\'\n',
            'f() bash -c \'\'$\'touch /etc/regalia/node.json\'\n',
            'python3 -c \'\'$\'open(\\\'/etc/regalia/node.json\\\', \\\'w\\\').close()\'\n',
            'python3 -c \'x=1\'$\'\\n\'\'open(\\\'/etc/regalia/node.json\\\', \\\'w\\\').close()\'\n',
            'python3 -c $\'x=1;\'\';open(\\\'/etc/regalia/node.json\\\', \\\'w\\\').close()\'\n',
        ):
            found = etc_writes.scan_shell(cmd, "test.sh")
            self.assertTrue(
                any(f.path == "(unparsed)" and f.how == "ANSI-C quoting not supported" for f in found),
                "expected ANSI-C quoting not supported for %r, got %r" % (cmd, found),
            )
        # Harmless pairs, inside quotes or after $$, are refused too (D-20261218-281)
        self.assertEqual(self.not_refused(['echo "hello $\'world\'"\n']), [])
        self.assertEqual(self.not_refused(['bash -c \'echo $\'\n']), [])
        self.assertEqual(self.not_refused(['bash -c $$\'echo ok\'\n']), [])

    def test_d230_ansi_c_path_and_command_name(self):
        # D-20261218-230 / D-20261218-235: paths, redirections, command names, and Sentinel's $'bash' BLOCK
        for cmd in (
            'x="$(touch $\'/etc/regalia/a\\\'b\')"\n',
            'x="$($\'bash\' -c $\'touch /etc/regalia/node.json #\\\'\')"\n',
            'touch \'\'$\'/etc/regalia/node.json\'\n',
            'touch $\'/etc/regalia/\\x6eode.json\'\n',
            'echo x > $\'/etc/regalia/node.json\'\n',
            '$\'touch\' /etc/regalia/node.json\n',
            '\'\'$\'touch\' /etc/regalia/node.json\n',
            'f() \'\'$\'touch\' /etc/regalia/node.json\n',
            'D=$\'/etc/regalia/node.json\'\n',
        ):
            found = etc_writes.scan_shell(cmd, "test.sh")
            self.assertTrue(
                any(f.path == "(unparsed)" and f.how == "ANSI-C quoting not supported" for f in found),
                "expected ANSI-C quoting not supported for %r, got %r" % (cmd, found),
            )
        # Harmless pairs are refused too: only deploy/'s six listed lines pass, in their own files (D-20261218-281)
        self.assertEqual(self.not_refused(['IFS=$\'\\t\'\n']), [])
        self.assertEqual(self.not_refused(['while IFS=$\'\\t\' read -r p y m u g s n l; do echo "$p"; done\n']), [])
        self.assertEqual(self.not_refused(['while IFS=$\'\\t\' read -r s kind; do echo "$s"; done\n']), [])
        self.assertEqual(self.not_refused(['touch "/tmp/$\'safe\'"\n']), [])

    ANSI_C_REFUSED = ("(unparsed)", "ANSI-C quoting not supported")

    def not_refused(self, commands, name="test.sh"):
        """The commands whose scan does NOT report the unsupported ANSI-C quoting."""
        return [cmd for cmd in commands
                if self.ANSI_C_REFUSED not in {(f.path, f.how) for f in etc_writes.scan_shell(cmd, name)}]

    def test_ansi_c_in_a_case_word_or_pattern_is_reported(self):
        # The case word and the arm pattern are cut off before their command is judged: an escaped ' in their $'...'
        # moved the cut, so the arm's write was never judged.
        self.assertEqual(self.not_refused([
            "case x in $'\\')' ) touch /etc/regalia/node.json;; esac\n",
            "case $'\\' in b' in x) touch /etc/regalia/node.json;; esac\n",
            "case x in a) echo ok;; $'\\')' ) touch /etc/regalia/node.json;; esac\n",
            "case x in\n$'\\')' ) touch /etc/regalia/node.json;;\nesac\n",
            "case x in a|$'\\')' ) touch /etc/regalia/node.json;; esac\n",
            "case x in $'a') echo ok;; esac\n",
            "x=\"$(case x in $'\\')' ) touch /etc/regalia/node.json;; esac)\"\n",
            "bash -c \"case x in $'\\\\')' ) touch /etc/regalia/node.json;; esac\"\n",
        ]), [])

    def test_ansi_c_in_a_double_quoted_default_is_reported(self):
        # bash decodes $'...' inside a ${...} even when the ${...} is double-quoted
        self.assertEqual(self.not_refused([
            "touch \"${x:-$'/etc/regalia/node.json'}\"\n",
            "touch \"${x:-$'\\x2fetc/regalia/node.json'}\"\n",
            "echo x > \"${x:=$'/etc/regalia/node.json'}\"\n",
            "touch \"${x:-${y:-$'/etc/regalia/node.json'}}\"\n",
            "touch \"${x%$'\\n'}\"\n",
        ]), [])

    def test_ansi_c_where_a_helper_cuts_the_text_is_reported(self):
        # One input per remaining helper that pairs quotes without knowing $'...': none may lose the report.
        self.assertEqual(self.not_refused([
            "f() { echo $'\\'}'; touch \"$1\"; }\nf /etc/regalia/node.json\n",           # _brace_delta
            "a=($'\\')' /etc/regalia/node.json); touch \"${a[1]}\"\n",                   # _skip_array_paren_checked
            "a=($'\\')'\n/etc/regalia/node.json)\ntouch \"${a[1]}\"\n",                  # _has_open_array_assign
            "X=$'\\' y' a=(/etc/regalia/node.json); touch \"${a[0]}\"\n",                # _next_word_end
        ]), [])

    def test_harmless_text_with_the_pair_is_refused_too(self):
        # No $'...' in any of these, but telling so takes a full reading of the shell's quotes and comments, and each
        # attempt at one missed a write: the pair is refused wherever it stands (D-20261218-281).
        self.assertEqual(self.not_refused([
            "grep -E '^a$' /tmp/f\n",
            "x='$'\n",
            "echo \"a$'b'\"\n",
            "echo \\$'a'\n",
            "echo $$'a'\n",
            "case x in 'a$') echo ok;; esac\n",
            "case \"a$\" in 'a$'|\"b$\") echo ok;; esac\n",
            "a=('a$' \"b$\")\n",
            "f() { echo 'a$'; }\nf\n",
            "echo \"${x}$'y'\"\n",
            "echo \"${x%'$'}\"\n",
            "IFS=$'\\t' A=b read -r x\n",
            "case x in a) IFS=$'\\t' read -r x;; esac\n",
            "IFS=$'\\t' touch /tmp/x\n",
            "echo IFS=$'\\t'\n",
            "IFS=$'\\t'x\n",
            "IFS=$'\\n'\n",
            "XIFS=$'\\t'\n",
        ]), [])
        for cmd in ("echo \"a$\"'b'\n", "echo \"${x:-'a'}\"\n"):      # no pair in these
            self.assertEqual(etc_writes.scan_shell(cmd, "test.sh"), [], cmd)

    def test_ansi_c_pair_split_by_an_escaped_newline_is_refused(self):
        self.assertEqual(self.not_refused([
            "touch $\\\n'/etc/regalia/node.json'\n",
            "touch $\\\n\\\n'/etc/regalia/node.json'\n",
            "bash -c \"touch $\\\n'/etc/regalia/node.json'\"\n",
            "sh <<-'EOF'\n\ttouch $\\\n\t'/etc/regalia/node.json'\n\tEOF\n",      # joined once <<- drops the tab
        ]), [])

    def test_only_the_listed_lines_may_hold_the_pair(self):
        listed = [(rel, line) for rel, kind in etc_writes.deploy_files().items() if kind == "shell"
                  for line in (ROOT / rel).read_text().split("\n") if "$'" in line]
        self.assertEqual(len(listed), 6, listed)
        for rel, line in listed:
            # as it is, in its own file, at every level it is scanned
            for text in (line + "\n", "true\n" + line + "\ntrue\n", "sh <<'EOF'\n" + line + "\nEOF\n"):
                self.assertEqual(self.not_refused([text], rel), [text])
            # in another file, changed by one character, or joined to another line
            self.assertEqual(self.not_refused([line + "\n"]), [])
            self.assertEqual(self.not_refused([line + "\n"], "deploy/baremetal/other.sh"), [])
            self.assertEqual(self.not_refused([
                line + " \n", " " + line + "\n", line[1:] + "\n", line[:5] + line[6:] + "\n", line.replace("$'", "$' ", 1) + "\n",
                "true \\\n" + line + "\n", line + "\\\ntrue\n"], rel), [])

    def test_ansi_c_after_a_hash_inside_a_word_is_reported(self):
        # A '#' after an ESCAPED separator is inside a word, so the quote after it spans the newline. Read as a comment,
        # it left an apostrophe that paired with the one in $'...' and hid the arm's write.
        arm = "case x in $'\\')' ) touch /etc/regalia/node.json;; esac\n"
        self.assertEqual(self.not_refused([
            "echo \\ #'a\nb'; " + arm,
            "echo \\;#'a\nb'; " + arm,
            "echo \\(#'a\nb'; " + arm,
        ]), [])

    def test_hash_and_word_start_controls(self):
        arm = "case x in $'\\')' ) touch /etc/regalia/node.json;; esac\n"
        self.assertEqual(self.not_refused([
            "echo $(true)#'a\nb'; " + arm,
            "echo \"$(a=(1)#'a\nb'; " + arm.rstrip("\n") + ")\"\n",
            "(true) # it's\n" + arm,
            "echo \"$(echo a; (echo b); case x in a) echo c;; esac)\"; " + arm,
            "echo \"$( (case x in a) echo c;; esac) ; " + arm.rstrip("\n") + ")\"\n",
            "echo a#'b$'\n",                                     # harmless, refused too
            "echo ok # it's 'a$'\n",
            "echo \"$( (case x in a) echo 'c$';; esac) )\"\n",
        ]), [])
        for cmd in (
            "echo \\ #'a\nb'; echo ok\n",
            "bash -c \"echo ok # don't\"\n",
        ):
            self.assertEqual(etc_writes.scan_shell(cmd, "test.sh"), [], cmd)

    def test_ansi_c_reader_knows_where_words_and_commands_start(self):
        self.assertEqual(self.not_refused([
            "A=b\\ IFS=$'\\t' read -r x\n",                           # one word: not a binding of IFS
            "echo \"$(echo case)\"; echo $'a' \"x\"\n",              # case as an argument opens no case ... esac
            "echo \"$(case=1; echo b)\"; echo $'a' \"x\"\n",         # nor does a variable of that name
        ]), [])

    def test_ansi_c_after_a_hash_in_doubt_is_reported(self):
        # Whether a '#' right after a ')' starts a comment depends on what the ')' ends. Read the wrong way, an
        # apostrophe there pairs with the one in $'...' and hides the arm's write.
        arm = "case x in $'\\')' ) touch /etc/regalia/node.json;; esac)\"\n"
        self.assertEqual(self.not_refused([
            "y=\"$( [[ zz =~ ^(x)#'a\nb' ]]; " + arm,              # a regex group is part of a word: no comment
            "y=\"$( !(true)#it's\necho 'x\ny'; " + arm,         # ! and a subshell: a comment
        ]), [])


if __name__ == "__main__":
    unittest.main()
