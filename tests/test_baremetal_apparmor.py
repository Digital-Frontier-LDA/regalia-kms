"""deploy/baremetal/apparmor/usr.sbin.regalia-kms: the profile the bare-metal unit asks for by name
(regalia-kms#61). It must parse, carry the name the unit asks for and the binary os_probe expects,
allow every path the daemon's documented configuration names, and allow nothing a KMS daemon has no
business doing: no execution, no capability, no socket but inet stream and a pathname unix stream.

What this cannot show is the profile confining a running daemon: that needs an AppArmor kernel, on the
DL360 (os_probe's kms_apparmor_enforced measures it there)."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from deploy.baremetal import etcdconf, lease, os_probe

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "deploy/baremetal/apparmor/usr.sbin.regalia-kms"
VARIABLES = {"@{multiarch}": "x86_64-linux-gnu", "@{PROC}": "/proc", "@{pid}": "4242", "@{sys}": "/sys"}
FILE_RULE = re.compile(r"(?P<audit>audit )?(?P<deny>deny )?(?P<owner>owner )?(?P<path>[/@]\S*) (?P<perms>[rwmklaix]+),")


def parser():
    return shutil.which("apparmor_parser") or shutil.which("apparmor_parser", path="/usr/sbin:/sbin")


def body():
    """The rules: the profile block without comments, one rule per item."""
    text = re.sub(r"(?m)#.*$", "", PROFILE.read_text())
    inside = re.search(r"profile regalia-kms \{(.*)\}\s*\Z", text, re.S)
    assert inside, "the profile block was not found"
    return [" ".join(line.split()) for line in inside.group(1).splitlines() if line.strip()]


def to_regex(glob):
    for name, value in VARIABLES.items():
        glob = glob.replace(name, value)
    assert "@{" not in glob, "a variable this test does not know: " + glob
    out, i = "", 0
    while i < len(glob):
        c = glob[i]
        if glob.startswith("**", i):
            out, i = out + ".*", i + 1
        elif c == "*":
            out += "[^/]*"
        elif c == "{":
            end = glob.index("}", i)
            out, i = out + "(?:" + "|".join(re.escape(a) for a in glob[i + 1:end].split(",")) + ")", end
        else:
            out += re.escape(c)
        i += 1
    return re.compile(out)


def file_rules():
    rules = []
    for line in body():
        found = FILE_RULE.fullmatch(line)
        if found:
            rules.append((bool(found["deny"]), to_regex(found["path"]), set(found["perms"]), line))
    return rules


def allowed(path, perms):
    """Whether every permission in `perms` is granted on `path` by an allow rule and none is denied."""
    rules = file_rules()
    if any(deny and rx.fullmatch(path) and have & set(perms) for deny, rx, have, _ in rules):
        return False
    granted = set()
    for deny, rx, have, _ in rules:
        if not deny and rx.fullmatch(path):
            granted |= have
    return set(perms) <= granted


class ImageBinding(unittest.TestCase):
    def test_the_images_kms_runs_confined_or_not_at_all(self):
        """#723 review: the image's regalia-kms.service (units/regalia-kms.service.d/apparmor.conf, installed under
        /usr/lib/systemd/system by build-rootfs.sh) fails closed: the profile by name with no "-" (not loaded: refused),
        AssertSecurity=apparmor (AppArmor off: systemd would skip the profile and run it unconfined), and Requires= +
        After=apparmor.service, which itself requires a successful /etc copy (test_baremetal_etc_inventory)."""
        import configparser
        c = configparser.ConfigParser(interpolation=None, strict=False)
        c.optionxform = str
        c.read(ROOT / "deploy/baremetal/units/regalia-kms.service.d/apparmor.conf", encoding="utf-8")
        self.assertEqual(c.get("Service", "AppArmorProfile", fallback=None), "regalia-kms")
        self.assertEqual(c.get("Unit", "Requires", fallback=None), "apparmor.service")
        self.assertEqual(c.get("Unit", "After", fallback=None), "apparmor.service")
        self.assertEqual(c.get("Unit", "AssertSecurity", fallback=None), "apparmor")
        self.assertFalse(c.has_option("Unit", "Wants"))
        self.assertEqual(re.findall(r"(?m)^profile .*$", PROFILE.read_text()), ["profile regalia-kms {"])
        script = (ROOT / "deploy/baremetal/image/build-rootfs.sh").read_text()
        self.assertIn("-type d -o -name '*.service'", script)       # the units/ directories and their *.conf drop-ins
        self.assertIn('"$ROOT/etc/apparmor.d/usr.sbin.regalia-kms"', script)


class Profile(unittest.TestCase):
    def test_it_has_the_name_the_unit_asks_for_and_no_attachment_path(self):
        drop_in = (ROOT / "deploy/baremetal/regalia-kms-hardening.conf.example").read_text()
        asked = re.search(r"(?m)^AppArmorProfile=(\S+)$", drop_in).group(1)
        self.assertEqual(asked, "regalia-kms")
        text = PROFILE.read_text()
        # `profile NAME {`: named, attached to no path, so an operator's own run of the binary is not confined
        self.assertEqual(re.findall(r"(?m)^profile .*$", text), ["profile %s {" % asked])
        self.assertNotRegex(text, r"flags=\([^)]*(complain|unconfined|kill)")

    def test_it_maps_the_binary_os_probe_and_the_unit_expect(self):
        binary = os_probe.ALLOWED_TOKEN_CLIENT_EXES[0]
        unit = (ROOT / "deploy/systemd/regalia-kms.service").read_text()
        self.assertEqual(re.search(r"(?m)^ExecStart=(\S+)", unit).group(1), binary)
        self.assertIn("%s mr," % binary, body())
        self.assertEqual(PROFILE.name, binary.strip("/").replace("/", "."))

    def test_every_path_in_the_documented_configuration_is_allowed_with_what_the_code_does_to_it(self):
        config = json.loads((ROOT / "config/daemon.example.json").read_text())
        journals = ("audit_journal_path", "policy_state_path", "fencing_state_path")
        checked = 0
        for setting, value in config.items():
            for path in (value.values() if isinstance(value, dict) else [value]):
                if not (isinstance(path, str) and path.startswith("/")):
                    continue
                checked += 1
                with self.subTest(setting=setting, path=path):
                    if setting in journals:
                        self.assertTrue(allowed(path, "rw"))
                        self.assertTrue(allowed(path + ".high-water", "rw"))
                        self.assertTrue(allowed(path + ".high-water.tmp", "rw"))
                        if setting == "policy_state_path":
                            store, key = path + ".results/", "0" * 64
                            self.assertTrue(allowed(store, "rw"))
                            for name in (key, key + ".tmp", key + ".created", key + ".created.tmp"):
                                self.assertTrue(allowed(store + name, "rw"))
                            self.assertFalse(allowed(store + "sub/" + key, "w"))
                            self.assertFalse(allowed(store + key, "x"))
                    elif setting == "pkcs11_module_path":
                        self.assertTrue(allowed(path, "mr"))
                    elif setting == "operational_state_endpoint":
                        self.assertTrue(allowed(path, "rw"))                  # a socket: connect(2) needs both
                    elif setting in ("operational_state_dir", "session_key_dir"):
                        name = {"operational_state_dir": "applied.json", "session_key_dir": "session-key.json"}[setting]
                        self.assertTrue(allowed(path + "/", "r"))             # a directory: the profile's rule ends in "/"
                        self.assertFalse(allowed(path + "/", "w"))
                        self.assertTrue(allowed("%s/%s" % (path, name), "rw"))
                        self.assertTrue(allowed("%s/.%s.12345" % (path, name), "rw"))
                    else:
                        self.assertTrue(allowed(path, "r"))
                        self.assertFalse(allowed(path, "w"))
        self.assertGreaterEqual(checked, 11)
        # regalia-kms-2kmi: the example an operator starts from has the operational state, as etcd's unit and the daemon's have
        # it, with the chain its admissions are judged against: one without the others serves nothing on a host
        self.assertEqual({key: config.get(key) for key in os_probe.OPERATIONAL_STATE}, os_probe.OPERATIONAL_STATE)
        self.assertEqual((config.get("membership_chain_path"), config.get("membership_chain_owner")),
                         (os_probe.MEMBERSHIP_CHAIN, os_probe.SYNC_USER))
        self.assertEqual("unix://" + config["operational_state_endpoint"], etcdconf.client_endpoint())
        self.assertEqual((config["operational_state_dir"] + "/applied.json", config["session_key_dir"] + "/session-key.json"),
                         (lease.APPLIED_PATH, lease.SESSION_KEY_PATH))
        self.assertTrue(allowed(config["policy_state_path"], "k"))   # the exclusive flock
        self.assertTrue(allowed("/etc/regalia-kms/config.json", "r"))
        self.assertTrue(allowed("/run/pcscd/pcscd.comm", "rw"))
        # the operational state (D32, #432): the socket, and the two files this daemon writes, by temp+rename
        self.assertTrue(allowed("/run/regalia-etcd/client.sock:0", "rw"))
        for written in ("/run/regalia-state/applied.json", "/run/regalia-state/.applied.json.12345",
                        "/run/regalia-kms/session-key.json", "/run/regalia-kms/.session-key.json.12345"):
            self.assertTrue(allowed(written, "rw"), written)
        for name in ("hsm-site-a.pin", "yubi-site-a.pin"):   # regalia-kms-credentials.conf.example
            self.assertTrue(allowed("/run/credentials/regalia-kms.service/" + name, "r"))

    def test_the_lease_service_user_can_be_resolved_and_nothing_more_of_the_user_database(self):
        # runtime_admission_owner is resolved by name at start (#191): without /etc/passwd an enforced
        # profile would stop every start with "not a user on this host"
        self.assertTrue(allowed("/etc/passwd", "r"))
        for path, perms in (("/etc/passwd", "w"), ("/etc/shadow", "r"), ("/etc/gshadow", "r")):
            with self.subTest(path=path, perms=perms):
                self.assertFalse(allowed(path, perms))

    def test_what_a_kms_daemon_has_no_business_touching_is_refused(self):
        for path, perms in (
                ("/dev/tpm0", "r"), ("/dev/tpmrm0", "rw"), ("/etc/credstore.encrypted/regalia-kms-hsm-site-a.pin", "r"),
                ("/etc/regalia-kms/config.json", "w"), ("/etc/regalia-kms/tls/server.key", "w"),
                ("/usr/sbin/regalia-kms", "w"), ("/usr/sbin/regalia-kms", "x"),
                ("/etc/shadow", "r"), ("/root/.ssh/authorized_keys", "r"), ("/home/operator/.bash_history", "r"),
                ("/var/lib/regalia-kms/audit.jsonl", "x"), ("/var/lib/regalia-kms/sub/audit.jsonl", "w"),
                ("/var/lib/regalia-kms/authorized_keys", "w"), ("/var/lib/other/audit.jsonl", "r"),
                ("/run/credentials/regalia-sops-kms.service/workload-key.pem", "r"),
                ("/run/credentials/regalia-kms.service/hsm-site-a.pin", "w"),
                ("/run/regalia-kms/site-lease.json", "w"), ("/run/pcscd/pcscd.pid", "r"),
                ("/run/regalia-etcd/member.db", "r"), ("/var/lib/regalia-etcd/member/snap/db", "r"),
                ("/run/regalia-state/other.json", "w"), ("/run/regalia-kms/other.json", "w"),
                ("/run/credentials/regalia-etcd.service/etcd-peer.key", "r"),
                ("/run/regalia/admission/admission.json", "w"), ("/run/regalia/boot-session", "w"),
                ("/run/regalia/admission/admission.json.requests", "r"), ("/run/regalia/admission/.admission-x", "w"),
                ("/run/regalia/admission.json", "r"), ("/run/regalia/authtime.json", "r"),
                ("/bin/sh", "x"), ("/usr/bin/pkcs11-tool", "x"), ("/tmp/x", "w"), ("/proc/1/environ", "r")):
            with self.subTest(path=path, perms=perms):
                self.assertFalse(allowed(path, perms))

    def test_nothing_is_executed_and_writes_stay_in_the_state_directory(self):
        for deny, rx, perms, line in file_rules():
            with self.subTest(rule=line):
                if deny:
                    continue
                self.assertFalse(perms & set("xil"), "an allow rule executes or links")
                if "w" in perms or "a" in perms:
                    # the journals, pcscd's socket, and D32's: etcd's client socket, what this daemon applied,
                    # its session key's public half (#432)
                    self.assertRegex(line, r"^(owner /var/lib/regalia-kms/\*\.jsonl|/run/pcscd/pcscd\.comm|/run/regalia-etcd/client\.sock:0 "
                                     r"|owner /run/regalia-state/\.?applied\.json|owner /run/regalia-kms/\.?session-key\.json)")
                self.assertNotRegex(line, r"^(owner )?/\*\* |^(owner )?/\*\*$| /\*\* ")

    def test_every_rule_is_of_a_kind_this_test_understands(self):
        """A rule this test cannot classify fails here, so a capability, a mount or a bare `network,` cannot
        arrive unnoticed."""
        other = [line for line in body() if not FILE_RULE.fullmatch(line)]
        self.assertEqual(sorted(other), sorted([
            "include <abstractions/base>",
            "unix (connect, send, receive) type=stream peer=(addr=none),",
            "network inet stream,",
            "network inet6 stream,",
        ]))
        self.assertEqual(re.findall(r"(?m)^(?:abi|include) .*$", PROFILE.read_text()), ["abi <abi/4.0>,", "include <tunables/global>"])

    def test_every_code_path_a_rule_cites_exists(self):
        cited = set(re.findall(r"\b((?:internal|cmd|deploy)/[A-Za-z0-9_./-]+\.(?:go|py|service|example))", PROFILE.read_text()))
        self.assertGreaterEqual(len(cited), 15)
        for path in sorted(cited):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file())
        # and every path setting of the daemon is accounted for in a comment
        settings = re.findall(r'json:"([a-z0-9_]+_paths?)"', (ROOT / "internal/config/config.go").read_text())
        self.assertGreaterEqual(len(settings), 14)
        for setting in settings:
            with self.subTest(setting=setting):
                self.assertIn(setting, PROFILE.read_text())


class LinkTargets(unittest.TestCase):
    """On the verity image /etc is made at boot and this host's own files are kept on /var
    (units/00-regalia-etc.tmpfiles.conf): /etc/regalia-kms is a link to /var/lib/regalia-etc/regalia-kms, and so on.
    AppArmor mediates the name a link resolves to (the chronyd local include grants the /var names its /etc names
    resolve to; this profile grants /etc/resolv.conf beside /var/lib/regalia-etc/resolv.conf), so a shipped profile
    that grants a linked /etc path must also grant the link's target the same way: the same permission letters,
    the same rule shape (a directory link, its directory and its contents). The reverse holds too: an allow on the
    target needs the same rule on the /etc name (target_only_allows), or the linked file is granted more than its
    /etc name says. A deny is held to the same rule in both directions (deny_mismatches)."""

    # the lines of the shipped files that are not file rules; any other line rules() cannot read fails the test
    NOT_FILE_RULES = frozenset((
        "abi <abi/4.0>,", "include <tunables/global>", "include <abstractions/base>", "profile regalia-kms {", "}",
        "unix (connect, send, receive) type=stream peer=(addr=none),", "network inet stream,", "network inet6 stream,"))
    # the linked /etc names chronyd reads; its /etc grants are in the distribution's profile, not in this repository
    CHRONYD_READS = {"/etc/chrony/regalia.conf": "/var/lib/regalia-etc/chrony/regalia.conf",
                     "/etc/resolv.conf": "/var/lib/regalia-etc/resolv.conf"}
    # the /etc rules a shipped file relies on that are outside this repository, by file: chronyd's two reads and
    # nothing else, so any other allow on a target in its include still fails. A file not named here has none.
    ETC_RULES_ELSEWHERE = {"local/usr.sbin.chronyd": frozenset(etc + " r," for etc in CHRONYD_READS)}

    TMPFILES = ROOT / "deploy/baremetal/units/00-regalia-etc.tmpfiles.conf"
    APPARMOR = ROOT / "deploy/baremetal/apparmor"

    def links(self, path=None):
        """Every `L <path> ... <target>` line of a tmpfiles file: the /etc name, the name it resolves to.
        Separators are runs of spaces or tabs and trailing whitespace is allowed; an L line the pattern
        does not read fails the test with the line rather than being dropped."""
        path = path or self.TMPFILES
        text = re.sub(r"(?m)^#.*$", "", path.read_text())
        pattern = re.compile(r"^L\+?[ \t]+(\S+)(?:[ \t]+\S+){4}[ \t]+(\S+)[ \t]*$")
        out = {}
        for raw in text.splitlines():
            if not raw.lstrip().startswith("L"):
                continue
            found = pattern.match(raw.lstrip())
            self.assertIsNotNone(found, "an L line this test cannot read: " + raw)
            out[found.group(1)] = found.group(2)
        return out

    def expanded(self, glob):
        """The rule path with the profile's variables substituted, as AppArmor sees it."""
        for name, value in VARIABLES.items():
            glob = glob.replace(name, value)
        assert "@{" not in glob, "a variable this test does not know: " + glob
        return glob

    def rules(self, path):
        """The file rules of a shipped profile or local include: (deny, path as regex, path as written, rule line).
        A quoted path is read as the same path without its quotes. A line that is neither a file rule this test
        reads nor one of NOT_FILE_RULES fails the test with the line rather than being dropped: a path with a
        space or an escape, a rule over two lines, another rule form, the old "#include" (not a comment)."""
        text = re.sub(r"(?m)#(?!include\b).*$", "", path.read_text())
        out = []
        for raw in text.splitlines():
            line = " ".join(raw.split())
            if not line or line in self.NOT_FILE_RULES:
                continue
            line = re.sub(r'"([/@][^"\s]*)"(?= )', r"\1", line, count=1)
            found = FILE_RULE.fullmatch(line)
            if found is None or re.search(r'["\\]', found["path"]):
                self.fail("%s: a line this test cannot read: %s" % (path.name, raw.strip()))
            out.append((bool(found["deny"]), to_regex(found["path"]), self.expanded(found["path"]), line))
        return out

    def covers(self, rx, path, link):
        """Whether the rule can reach the link or anything under it. A literal rule reaches it when it names the
        link or a name under it. A glob is judged by its literal part, the text before its first glob
        character, not by sample names (a glob's tail can match names no sample guesses, e.g.
        /etc/regalia-*/config.json): it may reach the link when that part leads to the link
        (/etc/regalia-, /etc/) or already lies under it. Conservative on purpose: a glob that may reach a
        linked path is rejected by the caller, so its target has to be granted by an explicit rule."""
        if path == link or path == link + "/" or path.startswith(link + "/"):
            return True
        glob = re.search(r"[*?\[{]", path)
        if glob is None:
            return False
        literal = path[:glob.start()]
        return link.startswith(literal) or literal.startswith(link + "/")

    def target_grants(self, rules, etc, target, rel):
        """Whether an allow rule of a profile reaches the linked path `etc`. For every such rule the
        profile must carry the same rule with the target instead of the /etc name (the name AppArmor
        checks); a rule that reaches the path without naming it literally is rejected, because its
        grant of the target cannot be checked rule against rule."""
        lines = {line for _, _, _, line in rules}
        reached = False
        for deny, rx, path, line in rules:
            if deny or not self.covers(rx, path, etc):
                continue
            reached = True
            if etc not in path:
                self.fail("%s reaches %s without naming it: the link's target %s must be granted by an "
                          "explicit rule this test can check (a glob source is not supported here)"
                          % (line, etc, target))
            expected = line.replace(etc, target, 1)
            with self.subTest(profile=rel, rule=line):
                self.assertNotEqual(expected, line)
                self.assertIn(expected, lines,
                              "%s grants %s, but not %s, the name AppArmor checks (the link's target)"
                              % (rel, line, expected))
        return reached

    def target_only_allows(self, rules, etc, target, elsewhere=frozenset()):
        """The allow rules on the link's target that lack the same rule, "owner" and letters included, on the /etc
        name: each grants the linked file more than its /etc name does. `elsewhere` holds the /etc rules known to be
        in a profile outside this repository (ETC_RULES_ELSEWHERE). An allow that reaches the target without naming
        it is reported too: it has no counterpart this test can check. target_grants checks the other direction."""
        lines = {line for _, _, _, line in rules} | elsewhere
        out = []
        for deny, rx, path, line in rules:
            if deny or not self.covers(rx, path, target):
                continue
            if target not in path:
                out.append("%s reaches %s without naming it: an explicit rule is needed" % (line, target))
            elif line.replace(target, etc, 1) not in lines:
                out.append("%s has no counterpart %s" % (line, line.replace(target, etc, 1)))
        return out

    def deny_mismatches(self, rules, etc, target):
        """The deny rules on the link or its target that lack the same rule, "audit" and letters included, on the
        other name. AppArmor checks the resolved name, and there a deny wins over every allow whatever their order.
        So a deny on the /etc name alone refuses nothing through the link (the target is looser than the profile
        says), and a deny on the target alone refuses what the /etc rules grant (the target is stricter). A deny
        that reaches either name without naming it is reported too: it has no counterpart this test can check."""
        lines = {line for _, _, _, line in rules}
        out = []
        for deny, rx, path, line in rules:
            if not deny:
                continue
            for here, there in ((etc, target), (target, etc)):
                if not self.covers(rx, path, here):
                    continue
                if here not in path:
                    out.append("%s reaches %s without naming it: an explicit rule is needed" % (line, here))
                elif line.replace(here, there, 1) not in lines:
                    out.append("%s has no counterpart %s" % (line, line.replace(here, there, 1)))
        return out

    def chronyd_missing(self, path):
        """The reads of a linked file's target that chronyd's local include does not grant."""
        lines = {line for _, _, _, line in self.rules(path)}
        return [target for target in self.CHRONYD_READS.values() if target + " r," not in lines]

    def test_a_granted_linked_etc_path_grants_the_target_the_same_way(self):
        links = self.links()
        # not vacuous: the links the image makes, and (below) the /etc grants the profiles carry
        for etc in ("/etc/regalia-kms", "/etc/chrony/regalia.conf", "/etc/resolv.conf"):
            self.assertIn(etc, links)
        self.assertGreaterEqual(len(links), 9)
        shipped = sorted((p for p in self.APPARMOR.rglob("*") if p.is_file()),
                         key=lambda p: p.relative_to(self.APPARMOR).as_posix())
        self.assertEqual([p.relative_to(self.APPARMOR).as_posix() for p in shipped],
                         ["local/usr.sbin.chronyd", "usr.sbin.regalia-kms"])
        granted = set()
        for profile in shipped:
            rel = profile.relative_to(self.APPARMOR).as_posix()
            rules = self.rules(profile)
            for etc, target in sorted(links.items()):
                if self.target_grants(rules, etc, target, rel):
                    granted.add(etc)
                with self.subTest(profile=rel, link=etc):
                    self.assertEqual(self.deny_mismatches(rules, etc, target), [])
                with self.subTest(profile=rel, target=target):
                    self.assertEqual(self.target_only_allows(rules, etc, target,
                                                             self.ETC_RULES_ELSEWHERE.get(rel, frozenset())), [])
        # not vacuous: the /etc grants the profiles carry, so a missing target fails above rather than passing
        # with no rule to check
        self.assertIn("/etc/regalia-kms", granted)
        self.assertIn("/etc/resolv.conf", granted)

    def test_the_chronyd_include_grants_the_targets_of_the_links_chronyd_reads(self):
        """The distribution's profile carries the /etc grants, so no rule here leads the test above to the targets."""
        links = self.links()
        for etc, target in self.CHRONYD_READS.items():
            self.assertEqual(links.get(etc), target)
        include = self.APPARMOR / "local/usr.sbin.chronyd"
        self.assertEqual(self.chronyd_missing(include), [])
        # the control: without either rule the check fails
        for target in self.CHRONYD_READS.values():
            with self.subTest(removed=target), tempfile.TemporaryDirectory() as d:
                kept = [raw for raw in include.read_text().splitlines() if raw.strip() != target + " r,"]
                path = Path(d) / "chronyd"
                path.write_text("\n".join(kept) + "\n")
                self.assertEqual(self.chronyd_missing(path), [target])

    def test_an_allow_on_the_target_alone_fails(self):
        shipped = self.rules(PROFILE)
        for etc, target, tail in (("/etc/regalia-kms", "/var/lib/regalia-etc/regalia-kms", "/** a,"),
                                  ("/etc/resolv.conf", "/var/lib/regalia-etc/resolv.conf", " w,")):
            with self.subTest(target=target):
                self.assertEqual(self.target_only_allows(shipped, etc, target), [])
                rules = shipped + self.rules_of(target + tail + "\n")
                self.assertEqual(self.target_only_allows(rules, etc, target),
                                 ["%s has no counterpart %s" % (target + tail, etc + tail)])

    def test_an_allow_on_the_target_with_other_letters_or_owner_fails(self):
        etc, target = "/etc/regalia-kms", "/var/lib/regalia-etc/regalia-kms"
        pair = "%s/** r,\n" % etc
        self.assertEqual(self.target_only_allows(self.rules_of(pair + "%s/** r,\n" % target), etc, target), [])
        for other in ("%s/** rw," % target, "%s/** m," % target, "owner %s/** r," % target):
            with self.subTest(rule=other):
                self.assertEqual(self.target_only_allows(self.rules_of(pair + other + "\n"), etc, target),
                                 ["%s has no counterpart %s" % (other, other.replace(target, etc))])

    def test_an_allow_that_reaches_the_target_by_a_glob_fails(self):
        etc, target = "/etc/regalia-kms", "/var/lib/regalia-etc/regalia-kms"
        for glob in ("/var/lib/regalia-etc/** r,", "/var/lib/regalia-etc/regalia-*/config.json r,", "/var/lib/*/** r,"):
            with self.subTest(glob=glob):
                self.assertEqual(self.target_only_allows(self.rules_of(glob + "\n"), etc, target),
                                 ["%s reaches %s without naming it: an explicit rule is needed" % (glob, target)])

    def test_the_chronyd_include_may_only_read_the_two_targets(self):
        rel = "local/usr.sbin.chronyd"
        self.assertEqual(set(self.ETC_RULES_ELSEWHERE), {rel})      # the KMS profile has no such allowance
        elsewhere = self.ETC_RULES_ELSEWHERE[rel]
        self.assertEqual(elsewhere, {"/etc/chrony/regalia.conf r,", "/etc/resolv.conf r,"})
        include = self.rules(self.APPARMOR / rel)
        links = self.links()
        for etc, target in self.CHRONYD_READS.items():
            with self.subTest(target=target):
                self.assertEqual(self.target_only_allows(include, etc, target, elsewhere), [])
                # the control: without the allowance the include's read has no counterpart
                self.assertEqual(len(self.target_only_allows(include, etc, target)), 1)
        for etc, letters in (("/etc/chrony/regalia.conf", "w"), ("/etc/resolv.conf", "rw"), ("/etc/regalia-kms", "r")):
            extra = "%s %s," % (links[etc], letters)
            with self.subTest(extra=extra):
                found = self.target_only_allows(include + self.rules_of(extra + "\n"), etc, links[etc], elsewhere)
                self.assertEqual(found, ["%s has no counterpart %s %s," % (extra, etc, letters)])

    def rules_of(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "profile"
            path.write_text(text)
            return self.rules(path)

    def test_a_quoted_rule_is_read(self):
        etc, target = "/etc/chrony/regalia.conf", "/var/lib/regalia-etc/chrony/regalia.conf"
        rules = self.rules_of('"%s" r,\naudit deny "%s" w,\n' % (etc, etc))
        self.assertEqual([(deny, path, line) for deny, _, path, line in rules],
                         [(False, etc, etc + " r,"), (True, etc, "audit deny %s w," % etc)])
        # and compared with its target like any other rule
        self.assertEqual(len(self.deny_mismatches(rules, etc, target)), 1)
        self.assertTrue(self.target_grants(self.rules_of('"%s" r,\n%s r,\n' % (etc, target)), etc, target, "synthetic"))

    def test_a_line_that_cannot_be_read_as_a_rule_fails(self):
        for line in ('"/etc/chrony/a file" r,', '"/etc/chrony/regalia.conf r,', "/etc/chrony/regalia\\.conf r,",
                     "r /etc/chrony/regalia.conf,", "file /etc/chrony/regalia.conf r,", "allow /etc/chrony/regalia.conf r,",
                     "/etc/chrony/regalia.conf Px,", "/etc/chrony/regalia.conf", "/etc/hosts r, /etc/resolv.conf r,",
                     "file,", "include <local/other>", "#include <local/other>"):
            with self.subTest(line=line):
                with self.assertRaises(AssertionError) as ctx:
                    self.rules_of("# a comment\n/etc/hosts r,\n" + line + "\n")
                self.assertIn(line, str(ctx.exception))

    def test_the_shipped_profile_without_a_targets_deny_fails(self):
        shipped = self.rules(PROFILE)
        for etc, target, perms in (("/etc/regalia-kms", "/var/lib/regalia-etc/regalia-kms", "wkl"),
                                   ("/etc/credstore.encrypted", "/var/lib/regalia-etc/credstore.encrypted", "rwklx")):
            with self.subTest(link=etc):
                self.assertEqual(self.deny_mismatches(shipped, etc, target), [])
                removed = "audit deny %s/** %s," % (target, perms)
                rules = [rule for rule in shipped if rule[3] != removed]
                self.assertEqual(len(rules), len(shipped) - 1)
                found = self.deny_mismatches(rules, etc, target)
                self.assertEqual(len(found), 1)
                self.assertIn(removed, found[0])

    def test_a_deny_on_the_target_alone_fails(self):
        etc, target = "/etc/regalia-kms", "/var/lib/regalia-etc/regalia-kms"
        stricter = "audit deny %s/tls/** r," % target
        found = self.deny_mismatches(self.rules(PROFILE) + self.rules_of(stricter + "\n"), etc, target)
        self.assertEqual(len(found), 1)
        self.assertIn(stricter, found[0])

    def test_a_deny_that_differs_or_reaches_a_name_by_a_glob_fails(self):
        etc, target = "/etc/regalia-kms", "/var/lib/regalia-etc/regalia-kms"
        pair = "audit deny %s/** wkl,\n" % etc
        self.assertEqual(self.deny_mismatches(self.rules_of(pair + pair.replace(etc, target)), etc, target), [])
        for label, other in (("no audit", "deny %s/** wkl," % target), ("other letters", "audit deny %s/** w," % target)):
            with self.subTest(label):
                self.assertEqual(len(self.deny_mismatches(self.rules_of(pair + other + "\n"), etc, target)), 2)
        for glob in ("deny /etc/regalia-*/** w,", "deny /var/lib/regalia-etc/*/** w,"):
            with self.subTest(glob=glob):
                found = self.deny_mismatches(self.rules_of(glob + "\n"), etc, target)
                self.assertEqual(len(found), 1)
                self.assertIn("without naming it", found[0])

    def test_links_reads_tabs_repeated_spaces_and_trailing_whitespace(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "tmpfiles.conf"
            path.write_text("L\t/etc/a\t-\t-\t-\t-\t/var/lib/a\n"
                            "L+  /etc/b - - - - /var/lib/b   \n"
                            "# L /etc/commented-out - - - - /var/lib/c\n")
            self.assertEqual(self.links(path), {"/etc/a": "/var/lib/a", "/etc/b": "/var/lib/b"})

    def test_links_fails_on_an_l_line_it_cannot_read(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "tmpfiles.conf"
            path.write_text("L /etc/broken - - -\n")
            with self.assertRaises(AssertionError) as ctx:
                self.links(path)
            self.assertIn("/etc/broken", str(ctx.exception))

    def test_covers_finds_a_rule_that_reaches_the_link_only_at_depth(self):
        rx = to_regex("/etc/regalia-*/*/**")
        self.assertTrue(self.covers(rx, "/etc/regalia-*/*/**", "/etc/regalia-kms"))
        self.assertIsNotNone(rx.fullmatch("/etc/regalia-kms/tls/server.key"))
        self.assertIsNone(rx.fullmatch("/etc/regalia-kms"))
        # tails no sample name would match: judged by the glob's literal part, not by probes
        for glob in ("/etc/regalia-*/config.json", "/etc/regalia-*/", "/etc/regalia-*/*.json", "/etc/regalia-*/tls/*",
                     "/etc/*/config.json", "/etc/regalia*"):
            with self.subTest(glob=glob):
                self.assertTrue(self.covers(to_regex(glob), glob, "/etc/regalia-kms"))
        # globs that cannot reach the link are not flagged
        for glob in ("/etc/regalia-kmsX/**", "/var/lib/regalia-kms/*.jsonl", "/etc/ssl/certs/*"):
            with self.subTest(glob=glob):
                self.assertFalse(self.covers(to_regex(glob), glob, "/etc/regalia-kms"))

    def test_a_glob_source_rule_reaching_a_link_is_rejected(self):
        line = "/etc/regalia-*/*/** r,"
        rules = [(False, to_regex("/etc/regalia-*/*/**"), "/etc/regalia-*/*/**", line)]
        with self.assertRaises(AssertionError) as ctx:
            self.target_grants(rules, "/etc/regalia-kms", "/var/lib/regalia-etc/regalia-kms", "synthetic")
        self.assertIn("/etc/regalia-kms", str(ctx.exception))
        self.assertIn("explicit rule", str(ctx.exception))

    def test_a_literal_rule_that_grants_the_target_passes(self):
        a = "/etc/regalia-kms/** r,"
        b = "/var/lib/regalia-etc/regalia-kms/** r,"
        rules = [(False, to_regex("/etc/regalia-kms/**"), "/etc/regalia-kms/**", a),
                 (False, to_regex("/var/lib/regalia-etc/regalia-kms/**"), "/var/lib/regalia-etc/regalia-kms/**", b)]
        self.assertTrue(self.target_grants(rules, "/etc/regalia-kms", "/var/lib/regalia-etc/regalia-kms", "synthetic"))


class Parses(unittest.TestCase):
    """apparmor_parser compiles the profile without loading it. No AppArmor kernel is needed, so none is proven."""

    def setUp(self):
        if not parser():
            if os.environ.get("REGALIA_EXPECT_APPARMOR_PARSER") == "1":
                self.fail("apparmor_parser is expected here and was not found")
            self.skipTest("needs apparmor_parser (package apparmor)")

    def compile(self, path):
        return subprocess.run([parser(), "--skip-kernel-load", "-Q", "-K", str(path)], capture_output=True, text=True)

    def test_the_profile_compiles_and_declares_exactly_its_name(self):
        done = self.compile(PROFILE)
        self.assertEqual(done.returncode, 0, done.stderr)
        names = subprocess.run([parser(), "-N", str(PROFILE)], capture_output=True, text=True)
        self.assertEqual(names.stdout.split(), ["regalia-kms"])

    def test_the_parser_refuses_a_broken_profile(self):
        """The control: this check can fail."""
        text = PROFILE.read_text()
        for label, broken in (("an unknown permission", text.replace("/usr/sbin/regalia-kms mr,", "/usr/sbin/regalia-kms mq,")),
                              ("an unknown abstraction", text.replace("<abstractions/base>", "<abstractions/no-such>")),
                              ("an unclosed block", text.rstrip().rstrip("}"))):
            with self.subTest(label), tempfile.TemporaryDirectory() as d:
                self.assertNotEqual(broken, text)
                path = Path(d) / "broken"
                path.write_text(broken)
                self.assertNotEqual(self.compile(path).returncode, 0)


if __name__ == "__main__":
    unittest.main()
