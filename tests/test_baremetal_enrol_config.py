"""regalia-node enrol, phase 2's configuration (#190): node.json from the shipped example with this host's node
ID and root key, the site configuration, chrony.conf (#303) and resolv.conf (regalia-kms-r1s.14), each refused if
something else is already there. The measurements
document is not among them: it goes into the node's store by digest (#332, enrol.store_documents). Under a temporary prefix; no TPM."""
import json
import os
import shutil
import stat
import tempfile
import unittest

from deploy.baremetal import enrol, measurements, node

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = os.path.join(HERE, "..", "deploy", "baremetal")


def example(name):
    with open(os.path.join(EXAMPLES, name)) as f:
        return json.load(f)


class Config(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))     # root's umask on a host
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.prefix = self.d + "/root"
        os.makedirs(self.d + "/enrol", 0o700)
        self.journal = enrol.Journal(self.d + "/enrol", "a")
        self.site = example("site.example.json")
        entry = {"label": "image-1", "tpm_firmware_version": "0" * 16, "pcrs": {"7": "00" * 32}}
        self.document = {"schema": measurements.SCHEMA, "name": "v1", "nodes": {"a": {"accepted": [entry]}}}
        self.root_key = "ab" * 32

    def install(self, **kw):
        args = dict(node_id="a", root_key=self.root_key, example=example("node.example.json"), site=self.site,
                    prefix=self.prefix)
        args.update(kw)
        return enrol.install_config(self.journal, **args)

    def test_the_four_files_are_written_and_node_json_loads(self):
        config = self.install()
        loaded = node.load(self.prefix + enrol.stored(enrol.NODE_JSON))
        self.assertEqual((loaded["node_id"], loaded["root_key"]), ("a", self.root_key))
        for path in (enrol.NODE_JSON, config["site"], enrol.CHRONY_CONF, enrol.RESOLV_CONF):
            st = os.stat(self.prefix + enrol.stored(path))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o644, path)
        self.assertFalse(os.path.exists(self.prefix + config["measurements"]), "#332: no single measurements file")
        # #61: on /var, at the /etc names' /var names (/etc is made from the image at every boot); nothing under /etc
        self.assertEqual(enrol.stored(enrol.NODE_JSON), "/var/lib/regalia-etc/regalia/node.json")
        self.assertEqual(enrol.stored(enrol.CHRONY_CONF), "/var/lib/regalia-etc/chrony/regalia.conf")
        self.assertEqual(enrol.stored(enrol.RESOLV_CONF), "/var/lib/regalia-etc/resolv.conf")
        self.assertFalse(os.path.lexists(self.prefix + "/etc"), "enrolment wrote under /etc")
        recorded = self.journal.get("config")
        self.assertEqual(set(recorded) - {"state", "at"},
                         {enrol.stored(p) for p in (enrol.NODE_JSON, config["site"], enrol.CHRONY_CONF, enrol.RESOLV_CONF)})
        # again, as a resumed run: the same bytes are accepted, nothing is rewritten
        before = os.stat(self.prefix + enrol.stored(enrol.NODE_JSON)).st_mtime_ns
        self.install()
        self.assertEqual(os.stat(self.prefix + enrol.stored(enrol.NODE_JSON)).st_mtime_ns, before)

    def test_time_comes_from_the_site_s_one_list(self):
        """#303: node.json's time_servers (what authtime judges), chrony.conf (what chrony uses) and the firewall's
        time rules are all rendered from the site's time.nts, whatever the example says."""
        from deploy.baremetal import authtime, firewall, sitecfg
        self.site["time"]["nts"] = self.site["time"]["nts"][1:]                     # two servers, not the example's three
        names = [server["name"] for server in self.site["time"]["nts"]]
        self.assertNotEqual(names, example("node.example.json")["time_servers"])
        self.install()
        self.assertEqual(node.load(self.prefix + enrol.stored(enrol.NODE_JSON))["time_servers"], names)
        with open(self.prefix + enrol.stored(enrol.CHRONY_CONF)) as f:
            conf = f.read()
        self.assertEqual(conf, authtime.conf(names))
        self.assertEqual([line.split()[1] for line in conf.splitlines() if line.startswith("server ")], names)
        rules = firewall.render(sitecfg.validate(self.site))
        self.assertEqual(sorted({line.split('"time: ')[1].split(",")[0] for line in rules.splitlines() if '"time: ' in line}), sorted(names))

    def test_resolv_conf_is_rendered_from_the_site_s_dns_entry(self):
        """regalia-kms-r1s.14: one nameserver line, the address of the site's outbound "dns" entry, rendered as firewall.py
        renders the ruleset (sitecfg.resolv_conf); the image has none, and /etc/resolv.conf links here."""
        from deploy.baremetal import sitecfg
        self.install()
        with open(self.prefix + enrol.stored(enrol.RESOLV_CONF)) as f:
            text = f.read()
        self.assertEqual(text, sitecfg.resolv_conf(sitecfg.validate(self.site)))
        self.assertIn("\nnameserver 203.0.113.194\n", "\n" + text)

    def test_a_site_whose_names_cannot_be_resolved_is_refused_by_name_and_nothing_is_written(self):
        """regalia-kms-r1s.14: NTS servers named by host name and no "dns" entry, or a "dns" server without TCP port 53 beside
        UDP port 53: refused, naming what is missing, before any of the configuration is written."""
        dns_less = [o for o in self.site["outbound"] if o["name"] != "dns"]
        tcp_less = [o for o in self.site["outbound"] if o["name"] != "dns-tcp"]
        for label, outbound, why in (("no dns entry", dns_less, r"time\.nts names .* by host name and outbound has no 'dns' entry"),
                                     ("no tcp/53", tcp_less, r"no tcp port 53 entry to the 'dns' server 203\.0\.113\.194/32")):
            with self.subTest(label):
                self.site = dict(example("site.example.json"), outbound=outbound)
                with self.assertRaisesRegex(enrol.Refused, why):
                    self.install()
                self.assertFalse(os.path.exists(self.prefix), "something was written before the refusal")

    def test_a_site_whose_nts_servers_are_addresses_writes_no_resolv_conf(self):
        import ipaddress
        for server in self.site["time"]["nts"]:
            server["name"] = str(ipaddress.ip_network(server["cidrs"][0])[1])
        self.site["outbound"] = [o for o in self.site["outbound"] if o["port"] != 53]
        self.install()
        self.assertFalse(os.path.lexists(self.prefix + enrol.stored(enrol.RESOLV_CONF)))
        self.assertTrue(os.path.isfile(self.prefix + enrol.stored(enrol.NODE_JSON)))

    def test_a_resolv_conf_already_there_is_never_replaced(self):
        target = self.prefix + enrol.stored(enrol.RESOLV_CONF)
        os.makedirs(os.path.dirname(target))
        with open(target, "w") as f:
            f.write("nameserver 192.0.2.53\n")
        with self.assertRaisesRegex(enrol.Refused, "/var/lib/regalia-etc/resolv.conf already exists with other content"):
            self.install()
        with open(target) as f:
            self.assertEqual(f.read(), "nameserver 192.0.2.53\n")

    def test_a_chrony_conf_already_there_is_never_replaced(self):
        target = self.prefix + enrol.stored(enrol.CHRONY_CONF)
        os.makedirs(os.path.dirname(target))
        with open(target, "w") as f:
            f.write("pool pool.ntp.org iburst\n")
        with self.assertRaisesRegex(enrol.Refused, "/var/lib/regalia-etc/chrony/regalia.conf already exists with other content"):
            self.install()
        with open(target) as f:
            self.assertEqual(f.read(), "pool pool.ntp.org iburst\n")

    def test_other_content_is_never_overwritten(self):
        config = self.install()
        target = self.prefix + enrol.stored(config["site"])
        with open(target, "w") as f:
            f.write("{}\n")
        with self.assertRaisesRegex(enrol.Refused, "already exists with other content.*rm "):
            self.install()
        with open(target) as f:
            self.assertEqual(f.read(), "{}\n")
        # a different root key would write another node.json: refused, the first one kept
        os.unlink(target)
        with self.assertRaisesRegex(enrol.Refused, "node.json already exists with other content"):
            self.install(root_key="cd" * 32)

    def test_a_link_is_not_followed(self):
        config = self.install()
        target = self.prefix + enrol.stored(config["site"])
        os.unlink(target)
        os.symlink(self.d + "/elsewhere", target)
        with self.assertRaisesRegex(enrol.Refused, "is not a regular file"):
            self.install()
        self.assertFalse(os.path.exists(self.d + "/elsewhere"))

    def test_an_invalid_configuration_writes_nothing(self):
        with self.assertRaises(Exception):
            self.install(root_key="not hex")
        self.assertFalse(os.path.exists(self.prefix))


    def test_a_file_that_appears_before_the_publish_is_not_replaced(self):
        """link(2), not rename(2): a file created between the check and the publish is never overwritten."""
        real_link = os.link
        planted = {}

        def racing(src, dst, *a, **k):
            if dst.endswith("site.json") and not planted:
                with open(dst, "w") as f:
                    f.write("planted\n")
                planted["done"] = True
            return real_link(src, dst, *a, **k)
        import unittest.mock
        with unittest.mock.patch.object(enrol.os, "link", racing):
            with self.assertRaisesRegex(enrol.Refused, "already exists with other content"):
                self.install()
        with open(self.prefix + "/var/lib/regalia-etc/regalia/site.json") as f:
            self.assertEqual(f.read(), "planted\n")
        self.assertEqual([n for n in os.listdir(self.prefix + "/var/lib/regalia-etc/regalia") if n.endswith(".enrol-new")], [])

    def test_a_crash_leaves_only_its_own_journalled_temporary_file_which_the_rerun_removes(self):
        import unittest.mock

        class Crash(BaseException):
            pass

        real = os.fchmod

        def crash(fd, mode):
            if mode != 0o644:                                   # the directories on the way: made as usual
                return real(fd, mode)
            raise Crash()
        # a kill runs no `finally`: crash where nothing would clean up, after the temporary file was created
        with unittest.mock.patch.object(enrol.os, "fchmod", crash):
            with self.assertRaises(Crash):
                self.install()
        left = [n for n in os.listdir(self.prefix + "/var/lib/regalia-etc/regalia") if n.endswith(".enrol-new")]
        self.assertEqual(len(left), 1)
        with open(self.prefix + "/var/lib/regalia-etc/regalia/unrelated.enrol-new", "w") as f:
            f.write("not ours\n")
        self.install()
        rest = sorted(n for n in os.listdir(self.prefix + "/var/lib/regalia-etc/regalia") if n.endswith(".enrol-new"))
        self.assertEqual(rest, ["unrelated.enrol-new"], "a temporary file not journalled by this step was removed")

    def test_the_configuration_is_written_only_under_etc_regalia(self):
        bad = example("node.example.json")
        bad["measurements"] = "/var/tmp/measurements.json"
        with self.assertRaisesRegex(enrol.Refused, "outside /etc/regalia/"):
            self.install(example=bad)


if __name__ == "__main__":
    unittest.main()


class TrustedDirectories(unittest.TestCase):
    """Every directory enrolment writes under, and every one above it, is reached one level at a time without
    following a link and must be closed to group and others (or sticky with our own entry below); missing ones
    are made inside the descriptor of the one above, never by os.makedirs (read of #256)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.chmod(self.d, 0o755)

    def test_missing_directories_are_made_one_level_at_a_time(self):
        enrol._ensure_trusted_dir(self.d + "/etc/regalia")
        self.assertTrue(os.path.isdir(self.d + "/etc/regalia"))

    def test_a_link_anywhere_on_the_way_is_refused(self):
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, True)
        os.symlink(elsewhere, self.d + "/etc")
        with self.assertRaisesRegex(enrol.Refused, "is not a real directory"):
            enrol._ensure_trusted_dir(self.d + "/etc/regalia")
        self.assertFalse(os.path.exists(elsewhere + "/regalia"), "nothing was made through the link")

    def test_a_directory_open_to_others_on_the_way_is_refused(self):
        os.mkdir(self.d + "/var", 0o755)
        os.chmod(self.d + "/var", 0o777)
        with self.assertRaisesRegex(enrol.Refused, "closed to group and others"):
            enrol._ensure_trusted_dir(self.d + "/var/lib/regalia")
        self.assertFalse(os.path.exists(self.d + "/var/lib"), "nothing was made under it")

    def test_the_state_directory_is_handed_over_once_and_resumed_only_at_0755(self):
        state = self.d + "/var/lib/regalia"
        enrol._hand_over(state, chown=False)
        self.assertEqual(stat.S_IMODE(os.stat(state).st_mode), 0o755)
        enrol._hand_over(state, chown=False)                  # resumed: already "regalia-sync's", at 0755
        os.chmod(state, 0o777)
        with self.assertRaisesRegex(enrol.Refused, "not 0755"):
            enrol._hand_over(state, chown=False)

    def test_a_state_directory_that_is_a_link_is_refused(self):
        enrol._ensure_trusted_dir(self.d + "/var/lib")
        target = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, target, True)
        os.symlink(target, self.d + "/var/lib/regalia")
        with self.assertRaisesRegex(enrol.Refused, "is not a real directory"):
            enrol._hand_over(self.d + "/var/lib/regalia", chown=False)
