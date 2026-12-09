"""enrol rerender-site (regalia-kms-6beu): refresh the three files enrolment derives from the site
configuration after a site move — /var/lib/regalia-etc/resolv.conf, /var/lib/regalia-etc/chrony/regalia.conf,
and /var/lib/regalia-etc/regalia/node.json's time_servers — from a new site file, atomically, 0644,
removing resolv.conf for an address-only site and changing nothing when the site is refused.
Under a temporary prefix; no TPM (swtpm-free)."""
import copy
import io
import ipaddress
import json
import os
import shutil
import stat
import tempfile
import unittest
import unittest.mock

from deploy.baremetal import authtime, enrol, node, sitecfg

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = os.path.join(HERE, "..", "deploy", "baremetal")


def example(name):
    with open(os.path.join(EXAMPLES, name)) as f:
        return json.load(f)


def moved_site(dns="198.51.100.53", nts=None):
    site = example("site.example.json")
    site["site"] = "site-b"
    site["host_ipv4"] = "198.51.100.10"
    site["outbound"] = [
        {"name": "audit", "cidr": "198.51.100.192/32", "proto": "tcp", "port": 6514},
        {"name": "dns", "cidr": dns + "/32", "proto": "udp", "port": 53},
        {"name": "dns-tcp", "cidr": dns + "/32", "proto": "tcp", "port": 53},
    ]
    if nts is not None:
        site["time"]["nts"] = nts
    else:
        site["time"]["nts"] = [
            {"name": "nts1.example.net", "cidrs": ["198.51.100.20/32"]},
            {"name": "nts2.example.net", "cidrs": ["203.0.113.20/32"]},
        ]
    return site


def address_only_site():
    site = moved_site()
    for server in site["time"]["nts"]:
        server["name"] = str(ipaddress.ip_network(server["cidrs"][0]).network_address)
    site["outbound"] = [o for o in site["outbound"] if o["port"] != 53]
    return site


class RerenderSite(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))     # root's umask on a host
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.chmod(self.d, 0o755)
        self.prefix = self.d + "/root"
        os.makedirs(self.d + "/enrol", 0o700)
        self.journal = enrol.Journal(self.d + "/enrol", "a")
        self.site = example("site.example.json")
        self.root_key = "ab" * 32

    def install(self, site=None):
        return enrol.install_config(
            self.journal, node_id="a", root_key=self.root_key,
            example=example("node.example.json"), site=self.site if site is None else site,
            prefix=self.prefix,
        )

    def _read(self, etc_path):
        with open(self.prefix + enrol.stored(etc_path), "rb") as f:
            return f.read()

    def _snapshot(self):
        snap = {}
        for path in (enrol.NODE_JSON, enrol.CHRONY_CONF, enrol.RESOLV_CONF):
            target = self.prefix + enrol.stored(path)
            snap[path] = self._read(path) if os.path.isfile(target) and not os.path.islink(target) else None
        return snap

    def test_refreshes_resolv_chrony_and_node_time_servers_atomically(self):
        before_cfg = self.install()
        new_site = moved_site()
        expected_names = [s["name"] for s in new_site["time"]["nts"]]
        self.assertNotEqual(expected_names, before_cfg["time_servers"])

        old_umask = os.umask(0o077)
        try:
            replaced = []
            real_replace = os.replace

            def spy_replace(src, dst):
                replaced.append((os.path.dirname(src), dst))
                return real_replace(src, dst)

            with unittest.mock.patch.object(enrol.os, "replace", spy_replace):
                result = enrol.rerender_site(new_site, prefix=self.prefix)
        finally:
            os.umask(old_umask)

        self.assertEqual(result["site"], "site-b")
        loaded = node.load(self.prefix + enrol.stored(enrol.NODE_JSON))
        self.assertEqual(loaded["time_servers"], expected_names)
        # every other node.json field is preserved unchanged
        self.assertEqual(
            {k: v for k, v in loaded.items() if k != "time_servers"},
            {k: v for k, v in before_cfg.items() if k != "time_servers"},
        )
        self.assertEqual(self._read(enrol.CHRONY_CONF).decode(), authtime.conf(expected_names))
        self.assertEqual(self._read(enrol.RESOLV_CONF).decode(), sitecfg.resolv_conf(sitecfg.validate(new_site)))
        self.assertIn("nameserver 198.51.100.53\n", self._read(enrol.RESOLV_CONF).decode())

        expected_targets = {self.prefix + enrol.stored(p) for p in (enrol.NODE_JSON, enrol.CHRONY_CONF, enrol.RESOLV_CONF)}
        self.assertEqual({dst for _, dst in replaced}, expected_targets)
        for src_dir, dst in replaced:
            self.assertEqual(src_dir, os.path.dirname(dst), "temp file must be in target's directory for atomic replace")

        for path in (enrol.NODE_JSON, enrol.CHRONY_CONF, enrol.RESOLV_CONF):
            target = self.prefix + enrol.stored(path)
            st = os.stat(target)
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o644, path)
            leftovers = [n for n in os.listdir(os.path.dirname(target)) if ".rerender-" in n]
            self.assertEqual(leftovers, [], path)
        self.assertFalse(os.path.lexists(self.prefix + "/etc"), "rerender-site must write only /var names")

        # idempotent: a second run with the same site produces identical bytes
        snap = self._snapshot()
        enrol.rerender_site(new_site, prefix=self.prefix)
        self.assertEqual(self._snapshot(), snap)

    def test_owner_is_root_when_chown_enabled(self):
        self.install()
        new_site = moved_site()
        calls = []

        def fake_fchown(fd, uid, gid):
            calls.append((uid, gid))

        with unittest.mock.patch.object(enrol.os, "fchown", fake_fchown):
            enrol.rerender_site(new_site, prefix=self.prefix, chown=True)
        self.assertEqual(calls, [(0, 0), (0, 0), (0, 0)])

    def test_address_only_site_removes_resolv_conf_and_moving_back_recreates_it(self):
        self.install()
        resolv_target = self.prefix + enrol.stored(enrol.RESOLV_CONF)
        self.assertTrue(os.path.isfile(resolv_target))

        addr_site = address_only_site()
        result = enrol.rerender_site(addr_site, prefix=self.prefix)
        self.assertIsNone(result["resolv"])
        self.assertFalse(os.path.lexists(resolv_target), "address-only site must remove old resolv.conf")
        addr_names = [s["name"] for s in addr_site["time"]["nts"]]
        self.assertEqual(node.load(self.prefix + enrol.stored(enrol.NODE_JSON))["time_servers"], addr_names)
        self.assertEqual(self._read(enrol.CHRONY_CONF).decode(), authtime.conf(addr_names))

        # idempotent when resolv.conf is already absent
        enrol.rerender_site(addr_site, prefix=self.prefix)
        self.assertFalse(os.path.lexists(resolv_target))

        # moving back to a hostname site recreates resolv.conf at 0644
        host_site = moved_site()
        enrol.rerender_site(host_site, prefix=self.prefix)
        self.assertTrue(os.path.isfile(resolv_target))
        self.assertEqual(stat.S_IMODE(os.stat(resolv_target).st_mode), 0o644)
        self.assertEqual(self._read(enrol.RESOLV_CONF).decode(), sitecfg.resolv_conf(sitecfg.validate(host_site)))

    def test_refused_site_changes_nothing(self):
        self.install()
        before = self._snapshot()

        bad_schema = copy.deepcopy(moved_site())
        bad_schema["schema"] = "wrong/v0"
        with self.assertRaises(sitecfg.InvalidSite):
            enrol.rerender_site(bad_schema, prefix=self.prefix)
        self.assertEqual(self._snapshot(), before)

        no_dns = copy.deepcopy(moved_site())
        no_dns["outbound"] = [o for o in no_dns["outbound"] if o["name"] != "dns"]
        no_tcp = copy.deepcopy(moved_site())
        no_tcp["outbound"] = [o for o in no_tcp["outbound"] if o["name"] != "dns-tcp"]
        wide_dns = copy.deepcopy(moved_site())
        for o in wide_dns["outbound"]:
            if o["name"] == "dns":
                o["cidr"] = "198.51.100.0/24"
        for label, bad_site, why in (
            ("no dns entry", no_dns, r"time\.nts names .* by host name and outbound has no 'dns' entry"),
            ("no tcp/53", no_tcp, r"no tcp port 53 entry to the 'dns' server 198\.51\.100\.53/32"),
            ("dns not /32", wide_dns, r"outbound 'dns' must be udp port 53 to one address"),
        ):
            with self.subTest(label):
                with self.assertRaisesRegex(enrol.Refused, why):
                    enrol.rerender_site(bad_site, prefix=self.prefix)
                self.assertEqual(self._snapshot(), before)

    def test_missing_node_json_is_refused_and_writes_nothing(self):
        with self.assertRaisesRegex(enrol.Refused, "node.json does not exist"):
            enrol.rerender_site(moved_site(), prefix=self.prefix)
        self.assertFalse(os.path.exists(self.prefix))

    def test_symlink_target_is_refused_without_changing_anything(self):
        self.install()
        for victim in (enrol.RESOLV_CONF, enrol.CHRONY_CONF, enrol.NODE_JSON):
            with self.subTest(victim=victim):
                # reset clean state for each subtest
                shutil.rmtree(self.prefix, ignore_errors=True)
                shutil.rmtree(self.d + "/enrol", ignore_errors=True)
                os.makedirs(self.d + "/enrol", 0o700)
                self.journal = enrol.Journal(self.d + "/enrol", "a")
                self.install()
                target = self.prefix + enrol.stored(victim)
                os.unlink(target)
                elsewhere = self.d + "/elsewhere-" + os.path.basename(victim)
                os.symlink(elsewhere, target)
                others = {p: self._read(p) for p in (enrol.NODE_JSON, enrol.CHRONY_CONF, enrol.RESOLV_CONF) if p != victim}
                with self.assertRaisesRegex(enrol.Refused, "is not a regular file"):
                    enrol.rerender_site(moved_site(), prefix=self.prefix)
                self.assertFalse(os.path.exists(elsewhere), "symlink was followed")
                self.assertTrue(os.path.islink(target))
                for p, data in others.items():
                    self.assertEqual(self._read(p), data, "%s changed despite refusal" % p)

        # symlink at resolv.conf is also refused on an address-only site (never unlinked)
        shutil.rmtree(self.prefix, ignore_errors=True)
        shutil.rmtree(self.d + "/enrol", ignore_errors=True)
        os.makedirs(self.d + "/enrol", 0o700)
        self.journal = enrol.Journal(self.d + "/enrol", "a")
        self.install()
        resolv_target = self.prefix + enrol.stored(enrol.RESOLV_CONF)
        os.unlink(resolv_target)
        os.symlink(self.d + "/keep-me", resolv_target)
        before_chrony = self._read(enrol.CHRONY_CONF)
        before_node = self._read(enrol.NODE_JSON)
        with self.assertRaisesRegex(enrol.Refused, "is not a regular file"):
            enrol.rerender_site(address_only_site(), prefix=self.prefix)
        self.assertTrue(os.path.islink(resolv_target))
        self.assertEqual(self._read(enrol.CHRONY_CONF), before_chrony)
        self.assertEqual(self._read(enrol.NODE_JSON), before_node)

    def test_symlink_parent_directory_is_refused_without_changing_anything(self):
        targets = (enrol.NODE_JSON, enrol.CHRONY_CONF, enrol.RESOLV_CONF)
        for victim in targets:
            with self.subTest(victim=victim):
                shutil.rmtree(self.prefix, ignore_errors=True)
                shutil.rmtree(self.d + "/enrol", ignore_errors=True)
                os.makedirs(self.d + "/enrol", 0o700)
                self.journal = enrol.Journal(self.d + "/enrol", "a")
                self.install()

                parent = os.path.dirname(self.prefix + enrol.stored(victim))
                elsewhere = self.d + "/elsewhere-dir-" + os.path.basename(parent)
                shutil.rmtree(elsewhere, ignore_errors=True)
                os.rename(parent, elsewhere)
                os.symlink(elsewhere, parent)

                before = {}
                for p in targets:
                    resolved = os.path.realpath(self.prefix + enrol.stored(p))
                    os.utime(resolved, (1_000_000_000, 1_000_000_000))
                    with open(resolved, "rb") as f:
                        data = f.read()
                    before[p] = (resolved, data, os.stat(resolved).st_mtime_ns)

                with self.assertRaisesRegex(enrol.Refused, "is not a real directory"):
                    enrol.rerender_site(moved_site(), prefix=self.prefix)

                self.assertTrue(os.path.islink(parent))
                for p, (resolved, data, mtime_ns) in before.items():
                    self.assertEqual(os.path.realpath(self.prefix + enrol.stored(p)), resolved, p)
                    with open(resolved, "rb") as f:
                        self.assertEqual(f.read(), data, "%s bytes changed despite refusal" % p)
                    self.assertEqual(os.stat(resolved).st_mtime_ns, mtime_ns, "%s mtime changed despite refusal" % p)

    def test_cli_rerender_site(self):
        self.install()
        site_path = self.d + "/new-site.json"
        new_site = moved_site()
        with open(site_path, "w") as f:
            json.dump(new_site, f)

        # non-root is refused with exit code 2
        err = io.StringIO()
        with unittest.mock.patch.object(enrol.os, "geteuid", return_value=1000), \
             unittest.mock.patch.object(enrol.sys, "stderr", err):
            code = enrol.main(["rerender-site", "--site", site_path])
        self.assertEqual(code, 2)
        self.assertIn("REFUSED:", err.getvalue())

        # duplicate JSON key in --site is refused by sitecfg.load with exit code 1
        dup_path = self.d + "/dup-site.json"
        raw = json.dumps(new_site)
        dup_raw = raw[:-1] + ', "site": "site-c"}'
        with open(dup_path, "w") as f:
            f.write(dup_raw)
        err = io.StringIO()
        with unittest.mock.patch.object(enrol.os, "geteuid", return_value=0), \
             unittest.mock.patch.object(enrol.sys, "stderr", err):
            code = enrol.main(["rerender-site", "--site", dup_path])
        self.assertEqual(code, 1)
        self.assertIn("REFUSED:", err.getvalue())
        self.assertIn("duplicate field", err.getvalue())

        # unresolvable site file is refused with exit code 1
        bad_path = self.d + "/bad-site.json"
        bad_site = copy.deepcopy(new_site)
        bad_site["outbound"] = [o for o in bad_site["outbound"] if o["name"] != "dns-tcp"]
        with open(bad_path, "w") as f:
            json.dump(bad_site, f)
        err = io.StringIO()
        real_rerender = enrol.rerender_site
        real_euid = os.geteuid()

        def rerender_in_prefix(site, **kw):
            with unittest.mock.patch.object(enrol.os, "geteuid", return_value=real_euid):
                return real_rerender(site, prefix=self.prefix, chown=False)

        before = self._snapshot()
        with unittest.mock.patch.object(enrol.os, "geteuid", return_value=0), \
             unittest.mock.patch.object(enrol, "rerender_site", rerender_in_prefix), \
             unittest.mock.patch.object(enrol.sys, "stderr", err):
            code = enrol.main(["rerender-site", "--site", bad_path])
        self.assertEqual(code, 1)
        self.assertIn("REFUSED:", err.getvalue())
        self.assertEqual(self._snapshot(), before)

        # valid site succeeds with exit code 0 and refreshes all three files
        out = io.StringIO()
        with unittest.mock.patch.object(enrol.os, "geteuid", return_value=0), \
             unittest.mock.patch.object(enrol, "rerender_site", rerender_in_prefix), \
             unittest.mock.patch.object(enrol.sys, "stdout", out):
            code = enrol.main(["rerender-site", "--site", site_path])
        self.assertEqual(code, 0)
        self.assertIn("RERENDERED", out.getvalue())
        self.assertEqual(
            node.load(self.prefix + enrol.stored(enrol.NODE_JSON))["time_servers"],
            [s["name"] for s in new_site["time"]["nts"]],
        )
        self.assertIn("nameserver 198.51.100.53\n", self._read(enrol.RESOLV_CONF).decode())


if __name__ == "__main__":
    unittest.main()
