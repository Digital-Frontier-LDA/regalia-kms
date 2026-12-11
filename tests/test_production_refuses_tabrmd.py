"""regalia-q84: the three-node e2e fixture supervises ITS tpm2-abrmd (e2e/lib/threenode.py: bounded restarts, evidence
kept). That is a test fixture's resource manager only. A host's services reach the kernel's resource manager,
/dev/tpmrm0, and refuse tabrmd outside the simulator switch that only the e2e fixtures set. These tests hold that so the
fixture's supervision can never stand in for production behaviour. They are tests only and change nothing in deploy/."""
import json
import os
import pathlib
import sys
import unittest
import unittest.mock

from deploy.baremetal import node
import tests.test_baremetal_node as tbn

ROOT = pathlib.Path(__file__).resolve().parents[1]
UNITS = ROOT / "deploy" / "baremetal" / "units"
sys.path.insert(0, str(ROOT / "e2e" / "lib"))
import threenode  # noqa: E402


def directives(unit):
    """The unit's directives and those of its drop-ins (`<unit>.d/*.conf`), comments and blank lines left out."""
    paths = [UNITS / unit] + sorted((UNITS / (unit + ".d")).glob("*.conf"))
    return [line.strip() for path in paths for line in path.read_text().splitlines()
            if line.strip() and not line.strip().startswith(("#", ";"))]


class ProductionUnitsReachTheKernelResourceManager(unittest.TestCase):
    def test_sync_and_admission_reach_tpmrm0_alone(self):
        for unit in ("regalia-sync.service", "regalia-admission.service"):
            with self.subTest(unit):
                lines = directives(unit)
                self.assertIn("DevicePolicy=closed", lines)
                self.assertEqual([l for l in lines if l.startswith("DeviceAllow=")], ["DeviceAllow=/dev/tpmrm0 rw"])
                for line in lines:
                    for word in ("tabrmd", "abrmd", "DBUS_SESSION_BUS_ADDRESS", node.SIMULATOR_SWITCH, "swtpm", "mssim"):
                        self.assertNotIn(word.lower(), line.lower(), "%s: %s" % (unit, line))
                [start] = [l for l in lines if l.startswith("ExecStart=")]
                self.assertIn("--config /etc/regalia/node.json", start)

    def test_the_shipped_node_configuration_names_the_kernel_resource_manager(self):
        self.assertEqual(node.RESOURCE_MANAGER, "device:/dev/tpmrm0")
        example = json.loads((ROOT / "deploy" / "baremetal" / "node.example.json").read_text())
        self.assertEqual(example["tcti"], node.RESOURCE_MANAGER)

    def test_nothing_shipped_starts_or_supervises_a_tpm2_abrmd(self):
        """The supervision is the fixture's: no shipped file starts a tpm2-abrmd (its argv), flushes through one, or
        carries the supervisor's names."""
        words = ('"tpm2-abrmd"', "--flush-all", "ABRMD_RESTARTS", "supervise_abrmd", "recovery_pending")
        found = []
        for top in ("deploy", "cmd", "internal"):
            for path in sorted((ROOT / top).rglob("*")):
                if path.is_file() and path.suffix not in (".pyc",):
                    text = path.read_text(errors="replace")
                    found += ["%s: %s" % (path.relative_to(ROOT), w) for w in words if w in text]
        self.assertEqual(found, [])
        self.assertIn("supervise_abrmd", (ROOT / "e2e" / "lib" / "threenode.py").read_text())    # the control: it is there


class NodeRefusesTheFixturesTabrmd(tbn.Case):
    def test_every_fixture_tcti_is_refused_without_the_switch_set_to_exactly_1(self):
        for name in threenode.NAMES:
            tcti = threenode.abrmd_tcti(name)
            for value in (None, "", "0", "yes", "true", " 1", "1 "):
                with self.subTest(node=name, switch=value), unittest.mock.patch.dict(os.environ):
                    os.environ.pop(node.SIMULATOR_SWITCH, None)
                    if value is not None:
                        os.environ[node.SIMULATOR_SWITCH] = value
                    with self.assertRaisesRegex(node.Refused, "refused on a node"):
                        node.validate(dict(self.cfg, tcti=tcti))

    def test_the_fixture_alone_gets_its_tabrmd_and_a_host_its_device(self):
        tcti = threenode.abrmd_tcti("c")
        with unittest.mock.patch.dict(os.environ, {node.SIMULATOR_SWITCH: "1"}):
            self.assertEqual(node.validate(dict(self.cfg, tcti=tcti))["tcti"], tcti)          # the e2e switch: the fixture only
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop(node.SIMULATOR_SWITCH, None)
            self.assertEqual(node.validate(dict(self.cfg, tcti=node.RESOURCE_MANAGER))["tcti"], node.RESOURCE_MANAGER)


if __name__ == "__main__":
    unittest.main()
