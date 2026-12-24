"""Production break-glass is the console (regalia-kms-fvg (a)): what deploy/baremetal/README.md 2a says is enforced or not
built is what the image's own lists say, and the three documents an operator or a reviewer opens state the same posture."""
import re
import unittest
from pathlib import Path

from deploy.baremetal import imagevariant

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / "deploy" / "baremetal" / "image"
DOCS = {"README.md": "## Break-glass access", "THREE-SITE-THREAT-MODEL.md": "## Break-glass access",
        "deploy/baremetal/README.md": "## 2a. Break-glass: the console, on site or through the iLO"}


def section(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    rest = text.split("\n" + DOCS[name] + "\n", 1)[1]
    return " ".join(re.split(r"^## ", rest, maxsplit=1, flags=re.M)[0].split())


def entries(name):
    return [line for line in (IMAGE / name).read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]


class ThePosture(unittest.TestCase):
    def test_the_image_starts_a_prompt_on_the_physical_console(self):
        self.assertTrue(any(line.startswith("getty.target | getty@tty1.service |") for line in entries("units-enabled.txt")))

    def test_the_serial_console_is_said_to_be_missing_for_as_long_as_it_is(self):
        """The day a serial getty is enabled, this fails until the README stops saying there is none."""
        enabled = any("serial-getty@" in line for line in entries("units-enabled.txt"))
        self.assertEqual("**Not built: the serial console.**" in section("deploy/baremetal/README.md"), not enabled)

    def test_an_sshd_is_refused_in_a_production_image(self):
        record = {"variant": "production", "packages": ["openssh-server=1:10.0p1-7"]}
        found = imagevariant.check("./usr/sbin/sshd\tf\n", record)
        self.assertTrue(any("./usr/sbin/sshd" in p for p in found) and any("openssh-server" in p for p in found), found)

    def test_each_document_states_both_consoles_the_decided_rules_and_what_is_not_built(self):
        for name in DOCS:
            with self.subTest(name=name):
                text = section(name).lower()
                for says in (r"physical", r"virtual serial\W+console", r"enabled ilo is mandatory", r"on-site-only break-glass", r"dedicated out-of-band network",
                             r"owner holds the production ilo credentials", r"pull request within a stated time", r"not built"):
                    self.assertRegex(text, says)


if __name__ == "__main__":
    unittest.main()
