"""build-initrd.sh --e2e, the boot test's initrd: the DEFAULT build, the production one, runs none of it (its dracut
command, its module list and its reviewed inventory are what they were), and the test's inventory is the committed one
plus exactly the entries of the test's dracut module. The builder itself needs root, the archive and dracut
(e2e/initrd-reproducible.sh, e2e/unlock-boot-qemu.sh): here its text is read, its --e2e steps are run alone with their
commands stubbed, and e2e/lib/boot-initrd's functions run on fixture trees."""
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

from deploy.baremetal import uki

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILDER = (ROOT / "deploy/baremetal/initrd/build-initrd.sh").read_text()
INVENTORY = ROOT / "deploy/baremetal/initrd/initrd-inventory.txt"
UNLOCK = (ROOT / "e2e/unlock-boot-qemu.sh").read_text()
LIB = ROOT / "e2e/lib/boot-initrd/e2e-initrd.sh"
MODULE = ROOT / "e2e/lib/boot-initrd/91regalia-e2e-noshell"
STEP = re.compile(r'^if \[ "\$E2E" = yes \]; then\n.*?^fi\n', re.M | re.S)
UNITS = "usr/lib/systemd/system/"
# what the module puts in the image: path -> TYPE MODE UID:GID VALUE
ADDED = {
    "usr/lib/regalia/e2e-noshell": "f 0755 0:0 " + hashlib.sha256((MODULE / "e2e-noshell").read_bytes()).hexdigest(),
    UNITS + "regalia-e2e-noshell.service": "f 0644 0:0 " + hashlib.sha256((MODULE / "regalia-e2e-noshell.service").read_bytes()).hexdigest(),
    UNITS + "sysinit.target.wants/regalia-e2e-noshell.service": "l 0777 0:0 ../regalia-e2e-noshell.service"}
LIST = "usr/lib/dracut/modules.txt"


def bash(script, *args, **kwargs):
    return subprocess.run(["bash", "-c", "set -euo pipefail\n" + script, "bash", *map(str, args)], capture_output=True, text=True, cwd=ROOT, **kwargs)


class TheDefaultBuild(unittest.TestCase):
    def test_nothing_of_the_test_is_outside_its_steps(self):
        self.assertEqual(len(STEP.findall(BUILDER)), 4, "the module's functions, the module, its inventory, that inventory in --out")
        left = [line for line in STEP.sub("", BUILDER).splitlines()
                if not line.lstrip().startswith("#") and re.search(r"E2E|e2e_|--e2e|boot-initrd|noshell", line)]
        self.assertEqual(left, ['SNAPSHOT="" EPOCH="" OUT="" GO="$CALLER_GO" KEYRING="" ROOT_KEY="" E2E=""', "    --e2e) E2E=yes; shift ;;",
                                '    *) die "unknown argument $1 (--snapshot TIME --root-key FILE --out DIR [--go GO] [--epoch N] [--keyring FILE] [--e2e])" ;;'])

    def test_the_steps_run_only_with_the_option(self):
        steps = STEP.findall(BUILDER)
        stubs = "".join('%s(){ echo "ran %s $*"; }\n' % (name, name) for name in ("e2e_module", "e2e_inventory", "keep_dracut_log", "die", "mv"))
        script = 'E2E="$1" REPO="$PWD" ROOT=/r EPOCH=7 W=/w OUT=/o INVENTORY=committed\n' + steps[0] + stubs + "".join(steps[1:]) \
            + 'echo "INVENTORY=$INVENTORY module=$(type -t e2e_module) name=${E2E_MODULE-}"\n'
        default = bash(script, "")
        self.assertEqual((default.returncode, default.stdout, default.stderr), (0, "INVENTORY=committed module=function name=\n", ""))
        test = bash(script, "yes")
        self.assertEqual((test.returncode, test.stderr), (0, ""))
        self.assertEqual(test.stdout.splitlines()[1:], [
            "ran e2e_module /r 7", "ran e2e_inventory committed /r/tmp/unpacked /w/stage/initrd-inventory.e2e.txt",
            "ran mv /w/stage/initrd-inventory.e2e.txt /o/initrd-inventory.e2e.txt",
            "INVENTORY=/w/stage/initrd-inventory.e2e.txt module=function name=regalia-e2e-noshell"])

    def test_its_modules_inventory_and_outputs_are_pinned(self):
        """What the default build asks dracut for, compares with and leaves in --out, word for word: one dracut command
        for both builds (the image records its arguments), so a change of the production initrd is made here too."""
        self.assertEqual(re.findall(r"^inroot dracut .*$", BUILDER, re.M), [
            'inroot dracut --force --reproducible --nohardlink --no-hostonly --no-hostonly-cmdline --add regalia-unlock '
            '--add-drivers "dm-verity erofs" --kver "$KVER" /tmp/initrd.img \\'])
        default = STEP.sub("", BUILDER)
        self.assertEqual(re.findall(r"modules\.d/([\w-]+)", default), ["90regalia-unlock"] * 3)
        self.assertNotIn("dracut.conf", default)
        self.assertEqual(re.findall(r"^\s*INVENTORY=.*$", default, re.M), ["INVENTORY=deploy/baremetal/initrd/initrd-inventory.txt"])
        self.assertIn('\nfor f in initrd.img regalia-unlock initrd-listing.txt initrd-build.json; do mv "$W/stage/$f" "$OUT/$f"; done\n', default)

    def test_the_record_and_the_reviewed_inventory_name_nothing_of_the_test(self):
        files = re.search(r"^REPO_FILES=\(([^)]*)\)", BUILDER, re.M).group(1)
        self.assertNotIn("boot-initrd", files)
        self.assertNotIn("e2e-noshell", INVENTORY.read_text())

    def test_only_the_boot_test_asks_for_it(self):
        self.assertRegex(UNLOCK, r"(?m)^deploy/baremetal/initrd/build-initrd\.sh --e2e --snapshot ")
        self.assertNotIn("--e2e", (ROOT / "e2e/initrd-reproducible.sh").read_text())
        for workflow in (ROOT / ".github/workflows").glob("*.yml"):
            self.assertNotRegex(workflow.read_text(), r"build-initrd\.sh[^\n]*--e2e", workflow.name)

    def test_the_boot_test_gives_uki_the_test_inventory(self):
        """uki.py's default is the committed one, against which this initrd is refused: every command that judges it is given
        the test's by name."""
        self.assertIn('cp "$W/initrd-build/initrd-inventory.e2e.txt" "$ROOT/tmp/uki/initrd-inventory.txt"\n', UNLOCK)
        self.assertRegex(UNLOCK, r"uki initrd-review --initrd /boot/initrd\.e2e --initrd-inventory /tmp/uki/initrd-inventory\.txt ")
        self.assertIn('\n  ukargs="$ukargs --initrd-inventory /tmp/uki/initrd-inventory.txt"\n', UNLOCK)
        self.assertEqual(len(re.findall(r"(?:\$builder|deploy\.baremetal\.uki sign) \$ukargs ", UNLOCK)), 3)


@unittest.skipUnless(shutil.which("bash") and shutil.which("sha256sum"), "bash and sha256sum are required")
class TheTestInventory(unittest.TestCase):
    MODULES = ["bash", "systemd", "regalia-unlock", "base"]

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = pathlib.Path(d.name)
        self.tree = self.d / "unpacked"
        (self.tree / "usr/lib/dracut").mkdir(parents=True)
        # the real committed inventory, its hash of dracut's module list replaced by the fixture list's
        plain = hashlib.sha256("".join(m + "\n" for m in self.MODULES).encode()).hexdigest()
        text, replaced = re.subn(r"(?m)^(generated dracut f 0644 0:0 usr/lib/dracut/modules\.txt )[0-9a-f]{64}$", r"\g<1>" + plain, INVENTORY.read_text())
        self.assertEqual(replaced, 1)
        self.committed = self.d / "committed.txt"
        self.committed.write_text(text)
        self.out = self.d / "out.txt"

    def derive(self, modules):
        (self.tree / LIST).write_text("".join(m + "\n" for m in modules))
        return bash('. "$1"; e2e_inventory "$2" "$3" "$4" || exit 1', LIB, self.committed, self.tree, self.out)

    def test_it_is_the_committed_one_plus_the_module_s_entries(self):
        modules = self.MODULES[:3] + ["regalia-e2e-noshell"] + self.MODULES[3:]
        done = self.derive(modules)
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "", ""))
        committed, test = uki.load_inventory(self.committed), uki.load_inventory(self.out)
        self.assertEqual({path: test[path] for path in set(test) - set(committed)}, ADDED)
        self.assertEqual(set(committed) - set(test), set())
        self.assertEqual({path for path in committed if committed[path] != test[path]}, {LIST})
        self.assertEqual(test[LIST], "f 0644 0:0 " + hashlib.sha256((self.tree / LIST).read_bytes()).hexdigest())
        # in the order uki.py writes one (initrd_inventory_lines), which inventory_check compares line for line
        rows = [line for line in self.out.read_text().splitlines() if not line.startswith("#")]
        rank = {"ours": 0, "generated": 1, "package": 2}
        self.assertEqual(rows, sorted(rows, key=lambda line: (rank[line.split()[0]], line.split()[5])))

    def test_any_other_difference_of_dracut_s_modules_is_refused(self):
        name = "regalia-e2e-noshell"
        for modules, why in ((self.MODULES, "exactly once"), (self.MODULES + [name, name], "exactly once"),
                             (self.MODULES + [name, "debug"], "not the committed inventory's"),
                             (self.MODULES[1:] + [name], "not the committed inventory's"),
                             (self.MODULES[::-1] + [name], "not the committed inventory's")):
            with self.subTest(modules=modules):
                done = self.derive(modules)
                self.assertEqual(done.returncode, 1)
                self.assertIn(why, done.stderr)

    def test_an_image_without_dracut_s_list_is_refused(self):
        done = bash('. "$1"; e2e_inventory "$2" "$3" "$4" || exit 1', LIB, self.committed, self.tree, self.out)
        self.assertEqual(done.returncode, 1)
        self.assertIn("holds no usr/lib/dracut/modules.txt", done.stderr)

    def test_no_line_of_the_committed_one_is_dropped(self):
        with open(self.committed, "a") as f:
            f.write("unclassified - f 0644 0:0 usr/lib/of-another-class " + "0" * 64 + "\n")
        done = self.derive(self.MODULES + ["regalia-e2e-noshell"])
        self.assertEqual(done.returncode, 1)
        self.assertIn("plus three entries", done.stderr)


@unittest.skipUnless(shutil.which("bash"), "bash is required")
class TheModule(unittest.TestCase):
    def test_it_installs_exactly_the_entries_the_test_inventory_adds(self):
        stubs = ('inst_multiple(){ echo "tools $*"; }\n'
                 'inst_simple(){ mkdir -p "$initdir$(dirname "$2")"; cp -p "$1" "$initdir$2"; }\n')
        with tempfile.TemporaryDirectory() as d:
            done = bash('initdir="$1" moddir="$2" systemdsystemunitdir=/usr/lib/systemd/system\n' + stubs + '. "$2/module-setup.sh"; install', d, MODULE)
            self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "tools sh readlink sed sleep\n", ""))
            found = {os.path.relpath(os.path.join(at, name), d) for at, _, names in os.walk(d) for name in names}
            self.assertEqual(found, set(ADDED))
            link = os.path.join(d, UNITS, "sysinit.target.wants/regalia-e2e-noshell.service")
            self.assertEqual(os.readlink(link), "../regalia-e2e-noshell.service")
            self.assertTrue(os.path.isfile(link), "the link resolves")
        # the directory the link goes in is the production image's own, so the module adds no directory entry
        self.assertIn(UNITS + "sysinit.target.wants", uki.load_inventory(INVENTORY))

    def test_dracut_takes_it_only_when_asked(self):
        for found, answer in (("true", 255), ("false", 1)):
            with self.subTest(binaries=found):
                self.assertEqual(bash('require_binaries(){ %s; }\n. "$1/module-setup.sh"; check' % found, MODULE).returncode, answer)

    @unittest.skipUnless(shutil.which("install") and os.uname().sysname == "Linux", "GNU install is required")
    def test_the_root_tree_gets_the_module_and_the_one_line_that_asks_for_it(self):
        with tempfile.TemporaryDirectory() as d:
            done = bash('. "$1"; e2e_module "$2" 1000000000', LIB, d)
            self.assertEqual((done.returncode, done.stderr), (0, ""))
            tree = {str(p.relative_to(d)): p for p in pathlib.Path(d).rglob("*") if p.is_file()}
            module, conf = "usr/lib/dracut/modules.d/91regalia-e2e-noshell/", "usr/lib/dracut/dracut.conf.d/91-regalia-e2e-noshell.conf"
            self.assertEqual({path: p.stat().st_mode & 0o777 for path, p in tree.items() if path != conf},
                             {module + "module-setup.sh": 0o755, module + "e2e-noshell": 0o755, module + "regalia-e2e-noshell.service": 0o644})
            self.assertEqual(tree[conf].read_text(), 'add_dracutmodules+=" regalia-e2e-noshell "\n')
            self.assertEqual({p.stat().st_mtime for p in tree.values()}, {1000000000.0})


if __name__ == "__main__":
    unittest.main()
