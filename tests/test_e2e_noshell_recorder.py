"""The boot test's no-shell recorder (e2e/lib/boot-initrd/91regalia-e2e-noshell/e2e-noshell), run as the test initrd
runs it, by sh, over a FIXTURE /proc: which processes it calls an interactive shell or a login, and that whatever it
cannot read or parse is never "none". The facts of /proc it rests on are pinned from the kernel's documentation
(Documentation/filesystems/proc.rst, Table 1-4; proc_pid_stat(5), proc_pid_comm(5), proc_pid_cmdline(5)), and from the
kernel itself: tty_nr is field 7 of /proc/PID/stat, comm holds the program's name cut to 15 bytes, and cmdline its
arguments, each ended by a NUL. No guest and no root needed."""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
RECORDER = ROOT / "e2e/lib/boot-initrd/91regalia-e2e-noshell/e2e-noshell"
TTYS0 = 4 << 8 | 64                 # ttyS0, device 4:64, as tty_nr states it
SHELLS = ("sh", "dash", "bash", "rbash", "ash", "busybox", "ksh", "mksh", "zsh", "csh", "tcsh", "fish")
LOGINS = ("agetty", "getty", "mingetty", "login", "sulogin", "systemd-sulogin")


def stat_line(pid, comm, tty=0, state="S", others=77):
    """/proc/PID/stat as the kernel writes it: 52 fields. (1) pid (2) comm, in parentheses (3) state (4) ppid (5) pgrp
    (6) session (7) tty_nr (8) tpgid (9) flags ... Every field but tty_nr is `others`, so reading another one shows."""
    return "%d (%s) %s %d %d %d %d " % (pid, comm, state, others, others, others, tty) + " ".join([str(others)] * 45) + "\n"


@unittest.skipUnless(sys.platform == "linux", "GNU sed is required, as in the initrd")
class Recorder(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.proc = pathlib.Path(d.name)
        self.process(1, "systemd", argv=("/init",))
        (self.proc / "self").mkdir()                    # /proc's other entries are not processes
        (self.proc / "meminfo").write_text("MemTotal: 1 kB\n")

    def process(self, pid, comm, tty=0, state="S", stdin="/dev/null", stat=None, others=77, argv=None):
        """`argv`: its arguments, by default its name alone (a bare shell); () for a process that has none to show."""
        where = self.proc / str(pid)
        (where / "fd").mkdir(parents=True)
        (where / "comm").write_text(comm + "\n")
        (where / "stat").write_text(stat_line(pid, comm, tty, state, others) if stat is None else stat)
        (where / "cmdline").write_text("".join(arg + "\0" for arg in ((comm,) if argv is None else argv)))
        if stdin is not None:
            os.symlink(stdin, where / "fd/0")
        return where

    def said(self):
        done = subprocess.run(["sh", str(RECORDER), "--once", str(self.proc)], capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        found = re.fullmatch(r"REGALIA-E2E-NOSHELL initrd=(\S+)\n", done.stdout)
        self.assertIsNotNone(found, done.stdout)
        return found.group(1)

    def test_an_initrd_with_no_shell_says_none(self):
        self.process(2, "kthreadd", stdin=None, argv=())                    # a kernel thread has no descriptors, and no arguments
        self.process(310, "regalia-unlock")
        self.process(320, "systemd-tty-ask", tty=TTYS0, stdin="/dev/console")   # the password agent, on the console
        # dracut's script that reboots, run by sh: as "sh", and under the script's own name, which is what the kernel gives a
        # "#!" script started by its path (ThisKernel)
        script = ("/bin/sh", "/usr/bin/dracut-emergency")
        self.process(330, "sh", tty=TTYS0, stdin="/dev/console", argv=script)
        self.process(331, "dracut-emergenc", tty=TTYS0, stdin="/dev/console", argv=script)
        self.process(340, "sh", argv=("/bin/sh", "-c", "echo x"))           # a unit's sh -c
        self.process(350, "sh", stdin="pipe:[4242]", argv=("sh", "-c", "read -r x"))
        self.assertEqual(self.said(), "none")

    def test_a_shell_given_its_commands_is_not_interactive_even_on_a_terminal(self):
        given = [("sh", ("/bin/sh", "/usr/bin/dracut-cmdline")), ("sh", ("sh", "/usr/lib/dracut/hooks/x.sh", "-i")), ("sh", ("sh", "-c", "cat")),
                 ("dash", ("dash", "-e", "/x")), ("sh", ("sh", "-ec", "one\n-i\ntwo")), ("bash", ("bash", "-o", "errexit", "/x")),
                 ("bash", ("bash", "--rcfile", "/r", "/x")), ("ash", ("ash", "--", "/x")), ("bash", ("bash", "-lc", "x")),
                 ("busybox", ("busybox", "sh", "-c", "x")), ("busybox", ("busybox", "sleep", "1"))]
        for name, argv in given:
            for terminal in ({"tty": TTYS0}, {"stdin": "/dev/console"}):
                with self.subTest(argv=argv, terminal=terminal):
                    where = self.process(100, name, argv=argv, **terminal)
                    self.assertEqual(self.said(), "none")
                    shutil.rmtree(where)

    def test_a_shell_that_reads_its_commands_is_interactive_whatever_its_input(self):
        reads = [("sh", ("sh",)), ("sh", ("-sh",)), ("sh", ("/bin/sh", "-i")), ("sh", ("sh", "-l")), ("sh", ("sh", "-s")), ("sh", ("sh", "-i", "-l")),
                 ("bash", ("bash", "-il")), ("bash", ("bash", "--login")), ("sh", ("sh", "-s", "word")), ("sh", ("sh", "-i", "-c", "x")),
                 ("bash", ("bash", "-o", "vi")), ("sh", ("sh", "-x")), ("sh", ("sh", "/dev/console")), ("sh", ("sh", "/proc/self/fd/0")),
                 ("busybox", ("busybox", "sh")), ("busybox", ("sh", "-i"))]
        for name, argv in reads:
            for place, said in (({"tty": TTYS0}, "(tty)"), ({"stdin": "/dev/console"}, "(console)"), ({"stdin": "pipe:[4242]"}, "")):
                with self.subTest(argv=argv, place=place):
                    where = self.process(100, name, argv=argv, **place)
                    self.assertEqual(self.said(), name + said)
                    shutil.rmtree(where)

    def test_an_argument_is_one_argument_whatever_it_holds(self):
        """An argument may be empty or hold a newline, or the "|" the recorder itself puts between two: none of these may
        make one argument two, or none, and so move an option out of its place."""
        for argv, said in ((("bash", "--rcfile", "/tmp/rc\nextra", "-i"), "bash(tty)"), (("bash", "--rcfile", "/tmp/rc|extra", "-i"), "bash(tty)"),
                           (("bash", "--rcfile", "", "-i", "/x"), "bash(tty)"), (("", "-i", "/x"), "bash(tty)"), (("",), "bash(tty)"),
                           (("bash", "--rcfile", "/r\n-i", "/x"), "none"), (("bash", "--rcfile", "/r|-i", "/x"), "none"),
                           (("bash", "/x\ny", "-i"), "none"), (("bash", "-c", "", "-i"), "none")):
            with self.subTest(argv=argv):
                where = self.process(100, "bash", tty=TTYS0, argv=argv)
                self.assertEqual(self.said(), said)
                shutil.rmtree(where)

    def test_a_script_run_by_its_path_is_judged_by_its_interpreter_s_arguments(self):
        """The kernel gives a "#!" script the SCRIPT's name as comm, and as its arguments the interpreter, the one argument of
        its "#!" line if there is one, the script's path, and the script's own arguments."""
        path = "/usr/bin/console-helper"
        for argv, said in ((("/bin/sh", "-s", path), "sh"), (("/bin/bash", "-i", path), "bash"), (("/usr/bin/dash", "-es", path, "word"), "dash"),
                           (("-sh",), "sh"), (("/bin/sh", path), None), (("/bin/sh", "-e", path), None), (("/bin/sh", path, "-s", "-i"), None),
                           (("/bin/busybox", "sh", path), None), (("/usr/bin/python3", "-s", path), None), ((path, "-i"), None)):
            for place, how in (({"tty": TTYS0}, "(tty)"), ({"stdin": "/dev/console"}, "(console)"), ({"stdin": "pipe:[4242]"}, "")):
                with self.subTest(argv=argv, place=place):
                    where = self.process(100, "console-helper", argv=argv, **place)
                    self.assertEqual(self.said(), said + how if said else "none")
                    shutil.rmtree(where)

    def test_a_program_whose_arguments_cannot_be_read_is_never_none(self):
        # its name is no shell's, but what runs it may be one
        where = self.process(100, "console-helper", argv=("/bin/sh", "/usr/bin/console-helper"))
        self.assertEqual(self.said(), "none")
        (where / "cmdline").unlink()
        self.assertEqual(self.said(), "unreadable")
        (where / "cmdline").mkdir()                     # unreadable for root too
        self.assertEqual(self.said(), "unreadable")

    def test_every_login_program_is_one_whatever_its_terminal(self):
        for pid, name in enumerate(LOGINS, 100):
            with self.subTest(name=name):
                where = self.process(pid, name)
                self.assertEqual(self.said(), name)
                shutil.rmtree(where)

    def test_a_shell_with_a_controlling_terminal_is_interactive(self):
        for pid, name in enumerate(SHELLS, 100):
            for tty in (TTYS0, 4 << 8 | 1, 136 << 8, -1):
                with self.subTest(name=name, tty=tty):
                    where = self.process(pid, name, tty=tty)
                    self.assertEqual(self.said(), name + "(tty)")
                    shutil.rmtree(where)

    def test_a_shell_reading_the_console_with_no_controlling_terminal_is_interactive(self):
        """/dev/console never becomes a controlling terminal, so such a shell ("can't access tty; job control turned
        off") has tty_nr 0: the field alone would pass it."""
        for pid, stdin in enumerate(("/dev/console", "/dev/ttyS0", "/dev/tty1", "/dev/pts/0", "/dev/hvc0"), 100):
            with self.subTest(stdin=stdin):
                where = self.process(pid, "sh", stdin=stdin)
                self.assertEqual(self.said(), "sh(console)")
                shutil.rmtree(where)

    def test_tty_nr_is_field_7(self):
        # every other field non-zero and field 7 zero: no terminal; field 7 alone non-zero: a terminal
        fields = stat_line(100, "sh").split()
        self.assertEqual((len(fields), fields[6], set(fields[3:6] + fields[7:])), (52, "0", {"77"}))
        self.process(100, "sh")
        self.assertEqual(self.said(), "sh")
        self.process(101, "sh", tty=TTYS0, others=0)
        self.assertEqual(self.said(), "sh,sh(tty)")

    def test_the_fields_are_counted_from_the_last_parenthesis(self):
        # comm may hold spaces and parentheses, and be changed between the two reads
        self.process(100, "sh", stat=stat_line(100, "a) S 1 2 3 4 (b"))
        self.assertEqual(self.said(), "sh")
        self.process(101, "sh", stat=stat_line(101, "a) S 0 0 0 0 (b", tty=TTYS0))
        self.assertEqual(self.said(), "sh,sh(tty)")

    def test_comm_is_the_name_cut_to_15_bytes(self):
        """TASK_COMM_LEN is 16 with the NUL: a longer name in the recorder's lists would never match."""
        self.assertEqual(("systemd-sulogin-shell"[:15], "dracut-emergency"[:15], "systemd-tty-ask-password-agent"[:15]),
                         ("systemd-sulogin", "dracut-emergenc", "systemd-tty-ask"))
        arms = re.findall(r"^    ([a-z|-]+)\)", RECORDER.read_text(), re.M)
        listed = {name for arm in arms for name in arm.split("|")}
        self.assertEqual(listed, set(SHELLS) | set(LOGINS))
        self.assertLessEqual(max(map(len, listed)), 15)

    def test_a_process_that_cannot_be_read_or_parsed_is_never_none(self):
        def lose(name):
            return lambda where: (where / name).unlink()

        def put(name, text):
            return lambda where: (where / name).write_text(text)

        def directory(name):                            # unreadable for root too, which a file's mode is not
            def replace(where):
                (where / name).unlink()
                (where / name).mkdir()
            return replace
        broken = {"no comm": lose("comm"), "comm not readable": directory("comm"), "empty comm": put("comm", ""), "blank comm": put("comm", "\n"),
                  "comm with no end": put("comm", "sh"), "no stat": lose("stat"), "empty stat": put("stat", ""),
                  "stat with no name": put("stat", "100 S 1 1 1 0 1\n"), "stat cut before tty_nr": put("stat", "100 (sh) S 1 1 1\n"),
                  "stat cut at tty_nr": put("stat", "100 (sh) S 1 1 1 0\n"), "tty_nr not a number": put("stat", "100 (sh) S 1 1 1 x 1 1\n"),
                  "state not a letter": put("stat", "100 (sh) 1 1 1 1 0 1 1\n"),
                  "no cmdline": lose("cmdline"), "cmdline not readable": directory("cmdline"), "empty cmdline": put("cmdline", "")}
        for what, damage in broken.items():
            with self.subTest(what):
                where = self.process(100, "sh", argv=("sh", "-c", "x"))
                self.assertEqual(self.said(), "none")
                damage(where)
                self.assertEqual(self.said(), "unreadable")
                shutil.rmtree(where)
        self.process(100, "sh", stdin=None)             # an interactive one, reading from what cannot be told
        self.assertEqual(self.said(), "unreadable")

    def test_an_unreadable_process_hides_no_shell(self):
        (self.process(100, "sh") / "comm").unlink()
        self.process(101, "bash", tty=TTYS0)
        self.process(102, "sulogin")
        self.process(103, "bash", tty=TTYS0)
        self.assertEqual(self.said(), "unreadable,bash(tty),sulogin")

    def test_a_shell_that_has_ended_offers_nothing(self):
        # a zombie waits for its parent: no descriptors, no arguments, and no terminal; one that still names its terminal had one
        self.process(100, "sh", state="Z", stdin=None, argv=())
        self.assertEqual(self.said(), "none")
        self.process(101, "sh", state="Z", stdin=None, tty=TTYS0, argv=())
        self.assertEqual(self.said(), "sh(tty)")

    def test_a_proc_that_is_not_there_is_never_none(self):
        shutil.rmtree(self.proc / "1")
        self.assertEqual(self.said(), "unscannable")
        self.process(100, "regalia-unlock")             # processes, but not PID 1: not the whole of /proc
        self.assertEqual(self.said(), "unscannable")

    def test_the_service_repeats_and_keeps_what_it_saw(self):
        """The loop's own shape, read: it scans to the console again and again and once more when stopped, and nothing
        clears what was seen."""
        text = RECORDER.read_text()
        self.assertIn("\ntrap 'scan > /dev/console; exit 0' TERM\nwhile :; do\n  scan > /dev/console\n  sleep 1\ndone\n", text)
        self.assertEqual(re.findall(r'^\s*seen=.*$', text, re.M), ['seen=""'])
        self.assertLess(text.index('\nseen=""\n'), text.index("\nscan(){"))
        unit = (RECORDER.parent / "regalia-e2e-noshell.service").read_text().splitlines()
        for line in ("DefaultDependencies=no", "Before=sysinit.target", "IgnoreOnIsolate=yes", "Conflicts=initrd-switch-root.target shutdown.target",
                     "Type=exec", "ExecStart=/usr/lib/regalia/e2e-noshell"):
            self.assertIn(line, unit)


@unittest.skipUnless(sys.platform == "linux", "this kernel's own /proc")
class ThisKernel(unittest.TestCase):
    """The same facts from the running kernel, on processes of the test's own."""

    def start(self, argv, terminal=None, typed=b""):
        """Starts argv, its standard input a pipe (given `typed`) or, as its controlling terminal, `terminal` (a pty's slave)."""
        def control():
            import fcntl
            import termios
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        process = subprocess.Popen(argv, stdin=subprocess.PIPE if terminal is None else terminal, stdout=subprocess.PIPE,
                                   preexec_fn=None if terminal is None else control)

        def end():
            process.kill()
            process.communicate()
        self.addCleanup(end)
        if typed:
            process.stdin.write(typed)
            process.stdin.flush()
        self.assertEqual(process.stdout.read(1), b"+")          # it runs: comm and stat are its own
        return process

    def terminal(self):
        """A new pseudo-terminal's two ends, and the tty_nr of a process it controls: proc_pid_stat(5) has the device's minor
        in bits 31-20 and 7-0, its major in 15-8."""
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        device = os.fstat(slave).st_rdev
        major, minor = os.major(device), os.minor(device)
        return master, slave, minor & 0xff | major << 8 | (minor & ~0xff) << 12

    def judged(self, process):
        """The recorder on that one process, beside a PID 1 of the fixture's (in a container the real one may be a shell)."""
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(d + "/1")
            pathlib.Path(d + "/1/comm").write_text("systemd\n")
            pathlib.Path(d + "/1/cmdline").write_text("/init\0")
            os.symlink("/proc/%d" % process.pid, d + "/%d" % process.pid)
            return subprocess.run(["sh", str(RECORDER), "--once", d], capture_output=True, text=True).stdout

    def test_tty_nr_comm_and_cmdline(self):
        with tempfile.TemporaryDirectory() as d:
            script = pathlib.Path(d) / "regalia-a-name-longer-than-comm"
            script.write_text("#!/bin/sh\nprintf +\nread -r line\n")
            script.chmod(0o755)
            bare, shell = b"printf +\n", r"(sh|dash|bash|busybox)"
            # (its arguments, what is typed to it, its comm, the verdict on a terminal, the verdict on a pipe)
            for argv, typed, comm, on_terminal, on_pipe in (
                    ([str(script)], b"", script.name[:15], "none", "none"),     # a "#!" script by its path: comm is the SCRIPT's name
                    (["sh", str(script)], b"", None, "none", "none"),           # ... and given to sh: the shell's
                    (["sh", "-c", "printf +; read -r line; :"], b"", None, "none", "none"),
                    (["sh"], bare, None, shell + r"\(tty\)", shell), (["sh", "-s"], bare, None, shell + r"\(tty\)", shell)):
                for controlled in (True, False):
                    with self.subTest(argv=argv, controlled=controlled):
                        master, slave, tty = self.terminal()
                        if controlled:
                            os.write(master, typed)
                            process = self.start(argv, slave)
                        else:
                            process = self.start(argv, typed=typed)
                        proc = pathlib.Path("/proc/%d" % process.pid)
                        self.assertEqual(int((proc / "stat").read_text().rpartition(")")[2].split()[7 - 3]), tty if controlled else 0)
                        if comm:
                            self.assertEqual((proc / "comm").read_text(), comm + "\n")
                            self.assertEqual((proc / "cmdline").read_text(), "/bin/sh\0" + str(script) + "\0")
                        self.assertRegex(self.judged(process), "^REGALIA-E2E-NOSHELL initrd=%s\n$" % (on_terminal if controlled else on_pipe))

    def test_a_script_whose_interpreter_reads_its_input(self):
        """"#!/bin/sh -s": the kernel says the script's name in comm, and the shell reads its commands from its input."""
        with tempfile.TemporaryDirectory() as d:
            script = pathlib.Path(d) / "console-helper"
            script.write_text("#!/bin/sh -s\n")
            script.chmod(0o755)
            process = self.start([str(script)], typed=b"printf +\n")
            proc = pathlib.Path("/proc/%d" % process.pid)
            self.assertEqual((proc / "comm").read_text(), "console-helper\n")
            self.assertEqual((proc / "cmdline").read_text(), "/bin/sh\0-s\0" + str(script) + "\0")
            self.assertEqual(self.judged(process), "REGALIA-E2E-NOSHELL initrd=sh\n")


if __name__ == "__main__":
    unittest.main()
