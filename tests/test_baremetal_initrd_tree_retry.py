"""deploy/baremetal/initrd/tree-retry.sh (#503): build-initrd.sh and build-rootfs.sh build their trees through
retry_tree, which tries mmdebstrap again into a new tree when, and only when, apt failed to fetch.

A stand-in mmdebstrap (a script given the tree's target) answers as the real one does: run 37395663372's TLS reset, or
another failure, or a tree. It records each attempt, and whether the target still held the previous attempt's files
when it started, which a retry must never build on."""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "..", "deploy", "baremetal", "initrd", "tree-retry.sh")
RESET = ("E: Failed to fetch https://snapshot.debian.org/archive/debian/20261003T121500Z/pool/main/s/systemd/"
         "libudev1_257.13-1%7edeb13u1_amd64.deb  OpenSSL system call error: error:00000000:lib(0)::reason(0) - openssl "
         "(104: Connection reset by peer) [IP: 146.75.38.132 443]\nE: Unable to fetch some archives, maybe run apt-get "
         "update or try with --fix-missing?\nE: mmdebstrap failed to run")
URL = ("https://snapshot.debian.org/archive/debian/20261003T121500Z/pool/main/s/systemd/"
       "libudev1_257.13-1%7edeb13u1_amd64.deb")

STAND_IN = r'''#!/bin/bash
# the stand-in mmdebstrap: $1 the target; answers $ANSWERS' next line (ok, reset, archives, other)
target="$1"
n=$(( $(wc -l < "$LEDGER") + 1 ))
leftover=no; [ -e "$target/half-fetched" ] && leftover=yes
echo "attempt $n leftover=$leftover" >> "$LEDGER"
mkdir -p "$target" && touch "$target/half-fetched"
answer="$(sed -n "${n}p" "$ANSWERS")"
case "$answer" in
  ok) touch "$target/tree-done"; echo "I: success"; exit 0 ;;
  reset) printf '%s\n' "$RESET" >&2; exit 1 ;;
  archives) echo "E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?" >&2; exit 1 ;;
  *) echo "E: Package 'no-such-package' has no installation candidate" >&2; exit 1 ;;
esac
'''


class BuilderDescriptors(unittest.TestCase):
    def test_both_builders_close_inherited_fds_before_the_first_mmdebstrap(self):
        for builder in ("image/build-rootfs.sh", "initrd/build-initrd.sh"):
            with self.subTest(builder=builder):
                with open(os.path.join(HERE, "..", "deploy", "baremetal", builder), encoding="utf-8") as f:
                    code = "".join(line for line in f if not line.lstrip().startswith("#"))
                before, call, _ = code.partition("mmdebstrap --")
                self.assertTrue(call, "expected a mmdebstrap invocation")
                self.assertIn('. "$REPO/deploy/baremetal/initrd/tree-retry.sh"\nclose_inherited_fds\n', before)

    def test_the_guard_closes_live_descriptors_above_stderr(self):
        with open(LIB, encoding="utf-8") as f:
            code = "".join(line for line in f if not line.lstrip().startswith("#"))
        _, definition, body = code.partition("\nclose_inherited_fds(){\n")
        self.assertTrue(definition, "missing descriptor cleanup")
        guard = body.partition("\n}")[0]
        self.assertIn("for path in /proc/self/fd/[0-9]*; do", guard)
        self.assertIn('fd="${path##*/}"', guard)
        self.assertIn("[[ $fd == [012] || ! -L $path ]] && continue", guard)
        self.assertIn("exec {fd}>&- || die", guard)


@unittest.skipUnless(os.path.isdir("/proc/self/fdinfo") and shutil.which("bash"), "Linux fdinfo and bash are required")
class CloseInheritedFds(unittest.TestCase):
    def run_guard(self, body):
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".sh") as script:
            script.write('set -euo pipefail\ndie(){ echo "$*" >&2; exit 2; }\n. "$1"\n')
            script.write(body)
            script.flush()
            done = subprocess.run(["bash", script.name, LIB], stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.splitlines()

    def test_closes_single_and_multi_digit_fds_and_keeps_stdio(self):
        result = self.run_guard(r'''
exec 3</dev/null 22</dev/null
[[ -L /proc/self/fd/3 && -L /proc/self/fd/22 ]] || die "could not open both descriptors"
close_inherited_fds
for n in 0 1 2 3 22; do
  if [[ -L /proc/self/fd/$n ]]; then echo "$n open"; else echo "$n closed"; fi
done
''')
        self.assertEqual(result, ["0 open", "1 open", "2 open", "3 closed", "22 closed"])

    def test_keeps_bash_close_on_exec_script_fd(self):
        result = self.run_guard(r'''
script_fd=""
for path in /proc/self/fd/*; do
  [[ $path -ef "$0" ]] || continue
  while read -r key flags; do
    if [[ $key == flags: ]] && (( 8#$flags & 02000000 )); then
      script_fd=$path
      break 2
    fi
  done < "/proc/self/fdinfo/${path##*/}"
done
[[ -n "$script_fd" ]] || die "no close-on-exec descriptor for the script"
close_inherited_fds
if [[ $script_fd -ef "$0" ]]; then echo "script open"; else echo "script closed"; fi
''')
        self.assertEqual(result, ["script open"])


@unittest.skipUnless(shutil.which("bash"), "bash is required")
class RetryTree(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.stand_in = os.path.join(self.d, "mmdebstrap")
        with open(self.stand_in, "w") as f:
            f.write(STAND_IN)
        os.chmod(self.stand_in, 0o755)
        self.ledger, self.answers = os.path.join(self.d, "ledger"), os.path.join(self.d, "answers")
        open(self.ledger, "w").close()
        self.target, self.log = os.path.join(self.d, "root"), os.path.join(self.d, "mmdebstrap.log")

    def run_tree(self, answers, target=None, base=None):
        """retry_tree as build-initrd.sh calls it, under its set -euo pipefail, TREE_RETRY_BASE the builder's W (here
        the test's directory): (exit, stderr, the attempts)."""
        with open(self.answers, "w") as f:
            f.write("\n".join(answers) + "\n")
        script = ('set -euo pipefail; . "$LIB"; retry_tree "$LOG" "$TARGET" "$STAND_IN" "$TARGET" '
                  '|| { echo "die: mmdebstrap failed" >&2; exit 2; }; echo built')
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env={
            "PATH": "/usr/bin:/bin", "LIB": LIB, "LOG": self.log, "TARGET": self.target if target is None else target,
            "STAND_IN": self.stand_in, "LEDGER": self.ledger, "ANSWERS": self.answers, "RESET": RESET,
            "TREE_RETRY_WAITS": "0 0", "TREE_RETRY_BASE": self.d if base is None else base})
        with open(self.ledger) as f:
            return done.returncode, done.stderr, f.read().splitlines()

    def test_one_tls_reset_is_tried_again_into_a_new_tree(self):
        code, err, attempts = self.run_tree(["reset", "ok"])
        self.assertEqual(code, 0, err)
        self.assertEqual(attempts, ["attempt 1 leftover=no", "attempt 2 leftover=no"])   # the failed tree was removed
        self.assertIn("retry_tree: attempt 1 failed to fetch %s; attempt 2 of 3 in 0s, into a new tree" % URL, err)
        self.assertTrue(os.path.exists(os.path.join(self.target, "tree-done")))

    def test_unable_to_fetch_alone_is_a_fetch_failure_too(self):
        """apt's summary line without a 'Failed to fetch' before it: retried, and the message says no URL was named."""
        code, err, attempts = self.run_tree(["archives", "ok"])
        self.assertEqual((code, len(attempts)), (0, 2), err)
        self.assertIn("attempt 1 failed to fetch an archive;", err)

    def test_any_other_failure_is_refused_at_once(self):
        code, err, attempts = self.run_tree(["other", "ok"])
        self.assertEqual(code, 2, err)
        self.assertIn("die: mmdebstrap failed", err)
        self.assertEqual(attempts, ["attempt 1 leftover=no"])                   # never tried again
        self.assertNotIn("retry_tree:", err)
        with open(self.log) as f:
            self.assertIn("has no installation candidate", f.read())          # the caller's tail shows the real error

    def test_three_fetch_failures_end_the_build(self):
        code, err, attempts = self.run_tree(["reset", "reset", "reset", "ok"])
        self.assertEqual(code, 2, err)
        self.assertEqual(len(attempts), 3)                                       # bounded: never a fourth
        self.assertEqual(err.count("retry_tree: attempt"), 2)

    def test_a_target_not_strictly_inside_the_builder_s_directory_is_refused_and_nothing_is_removed(self):
        """b9 on #575: a pattern on the target alone admitted // and /. (both /) and /root (what "$W/root" is with W set but
        empty). The target, resolved, must lie strictly inside TREE_RETRY_BASE; anything else is refused before any rm."""
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, True)
        with open(os.path.join(outside, "keep"), "w") as f:
            f.write("not the build's")
        for target in ("", "/", "//", "/.", "/root", "relative/root", self.d, self.d + "/", self.d + "/root/../..",
                       outside, os.path.join(outside, "root")):
            with self.subTest(target=target):
                open(self.ledger, "w").close()
                code, err, attempts = self.run_tree(["ok"], target=target)
                self.assertEqual(code, 2, err)
                self.assertIn("nothing is removed", err)
                self.assertEqual(attempts, [])                                   # mmdebstrap never ran, no rm either
        self.assertTrue(os.path.exists(os.path.join(outside, "keep")))
        self.assertTrue(os.path.isdir(self.d))

    def test_a_base_that_is_missing_or_root_is_refused(self):
        for base in ("", "/", os.path.join(self.d, "no-such-directory")):
            with self.subTest(base=base):
                open(self.ledger, "w").close()
                code, err, attempts = self.run_tree(["ok"], base=base)
                self.assertEqual(code, 2, err)
                self.assertIn("TREE_RETRY_BASE must name the builder's own directory", err)
                self.assertEqual(attempts, [])

    def test_a_target_written_another_way_inside_the_base_is_the_same_tree(self):
        """realpath -m: a trailing slash or a ./ inside the base is still the base's tree, removed and rebuilt there."""
        code, err, attempts = self.run_tree(["reset", "ok"], target=self.d + "/./root/")
        self.assertEqual((code, attempts), (0, ["attempt 1 leftover=no", "attempt 2 leftover=no"]), err)

if __name__ == "__main__":
    unittest.main()
