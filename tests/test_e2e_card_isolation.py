"""Every e2e script that drives a REAL card through OpenSC sees only its own cards and presents a PIN only
behind a serial gate (regalia-kms#174).

OpenSC with its defaults enumerates every reader on the bench: it probes the other cards, leaves a
YubiKey's PIV applet selected (three PIV PIN tries were lost that way on 2026-10-02), and numbers slots
over all readers, so a login "on the same slot" can reach another card after a reader leaves
(DENK0404380 slid into DENK0404144's slot 0x4, measured). So a script that runs pkcs11-tool,
sc-hsm-tool, opensc-tool or pkcs15-tool against real cards must

  * ISOLATE: give OpenSC a configuration that shows only the cards under test (e2e/lib/bench_cards.sh's
    bench_isolate, or e2e/lib/opensc_isolate.py directly), or one that shows no card at all; and
  * GATE: every line that can present a PIN, the SO-PIN, or initialise a card is preceded, within a few
    lines, by a serial gate (bench_gate, or a drill's gate/target_ok/p11l/hsm_login), or calls a helper
    whose own body is gated.

This reads the scripts. It cannot prove a gate is correct; it proves no PIN line was written without one.
"""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
E2E = ROOT / "e2e"

TOOLS = re.compile(r"(?<![\w/.-])(pkcs11-tool|sc-hsm-tool|opensc-tool|pkcs15-tool|pkcs15-init|opensc-explorer)\b")
# What presents a PIN, an SO-PIN, a PIN file, or initialises a card, in every spelling these scripts use
# or could: the tools' own flags, the ceremony helpers, a PIN handed to a Go test or a systemd unit.
PIN = re.compile(r"--login\b|--pin\b|--so-pin\b|--new-pin\b|--change-pin\b|--unlock-pin\b|--unblock-pin\b|--puk\b"
                 r"|--init-token\b|--initialize\b|--pin-file\b|--wrap-key\b|--unwrap-key\b|\bpkcs15-init\b|\bopensc-explorer\b"
                 r"|sc-hsm-pty\.py|\"\$SEAL\"|LoadCredential(Encrypted)?="
                 r"|\bsystemctl\s+(re)?start\b|\bsystemctl\s+enable\s+--now\b|--verify-pin\b"
                 r"|\b(pkcs11-tool|\$P11|\$\{P11\})\b[^;|&]*\s-l\b|\s-p\s+env:")
# A PIN handed to one command in its environment, in ANY variable whose name has PIN as a word (NK_PIN, SO_PIN,
# REGALIA_X_PIN, PIN; not KEYPIN), not only REGALIA_*: a Go test or a unit reads it from there (#225). Searched
# on the view with every quoted string blanked to one word, so a quoted value is one token and only an
# assignment followed by a command word is one; reading a PIN into a shell variable is not presenting it.
# One shell word on the lexed view (see LEXED_WORD below, the same pattern)
_LEXED_WORD = r'(?:[^\s"$]|"[^"\n]*"|\$\([^)\n]*\)|\$(?!\())+'
# A prefix's value on the lexed view: one lexed word that a ; & | does not end inside (pass=0; fail=0 is no prefix)
_PREFIX_VALUE = r'(?:[^\s"$;&|]|"[^"\n]*"|\$\([^)\n]*\)|\$(?!\())+'
PIN_PREFIX = re.compile(r"(?<![\w$-])(?<!export )([A-Za-z_]\w*)=[^\s;&|]*\s+(?=[^\s;&|#)])")


# PIN_PREFIX for the lexed view, tried at every position: the value is one lexed word (a quoted string or a "$( … )"
# with its spaces), so NK_PIN="$(cat f)" ./tool inside a "$( … )" is a prefix there and not cut at the first space
PIN_PREFIX_AT = re.compile(r"(?=(?P<all>(?<![\w$-])(?<!export )(?P<name>[A-Za-z_]\w*)=(?:" + _PREFIX_VALUE
                           + r")?\s+(?=[^\s;&|#)])))")


def pin_at(line, bare_line, lexed_line=None):
    """The first PIN use on a line: PIN (on the line) or PIN_PREFIX (on its blanked view, same positions). And
    PIN_PREFIX on the LEXED view too (quoted_blanked: "…" blanked, but code inside a quoted "$( … )" kept as code):
    the blanked view blanks a whole "$( … )", so out="$(NK_PIN="$P" tool …)" held no PIN line at all (#675)."""
    prefixes = [m for m in PIN_PREFIX.finditer(bare_line) if pin_name(m.group(1))]
    # on the lexed view at EVERY position (out="$(NK_PIN=… is one word there, and a match of it would hide the prefix
    # inside); an assignment OF a "$( … )" (PIN="$(openssl rand …)") would read as a prefix, so a match there counts
    # only when its value is closed
    if lexed_line is not None:
        prefixes += [m for m in PIN_PREFIX_AT.finditer(lexed_line) if pin_name(m.group("name"))
                     and m.group("all").count("(") == m.group("all").count(")")]
    prefixes.sort(key=lambda m: m.start())
    found = [m for m in [PIN.search(line)] + prefixes[:1] if m]
    return min(found, key=lambda m: m.start()) if found else None


# The serial gates. bench_gate (e2e/lib/bench_cards.sh), target_ok (the #62 suites) and yk_gate (a
# YubiKey named by serial). A drill's wrapper is a gate only through gated_functions.
GATES = ("bench_gate", "target_ok")
# A YubiKey named by serial and checked on the bus: the primitive itself, so a helper that wraps it is
# a gate through gated_functions and a no-op helper of the same name is not. (It checks ykman's view
# only: it is a gate for a YubiKey line, not for an OpenSC one; this check does not tell them apart.)
YK_PRIMITIVE = re.compile(r"ykman list --serials")
ISOLATION = re.compile(r"\bbench_isolate\b|opensc_isolate\.py|ignored_readers = \" \"")
FUNCTION = re.compile(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\))?\s*\{")
WINDOW = 4
# A script that drives both a real card and SoftHSM marks each SoftHSM line with this comment on the line
# directly above, and the marked line must itself name SoftHSM.
EMULATED = "# emulated token: no real card"
CALL_START = r"(?:^|[;&|(]|(?<!\$)\{|\bthen\b|\bdo\b|\belse\b|\bif\b|\b!)\s*"

# Scripts whose OpenSC tools never meet a real card, and why.
NO_REAL_CARD = {
    "pcr-signed-policy-swtpm.sh": "pkcs11-tool and opensc-tool are replaced by stubs written in the script",
}

# Every tracked script falls in exactly one bucket by what it does with a card (#690): a real-card drill, a drill
# excused above or as SoftHSM-only, a script outside the drills that names a card tool (declared here, with why),
# or a script that names no card tool. A new script outside the drills that names one fails until it is decided.
CARD_TOOL_ELSEWHERE = {
    "e2e/lib/bench_cards.sh": "the bench gate library the drills source: it runs the card tools for bench_gate and bench_isolate",
    "deploy/seal-hsm-pin.sh": "production commissioning, card attached by design: it checks the serial itself, not through the bench gate",
}
# Scripts decided to drive no card, with the evidence (#690): each must go on naming no card tool, or be decided again.
NOT_A_CARD_SCRIPT = {
    "e2e/unlock-boot-qemu.sh": "a QEMU guest whose TPM is swtpm; its header excludes any physical TPM; no card tool in its code",
    "deploy/baremetal/image/build-rootfs.sh": "builds the host image: links the daemon against PC/SC, runs no card tool",
}


def softhsm_only(text):
    return "libsofthsm2" in text and "opensc-pkcs11" not in text


# ACCEPT ONLY KNOWN-GOOD FORMS (#225, after 51's reads): listing bad spellings lost to new spellings, so in a
# real-card script every shell invocation (any shell, by name or by path, piped into or given -c), every
# variable used as a command, every eval, every source/. of a script, every alias and every export is
# refused, except the exact lines below, each with why it is safe. A changed line is reviewed again.
ALLOWED_LINES = {
    ("kms-two-token-systemd.sh", "sudo sh -c 'for f in \"$1\"/*.pin; do [ -f \"$f\" ] && shred -u \"$f\"; done' sh \"$ETC\" 2>/dev/null"):
        "shreds the PIN files this drill wrote under /etc: a fixed literal, its only input the directory as $1",
    ("kms-two-token-systemd.sh", "if sudo sh -c 'ls /etc/polkit-1/rules.d/ /usr/share/polkit-1/rules.d/ 2>/dev/null' | grep -q qubes; then"):
        "lists two fixed polkit directories as root: a fixed literal, no input",
    ("nitrokey-pin-import-drill.sh", "| grep -oE 'SW1=0x63, SW2=0xC[0-9A-F]' | tail -1 | sed 's/.*0xC//' | xargs -I{} printf '%d' 0x{}; }"):
        "xargs turns the counter's one hex digit, as grep matched it, into decimal through printf's fixed format (#688)",
}

# Commands that run another command (#688). What they run is not read as a command by these checks, so in a
# real-card script each is refused unless its exact line is allowed. The prefixes REFUSED_START models (builtin,
# command, exec, nohup, time, nice, timeout, env) and sudo are read through; systemd-run is a PIN use. Every
# other wrapper is refused: a list of the wrappers that pass would lose to the next one (the #225 lesson).
WRAPPERS = ("stdbuf|setsid|ionice|chrt|taskset|unshare|nsenter|flock|setpriv|runuser|chroot|xargs|doas|su|sg|newgrp|"
            "watch|parallel|faketime|strace|ltrace|unbuffer|script|busybox|setarch|linux32|linux64|numactl|prlimit|"
            "chpst|pkexec|firejail|bwrap|nocache|eatmydata|daemonize|start-stop-daemon|catchsegv|valgrind|trickle|"
            "torsocks|proxychains4?")
# Variables a drill may run as a command, each with what it holds. Anything else in a command word's place
# ("$X", $X, "$(…)") is refused, except a path under the drill's own directories ("$W/…", "$STATE/…",
# "$ROOT/…", "$HERE/…": a binary it built or this repository's own script).
COMMAND_VARIABLES = {
    ("nitrokey-pin-import-drill.sh", "SEAL"): "deploy/seal-hsm-pin.sh in this repository, run inside the drill's gated wrapper",
    ("cosmos-simapp-kms-tx.sh", "PY"): "the operator's Python with cosmpy (REGALIA_COSMOS_PYTHON, default python3), run -I/-Es on this repository's script",
    ("nitrokey-two-site-failover-drill.sh", "IMPORT"): "the ceremony repository's import tool the drill is pointed at, run after gate and bench_reader_gate on the line above",
    ("cosmos-simapp-kms-tx.sh", "SIMD"): "the simd binary the operator built (REGALIA_COSMOS_SIMD_BIN); it drives SoftHSM's chain, not a card",
}
def quoted_blanked(lines):
    """The script's code lines with every quoted string's contents blanked to the same length, by a lexer that
    follows quotes ACROSS lines (an awk program in a multi-line '…') and back into code inside "$( … )" (a
    "…" nested in a command substitution): what a line-by-line view gets wrong."""
    text, out, stack, i = "\n".join(lines), [], ["C"], 0
    while i < len(text):
        c, top = text[i], stack[-1]
        if c == "\n":
            out.append(c)
        elif top == "S":
            out.append(c if c == "'" else "_")
            if c == "'":
                stack.pop()
        elif top == "D":
            if c == "\\" and i + 1 < len(text):
                # a backslash-newline inside "…" continues the string on the next line: the newline is kept, or the
                # two lines merge and every later line is off by one (#687: unlock-boot-qemu.sh, build-rootfs.sh)
                out.append("_\n" if text[i + 1] == "\n" else "__")
                i += 2
                continue
            if c == '"':
                stack.pop()
                out.append(c)
            elif text.startswith("$(", i) and not text.startswith("$((", i):
                stack.append("P")
                out.append("$(")
                i += 2
                continue
            else:
                out.append("_")
        else:                                          # code, or code inside a $( … ) ("P")
            if c == "\\" and i + 1 < len(text):
                out.append(text[i:i + 2])
                i += 2
                continue
            if c == "'":
                stack.append("S")
            elif c == '"':
                stack.append("D")
            elif text.startswith("$(", i):
                stack.append("P")
                out.append("$(")
                i += 2
                continue
            elif c == "(":
                stack.append("C")
            elif c == ")" and len(stack) > 1:
                stack.pop()
            out.append(c)
        i += 1
    return _check_line_count("".join(out).split("\n"), lines)


def _check_line_count(blanked, lines):
    """The per-line checks index one view by the other's line numbers: a lexer that loses a line fails here, by name."""
    if len(blanked) != len(lines):
        raise AssertionError("the quote lexer saw %d lines, the script has %d" % (len(blanked), len(lines)))
    return blanked


# A prefix command's options that take an argument, in each spelling getopt accepts: -k5, -k 5, --kill-after=5 and
# --kill-after 5 (#685). Read as a flag alone, the argument was taken for the next command word, and the refused word
# after it went unseen: timeout -k 5 30 env NK_PIN=1 … passed.
# An option's argument: one quoted string (exec -a "a b") or one unquoted word. The unquoted form never starts with a
# quote, so the alternatives cannot both match (py/redos).
OPTION_ARGUMENT = r"""(?:"[^"]*"|'[^']*'|[^\s"']\S*)"""


def _with_argument(short, long):
    longs = r"|--(?:%s)(?:=|\s+)%s" % ("|".join(long), OPTION_ARGUMENT) if long else ""
    return r"(?:-[%s]\s*%s%s)" % (short, OPTION_ARGUMENT, longs)


# timeout's options, then its duration (never an option); nice's; env's, then any other flag.
TIMEOUT_PREFIX = (r"timeout(?:\s+(?:" + _with_argument("ks", ("kill-after", "signal"))
                  + r"|--foreground|--preserve-status|-v|--verbose))*\s+[^\s-]\S*")
NICE_PREFIX = r"nice(?:\s+(?:" + _with_argument("n", ("adjustment",)) + r"|-\d+))*"
# exec's -a NAME (the name the command is run under) takes an argument; -c and -l do not (65 on #686).
EXEC_PREFIX = r"exec(?:\s+(?:" + _with_argument("a", ()) + r"|-[cl]+))*"
# The catch-all flag never starts like an option with an argument (or -S, refused on its own), so the two
# alternatives cannot both match a word: overlapping ones backtrack exponentially on a long refused line (py/redos).
ENV_OPTIONS = (r"(?:\s+(?:" + _with_argument("uC", ("unset", "chdir"))
               + r"|-(?![uCS-])\S*|--(?!(?:unset|chdir|split-string)\b)\S*))*")
# CALL_START past command-word prefixes (builtin enable, command unset, env X=1 trap …): for the refused words
# One shell word on the lexed view: "…" is blanked there but "$( … )" stays code, so a word can hold a space.
# The four alternatives start with different characters and cannot overlap (no backtracking blow-up, py/redos).
LEXED_WORD = _LEXED_WORD
# The drills' own bounds (#684): bounded SECONDS COMMAND (pkcs11-removal.sh, pkcs11-contract.sh) and
# bench_bounded SECONDS COMMAND (lib/bench_cards.sh) run COMMAND as timeout does, so what follows them is checked.
# Each takes exactly ONE word before COMMAND (test_e2e_timeout_escalation pins it); a first word that starts with
# "-" makes the helper refuse to run anything (125), so it is no form to model.
BOUNDED_PREFIX = r"(?:bounded|bench_bounded)\s+(?!-)" + LEXED_WORD
# NAME=VALUE words before the command word (REGALIA_Q_PIN="$Q_PIN" bounded … in pkcs11-contract.sh)
ASSIGNMENTS = r"(?:[A-Za-z_]\w*=(?:" + LEXED_WORD + r")?\s+)*"
PREFIXES = (r"builtin|command|" + EXEC_PREFIX + r"|nohup|time|" + NICE_PREFIX + "|" + TIMEOUT_PREFIX + "|" + BOUNDED_PREFIX
            + r"|env" + ENV_OPTIONS + r"(?:\s+\w+=\S*)*")
REFUSED_START = CALL_START + r"(?:(?:" + PREFIXES + r")\s+(?:-\S+\s+)*)*"
# sudo's options that take an argument (sudo -u root stdbuf …): read as a flag alone, the user would be taken for the
# command word and the wrapper after it go unseen (#697 review, B1)
SUDO_LONGS = ("user", "group", "close-from", "chdir", "host", "prompt", "chroot", "role", "type", "command-timeout",
              "other-user")
# as env's: the catch-all flag never starts like an option with an argument, so two alternatives never match one word
SUDO_PREFIX = (r"sudo(?:\s+(?:" + _with_argument("ugCDhpRrTU", SUDO_LONGS) + r"|-(?![ugCDhpRrTU-])\S*|--(?!(?:"
               + "|".join(SUDO_LONGS) + r")\b)\S*))*")
# A command position for the wrapper check: past the prefixes, and past sudo (#697 review, B1)
WRAPPER_START = CALL_START + ASSIGNMENTS + r"(?:(?:" + PREFIXES + "|" + SUDO_PREFIX + r")\s+(?:-\S+\s+)*)*(?=\S)"
# One shell word as written: unquoted characters, '…', "…" and backslash escapes, joined
SHELL_WORD_AS_WRITTEN = re.compile(r"""(?:[^\s'"\\;&|()<>]|\\.|'[^']*'|"[^"]*")+""")
# A wrapper's name as the shell runs it, once quotes and escapes are removed: bare, or by an absolute path
WRAPPER_WORD = re.compile(r"(?:/[\w.+-]+)*/(?:" + WRAPPERS + r")|(?:" + WRAPPERS + r")")


def wrapper_named(word):
    """The wrapper a command word runs, or None: "stdbuf", std''buf, \\stdbuf and /usr/bin/stdbuf all run stdbuf."""
    plain = re.sub(r"\\(.)|'([^']*)'|\"([^\"]*)\"", lambda m: "".join(g or "" for g in m.groups()), word)
    return plain.rsplit("/", 1)[-1] if WRAPPER_WORD.fullmatch(plain) else None


# CALL_START, with a "(" a command start only after a line start, a blank or an operator (a subshell), not
# after a quote: the blanked view is not nesting-aware, and s="($SERIAL" inside "$(…)" is not a subshell.
COMMAND_START = r"(?:^|[;&|]|(?:^|(?<=[\s;&|]))\(|(?<!\$)\{|\bthen\b|\bdo\b|\belse\b|\bif\b|\b!)\s*"
OWN_PATH = re.compile(r'"\$\{?(?:W|STATE|ROOT|HERE)\}?/[\w./-]+"')
# Sources: the bench helpers and the ceremony repository's two reader helpers, by their own names. The
# directory is the drill's own (ROOT/HERE, from $0) or the ceremony checkout the drill was pointed at.
ALLOWED_SOURCES = re.compile(r'\.\s+"\$(?:ROOT|HERE)/e2e/lib/bench_cards\.sh"|\.\s+"\$\(dirname "\$0"\)/lib/bench_cards\.sh"'
                             r'|\.\s+"\$(?:CEREMONY|REGALIA_CEREMONY_DIR)/(?:tools/hsm-reader-select\.sh|qubes/scripts/ceremony-kcv\.sh)"')
# What a real-card script may put in the environment of every later command: none of it secret.
ALLOWED_EXPORTS = {"OPENSC_CONF", "PCSCLITE_CSOCK_NAME", "HSM_PKCS11_MODULE", "SOFTHSM2_CONF", "PATH", "LANG", "LC_CTYPE",
                   "LC_COLLATE", "LC_ALL",
                   # cosmos-simapp-kms-tx.sh hands the Go node test two file paths: where to read the sign doc,
                   # where to write the signature
                   "REGALIA_COSMOS_NODE_SIGNDOC", "REGALIA_COSMOS_NODE_SIGNATURE_OUT",
                   # nitrokey-pin-import-drill.sh hands seal-hsm-pin.sh the TPM it seals to and its credential store
                   "TPM2TOOLS_TCTI", "REGALIA_CREDSTORE",
                   # kms-two-token-systemd.sh imports this repository's host probe (value: the repository only)
                   "PYTHONPATH"}
# The values an allowed name may take where a wrong one would undo the isolation (51): OpenSC's configuration
# only the drill's own generated file (or passed on unchanged), PATH only literal additions, the PKCS#11
# module only the one the drill chose.
EXPORT_VALUES = {
    "OPENSC_CONF": re.compile(r'"\$\{?(?:W|STATE)\}?/[\w.-]+"|"\$OPENSC_CONF"'),
    "PATH": re.compile(r'"\$PATH(?::/[\w./-]+)+"'),
    "HSM_PKCS11_MODULE": re.compile(r'"\$(?:MODULE|HSM_PKCS11_MODULE)"'),
    "PYTHONPATH": re.compile(r'"\$(?:HERE|ROOT)"'),
}
# What may set a drill's own directory variables: a fresh mktemp directory, the repository from the drill's
# own path, or a literal absolute path. Anything else would make "$W/…" any path at all.
DIR_INIT = re.compile(r'"\$\(mktemp -d(?: "\$\{TMPDIR:-/tmp\}/[\w.-]+")?\)"'
                      r'|"\$\(cd "\$\(dirname "(?:\$0|\$\{BASH_SOURCE\[0\]\})"\)(?:/\.\.)?" && pwd\)"'
                      r'|/(?:var/lib|etc|run)/[\w.-]+(?:/[\w.-]+)*')     # a literal: the KMS's own state, configuration, run directory
# Names a drill's function may not take: a shell builtin or keyword (an "exit(){ :; }" makes every
# "|| exit" go on), or a command a gate or this check relies on (51).
SHADOWED = set(subprocess.run(["bash", "-c", "compgen -b; compgen -k"], capture_output=True, text=True).stdout.split()) | {
    "exit", "return", "command", "builtin", "eval", "exec", "source", "trap", "set", "unset", "export", "declare", "local",
    "true", "false", "test", "[", "grep", "awk", "sed", "python", "python3", "ykman", "opensc-tool", "pkcs11-tool",
    "sc-hsm-tool", "pkcs15-tool", "pkcs15-init", "timeout", "sudo", "env", "systemctl", "systemd-run", "openssl", "flock",
    "sha256sum", "cat", "head", "tail", "cut", "tr", "mktemp", "printf", "echo", "bash", "sh"}
SHELL_WORD = re.compile(r"(?<![\w.$-])(?:/[\w.-]+)*/?(?:ba|da|z|k)?sh(?![\w.-])")
GATE_NAMES = LIB_GATE_NAMES = ("bench_gate", "bench_reader_gate", "bench_isolate", "bench_slot")


def pin_name(name):
    """A variable named for a secret, whatever its case: pin, puk, secret, pass, password or passphrase as one
    of its words (NK_PIN, so_pin, Pin, HSM_PUK, X_SECRET); not a path to one (*_FILE, *_PATH, *_DIR) and not a
    word that merely contains it (KEYPIN)."""
    words = name.lower().split("_")
    return bool({"pin", "puk", "secret", "pass", "password", "passphrase"} & set(words)) and words[-1] not in ("file", "path", "dir")


# A PIN ON ARGV (#675). The command line of a running process is readable by every process on the host
# (/proc/PID/cmdline, ps), so a PIN reaches a command in its ENVIRONMENT (NK_PIN="$PIN" tool, --pin env:NK_PIN),
# on standard input, or in a file; never as an argument. Two rules, each read on the lexed view so that code inside a
# quoted "$( … )" is code:
#   * a PIN option's value that is not env:NAME (--pin "$P", --so-pin 123456, --pin="$(cat f)"), whatever the name;
#   * a secret-named variable (pin_name) expanded as an argument of a command that runs as its own process. Not one
#     to a shell builtin or keyword (printf, [, [[, local, read, case: no process, no argv), to one of the script's
#     own functions (no process either; what the function does with it is read on its own lines), or as the value
#     of a NAME=VALUE before the command word (its environment) or after <<< (its standard input). An assignment
#     AFTER a command word is that command's argument: sudo NK_PIN="$P" tool puts the PIN in sudo's argv.
# A tool that cannot take a PIN any other way is allowed by its exact line, with why.
ARGV_PIN_ALLOWED = {
    ("cosmos-simapp-kms-tx.sh", 'softhsm2-util --init-token --free --label regalia-kms-tx --so-pin "$(openssl rand -hex 16)" --pin "$PIN" >/dev/null'):
        "SoftHSM only (the emulated branch, marked): softhsm2-util takes no env: form, and both PINs are random values "
        "made on the line above for a token that lives in this run's $STATE and is deleted with it, never a card's",
}
# A PIN option, its name bare or quoted ("--pin" "$P" is --pin to the command), its value after = or a blank. The short
# forms are a PIN only for the tools whose option they are: pkcs11-tool -p, ykman -P (-lp in one cluster too).
PIN_OPTION = re.compile(r"""(?<![\w-])(?P<q>["']?)(?P<opt>--(?:pin|so-pin|new-pin|new-so-pin|puk|new-puk)|-[A-Za-z]*[pP])"""
                        r"""(?:(?P=q)(?:=|\s+)|=)(?=\S)""")
SHORT_PIN_OPTIONS = {"pkcs11-tool": "p", "ykman": "P"}
# A redirection operator, at the end of the text before a word: the word is a file name (or here-string), not argv
REDIRECTION = re.compile(r"(?:\d*(?:<<<|<>|>>|>\||<&|>&|<|>)|&>>?)\s*$")
PIN_EXPANSION = re.compile(r"(?<!\\)\$\{?([A-Za-z_]\w*)")
# What runs no process of its own: the shell's builtins and keywords, less those that run another command
# (handled as the prefixes they are) or code from a string (refused elsewhere).
IN_SHELL = (set(subprocess.run(["bash", "-c", "compgen -b; compgen -k"], capture_output=True, text=True).stdout.split())
            - {"exec", "command", "builtin", "eval", "source", ".", "time", "coproc", "enable"})
# Command-word prefixes: exec, command and builtin hand the PIN to the word after them; the rest run a process.
PASS_THROUGH = {"exec", "command", "builtin"}
KEYWORDS_BEFORE_A_COMMAND = {"then", "do", "else", "elif", "if", "while", "until", "!", "time", "{"}


def _simple_commands(view):
    """For each position of a lexed line, (where its simple command starts, its nesting depth), read left to right:
    a ; & | ` { } or newline ends a command, "$(" and "(" open a nested one, ")" closes it, and a ")" with nothing
    open is a case label's end. A parameter expansion's braces are not a group's."""
    while True:
        new = re.sub(r"\$\{[^{}]*\}", lambda m: "$" + "_" * (len(m.group(0)) - 1), view)
        if new == view:
            break
        view = new
    owner, stack, i = [None] * len(view), [0], 0
    while i < len(view):
        c = view[i]
        if c == "(":
            owner[i] = (stack[-1], len(stack))
            stack.append(i + 1)
        elif c == ")" and len(stack) > 1:
            stack.pop()
            owner[i] = (stack[-1], len(stack))
        elif c in ";&|`{}\n" or c == ")":
            owner[i] = (stack[-1], len(stack))
            stack[-1] = i + 1
        else:
            owner[i] = (stack[-1], len(stack))
        i += 1
    return owner, view


def _words_before(view, owner, start, depth, end):
    """The words of the simple command from start to end, anything nested deeper blanked into its word."""
    chars = [c if (owner[k] is None or owner[k][1] <= depth) else "_" for k, c in enumerate(view[start:end], start)]
    return "".join(chars).split()


def argv_pins(lines, lexed, own_functions=()):
    """[(line, why)]: each line that hands a PIN to a command on its argv (#675)."""
    found = []
    for n, (line, view) in enumerate(zip(lines, lexed), 1):
        hits = []
        owner, plain = _simple_commands(view)

        def command_of(pos):
            """The command whose argument the word at pos is, None for a word that is no argument: a NAME=VALUE before
            the command word, or a redirection's operand (a file name, a here-string: standard input)."""
            start, depth = owner[pos]
            word_start = pos
            while (word_start > start and not plain[word_start - 1].isspace() and plain[word_start - 1] not in "<>"
                   and owner[word_start - 1][1] >= depth):
                word_start -= 1
            if REDIRECTION.search(line[:word_start]):
                return None, word_start
            words = _words_before(plain, owner, start, depth, word_start)
            kept, skip = [], False
            for w in words:                             # redirections and their operands are no words of argv
                if skip:
                    skip = False
                elif re.match(r"\d*(?:[<>]|&>)", w):
                    skip = bool(REDIRECTION.fullmatch(w))
                else:
                    kept.append(w)
            while kept and kept[0] in KEYWORDS_BEFORE_A_COMMAND:
                kept.pop(0)
            before = [w for w in kept if not re.match(r"[A-Za-z_]\w*\+?=", w)]
            if not before:
                return ("" if not re.match(r"[A-Za-z_]\w*\+?=", plain[word_start:]) else None), word_start
            command = before[0].strip("\"'\\")
            while command in PASS_THROUGH and len(before) > 1:
                before.pop(0)
                command = before[0].strip("\"'\\")
            return command, word_start

        for m in PIN_OPTION.finditer(line):
            if view[m.start()] != (m.group("q") or "-"):
                continue                               # in a quoted string: a message, not an option
            opt = m.group("opt")
            if not opt.startswith("--"):
                command = command_of(m.start())[0] or ""
                if SHORT_PIN_OPTIONS.get(command.rsplit("/", 1)[-1]) != opt[-1]:
                    continue                           # -p of mkdir, systemctl show, systemd-run: no PIN
            value = SHELL_WORD_AS_WRITTEN.match(line, m.end())
            if not (value and re.fullmatch(r"""(["']?)env:[A-Za-z_]\w*\1""", value.group(0).strip("\"'"))):
                hits.append("a PIN option (%s) whose value is not env:NAME" % opt)
        for m in PIN_EXPANSION.finditer(line):
            if not pin_name(m.group(1)):
                continue
            command, _ = command_of(m.start())
            if command is None:
                continue                               # the environment, a file name or standard input
            if command == "":
                hits.append("%s used as a command word" % m.group(1))
                continue
            if command in IN_SHELL or command in own_functions:
                continue
            hits.append("%s on the command line of %s" % (m.group(1), command))
        if hits:
            found.append((n, "a PIN on argv, readable by every process on the host (/proc/PID/cmdline): %s; hand it in "
                             "the environment (NK_PIN=\"$PIN\" tool, --pin env:NK_PIN) or on standard input"
                             % "; ".join(dict.fromkeys(hits))))
    return found


def script_problems(text, script=None):
    """What a real-card script may not do, each a way past the gate check (#225): [(line, why)]."""
    lines, bare = code_lines(text), code_lines(text, blank_strings=True)
    lexed = quoted_blanked(lines)
    found = []
    for name, start, end, _ in functions(bare):
        body = " ".join(bare[start:end])
        if name in LIB_GATE_NAMES:
            found.append((start + 1, "shadows %s, a gate e2e/lib/bench_cards.sh defines" % name))
        if name in SHADOWED:
            found.append((start + 1, "a function named %s shadows a shell builtin or a command the gates rely on" % name))
        if name in ("die", "fail") and not re.search(r"\bexit\b", body):
            found.append((start + 1, "%s does not exit: a gate's \"|| %s\" would go on to the PIN" % (name, name)))
    for n, (line, b) in enumerate(zip(lines, bare), 1):
        if not line.strip():
            continue
        allowed = (script, line.strip()) in ALLOWED_LINES
        if SHELL_WORD.search(b) and not allowed:
            found.append((n, "invokes a shell (by name, by path, piped into, or with -c): not on the allow-list"))
        # a command position found on the lexed view, where code inside "$(…)" is code (#697 review, B1), and the
        # word there read in the line itself, quotes and escapes and all
        for m in re.finditer(WRAPPER_START, lexed[n - 1]):
            word = SHELL_WORD_AS_WRITTEN.match(line, m.end())
            wrapper = wrapper_named(word.group(0)) if word else None
            if wrapper and not allowed:
                found.append((n, "%s runs another command: what it runs is not checked (not on the allow-list)" % wrapper))
        # a command word that is a variable or a command's output ("$X", $X, "$(…)"): found at a command
        # position on the blanked view (a "(" or "|" in a quoted pattern or a [[ =~ ]] regex is not one),
        # then read in the line itself at the same position
        view = re.sub(r"\[\[.*?\]\]", lambda m: "_" * len(m.group(0)), lexed[n - 1])
        continued = n >= 2 and lines[n - 2].rstrip().endswith("\\")      # this line is the one above's arguments
        for m in re.finditer(COMMAND_START + r'(?=["$])', view):
            word = line[m.end():]
            if allowed or not re.match(r'"?\$', word) or (continued and m.start() == 0):
                continue
            if re.match(r'(?:"[^"]*"|\$\{?\w+\}?)(?:\s*\|\s*(?:"[^"]*"|[^\s|)"]+))*\s*\)', word):
                continue                                     # a case label: "$A") or "$A:so"|"$B")
                                                             # (a bare label holds no | ) or ": linear, py/redos)
            name = re.match(r'"?\$\{?(\w*)', word).group(1)
            if (script, name) in COMMAND_VARIABLES or (OWN_PATH.match(word) and "/.." not in OWN_PATH.match(word).group(0)):
                continue
            found.append((n, "a variable (or a command's output) used as a command: not on the allow-list"))
            break
        if re.search(r"\benv" + ENV_OPTIONS + r"\s+(?:-S|--split-string)\b", line):
            found.append((n, "env -S: it runs a whole command line given as a string"))
        # a timeout, nice or exec prefix whose options this grammar cannot read: the command after it would go unchecked
        for m in re.finditer(CALL_START + r"(timeout|nice|exec)\s+-", b):
            if not re.match(r"(?:" + TIMEOUT_PREFIX + "|" + NICE_PREFIX + "|" + EXEC_PREFIX + r")\s+[^\s-]", b[m.start(1):]):
                found.append((n, "%s %s prefix with options this check cannot read: what it runs is not checked"
                              % ("an" if m.group(1)[0] in "aeiou" else "a", m.group(1))))
        # code taken from a string by an interpreter other than a shell (51)
        for m in re.finditer(r"(?<![\w.-])python[\d.]*\s+(?:-\w+\s+)*-\w*c\s+(\S)", line):
            if not line[m.start(1):].startswith("'"):          # a single-quoted literal, closed here or lines below
                found.append((n, "python -c with code that is not one single-quoted literal"))
        if re.search(r"(?<![\w.-])python[\d.]*\s+(?:-\w+\s+)*-(?:\s|$)", line) and not re.search(r"<<-?\s*['\"]?\w", line):
            found.append((n, "python reading its program from standard input that is not a here-document"))
        if re.search(r"(?<![\w.-])(?:perl|ruby|node|php|lua)\b[^|;&]*\s-\w*[eE]\b", line):
            found.append((n, "an interpreter given code with -e"))
        if re.search(r"(?<![\w.-])[gm]?awk\b", line) and re.search(r"\bsystem\s*\(|\|\s*getline|print[^;}]*\|\s*\"", line):
            found.append((n, "awk running a command (system(), a pipe)"))
        for m in re.finditer(REFUSED_START + r"trap\s+(\S+)", line):
            arg = m.group(1)
            if not (re.match(r"'[^']*'", line[m.start(1):]) or re.fullmatch(r"[A-Za-z_][\w-]*", arg) or arg == "-"):
                found.append((n, "trap with code that is not one single-quoted literal or a function's name"))
        # builtins switched off, functions removed, commands skipped (51's fourth read)
        if re.search(REFUSED_START + r"enable\b", b):
            found.append((n, "enable: it can switch a builtin (exit, return) off"))
        for m in re.finditer(REFUSED_START + r"unset\b(.*)", line):
            words = re.findall(r"[^\s;&|]+", re.split(r"[;&|]", m.group(1))[0])
            if "-f" in words or any(w.strip("\"'") in SHADOWED | {"die", "fail"} | set(LIB_GATE_NAMES + GATES) for w in words):
                found.append((n, "unset of a function, or of die, fail, a gate or a builtin's name: a \"|| die\" would go on"))
        if re.search(r"\bshopt\s+-s\s+(?:\w+\s+)*extdebug\b", b) or re.search(r"\bset\s+-o\s+functrace\b|\bset\s+-\w*T", b):
            found.append((n, "extdebug or functrace: a DEBUG trap could skip the next command, a gate"))
        if re.search(REFUSED_START + r"trap\b.*\b(?:DEBUG|RETURN|ERR)\b", line):
            found.append((n, "a DEBUG, RETURN or ERR trap: it runs between commands, and can skip one"))
        # an interpreter's script chosen by a variable: only a path under the drill's own directories
        for m in re.finditer(r"(?<![\w.-])(?:python[\d.]*|perl|ruby|node)\s+(?:-\w+\s+)*(\"?\$[^\s;&|]*)", line):
            operand = m.group(1)
            own = OWN_PATH.match(operand) or re.match(r'"\$\(dirname "\$0"\)/[\w./-]*"', line[m.start(1):])
            if not (own and "/.." not in own.group(0)):
                found.append((n, "an interpreter runs a script chosen by a variable that is not a path under the drill's own directories"))
        # the drill's own directories are set only by their known initialisations
        for m in re.finditer(r"(?:^|[;&|\s])(?:local\s+|declare\s+)?(W|STATE|ROOT|HERE)=", line):
            known = DIR_INIT.match(line, m.end())
            if not known or (known.end() < len(line) and not re.match(r"[\s;]", line[known.end()])):
                found.append((n, "%s set to something other than a fresh mktemp directory, the drill's own repository or a literal path" % m.group(1)))
        if re.search(r"(?<![\w.-])eval\b", b):
            found.append((n, "eval: what it runs is not read by this check"))
        for m in re.finditer(REFUSED_START + r"(?:source|\.)\s+\S", line):
            if not ALLOWED_SOURCES.match(line[m.start() + len(m.group(0)) - len(m.group(0).lstrip()):].lstrip()) \
                    and not ALLOWED_SOURCES.search(line):
                found.append((n, "sources a script not on the allow-list: what it runs is not read by this check"))
        if re.search(REFUSED_START + r"alias\b", b) or re.search(r"\bshopt\s+-s\s+expand_aliases\b", b):
            found.append((n, "aliases: a gate's name could run something else"))
        if re.search(r"\b(if|while|until)\s+(!\s*)?(false|true|:)\s*;", b):
            found.append((n, "a constant condition: a gate under it may never run"))
        if re.search(r"\bset\s+(?:-\w*a\w*\b|-o\s+allexport\b)", b):
            found.append((n, "allexport: every variable set later, a PIN too, is exported"))
        for m in re.finditer(r"(?:" + REFUSED_START + r"|\bsudo\s+(?:-\S+\s+)*)(export|declare|typeset|readonly|local|env)\b(.*)", line):
            rest = re.split(r"[;&|]", m.group(2))[0]
            if m.group(1) == "env":                          # its options and their arguments are neither assignments
                rest = re.sub(r"^" + ENV_OPTIONS, "", rest)  # nor its command: env -u X NK_PIN=1 … still exports
            words = re.findall(r"\"[^\"]*\"|'[^']*'|[^\s;&|]+", rest)
            flags = [w for w in words if w.startswith("-")]
            if m.group(1) in ("declare", "typeset", "readonly", "local") and not any("x" in f for f in flags):
                continue                                     # not exported
            if m.group(1) == "export" and "-n" in flags:
                continue                                     # export -n UN-exports
            for word in (w for w in words if not w.startswith("-")):
                inner = re.fullmatch(r"\$\{(\w+):\+(.*)\}", word)       # ${X:+X="$X"}: the assignment inside
                word = inner.group(2) if inner else word
                if m.group(1) == "env" and "=" not in word:
                    break                                    # env's command: its assignments are done
                exported, _, value = word.strip("'").partition("=")
                exported = exported.strip('"')
                if exported not in ALLOWED_EXPORTS:
                    found.append((n, "exports %s, which is not on the allow-list of non-secret names" % (exported or word)))
                elif exported in EXPORT_VALUES and value and not EXPORT_VALUES[exported].fullmatch(value):
                    found.append((n, "exports %s with a value not on its allow-list" % exported))
    own = {name for name, _, _, _ in functions(bare)}
    found += [(n, why) for n, why in argv_pins(lines, lexed, own) if (script, lines[n - 1].strip()) not in ARGV_PIN_ALLOWED]
    return found


# More refusals, beside the checks above and never instead of them (#700): script_problems() stays as it is, and nothing here
# clears a line. Each command of a line is cut out and handed to the same checks as a line of its own, so a command behind
# another one, a prefix, a loop's condition or a case label is judged as it would be alone.
MORE_WRAPPERS = re.compile(r"(?:/[\w.+-]+)*/?(?:runcon|aa-exec|envdir|setuidgid|gosu|su-exec|chronic|systemd-inhibit)")
# One prefix at a time, so that no option is ever read as another prefix's by backtracking.
LOOKUP = re.compile(r"command\s+-p?[vV]\b")         # "command -v x" looks x up: it runs nothing, so nothing after it is read
ONE_PREFIX = re.compile(r"(?:" + PREFIXES + "|" + SUDO_PREFIX + r"|[A-Za-z_]\w*=(?:" + LEXED_WORD + r")?)\s+(?:-\S+\s+)*")
LOOP = re.compile(r"(?:while|until)\s+(?:!\s+)?")
OPTIONAL_SETTING = re.compile(r'\$\{([A-Za-z_]\w*):\+\1="[^"]*"\}\s+')      # env's ${X:+X="$X"}: set only if it is already
CASE_LABEL = re.compile(r"[ \t]*[\w.*?=-]+(?:[ \t]*\|[ \t]*[\w.*?=-]+)*[ \t]*\)(?!\")[ \t]*")
MOST_COMMANDS = 40          # on one line: more are refused, not read, so the work on a line stays bounded
# A chain of prefixes with options can be divided in two ways at each option, and the checks above try them all. ONE_PREFIX takes
# a chain apart, except inside a string: there the chain is counted, as written, and a long one is refused.
PREFIX_WORD = re.compile(r"(?<!\S)(?:builtin|command|exec|nohup|time|nice|timeout|bounded|bench_bounded|env|sudo)(?=\s)")
MOST_PREFIX_WORDS = 8       # the prefixes and the options of one command, where it has more than one prefix
PREFIX_FLAGS = {"sudo": ("ugCDhpRrtTU", SUDO_LONGS), "env": ("uCS", ("unset", "chdir", "split-string")),
                "nice": ("n", ("adjustment",)), "timeout": ("ks", ("kill-after", "signal")), "exec": ("a", ())}
PREFIX_OPTION = re.compile(r"\s+(" + OPTION_ARGUMENT + ")")


def command_starts(lexed, continued):
    """Where a command starts on a line, on the view with its strings blanked. A line that continues the one above starts
    with that command's arguments. An array's "(" and arithmetic's "((" start no command."""
    view = re.sub(r"\[\[.*?\]\]", lambda m: "_" * len(m.group(0)), lexed)
    starts = []
    for m in re.finditer(CALL_START + r"(?=[^\s;&|()}])", view):
        at = m.start()
        if view[at] == "(" and (view[at + 1:at + 2] == "(" or (at and view[at - 1] not in "$ \t;&|")):
            continue
        if not (continued and at == 0 and view[0] not in ";&|({"):
            starts.append(m.end())
    label = None if continued else CASE_LABEL.match(view)
    if label and label.end() < len(view):
        starts.append(label.end())
    return list(dict.fromkeys(starts))


def command_end(lexed, start):
    """The end of the command list at START: past the ")" that closes what it stands in, or the line's end."""
    depth = 0
    for m in re.finditer(r"\\.|[()]", lexed[start:]):
        depth += {"(": 1, ")": -1}.get(m.group(0), 0)
        if depth < 0:
            return start + m.end()
    return len(lexed)


def grouped_flags(line, start, end):
    """Short flags of a prefix written together, the last one taking an argument (sudo -nu root …): the grammar above reads
    them as a flag alone, and the argument as the command."""
    m = re.compile(r"(sudo|env|nice|timeout|exec)\b").match(line, start, end)
    if not m:
        return None
    short, long = PREFIX_FLAGS[m.group(1)]
    while m := PREFIX_OPTION.match(line, m.end(), end):
        flag = m.group(1).strip("'\"")
        if not flag.startswith("-") or flag == "--":
            return None
        if re.match(r"-[A-Za-z]+[" + short + "]", flag) and flag[1] not in short:
            return flag
        if (len(flag) == 2 and flag[1] in short) or (flag.startswith("--") and flag[2:] in long):
            m = PREFIX_OPTION.match(line, m.end(), end)
            if not m:
                return None
    return None


def too_many_prefixes(part):
    """Whether PART, as written, starts with a prefix and holds more of them and their options than the checks above may be given."""
    prefixes = len(PREFIX_WORD.findall(part))
    return prefixes > 1 and prefixes + len(re.findall(r"(?<!\S)-", part)) > MOST_PREFIX_WORDS and ONE_PREFIX.match(part) is not None


def all_problems(text, script=None):
    """script_problems() first, whole and unchanged, then what it finds in each command of a line read alone."""
    found = script_problems(text, script)
    lines = code_lines(text)
    more = []
    for n, (line, lexed) in enumerate(zip(lines, quoted_blanked(lines)), 1):
        if not line.strip() or (script, line.strip()) in ALLOWED_LINES:
            continue
        if "`" in line:
            more.append((n, "a backtick: write $(…), which this check reads"))
        starts = command_starts(lexed, n > 1 and lines[n - 2].rstrip().endswith("\\"))
        if len(starts) > MOST_COMMANDS:
            more.append((n, "more than %d commands on one line: not read" % MOST_COMMANDS))
            continue
        for start in starts:
            end = command_end(lexed, start)
            while start < end and (lexed[start] == line[start]) and not LOOKUP.match(lexed, start, end):     # else inside a string that began on a line above
                if flag := grouped_flags(line, start, end):
                    more.append((n, "grouped flags %s take an argument this check cannot read" % flag))
                word = SHELL_WORD_AS_WRITTEN.match(line, start, end)
                plain = re.sub(r"\\(.)|'([^']*)'|\"([^\"]*)\"", lambda m: "".join(g or "" for g in m.groups()), word.group(0)) if word else ""
                if MORE_WRAPPERS.fullmatch(plain):
                    more.append((n, "%s runs another command: what it runs is not checked (not on the allow-list)" % plain.rsplit("/", 1)[-1]))
                loop = LOOP.match(lexed, start, end)
                setting = OPTIONAL_SETTING.match(lexed, start, end)
                step = loop or setting or ONE_PREFIX.match(lexed, start, end)
                # a prefix is judged with a plain command in place of what follows, which is judged next
                stop = step.end() if step else end
                part = "" if loop else line[start:stop] + ("true" if step else "")
                part = "env " + part if setting else part
                if part and too_many_prefixes(part):
                    more.append((n, "too many prefixes in one command: not read"))
                # cut out, it must read as it does in its line: a string that began on a line above would turn inside out
                elif part and part != line and quoted_blanked([line[start:stop]])[0] == lexed[start:stop]:
                    # a PIN as an argument is read from the whole line above: cut out, a drill's own functions are unknown
                    more += [(n, why) for _, why in script_problems(part, script) if not why.startswith("a PIN on argv")]
                start = stop
    seen = set(found)
    return found + [problem for problem in dict.fromkeys(more) if problem not in seen]


def strip_strings(line, blank=True, every=False):
    """The line with any trailing comment removed and, with blank, the contents of every quoted string
    that holds whitespace (a message: a gate's name or a flag in a message is not a call). A string with
    no whitespace (a path, "$VAR", "Key=value") is kept: it is part of the command."""
    out, quote, buf, i = [], None, [], 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"':
                buf.append(line[i:i + 2])
                i += 2
                continue
            if c == quote:
                content = "".join(buf)
                # Blanked to the SAME LENGTH, so a position in this view is the same as in the other.
                out.append(("_" * len(content) if blank and (every or re.search(r"\s", content)) else content) + c)
                quote, buf = None, []
            else:
                buf.append(c)
        elif c in "'\"":
            quote = c
            out.append(c)
        elif c == "#" and (i == 0 or line[i - 1] in " \t;"):
            break
        else:
            out.append(c)
        i += 1
    if quote:
        out.append("".join(buf))
    return "".join(out)


def call_view(line):
    """The line for finding CALLS: every quoted string blanked to its own length (a ";" or a gate's
    name inside a string is not a call), and "${" taken apart (a "{" in a parameter expansion is not
    the start of a command)."""
    line = strip_strings(line, every=True)
    # a whole parameter expansion, braces included, blanked to its length (nested ones from the inside)
    while True:
        new = re.sub(r"\$\{[^{}]*\}", lambda m: "$" + "_" * (len(m.group(0)) - 1), line)
        if new == line:
            return line
        line = new


def code_lines(text, blank_strings=False):
    """The script's lines as code: comments and here-documents blanked (line numbers kept), and with
    blank_strings the contents of quoted strings too (for finding calls: a word in a message is not one)."""
    out, heredoc = [], None
    for line in text.splitlines():
        if heredoc is not None:
            out.append("")
            if line.strip() == heredoc:
                heredoc = None
            continue
        code = strip_strings(line, blank=blank_strings)
        bare = call_view(line)
        m = re.search(r"(?<![<$(])<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
        if m and "<<<" not in line and "$((" not in line and "<<" in bare:
            heredoc = m.group(1)
        out.append("" if line.lstrip().startswith("#") else (call_view(line) if blank_strings else code))
    return out


# A gate's failure must stop the PIN (#225): "|| die|exit|return|fail" (or a brace group ending in one) after the
# call, an "if gate; then" or "gate &&" that reaches the PIN only on success, or a plain statement in a "set -e"
# script outside any function. "|| true", a subshell, a command substitution, a background job or a bare call
# with nothing stopping on its status are not gates. die and fail must exit (checked below).
ABORT = re.compile(r"\|\|\s*(?:\{[^}]*?\b(?:exit|return|die|fail)\b|(?:exit|return|die|fail)\b)")
ABORT_EXITS = re.compile(r"\|\|\s*(?:\{[^}]*?\b(?:exit|die|fail)\b|(?:exit|die|fail)\b)")
SET_E = re.compile(r"(?m)^\s*set\s+-[a-z]*e")


def effective(line, match, exiting=(), set_e=False, toplevel=False, tail_of_function=False):
    """Whether this call of a gate (match.group(1) is its name, or the YubiKey bus check) stops what follows
    when it fails. `exiting`: wrappers whose own failure exits the shell, so a plain call of one is enough."""
    name_start = match.start(1) if match.re.groups else match.start()
    prefix, rest = line[:name_start], line[match.end():]
    rest = re.sub(r"\d*[<>]&\d*-?|&>>?", " ", rest)  # a redirection's "&" (2>&1, &>) is not a list operator
    if re.search(r"\$\(\s*$|(?:^|[^$\w])\(\s*$", prefix):
        return False                                   # a subshell or a command substitution: its exit ends only itself
    if re.search(r"(?<!&)&(?!&)", re.split(r"\|\||&&|;|\|", rest)[0]):
        return False                                   # in the background: nothing waits for its status
    name = match.group(1) if match.re.groups else ""
    if name in exiting:
        return True
    if ABORT.search(rest) or re.match(r"[^;|&]*&&", rest) or re.search(r"\bif\s+$", prefix):
        return True
    if tail_of_function and re.fullmatch(r"[^;&]*\s*;?\s*\}?\s*", rest):
        return True                                    # its status is the function's: the caller's "||" decides
    return set_e and toplevel and not prefix.strip() and not re.search(r"\|\||&&|\||&", rest)


class _Calls:
    """Calls of one of the names (and, unless yubikey=False, the YubiKey bus check) that are effective gates."""

    def __init__(self, names, exiting=(), yubikey=True, set_e=False):
        self.names = re.compile(CALL_START + r"(%s)\b" % "|".join(sorted(map(re.escape, names)))) if names else None
        self.exiting, self.yubikey, self.set_e = set(exiting), yubikey, set_e

    def search(self, line, toplevel=False, continued="", tail_of_function=False):
        """continued: the next line, when this one ends with a backslash (its "&&" or "||" may be there)."""
        found = list(self.names.finditer(line)) if self.names else []
        if self.yubikey:
            found += list(YK_PRIMITIVE.finditer(line))
        joined = line.rstrip()[:-1] + " " + continued if continued and line.rstrip().endswith("\\") else line
        for m in sorted(found, key=lambda m: m.start()):
            if effective(joined, m, self.exiting, self.set_e, toplevel, tail_of_function):
                return m
        return None


def calls(names, exiting=(), yubikey=True, set_e=False):
    return _Calls(names, exiting, yubikey, set_e)


def functions(bare):
    """(name, first line, end line, header end) of every shell function. Braces are counted with EVERY
    quoted string blanked: a "{" in a string is not a brace."""
    bare = [strip_strings(line, every=True) for line in bare]
    found, i = [], 0
    while i < len(bare):
        m = FUNCTION.match(bare[i])
        if not m:
            i += 1
            continue
        depth, j = 0, i
        while j < len(bare):
            depth += bare[j].count("{") - bare[j].count("}")
            j += 1
            if depth <= 0:
                break
        found.append((m.group(1), i, j, m.end()))
        i = j
    return found


def gated_functions(lines, bare=None, yubikey=True, with_exiting=False):
    """Shell functions whose body has an effective gate (or a gated function) before its first PIN line. With
    yubikey=False the YubiKey bus check is not a gate (for an OpenSC PIN line). With with_exiting, also the
    subset whose gate's failure exits the shell (a plain call of one of those is a gate)."""
    bare = bare if bare is not None else lines
    lexed = quoted_blanked(lines)
    defs, gated, exiting = functions(bare), set(), set()
    while True:
        gate_call = calls(GATES + tuple(gated), exiting, yubikey)
        added, ungated = {}, set()
        for name, start, end, head in defs:
            if name in gated:
                continue
            first_gate = first_pin = None
            for k in range(start, end):
                code_b = bare[k][head:] if k == start else bare[k]
                code_l = lines[k][head:] if k == start else lines[k]
                code_x = lexed[k][head:] if k == start else lexed[k]
                g = gate_call.search(code_b, continued=bare[k + 1] if k + 1 < len(bare) else "", tail_of_function=(k == end - 1))
                pin = pin_at(code_l, code_b, code_x)
                if first_gate is None and g:
                    first_gate = (k, g.start(), g, code_b)
                if first_pin is None and pin:
                    first_pin = (k, pin.start())
            if first_gate is not None and (first_pin is None or first_gate[:2] < first_pin):
                g, code_b = first_gate[2], first_gate[3]
                called = g.group(1) if g.re.groups else ""
                added[name] = called in exiting or bool(ABORT_EXITS.search(code_b[g.end():]))
            else:
                ungated.add(name)
        for name in ungated:
            added.pop(name, None)
        if not added:
            return (gated, exiting) if with_exiting else gated
        gated |= set(added)
        exiting |= {name for name, exits in added.items() if exits}


def real_card_scripts():
    for path in sorted(E2E.glob("*.sh")):
        text = path.read_text()
        lines = code_lines(text)
        if not any(TOOLS.search(line) for line in lines):
            continue
        if path.name in NO_REAL_CARD or softhsm_only(text):
            continue
        yield path, text, lines


def card_buckets(rel, text):
    """The buckets one script (its path relative to the repository) falls in: exactly one is right (#690)."""
    drill = rel.startswith("e2e/") and rel.count("/") == 1
    tool = any(TOOLS.search(line) for line in code_lines(text))
    excused = rel.rsplit("/", 1)[-1] in NO_REAL_CARD or bool(softhsm_only(text))
    found = set()
    if drill and tool and not excused:
        found.add("real card")
    if drill and tool and excused:
        found.add("excused")
    if rel in CARD_TOOL_ELSEWHERE:
        found.add("card tool, declared")
    if not tool:
        found.add("no card tool")
    return found


def misfiled(scripts):
    """[(script, buckets)] for each (relative path, text) that is not in exactly one bucket."""
    return [(rel, sorted(found)) for rel, text in scripts for found in [card_buckets(rel, text)] if len(found) != 1]


def declared_no_card_with_a_card_tool(scripts):
    """The scripts decided to drive no card that now name a card tool."""
    return [rel for rel, text in scripts if rel in NOT_A_CARD_SCRIPT and "no card tool" not in card_buckets(rel, text)]


# A PIN line that reaches a card through OpenSC: a YubiKey on the bus (ykman's view) is no gate for it (#225).
OPENSC_PIN = re.compile(TOOLS.pattern + r"|--login\b|--so-pin\b|--pin\b|\$P11\b|\$\{P11\}|sc-hsm-pty|\s-l\b")


def ungated_pin_lines(lines, raw=None):
    """lines: code_lines(text); raw: text.splitlines()."""
    raw = raw if raw is not None else lines
    bare = code_lines("\n".join(raw), blank_strings=True) if raw is not lines else lines
    lexed = quoted_blanked(lines)
    set_e = bool(SET_E.search("\n".join(lines)))
    gated, exiting = gated_functions(lines, bare, with_exiting=True)
    gated_o, exiting_o = gated_functions(lines, bare, yubikey=False, with_exiting=True)
    any_gate = calls(GATES + tuple(gated), exiting, True, set_e)
    opensc_gate = calls(GATES + tuple(gated_o), exiting_o, False, set_e)
    helper_any = re.compile(CALL_START + r"(%s)\b" % "|".join(sorted(map(re.escape, gated)))) if gated else None
    helper_o = re.compile(CALL_START + r"(%s)\b" % "|".join(sorted(map(re.escape, gated_o)))) if gated_o else None
    # A function's header is not a call of it, so every header is removed before looking for calls.
    # And a line inside a function looks for its gate only inside that function: a gate in the function
    # defined just above it is not this function's.
    calls_only = [FUNCTION.sub("", line, count=1) for line in bare]
    owner = [None] * len(lines)
    for _, start, end, _ in functions(bare):
        for k in range(start, end):
            owner[k] = start
    for i, line in enumerate(lines):
        pin = pin_at(line, bare[i], lexed[i])
        if not pin:
            continue
        opensc = bool(OPENSC_PIN.search(line))
        gate_call, helper_call = (opensc_gate, helper_o) if opensc else (any_gate, helper_any)
        floor = max(0, i - WINDOW) if owner[i] is None else max(owner[i], i - WINDOW)
        if owner[i] is None:
            # outside a function, the window must not reach into one
            floor = max([floor] + [k + 1 for k in range(floor, i) if owner[k] is not None])
        here = calls_only[i]
        cut = max(0, pin.start() - (len(bare[i]) - len(here)))
        before = calls_only[floor:i] + [here[:cut]]
        toplevel = owner[i] is None
        if any(gate_call.search(l, toplevel, continued=(before[j + 1] if j + 1 < len(before) else here)) for j, l in enumerate(before)) or (helper_call and helper_call.search(here) and helper_call.search(here).start() <= cut):
            continue
        if i > 0 and raw[i - 1].strip().startswith(EMULATED) and re.search(r"softhsm", raw[i], re.I):
            continue
        yield i + 1, line.strip()


def tracked_scripts():
    """Every shell script in the repository: git's list in a checkout, else (an exported tree) every *.sh in it."""
    try:
        listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", "*.sh"], capture_output=True, text=True)
    except OSError:                                    # no git at all (a slim image): the tree is all there is
        listed = None
    if listed is not None and listed.returncode == 0 and listed.stdout:
        return sorted(ROOT / p for p in listed.stdout.split("\0") if p)
    return sorted(p for p in ROOT.rglob("*.sh") if not any(part.startswith(".") for part in p.relative_to(ROOT).parts))


def unscannable(paths):
    """[(script, error)] for each of PATHS that script_problems() raises on: recorded, never skipped."""
    failed = []
    for path in paths:
        try:
            all_problems(path.read_text(), path.name)
        except Exception as e:
            failed.append((str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else path.name, f"{type(e).__name__}: {e}"))
    return failed


class EveryScriptCanBeScanned(unittest.TestCase):
    """#687: script_problems() raised on two repository scripts, so they could not be scanned at all. Uncaught that
    fails closed (an ERROR); a caller that catches it would skip the script and call it clean."""

    def test_every_tracked_script_scans_without_raising(self):
        scripts = tracked_scripts()
        self.assertGreaterEqual(len(scripts), 57, f"found only {len(scripts)} scripts: the walk is not seeing the repository")
        for name, error in unscannable(scripts):       # named here, not an ERROR: the script is what failed
            with self.subTest(script=name):
                self.fail(f"{name} cannot be scanned: {error}")

    def test_the_walk_names_a_script_it_cannot_scan(self):
        # Red control for the walk: a scan that raises is reported with the script's name, never swallowed.
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            planted = Path(d, "planted.sh"); planted.write_text("true\n")
            with mock.patch(__name__ + ".script_problems", side_effect=IndexError("planted")):
                self.assertEqual(unscannable([planted]), [("planted.sh", "IndexError: planted")])

    def test_a_backslash_newline_inside_double_quotes_keeps_every_line(self):
        lines = ['x "a \\', 'b" && y', "z"]
        self.assertEqual(len(quoted_blanked(lines)), 3)
        self.assertEqual(quoted_blanked(lines)[2], "z")

    def test_a_continued_string_keeps_the_next_line_in_its_columns(self):
        # 65's mutant MF kept the line count and shifted line 2 by one column: the variable used as a command after
        # the continued string was then read as quoted, and nothing was found (#689 review).
        found = script_problems('x="a \\\nb"; $CMD arg\n')
        self.assertTrue(any(n == 2 and "used as a command" in why for n, why in found), found)

    def test_the_lexer_refuses_to_drift_from_the_script(self):
        # The check at its source: a lexer that loses a line is a named failure, not an IndexError far away.
        with self.assertRaisesRegex(AssertionError, "saw 1 lines, the script has 2"):
            _check_line_count(["a"], ["a", "b"])
        self.assertEqual(_check_line_count(["a", "b"], ["x", "y"]), ["a", "b"])
        # ...and the lexer goes through it: a check nothing calls guards nothing.
        from unittest import mock
        with mock.patch(__name__ + "._check_line_count", side_effect=AssertionError("checked")) as check:
            with self.assertRaisesRegex(AssertionError, "checked"):
                quoted_blanked(["a", "b"])
        check.assert_called_once()


class EveryScriptHasOneCardDecision(unittest.TestCase):
    # #690: what each script does with a card is decided, once, and a change to it is a named failure.

    def scripts(self):
        return [(path.relative_to(ROOT).as_posix(), path.read_text()) for path in tracked_scripts()]

    def test_every_tracked_script_is_in_exactly_one_card_bucket(self):
        scripts = self.scripts()
        for rel, found in misfiled(scripts):
            with self.subTest(script=rel):
                self.fail("%s is in %s: it must be in exactly one card bucket (a card tool outside the drills is declared in "
                          "CARD_TOOL_ELSEWHERE, with why)" % (rel, found or "no bucket"))
        # the real-card bucket is the set the isolation and gate checks read, not a second opinion
        self.assertEqual({rel for rel, text in scripts if "real card" in card_buckets(rel, text)},
                         {"e2e/" + path.name for path, _, _ in real_card_scripts()})
        tracked = {rel for rel, _ in scripts}
        for rel in list(CARD_TOOL_ELSEWHERE) + list(NOT_A_CARD_SCRIPT):
            self.assertIn(rel, tracked, "%s is declared but is not a tracked script" % rel)

    def test_a_declared_no_card_script_names_no_card_tool(self):
        for rel in declared_no_card_with_a_card_tool(self.scripts()):
            with self.subTest(script=rel):
                self.fail("%s was decided to drive no card (%s), and now names a card tool: decide it again" % (rel, NOT_A_CARD_SCRIPT[rel]))

    def test_a_card_tool_outside_the_drills_needs_a_decision(self):
        self.assertEqual(misfiled([("e2e/lib/planted.sh", "pkcs11-tool -L\n")]), [("e2e/lib/planted.sh", [])])
        self.assertEqual(misfiled([("e2e/lib/bench_cards.sh", "true\n")]),
                         [("e2e/lib/bench_cards.sh", ["card tool, declared", "no card tool"])])
        self.assertEqual(misfiled([("e2e/planted.sh", "pkcs11-tool -L\n"), ("deploy/planted.sh", "true\n")]), [])

    def test_a_no_card_script_that_gains_a_card_tool_is_named(self):
        self.assertEqual(declared_no_card_with_a_card_tool([("e2e/unlock-boot-qemu.sh", "pkcs11-tool -L\n"),
                                                            ("deploy/baremetal/image/build-rootfs.sh", "true\n")]),
                         ["e2e/unlock-boot-qemu.sh"])


class RealCardScriptsAreIsolatedAndGated(unittest.TestCase):

    def test_the_drills_named_in_the_issue_are_among_the_scripts_checked(self):
        checked = {path.name for path, _, _ in real_card_scripts()}
        for name in ("nitrokey-pin-import-drill.sh", "nitrokey-token-swap-drill.sh", "nitrokey-cross-card-restore-drill.sh",
                     "nitrokey-envelope-restore-drill.sh", "nitrokey-two-site-failover-drill.sh", "nitrokey-pin-custody-drill.sh",
                     "yubikey-pin-custody-drill.sh", "pkcs11-contract.sh", "pkcs11-removal.sh", "cosmos-hardware-sign-verify.sh",
                     "kms-two-token-systemd.sh"):
            self.assertIn(name, checked, f"{name} is not recognised as a script that drives a real card")

    def test_every_real_card_script_isolates_opensc(self):
        for path, text, _ in real_card_scripts():
            with self.subTest(script=path.name):
                self.assertRegex("\n".join(code_lines(text)), ISOLATION, f"{path.name} drives a real card through OpenSC without showing OpenSC only its cards "
                                 "(source e2e/lib/bench_cards.sh and call bench_isolate)")

    def test_every_pin_line_is_behind_a_serial_gate(self):
        for path, text, lines in real_card_scripts():
            for number, line in ungated_pin_lines(lines, text.splitlines()):
                with self.subTest(script=path.name, line=number):
                    self.fail(f"{path.name}:{number}: a PIN, SO-PIN or initialisation with no serial gate (bench_gate) "
                              f"within {WINDOW} lines above, and not through a gated helper: {line[:120]}")


    def test_no_real_card_script_has_a_way_past_the_gate_check(self):
        for path, text, _ in real_card_scripts():
            for number, why in all_problems(text, path.name):
                with self.subTest(script=path.name, line=number):
                    self.fail(f"{path.name}:{number}: {why}")

    def test_a_softhsm_only_script_cannot_be_pointed_at_another_module(self):
        # softhsm_only exempts it from isolation and gates; a variable that could name opensc-pkcs11.so
        # instead would take a real card out of reach of both (#225)
        for path in sorted(E2E.glob("*.sh")):
            text = path.read_text()
            if softhsm_only(text):
                with self.subTest(script=path.name):
                    self.assertNotRegex(text, r"\$\{\w+:-[^}\n]*libsofthsm2", f"{path.name}'s SoftHSM module can be overridden by a variable")


class TheCheckItself(unittest.TestCase):
    """The rule must catch what it is for (each case is one a review found or could have found)."""

    def ungated(self, script):
        return [line for _, line in ungated_pin_lines(code_lines(script), script.splitlines())]

    def test_an_ungated_login_is_caught_in_every_spelling(self):
        for line in ("pkcs11-tool --slot 0 --login --pin env:P -O", "pkcs11-tool --change-pin --pin env:A --new-pin env:B",
                     "pkcs11-tool --unlock-pin --puk env:P", "sc-hsm-tool --pin env:P --wrap-key k", "sc-hsm-tool --unwrap-key k",
                     "pkcs15-tool --unblock-pin", "pkcs15-init --erase-card", "opensc-explorer -r 0",
                     'REGALIA_X_PIN="$P" go test ./x', "systemd-run -p LoadCredentialEncrypted=x.pin:/c true",
                     'python3 e2e/lib/sc-hsm-pty.py sc-hsm-tool --initialize', '"$IMPORT" --pin-file f'):
            with self.subTest(line):
                self.assertEqual(self.ungated("true\n" + line + "\n"), [line])

    def test_a_gate_must_be_called_and_before_the_pin(self):
        for script in ('echo "bench_gate S"\npkcs11-tool --login\n', "true # bench_gate S\npkcs11-tool --login\n",
                       "x --bench_gate\npkcs11-tool --login\n", "pkcs11-tool --login; bench_gate S\n",
                       "bench_gate S\n" + "true\n" * 5 + "pkcs11-tool --login\n", "gate S\npkcs11-tool --login\n"):
            with self.subTest(script):
                self.assertEqual(len(self.ungated(script)), 1)
        for script in ("set -e\nbench_gate S\n" + "true\n" * 2 + "pkcs11-tool --login\n", "bench_gate S || exit; pkcs11-tool --login\n",
                       "if bench_gate S; then pkcs11-tool --login; fi\n", "target_ok && pkcs11-tool --login\n"):
            with self.subTest(script):
                self.assertEqual(self.ungated(script), [])

    def test_a_helper_is_a_gate_only_if_it_gates_before_its_pin(self):
        script = ('good(){ bench_gate "$1" || return 97\n  pkcs11-tool --login "$@"; }\n' + "true\n" * 6 +
                  'late(){ pkcs11-tool --login "$@"; bench_gate S; }\n'
                  'talk(){ echo "no bench_gate here"; pkcs11-tool --list-slots; }\n'
                  'gate(){ :; }\n' + "true\n" * 6 +
                  'good --login\n' + "true\n" * 6 + 'late --login\n' + "true\n" * 6 + 'talk --login\n'
                  + "true\n" * 6 + "gate S\npkcs11-tool --login\n" + "true\n" * 6 + "echo good; pkcs11-tool --login\n")
        lines = code_lines(script)
        self.assertEqual(gated_functions(lines, code_lines(script, blank_strings=True)), {"good"})
        self.assertEqual(self.ungated(script), ['late(){ pkcs11-tool --login "$@"; bench_gate S; }', "late --login", "talk --login",
                                                "pkcs11-tool --login", "echo good; pkcs11-tool --login"])

    def test_a_brace_in_a_string_does_not_join_two_functions(self):
        script = 'bad(){ echo "{"; pkcs11-tool --login; }\ngood(){ bench_gate S || return 97; pkcs11-tool --login; }\n'
        self.assertEqual(gated_functions(code_lines(script), code_lines(script, blank_strings=True)), {"good"})

    def test_comments_and_here_documents_are_not_code(self):
        script = "# pkcs11-tool --login in a comment\ncat <<'PY1'\npkcs11-tool --login\nPY1\necho $((1<<FOO))\npkcs11-tool --login\n"
        self.assertEqual(self.ungated(script), ["pkcs11-tool --login"])

    def test_the_emulated_marker_only_covers_a_softhsm_line_directly_below_it(self):
        ok = EMULATED + "\nsofthsm2-util --init-token --so-pin x\n"
        not_softhsm = EMULATED + "\npkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so --login\n"
        too_far = EMULATED + "\ntrue\nsofthsm2-util --init-token --so-pin x\n"
        self.assertEqual(self.ungated(ok), [])
        self.assertEqual(len(self.ungated(not_softhsm)), 1)
        self.assertEqual(len(self.ungated(too_far)), 1)

    def test_isolation_named_only_in_a_comment_does_not_count(self):
        self.assertNotRegex("\n".join(code_lines("# we use bench_isolate elsewhere\n")), ISOLATION)

    def test_a_gate_in_the_function_above_does_not_count(self):
        script = 'a(){ bench_gate S || return 97\n  pkcs11-tool --login; }\nb(){ pkcs11-tool --login "$@"; }\n'
        self.assertEqual(self.ungated(script), ['b(){ pkcs11-tool --login "$@"; }'])

    def test_starting_a_service_is_a_pin_use(self):
        self.assertEqual(self.ungated("true\nsudo systemctl start kms.service\n"), ["sudo systemctl start kms.service"])

    def test_a_helper_that_calls_a_gated_helper_is_gated(self):
        script = 'g(){ bench_gate "$1" || exit 1; }\nw(){ g "$1"; sc-hsm-tool --initialize; }\n' + "true\n" * 6 + "w S\n"
        self.assertEqual(gated_functions(code_lines(script), code_lines(script, blank_strings=True)), {"g", "w"})

    def test_positions_are_compared_on_the_same_text(self):
        for script in ('pkcs11-tool --label "a b c d e f g h i j k l m" --login; bench_gate S\n',
                       'f(){ say "a b c d e f g h i j k l m n o p q"; pkcs11-tool --login "$@"; bench_gate S; }\n' + "true\n" * 6 + "f -O\n",
                       'echo "x;bench_gate"\npkcs11-tool --login\n', ': "${bench_gate:=1}"\npkcs11-tool --login\n'):
            with self.subTest(script):
                self.assertTrue(self.ungated(script))

    def test_a_yubikey_gate_is_trusted_for_what_it_does_not_by_name(self):
        real = 'yk_gate(){ ykman list --serials | grep -qx "$1"; }\nphase(){ yk_gate "$2" || exit; systemd-run -p LoadCredentialEncrypted=x.pin:/c t; }\n'
        fake = 'yk_gate(){ :; }\nphase(){ yk_gate "$2" || exit; systemd-run -p LoadCredentialEncrypted=x.pin:/c t; }\n'
        self.assertEqual(self.ungated(real), [])
        self.assertEqual(len(self.ungated(fake)), 1)

    def test_the_envelope_drills_key_listing_gates_in_the_main_shell(self):
        # has_kek runs p11 in a pipeline: p11's own gate would only end a subshell, and "nothing listed"
        # would read as "no key". The gate in has_kek itself is what stops the drill.
        self.assertIn("has_kek(){ gate; p11", (E2E / "nitrokey-envelope-restore-drill.sh").read_text())

    def test_a_gated_helper_after_the_pin_on_the_same_line_does_not_count(self):
        script = 'good(){ bench_gate "$1" || return 97; }\n' + "true\n" * 6 + "pkcs11-tool --login; good S\n"
        self.assertEqual(self.ungated(script), ["pkcs11-tool --login; good S"])

    def test_short_flags_and_other_spellings(self):
        for line in ("pkcs11-tool -l -p env:P -O", "pkcs15-tool --verify-pin", "systemctl enable --now kms"):
            with self.subTest(line):
                self.assertEqual(self.ungated("true\n" + line + "\n"), [line])

    def test_a_softhsm_only_script_is_not_a_real_card_script(self):
        self.assertTrue(softhsm_only('MODULE=/usr/lib/softhsm/libsofthsm2.so\npkcs11-tool --module "$MODULE" --login'))
        self.assertFalse(softhsm_only('M=/usr/lib/softhsm/libsofthsm2.so\nN=/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so'))


    def test_a_gate_whose_status_is_ignored_is_not_a_gate(self):
        """#225: a gate counts only when its failure stops what follows."""
        for script in ("bench_gate S || true\npkcs11-tool --login\n", "bench_gate S\npkcs11-tool --login\n",
                       "( bench_gate S )\npkcs11-tool --login\n", "x=$(bench_gate S)\npkcs11-tool --login\n",
                       "bench_gate S &\npkcs11-tool --login\n", "if ! bench_gate S; then :; fi\npkcs11-tool --login\n",
                       "if false; then bench_gate S; fi\npkcs11-tool --login\n",
                       "set -e\nf(){ bench_gate S; pkcs11-tool --login; }\n",
                       "w(){ bench_gate \"$1\" || return 97; }\n" + "true\n" * 6 + "w S\npkcs11-tool --login\n"):
            with self.subTest(script):
                self.assertEqual(len(self.ungated(script)), 1, script)
        for script in ("bench_gate S || die x\npkcs11-tool --login\n", "bench_gate S || { echo no; exit 2; }\npkcs11-tool --login\n",
                       "set -e\nbench_gate S\npkcs11-tool --login\n", "bench_gate S 2>&1 || exit 1\npkcs11-tool --login\n",
                       "w(){ bench_gate \"$1\" || die no; }\n" + "true\n" * 6 + "w S\npkcs11-tool --login\n",
                       "w(){ bench_gate \"$1\" || return 97; }\n" + "true\n" * 6 + "w S || exit\npkcs11-tool --login\n",
                       "bench_gate S \\\n  || exit 1\npkcs11-tool --login\n"):
            with self.subTest(script):
                self.assertEqual(self.ungated(script), [], script)

    def test_a_yubikey_on_the_bus_is_no_gate_for_an_opensc_pin(self):
        yk = 'yk_gate(){ ykman list --serials | grep -qx "$1" || return 97; }\n' + "true\n" * 6
        self.assertEqual(len(self.ungated(yk + 'yk_gate S || exit\npkcs11-tool --login\n')), 1)
        self.assertEqual(self.ungated(yk + 'yk_gate S || exit\nsystemd-run -p LoadCredentialEncrypted=x.pin:/c t\n'), [])

    def problems(self, script, name=None):
        return [why for _, why in all_problems(script, name)]

    def test_a_path_that_ends_like_a_shell_stays_refused(self):
        # #692 asks to clear /x/fresh. Every looser pattern tried lost a real shell (pwsh, bin//newsh, ''/elvish): the false alarm
        # stays, and a drill that needs such a path gets its exact line allowed, with the reason.
        for line in ("/x/fresh -c x", "/bin/mksh -c true", "/usr/bin/pwsh -Command x", "bin//newsh -c true", "/usr/bin/''/elvish -c true"):
            self.assertIn("invokes a shell", " ".join(self.problems(line + "\n")), line)

    def test_each_wrapper_is_refused_by_name(self):
        # #700: a wider list, decided against refusing every unknown command with a card tool in its arguments: that would
        # refuse the drills' own terminal helper. This copy is independent: a name dropped from either list fails here.
        for name in """stdbuf setsid ionice chrt taskset unshare nsenter flock setpriv runuser chroot xargs doas su sg newgrp
                       watch parallel faketime strace ltrace unbuffer script busybox setarch linux32 linux64 numactl prlimit
                       chpst pkexec firejail bwrap nocache eatmydata daemonize start-stop-daemon catchsegv valgrind trickle
                       torsocks proxychains proxychains4 runcon aa-exec envdir setuidgid gosu su-exec chronic systemd-inhibit""".split():
            for form in ("%s pkcs11-tool -L", "/usr/bin/%s pkcs11-tool -L", "true; sudo -n %s pkcs11-tool -L"):
                with self.subTest(form % name):
                    self.assertIn(name + " runs another command", " ".join(self.problems(form % name + "\n")))
        for line in ('python3 -Es "$ROOT/e2e/lib/sc-hsm-pty.py" sc-hsm-tool "$@"', "for t in openssl flock; do", "echo gosu",
                     "for t in pkcs11-tool openssl python3 flock; do command -v \"$t\" >/dev/null || die \"$t is required\"; done"):
            self.assertEqual(self.problems(line + "\n"), [], line)

    def test_grouped_flags_with_an_argument_are_refused(self):
        for line in ("sudo -nu root setsid pkcs11-tool -L", 'sudo "-Eu" root true', "sudo -u root -ng staff x",
                     "env -iu X x", "env -u X -iC /tmp x", "env -iS 'x y'", "nice -vn 5 x", "timeout -vk 5 30 x",
                     "sudo timeout -vs TERM 1 x", "exec -ca name x"):
            self.assertIn("grouped", " ".join(self.problems(line + "\n")), line)
        for line in ("sudo -nE pkcs11-tool -L", "sudo -u root pkcs11-tool -lu", "exec -cl x", "env -i LANG=C x"):
            self.assertEqual(self.problems(line + "\n"), [], line)

    def test_each_command_of_a_line_is_checked(self):
        for line, why in (('export LANG=C; export NK_PIN="$P"', "exports NK_PIN"), ("unset X; unset -f die", "unset of a function"),
                          ("env FOO=1 env LANG=C x", "exports FOO"), ("sudo -u root env FOO=1 x", "exports FOO"),
                          ("sudo -n timeout 1 env FOO=1 x", "exports FOO"), ("while env FOO=1 x; do", "exports FOO"),
                          ("while unset -f die; do", "unset of a function"), ('while "$CMD"; do', "used as a command"),
                          ("declare x; sudo -u root declare -x BAD=1", "exports BAD"), ("env LANG=C x; env BAD=1 x", "exports BAD"),
                          ('trap cleanup EXIT; sudo -n trap "$BAD" EXIT', "trap with code"),
                          ("sudo -u root unset -f die", "unset of a function"), ("sudo -u root export BAD=1", "exports BAD"),
                          ("while declare x=$(export BAD=1; echo ok); do break; done", "exports BAD"),
                          ('while env echo "$(export BAD=1; echo ok)"; do break; done', "exports BAD"),
                          ("until bounded $(unset -f die) unset X; do break; done", "unset of a function"),
                          ('while bounded $(trap "$BAD" EXIT) trap cleanup EXIT; do break; done', "trap with code"),
                          ('sudo -u root env LANG=C ${BAD:+BAD="$BAD"} x', "exports BAD"), ('sudo command "$CMD"', "used as a command")):
            self.assertIn(why, " ".join(self.problems(line + "\n")), line)

    def test_a_loop_and_a_backtick_start_commands(self):
        for form in ("while %s; do :; done", "until %s; do :; done", "until ! %s; do :; done"):
            for cmd, why in (("setsid", "runs another command"), ("export BAD=1", "exports BAD"), ("env BAD=1 x", "exports BAD"),
                             ("unset -f die", "unset of a function"), ('trap "$BAD" EXIT', "trap with code"), ("enable -n exit", "enable:"),
                             ("source x", "sources a script"), ("alias die=true", "aliases:"), ('"$CMD"', "used as a command")):
                self.assertIn(why, " ".join(self.problems(form % cmd + "\n")), form % cmd)
        for line in ("out=`setsid x`", 'out="`setsid x`"', "echo '`setsid`'"):
            self.assertIn("a backtick", " ".join(self.problems(line + "\n")), line)

    def test_a_case_pattern_is_no_command_after_in(self):
        # #700 asks that a case arm's pattern is accepted. It is after "in" on the same line. At a line's start a wrapper's name stays
        # refused, as before: telling it from "$(\nxargs)" takes a shell parser. Allow the exact line if a drill needs one.
        for script in ('case "$1" in watch|--watch=*) shift;; esac', 'case "$1" in\n  --watch|-w) shift;;\nesac'):
            self.assertEqual(self.problems(script + "\n"), [], script)
        for script in ("case x in\n-a) setsid x;;\nesac", "case x in\n  a|b) sudo -n setsid x;;\nesac", "case x in\nwatch) shift;;\nesac",
                       "case x in\n  a) :;;\n  su | flock) :;;\nesac", "printf x |\ncase $(echo in\nxargs | xargs) in\n*) :;;\nesac",
                       "x=$(echo do case x in\nsetsid)", "printf x | ( : <<';;'\n;;\nxargs)", "x=$(# ;&\nsetsid)"):
            self.assertIn("runs another command", " ".join(self.problems(script + "\n")), script)

    def test_what_is_no_command_is_not_read_as_one(self):
        for script in ('if [[ "$a" == x || "$b" == y ]]; then :; fi', 'A=("$x" "$y")', "n=$(($a - $b)); m=$(( $n | 1 ))",
                       'command -v "$t" >/dev/null || exit 2', 'sudo command -V "$t"',
                       'sudo env LANG=C ${OPENSC_CONF:+OPENSC_CONF="$OPENSC_CONF"} \\\n  x',
                       'x=$(tool a \\\n   "$B" c)', "x=$(awk '\n  { if ($1) print }' f)", 'f(){ case "$1" in "$A"|"$B") :;; esac; }'):
            self.assertEqual(self.problems(script + "\n"), [], script)

    def test_a_line_with_too_many_commands_is_refused_unread(self):
        self.assertIn("more than 40 commands", " ".join(self.problems("true; " * 41 + "\n")))
        self.assertEqual(self.problems("true; " * 40 + "\n"), [])

    def test_every_way_past_the_check_found_so_far_is_refused(self):
        """Each spelling a read found (#225, 51's two reads of #287), and the general forms they belong to."""
        cases = {
            # a shell, by name, by path, piped into, with -c in every spelling
            "sh -c '$CMD'\n": "invokes a shell", "sh -c 'eval \"$1\"' _ \"$X\"\n": "invokes a shell",
            'echo "$CMD" | bash\n': "invokes a shell", "printf x | sh -s\n": "invokes a shell",
            'bash -e -c "$X"\n': "invokes a shell", 'bash --norc -c "$X"\n': "invokes a shell",
            'dash -c "$X"\n': "invokes a shell", '/usr/bin/bash -c "$X"\n': "invokes a shell", "/bin/sh x\n": "invokes a shell",
            "exec bash -c x\n": "invokes a shell", "command bash -c x\n": "invokes a shell", "env -S 'bash -c x'\n": "env -S",
            'sudo sh -c "$X"\n': "invokes a shell", "bash <<EOF\npkcs11-tool --login\nEOF\n": "invokes a shell",
            "bash /dev/stdin <<< x\n": "invokes a shell",
            # a variable, or a command's output, as the command
            '"$SH" -c "$X"\n': "used as a command", "${CMD}\n": "used as a command", '"$(printf bash)" -c x\n': "used as a command",
            '"$IMPORT" --pin-file f\n': "used as a command",
            # eval, sources, aliases
            'eval "$CMD"\n': "eval", 'source <(printf %s "$CMD")\n': "sources a script", ". /dev/stdin\n": "sources a script",
            '. "$X/x.sh"\n': "sources a script", "shopt -s expand_aliases\n": "aliases", "alias bench_gate=true\n": "aliases",
            # gates and their failure path
            "bench_gate(){ :; }\n": "shadows bench_gate", "function bench_gate { :; }\n": "shadows bench_gate",
"die(){ echo no; }\n": "die does not exit",
            "if false; then bench_gate S; fi\n": "constant condition",
            # exports: every form, every name not on the allow-list
            'export NK_PIN="$P"\n': "exports NK_PIN", 'declare -x NK_PIN="$P"\n': "exports NK_PIN",
            'typeset -gx so_pin="$P"\n': "exports so_pin", "readonly -x PIN=1\n": "exports PIN", "local -x x=1\n": "exports x",
            'export "NK_PIN=$P"\n': "exports NK_PIN", 'export A NK_PIN="$P"\n': "exports A", 'export "$name"\n': "exports $name",
            'pin="$P"; export pin\n': "exports pin", "export SOMETHING=1\n": "exports SOMETHING",
            "env NK_PIN=1 cmd\n": "exports NK_PIN", "set -a\n": "allexport", "set -o allexport\n": "allexport",
            "sudo env NK_PIN=1 cmd\n": "exports NK_PIN",
            # 51's third read: builtins shadowed, other interpreters, unchecked values
            "exit(){ :; }\n": "shadows a shell builtin", "grep(){ return 0; }\n": "shadows a shell builtin",
            "command(){ :; }\n": "shadows a shell builtin", "ykman(){ :; }\n": "shadows a shell builtin",
            'python3 -c "$X"\n': "python -c", 'python3 -I -c "$X"\n': "python -c", "python3 - <<< \"$X\"\n": "standard input",
            'perl -e "$X"\n': "-e", "awk '{system($0)}' <<< \"$X\"\n": "awk running a command", 'trap "$X" EXIT\n': "trap",
            '"$W/../../usr/bin/pkcs11-tool" --login\n': "used as a command", "W=/usr/bin\n": "W set to",
            'W="$X"\n': "W set to", 'export OPENSC_CONF="$X"\n': "OPENSC_CONF with a value",
            'env OPENSC_CONF="$X" pkcs11-tool -L\n': "OPENSC_CONF with a value", 'export PATH="$W:$PATH"\n': "PATH with a value",
            # 51's fourth read
            "enable -n exit\n": "enable", "unset -f die\n": "unset of a function", "unset die\n": "unset of a function",
            "builtin enable -n exit\n": "enable", "command enable -n exit\n": "enable", "command unset -f die\n": "unset of a function",
            "builtin trap 'return 1' DEBUG\n": "DEBUG", "command alias die=true\n": "alias", "env -i PATH=/x export X=1\n": "export",
            "shopt -s extdebug\n": "extdebug", "trap 'return 1' DEBUG\n": "DEBUG", "trap cleanup ERR\n": "ERR",
            'python3 "$X"\n': "script chosen by a variable", 'python3 -Es "$W/../x.py"\n': "script chosen by a variable", 'python3 "$(dirname "$0")/../x.py"\n': "script chosen by a variable",
        }
        for script, why in cases.items():
            with self.subTest(script):
                self.assertTrue(any(why in w for w in self.problems(script)), self.problems(script))

    def test_an_option_argument_does_not_hide_the_command_after_it(self):
        # #685: a prefix's option that takes an argument (timeout -k 5, nice -n 5, env -u X) was read as a flag alone,
        # its argument taken for the command, and the refused word after it went unseen.
        refused = {
            # controls, refused before #685 too
            "timeout 30 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "timeout -k 5 30 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            'timeout -k "$KILL_GRACE" 30 env FOO=1 pkcs11-tool -L\n': "exports FOO",
            "timeout -k5 30 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "timeout --kill-after=5 30 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "timeout --kill-after 5 30 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "timeout -s KILL 30 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "timeout --signal=KILL 30 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "timeout --signal KILL 30 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "timeout --foreground -k 5 -s TERM 30 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "timeout -k 5 30 unset -f bench_gate\n": "unset of a function",
            "nice -n 5 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "nice -n5 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "nice --adjustment=5 env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "env -u X FOO=1 pkcs11-tool -L\n": "exports FOO",
            "env --unset=X FOO=1 pkcs11-tool -L\n": "exports FOO",
            "env -C /tmp FOO=1 pkcs11-tool -L\n": "exports FOO",
            "env -u X -S 'bash -c x'\n": "env -S",
            "exec -a x env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "exec -ax env FOO=1 pkcs11-tool -L\n": "exports FOO",
            "exec -c -a x env FOO=1 pkcs11-tool -L\n": "exports FOO",
            'exec -a "a b" env FOO=1 pkcs11-tool -L\n': "exports FOO",
            "exec -a 'a b' env FOO=1 pkcs11-tool -L\n": "exports FOO",
            'timeout -k "$G" -s "KILL" 30 env FOO=1 pkcs11-tool -L\n': "exports FOO",
            "timeout -k 5 30 env -u X FOO=1 pkcs11-tool -L\n": "exports FOO",
            # a prefix whose options the grammar cannot read is refused, not skipped
            "timeout --bogus 30 pkcs11-tool -L\n": "timeout prefix with options this check cannot read",
            "nice --bogus pkcs11-tool -L\n": "nice prefix with options this check cannot read",
            "exec --bogus pkcs11-tool -L\n": "exec prefix with options this check cannot read",
        }
        for script, why in refused.items():
            with self.subTest(refused=script):
                self.assertTrue(any(why in w for w in self.problems(script)), self.problems(script))
        # Controls: the same prefixes over allowed names and plain commands stay clean.
        for fine in ("timeout -k 5 30 env LANG=C pkcs11-tool -L\n", 'timeout -k "$KILL_GRACE" 30 pkcs11-tool -L\n',
                     "timeout 30 pkcs11-tool -L\n", "timeout --kill-after=5 --signal=TERM 30 pkcs11-tool -L\n",
                     "nice -n 5 pkcs11-tool -L\n", "nice -5 pkcs11-tool -L\n", "env -u X pkcs11-tool -L\n",
                     "env -i LANG=C pkcs11-tool -L\n", "exec -a x pkcs11-tool -L\n", "exec -c pkcs11-tool -L\n",
                     'exec -a "a b" pkcs11-tool -L\n', "exec -l -c pkcs11-tool -L\n"):
            with self.subTest(fine=fine):
                self.assertEqual(self.problems(fine), [])

    def test_a_long_prefix_is_read_in_linear_time(self):
        # The option grammar is repeated; overlapping alternatives would make a refused line take exponential time.
        import time
        # "-uX" is a word an option-with-argument and a catch-all flag could both match, if they overlapped.
        for line in ("env " + "-uX " * 22 + "\x00\n", "env " + "-i " * 40 + "-u X " * 40 + "\x00\n", "timeout " + "-k 5 " * 40 + "-\n",
                     "nice " + "-n 5 " * 40 + "-\n", "exec " + "-a x " * 40 + "-\n", "env " + "--unset=X " * 40 + "-S\n",
                     # a lookup behind a loop: its arguments are no chain of prefixes to take apart
                     "while command -v " + "nice -5 " * 32 + "x; do :; done\n",
                     # a chain of prefixes inside a string, behind a loop: one word to the shell
                     'while env LANG="a ' + "nice -5 " * 32 + 'x" false; do :; done\n', 'while timeout "a ' + "nice -5 " * 32 + "\n",
                     'while env LANG="a ' + "nice -n " * 32 + 'x" false; do :; done\n'):
            t0 = time.perf_counter()
            self.problems(line)
            self.assertLess(time.perf_counter() - t0, 1.0, line[:40])

    def test_a_command_with_a_long_chain_of_prefixes_is_refused_unread(self):
        for line in ('while env LANG="a ' + "nice -5 " * 32 + 'x" false; do :; done\n', 'while timeout "a ' + "nice -5 " * 32 + "\n"):
            self.assertIn("too many prefixes", " ".join(self.problems(line)), line[:40])
        for line in ('while env LANG="a nice -5 x" false; do :; done\n', "while sudo -n timeout -k 5 30 env -u A -u B -u C LANG=C x; do :; done\n"):
            self.assertEqual(self.problems(line), [], line)

    def test_a_command_that_runs_another_is_refused(self):
        # #688: each wrapper 65 measured, and the issue named, ahead of a refused export and ahead of a plain tool
        for wrapper in ("stdbuf -oL", "setsid", "ionice -c 3", "chrt -o 0", "taskset -c 0", 'flock "$W/l"',
                        "setpriv --reuid 1000", "xargs", "unshare -n", "nsenter -t 1 -n", "runuser -u u --", "chroot /x",
                        "doas", "nohup setsid", "timeout 5 stdbuf -oL"):
            for after in ("env FOO=1 pkcs11-tool -L", "pkcs11-tool -L"):
                with self.subTest(wrapper=wrapper, after=after):
                    found = self.problems("%s %s\n" % (wrapper, after))
                    self.assertTrue(any("runs another command" in why for why in found), found)
        self.assertTrue(any("runs another command" in why for why in self.problems("pkcs11-tool -L | xargs echo\n")))

    def test_a_wrapper_in_a_substitution_after_sudo_or_spelled_otherwise_is_refused(self):
        # #697 review B1: regalia-dc's two forms, inside "$(…)" and after sudo; then the same name spelled so that a
        # name match misses it: by path, escaped, quoted, split by an empty quote
        for line in ('x="$(stdbuf -oL env NK_PIN=1 pkcs11-tool -L)"', 'sudo stdbuf -oL env NK_PIN=1 pkcs11-tool -L',
                     'sudo -u root -E stdbuf -oL pkcs11-tool -L', 'sudo --user=root -n setsid pkcs11-tool -L',
                     'timeout 5 sudo -n stdbuf -oL pkcs11-tool -L', 'r=$(sudo setsid pkcs11-tool -L)',
                     '/usr/bin/stdbuf -oL pkcs11-tool -L', '\\stdbuf -oL pkcs11-tool -L', '"stdbuf" -oL pkcs11-tool -L',
                     "'stdbuf' -oL pkcs11-tool -L", "std''buf -oL pkcs11-tool -L", 's"et"sid pkcs11-tool -L',
                     'x="$(/usr/bin/setsid pkcs11-tool -L)"'):
            with self.subTest(line=line):
                found = self.problems(line + "\n")
                self.assertTrue(any("runs another command" in why for why in found), found)
        # the wrapper is named, as the shell would run it
        self.assertIn("stdbuf runs another command", " ".join(self.problems("std''buf -oL pkcs11-tool -L\n")))

    def test_what_a_drill_bound_runs_is_checked_like_what_timeout_runs(self):
        # #684 moves token calls from timeout N to bounded N / bench_bounded N: a wrapper, an env or an unset after
        # either is refused as it is after timeout N, and a plain bounded tool call stays fine
        # each takes one word before the command: a number, a variable, a substitution, quoted or not; and an
        # assignment may come first, as pkcs11-contract.sh writes it (the widest form a caller writes)
        for line in ("bounded 60 setsid pkcs11-tool -L", "bench_bounded 5 stdbuf -oL pkcs11-tool -L",
                     'x="$(bounded 60 /usr/bin/setsid pkcs11-tool -L)"', "bounded 60 sudo -n stdbuf -oL pkcs11-tool -L",
                     "timeout 60 setsid pkcs11-tool -L", 'bounded "$PROBE_BOUND" setsid pkcs11-tool -L',
                     'bench_bounded "${BOUND}" stdbuf -oL pkcs11-tool -L', "bounded ${B:-60} setsid pkcs11-tool -L",
                     'bounded "$(bound_for p11)" setsid pkcs11-tool -L', "bounded $(bound_for p11) setsid pkcs11-tool -L",
                     'REGALIA_Q_PIN="$Q_PIN" bounded "$PROBE_BOUND" setsid pkcs11-tool -L',
                     'A=1 B= bench_bounded 5 stdbuf -oL pkcs11-tool -L', "X=1 timeout 60 setsid pkcs11-tool -L",
                     "X=1 setsid pkcs11-tool -L"):
            with self.subTest(line=line):
                found = self.problems(line + "\n")
                self.assertTrue(any("runs another command" in why for why in found), found)
        for pre in ("", "timeout 60 ", "bounded 60 ", "bench_bounded 5 "):
            with self.subTest(env_after=pre):
                self.assertEqual(bool(self.problems(pre + "env NK_PIN=1 pkcs11-tool -L\n")),
                                 bool(self.problems("env NK_PIN=1 pkcs11-tool -L\n")))
        for fine in ('bounded 60 pkcs11-tool --module "$MOD" -L', "bench_bounded 5 pkcs11-tool -L", "echo bounded 60 setsid",
                     'REGALIA_Q_PIN="$Q_PIN" bounded "$PROBE_BOUND" python3 -Es "$HERE/lib/p11_extract_probe.py"',
                     "X=setsid pkcs11-tool -L", "bounded 60 echo setsid"):
            with self.subTest(fine=fine):
                self.assertFalse(any("runs another command" in why for why in self.problems(fine + "\n")),
                                 self.problems(fine + "\n"))

    def test_a_wrapper_name_that_is_not_the_command_is_not_one(self):
        # an option's argument, a substitution's text, an assignment's value, a relative path: not a wrapper run
        for fine in ("sudo -u stdbuf pkcs11-tool -L", "sudo --user stdbuf pkcs11-tool -L", 'x="$(printf stdbuf)"',
                     "W=/x/stdbuf", "echo /usr/bin/stdbuf", "./stdbuf.d/run", "/usr/bin/stdbuffer x", "sudo pkcs11-tool -L"):
            with self.subTest(fine=fine):
                self.assertFalse(any("runs another command" in why for why in self.problems(fine + "\n")), self.problems(fine + "\n"))

    def test_a_wrapper_name_inside_a_word_or_a_string_is_not_one(self):
        # in a string, a ";" or "|" is no command boundary: the wrapper's name after one is text (strings are blanked)
        for fine in ('echo "run it under stdbuf"\n', 'echo "a; stdbuf x"\n', "printf '%s' \"x | xargs y\"\n", "stdbuffer x\n",
                     "my-setsid x\n", "./xargs.d/x\n", "W=/su/x\n"):
            with self.subTest(fine=fine.strip()):
                self.assertFalse(any("runs another command" in why for why in self.problems(fine)), self.problems(fine))

    def test_the_known_good_forms_pass(self):
        for fine in ("export -n NK_PIN\n", "export PATH=\"$PATH:/sbin\"\n", "declare -A SLOT\n",
                     "local pin=1\n", '. "$ROOT/e2e/lib/bench_cards.sh"\n', '. "$CEREMONY/tools/hsm-reader-select.sh"\n',
                     "set -euo pipefail\n", "die(){ echo no; exit 2; }\n", "x=$(ls)\n", 'for f in "$@"; do :; done\n',
                     "printf '%s' x | grep -q y\n", "./scripts/build.sh\n", "ssh host true\n",
                     # not commands: case labels, a "…" nested in "$(…)", an awk program over several lines
                     'f(){ case "$1" in "$A") echo a;; "$B:so"|"$C") echo b;; esac; }\n',
                     'n="$(grep -cE "ID: *($X|$Y)" <<< "$l")"\n', "r=\"$(awk '\n  { if ($NF == w) print $1 }' f)\"\n",
                     '"$W/regalia-audit-collector" -state "$W/s"\n',
                     "trap cleanup EXIT\n", "trap 'cleanup_keys; rm -rf \"$W\"' EXIT\n", "python3 -I -c 'import sys'\n",
                     "python3 -I - x <<'PY'\nprint(1)\nPY\n", 'W="$(mktemp -d)"\n', 'STATE="$(mktemp -d "${TMPDIR:-/tmp}/x.XXXX")"\n',
                     'ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"\n', "STATE=/var/lib/regalia-kms\n",
                     'export OPENSC_CONF="$W/opensc.conf"\n', 'export PATH="$PATH:/usr/sbin:/sbin"\n',
                     'export HSM_PKCS11_MODULE="$MODULE"\n', "awk '{print $1}' f\n",
                     'python3 -Es "$ROOT/e2e/cosmos_kms_tx.py" build\n', 'python3 -Es "$(dirname "$0")/lib/opensc_isolate.py" "$SLOT"\n', "unset HSM_USER_PIN\n", "trap cleanup EXIT HUP INT TERM\n"):
            with self.subTest(fine):
                self.assertEqual(self.problems(fine), [])
        # an allow-listed line passes only in its own script
        line = "sudo sh -c 'ls /etc/polkit-1/rules.d/ /usr/share/polkit-1/rules.d/ 2>/dev/null' | grep -q qubes\n"
        self.assertTrue(self.problems(line))
        self.assertEqual(self.problems("if " + line.rstrip("\n") + "; then\n", "kms-two-token-systemd.sh"), [])

    def test_a_secret_in_any_variable_before_a_command_is_a_pin_line(self):
        for line in ('NK_PIN="$P" go test ./x', "PIN=1234 ./cmd", 'MY_SO_PIN="$S" ./tool --x', "pin=1 ./cmd",
                     'HSM_PUK="$P" ./x', 'APP_SECRET="$S" ./x', 'DB_PASSWORD="$P" ./x'):
            with self.subTest(line):
                self.assertEqual(self.ungated("true\n" + line + "\n"), [line])
        self.assertEqual(self.ungated('true\nHSM_PIN="$(cat f)"\nX_PIN=1; echo ok\nHSM_KEYPIN=1 ./x\nPIN_FILE=f ./x\n'), [])

    def test_a_pin_handed_over_inside_a_quoted_substitution_is_a_pin_line(self):
        """#675: the blanked view blanks a whole quoted "$( … )", so a PIN handed to a command inside one was no PIN line
        at all, and an ungated one passed (measured in #673: its gate removed, both suites stayed green)."""
        for line in ('out="$(REGALIA_Q_PIN="$Q_PIN" python3 -Es x.py 2>&1)"', 'rc="$(NK_PIN="$P" pkcs11-tool -O; echo $?)"',
                     'x="$(cd /tmp && SO_PIN=1 ./init)"'):
            with self.subTest(line):
                self.assertEqual(self.ungated("true\n" + line + "\n"), [line])
        gated = 'bench_gate "$S" "$SLOT" || exit 1\nout="$(REGALIA_Q_PIN="$Q_PIN" python3 -Es x.py 2>&1)"\n'
        self.assertEqual(self.ungated(gated), [], "(control) the same line behind a gate")
        # an assignment OF a substitution is no PIN handed over: reading one into a variable is not presenting it
        self.assertEqual(self.ungated('true\nPIN="$(openssl rand -hex 16)"\nX_PIN="$(sed -n p f | head -1)"\n'
                                      'pass=0; fail=0\npass=$((pass+1)); x=1\n'), [])

    def argv(self, script, name="t.sh"):
        return [why for why in self.problems(script, name) if "PIN on argv" in why]

    def test_a_pin_on_argv_is_refused(self):
        """#675: a command line is readable by every process on the host (/proc/PID/cmdline), so a PIN goes in the
        environment or on standard input. Each line below hands one to a process as an argument."""
        for line in ('pkcs11-tool --login --pin "$PIN" -O', "sc-hsm-tool --so-pin 0000 --initialize",
                     'pkcs11-tool --login --pin="$(cat f)" -O', 'out="$(pkcs11-tool --login --pin "$P" -O)"',
                     'grep -qF "$NK_PIN" out.log', './tool "$SO_PIN"', 'out="$(./tool "${HSM_PUK}" 2>&1)"',
                     'sudo NK_PIN="$PIN" ./tool', 'env NK_PIN="$PIN" ./tool', 'command ./tool "$PIN"',
                     'X="$(slot "$A")" ./tool "$A_USER_PIN"', 'case "$x" in a) ./tool "$PIN";; esac'):
            with self.subTest(line):
                self.assertEqual(len(self.argv(line + "\n")), 1, self.problems(line + "\n", "t.sh"))

    def test_a_pin_in_the_environment_on_stdin_or_in_the_shell_is_not_on_argv(self):
        for line in ('REGALIA_Q_PIN="$Q_PIN" p11 --login --pin env:REGALIA_Q_PIN -O', "pkcs11-tool --login --pin 'env:NK_PIN' -O",
                     'out="$(REGALIA_Q_PIN="$Q_PIN" python3 -Es x.py 2>&1)"', "printf '%s' \"$PIN\" | openssl pkeyutl -encrypt",
                     '[ -n "$PIN" ] || exit 1', '[[ "$PIN" =~ ^[0-9]+$ ]] || exit 1', 'local p="$NK_PIN"', 'grep -qF -f - f <<< "$NK_PIN"',
                     'X="$(slot "$A")" REGALIA_PIN_A="$A_USER_PIN" ./tool', 'echo "the --pin option" >&2',
                     'f(){ :; }; f "$PIN"', 'pin_of(){ case "$1" in a) echo "$A_PIN";; b) printf %s "$B_PIN";; esac; }',
                     'PIN="$(openssl rand -hex 16)"', '[ "$back" = "$(printf %s "$NK_PIN" | sha256sum)" ] || exit 1'):
            with self.subTest(line):
                self.assertEqual(self.argv(line + "\n"), [])

    def test_the_review_forms_of_a_pin_on_argv_are_refused(self):
        """#724 review: a short PIN option of the tool that takes one, a quoted option name, a nested substitution in a
        prefix's value (a PIN line, not an argv one: ungated, it fails the gate check)."""
        for line in ('pkcs11-tool -l -p "$P" -O', "pkcs11-tool -l -p 0000 -O", 'pkcs11-tool -lp "$P" -O',
                     'ykman piv keys generate -P "$P" 9a -', 'pkcs11-tool --login "--pin" "$P" -O',
                     "pkcs11-tool --login '--pin' \"$P\" -O", 'pkcs11-tool --login "--pin=$P" -O',
                     'out="$(/usr/bin/pkcs11-tool -l -p "$P" -O)"'):
            with self.subTest(line):
                self.assertEqual(len(self.argv(line + "\n")), 1, self.problems(line + "\n", "t.sh"))
        for line in ("pkcs11-tool -l -p env:NK_PIN -O", "pkcs11-tool --login \"--pin\" 'env:NK_PIN' -O", 'mkdir -p "$W/x"',
                     "systemctl show -p ActiveState kms", 'systemd-run -p LoadCredentialEncrypted=pin:/x ./kms',
                     'grep -qF -f - out.log <<<"$NK_PIN"', './tool > "$PIN_OUT"', './tool 2>"$PIN_LOG" -x',
                     './tool < "$PIN_SOURCE"'):
            with self.subTest(line):
                self.assertEqual(self.argv(line + "\n"), [])
        line = 'out="$(NK_PIN="$(cat f)" ./tool)"'
        self.assertEqual(self.ungated("true\n" + line + "\n"), [line])

    def test_a_pin_on_argv_is_allowed_only_by_its_exact_reviewed_line(self):
        line = 'softhsm2-util --init-token --free --label regalia-kms-tx --so-pin "$(openssl rand -hex 16)" --pin "$PIN" >/dev/null'
        self.assertEqual(self.argv(line + "\n", "cosmos-simapp-kms-tx.sh"), [])
        self.assertEqual(len(self.argv(line + "\n", "another.sh")), 1, "the allow-list is per script")
        self.assertEqual(len(self.argv(line.replace("--free", "--free --slot 1") + "\n", "cosmos-simapp-kms-tx.sh")), 1,
                         "a changed line is reviewed again")


    def test_the_import_drills_pin_checks_read_the_pin_from_a_descriptor_and_still_find_it(self):
        """#675's real hit: nitrokey-pin-import-drill.sh's two leak checks ran grep -qF "$NK_PIN", the real Nitrokey
        user PIN on grep's argv. They now read it as a pattern from a descriptor. The rule refuses the old lines and
        passes the new ones, and the drill's own two lines, run here as written, still find a planted PIN (F) and pass
        without one (P): the check means what it meant."""
        drill = E2E / "nitrokey-pin-import-drill.sh"
        old = ('grep -qF "$NK_PIN" "$W/pin-A.blob" && F "the PIN is visible in the blob" || P "the blob does not contain the PIN"',
               'grep -qF "$NK_PIN" <<< "$out" && F "the PIN appeared in the output" || P "the PIN never appears in the output"')
        for line in old:
            self.assertEqual(len(self.argv(line + "\n", drill.name)), 1, line)
        checks = [l.strip() for l in drill.read_text().splitlines() if l.lstrip().startswith("grep -qF -f <(printf '%s\\n' \"$NK_PIN\")")]
        self.assertEqual(len(checks), 2, "the drill's two PIN checks, in the descriptor form")
        for line in checks:
            self.assertEqual(self.argv(line + "\n", drill.name), [], line)
        import tempfile
        with tempfile.TemporaryDirectory() as w:
            for planted, verdict in (("ab-planted-test-pin-cd", "F"), ("ab-planted-test-pi", "P"), ("", "P")):
                Path(w, "pin-A.blob").write_text(planted)
                for line in checks:
                    with self.subTest(line=line[:40], planted=planted):
                        r = subprocess.run(["bash", "-c", 'F(){ echo F; }; P(){ echo P; }; ' + line],
                                           env={"PATH": "/usr/bin:/bin", "NK_PIN": "planted-test-pin", "W": w, "out": planted},
                                           capture_output=True, text=True)
                        self.assertEqual(r.stdout.strip(), verdict, r.stderr)


if __name__ == "__main__":
    unittest.main()
