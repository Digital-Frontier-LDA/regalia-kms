"""regalia-kms-smyb: docs/design/single-node-inventory.md cites some 100 files by line, and lines move. Each citation is
held to a short phrase of the text it means, in document order, so a citation whose line now holds other text fails here:
  * the "Where" cell of each row: tests/vectors/single-node-inventory-anchors.txt, one line per cited line number (both ends
    of a range), "path<TAB>phrase";
  * the citations inside a row's text (":422", "lines 53-60", "membership.py:518"): INLINE below, by their first line.
A text that is gone is cited as "(text gone; was line N at <commit>)", or "line N at <commit>" inside a row: its phrase is
"-" in the file and None in INLINE. To move a citation, change the line in the inventory; the phrase stays."""
import os
import re
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INVENTORY = os.path.join(REPO, "docs", "design", "single-node-inventory.md")
ANCHORS = os.path.join(REPO, "tests", "vectors", "single-node-inventory-anchors.txt")

ROW = re.compile(r"\| `([^`:]+)(?::([\d, -]+))?`(?: \(text gone; was line ([\d, -]+) at [0-9a-f]{8}\))? \| (?:a|b|c|a\+b) \| (.*) \|")
NUMBERS = r"\d+(?:-\d+)?(?:(?:, | and )\d+(?:-\d+)?)*"
CITATION = re.compile(r"([\w./-]+\.(?:go|json|md|py|service|sh|txt|yml)):(" + NUMBERS + r")"
                      r'|(?<![\w":\]]):(' + NUMBERS + r')(?![\w"])'
                      r"|\b[Ll]ines? (" + NUMBERS + r")( at [0-9a-f]{8}\b)?")

INLINE = (
    "three-node-replace:", "def peers(self, manifest)", "no peer to ask for a lease", "if seed is None", "seed = next((name",
    "three-node-leases:", None, None, "threshold.Cmp(", "require(least <= t <= len(parties)",
    "require(least <= t <= len(parties)", "manifest4(1", "manifest4(1", "activation_signers", "revocation_signers",
    "require(least <= t <= len(parties)", "revocation_signers", 'require(isinstance(record["nodes"], dict)',
    'others = [p for p in rule["parties"]', "for peer in dict.fromkeys(", "verify(done, manifest)", 'fence := auth["fence"]',
    "The daemon serves nothing in recovery yet", "Activation by the owner plus one node",
    "Activation by the owner plus one node", "--node b --node c", '"--how"',
    "no authorization when every other node is RETIRED", "owner's attestation time plus", "A lone survivor serves only",
    "request.Context.Signer != coordinator.nodeID", "if len(counting) == 1", "three-node-theft:",
    "def met(current, envelope)", "node a is revoked as stolen", 'enumerate(("a", "b", "c"))', "REGALIA_UNLOCK_BIN=",
    "if len(pins) > 8", 'len(config["peers"]) <= 8', "config = unlock.boot_config(", "def peers_to_enrol(", "MAX_PEERS",
    "once a peer has given its half", "TPM-only disk unlock is the single-site baseline", "for n, node in nodes.items()",
    "Three software TPMs (target a, peers b and c)", "Using it spends it", "def manifest(epoch=1", '"a, with d"',
    '"a, b only"', '"no peers"', '"nine peers"', "regalia/luks/v1/alder/birch/7", "e2e-netns-disk:",
    "e2e/regalia-sync-netns.py", "three-node-wan:", "The other nodes the manifest lets do", 'mesh["unlock_port"]',
    "private-key", "requests, per seconds", "is not on the service mesh over TLS", "three-site transport",
    "Require the interface's peers", 'names = ["a", "b", "c"]', "three-node-site-advance:", "if len(sets) == 2",
    "e2e/node-replacement-swtpm.sh", "e2e/convergence-swtpm.sh", "e2e-swtpm:", "rolling-threenode:",
    'NODES = ("a", "b", "c")', "e2e/three-node-netns.py", "three-node-recovery:", "three-node-outage:",
    "three-node-reanchor:", "at least two other nodes", "All three servers are down", "A server whose two peers are both destroyed",
    "two other nodes that agree", "The heartbeats a floor is taken from", "no heartbeat given verifies",
    "peers gone, recovery is a new", "on all three", "THE TWO RETURNERS CATCH UP TOGETHER", "AS AN ETCD LEARNER",
    "THE TWO-OF-TWO WINDOW", "shared by the three servers", "Its own availability", None, "issued over two hours ago",
    "leaves the initrd nothing to render", "no peer that may authorize", "regalia-kms#80, step 3b",
    "the three-node fixture gives each node its own", "systemd-creds encrypt",
)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def numbers(spec):
    return [int(n) for n in re.findall(r"\d+", spec)]


def rows():
    """(doc line, path, cited lines or None when the text is said to be gone, how many it cited, the row's text)."""
    out = []
    for at, line in enumerate(read(INVENTORY).split("\n"), 1):
        if not line.startswith("| `"):
            continue
        m = ROW.fullmatch(line)
        assert m and bool(m[2]) != bool(m[3]), "line %d of the inventory is not a row this test reads: %s" % (at, line[:90])
        out.append((at, m[1], numbers(m[2]) if m[2] else None, len(numbers(m[2] or m[3])), m[4]))
    return out


class Citations(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.rows, self.texts = rows(), {}

    def holds(self, path, line, phrase):
        if path not in self.texts:
            full = os.path.join(REPO, path)
            self.texts[path] = read(full).split("\n") if os.path.isfile(full) else []
        lines = self.texts[path]
        return bool(phrase) and 1 <= line <= len(lines) and phrase in lines[line - 1]

    def named(self, name, own):
        """The file an inline citation names: the row's own, a path from the root, or the one inventoried file so named."""
        if own == name or own.endswith("/" + name):
            return own
        if os.path.isfile(os.path.join(REPO, name)):
            return name
        found = {path for _, path, _, _, _ in self.rows if path.endswith("/" + name)}
        return found.pop() if len(found) == 1 else name

    def test_each_row_s_line_holds_its_phrase(self):
        cited = [(at, path, n) for at, path, lines, count, _ in self.rows for n in (lines or [None] * count)]
        anchors = [line.split("\t", 1) for line in read(ANCHORS).split("\n")[:-1]]
        self.assertEqual([path for _, path, _ in cited], [path for path, _ in anchors], "the rows and the anchors differ in order")
        stale = ["inventory line %d: %s:%s does not hold %r" % (at, path, n, phrase)
                 for (at, path, n), (_, phrase) in zip(cited, anchors)
                 if (phrase != "-" if n is None else phrase == "-" or not self.holds(path, n, phrase))]
        self.assertEqual(stale, [], "%d of %d stale" % (len(stale), len(cited)))

    def test_each_inline_citation_holds_its_phrase(self):
        cited = [(at, self.named(m[1], own) if m[1] else own, None if m[5] else numbers(m[2] or m[3] or m[4])[0])
                 for at, own, _, _, claim in self.rows for m in CITATION.finditer(claim)]
        self.assertEqual(len(cited), len(INLINE), "the inline citations and INLINE differ in number")
        stale = ["inventory line %d: %s:%s does not hold %r" % (at, path, n, phrase)
                 for (at, path, n), phrase in zip(cited, INLINE)
                 if (phrase is not None if n is None else phrase is None or not self.holds(path, n, phrase))]
        self.assertEqual(stale, [], "%d of %d stale" % (len(stale), len(cited)))


if __name__ == "__main__":
    unittest.main()
