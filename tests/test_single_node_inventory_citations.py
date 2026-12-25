"""regalia-kms-smyb: docs/design/single-node-inventory.md cites some 100 files by line, and lines move. Every line number of
a row is held to a short phrase of the text it means, so a citation whose line now holds other text fails here. The phrases
are in tests/vectors/single-node-inventory-anchors.txt, in document order: a row's "Where" cell, then the citations inside its
text (":422", "lines 53-60", "membership.py line 518"), one line for each number (both ends of a range, each item of a list):
  "path<TAB>phrase", and where the line's own text is not unique in its file, "<TAB>phrase" again for the lines after it.
A phrase is in one place of its file only (REPEATED names the exceptions), so a citation cannot move to a line that looks alike.
A text that is gone is cited as "(text gone; was line N at <commit>)", or "line N at <commit>" inside a row: its phrase is "-".
A CI job's "count N at :L" is held to the count the workflow checks there, and a quoted "job: N passed" to the row's own line;
a total that does not name its job is refused.
To move a citation, change the line in the inventory; the phrase stays. Only rows may cite a line: a dated note or a paragraph
that does is refused, since nothing would hold it. So is a number in a form the test does not read (":3,9", "lines 3 - 9")."""
import os
import re
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INVENTORY = os.path.join(REPO, "docs", "design", "single-node-inventory.md")
ANCHORS = os.path.join(REPO, "tests", "vectors", "single-node-inventory-anchors.txt")

SPEC = r"(\d+(?:-\d+)?(?:, \d+(?:-\d+)?)*)"                                 # a "Where" cell's lines: "3", "3-5", "3, 5-9"
ROW = re.compile(r"\| `([^`:]+)(?::" + SPEC + r")?`(?: \(text gone; was line " + SPEC + r" at [0-9a-f]{8}\))? \| (?:a|b|c|a\+b) \| (.*) \|")
NAME = r"(?:[\w./-]+\.[a-z]\w*|(?:[\w./-]*/)?(?:crypttab|wg-boot))"        # any extension, and the inventoried names without one
NUMBER = r"\d+(?:[-–]\d+)?"
NUMBERS = NUMBER + r"(?:(?:, and |, | and |/)" + NUMBER + r")*"
GONE = r"( at [0-9a-f]{8}\b)?"
CITATION = re.compile(r"(" + NAME + r")(?::|`?(?:'s|,)?(?: at)? \(?[Ll]ines? )(" + NUMBERS + r")" + GONE +
                      r'|(?<![\w":\]]):(' + NUMBERS + r')(?![\w"])'
                      r"|\b[Ll]ines? (" + NUMBERS + r")" + GONE)
# what still looks like a line number once each citation is replaced by "§": a form CITATION does not read
UNREAD = re.compile(r"\b[Ll]ines?\W+\d|[\w.-]*[G-Zg-z_][\w.-]*:\d|" + NAME + r"`?:\s+\d"
                    r"|§(?:[\s,;:/&+–—-]|\.\.)+(?:(?:to|or|and|through)\s+)?\d")
# however "count" is spaced from its number, the claim is read; one without " at :L" right after the number is refused
COUNT = re.compile(r"\b[Cc]ounts?\W*(\d+)\b(?: at :(\d+))?")
# the job's name with whatever stands between it and the number: only "job: N" is in the workflow, so any other spelling is
# refused, and so is a number with no job's name before it
TOTAL = re.compile(r"(\w[\w-]*\W*:\W*)?\b(\d+)\s+passed\b")

# (path, phrase) -> why the file holds it twice; the citation means the first of the two
FILTERS = "the workflow's push filter repeats its pull_request filter's paths, line for line"
REPEATED = {(".github/workflows/node-units.yml", "- e2e/three-node-netns.py"): FILTERS,
            (".github/workflows/node-units.yml", "- e2e/three-node-replace.py"): FILTERS}


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def numbers(spec):
    return [int(n) for n in re.findall(r"\d+", spec)]


def citations(text):
    """[(the file named, or None for the row's own; every line number cited; whether the text is said to be gone)]."""
    return [(m[1], numbers(m[2] or m[4] or m[5]), bool(m[3] or m[6])) for m in CITATION.finditer(text)]


def rows():
    """(doc line, path, cited lines, whether the text is said to be gone, the row's text)."""
    out = []
    for at, line in enumerate(read(INVENTORY).split("\n"), 1):
        if not line.startswith("| `"):
            continue
        m = ROW.fullmatch(line)
        assert m and bool(m[2]) != bool(m[3]), "line %d of the inventory is not a row this test reads: %s" % (at, line[:90])
        out.append((at, m[1], numbers(m[2] or m[3]), bool(m[3]), m[4]))
    return out


class Citations(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.rows, self.texts = rows(), {}
        self.anchors = [tuple(line.split("\t", 1)) for line in read(ANCHORS).split("\n")[:-1]]

    def lines(self, path):
        if path not in self.texts:
            full = os.path.join(REPO, path)
            self.texts[path] = read(full).split("\n") if os.path.isfile(full) else []
        return self.texts[path]

    def places(self, path, phrase):
        """The line numbers of `path` that hold `phrase` (each further part of it on the next line)."""
        parts, lines = phrase.split("\t"), self.lines(path)
        return [at + 1 for at in range(len(lines) - len(parts) + 1) if all(part in line for part, line in zip(parts, lines[at:at + len(parts)]))]

    def named(self, name, own):
        """The file an inline citation names: the row's own, a path from the root, or the one inventoried file so named."""
        if name is None or own == name or own.endswith("/" + name):
            return own
        if os.path.isfile(os.path.join(REPO, name)):
            return name
        found = {path for _, path, _, _, _ in self.rows if path.endswith("/" + name)}
        return found.pop() if len(found) == 1 else name

    def cited(self):
        """(doc line, path, line number or None when the text is said to be gone), in document order."""
        out = []
        for at, own, lines, gone, claim in self.rows:
            for name, found, lost in [(None, lines, gone)] + citations(claim):
                out += [(at, self.named(name, own), None if lost else n) for n in found]
        return out

    def test_each_cited_line_holds_its_phrase(self):
        cited = self.cited()
        self.assertEqual([path for _, path, _ in cited], [path for path, _ in self.anchors], "the citations and the anchors differ in order")
        stale = ["inventory line %d: %s:%s does not hold %r" % (at, path, n, phrase)
                 for (at, path, n), (_, phrase) in zip(cited, self.anchors)
                 if (phrase != "-" if n is None else phrase == "-" or self.places(path, phrase)[:1] != [n])]
        self.assertEqual(stale, [], "%d of %d stale" % (len(stale), len(cited)))

    def test_each_phrase_is_in_one_place_of_its_file(self):
        wrong = ["anchor line %d: %s holds %r at %s" % (at, path, phrase, self.places(path, phrase))
                 for at, (path, phrase) in enumerate(self.anchors, 1)
                 if phrase != "-" and len(self.places(path, phrase)) != (2 if (path, phrase) in REPEATED else 1)]
        self.assertEqual(wrong, [], "%d of %d not unique" % (len(wrong), len(self.anchors)))
        self.assertEqual(sorted(set(REPEATED) - set(self.anchors)), [], "an exception no citation uses")

    def test_each_count_is_the_one_the_workflow_checks(self):
        counts = [(at, path, m) for at, path, _, _, claim in self.rows for m in COUNT.finditer(claim)]
        self.assertTrue(counts, "no row gives a count")
        wrong = ["inventory line %d: %s does not check %r" % (at, path, m[0]) for at, path, m in counts
                 if not m[2] or ": %s passed, 0 failed$" % m[1] not in "".join(self.lines(path)[int(m[2]) - 1:int(m[2])])]
        totals = [(at, path, cited, m) for at, path, cited, _, claim in self.rows for m in TOTAL.finditer(claim)]
        wrong += ["inventory line %d: %s does not check %r at %s" % (at, path, m[0], cited) for at, path, cited, m in totals
                  if not m[1] or not any("^" + m[1] + m[2] + " passed, 0 failed$" in line for n in cited for line in self.lines(path)[n - 1:n])]
        self.assertEqual(wrong, [], "%d of %d wrong" % (len(wrong), len(counts) + len(totals)))

    def test_no_citation_goes_unread(self):
        held = {at: claim for at, _, _, _, claim in self.rows}
        unread = ["inventory line %d: %s" % (at, line[:160]) for at, line in enumerate(read(INVENTORY).split("\n"), 1)
                  if (UNREAD.search(CITATION.sub("§", held[at])) if at in held else CITATION.search(line) or UNREAD.search(line))]
        self.assertEqual(unread, [], "a line number outside a row, or in a form this test does not read")

    def test_the_parser_reads_every_name_and_form(self):
        for path in sorted({path for _, path, _, _, _ in self.rows}):
            for name in (path, os.path.basename(path)):
                for text in (name + ":12", name + " line 12", "`" + name + "` (lines 12)"):
                    with self.subTest(text):
                        self.assertEqual(citations(text), [(name, [12], False)])
        for text, expected in (
                (":12", [(None, [12], False)]), ("(:12)", [(None, [12], False)]), ("Line 12", [(None, [12], False)]),
                ("lines 3-5", [(None, [3, 5], False)]), ("lines 3–5", [(None, [3, 5], False)]),
                ("lines 3, 4, and 9", [(None, [3, 4, 9], False)]), ("lines 3, 4-6 and 9", [(None, [3, 4, 6, 9], False)]),
                (":3/9", [(None, [3, 9], False)]), ("x.py:3, 9", [("x.py", [3, 9], False)]),
                ("x.yaml:3", [("x.yaml", [3], False)]), ("x.py's lines 3-5", [("x.py", [3, 5], False)]),
                ("x.py at line 3", [("x.py", [3], False)]), ("a/x.py line 3 at 0123abcd", [("a/x.py", [3], True)]),
                ("line 3 at 0123abcd", [(None, [3], True)]), ("fd72:6567:6c61::/48", []), ('{"threshold":2}', [])):
            with self.subTest(text):
                self.assertEqual(citations(text), expected)
        for text in ("Makefile:12", "line #12", "§ to 9", "§-9", "§ or 9"):
            with self.subTest(text):
                self.assertTrue(UNREAD.search(CITATION.sub("§", text)))


class Controls(unittest.TestCase):
    """The real inventory with one text changed must fail the named test at the changed line."""

    def refused(self, test, old, new, said="inventory line %d:"):
        doc = read(INVENTORY)
        self.assertEqual(doc.count(old), 1, "the control's own text is not in one place")
        changed, at, real = doc.replace(old, new), doc[:doc.index(old)].count("\n") + 1, read
        result = unittest.TestResult()
        with mock.patch.dict(globals(), read=lambda path: changed if path == INVENTORY else real(path)):
            Citations(test).run(result)
        self.assertEqual(result.errors, [])
        self.assertIn(said % at, "".join(text for _, text in result.failures), "%s passes with %r" % (test, new))

    def test_a_changed_count_is_refused(self):
        self.refused("test_each_count_is_the_one_the_workflow_checks", "count 23 at :559", "count 24 at :559")

    def test_a_changed_quoted_total_is_refused(self):
        for new in ("three-node-netns: 45 passed", "three-node-wan: 44 passed", "45 passed", "three-node-wan:  44 passed",
                    "three-node-wan:44 passed", "three-node-wan : 44 passed", "`three-node-wan`: 44 passed",
                    "three-node-netns:  44 passed", "three-node-netns: 45  passed"):
            with self.subTest(new):
                self.refused("test_each_count_is_the_one_the_workflow_checks", "three-node-netns: 44 passed", new)

    def test_a_changed_count_is_refused_however_it_is_spaced(self):
        for new in ("count  24 at :536", "count\t24 at :536", "count: 24 at :536", "Count 24 at :536"):
            with self.subTest(new):
                self.refused("test_each_count_is_the_one_the_workflow_checks", "count 23 at :559", new)

    def test_a_total_that_does_not_name_its_job_is_refused(self):
        for new in ("three-node-wan: foo 44 passed", "three-node-netns: foo 44 passed", "44 passed"):
            with self.subTest(new):
                self.refused("test_each_count_is_the_one_the_workflow_checks", "three-node-netns: 44 passed", new)

    def test_a_malformed_line_spec_is_refused(self):
        # rows() asserts in setUp, and unittest reports an AssertionError raised there as a failure of the test, not an error
        workflow, gone = "`.github/workflows/node-units.yml%s`", "v4.go` (text gone; was line %s at ccb32377)"
        for old, new in ([(workflow % ":179", workflow % spec) for spec in (":-", ":,", ":-171", ":171-", ":171,")] +
                         [(gone % "25", gone % spec) for spec in ("-25", "25-")]):
            with self.subTest(new):
                self.refused("test_each_cited_line_holds_its_phrase", old, new, "line %d of the inventory is not a row this test reads:")

    def test_a_range_spelled_with_to_is_refused(self):
        self.refused("test_no_citation_goes_unread", "which feeds :1056", "which feeds :1056 to 999999")

    def test_a_number_in_a_form_not_read_is_refused(self):
        for new in (":1056,999999", ":1056 - 999999", "lines 1056 - 999999", ":1056; 999999", ":1056..999999",
                    ":1056 (node.py: 999999)", ":1056 (`node.py`: 999999)", ":1056 (LIMITATIONS:999999)",
                    ":1056      999999", ":1056 ----- 999999", ":1056 to  999999", "lines     999999"):
            with self.subTest(new):
                self.refused("test_no_citation_goes_unread", "which feeds :1056", "which feeds " + new)


if __name__ == "__main__":
    unittest.main()
