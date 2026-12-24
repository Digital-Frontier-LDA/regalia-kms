"""RELEASE-NOTES.md tells a customer what 1.0 does not do before they install it.

The first limit is the one with the highest cost and no way around it: rotating the PCR signing key is not built. Each
limit says what it costs, what to do instead and where the claim comes from, and each link resolves: the file exists,
and so does the heading it names (GitHub's slug: lower case, punctuation dropped, spaces to hyphens)."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
NOTES = ROOT / "RELEASE-NOTES.md"
RELEASE = "## 1.0 (single node)"
LIMITS = "### What 1.0 does not do"
PARTS = ("**What it costs you:**", "**What to do instead:**", "**Source:**")


def slug(heading):
    return re.sub(r"[^a-z0-9 _-]", "", heading.strip().lower()).replace(" ", "-")


def section(text, heading):
    """The body under `heading` up to the next heading of its level or above."""
    level = len(heading) - len(heading.lstrip("#"))
    start = text.index("\n" + heading + "\n")
    rest = text[start + len(heading) + 2:]
    end = re.search(r"^#{1,%d} " % level, rest, re.M)
    return rest[:end.start()] if end else rest


def limits(text):
    """[(title, body)] for each limit of the 1.0 section, in order."""
    parts = re.split(r"^#### (.+)$", section(section(text, RELEASE), LIMITS), flags=re.M)
    return list(zip(parts[1::2], parts[2::2]))


def names_pcr_key_rotation(title):
    return "PCR signing key" in title and re.search(r"\brotat", title, re.I) is not None


def broken_links(text):
    """Every relative link of `text` whose file, or whose heading in that file, does not exist."""
    out = []
    for path, anchor in re.findall(r"\]\((?!https?://)([^)#\s]*)(?:#([^)\s]+))?\)", text):
        target = ROOT / path if path else NOTES
        if not target.exists():
            out.append(path)
        elif anchor and anchor not in {slug(h) for h in re.findall(r"^#+ (.+)$", target.read_text(encoding="utf-8"), re.M)}:
            out.append("%s#%s" % (path, anchor))
    return out


class ReleaseNotes(unittest.TestCase):
    def setUp(self):
        self.text = NOTES.read_text(encoding="utf-8")

    def test_the_first_limit_is_the_pcr_signing_key_rotation(self):
        title, body = limits(self.text)[0]
        self.assertTrue(names_pcr_key_rotation(title), title)
        self.assertIn("not built", title + body)

    def test_every_limit_says_its_cost_what_to_do_and_its_source(self):
        for title, body in limits(self.text):
            with self.subTest(title):
                self.assertEqual([body.count(part) for part in PARTS], [1, 1, 1])
                self.assertRegex(body[body.index(PARTS[2]):], r"\]\([^)]+\)")     # a source is a link

    def test_every_link_resolves(self):
        self.assertIn("](LIMITATIONS.md#", self.text)
        self.assertEqual(broken_links(self.text), [])

    def test_the_readme_links_the_notes(self):
        self.assertIn("(RELEASE-NOTES.md)", (ROOT / "README.md").read_text(encoding="utf-8"))


class Controls(unittest.TestCase):
    def test_another_first_title_is_not_the_rotation(self):
        self.assertFalse(names_pcr_key_rotation("The system log does not survive a reboot"))
        self.assertFalse(names_pcr_key_rotation("The PCR signing key is kept offline"))

    def test_a_missing_file_and_a_missing_heading_are_broken(self):
        text = "[a](NO-SUCH-FILE.md) [b](LIMITATIONS.md#no-such-heading) [c](LIMITATIONS.md#overall)"
        self.assertEqual(broken_links(text), ["NO-SUCH-FILE.md", "LIMITATIONS.md#no-such-heading"])


if __name__ == "__main__":
    unittest.main()
