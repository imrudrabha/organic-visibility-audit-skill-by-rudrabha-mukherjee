# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""tools/bump_version.py changes only the current version. A plain search and replace would also rewrite every
other mention of the number, such as a range, a heading or a table row."""
import pathlib
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
import bump_version as b   # noqa: E402


class BumpVersion(unittest.TestCase):
    def test_current_forms_change(self):
        for before, after in (('version: "1.2.3"', 'version: "1.2.4"'), ('version = "1.2.3"', 'version = "1.2.4"'),
                              ("Audit v1.2.3.", "Audit v1.2.4."), ("version 1.2.3:", "version 1.2.4:"),
                              ("VERSION 1.2.3<", "VERSION 1.2.4<"),
                              ("mukherjee/1.2.3 (polite", "mukherjee/1.2.4 (polite"), ("chatgpt-v1.2.3.zip", "chatgpt-v1.2.4.zip"),
                              ("Version 1.2.3 installed", "Version 1.2.4 installed"),
                              ("version **1.2.3**.", "version **1.2.4**."),
                              ("releases/download/v1.2.3/x", "releases/download/v1.2.4/x")):
            self.assertEqual(b.bump_text(before, "1.2.3", "1.2.4"), (after, 1), before)

    def test_other_mentions_and_ranges_stay(self):
        for text in ("(see 1.2.3); the numbers", "until package 1.2.3 this count", "Packages 1.2.0 to 1.2.3 have",
                     "## 1.2.3 (3 February 2031)", "| 1.2.3 | 3 Feb 2031 |", "version 1.2.30", "version 1.2.3.1",
                     "cff-version: 1.2.3"):
            self.assertEqual(b.bump_text(text, "1.2.3", "1.2.4"), (text, 0), text)

    def test_main_on_a_copy_changes_version_and_dates(self):
        # runs main() itself: the files are written with LF line endings on every supported Python, and date-released is set
        import shutil, tempfile
        old = b.current_version()
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            for rel in b.FILES:
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPO / rel, root / rel)
            saved = b.REPO
            b.REPO = root
            try:
                b.main(["9.8.7", "--day", "2031-02-03"])
            finally:
                b.REPO = saved
            cff = (root / "CITATION.cff").read_text(encoding="utf-8")
            self.assertIn('version: "9.8.7"', cff)
            self.assertIn("cff-version: 1.2.0\n", cff)   # the version of the citation file format
            self.assertRegex(cff, r'date-released:\s*"?2031-02-03')
            self.assertIn('released: "2031-02-03"', (root / "tools/SKILL.template.md").read_text(encoding="utf-8"))
            inst = (root / "docs/install.md").read_text(encoding="utf-8")
            self.assertIn("version **9.8.7**", inst)
            self.assertNotIn("version **" + old + "**", inst)
            for rel in ("shared/scripts/seo_scan.py", "tools/source_watch.py", "tools/build_packages.py"):
                self.assertIn('VERSION = "9.8.7"', (root / rel).read_text(encoding="utf-8"), rel)
            self.assertNotIn(b"\r\n", (root / "README.md").read_bytes())

    def test_only_listed_files_and_they_exist(self):
        for rel in b.FILES:
            self.assertTrue((REPO / rel).is_file(), rel)
        self.assertNotIn("CHANGELOG.md", b.FILES)

    def test_every_file_with_the_current_version_is_listed(self):
        """Every hand-kept file that names the current version in a form the tool changes must be in FILES."""
        old = b.current_version()
        skip = ("skills/", "dist/", "tests/", ".git/", ".build-stage/")
        missing = []
        for p in sorted(REPO.rglob("*")):
            rel = p.relative_to(REPO).as_posix()
            if (not p.is_file() or rel.startswith(skip) or "__pycache__" in rel or rel.endswith("CHANGELOG.md")
                    or p.suffix not in (".md", ".py", ".cff", ".toml", ".yml", ".txt")):
                continue
            if b.bump_text(p.read_text(encoding="utf-8"), old, "0.0.1")[1] and rel not in b.FILES:
                missing.append(rel)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
