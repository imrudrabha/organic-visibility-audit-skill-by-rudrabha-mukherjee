# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""A universal edition for any tool that reads Agent Skills, a .skill copy of the Claude zip and a single-file
.md edition."""
import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NAME = "organic-visibility-audit-skill-by-rudrabha-mukherjee"
UNIVERSAL = REPO / "skills" / "universal" / NAME


def frontmatter_name(text):
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    return re.search(r"^name:\s*(.+)$", m.group(1), re.M).group(1).strip() if m else None


class UniversalEdition(unittest.TestCase):
    def test_folder_is_a_complete_skill(self):
        self.assertTrue((UNIVERSAL / "SKILL.md").is_file(), "skills/universal/<name>/SKILL.md must be committed")
        for rel in ("scripts/seo_scan.py", "references/parameters.csv", "references/official-hosts.txt", "policies/NOTICE.md"):
            self.assertTrue((UNIVERSAL / rel).is_file(), rel)

    def test_name_matches_folder(self):
        # the open Agent Skills specification: the name must match the parent folder
        self.assertEqual(frontmatter_name((UNIVERSAL / "SKILL.md").read_text(encoding="utf-8")), NAME)

    def test_platform_notes_are_generic(self):
        body = (UNIVERSAL / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("## Platform notes: any tool that reads Agent Skills", body)
        self.assertNotIn("## Platform notes: Claude", body)


class ReleaseFiles(unittest.TestCase):
    def test_workflow_attaches_and_attests_every_release_file(self):
        wf = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        for pattern in ("dist/*.zip", "dist/*.skill", "dist/*.md"):
            self.assertGreaterEqual(wf.count(pattern), 2, f"{pattern} must be attested and attached")

    def test_checksum_list_covers_skill_and_md(self):
        sys.path.insert(0, str(REPO / "tools"))
        try:
            import make_checksums
        finally:
            sys.path.pop(0)
        for name in (f"{NAME}-claude-v1.zip", f"{NAME}-claude-v1.skill", f"{NAME}-single-file-v1.md"):
            self.assertTrue(make_checksums.is_release_file(name), name)
        self.assertFalse(make_checksums.is_release_file("notes.txt"))


class BuiltFiles(unittest.TestCase):
    def setUp(self):
        self.dist = REPO / "dist"
        if not any(self.dist.glob("*-single-file-v*.md")):
            self.skipTest("dist/ has no single-file edition (release files are attached to releases)")

    def test_skill_copy_has_the_same_bytes_as_the_claude_zip(self):
        skill = sorted(self.dist.glob("*-claude-v*.skill"))[-1]
        zipped = skill.with_suffix(".zip")
        self.assertEqual(skill.read_bytes(), zipped.read_bytes())

    def test_single_file_holds_every_reference_it_names(self):
        text = sorted(self.dist.glob("*-single-file-v*.md"))[-1].read_text(encoding="utf-8")
        self.assertEqual(frontmatter_name(text), NAME)
        self.assertIn("## Platform notes: single-file edition", text)
        for rel in ("references/methodology.md", "references/parameters.csv", "references/sources.csv",
                    "references/platforms/youtube.md", "policies/LICENSE-CC-BY-4.0.txt", "policies/NOTICE.md",
                    "policies/PRIVACY.md"):
            self.assertIn(f"## File: {rel}\n", text, rel)
        self.assertIn("Creative Commons Attribution 4.0 International", text)
        self.assertNotIn("{{", text)

    def test_single_file_fences_are_balanced(self):
        text = sorted(self.dist.glob("*-single-file-v*.md"))[-1].read_text(encoding="utf-8")
        opens = re.findall(r"^(`{4,})(markdown|csv|text)$", text, re.M)
        for fence, _ in opens:
            self.assertGreaterEqual(len(re.findall(rf"^{fence}$", text, re.M)), 1)
        self.assertEqual(len(opens), 11)


class BuilderRuns(unittest.TestCase):
    def test_builder_lists_the_release_files(self):
        src = (REPO / "tools" / "build_packages.py").read_text(encoding="utf-8")
        self.assertIn('"universal": """## Platform notes: any tool that reads Agent Skills', src)
        self.assertIn('-claude-v{VERSION}.skill"', src)
        self.assertIn('-single-file-v{VERSION}.md"', src)


if __name__ == "__main__":
    unittest.main()
