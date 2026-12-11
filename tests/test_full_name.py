# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""The tool is named by its full name everywhere it declares a name: the package, the citation record, every skill
edition and the scanner's User-Agent."""
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
NAME = "organic-visibility-audit-skill-by-rudrabha-mukherjee"
TITLE = "Organic Visibility Audit Skill by Rudrabha Mukherjee"


class FullName(unittest.TestCase):
    def test_package_and_citation_use_the_full_name(self):
        self.assertIn(f'name = "{NAME}"', (REPO / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertIn(f'title: "{TITLE}"', (REPO / "CITATION.cff").read_text(encoding="utf-8"))
        self.assertIn(TITLE, (REPO / "README.md").read_text(encoding="utf-8"))

    def test_every_skill_edition_uses_the_full_name(self):
        heads = [REPO / "tools" / "SKILL.template.md"] + sorted((REPO / "skills").glob(f"*/{NAME}/SKILL.md"))
        self.assertGreaterEqual(len(heads), 6)
        for p in heads:
            self.assertIn(f"\nname: {NAME}\n", p.read_text(encoding="utf-8"), p)

    def test_user_agent_is_the_package_name(self):
        # the scanner is seo_scan.py plus its seo_* modules
        text = "\n".join(f.read_text(encoding="utf-8") for f in sorted((REPO / "shared" / "scripts").glob("seo_*.py")))
        self.assertIn(f'UA = "{NAME}/', text)


if __name__ == "__main__":
    unittest.main()
