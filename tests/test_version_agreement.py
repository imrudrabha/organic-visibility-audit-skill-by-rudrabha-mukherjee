# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Every file shipped in the packages names the current version, and SKILL.md's counts match the files.
"""
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]


def current_version():
    return re.search(r'^version:\s*"?([\d.]+)', (REPO / "CITATION.cff").read_text(encoding="utf-8"), re.M).group(1)


class VersionAgreement(unittest.TestCase):
    def test_shipped_files_name_only_the_current_version(self):
        cur = current_version()
        stale = []
        docs = list((REPO / "docs").glob("*.md"))
        for p in list((REPO / "shared" / "policies").rglob("*.md")) + list((REPO / "shared" / "references").rglob("*.md")) + docs:
            for line in p.read_text(encoding="utf-8").splitlines():
                if re.match(r"Version \d", line):
                    continue                   # a policy's own document version, not the skill version
                for m in re.finditer(r"(?:Organic Visibility Audit|Rudrabha Mukherjee|(?<!Module )(?<!RM-SEO-001, )[Vv]ersion|skill version)\s*v?(\d+\.\d+\.\d+)", line):
                    if m.group(1) != cur:
                        stale.append(f"{p.relative_to(REPO)}: {m.group(0)}")
        self.assertEqual(stale, [], f"current version is {cur}")

    def test_pyproject_names_the_current_version(self):
        text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{current_version()}"', text)
        self.assertIn('requires-python = ">=3.8"', text)

    def test_blind_spot_count_matches(self):
        n = len(re.findall(r"^\|\s*B\d+\s*\|", (REPO / "shared" / "references" / "blind-spots.md").read_text(encoding="utf-8"), re.M))
        tpl = (REPO / "tools" / "SKILL.template.md").read_text(encoding="utf-8")
        self.assertIn(f"{n} known blind spots", tpl)


if __name__ == "__main__":
    unittest.main()
