# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Policy links in the single-file edition (paths with any number of "../")."""
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def builder():
    sys.path.insert(0, str(REPO / "tools"))
    try:
        import build_packages
    finally:
        sys.path.pop(0)
    return build_packages


class PolicyLinks(unittest.TestCase):
    def test_paths_with_any_depth(self):
        b = builder()
        for path in ("policies/PRIVACY.md", "../policies/PRIVACY.md", "../../policies/PRIVACY.md"):
            self.assertEqual(b.single_file_links(f"See `{path}`. |"), "See `policies/PRIVACY.md`. |", path)
            self.assertEqual(b.single_file_links(f"See {path}."), "See policies/PRIVACY.md.", path)

    def test_longer_paths_are_left_alone(self):
        b = builder()
        for text in ("shared/policies/NOTICE.md", "`shared/policies/PRIVACY.md`", f"{b.POLICY_URL}PRIVACY.md"):
            self.assertEqual(b.single_file_links(text), text)

    def test_every_policy_path_in_the_core_is_rewritten_cleanly(self):
        # every reference file and the instructions, as the single-file edition includes them
        b = builder()
        texts = [(REPO / "tools" / "SKILL.template.md").read_text(encoding="utf-8")]
        texts += [(REPO / "shared" / rel).read_text(encoding="utf-8") for rel in b.SINGLE_FILE_PARTS
                  if (REPO / "shared" / rel).is_file()]
        for text in texts:
            out = b.single_file_links(text)
            for bad in ("../http", "`../policies", "`../../policies", "`http", "policies/the notice"):
                self.assertNotIn(bad, out)

    def test_built_file(self):
        files = sorted((REPO / "dist").glob("*-single-file-v*.md"))
        if not files:
            self.skipTest("dist/ has no single-file edition (release files are attached to releases)")
        text = files[-1].read_text(encoding="utf-8")
        for bad in ("../http", "`../policies", "`../../policies", "`http", "`records/CHANGELOG.md`"):
            self.assertNotIn(bad, text)
        self.assertIn(builder().CHANGELOG_URL, text)   # the file has no records/ folder: the changelog link is pinned


if __name__ == "__main__":
    unittest.main()
