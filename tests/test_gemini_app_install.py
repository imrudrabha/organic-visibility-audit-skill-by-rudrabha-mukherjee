# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Gemini app install steps end with the Create button."""
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]


def read(rel):
    return (REPO / rel).read_text(encoding="utf-8")


class GeminiAppSteps(unittest.TestCase):
    def test_install_guide_ends_with_create_and_checks_installed(self):
        text = read("docs/install.md")
        gem = text[text.index("- **Gemini app**"):text.index("- **Gemini CLI:**")]
        self.assertIn("click **Create** at the top to save", gem)
        self.assertIn("click **Customize** (if you don't see it, click **More** first)", gem)

    def test_install_guide_names_the_create_button(self):
        self.assertIn("**Create**", read("docs/install.md"))

    def test_gemini_package_notes(self):
        self.assertIn("then click Create", read("tools/build_packages.py"))


if __name__ == "__main__":
    unittest.main()
