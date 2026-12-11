# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Tests for the speed rules and coverage_check.py show."""
import pathlib
import subprocess
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
CC = REPO / "shared" / "scripts" / "coverage_check.py"


def run(*args):
    return subprocess.run([sys.executable, "-I", str(CC), "show", *args], capture_output=True, text=True, encoding="utf-8")


class ShowCommand(unittest.TestCase):
    def test_ids(self):
        r = run("--ids", "F039,f162")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith("F039 | "))
        self.assertIn("\nF162 | ", r.stdout)
        self.assertIn("2 factor(s)", r.stdout)

    def test_method_and_category(self):
        r = run("--method", "MODEL-REVIEW", "--category", "C04")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = [l for l in r.stdout.splitlines() if " | " in l]
        self.assertTrue(lines)
        self.assertTrue(all("| MODEL-REVIEW |" in l and "| C04 " in l for l in lines))

    def test_refuses_to_print_everything(self):
        self.assertEqual(run().returncode, 2)

    def test_list_categories(self):
        r = run("--list-categories")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(r.stdout.splitlines()), 17)


class SpeedRules(unittest.TestCase):
    def test_every_package_has_the_speed_rules(self):
        for platform in ("claude", "chatgpt", "gemini"):
            text = (REPO / "skills" / platform / "organic-visibility-audit-skill-by-rudrabha-mukherjee" / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("Never open the scripts' source code", text, platform)
            self.assertIn("coverage_check.py show", text, platform)

    def test_skill_body_stays_small(self):
        # a short SKILL.md loads quickly in every app
        for platform in ("claude", "chatgpt", "gemini"):
            text = (REPO / "skills" / platform / "organic-visibility-audit-skill-by-rudrabha-mukherjee" / "SKILL.md").read_text(encoding="utf-8")
            self.assertLess(len(text), 24000, platform)


if __name__ == "__main__":
    unittest.main()
