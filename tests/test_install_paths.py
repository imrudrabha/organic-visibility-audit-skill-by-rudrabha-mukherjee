# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Tests for install by link when the signed-build-record check cannot run. No network access."""
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
INSTALL = (REPO / "INSTALL-WITH-AI.md").read_text(encoding="utf-8")


class BuildRecordOutcomes(unittest.TestCase):
    def test_three_outcomes_are_told_apart(self):
        step = INSTALL[INSTALL.index("2. **Build record.**"):INSTALL.index("### Step 4")]
        self.assertIn("**Passed:** go on.", step)
        self.assertIn("stop and install nothing", step)
        self.assertIn("**Could not run**", step)
        self.assertIn("go on only if the checksum passed", step)
        self.assertIn("checksum-only install: the build record was not checked", step)

    def test_unclear_case_stops(self):
        self.assertIn("**Not sure which case it is:** treat it as rejected and stop.", INSTALL)


if __name__ == "__main__":
    unittest.main()
