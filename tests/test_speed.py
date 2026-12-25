# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Tests for the speed rules and for coverage_check.py show, start and fill."""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
CC = REPO / "shared" / "scripts" / "coverage_check.py"
sys.path.insert(0, str(CC.parent))
import coverage_check as cc   # noqa: E402
import evidence_model as em   # noqa: E402


def run(*args):
    return subprocess.run([sys.executable, "-I", str(CC), "show", *args], capture_output=True, text=True, encoding="utf-8")


class ShowCommand(unittest.TestCase):
    def test_ids(self):
        r = run("--ids", "F039,f162")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith("fallback 1: "))
        self.assertIn("\nF039 | ", r.stdout)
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


class StarterFile(unittest.TestCase):
    """coverage_check.py start and fill: the fixed part of findings.json is written by the script, not by hand."""

    def run_cc(self, *args, code=0):
        r = subprocess.run([sys.executable, "-I", str(CC)] + [str(a) for a in args], capture_output=True, text=True,
                           encoding="utf-8", timeout=120)
        self.assertEqual(r.returncode, code, r.stderr)
        return r

    def start(self, d, *extra):
        d = pathlib.Path(d)
        (d / "scan.json").write_text(json.dumps({"results": [
            {"id": "F038", "status": "PASS"}, {"id": "F048", "status": "INFO"}, {"id": "F398", "status": "WARN"}]}), encoding="utf-8")
        self.run_cc("plan", "--have", "network", "--out", d / "plan.json")
        r = self.run_cc("start", "--plan", d / "plan.json", "--scan", d / "scan.json", "--out", d / "findings.json", *extra)
        return r, json.loads((d / "findings.json").read_text(encoding="utf-8"))

    def test_start_fills_the_fixed_part_and_fill_adds_answers(self):
        with tempfile.TemporaryDirectory() as d:
            r, rows = self.start(d, "--not-applicable", "shop,video")
            by = {x["id"]: x for x in rows}
            self.assertEqual(len(rows), 411 - 2)                       # the scanner answered F038 and F398
            self.assertIn("F048", by)                                  # only a first signal: still to be reviewed
            self.assertEqual(by["F318"]["status"], "NOT-APPLICABLE")
            self.assertEqual(by["F287"]["status"], "NOT-APPLICABLE")   # a named group comes before missing owner data
            self.assertEqual(by["F311"]["status"], "NOT-VERIFIABLE")   # owner data
            self.assertEqual(by["F061"]["status"], "TO-DO")
            self.assertIn("confidence: high, medium or low", r.stdout)
            f, a = pathlib.Path(d) / "findings.json", pathlib.Path(d) / "answers.json"
            v = self.run_cc("verify", "--findings", f, "--scan", pathlib.Path(d) / "scan.json")
            self.assertIn("still TO-DO in findings.json", v.stdout)
            self.assertIn("quality problems: 0", v.stdout)
            a.write_text(json.dumps([{"id": "F061", "status": "PASS", "confidence": "medium", "evidence": "it has its own survey"},
                                     {"id": "F104.01", "status": "INFO", "note": "a field check can be added"}]), encoding="utf-8")
            self.run_cc("fill", "--findings", f, "--answers", a, "--source", "https://example.test/ read 2026-12-18")
            by = {x["id"]: x for x in json.loads(f.read_text(encoding="utf-8"))}
            self.assertEqual(by["F061"], {"id": "F061", "status": "PASS", "evidence_class": "observed", "confidence": "medium",
                                          "evidence": "https://example.test/ read 2026-12-18: it has its own survey"})
            self.assertEqual(by["F104.01"]["status"], "INFO")
            # a TO-DO entry is an open check in the report, never a result
            m = em.build_model(findings=list(by.values()))
            self.assertNotIn("F001", {x["factor_id"] for x in m["findings"]})
            self.assertIn("F001", m["coverage"]["website"]["unassessed_ids"])

    def test_a_verdict_that_becomes_open_gives_up_its_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            f, a = pathlib.Path(d) / "findings.json", pathlib.Path(d) / "answers.json"
            old = {"id": "F061", "status": "PASS", "evidence_class": "observed", "confidence": "medium",
                   "evidence": "https://example.test/ read 2026-12-18: it has its own survey"}
            for extra, kept in (({}, None), ({"evidence": "the page asks for a login"}, "the page asks for a login")):
                f.write_text(json.dumps([old]), encoding="utf-8")
                a.write_text(json.dumps([dict({"id": "F061", "status": "NOT-VERIFIABLE", "note": "the page asks for a login"},
                                              **extra)]), encoding="utf-8")
                self.run_cc("fill", "--findings", f, "--answers", a)
                got = json.loads(f.read_text(encoding="utf-8"))[0]
                self.assertEqual((got["status"], got.get("evidence")), ("NOT-VERIFIABLE", kept))

    def test_real_visitor_speed_needs_owner_data_everywhere(self):
        row = next(x for x in (REPO / "shared" / "references" / "blind-spots.md").read_text(encoding="utf-8").splitlines()
                   if x.startswith("| B08 |"))
        self.assertIn("Owner data:", row)
        self.assertNotIn("Estimated", row)

    def test_wrong_answers_change_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            self.start(d)
            f, a = pathlib.Path(d) / "findings.json", pathlib.Path(d) / "answers.json"
            before = f.read_bytes()
            for bad, extra in (([{"id": "F999", "status": "PASS"}], ()), ([{"id": "F061", "status": "GOOD"}], ()),
                               ([{"id": "F061", "status": "INFO", "note": "a real reason"}], ("--source", "my memory"))):
                a.write_text(json.dumps(bad), encoding="utf-8")
                self.assertIn("Nothing was changed", self.run_cc("fill", "--findings", f, "--answers", a, *extra, code=2).stderr)
                self.assertEqual(f.read_bytes(), before)
            self.assertIn("unknown group", self.run_cc("start", "--plan", pathlib.Path(d) / "plan.json", "--not-applicable", "zoo",
                                                       "--out", pathlib.Path(d) / "x.json", code=1).stderr)

    def test_groups_name_real_factors_once(self):
        cat = em.load_catalogue()["website"]
        ids = [i for _why, text in cc.GROUPS.values() for i in text.split()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual([i for i in ids if i not in cat], [])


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
