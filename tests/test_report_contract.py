# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the report contract between coverage_check.py, evidence_model.py and report_render.py:
one status precedence rule (worst wins), model findings never hiding a scanner FAIL, field-check IDs accepted
by both scripts, cited counts at the top of the report, CSV and bidi hardening, and
the credit line comments. Synthetic data only (example.test hosts), no network."""
import contextlib
import copy
import csv
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "shared" / "scripts"
FIX = REPO / "tests" / "fixtures" / "report"
sys.path.insert(0, str(SCRIPTS))
import coverage_check as cc    # noqa: E402
import evidence_model as em    # noqa: E402
import report_render as rr     # noqa: E402

RUN_ID = "0123456789abcdef0123456789abcdef"
NOW = "2026-12-11T10:15:00+01:00"
CITED = "https://shop.example.test/catalogue read 2026-12-11: "


def load(name):
    with open(FIX / name, encoding="utf-8") as f:
        return json.load(f)


def verify(scan=None, findings=None):
    """Run coverage_check.py verify in a child process; returns (exit code, coverage report)."""
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "coverage.json")
        args = [sys.executable, "-I", str(SCRIPTS / "coverage_check.py"), "verify", "--out", out]
        for name, data, flag in (("scan.json", scan, "--scan"), ("findings.json", findings, "--findings")):
            if data is not None:
                p = os.path.join(d, name)
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(data, f)
                args += [flag, p]
        r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", timeout=120)
        with open(out, encoding="utf-8") as f:
            return r.returncode, json.load(f)


def website_counts(model):
    return {s: n for s, n in model["coverage"]["website"]["by_status"].items() if n}


def md_of(model):
    return rr.render_markdown(model).decode("utf-8")


class StatusPrecedence(unittest.TestCase):
    """One rule in both scripts, worst status wins."""

    def test_shared_definition(self):
        self.assertIs(em.STATUS_WEIGHT, cc.STATUS_WEIGHT)
        self.assertIs(em.worst_status, cc.worst_status)
        self.assertIs(em.model_takes_over, cc.model_takes_over)
        self.assertEqual(cc.worst_status(["PASS", "WARN"]), "WARN")
        self.assertEqual(cc.worst_status(["WARN", "PASS"]), "WARN")
        self.assertEqual(cc.worst_status(["NOT-APPLICABLE", "INFO", "FAIL"]), "FAIL")
        self.assertFalse(cc.model_takes_over("FAIL", "WARN"))
        self.assertFalse(cc.model_takes_over("FAIL", "PASS"))
        self.assertFalse(cc.model_takes_over("PASS", "NOT-VERIFIABLE"))
        self.assertTrue(cc.model_takes_over("WARN", "FAIL"))
        self.assertTrue(cc.model_takes_over("PASS", "WARN"))
        self.assertTrue(cc.model_takes_over("INFO", "PASS"))
        self.assertTrue(cc.model_takes_over(None, "PASS"))

    def test_duplicate_ids_give_the_same_counts_in_both_scripts(self):
        scan = load("mixed-defect.scan.json")
        self.assertEqual([r["status"] for r in scan["results"] if r["id"] == "F398"], ["PASS", "WARN"])
        code, rep = verify(scan=scan)
        self.assertEqual(code, 0)
        model = em.build_model(scan=scan, run_id=RUN_ID, now=NOW)
        self.assertEqual(rep["status_counts"], website_counts(model))
        self.assertEqual((rep["status_counts"]["PASS"], rep["status_counts"]["WARN"]), (5, 4))
        # the order of the duplicate results does not matter
        rev = copy.deepcopy(scan)
        rev["results"].reverse()
        code2, rep2 = verify(scan=rev)
        self.assertEqual(rep2["status_counts"], rep["status_counts"])
        self.assertEqual(website_counts(em.build_model(scan=rev, run_id=RUN_ID, now=NOW)), rep["status_counts"])

    def test_mixed_defect_with_findings_and_fixture_agree(self):
        scan, findings = load("mixed-defect.scan.json"), load("mixed-defect.findings.json")
        code, rep = verify(scan=scan, findings=findings)
        self.assertEqual(code, 2)                       # F002 is rejected on purpose by the fixture
        model = em.model_from_files(str(FIX / "mixed-defect.scan.json"),
                                    coverage=str(FIX / "mixed-defect.coverage.json"),
                                    findings=str(FIX / "mixed-defect.findings.json"), run_id=RUN_ID, now=NOW)
        self.assertEqual(rep["status_counts"], website_counts(model))
        self.assertEqual((rep["status_counts"]["PASS"], rep["status_counts"]["WARN"]), (6, 5))
        self.assertEqual(load("mixed-defect.coverage.json")["status_counts"], rep["status_counts"])

    def test_model_warn_never_hides_a_scanner_fail(self):
        scan = load("mixed-defect.scan.json")
        self.assertIn({"id": "F038", "status": "FAIL"},
                      [{"id": r["id"], "status": r["status"]} for r in scan["results"]])
        softer = [{"id": "F038", "status": "WARN", "evidence_class": "observed", "confidence": "high",
                   "evidence": CITED + "the title looks only slightly too long."},
                  {"id": "F039", "status": "PASS", "evidence_class": "observed", "confidence": "high",
                   "evidence": CITED + "one H1 heading is present after rendering."}]
        code, rep = verify(scan=scan, findings=softer)
        self.assertEqual(code, 0)
        model = em.build_model(scan=scan, findings=softer, run_id=RUN_ID, now=NOW)
        by = {f["factor_id"]: f for f in model["findings"]}
        self.assertEqual((by["F038"]["status"], by["F039"]["status"]), ("FAIL", "FAIL"))
        self.assertEqual(rep["status_counts"], website_counts(model))
        # a worse model verdict still wins over a scanner result
        harder = [{"id": "F151", "status": "FAIL", "evidence_class": "observed", "confidence": "high",
                   "evidence": CITED + "five redirect hops seen in a browser."}]
        code, rep = verify(scan=scan, findings=harder)
        model = em.build_model(scan=scan, findings=harder, run_id=RUN_ID, now=NOW)
        self.assertEqual({f["factor_id"]: f["status"] for f in model["findings"]}["F151"], "FAIL")
        self.assertEqual(rep["status_counts"], website_counts(model))


class FieldChecks(unittest.TestCase):
    """Field-check IDs (parameters.csv level field-check) are accepted by both scripts."""

    def test_field_check_ids_accepted_and_counted_apart(self):
        scan = load("clean.scan.json")
        findings = [{"id": "F104.01", "status": "NOT-VERIFIABLE",
                     "note": "No HTTP tool was available to send the request."},
                    {"id": "F104.02", "status": "PASS", "evidence_class": "observed", "confidence": "medium",
                     "evidence": "file:indexnow-response.txt saved 2026-12-11: the endpoint answered 200."}]
        code, rep = verify(scan=scan, findings=findings)
        self.assertEqual(code, 0, rep["quality_problems"])
        self.assertEqual(rep["quality_problems"], [])
        self.assertEqual((rep["field_checks_total"], rep["field_checks_labelled"], rep["field_checks_cited"]), (41, 2, 1))
        self.assertEqual(rep["factors_total"], 411)
        self.assertEqual(rep["factors_cited"], 0)          # field checks are not website factors
        with tempfile.TemporaryDirectory() as d:
            paths = {}
            for name, data in (("scan", scan), ("findings", findings), ("coverage", rep)):
                paths[name] = os.path.join(d, name + ".json")
                with open(paths[name], "w", encoding="utf-8") as f:
                    json.dump(data, f)
            model = em.model_from_files(paths["scan"], coverage=paths["coverage"], findings=paths["findings"],
                                        run_id=RUN_ID, now=NOW)
        self.assertEqual(model["coverage"]["field_checks"]["assessed"], 2)

    def test_unknown_field_check_is_still_rejected(self):
        code, rep = verify(findings=[{"id": "F104.99", "status": "INFO", "note": "not a real field check id"}])
        self.assertEqual(code, 2)
        self.assertEqual(rep["quality_problems"][0]["id"], "F104.99")


class CitedCounts(unittest.TestCase):
    """The cited counts from coverage.json are shown near the top of the report."""

    def test_cited_counts_near_the_top(self):
        model = em.model_from_files(str(FIX / "mixed-defect.scan.json"), coverage=str(FIX / "mixed-defect.coverage.json"),
                                    findings=str(FIX / "mixed-defect.findings.json"), run_id=RUN_ID, now=NOW)
        for text in (md_of(model), rr.render_html(model).decode("utf-8")):
            flat = " ".join(re.sub(r"<[^>]+>", " ", text).split())
            i = flat.index("Cited evidence: 2 of 411 website factors cite a dated source (0 an official page, 2 observed")
            self.assertLess(i, flat.index("Your checklist"))   # in "At a glance", before the checklist
            self.assertIn("12 were auto-checked", flat)
        cells = dict(r for r in (row[:2] for row in next(b for b in rr.outline(model)
                                                       if b[0] == "table" and b[1] == "Evidence in numbers")[3]))
        self.assertEqual(cells["Website factors cited with a dated source"], "2")
        self.assertEqual(cells["Cited: official page"], "0")
        self.assertEqual(cells["Cited: observed on the site or elsewhere"], "2")

    def test_without_coverage_says_not_counted(self):
        model = em.build_model(scan=load("clean.scan.json"), run_id=RUN_ID, now=NOW)
        self.assertIn("Cited evidence: not counted", md_of(model))


class OutputHardening(unittest.TestCase):
    """CSV formula cells behind blanks, bidi controls, Markdown in tool_version."""

    def test_formula_behind_leading_blanks(self):
        for raw in (" =1+1", "\n=1+1", "  \r\n+cmd", " \t-2", " @SUM(A1)", "=1+1", "\t x"):
            self.assertTrue(rr.safe_cell(raw).startswith("'"), repr(raw))
        for raw in (" plain", "F038", "a=b", ""):
            self.assertEqual(rr.safe_cell(raw), raw)

    def test_bidi_controls_removed_and_joiners_kept(self):
        self.assertEqual(rr.clean("abc‮dcba⁦x⁩‏﻿"), "abcdcbax")
        self.assertEqual(rr.clean("क्‍ष \U0001F468‍\U0001F469"),
                         "क्‍ष \U0001F468‍\U0001F469")
        m = copy.deepcopy(em.build_model(scan=load("mixed-defect.scan.json"), run_id=RUN_ID, now=NOW))
        f = next(x for x in m["findings"] if x["factor_id"] == "F038")
        f["what_we_saw"] = "safe‮exe.txt"
        for data in (rr.render_html(m), rr.render_markdown(m), rr.render_csv(m)):
            text = data.decode("utf-8")
            self.assertNotIn("‮", text)
            self.assertIn("safeexe.txt", text)
        import zipfile
        with zipfile.ZipFile(io.BytesIO(rr.render_docx(m))) as z:
            self.assertNotIn("‮", z.read("word/document.xml").decode("utf-8"))
        js = rr.render_json(m).decode("utf-8")
        self.assertNotIn("‮", js)
        self.assertIn("\\u202e", js)
        self.assertEqual(json.loads(js), m)                # data unchanged when read back
        rows = list(csv.reader(io.StringIO(rr.render_csv(m).decode("utf-8")[1:])))
        self.assertTrue(all("‮" not in c for r in rows for c in r))

    def test_tool_version_escaped_in_markdown(self):
        m = copy.deepcopy(em.build_model(scan=load("clean.scan.json"), run_id=RUN_ID, now=NOW))
        m["manifest"]["tool_version"] = "1.0 [click](https://attacker.example.test/) <b>*x*</b>"
        md = md_of(m)
        self.assertNotIn("[click](https://attacker", md)
        self.assertNotIn("<b>", md)
        self.assertIn("\\[click\\]", md)


class CreditLine(unittest.TestCase):
    """The credit line stays, word for word; its comments point to report-template.md."""

    def test_comments_point_to_the_template(self):
        src = (SCRIPTS / "report_render.py").read_text(encoding="utf-8")
        self.assertNotIn("CITATION-POLICY", src)
        self.assertIn("shared/references/report-template.md", src)
        m = em.build_model(scan=load("clean.scan.json"), run_id=RUN_ID, now=NOW)
        line = rr.brand_line(m)
        self.assertEqual(rr.BRAND_LINKS, ("https://rudrabha.com",
                                          "https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee"))
        self.assertEqual(line, f"Made with Organic Visibility Audit Skill by Rudrabha Mukherjee v{m['manifest']['tool_version']} "
                               "(https://rudrabha.com). Free and open source: "
                               "https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee. "
                               f"Parameter catalogue: {m['manifest']['catalogue']['id']} "
                               f"v{m['manifest']['catalogue']['version']}.")


class WrongTypesAreRejected(unittest.TestCase):
    """A hand-edited report model with a value of the wrong type stops with exit code 2, not a crash."""

    def run_model(self, change):
        model = em.model_from_files(str(FIX / "mixed-defect.scan.json"), coverage=str(FIX / "mixed-defect.coverage.json"),
                                    findings=str(FIX / "mixed-defect.findings.json"))
        change(model)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "model.json")
            Path(path).write_text(json.dumps(model), encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = rr.main(["--input", path, "--out-dir", d, "--formats", "md"])
        return code, err.getvalue()

    def test_list_as_observation_id(self):
        code, err = self.run_model(lambda m: m["observations"][0].__setitem__("obs_id", []))
        self.assertEqual(code, 2)
        self.assertIn("Stopped: input rejected", err)

    def test_number_as_finding_list(self):
        code, err = self.run_model(lambda m: m["actions"][0].__setitem__("finding_ids", 5))
        self.assertEqual(code, 2)
        self.assertIn("Stopped: input rejected", err)


if __name__ == "__main__":
    unittest.main()
