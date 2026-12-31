# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the report contract between coverage_check.py, evidence_model.py and report_render.py:
one status precedence rule (worst wins), model findings never hiding a scanner FAIL, field-check IDs accepted
by both scripts, cited counts at the top of the report, CSV and bidi hardening, and
the credit line comments. Synthetic data only (example.test hosts), no network."""
import contextlib
import copy
import csv
import datetime
import html
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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


class OneTextForManyChecks(unittest.TestCase):
    """The same words may answer at most 3 checks; a report never shows such answers as results."""
    IDS = ("F001", "F061", "F062", "F063", "F064")

    def rows(self, ids, status="PASS", text="https://example.org/{n} read 2026-12-18: Page {n} is clear and correct ({fid})."):
        return [{"id": fid, "status": status, "evidence_class": "observed", "confidence": "medium",
                 "evidence" if status in cc.VERDICTS else "note": text.format(n=n, fid=fid)} for n, fid in enumerate(ids, 1)]

    def test_three_are_fine_and_four_are_refused(self):
        self.assertEqual(verify(findings=self.rows(self.IDS[:3]))[1]["quality_problems"], [])
        for status in ("PASS", "WARN", "FAIL", "INFO"):
            code, cov = verify(findings=self.rows(self.IDS[:4], status))
            self.assertEqual((code, cov["factors_labelled"], len(cov["quality_problems"])), (2, 0, 4), status)
            self.assertIn("the same words answer 4 checks", cov["quality_problems"][0]["problem"])

    def test_address_number_code_and_check_name_do_not_make_a_text_new(self):
        names = {r["id"]: r["plain_check"] for r in cc.load_params()}
        rows = self.rows(self.IDS)
        for r in rows:
            r["evidence"] = f"https://example.org/ read 2026-12-18: {names[r['id']]} This was reviewed and is fine."
        self.assertEqual(set(cc.repeated_answers(rows)), set(self.IDS))

    def test_a_source_without_words_counts_as_the_same_text(self):
        self.assertEqual(len(cc.repeated_answers(self.rows(self.IDS, text="https://example.org/{n} read 2026-12-18"))), 5)

    def test_what_may_share_its_words(self):
        for status in ("NOT-VERIFIABLE", "NOT-APPLICABLE"):
            self.assertEqual(cc.repeated_answers(self.rows(self.IDS, status, "Only the owner can see this.")), {})
        own = self.rows(self.IDS, text="scan:{fid}=PASS in scan.json, seen again on the page")
        self.assertEqual(cc.repeated_answers(own), {})
        background = [r["id"] for r in cc.load_params() if r["check_method"] == "REFERENCE"][:6]
        self.assertEqual(cc.repeated_answers(self.rows(background, "INFO", "A background check, read for this audit.")), {})
        one_factor = ["F104"] + [r["id"] for r in cc.load_params() if r["parent"] == "F104"]
        self.assertEqual(cc.repeated_answers(self.rows(one_factor)), {})

    def test_other_languages(self):
        words = ("पृष्ठ का शीर्षक स्पष्ट है", "विवरण में सही जानकारी है", "लेखक का नाम दिखता है", "तारीख पृष्ठ पर दी गई है", "संपर्क पता मिलता है")
        rows = self.rows(self.IDS)
        for r, w in zip(rows, words):
            r["evidence"] = "https://example.org/ read 2026-12-18: page " + w
        self.assertEqual(cc.repeated_answers(rows), {})
        for r in rows:
            r["evidence"] = "https://example.org/ read 2026-12-18: page " + words[0]
        self.assertEqual(len(cc.repeated_answers(rows)), 5)

    def test_fill_changes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            f, a = Path(d, "findings.json"), Path(d, "answers.json")
            f.write_text(json.dumps(self.rows(self.IDS[:3])), encoding="utf-8")
            before = f.read_bytes()
            a.write_text(json.dumps(self.rows(self.IDS[3:4])), encoding="utf-8")
            r = subprocess.run([sys.executable, "-I", str(SCRIPTS / "coverage_check.py"), "fill", "--findings", str(f), "--answers", str(a)],
                               capture_output=True, text=True, encoding="utf-8", timeout=120)
            self.assertEqual((r.returncode, f.read_bytes()), (2, before))
            self.assertIn("F063: the same words answer 4 checks", r.stderr)

    def test_report_shows_them_as_open_with_and_without_a_coverage_file(self):
        rows = self.rows(self.IDS)
        for cov in (None, verify(findings=rows)[1]):
            m = em.build_model(findings=rows, coverage=cov)
            self.assertEqual(m["coverage"]["website"]["by_status"]["PASS"], 0)
            self.assertEqual(m["coverage"]["website"]["unassessed"], 411)


class ReportDetails(unittest.TestCase):
    """Every report, the book and the chat reply start with the website, the time, the AI app and model, and the skill."""

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rr.main(["--input", str(FIX / "clean.scan.json"), *args])
        return code, out.getvalue(), err.getvalue()

    def test_reports_and_book_start_with_them(self):
        with tempfile.TemporaryDirectory() as d:
            code, _out, err = self.run_main("--out-dir", d, "--formats", "md,html,json,book", "--browser-path", os.path.join(d, "none"),
                                            "--ai-app", "App <b>One</b>", "--ai-model", "Model\n 1", "--utc-offset", "+05:30")
            self.assertEqual(code, 0, err)
            for name, end in (("report.md", "At a glance"), ("report-full.md", "At a glance"), ("report.html", "At a glance"), ("book.html", 'id="contents"')):
                text = Path(d, name).read_text(encoding="utf-8")
                start = text[:text.index(end)]
                for part in ("Model 1", "(UTC+05:30), which is ", " UTC", "v" + em.tool_version(), "www.example.test"):
                    self.assertIn(part, start, name)
                self.assertNotIn("<b>One</b>", start)
            made = json.loads(Path(d, "report.json").read_text(encoding="utf-8"))["manifest"]
            self.assertEqual((made["made_by"]["model"], made["generated_at"][-6:]), ("Model 1", "+05:30"))

    def test_chat_start(self):
        before = datetime.datetime.now(datetime.timezone.utc).replace(second=0, microsecond=0)
        code, out, err = self.run_main("--chat-start", "--ai-app", "App One", "--utc-offset", "-04:00")
        self.assertEqual(code, 0, err)
        lines = out.strip().split("\n")
        self.assertEqual([x.split(":**")[0].strip("*") for x in lines], ["Website", "Reply written", "AI app", "AI model", "Skill"])
        self.assertIn("App One", lines[2])
        self.assertIn("not stated", lines[3])          # an unknown name is never guessed
        shown = datetime.datetime.strptime(re.search(r"which is (.+) UTC", lines[1]).group(1), "%d %B %Y, %H:%M").replace(tzinfo=datetime.timezone.utc)
        self.assertLess(abs((shown - before).total_seconds()), 180)

    def test_long_names_are_refused(self):
        self.assertEqual(self.run_main("--chat-start", "--ai-model", "x" * 81)[0], 2)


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
        self.assertEqual(rr.safe_cell("\u2000=1+1"), "'\u2000=1+1")

    def test_page_text_starts_no_heading_or_list(self):
        self.assertEqual(rr._md_text("a\n\n# Head\n- item"), "a  # Head - item")
        for raw, want in (("# Head", "\\# Head"), ("- item", "\\- item"), ("--- x", "\\--- x"), ("1. one", "1\\. one"), ("-5 degrees", "-5 degrees")):
            self.assertEqual(rr._md_text(raw), want)

    def test_a_very_deep_file_is_refused_plainly(self):
        with tempfile.TemporaryDirectory() as d:
            for n in (150, 5000, 200000):
                path = os.path.join(d, "deep.json")
                with open(path, "w") as f:
                    f.write("[" * n + "]" * n)
                with self.assertRaises(em.ModelError):
                    em.load_json(path)

    def test_bidi_controls_removed_and_joiners_kept(self):
        self.assertEqual(rr.clean("abc\u202edcba\u2066x\u2069\u200f﻿"), "abcdcbax")
        self.assertEqual(rr.clean("क्‍ष \U0001F468‍\U0001F469"),
                         "क्‍ष \U0001F468‍\U0001F469")
        m = copy.deepcopy(em.build_model(scan=load("mixed-defect.scan.json"), run_id=RUN_ID, now=NOW))
        f = next(x for x in m["findings"] if x["factor_id"] == "F038")
        f["what_we_saw"] = "safe\u202eexe.txt"
        for data in (rr.render_html(m), rr.render_markdown(m), rr.render_csv(m)):
            text = data.decode("utf-8")
            self.assertNotIn("\u202e", text)
            self.assertIn("safeexe.txt", text)
        import zipfile
        with zipfile.ZipFile(io.BytesIO(rr.render_docx(m))) as z:
            self.assertNotIn("\u202e", z.read("word/document.xml").decode("utf-8"))
        js = rr.render_json(m).decode("utf-8")
        self.assertNotIn("\u202e", js)
        self.assertIn("\\u202e", js)
        self.assertEqual(json.loads(js), m)                # data unchanged when read back
        rows = list(csv.reader(io.StringIO(rr.render_csv(m).decode("utf-8")[1:])))
        self.assertTrue(all("\u202e" not in c for r in rows for c in r))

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


PIXEL = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de0000000c49444154789c63f8cfc0000003010100"
                      "c9fe92ef0000000049454e44ae426082")


class CheckBook(unittest.TestCase):
    """The check book: one page for each answered check, with the dated pictures of the proof folder."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.proof, self.out = os.path.join(self.dir.name, "proof"), os.path.join(self.dir.name, "out")

    def files(self):
        return ["--input", str(FIX / "mixed-defect.scan.json"), "--coverage", str(FIX / "mixed-defect.coverage.json"),
                "--findings", str(FIX / "mixed-defect.findings.json")]

    def run_main(self, *args, browser=None):
        import seo_http
        err, out = io.StringIO(), io.StringIO()
        with mock.patch.object(seo_http, "find_browser", lambda path=None: browser), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            code = rr.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def add(self, *more, data=PIXEL, taken="2026-12-11T10:15:00+01:00"):
        path = os.path.join(self.dir.name, "shot.png")
        Path(path).write_bytes(data)
        return self.run_main("--add-picture", path, "--proof", self.proof, "--page", "https://shop.example.test/",
                             "--taken-at", taken, *more)

    def book(self, *more):
        code, out, err = self.run_main(*self.files(), "--out-dir", self.out, "--formats", "book", *more)
        self.assertEqual(code, 0, err)
        return Path(self.out, "book.html").read_text(encoding="utf-8"), out, err

    def test_every_check_stands_in_the_book_once(self):
        text, out, err = self.book()
        cat = em.load_catalogue()["website"]
        for fid in cat:
            self.assertEqual(text.count(f'id="{fid}"'), 1, fid)
        model = em.model_from_files(str(FIX / "mixed-defect.scan.json"), coverage=str(FIX / "mixed-defect.coverage.json"),
                                    findings=str(FIX / "mixed-defect.findings.json"))
        counts = website_counts(model)
        answered = sum(n for st, n in counts.items() if st in ("PASS", "WARN", "FAIL", "INFO"))
        self.assertEqual(text.count("<article "), answered)
        self.assertIn(html.escape(rr.brand_line(model), quote=True), text)
        self.assertIn(rr.BRAND_URL, text)
        self.assertNotIn("<script", text.lower())
        self.assertIn("default-src 'none'", text[:600])
        self.assertEqual(re.findall(r"(?:src=\"|url\()(?!data:)[^)\"]+", text), [])     # it loads nothing
        # no browser: the web page is written, and the reader is told how to get the PDF
        self.assertEqual(json.loads(out)["written"], ["book.html"])
        self.assertIn("Save as PDF", err)

    def test_book_is_made_only_on_request(self):
        self.assertNotIn("book", rr.FORMATS)
        self.assertEqual(rr.parse_formats("pdf,book"), ["pdf", "book"])

    def test_picture_with_date_stands_beside_its_check(self):
        code, out, err = self.add("--checks", "F039", "--caption", "The <b>heading</b>")
        self.assertEqual((code, out.strip()), (0, "Added picture-001.png"), err)
        text = self.book("--proof", self.proof, "--utc-offset", "+05:30")[0]
        page = text[text.index('id="F039"'):]
        page = page[:page.index("</article>")]
        self.assertIn("The &lt;b&gt;heading&lt;/b&gt;", page)
        self.assertIn("Taken 11 December 2026, 14:45 (UTC+05:30)", page)
        self.assertIn('class="cut picpicture001png"', page)
        self.assertEqual(text.count("data:image/png;base64,"), 1)

    def test_one_job_stands_once_in_what_to_improve(self):
        path = os.path.join(self.dir.name, "findings.json")
        data = json.loads((FIX / "mixed-defect.findings.json").read_text(encoding="utf-8"))
        fixes = [f for f in data if f["id"] in ("F001", "F061")]
        for f in fixes:
            f.update(status="WARN", severity="low", fix="Rewrite it.", job="Update the page")
        Path(path).write_text(json.dumps(data), encoding="utf-8")
        files = [path if x.endswith("findings.json") else x for x in self.files()]
        self.assertEqual(self.run_main(*files, "--out-dir", self.out, "--formats", "book")[0], 0)
        text = Path(self.out, "book.html").read_text(encoding="utf-8")
        part = text[text.index('id="improve"'):text.index('id="tools"')]
        self.assertEqual(part.count("Update the page"), 1)
        self.assertIn("checks to fix, in", part)
        for f in fixes:
            self.assertIn(f'href="#{f["id"]}"', part)       # every check of the job can still be opened

    def test_open_checks_name_what_is_missing_once(self):
        path = os.path.join(self.dir.name, "findings.json")
        data = json.loads((FIX / "mixed-defect.findings.json").read_text(encoding="utf-8"))
        own = {"F097": "Not available in this audit: it needs data that only the site owner has, such as Search Console, Bing or server records.",
               "F141": "A browser hides the kind of redirect.", "F105": "Only the log shows the alerts."}
        data = [f for f in data if f["id"] not in own] + [{"id": i, "status": "NOT-VERIFIABLE", "note": n} for i, n in own.items()]
        Path(path).write_text(json.dumps(data), encoding="utf-8")
        scan = json.loads((FIX / "mixed-defect.scan.json").read_text(encoding="utf-8"))
        scan["results"] = [r for r in scan["results"] if r["id"] not in own]
        scan_path = os.path.join(self.dir.name, "scan.json")
        Path(scan_path).write_text(json.dumps(scan), encoding="utf-8")
        code, _out, err = self.run_main("--input", scan_path, "--findings", path, "--out-dir", self.out, "--formats", "book")
        self.assertEqual(code, 0, err)
        text = Path(self.out, "book.html").read_text(encoding="utf-8")
        def card(fid):
            return re.search(rf'<div class="na" id="{fid}">.*?<p>(.*?)</p>', text, re.S).group(1)
        self.assertEqual(card("F097"), "It needs data that only you have, such as Search Console, Bing or server records. "
                                       "Share an export or a screenshot of the report that is named.")
        self.assertEqual(card("F141"), "A browser hides the kind of redirect. Run the scan again on a computer that can reach the website.")
        self.assertEqual(card("F105"), "Only the log shows the alerts. Share the record that is named.")

    def test_book_says_only_what_its_pictures_show(self):
        self.assertEqual(self.add("--checks", "F039")[0], 0)
        text = self.book("--proof", self.proof)[0]
        about = text[text.index('id="about"'):]
        self.assertNotIn("orange", about)
        self.assertIn("1 picture, shown as saved.", about)
        self.assertIn("to 11 December 2026, 10:15 (UTC+01:00)", about)      # the last picture is later than the scan
        path = Path(self.proof, "proof.json")
        data = json.loads(path.read_text(encoding="utf-8"))
        data["pictures"][0]["marked"] = True
        path.write_text(json.dumps(data), encoding="utf-8")
        text = self.book("--proof", self.proof, "--overwrite")[0]
        self.assertIn("The orange boxes were added", text[text.index('id="about"'):])

    def test_a_note_without_proof_says_so(self):
        text = self.book()[0]
        self.assertNotIn("Every check, with its proof", text)
        for page in re.findall(r"<article .*?</article>", text, re.S):
            shown = "://" in page[:page.index('<div class="two">')] or 'class="kv"' in page or "<figure" in page
            self.assertEqual("No picture, test result or page address was recorded" in page, not shown, page[:400])

    def test_text_for_the_reader_has_no_codes_or_file_names(self):
        self.assertEqual(rr._plain_text("Seen in file:scan.json and proof/picture-002.jpg (B11/B20)."), "Seen in the scan results and the pictures.")
        self.assertEqual(rr._plain_text("See file:render-test.txt 2026-12-28, and (file:notes/a-b.txt). The robots.txt file: open."),
                         "See the audit file render-test.txt 2026-12-28, and (the audit file a-b.txt). The robots.txt file: open.")
        self.assertEqual(rr._plain_text("A B2B shop (since 2001) sells vitamin B12."), "A B2B shop (since 2001) sells vitamin B12.")
        self.assertEqual(rr._SOURCE_FIRST.sub("", "file:scan.json 2026-12-28: robots.txt answers."), "robots.txt answers.")
        self.assertEqual([rr._capital(x) for x in ("the page", "robots.txt answers", "iPhone users", "https://a.test/ is")],
                         ["The page", "robots.txt answers", "iPhone users", "https://a.test/ is"])

    def test_open_points_with_the_same_words_stand_together(self):
        hows = {}
        for need, how in rr.TRIED_REASON.values():
            hows.setdefault(how, set()).add(need)
        self.assertEqual({h: n for h, n in hows.items() if len(n) > 1}, {})

    def test_official_tool_result(self):
        self.assertEqual(self.add("--official-tool", "pagespeed", "--picture-from", "PageSpeed Insights by Google")[0], 0)
        text = self.book("--proof", self.proof)[0]
        tools = text[text.index('id="tools"'):text.index('id="need"')]
        self.assertIn("Source: PageSpeed Insights by Google.", tools)
        self.assertEqual(tools.count("Not opened in this audit."), 2)     # the two other tools are named as not opened

    def test_long_picture_runs_over_pages(self):
        long = PIXEL[:16] + (100).to_bytes(4, "big") + (300).to_bytes(4, "big") + PIXEL[24:]
        self.assertEqual(self.add("--official-tool", "pagespeed", data=long)[0], 0)
        self.assertIn("part 3 of 3", self.book("--proof", self.proof)[0])

    def test_bad_pictures_and_lists_are_refused(self):
        self.assertEqual(self.add(data=b"<svg onload=alert(1)>")[0], 2)
        self.assertEqual(self.add(taken="yesterday")[0], 2)
        self.assertEqual(self.add(taken="2026-12-11T10:15:00")[0], 2)          # no time zone
        self.assertEqual(self.add("--checks", "F999")[0], 2)
        self.assertEqual(self.add()[0], 0)
        path = Path(self.proof, "proof.json")
        good = json.loads(path.read_text(encoding="utf-8"))
        for change in ({"file": "../shot.png"}, {"file": "none.png"}, {"taken_at": None}, {"checks": "F039"}):
            bad = copy.deepcopy(good)
            bad["pictures"][0].update(change)
            path.write_text(json.dumps(bad), encoding="utf-8")
            self.assertEqual(self.run_main(*self.files(), "--out-dir", self.out, "--formats", "book", "--proof", self.proof,
                                           "--overwrite")[0], 2, change)

    def test_book_takes_only_pictures_of_the_same_website(self):
        self.assertEqual(self.add()[0], 0)
        path = Path(self.proof, "proof.json")
        data = json.loads(path.read_text(encoding="utf-8"))
        data["site"] = "shop.example.test"
        data["pictures"][0].update(taken_at="2020-01-01T10:00:00+00:00")
        path.write_text(json.dumps(data), encoding="utf-8")
        book = ("--proof", self.proof, "--overwrite")
        self.assertNotIn("before this scan", self.book(*book)[2])              # added by hand: may be older
        data["pictures"][0].pop("tool")                                        # taken by the tool itself
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertIn("1 of the 1 pictures were taken before this scan started", self.book(*book)[2])
        path.write_text(json.dumps(dict(data, site="other.test")), encoding="utf-8")
        code, _out, err = self.run_main(*self.files(), "--out-dir", self.out, "--formats", "book", *book)
        self.assertEqual(code, 2)
        self.assertIn("other.test", err)

    def test_page_numbers_are_read_from_the_print(self):
        pdf = (b"1 0 obj\n<</Type /Catalog /Pages 2 0 R /Dests 5 0 R>>\nendobj\n2 0 obj\n<</Type /Pages /Kids [3 0 R 4 0 R]>>\nendobj\n"
               b"3 0 obj\n<</Type /Page>>\nendobj\n4 0 obj\n<</Type /Page>>\nendobj\n5 0 obj\n<</index [4 0 R /XYZ 0 700 0] /F039 [3 0 R /XYZ 0 9 0]>>\nendobj\n")
        self.assertEqual(rr._page_numbers(pdf), {"index": 2, "F039": 1})
        self.assertEqual(rr._page_numbers(b"nothing"), {})

    def test_book_is_printed_until_every_page_number_is_right(self):
        import seo_http
        asked = []

        class Printer:
            profile = self.out

            def __init__(self, *a, **k):
                os.makedirs(self.profile, exist_ok=True)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def print_file(self, path):
                return Path(path).read_bytes()

        def run(moves):
            """moves: the page of F039 in each print, one after the other."""
            asked.clear()

            def render(pages):
                asked.append(pages)
                return str(moves[min(len(asked), len(moves)) - 1])
            with mock.patch.object(seo_http, "Browser", Printer), \
                    mock.patch.object(rr, "_page_numbers", lambda pdf: {"F039": int(pdf)} if int(pdf) else {}):
                return int(rr.book_pdf(render))
        self.assertEqual((run([7]), asked), (7, [None, {"F039": 7}]))                               # right at once
        self.assertEqual((run([7, 8]), asked), (8, [None, {"F039": 7}, {"F039": 8}]))               # the numbers made a list longer
        self.assertEqual((run([0]), asked), (0, [None]))                                            # no numbers to read
        run([1, 2, 3, 4, 5, 6, 7, 8])
        self.assertEqual(len(asked), rr.MAX_PRINTS)

    def test_pdf_with_an_installed_browser(self):
        import seo_http
        path = seo_http.find_browser()
        if not path:
            self.skipTest("no browser on this computer")
        code, out, err = self.run_main(*self.files(), "--out-dir", self.out, "--formats", "book", browser=path)
        self.assertEqual(code, 0)
        if "book.pdf" not in json.loads(out)["written"]:
            self.skipTest("the browser does not start here: " + err[:200])
        self.assertTrue(Path(self.out, "book.pdf").read_bytes().startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
