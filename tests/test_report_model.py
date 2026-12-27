# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Versioned evidence contract (evidence_model.py) and one report model rendered to six formats (report_render.py):
HTML, PDF, DOCX, Markdown, JSON and CSV.

Checks: model validation, the adapter from scan.json / coverage.json / findings.json, atomic writes, every format
made for every fixture, cross-format parity (same run ID, finding IDs, counts and actions in HTML, PDF text, DOCX
XML, JSON and CSV), branding links in HTML, PDF, DOCX and Markdown, Markdown escaping, offline HTML, a real PDF with
text objects, a DOCX that opens and parses, the CSV formula guard, and rejection of mismatched input. Original
synthetic fixtures only (example.test hosts), no network.
"""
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
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "shared" / "scripts"
FIX = REPO / "tests" / "fixtures" / "report"
sys.path.insert(0, str(SCRIPTS))
import evidence_model as em   # noqa: E402
import report_render as rr    # noqa: E402

RUN_ID = "0123456789abcdef0123456789abcdef"
NOW = "2026-12-11T10:15:00+01:00"
# name -> (input, extra inputs); every fixture except mismatched-input builds a valid model
FIXTURES = {
    "clean": ("clean.scan.json", {}),
    "mixed-defect": ("mixed-defect.scan.json", {"findings": "mixed-defect.findings.json",
                                                "coverage": "mixed-defect.coverage.json"}),
    "interrupted": ("interrupted.scan.json", {}),
    "denied": ("denied.scan.json", {}),
    "rendered-different": ("rendered-different.scan.json", {"findings": "rendered-different.findings.json"}),
}
FD_RE = re.compile(r"FD-F\d{3}(?:\.\d{2})?-[0-9a-f]{6}")
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def load(name):
    with open(FIX / name, encoding="utf-8") as f:
        return json.load(f)


def model_for(name):
    main, extra = FIXTURES[name]
    return em.model_from_files(str(FIX / main), coverage=str(FIX / extra["coverage"]) if "coverage" in extra else None,
                               findings=str(FIX / extra["findings"]) if "findings" in extra else None,
                               run_id=RUN_ID, now=NOW)


def pdf_text(data):
    """Text of every Tj string in the (uncompressed) content streams, one string per line, unescaped."""
    out = []
    for stream in re.findall(rb"stream\n(.*?)\nendstream", data, re.S):
        for raw in re.findall(rb"\(((?:\\.|[^\\)])*)\)\s*Tj", stream, re.S):
            s = re.sub(rb"\\(.)", rb"\1", raw)
            out.append(s.decode("latin-1"))
    return "\n".join(out)


def docx_text(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        root = ET.fromstring(z.read("word/document.xml"))
    return "\n".join(t.text or "" for t in root.iter(W + "t"))


def html_text(data):
    import html as h
    return h.unescape(re.sub(r"<[^>]+>", "\n", data.decode("utf-8")))


def csv_rows(data):
    text = data.decode("utf-8")
    assert text.startswith("\ufeff")
    return list(csv.DictReader(io.StringIO(text[1:])))


def own(fid):
    """A different word for each check: the same text may not answer many checks."""
    return "word" + "".join("abcdefghij"[int(c)] for c in fid[1:])


class Catalogue(unittest.TestCase):
    def test_stable_catalogue_sizes_and_ids(self):
        cat = em.load_catalogue()
        self.assertEqual((len(cat["website"]), len(cat["field_checks"])), (411, 41))
        self.assertIn("F038", cat["website"])
        self.assertIn("F104.01", cat["field_checks"])
        self.assertEqual(cat["id"], "RM-SEO-001")
        self.assertRegex(cat["version"], r"^\d+\.\d+\.\d+$")

    def test_tool_version_comes_from_the_repository(self):
        text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(em.tool_version(), re.search(r'^version\s*=\s*"([^"]+)"', text, re.M).group(1))

    def test_tool_version_in_every_installed_package(self):
        # an installed package has no pyproject.toml: the version must still be found
        import subprocess, sys
        want = em.tool_version()
        folders = sorted((REPO / "skills").glob("*/organic-visibility-audit-skill-by-rudrabha-mukherjee/scripts"))
        self.assertGreaterEqual(len(folders), 4)
        for d in folders:
            out = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import evidence_model as e; print(e.tool_version())", str(d)],
                                 cwd=d, capture_output=True, text=True, timeout=60).stdout.strip()
            self.assertEqual(out, want, d)


class Validation(unittest.TestCase):
    def setUp(self):
        self.model = model_for("mixed-defect")
        self.cat = em.load_catalogue()

    def rejected(self, model, fragment):
        with self.assertRaises(em.ModelError) as cm:
            em.validate_model(model, self.cat)
        self.assertTrue(any(fragment in p for p in cm.exception.problems), cm.exception.problems)

    def test_valid_model_and_manifest_shape(self):
        em.validate_model(self.model, self.cat)
        man = self.model["manifest"]
        self.assertEqual(self.model["schema_version"], "1.1")
        self.assertEqual(man["run_id"], RUN_ID)
        self.assertRegex(em.build_model(scan=load("clean.scan.json"))["manifest"]["run_id"], r"^[0-9a-f]{32}$")
        for k in ("started_at", "finished_at", "generated_at"):
            self.assertRegex(man[k], r"[+-]\d\d:\d\d$", k)
        self.assertEqual(man["started_at"], "2026-12-11T02:30:00+00:00")
        self.assertEqual(man["tool_version"], em.tool_version())
        self.assertEqual([c["name"] for c in man["collectors"]],
                         ["seo_scan.py", "coverage_check.py verify", "findings.json"])
        self.assertEqual({f["role"] for f in man["inputs"]["files"]}, {"scan", "coverage", "findings"})
        for f in man["inputs"]["files"]:
            self.assertNotIn("/", f["name"])
            self.assertNotIn("\\", f["name"])
            self.assertRegex(f["sha256"], r"^[0-9a-f]{64}$")

    def test_newer_major_version_refused_newer_minor_read(self):
        m = copy.deepcopy(self.model)
        m["schema_version"] = "2.0"
        self.rejected(m, "schema_version 2.0 is newer than this tool supports (schema 1); update the tool")
        m["schema_version"] = "1.7"
        m["future_key"] = {"ignored": True}
        em.validate_model(m, self.cat)
        m["schema_version"] = "one"
        self.rejected(m, "must look like '1.0'")

    def test_malformed_models_rejected_with_clear_errors(self):
        cases = [
            (lambda m: m["manifest"].__setitem__("run_id", "run-1"), "uuid4 hex"),
            (lambda m: m["manifest"].__setitem__("started_at", "2026-12-11T10:00:00Z"), "UTC offset"),
            (lambda m: m["manifest"].__setitem__("run_state", "finished"), "run_state must be one of"),
            (lambda m: m["findings"][0].__setitem__("status", "ERROR"), "ERROR belongs in manifest.audit_defects"),
            (lambda m: m["findings"][0].__setitem__("evidence_ids", ["O-000000000000"]), "does not exist in observations"),
            (lambda m: m["findings"][2].__setitem__("evidence_ids", []), "needs at least one evidence id"),
            (lambda m: m["findings"][1].__setitem__("finding_id", m["findings"][0]["finding_id"]), "used twice"),
            (lambda m: m["findings"][0].__setitem__("factor_id", "F999"), "not in catalogue"),
            (lambda m: m["findings"][0].__setitem__("severity", "urgent"), "severity 'urgent'"),
            (lambda m: m["coverage"]["website"].__setitem__("total", 400), "the catalogue has 411"),
            (lambda m: m["coverage"]["website"].__setitem__("unassessed", 1), "must equal total"),
            (lambda m: m["coverage"]["field_checks"].__setitem__("assessed", 3), "assessed (3) + unassessed"),
            (lambda m: m["actions"].extend(copy.deepcopy(m["actions"][:1])), "at most 5"),
            (lambda m: m["actions"][0].__setitem__("finding_ids", ["FD-F001-000000"]), "unknown finding"),
            (lambda m: m["actions"][0].update({"finding_ids": [], "gap_ids": []}), "at least one finding or gap"),
            (lambda m: m.__delitem__("gaps"), "'gaps' must be a list"),
            (lambda m: m.__setitem__("schema", "something-else"), "expected 'organic-visibility-audit-skill-by-rudrabha-mukherjee/report-model'"),
        ]
        for change, fragment in cases:
            with self.subTest(fragment=fragment):
                m = copy.deepcopy(self.model)
                change(m)
                self.rejected(m, fragment)

    def test_not_applicable_needs_a_reason(self):
        m = model_for("clean")
        na = [f for f in m["findings"] if f["status"] == "NOT-APPLICABLE"][0]
        self.assertTrue(na["exception_reason"])
        na["exception_reason"] = None
        self.rejected(m, "needs an exception_reason")


class Adapter(unittest.TestCase):
    def test_input_is_not_changed(self):
        scan = load("mixed-defect.scan.json")
        before = copy.deepcopy(scan)
        em.build_model(scan=scan, run_id=RUN_ID, now=NOW)
        self.assertEqual(scan, before)

    def test_clean_has_no_manufactured_findings(self):
        m, scan = model_for("clean"), load("clean.scan.json")
        self.assertEqual(sorted(f["factor_id"] for f in m["findings"]), sorted({r["id"] for r in scan["results"]}))
        self.assertEqual(m["summary"]["by_status"]["FAIL"] + m["summary"]["by_status"]["WARN"], 0)
        self.assertTrue(all(a["bucket"] == "check-before-changing" for a in m["actions"]))
        self.assertEqual(m["coverage"]["website"]["assessed"], 12)
        self.assertEqual(m["coverage"]["website"]["unassessed"], 411 - 12)
        self.assertEqual(m["manifest"]["run_state"], "complete")

    def test_every_observation_points_back_to_its_input(self):
        m, scan = model_for("mixed-defect"), load("mixed-defect.scan.json")
        for o in m["observations"]:
            if o["locator"]["artefact"] == "scan.json":
                i = int(o["locator"]["pointer"].rsplit("/", 1)[1])
                self.assertEqual(scan["results"][i]["id"], o["factor_id"])
                self.assertEqual(scan["results"][i]["status"], o["raw_status"])
        self.assertEqual(sum(o["locator"]["artefact"] == "scan.json" for o in m["observations"]), len(scan["results"]))

    def test_mixed_defect_grouping_defects_and_actions(self):
        m = model_for("mixed-defect")
        by = {f["factor_id"]: f for f in m["findings"]}
        self.assertEqual(len(by["F398"]["evidence_ids"]), 2)              # duplicate ID grouped into one finding
        self.assertEqual(by["F398"]["status"], "WARN")
        self.assertEqual(len(by["F398"]["contradictions"]), 1)
        self.assertNotIn("F114", by)                                      # ERROR is an audit defect, not a finding
        self.assertEqual([d["factor_id"] for d in m["manifest"]["audit_defects"]], ["F114"])
        self.assertNotIn("F002", by)                                      # verify rejected it
        self.assertIn("F002", [g["factor_ids"][0] for g in m["gaps"] if g["kind"] == "quality-problem"])
        self.assertEqual(by["F061"]["severity"], "low")
        self.assertEqual(by["F061"]["severity_basis"], "stated in findings.json")
        self.assertEqual(by["F038"]["severity"], "high")
        self.assertLessEqual(len(m["actions"]), 5)
        self.assertEqual({a["bucket"] for a in m["actions"]}, set(em.BUCKETS))
        fids = {f["finding_id"]: f for f in m["findings"]}
        for a in m["actions"]:
            self.assertTrue(a["finding_ids"] or a["gap_ids"])
            if a["bucket"] == "fix-first":
                self.assertTrue(all(fids[x]["status"] == "FAIL" for x in a["finding_ids"]))
        for f in m["findings"]:
            if f["status"] in em.VERDICTS:
                self.assertTrue(f["evidence_ids"])
        self.assertEqual(m["coverage"]["coverage_check"]["factors_labelled"], 16)

    def test_interrupted_run_is_partial(self):
        m = model_for("interrupted")
        self.assertEqual(m["manifest"]["run_state"], "partial")
        self.assertIsNone(m["manifest"]["finished_at"])
        self.assertIn("interrupted", m["manifest"]["run_state_reason"])
        self.assertIn("partial-run", [g["kind"] for g in m["gaps"]])
        self.assertIn("check-before-changing", [a["bucket"] for a in m["actions"]])

    def test_denied_run_is_blocked_without_findings(self):
        m = model_for("denied")
        self.assertEqual(m["manifest"]["run_state"], "blocked")
        self.assertEqual(m["findings"], [])
        self.assertEqual((m["coverage"]["website"]["assessed"], m["coverage"]["website"]["unassessed"]), (0, 411))
        self.assertEqual([a["bucket"] for a in m["actions"]], ["check-before-changing"])
        self.assertEqual(m["gaps"][0]["kind"], "access-denied")

    def test_rendered_difference_keeps_both_observations(self):
        m = model_for("rendered-different")
        by = {f["factor_id"]: f for f in m["findings"]}
        self.assertEqual(by["F048"]["status"], "WARN")                    # the raw scanner result is not overwritten
        obs = {o["obs_id"]: o for o in m["observations"]}
        states = sorted(obs[e]["render_state"] for e in by["F048"]["evidence_ids"])
        self.assertEqual(states, ["raw", "rendered"])
        self.assertEqual(len(by["F048"]["contradictions"]), 1)
        self.assertEqual(obs[by["F048"]["contradictions"][0]]["render_state"], "rendered")
        self.assertEqual(sorted(g["factor_ids"][0] for g in m["gaps"] if g["kind"] == "contradiction"), ["F039", "F048"])

    def test_mismatched_input_rejected(self):
        with self.assertRaises(em.ModelError) as cm:
            em.model_from_files(str(FIX / "mismatched-input.scan.json"),
                                coverage=str(FIX / "mismatched-input.coverage.json"), run_id=RUN_ID, now=NOW)
        self.assertTrue(any("F038" in p and "not from the same run" in p for p in cm.exception.problems))

    def test_wrong_catalogue_and_bad_scan_rejected(self):
        cov = load("mixed-defect.coverage.json")
        cov["factors_total"] = 400
        with self.assertRaises(em.ModelError) as cm:
            em.build_model(scan=load("mixed-defect.scan.json"), coverage=cov)
        self.assertTrue(any("factors_total is 400" in p for p in cm.exception.problems))
        scan = load("clean.scan.json")
        scan["results"][0]["status"] = "MAYBE"
        scan["results"][1]["id"] = "F999"
        scan["started_utc"] = "yesterday"
        with self.assertRaises(em.ModelError) as cm:
            em.build_model(scan=scan)
        text = " | ".join(cm.exception.problems)
        self.assertIn("results[0]: status 'MAYBE'", text)
        self.assertIn("results[1]: id F999 is not a website factor", text)
        self.assertIn("started_utc", text)
        with self.assertRaises(em.ModelError):
            em.build_model(scan=["not", "a", "scan"])
        with self.assertRaises(em.ModelError):
            em.build_model()

class AtomicWrite(unittest.TestCase):
    def test_write_replaces_and_leaves_no_temporary_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "model.json")
            em.write_json_atomic(p, {"a": 1})
            em.write_json_atomic(p, {"a": 2})
            with open(p, encoding="utf-8") as f:
                self.assertEqual(json.load(f), {"a": 2})
            self.assertEqual(os.listdir(d), ["model.json"])

    def test_crash_before_replace_keeps_the_old_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "report.html")
            em.write_bytes_atomic(p, b"old")
            with mock.patch.object(em.os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    em.write_bytes_atomic(p, b"new and partial")
            with open(p, "rb") as f:
                self.assertEqual(f.read(), b"old")
            self.assertEqual(os.listdir(d), ["report.html"])


class PlainWords(unittest.TestCase):
    def test_capitalised_severity_is_accepted(self):
        rows = [{"id": "F001", "status": "WARN", "severity": "Medium", "evidence": "scan:F001=WARN"}]
        try:
            em.validate_findings_input(rows, em.load_catalogue())
        except em.ModelError as e:
            self.assertFalse([x for x in e.args[0] if "severity" in str(x)])

    def test_every_factor_has_plain_words(self):
        cat = em.load_catalogue()
        self.assertEqual(len(cat["website"]), 411)
        for fid, row in cat["website"].items():
            self.assertTrue(row["plain_check"].strip(), fid)
            self.assertTrue(row["plain_fix"].strip(), fid)
            self.assertIn(row["who"], ("", "Owner", "Web developer", "Writer"), fid)
            self.assertIsNone(re.search(r"\bF\d{3}\b", row["plain_check"] + row["plain_fix"]), fid)
        for fid in cat["field_checks"]:                       # a field check uses its parent's words
            self.assertTrue(em.plain_words(fid, cat).get("check"), fid)

    def test_optional_plain_fields_in_findings(self):
        cat = em.load_catalogue()
        good = [{"id": "F001", "status": "WARN", "evidence": "scan:F001=WARN", "plain_why": "Visitors cannot tell.",
                 "done_when": "The first screen says what the site offers.", "effort": "low", "who": "Writer",
                 "job": "Say what the site offers"}]
        em.validate_findings_input(good, cat)
        for key, value in (("effort", "tiny"), ("who", "Robot"), ("plain_why", ""), ("job", "x" * 81)):
            bad = [dict(good[0], **{key: value})]
            with self.assertRaises(em.ModelError, msg=key):
                em.validate_findings_input(bad, cat)

    def test_reader_part_counts_add_up(self):
        for name in FIXTURES:
            with self.subTest(fixture=name):
                m = model_for(name)
                r = rr.reader(m)
                web = m["coverage"]["website"]
                self.assertEqual(sum(n for n, _need, _how in r["open_groups"]), r["open"])
                self.assertEqual(r["open"], web["unassessed"] + web["by_status"]["NOT-VERIFIABLE"])
                self.assertEqual(sum(n for _k, _l, n in r["hero"]["segments"]), web["total"])
                self.assertEqual(len(r["areas"]), 17)
                self.assertEqual(sum(int(re.search(r"of (\d+) still open", a["line"]).group(1)) for a in r["areas"]),
                                 web["total"])
                self.assertEqual(sum(j["count"] for j in r["jobs"]), r["findings_to_fix"])

    def test_auditor_plain_words_reach_the_report(self):
        cat = em.load_catalogue()
        rows = [{"id": "F001", "status": "WARN", "evidence": "scan:F001=WARN", "plain_why": "Visitors cannot tell.",
                 "done_when": "The first screen says what the site offers.", "effort": "low", "who": "Writer"}]
        scan = load("clean.scan.json")
        m = em.build_model(scan=scan, findings=rows, run_id=RUN_ID, now=NOW)
        job = rr.reader(m)["jobs"][0]
        self.assertEqual((job["why"], job["done_when"], job["effort"], job["who"]),
                         ("Visitors cannot tell.", "The first screen says what the site offers.", "Low", "Writer"))
        self.assertEqual(job["title"], cat["website"]["F001"]["plain_fix"])

    def test_methods_used_need_a_real_result(self):
        rows = [{"id": "F104", "status": "NOT-VERIFIABLE", "note": "only the owner can see this"},
                {"id": "F311", "status": "NOT-VERIFIABLE", "note": "needs the owner's account data"},
                {"id": "F181", "status": "NOT-VERIFIABLE", "note": "no real-visitor data was found"},
                {"id": "F061", "status": "PASS", "evidence_class": "observed", "confidence": "high",
                 "evidence": "https://shop.example.test/ read 2026-12-11: own survey figures."}]
        chips = rr.reader(em.build_model(scan=load("clean.scan.json"), findings=rows, run_id=RUN_ID, now=NOW))["chips"]
        self.assertIn("Methods used: scan, page review", chips)
        self.assertIn("No account data connected", chips)
        # a remark about such data is not use of it
        for i in (1, 2):
            rows[i] = dict(rows[i], status="INFO", note="one lab reading or general remark, no such data was read")
        chips = rr.reader(em.build_model(scan=load("clean.scan.json"), findings=rows, run_id=RUN_ID, now=NOW))["chips"]
        self.assertIn("Methods used: scan, page review", chips)
        self.assertIn("No account data connected", chips)
        rows[1] = {"id": "F311", "status": "INFO", "evidence": "file:listing.png 2026-12-11", "note": "the owner showed the listing: name and address are right"}
        chips = rr.reader(em.build_model(scan=load("clean.scan.json"), findings=rows, run_id=RUN_ID, now=NOW))["chips"]
        self.assertIn("Methods used: scan, page review, account data", chips)
        self.assertNotIn("No account data connected", chips)

    def test_auditor_owner_and_words_win(self):
        cat = em.load_catalogue()
        self.assertNotEqual(cat["website"]["F001"]["who"], "Owner")
        done = "The first screen says in one plain sentence what the site offers, for whom it is meant and where a new " \
               "visitor should start, and a person who has never seen the site can repeat it after ten seconds."
        self.assertTrue(160 < len(done) <= 200)
        rows = [{"id": "F001", "status": "WARN", "evidence": "scan:F001=WARN", "who": "Owner", "done_when": done,
                 "job": "Say in one sentence what the site offers and where a new visitor should begin"}]
        m = em.build_model(findings=rows, run_id=RUN_ID, now=NOW)
        self.assertEqual(rr.reader(m)["jobs"][0]["who"], "Owner")
        for detail in rr.DETAILS:                              # nothing is cut in the PDF
            self.assertEqual(" ".join(pdf_text(rr.render_pdf(m, detail)).split()).count(done), 2, detail)

    def test_auditor_words_describe_a_confirmed_scanner_verdict(self):
        scan = load("mixed-defect.scan.json")
        rows = [{"id": "F151", "status": "WARN", "evidence_class": "observed", "confidence": "high",
                 "evidence": "https://shop.example.test/ read 2026-12-11: three hops.", "note": "Three hops, all on old links."}]
        f = next(x for x in em.build_model(scan=scan, findings=rows)["findings"] if x["factor_id"] == "F151")
        self.assertEqual((f["what_we_saw"], f["evidence_class"]), 
                         ("https://shop.example.test/ read 2026-12-11: three hops. Three hops, all on old links.", "observed"))

    def test_evidence_is_complete_and_comes_before_the_note(self):
        ev = "https://shop.example.test/a-page read 2026-12-11: " + "the contact link is broken and gives a 404 page; " * 18 + "END"
        rows = [{"id": "F061", "status": "WARN", "evidence_class": "observed", "confidence": "high", "evidence": ev,
                 "note": "B06: ten pages read."},
                {"id": "F062", "status": "NOT-VERIFIABLE", "note": "Only the owner can show this record."}]
        m = em.build_model(scan=load("clean.scan.json"), findings=rows, run_id=RUN_ID, now=NOW)
        f = next(x for x in m["findings"] if x["factor_id"] == "F061")
        self.assertEqual(f["what_we_saw"], ev + " B06: ten pages read.")
        for text in (html_text(rr.render_html(m)), " ".join(pdf_text(rr.render_pdf(m)).split())):
            self.assertIn("END B06", text)
        self.assertFalse(rr.reader(m)["jobs"][-1]["why"].startswith("http"))
        blocks = {b[1]: b[3] for b in rr.outline(m) if b[0] == "table"}
        self.assertEqual(blocks["Pages read"], [["https://shop.example.test/a-page", "2026-12-11", "F061"]])
        self.assertEqual(next(r for r in blocks["Findings"] if r[1].startswith("F062"))[6], "-")   # not said twice
        self.assertTrue(any("Measured: " in r[5] for r in blocks["Findings"]))
        self.assertIn("facts that the public pages do not show", str(blocks["Why they are open"]))

    def test_one_auto_checked_count_and_one_time_zone(self):
        scan = load("clean.scan.json")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "s.json").write_text(json.dumps(scan), encoding="utf-8")
            subprocess.run([sys.executable, "-I", str(REPO / "shared" / "scripts" / "coverage_check.py"), "verify", "--scan",
                            str(p / "s.json"), "--out", str(p / "c.json")], check=True, capture_output=True)
            cov = json.loads((p / "c.json").read_text(encoding="utf-8"))
        m = em.build_model(scan=scan, coverage=cov, run_id=RUN_ID, now="2026-12-18T01:30:00+05:30")
        self.assertEqual(m["coverage"]["website"]["auto_checked"], cov["factors_auto_checked"])
        about = next(b[1] for b in rr.outline(m, "short") if b[0] == "p" and b[1].startswith("Automatic scan"))
        self.assertEqual(about.count("(UTC+05:30)"), 3)

    def test_confirmed_findings_come_before_scanner_only_ones(self):
        base = {"status": "WARN", "severity": "medium"}
        fs = [dict(base, factor_id="F010", source="scanner"), dict(base, factor_id="F300", source="scanner+model"),
              dict(base, factor_id="F400", source="scanner", severity="high")]
        self.assertEqual([f["factor_id"] for f in sorted(fs, key=em.issue_rank)], ["F400", "F300", "F010"])

    def test_short_report_is_short(self):
        rows = [{"id": fid, "status": "INFO", "note": "a note with a real reason in it " + own(fid)} for fid in em.load_catalogue()["website"]]
        m = em.build_model(findings=rows, run_id=RUN_ID, now=NOW)
        pages = {d: len(re.findall(rb"/Type /Page\b", rr.render_pdf(m, d))) for d in rr.DETAILS}
        self.assertLess(pages["short"], 8)
        self.assertGreater(pages["full"], 4 * pages["short"])

    def test_qr_code_holds_the_repository_link(self):
        m = rr.qr_matrix()
        self.assertEqual(rr.QR_TEXT, rr.REPO_URL)
        self.assertEqual(len(m), 4 * 8 + 17)                 # QR version 8
        self.assertTrue(all(len(row) == 49 for row in m))
        finder = [[1] * 7, [1, 0, 0, 0, 0, 0, 1], [1, 0, 1, 1, 1, 0, 1], [1, 0, 1, 1, 1, 0, 1],
                  [1, 0, 1, 1, 1, 0, 1], [1, 0, 0, 0, 0, 0, 1], [1] * 7]
        for r0, c0 in ((0, 0), (0, 42), (42, 0)):
            self.assertEqual([row[c0:c0 + 7] for row in m[r0:r0 + 7]], finder, (r0, c0))
        png = rr.qr_png()
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertIn('aria-label="QR code for ' + rr.REPO_URL, rr.qr_svg())


class Formats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = {}
        for name in FIXTURES:
            d = os.path.join(cls.tmp.name, name)
            m = model_for(name)
            written = rr.render_all(m, d)
            cls.out[name] = (m, d, written)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def read(self, name, file):
        with open(os.path.join(self.out[name][1], file), "rb") as f:
            return f.read()

    def test_every_format_for_every_fixture(self):
        for name, (m, d, written) in self.out.items():
            with self.subTest(fixture=name):
                self.assertEqual(sorted(written), sorted(["report.html", "report.pdf", "report.docx", "report.md",
                                                          "report-full.html", "report-full.pdf", "report-full.docx",
                                                          "report-full.md",
                                                          "report.json", "findings.csv", "coverage.csv"]))
                for f in written:
                    self.assertGreater(os.path.getsize(os.path.join(d, f)), 100, f)
                self.assertEqual([x for x in os.listdir(d) if x.startswith(".tmp-")], [])
                self.assertEqual(json.loads(self.read(name, "report.json").decode("utf-8")), m)

    def test_cross_format_parity(self):
        for name, (m, _d, _w) in self.out.items():
            with self.subTest(fixture=name):
                ids = {f["finding_id"] for f in m["findings"]}
                texts = {d + " " + fmt: read(self.read(name, f"report{end}.{fmt}"))
                         for d, end in (("short", ""), ("full", "-full"))
                         for fmt, read in (("html", html_text), ("pdf", pdf_text), ("docx", docx_text))}
                rows = csv_rows(self.read(name, "findings.csv"))
                self.assertEqual(len(rows), len(m["findings"]))
                self.assertEqual({r["finding_id"] for r in rows}, ids)
                self.assertEqual({r["run_id"] for r in rows} or {RUN_ID}, {RUN_ID})
                web = m["coverage"]["website"]
                for fmt, text in texts.items():
                    self.assertEqual(set(FD_RE.findall(text)), ids if fmt.startswith("full") else set(), fmt)
                    for f in m["findings"]:                # the short report still shows every finding to fix
                        if f["status"] in ("FAIL", "WARN"):
                            self.assertIn(f["factor_id"], text, fmt)
                    self.assertIn(RUN_ID, text, fmt)
                    # one set of totals: the developer's table gives the numbers of the first page
                    un = re.search(r"No result yet\s+(\d+)\s+(\d+)", text)
                    self.assertEqual((int(un.group(1)), int(un.group(2))),
                                     (web["unassessed"], m["coverage"]["field_checks"]["unassessed"]), fmt)
                    for s, word in rr.STATUS_PLAIN.items():
                        row = re.search(re.escape(f"{s} ({word})") + r"\s+(\d+)\s+\d+", text)
                        self.assertEqual(int(row.group(1)), web["by_status"][s], (fmt, s))
                    self.assertIn("does not predict or promise rankings", " ".join(text.split()), fmt)
                    # plain words first, technical details last
                    flat = " ".join(text.split())
                    start = flat.index("At a glance")
                    self.assertLess(start, flat.index("Your checklist"), fmt)
                    self.assertLess(flat.index("Your checklist"), flat.index("For your web developer"), fmt)
                    self.assertLess(flat.index("For your web developer"), flat.index("About this audit"), fmt)
                    plain = flat[start:flat.index("For your web developer")]
                    for word in ("FAIL", "WARN", "NOT-VERIFIABLE", "NOT-APPLICABLE", "Run ID", "FD-"):
                        self.assertNotIn(word, plain, (fmt, word))
                    self.assertIsNone(re.search(r"\bF\d{3}\b", plain), (fmt, "factor ID in plain section"))
                cov = csv_rows(self.read(name, "coverage.csv"))
                self.assertEqual({r["catalogue"]: int(r["unassessed"]) for r in cov},
                                 {k: m["coverage"][k]["unassessed"] for k in em.CATALOGUE_KEYS})

    def test_branding_and_links_in_every_shareable_format(self):
        for name in self.out:
            with self.subTest(fixture=name):
                pdf = self.read(name, "report.pdf")
                with zipfile.ZipFile(io.BytesIO(self.read(name, "report.docx"))) as z:
                    footer = z.read("word/footer1.xml").decode("utf-8")
                    rels = z.read("word/_rels/footer1.xml.rels").decode("utf-8")
                    doc = z.read("word/document.xml").decode("utf-8")
                md = self.read(name, "report.md").decode("utf-8")
                texts = {"html": html_text(self.read(name, "report.html")), "pdf": pdf_text(pdf),
                         "docx": docx_text(self.read(name, "report.docx")), "md": md}
                for fmt, text in texts.items():
                    flat = " ".join(text.split())
                    self.assertIn("Organic Visibility Audit Skill by Rudrabha Mukherjee", flat, fmt)
                    for u in rr.BRAND_LINKS:
                        self.assertIn(u.split("//", 1)[1], flat, (fmt, u))
                # PDF: the footer line is on every page and both links are clickable
                pages = int(re.search(rb"/Count (\d+)", pdf).group(1))
                footers = [ln for ln in pdf_text(pdf).splitlines()
                           if ln.startswith("Made with Organic Visibility Audit Skill by Rudrabha Mukherjee v") and "  |  " in ln]
                self.assertEqual(len(footers), pages)
                for u in rr.BRAND_LINKS:
                    self.assertIn(b"/URI (" + u.encode() + b")", pdf)
                # Word: a real page footer with two external hyperlinks
                self.assertIn('w:footerReference w:type="default"', doc)
                self.assertEqual(footer.count("<w:hyperlink"), 2)
                for u in rr.BRAND_LINKS:
                    self.assertIn(f'Target="{u}" TargetMode="External"', rels)
                # Markdown: clickable links at the end, and the plain section first
                for u in rr.BRAND_LINKS:
                    self.assertIn(f"]({u})", md)
                self.assertLess(md.index("At a glance"), md.index("For your web developer"))

    def test_markdown_escapes_page_text(self):
        self.assertEqual(rr._md_text("<script>x</script> [a](b) *c* _d_ `e`"),
                         "\\<script\\>x\\</script\\> \\[a\\](b) \\*c\\* \\_d\\_ \\`e\\`")
        self.assertEqual(rr._md_cell("a|b\nc"), "a\\|b c")

    def test_html_is_offline_and_escaped(self):
        for name in self.out:
            with self.subTest(fixture=name):
                page = self.read(name, "report.html").decode("utf-8")
                self.assertTrue(page.startswith("<!DOCTYPE html>"))
                # Nothing is loaded from the network. The only outside links are the two branding links in the
                # footer, which the reader may click (plain <a href>, no referrer).
                self.assertIsNone(re.search(r"""(?:src|action|poster|data)\s*=\s*["']?\s*(?:https?:)?//""", page, re.I))
                hrefs = re.findall(r"""href\s*=\s*["']?\s*((?:https?:)?//[^"'\s>]*)""", page, re.I)
                self.assertEqual(set(hrefs), set(rr.BRAND_LINKS))
                self.assertNotIn("<script", page.lower())
                self.assertNotIn("<link", page.lower())
                self.assertNotIn("@import", page)
                self.assertNotIn("url(", page)
                self.assertIn("Content-Security-Policy", page)
                self.assertIn("default-src 'none'", page)
        page = self.read("mixed-defect", "report.html").decode("utf-8")
        self.assertIn("&lt;script&gt;alert(", page)
        for href in re.findall(r'href="([^"]*)"', page):   # page text never becomes a link
            self.assertTrue(href.startswith("#") or href in rr.BRAND_LINKS, href)

    def test_pdf_is_real_and_paginated(self):
        data = self.read("mixed-defect", "report.pdf")
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
        xref = int(re.search(rb"startxref\n(\d+)", data).group(1))
        self.assertTrue(data[xref:].startswith(b"xref"))
        entries = re.findall(rb"(\d{10}) 00000 n ", data[xref:])
        for n, off in enumerate(entries, 1):
            self.assertTrue(data[int(off):].startswith(b"%d 0 obj" % n), n)
        pages = len(re.findall(rb"/Type /Page\b", data))
        self.assertGreater(pages, 1)
        self.assertIn(b"/Count %d" % pages, data)
        self.assertIn(b"/BaseFont /Helvetica", data)
        text = pdf_text(data)
        self.assertIn(rr.REPORT_TITLE, text)
        self.assertIn("Made with Organic Visibility Audit Skill by Rudrabha Mukherjee", text)
        self.assertIn(f"Page {pages} of {pages}", text)
        self.assertIn("<script>alert(", text)                    # page text kept as plain data

    def test_pdf_escaping_and_character_replacement(self):
        self.assertEqual(rr.pdf_escape("a(b)\\c"), b"a\\(b\\)\\\\c")
        self.assertEqual(rr.pdf_latin1("caf\u00e9 \u0939\u093f \u2713 \u2019x\u2019 \x07"), "caf\u00e9 ?? ? 'x' ")
        m = copy.deepcopy(model_for("clean"))
        m["findings"][0]["what_we_saw"] = "Unbalanced ) ( \\ and \u0939\u093f\u0928\u094d\u0926\u0940 text \U0001F600"
        data = rr.render_pdf(m)
        self.assertIn("Unbalanced ) ( \\ and ?????? text ?", " ".join(pdf_text(data).split()))
        lines = rr.wrap("x" * 500, 9, 100)
        self.assertTrue(all(rr.text_width(line, 9) <= 100 for line in lines))

    def test_docx_opens_and_parses(self):
        for name in self.out:
            with self.subTest(fixture=name):
                data = self.read(name, "report.docx")
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    self.assertIsNone(z.testzip())
                    names = set(z.namelist())
                    self.assertTrue({"[Content_Types].xml", "_rels/.rels", "word/document.xml"} <= names)
                    for n in names:
                        if n.endswith((".xml", ".rels")):
                            ET.fromstring(z.read(n))
                    self.assertTrue(z.read("word/media/qr.png").startswith(b"\x89PNG\r\n\x1a\n"))
                    root = ET.fromstring(z.read("word/document.xml"))
                styles = {e.get(W + "val") for e in root.iter(W + "pStyle")}
                self.assertTrue({"Title", "Heading1", "Heading2"} <= styles)
                self.assertTrue(list(root.iter(W + "tbl")))
        self.assertIn("<script>alert(", docx_text(self.read("mixed-defect", "report.docx")))

    def test_csv_formula_guard(self):
        for raw, safe in (("=1+1", "'=1+1"), ("+cmd", "'+cmd"), ("-2", "'-2"), ("@SUM(A1)", "'@SUM(A1)"),
                          ("\tx", "'\tx"), ("F038", "F038"), ("FD-F038-0a1b2c", "FD-F038-0a1b2c"), (None, "")):
            self.assertEqual(rr.safe_cell(raw), safe)
        rows = {r["factor_id"]: r for r in csv_rows(self.read("mixed-defect", "findings.csv"))}
        self.assertTrue(rows["F041"]["what_we_saw"].startswith("'=HYPERLINK("))
        self.assertTrue(rows["F268"]["what_we_saw"].startswith("'@SUM"))
        self.assertTrue(rows["F061"]["fix"].startswith("'-Rewrite"))
        for name in self.out:
            for file in ("findings.csv", "coverage.csv"):
                for row in csv.reader(io.StringIO(self.read(name, file).decode("utf-8")[1:])):
                    for cell in row:
                        self.assertFalse(cell.startswith(rr.FORMULA_START), (name, file, cell))


class CommandLine(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-I", str(SCRIPTS / "report_render.py")] + list(args),
                              capture_output=True, text=True, encoding="utf-8", cwd=tempfile.gettempdir())

    def test_render_cli_and_check(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.run_cli("--input", str(FIX / "mixed-defect.scan.json"), "--findings",
                             str(FIX / "mixed-defect.findings.json"), "--coverage", str(FIX / "mixed-defect.coverage.json"),
                             "--out-dir", os.path.join(d, "out"), "--formats", "html,pdf,docx,json,csv")
            self.assertEqual(p.returncode, 0, p.stderr)
            info = json.loads(p.stdout)
            self.assertEqual(len(info["written"]), 9)         # short and full: html, pdf, docx; then json and two csv
            c = subprocess.run([sys.executable, "-I", str(SCRIPTS / "evidence_model.py"), "--check",
                                os.path.join(d, "out", "report.json")], capture_output=True, text=True)
            self.assertEqual(c.returncode, 0, c.stderr)
            self.assertEqual(json.loads(c.stdout)["run_id"], info["run_id"])
            # a model made earlier renders again to the same run ID
            p2 = self.run_cli("--input", os.path.join(d, "out", "report.json"), "--out-dir", os.path.join(d, "again"),
                              "--formats", "json")
            self.assertEqual(p2.returncode, 0, p2.stderr)
            self.assertEqual(json.loads(p2.stdout)["run_id"], info["run_id"])

    def test_mismatched_input_and_bad_format_exit_2_without_output(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "out")
            p = self.run_cli("--input", str(FIX / "mismatched-input.scan.json"), "--coverage",
                             str(FIX / "mismatched-input.coverage.json"), "--out-dir", out)
            self.assertEqual(p.returncode, 2)
            self.assertIn("not from the same run", p.stderr)
            self.assertFalse(os.path.exists(out))
            p = self.run_cli("--input", str(FIX / "clean.scan.json"), "--out-dir", out, "--formats", "html,xlsx")
            self.assertEqual(p.returncode, 2)
            self.assertIn("unknown format", p.stderr)


class FixturesAreSynthetic(unittest.TestCase):
    def test_only_reserved_test_hosts(self):
        files = sorted(FIX.glob("*.json"))
        self.assertEqual(len(files), 10)
        for f in files:
            for host in re.findall(r"https?://([^/\"\s,]+)", f.read_text(encoding="utf-8")):
                self.assertTrue(host.endswith(".test"), (f.name, host))


class RankingAndCoverageHonesty(unittest.TestCase):
    def test_critical_warn_outranks_high_fail_and_low_warn(self):
        scan = {"tool": "seo_scan.py", "version": em.tool_version(), "mode": "url",
                "input_url": "https://example.test/", "started_utc": "2026-12-24T10:00:00Z",
                "finished_utc": "2026-12-24T10:00:05Z", "limitations": [],
                "results": [{"id": "F038", "status": "FAIL", "evidence": {}, "note": "missing title"},
                            {"id": "F116", "status": "WARN", "evidence": {}, "note": "noindex found"},
                            {"id": "F297", "status": "WARN", "evidence": {}, "note": "missing lang"}]}
        findings = [{"id": "F116", "status": "WARN", "severity": "critical", "evidence_class": "observed",
                     "confidence": "high", "evidence": "https://example.test/ read 2026-12-24: noindex tag."}]
        m = em.build_model(scan=scan, findings=findings, run_id=RUN_ID, now=NOW)
        ordered = [f["factor_id"] for f in sorted(
            [f for f in m["findings"] if f["status"] in ("FAIL", "WARN")], key=em.issue_rank)]
        self.assertEqual(ordered, ["F116", "F038", "F297"])
        first_action = m["actions"][0]
        self.assertEqual((first_action["bucket"], first_action["factor_ids"]), ("fix-first", ["F116"]))
        self.assertEqual([j["title"] for j in rr.reader(m)["jobs"]][0], em.plain_words("F116", em.load_catalogue())["fix"])

    def test_scanner_only_noindex_outranks_metadata_and_lang(self):
        scan = {"tool": "seo_scan.py", "version": em.tool_version(), "mode": "url",
                "input_url": "https://example.test/", "started_utc": "2026-12-24T10:00:00Z",
                "finished_utc": "2026-12-24T10:00:05Z", "limitations": [],
                "results": [{"id": "F049", "status": "WARN", "evidence": {}, "note": "missing og"},
                            {"id": "F051", "status": "WARN", "evidence": {}, "note": "missing favicon"},
                            {"id": "F116", "status": "WARN", "evidence": {}, "note": "noindex found"},
                            {"id": "F297", "status": "WARN", "evidence": {}, "note": "missing lang"}]}
        m = em.build_model(scan=scan, run_id=RUN_ID, now=NOW)
        ordered = [f["factor_id"] for f in sorted(
            [f for f in m["findings"] if f["status"] in ("FAIL", "WARN")], key=em.issue_rank)]
        self.assertEqual(ordered[0], "F116")
        self.assertEqual(ordered[-1], "F297")

    def test_partial_coverage_never_says_complete_in_about_section(self):
        m = model_for("clean")
        self.assertEqual(m["manifest"]["audit_coverage_state"], "partial")
        for text in (rr.render_markdown(m).decode("utf-8"), html_text(rr.render_html(m))):
            about = text[text.index("About this audit"):]
            self.assertNotIn("complete", about.lower())
            self.assertIn("Audit coverage: partial", about)

    def test_full_411_coverage_says_complete_in_about_section(self):
        cat = em.load_catalogue()["website"]
        rows = [{"id": fid, "status": "INFO", "note": "reviewed with dated evidence " + own(fid)} for fid in cat]
        m = em.build_model(findings=rows, run_id=RUN_ID, now=NOW)
        self.assertEqual(m["manifest"]["audit_coverage_state"], "complete")
        md = rr.render_markdown(m).decode("utf-8")
        about = md[md.index("About this audit"):]
        self.assertIn("Audit coverage: complete", about)

    def test_hero_headline_counts_only_verdicts_not_info_or_na(self):
        rows = [{"id": "F001", "status": "PASS", "evidence_class": "observed", "confidence": "high",
                 "evidence": "https://example.test/ read 2026-12-24: clear purpose."},
                {"id": "F002", "status": "WARN", "evidence_class": "observed", "confidence": "medium",
                 "evidence": "https://example.test/ read 2026-12-24: unclear action."},
                {"id": "F003", "status": "INFO", "note": "background note for this page"},
                {"id": "F212", "status": "NOT-APPLICABLE", "note": "this site has no recipes"}]
        m = em.build_model(findings=rows, run_id=RUN_ID, now=NOW)
        hero = rr.reader(m)["hero"]
        self.assertEqual(hero["headline"], "2 of 411 checks gave a pass or fix result. 1 thing to fix.")
        self.assertIn("1 passed, 1 need work, 1 info note, 1 did not apply, 407 still open", hero["sub"])
        self.assertIsNone(re.search(r"\bF\d{3}\b", hero["headline"] + " " + hero["sub"]))
        for word in ("PASS", "WARN", "FAIL", "NOT-VERIFIABLE", "NOT-APPLICABLE"):
            self.assertNotIn(word, hero["headline"] + " " + hero["sub"])


if __name__ == "__main__":
    unittest.main()
