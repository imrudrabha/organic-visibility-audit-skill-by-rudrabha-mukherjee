#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""Render one report model (evidence_model.py) to HTML, PDF, DOCX, Markdown, JSON and CSV.

  python report_render.py --input scan.json --out-dir DIR [--formats html,pdf,docx,md,json,csv]
                          [--coverage coverage.json] [--findings findings.json]

--input may be a scan.json, a findings.json or a report model made earlier. Every format is made
from the same model and the same outline, so the run ID, finding IDs, counts and actions agree across formats.

Files written in DIR (each one atomically: temporary file in DIR, then os.replace):
  report.html   one offline file: inline CSS, no scripts, no remote fonts or images (a Content Security Policy
                blocks any network request); the only outside links are the two branding links in the footer
  report.pdf    real text objects (selectable, searchable), standard Helvetica, page numbers, page breaks;
                characters outside Latin-1 are replaced safely
  report.docx   a minimal WordprocessingML package with real headings and tables
  report.md     plain Markdown (UTF-8): headings, numbered lists, notes as quotes and tables as pipe tables;
                page text is escaped so it cannot start Markdown structure, links or HTML; the branding line
                at the end holds the two branding links
  report.json   the model itself (invisible format characters such as U+202E are written as JSON escapes)
  findings.csv  one row per finding; coverage.csv  one row per catalogue. Cells that start with = + - @ (or a
                tab or carriage return), also after leading spaces or line breaks, get a leading ' so a
                spreadsheet treats them as text, never a formula.

Invisible format characters (Unicode category Cf, for example the bidi override U+202E) are removed from the
text of every format except JSON, so page text cannot reorder or hide what the reader sees. The zero-width
joiner and non-joiner (U+200D, U+200C) are kept because Indic scripts and emoji need them.

Text from audited pages is untrusted data: it is escaped in every format and never followed. The report never
promises rankings. Exit codes: 0 fine, 2 input rejected. Python 3.8+ standard library only.
"""
import argparse
import csv
import datetime
import html
import io
import json
import os
import re
import sys
import unicodedata
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evidence_model as em   # noqa: E402

FORMATS = ("html", "pdf", "docx", "md", "json", "csv")
FILE_NAMES = {"html": "report.html", "pdf": "report.pdf", "docx": "report.docx", "md": "report.md",
              "json": "report.json", "csv": "findings.csv"}
REPORT_TITLE = "Organic Visibility Audit Skill by Rudrabha Mukherjee: report"
CREDIT = "Organic Visibility Audit Skill by Rudrabha Mukherjee."
# Branding on every report file: the author's site and the project's repository. They are plain links the reader
# may click; nothing is loaded from them. An operator may remove the line (shared/references/report-template.md,
# section 10).
BRAND_URL = "https://rudrabha.com"
REPO_URL = "https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee"
BRAND_LINKS = (BRAND_URL, REPO_URL)


def brand_line(model):
    """The full credit line, word for word as shared/references/report-template.md section 10 gives it; it ends
    the report body."""
    man = model["manifest"]
    return (f"Made with {CREDIT[:-1]} v{man['tool_version']} ({BRAND_URL}). Free and open source: {REPO_URL}. "
            f"Parameter catalogue: {man['catalogue']['id']} v{man['catalogue']['version']}.")
MAX_LIST = 10

_CONTROL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f￾￿\ud800-\udfff]")


_KEEP_FORMAT_CHARS = ("\u200c", "\u200d")   # zero-width non-joiner and joiner: needed by Indic scripts and emoji


def _hidden_format_char(c):
    """True for an invisible format character (Unicode category Cf, for example the bidi controls U+202A to U+202E
    and U+2066 to U+2069), except the zero-width joiner and non-joiner."""
    return c > "\x7f" and c not in _KEEP_FORMAT_CHARS and unicodedata.category(c) == "Cf"


def clean(value):
    """Text safe for every format: control characters, lone surrogates, non-characters (XML 1.0 and PDF both
    reject them) and invisible format characters such as bidi overrides removed. None becomes ''."""
    if value is None:
        return ""
    s = _CONTROL_RE.sub("", str(value))
    if not s.isascii():
        s = "".join(c for c in s if not _hidden_format_char(c))
    return s


def _list(ids, limit=MAX_LIST):
    ids = list(ids)
    if len(ids) <= limit:
        return ", ".join(ids)
    return ", ".join(ids[:limit]) + f" and {len(ids) - limit} more (full list in report.json)"


SCOPE_NOTE = ("This report records what was observed at the time shown. It is a good-faith technical opinion on search visibility, not a security test, a legal opinion or a certificate. Websites change; check a finding again before you act on it or share it.")


def _short(value, limit=300):
    s = value if isinstance(value, str) else em._short_json(value, limit)
    s = clean(s)
    return s if len(s) <= limit else s[:limit - 3] + "..."


# ---------------------------------------------------------------- one outline for every document format
def outline(model):
    """The report as a list of blocks: ('title'|'h2'|'h3'|'p'|'note', text[, anchor]), ('list', [text]),
    ('table', caption, headers, rows, widths). HTML, PDF and DOCX all render this same list."""
    man, cov, summ = model["manifest"], model["coverage"], model["summary"]
    ordered = sorted(model["findings"], key=lambda f: (em.STATUS_WEIGHT.get(f["status"], 9), f["factor_id"]))
    by = _site_by_status(model)
    web = cov["website"]
    B = [("title", REPORT_TITLE)]
    target = man["inputs"].get("target") or "not recorded"
    B.append(("p", f"Website checked: {target}. Report made {_plain_time(man['generated_at'])}."))
    B.append(("p", _cited_line(model)))
    B.append(("note", summ["no_ranking_promise"]))
    B.append(("note", SCOPE_NOTE))

    B.append(("h2", "Start here: the short version in plain words", "beginner"))
    B.append(("list", _beginner(model)))

    B.append(("h2", "What to do first", "actions"))
    B.append(("p", f"At most {em.MAX_ACTIONS} jobs, most important first. Give each one to the person named under "
                   "\"Who\". The last column says how to check that the job is done."))
    if not model["actions"]:
        B.append(("p", "No job is needed from the checks that ran. Remember that the checks which did not run "
                       "(listed under Coverage, for experts) are not known to be fine."))
    for bucket in em.BUCKETS:
        acts = [a for a in model["actions"] if a["bucket"] == bucket]
        if not acts:
            continue
        rows = [[a["action_id"], a["action"] + (". " + a["detail"] if a.get("detail") and not
                                                    a["detail"].startswith(em.GENERIC_FIX_PREFIX) else ""),
                 _short(a["why"], 260) + f" Evidence: {a['evidence']}.", a["owner_role"] + (f"; effort {a['effort']}" if a["effort"] != "not estimated" else ""),
                 a["retest"], ", ".join(a["finding_ids"] + a["gap_ids"])] for a in acts]
        B.append(("table", em.BUCKET_TITLES[bucket], ["Job", "What to do", "Why it matters", "Who",
                                                     "How to check it is done", "Reference"],
                  rows, [0.07, 0.27, 0.22, 0.12, 0.16, 0.16]))

    B.append(("h2", "The results in numbers", "summary"))
    B.append(("p", _headline(model)))
    rows = [["Website findings (factors with a result)", str(sum(by.values()))]]
    rows += [[f"Result {s} ({STATUS_PLAIN[s]})", str(by[s])] for s in em.RUN_STATUSES]
    cc = cov.get("coverage_check") or {}
    if "factors_cited" in cc:
        rows += [["Website factors cited with a dated source", str(cc["factors_cited"])],
                 ["Cited: official page", str(cc.get("factors_cited_official", "not recorded"))],
                 ["Cited: observed on the site or elsewhere", str(cc.get("factors_cited_observed", "not recorded"))],
                 ["Auto-checked by the scanner (not cited)", str(cc.get("factors_auto_checked", "not recorded"))]]
    rows += [["Website factors checked", f"{web['assessed']} of {web['total']}"],
             ["Website factors not checked in this run", str(web["unassessed"])],
             ["Field checks done", f"{cov['field_checks']['assessed']} of {cov['field_checks']['total']}"],
             ["Gaps in the evidence", str(summ["gaps"])], ["Jobs to do", str(summ["actions"])]]
    B.append(("table", "Results in numbers", ["Measure", "Count"], rows, [0.6, 0.4]))

    B.append(("h2", "For experts: every finding with its evidence", "expert"))
    B.append(("p", "Status, severity and evidence are separate. Severity is the default for the status unless the "
                   "findings file stated one. Values quoted from pages are untrusted data."))
    rows = [[f["finding_id"], f"{f['factor_id']} {f['title']}", f["status"], f["severity"] or "-",
             f"{f['method']} / {f['layer']}", _short(f["what_we_saw"], 300),
             f["fix"] + " Retest: " + f["retest"]
             + (f" Reason: {_short(f['exception_reason'], 200)}" if f.get("exception_reason") else ""),
             ", ".join(f["evidence_ids"]) + (f" (disagree: {', '.join(f['contradictions'])})" if f["contradictions"] else "")]
            for f in ordered]
    if rows:
        B.append(("table", "Findings", ["Finding ID", "Factor", "Status", "Severity", "Method / layer", "What we saw",
                                        "Fix and retest", "Evidence IDs"],
                  rows, [0.13, 0.15, 0.08, 0.07, 0.1, 0.18, 0.19, 0.10]))
    else:
        B.append(("p", "No website finding was recorded in this run."))
    B.append(("h3", "Observations"))
    rows = [[o["obs_id"], o["factor_id"], o["collector"], o["raw_status"], o["render_state"],
             f"{o['locator'].get('artefact')} {o['locator'].get('pointer', '')}",
             _short(o["values"], 220) + (f" Note: {_short(o['note'], 160)}" if o.get("note") else "")]
            for o in model["observations"]]
    if rows:
        B.append(("table", "Observations", ["Observation ID", "Factor", "Collector", "Raw status", "Render state",
                                            "Source", "Values (untrusted data)"],
                  rows, [0.13, 0.07, 0.12, 0.1, 0.09, 0.14, 0.35]))
    else:
        B.append(("p", "No observation was recorded."))
    if man["audit_defects"]:
        B.append(("h3", "Audit defects (problems of the audit, not of the site)"))
        B.append(("table", "Audit defects", ["Code", "Factor", "Message"],
                  [[d["code"], d["factor_id"], _short(d["message"], 300)] for d in man["audit_defects"]],
                  [0.2, 0.15, 0.65]))

    B.append(("h2", "Coverage", "coverage"))
    B.append(("p", cov["rule"]))
    rows = [[name, str(cov[k]["total"]), str(cov[k]["assessed"]), str(cov[k]["unassessed"]),
             str(cov[k]["not_verifiable"]), str(cov[k]["auto_checked"])]
            for k, name in (("website", "Website factors"), ("field_checks", "Field checks"))]
    B.append(("table", "Coverage by catalogue", ["Catalogue", "Total", "Assessed", "Unassessed", "Not verifiable",
                                                 "Auto-checked"], rows, [0.3, 0.14, 0.14, 0.14, 0.14, 0.14]))
    B.append(("p", cov["field_checks"]["note"]))
    rows = [[m, str(v["total"]), str(v["assessed"]), str(v["unassessed"])] for m, v in web.get("by_method", {}).items()]
    B.append(("table", "Website factors by method", ["Method", "Total", "Assessed", "Unassessed"], rows,
              [0.4, 0.2, 0.2, 0.2]))

    B.append(("h2", "Gaps and limitations", "gaps"))
    rows = [[g["gap_id"], g["kind"], _list(g["factor_ids"]) or "-", _short(g["text"], 400), clean(g["resolver"] or "-")]
            for g in model["gaps"]]
    if rows:
        B.append(("table", "Gaps", ["Gap ID", "Kind", "Factors", "What is missing", "How to close it"], rows,
                  [0.08, 0.12, 0.25, 0.3, 0.25]))
    else:
        B.append(("p", "No gap was recorded."))
    B.append(("h2", "About this audit", "about"))
    B.append(("p", f"Target: {target} (input: {man['inputs'].get('mode')}). Run ID: {man['run_id']}."))
    B.append(("p", f"Started {man['started_at']}. Finished "
                   f"{man['finished_at'] or 'not recorded (the run did not finish)'}. Report made {man['generated_at']}."))
    B.append(("p", f"Method: {em.TOOL_NAME} {man['tool_version']}, catalogue {man['catalogue']['id']} "
                   f"v{man['catalogue']['version']}. Run state: {man['run_state']}"
                   + (f" ({man['run_state_reason']})" if man.get("run_state_reason") else "") + "."))
    B.append(("p", f"Observations recorded: {summ['observations']}. Audit defects: {summ['audit_defects']}."))
    B.append(("note", man.get("untrusted_data_notice", "") or summ["no_ranking_promise"]))
    B.append(("note", f"Report model {model['schema']} {model['schema_version']}, run {man['run_id']}."))
    B.append(("note", brand_line(model)))
    return [tuple(clean(x) if isinstance(x, str) else x for x in b) for b in B]


def _site_by_status(model):
    """Counts by status for the website audit (website factors and field checks)."""
    counts = {s: 0 for s in em.RUN_STATUSES}
    for f in model["findings"]:
        if f["status"] in counts:
            counts[f["status"]] += 1
    return counts


def _cited_line(model):
    """The cited counts from coverage_check.py verify, near the top (report-template.md, sections 1 and 8)."""
    cc = model["coverage"].get("coverage_check") or {}
    if "factors_cited" not in cc:
        return ("Cited evidence: not counted, because coverage_check.py verify was not run for this report. "
                "Results from the scanner alone are auto-checked, not cited.")
    total = cc.get("factors_total") or model["coverage"]["website"]["total"]
    return (f"Cited evidence: {cc['factors_cited']} of {total} website factors cite a dated source "
            f"({cc.get('factors_cited_official', 0)} an official page, {cc.get('factors_cited_observed', 0)} "
            f"observed on the site or elsewhere); {cc.get('factors_auto_checked', 0)} were auto-checked by the "
            f"scanner; {cc.get('factors_labelled', 0)} have a recorded result. Cited means the source is named "
            "in the required form, not that it was checked against the finding.")


STATUS_PLAIN = {"PASS": "fine", "WARN": "should be improved", "FAIL": "a clear problem", "INFO": "for information",
                "NOT-APPLICABLE": "does not apply", "NOT-VERIFIABLE": "could not be checked"}


def _plain_time(iso):
    """'2026-12-11T09:30:00+01:00' -> '11 December 2026, 09:30 (UTC+01:00)'; anything else is returned as given."""
    try:
        d = datetime.datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return str(iso)
    off = d.strftime("%z")
    off = f"UTC{off[:3]}:{off[3:]}" if off else "time zone not recorded"
    return f"{d.day} {d.strftime('%B %Y, %H:%M')} ({off})"


def _headline(model):
    s, man = model["summary"], model["manifest"]
    by = _site_by_status(model)
    if man["run_state"] == "blocked":
        return ("The site could not be audited in this run: access was refused or failed. No finding about the site "
                "is made. " + (man.get("run_state_reason") or ""))
    text = (f"{s['website_assessed']} of {s['website_total']} website factors have a status from this run "
            f"({s['website_unassessed']} unassessed). {by['FAIL']} FAIL, {by['WARN']} WARN, {by['PASS']} PASS, "
            f"{by['NOT-VERIFIABLE']} not verifiable.")
    if man["run_state"] == "partial":
        text += " The run did not finish, so these numbers are partial."
    return text


def _beginner(model):
    """Five to seven short sentences for a reader with no technical background: no status codes, no jargon."""
    man, acts = model["manifest"], model["actions"]
    by = _site_by_status(model)
    items = []
    if man["run_state"] == "blocked":
        items.append("The website could not be read in this run: it refused the request or could not be reached. "
                     "Nothing is known yet about the site itself. This is not a fault found on the site.")
    elif by["FAIL"] or by["WARN"]:
        bad = "no serious problem" if not by["FAIL"] else f"{by['FAIL']} serious problem(s)"
        items.append(f"We found {bad} and {by['WARN']} thing(s) that should be improved.")
    else:
        items.append("We found no clear problem in the checks that ran.")
    if man["run_state"] == "partial":
        items.append("The check stopped before the end. Run it again before making big changes to the site.")
    if acts:
        a = acts[0]
        items.append(f"Most important job: {a.get('plain') or a['action']}. Who should do it: {a['owner_role']}.")
        if len(acts) > 1:
            items.append(f"After that, {len(acts) - 1} more job(s) are listed in the next section, "
                         "most important first.")
    web = model["coverage"]["website"]
    unknown = web["unassessed"] + web["not_verifiable"]
    items.append(f"How much was checked: {web['total'] - unknown} of {web['total']} points got a clear answer. "
                 f"The other {unknown} could not be checked this time (some need your own Google or Bing account "
                 "data or a real-browser test), so they are not known to be fine.")
    items.append("These results describe the website today. They do not promise a higher place in Google or "
                 "in AI answers.")
    items.append("Technical details for a web developer are at the end of this report, under \"For experts\".")
    return items


# ---------------------------------------------------------------- HTML
CSS = """
:root{--ink:#1b1f24;--muted:#555d66;--line:#c9ced4;--head:#eef1f4;--fail:#a4161a;--warn:#8a5a00;--pass:#1d6b3a}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Arial,sans-serif;color:var(--ink);background:#fff}
main{max-width:1100px;margin:0 auto;padding:24px}h1{font-size:28px;margin:0 0 8px}h2{font-size:21px;margin:32px 0 8px;border-bottom:2px solid var(--line);padding-bottom:4px}
h3{font-size:17px;margin:20px 0 6px}p{margin:6px 0}.note{color:var(--muted);border-left:4px solid var(--line);padding:4px 10px}
nav ul{list-style:none;padding:0;display:flex;flex-wrap:wrap;gap:12px}a{color:#0b4f8a}a:focus{outline:3px solid #0b4f8a;outline-offset:2px}
.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:8px 0 16px;font-size:13px}
caption{text-align:left;font-weight:600;padding:4px 0}th,td{border:1px solid var(--line);padding:5px 7px;vertical-align:top;text-align:left;overflow-wrap:anywhere}
th{background:var(--head)}tr:target{outline:3px solid #0b4f8a}
.st-FAIL{color:var(--fail);font-weight:700}.st-WARN{color:var(--warn);font-weight:700}.st-PASS{color:var(--pass);font-weight:700}
footer.brand{max-width:1100px;margin:24px auto 0;padding:12px 24px 24px;border-top:2px solid var(--line);color:var(--muted);font-size:13px}
@media print{nav{display:none}main{max-width:none;padding:0}h2{break-after:avoid}tr{break-inside:avoid}a{color:inherit;text-decoration:none}}
"""
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'"
_ID_TOKEN = re.compile(r"\b(FD-(?:F\d{3}(?:\.\d{2})?|Y\d{3})-[0-9a-f]{6}|O-[0-9a-f]{12}|G-\d{3})\b")


def _html_cell(text, known):
    """Escape first; then turn known model IDs into internal links (#id). Nothing else becomes markup."""
    esc = html.escape(text, quote=True)
    out = _ID_TOKEN.sub(lambda m: f'<a href="#{m.group(1)}">{m.group(1)}</a>' if m.group(1) in known else m.group(1), esc)
    if text in em.RUN_STATUSES:
        out = f'<span class="st-{text}">{out}</span>'
    return out


def render_html(model):
    blocks = outline(model)
    known = {f["finding_id"] for f in model["findings"]} | {o["obs_id"] for o in model["observations"]} \
        | {g["gap_id"] for g in model["gaps"]}
    e = lambda s: html.escape(s, quote=True)   # noqa: E731
    title = f"{REPORT_TITLE} - run {model['manifest']['run_id']}"
    out = ["<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
           f'<meta http-equiv="Content-Security-Policy" content="{html.escape(CSP, quote=False)}">',
           '<meta name="referrer" content="no-referrer">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f"<title>{e(title)}</title>", f"<style>{CSS}</style>", "</head>", "<body>", "<main>"]
    nav = [(b[2], b[1]) for b in blocks if b[0] == "h2"]
    for b in blocks:
        kind = b[0]
        if kind == "title":
            out.append(f"<h1>{e(b[1])}</h1>")
            out.append('<nav aria-label="Report sections"><ul>'
                       + "".join(f'<li><a href="#{e(a)}">{e(t)}</a></li>' for a, t in nav) + "</ul></nav>")
        elif kind == "h2":
            out.append(f'<h2 id="{e(b[2])}">{e(b[1])}</h2>')
        elif kind == "h3":
            out.append(f"<h3>{e(b[1])}</h3>")
        elif kind == "p":
            out.append(f"<p>{_html_cell(b[1], known)}</p>")
        elif kind == "note":
            out.append(f'<p class="note">{e(b[1])}</p>')
        elif kind == "list":
            out.append("<ol>" + "".join(f"<li>{_html_cell(clean(x), known)}</li>" for x in b[1]) + "</ol>")
        elif kind == "table":
            _, caption, headers, rows, _w = b
            out.append(f'<div class="tablewrap"><table><caption>{e(caption)}</caption><thead><tr>'
                       + "".join(f'<th scope="col">{e(h)}</th>' for h in headers) + "</tr></thead><tbody>")
            for r in rows:
                cells = [clean(c) for c in r]
                rid = cells[0] if cells and cells[0] in known and caption in ("Findings", "Observations", "Gaps") else None
                attr = f' id="{e(rid)}"' if rid else ""
                out.append(f"<tr{attr}>" + "".join(
                    f"<td>{e(c) if (n == 0 and rid) else _html_cell(c, known)}</td>" for n, c in enumerate(cells)) + "</tr>")
            out.append("</tbody></table></div>")
    out.append("</main>")
    out.append('<footer class="brand"><p>Made with <strong>' + e(CREDIT[:-1]) + "</strong> v"
               + e(model["manifest"]["tool_version"]) + " &middot; "
               + " &middot; ".join(f'<a href="{e(u)}" rel="noopener noreferrer">{e(u.split("//", 1)[1])}</a>'
                                   for u in BRAND_LINKS) + "</p></footer>")
    out += ["</body>", "</html>", ""]
    return "\n".join(out).encode("utf-8")


# ---------------------------------------------------------------- PDF (hand-written, text objects, Helvetica)
# Helvetica advance widths (thousandths of an em) for character codes 32 to 126 (WinAnsiEncoding), from the standard font metrics.
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
         556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278,
         500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469,
         556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
         278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
_PUNCT = {"\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u2013": "-",
          "\u2014": "-", "\u2026": "...", "\u2022": "*", "\u00a0": " ", "\u2212": "-", "\u20b9": "Rs", "\u2192": "->"}
PAGE_W, PAGE_H, MARGIN = 595.0, 842.0, 42.0
BODY = PAGE_W - 2 * MARGIN


def pdf_latin1(text):
    """Text reduced to Latin-1 for the standard fonts: common punctuation mapped to ASCII, anything else outside
    Latin-1 replaced by '?', control characters removed."""
    out = []
    for ch in clean(text):
        ch = _PUNCT.get(ch, ch)
        for c in ch:
            o = ord(c)
            if c in "\t\n":
                out.append(" ")
            elif o < 32 or 127 <= o < 160:
                continue
            elif o > 255:
                out.append("?")
            else:
                out.append(c)
    return "".join(out)


def pdf_escape(text):
    """A PDF literal string body: backslash and both parentheses escaped, Latin-1 bytes."""
    return pdf_latin1(text).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").encode("latin-1")


def text_width(text, size, bold=False):
    w = 0
    for c in text:
        o = ord(c)
        w += _HELV[o - 32] if 32 <= o <= 126 else 600
    return w * size / 1000.0 * (1.06 if bold else 1.0)


def wrap(text, size, width, bold=False):
    """Greedy word wrap on the Latin-1 text; a word longer than the width is cut into pieces."""
    lines = []
    for para in [pdf_latin1(text)]:                   # line breaks were turned into spaces
        cur = ""
        for word in para.split(" "):
            if not word:
                continue
            while text_width(word, size, bold) > width:
                cut = len(word)
                while cut > 1 and text_width(word[:cut], size, bold) > width:
                    cut -= 1
                if cur:
                    lines.append(cur)
                    cur = ""
                lines.append(word[:cut])
                word = word[cut:]
            trial = (cur + " " + word) if cur else word
            if text_width(trial, size, bold) <= width:
                cur = trial
            else:
                lines.append(cur)
                cur = word
        lines.append(cur)
    return lines or [""]


class _PdfLayout:
    def __init__(self):
        self.pages, self.ops, self.y = [], None, 0.0
        self.new_page()

    def new_page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = PAGE_H - MARGIN

    def ensure(self, h):
        if self.y - h < MARGIN + 18:
            self.new_page()

    def text(self, x, y, s, size, bold=False):
        self.ops.append(b"BT /" + (b"F2" if bold else b"F1") + b" %.1f Tf %.2f %.2f Td (" % (size, x, y)
                        + pdf_escape(s) + b") Tj ET")

    def lines(self, text, size, bold=False, indent=0.0, gap=4.0, lead=None):
        lead = lead or size * 1.3
        for line in wrap(text, size, BODY - indent, bold):
            self.ensure(lead)
            self.y -= lead
            self.text(MARGIN + indent, self.y + 2, line, size, bold)
        self.y -= gap

    def table(self, headers, rows, widths, size=7.2):
        lead, pad = size * 1.25, 3.0
        cols = [w * BODY for w in widths]

        def cell_lines(cells, bold):
            out = []
            for c, w in zip(cells, cols):
                ls = wrap(c, size, w - 2 * pad, bold)
                if len(ls) > 40:
                    ls = ls[:39] + ["..."]
                out.append(ls)
            return out

        def draw(cells, bold, fill):
            ls = cell_lines(cells, bold)
            h = max(len(x) for x in ls) * lead + 2 * pad
            top = self.y
            if fill:
                self.ops.append(b"0.92 g %.2f %.2f %.2f %.2f re f 0 g" % (MARGIN, top - h, BODY, h))
            x = MARGIN
            for col_lines, w in zip(ls, cols):
                yy = top - pad
                for line in col_lines:
                    yy -= lead
                    self.text(x + pad, yy + 2, line, size, bold)
                self.ops.append(b"0.6 G 0.4 w %.2f %.2f %.2f %.2f re S 0 G" % (x, top - h, w, h))
                x += w
            self.y = top - h

        head_h = max(len(x) for x in cell_lines(headers, True)) * lead + 2 * pad
        self.ensure(head_h + lead * 2 + 2 * pad)
        draw(headers, True, True)
        for r in rows:
            h = max(len(x) for x in cell_lines(r, False)) * lead + 2 * pad
            if self.y - h < MARGIN + 18:
                self.new_page()
                draw(headers, True, True)        # the header row repeats on each new page
            draw(r, False, False)
        self.y -= 8


def _not_latin1(obj):
    """True if some text would lose characters in the PDF (outside Latin-1 after the punctuation mapping)."""
    if isinstance(obj, str):
        return any(ord(c) > 255 for ch in obj for c in _PUNCT.get(ch, ch))
    if isinstance(obj, (list, tuple)):
        return any(_not_latin1(x) for x in obj)
    return False


PDF_LOSS_NOTE = ("Some characters in this report (for example non-Latin scripts) cannot be shown with the PDF's "
                 "standard fonts and appear as '?'. Use the HTML, DOCX or Markdown report for the full text.")


def render_pdf(model):
    L = _PdfLayout()
    blocks = list(outline(model))
    if _not_latin1(blocks):   # never lose text silently: say so on the first page
        blocks.insert(1, ("note", PDF_LOSS_NOTE))
    for b in blocks:
        kind = b[0]
        if kind == "title":
            L.lines(b[1], 18, bold=True, gap=8)
        elif kind == "h2":
            L.ensure(60)
            L.y -= 6
            L.lines(b[1], 13, bold=True, gap=4)
        elif kind == "h3":
            L.ensure(40)
            L.lines(b[1], 10.5, bold=True, gap=3)
        elif kind == "p":
            L.lines(b[1], 9)
        elif kind == "note":
            L.lines(b[1], 8.5, indent=8)
        elif kind == "list":
            for n, item in enumerate(b[1], 1):
                L.lines(f"{n}. {item}", 9, indent=6)
        elif kind == "table":
            _, caption, headers, rows, widths = b
            L.ensure(30)
            L.lines(caption, 8.5, bold=True, gap=2)
            L.table(headers, rows, widths)
    run_id = model["manifest"]["run_id"]
    n_pages = len(L.pages)
    brand = f"Made with {CREDIT[:-1]} v{model['manifest']['tool_version']}  |  "
    links, x = [], MARGIN + text_width(brand, 7.5)
    for u in BRAND_LINKS:
        label = u.split("//", 1)[1]
        links.append((x, text_width(label, 7.5), u))
        x += text_width(label + "  |  ", 7.5)
    brand += "  |  ".join(u.split("//", 1)[1] for u in BRAND_LINKS)
    y_brand = MARGIN - 12
    for i, ops in enumerate(L.pages, 1):
        ops.append(b"BT /F1 7.5 Tf %.2f %.2f Td (" % (MARGIN, y_brand) + pdf_escape(brand) + b") Tj ET")
        ops.append(b"BT /F1 7.5 Tf %.2f %.2f Td (" % (MARGIN, y_brand - 10)
                   + pdf_escape(f"Run {run_id}   Page {i} of {n_pages}") + b") Tj ET")

    objs = {}
    objs[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    objs[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
    objs[5] = (b"<< /Title (" + pdf_escape(f"{REPORT_TITLE} - run {run_id}") + b") /Producer ("
               + pdf_escape(f"{em.TOOL_NAME} report_render.py") + b") >>")
    kids, nxt, annot_ids = [], 6, []
    for lx, lw, u in links:   # clickable footer links, shared by every page
        objs[nxt] = (b"<< /Type /Annot /Subtype /Link /Border [0 0 0] /Rect [%.2f %.2f %.2f %.2f] "
                     % (lx, y_brand - 2, lx + lw, y_brand + 8) + b"/A << /S /URI /URI (" + pdf_escape(u) + b") >> >>")
        annot_ids.append(nxt)
        nxt += 1
    annots = b"/Annots [" + b" ".join(b"%d 0 R" % a for a in annot_ids) + b"] "
    for ops in L.pages:
        stream = b"\n".join(ops)
        page_id, content_id = nxt, nxt + 1
        nxt += 2
        objs[content_id] = b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"
        objs[page_id] = (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R "
                         b"/F2 4 0 R >> >> " % (int(PAGE_W), int(PAGE_H)) + annots
                         + b"/Contents %d 0 R >>" % content_id)
        kids.append(page_id)
    objs[1] = b"<< /Type /Catalog /Pages 2 0 R /Lang (en) >>"
    objs[2] = b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % k for k in kids) + b"] /Count %d >>" % len(kids)
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for n in sorted(objs):
        offsets[n] = out.tell()
        out.write(b"%d 0 obj\n" % n + objs[n] + b"\nendobj\n")
    xref = out.tell()
    size = max(objs) + 1
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % size)
    for n in range(1, size):
        out.write(b"%010d 00000 n \n" % offsets[n])
    out.write(b"trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, xref))
    return out.getvalue()


# ---------------------------------------------------------------- DOCX (zipfile + WordprocessingML)
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '<Override PartName="/word/styles.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
    '<Override PartName="/word/footer1.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
    '</Types>')
ROOT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
    'Target="word/document.xml"/></Relationships>')
DOC_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
    'Target="styles.xml"/>'
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" '
    'Target="footer1.xml"/></Relationships>')
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
FOOTER_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    + "".join(f'<Relationship Id="rLink{n}" Type="{R_NS}/hyperlink" Target="{u}" TargetMode="External"/>'
              for n, u in enumerate(BRAND_LINKS, 1)) + '</Relationships>')


def _docx_footer(model):
    """Footer on every page: the method name and version, then the two links (clickable)."""
    run = '<w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>'
    link = ('<w:hyperlink r:id="rLink{n}"><w:r><w:rPr><w:color w:val="0B4F8A"/><w:u w:val="single"/>'
            '<w:sz w:val="16"/></w:rPr><w:t>{t}</w:t></w:r></w:hyperlink>')
    parts = [run.format(_x(f"Made with {CREDIT[:-1]} v{model['manifest']['tool_version']}  |  "))]
    for n, u in enumerate(BRAND_LINKS, 1):
        if n > 1:
            parts.append(run.format("  |  "))
        parts.append(link.format(n=n, t=_x(u.split("//", 1)[1])))
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            f'<w:ftr xmlns:w="{W_NS}" xmlns:r="{R_NS}"><w:p>' + "".join(parts) + "</w:p></w:ftr>")


def _style(sid, name, size, bold=False, based="Normal", para=True, extra=""):
    b = "<w:b/>" if bold else ""
    return (f'<w:style w:type="{"paragraph" if para else "table"}" w:styleId="{sid}"><w:name w:val="{name}"/>'
            f'<w:basedOn w:val="{based}"/><w:qFormat/>{extra}<w:rPr>{b}<w:sz w:val="{size}"/></w:rPr></w:style>')


STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    f'<w:styles xmlns:w="{W_NS}">'
    '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/>'
    '<w:sz w:val="20"/><w:lang w:val="en-GB"/></w:rPr></w:rPrDefault>'
    '<w:pPrDefault><w:pPr><w:spacing w:after="100"/></w:pPr></w:pPrDefault></w:docDefaults>'
    '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>'
    + _style("Title", "Title", 40, True, extra='<w:pPr><w:spacing w:after="200"/></w:pPr>')
    + _style("Heading1", "heading 1", 30, True, extra='<w:pPr><w:keepNext/><w:spacing w:before="360" w:after="120"/>'
             '<w:outlineLvl w:val="0"/></w:pPr>')
    + _style("Heading2", "heading 2", 24, True, extra='<w:pPr><w:keepNext/><w:spacing w:before="240" w:after="80"/>'
             '<w:outlineLvl w:val="1"/></w:pPr>')
    + _style("Note", "Note", 18, extra='<w:pPr><w:ind w:left="240"/></w:pPr>')
    + _style("TableText", "Table text", 16, extra='<w:pPr><w:spacing w:after="0"/></w:pPr>')
    + '<w:style w:type="table" w:styleId="ReportTable"><w:name w:val="Report table"/><w:tblPr><w:tblBorders>'
    + "".join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="999999"/>'
              for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
    + '</w:tblBorders><w:tblCellMar><w:left w:w="70" w:type="dxa"/><w:right w:w="70" w:type="dxa"/></w:tblCellMar>'
    '</w:tblPr></w:style></w:styles>')
DOCX_BODY_TWIPS = 11906 - 2 * 1000
_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _x(text):
    return html.escape(clean(text), quote=False)


def _para(text, style=None, bold=False):
    ppr = f'<w:pPr><w:pStyle w:val="{style}"/></w:pPr>' if style else ""
    rpr = "<w:rPr><w:b/></w:rPr>" if bold else ""
    return f'<w:p>{ppr}<w:r>{rpr}<w:t xml:space="preserve">{_x(text)}</w:t></w:r></w:p>'


def _docx_table(headers, rows, widths):
    tw = [max(300, int(w * DOCX_BODY_TWIPS)) for w in widths]
    out = ['<w:tbl><w:tblPr><w:tblStyle w:val="ReportTable"/><w:tblW w:w="5000" w:type="pct"/>'
           '<w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>' + "".join(f'<w:gridCol w:w="{w}"/>' for w in tw)
           + "</w:tblGrid>"]

    def row(cells, header):
        trpr = "<w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>" if header else "<w:trPr><w:cantSplit/></w:trPr>"
        shade = '<w:shd w:val="clear" w:color="auto" w:fill="EEF1F4"/>' if header else ""
        return ("<w:tr>" + trpr + "".join(
            f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{shade}</w:tcPr>'
            f'<w:p><w:pPr><w:pStyle w:val="TableText"/></w:pPr><w:r>{"<w:rPr><w:b/></w:rPr>" if header else ""}'
            f'<w:t xml:space="preserve">{_x(c)}</w:t></w:r></w:p></w:tc>' for c, w in zip(cells, tw)) + "</w:tr>")

    out.append(row(headers, True))
    out += [row(r, False) for r in rows]
    out.append("</w:tbl>")
    return "".join(out)


def render_docx(model):
    body = []
    for b in outline(model):
        kind = b[0]
        if kind == "title":
            body.append(_para(b[1], "Title"))
        elif kind == "h2":
            body.append(_para(b[1], "Heading1"))
        elif kind == "h3":
            body.append(_para(b[1], "Heading2"))
        elif kind == "p":
            body.append(_para(b[1]))
        elif kind == "note":
            body.append(_para(b[1], "Note"))
        elif kind == "list":
            body += [_para(f"{n}. {item}") for n, item in enumerate(b[1], 1)]
        elif kind == "table":
            _, caption, headers, rows, widths = b
            body.append(_para(caption, bold=True))
            body.append(_docx_table(headers, rows, widths))
            body.append(_para(""))
    sect = ('<w:sectPr><w:footerReference w:type="default" r:id="rId2"/><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1000" w:right="1000" w:bottom="1000" '
            'w:left="1000" w:header="500" w:footer="500" w:gutter="0"/></w:sectPr>')
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
           f'<w:document xmlns:w="{W_NS}" xmlns:r="{R_NS}"><w:body>' + "".join(body) + sect + "</w:body></w:document>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", CONTENT_TYPES), ("_rels/.rels", ROOT_RELS),
                           ("word/_rels/document.xml.rels", DOC_RELS), ("word/styles.xml", STYLES),
                           ("word/document.xml", doc), ("word/footer1.xml", _docx_footer(model)),
                           ("word/_rels/footer1.xml.rels", FOOTER_RELS)):
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data.encode("utf-8"))
    return buf.getvalue()


# ---------------------------------------------------------------- Markdown
def _md_cell(text):
    return _md_text(text).replace("|", "\\|").replace("\n", " ").strip() or "-"


def _md_text(text):
    """Escape the characters that would start Markdown structure or HTML in text taken from pages."""
    t = clean(text).replace("\\", "\\\\")
    for ch in "<>[]`*_":
        t = t.replace(ch, "\\" + ch)
    return t


def render_markdown(model):
    out = []
    for b in outline(model):
        kind = b[0]
        if kind == "title":
            out.append(f"# {_md_text(b[1])}")
        elif kind == "h2":
            out.append(f"## {_md_text(b[1])}")
        elif kind == "h3":
            out.append(f"### {_md_text(b[1])}")
        elif kind == "p":
            out.append(_md_text(b[1]))
        elif kind == "note":
            out.append("> " + _md_text(b[1]))
        elif kind == "list":
            out.append("\n".join(f"{n}. {_md_text(item)}" for n, item in enumerate(b[1], 1)))
        elif kind == "table":
            _, caption, headers, rows, _w = b
            out.append(f"**{_md_text(caption)}**")
            out.append("\n".join(["| " + " | ".join(_md_cell(h) for h in headers) + " |",
                                  "|" + "---|" * len(headers)]
                                 + ["| " + " | ".join(_md_cell(c) for c in r) + " |" for r in rows]))
    out.append("---")
    out.append(f"Made with **{CREDIT[:-1]}** v{_md_text(model['manifest']['tool_version'])} | "
               + " | ".join(f"[{u.split('//', 1)[1]}]({u})" for u in BRAND_LINKS))
    return ("\n\n".join(out) + "\n").encode("utf-8")


# ---------------------------------------------------------------- JSON and CSV
def _json_escape_char(c):
    n = ord(c)
    if n <= 0xFFFF:
        return "\\u%04x" % n
    n -= 0x10000
    return "\\u%04x\\u%04x" % (0xD800 + (n >> 10), 0xDC00 + (n & 0x3FF))


def render_json(model):
    """The model itself. Invisible format characters (for example U+202E) are written as JSON escapes, so the
    data is unchanged when read back but cannot reorder the text in an editor or terminal."""
    text = em.dumps_model(model)
    if not text.isascii():
        text = "".join(_json_escape_char(c) if _hidden_format_char(c) else c for c in text)
    return text.encode("utf-8")


FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
_LEADING_BLANKS = " \t\r\n\u00a0\u3000"


def safe_cell(value):
    """A spreadsheet-safe cell: text that could start a formula gets a leading single quote. Leading spaces or
    line breaks do not hide a formula: " =1+1" and "\\n=1+1" are quoted too."""
    s = clean(value)
    if s.startswith(FORMULA_START) or s.lstrip(_LEADING_BLANKS).startswith(FORMULA_START[:4]):
        return "'" + s
    return s


FINDING_COLUMNS = ("run_id", "finding_id", "factor_id", "title", "status", "severity", "layer", "method", "source",
                   "evidence_class", "evidence_ids", "contradictions", "action_ids", "what_we_saw", "fix", "retest",
                   "exception_reason")


def _csv_bytes(header, rows):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(header)
    for r in rows:
        w.writerow([safe_cell(c) for c in r])
    return ("﻿" + buf.getvalue()).encode("utf-8")


def render_csv(model):
    run_id = model["manifest"]["run_id"]
    acts = {}
    for a in model["actions"]:
        for fid in a["finding_ids"]:
            acts.setdefault(fid, []).append(a["action_id"])
    rows = [[run_id, f["finding_id"], f["factor_id"], f["title"], f["status"], f["severity"] or "", f["layer"],
             f["method"], f["source"], f["evidence_class"], " ".join(f["evidence_ids"]), " ".join(f["contradictions"]),
             " ".join(acts.get(f["finding_id"], [])), f["what_we_saw"], f["fix"], f["retest"],
             f.get("exception_reason") or ""] for f in model["findings"]]
    return _csv_bytes(FINDING_COLUMNS, rows)


def render_coverage_csv(model):
    cov = model["coverage"]
    rows = [[model["manifest"]["run_id"], k, cov[k]["total"], cov[k]["assessed"], cov[k]["unassessed"],
             cov[k]["not_verifiable"], cov[k]["auto_checked"]] for k in em.CATALOGUE_KEYS]
    return _csv_bytes(("run_id", "catalogue", "total", "assessed", "unassessed", "not_verifiable", "auto_checked"), rows)


RENDERERS = {"html": render_html, "pdf": render_pdf, "docx": render_docx, "md": render_markdown,
             "json": render_json, "csv": render_csv}


def render_all(model, out_dir, formats=FORMATS, overwrite=True):
    """Validate the model once, then write each requested format atomically. Returns the file names written."""
    em.validate_model(model, em.load_catalogue())
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for fmt in formats:
        data = RENDERERS[fmt](model)
        em.write_bytes_atomic(os.path.join(out_dir, FILE_NAMES[fmt]), data, overwrite)
        written.append(FILE_NAMES[fmt])
        if fmt == "csv":
            em.write_bytes_atomic(os.path.join(out_dir, "coverage.csv"), render_coverage_csv(model), overwrite)
            written.append("coverage.csv")
    return written


def parse_formats(text):
    fmts = [f.strip().lower() for f in (text or "").split(",") if f.strip()]
    bad = [f for f in fmts if f not in FORMATS]
    if bad or not fmts:
        raise em.ModelError([f"unknown format(s): {', '.join(bad) or '(none)'}; choose from {', '.join(FORMATS)}"])
    return list(dict.fromkeys(fmts))


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser(description="Render one report model to HTML, PDF, DOCX, Markdown, JSON and CSV (offline).")
    ap.add_argument("--input", required=True, help="scan.json, findings.json or a report model")
    ap.add_argument("--out-dir", required=True, help="folder for the reports (created when missing)")
    ap.add_argument("--formats", default=",".join(FORMATS), help="comma-separated: " + ",".join(FORMATS))
    ap.add_argument("--coverage", help="coverage.json from coverage_check.py verify")
    ap.add_argument("--findings", help="findings.json (model findings)")
    ap.add_argument("--overwrite", action="store_true", help="replace report files that already exist in --out-dir")
    a = ap.parse_args(argv)
    try:
        fmts = parse_formats(a.formats)
        names = [FILE_NAMES[f] for f in fmts] + (["coverage.csv"] if "csv" in fmts else [])
        if os.path.islink(a.out_dir):
            raise em.ModelError([f"{a.out_dir} is a link; give a normal folder"])
        why = [w for w in (em.output_problem(os.path.join(a.out_dir, n), a.overwrite) for n in names) if w]
        if why:
            raise em.ModelError(why)
        model = em.model_from_files(a.input, coverage=a.coverage, findings=a.findings)
        try:
            written = render_all(model, a.out_dir, fmts, a.overwrite)
        except FileExistsError as e:
            raise em.ModelError([f"{e} already exists; choose a new folder, or add --overwrite to replace it"])
    except em.ModelError as e:
        print("Stopped: input rejected.", file=sys.stderr)
        for line in e.problems:
            print(" - " + line, file=sys.stderr)
        return 2
    except (TypeError, AttributeError, KeyError) as e:   # a value of the wrong type that the checks did not name
        print(f"Stopped: input rejected (a value has the wrong type: {type(e).__name__}).", file=sys.stderr)
        return 2
    print(json.dumps({"run_id": model["manifest"]["run_id"], "written": written,
                      "findings": model["summary"]["findings"], "actions": model["summary"]["actions"],
                      "run_state": model["manifest"]["run_state"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
