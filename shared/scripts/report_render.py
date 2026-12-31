#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""Render one report model (evidence_model.py) to HTML, PDF, DOCX, Markdown, JSON and CSV.

  python report_render.py --input scan.json --out-dir DIR [--formats html,pdf,docx,md,json,csv,book]
                          [--coverage coverage.json] [--findings findings.json] [--proof DIR]
  python report_render.py --add-picture FILE --proof DIR --page URL --taken-at TIME [--checks F194] [--caption TEXT]

--input may be a scan.json, a findings.json or a report model made earlier. Every format is made
from the same model and the same outline, so the run ID, finding IDs, counts and actions agree across formats.

Files written in DIR (each one atomically: temporary file in DIR, then os.replace):
  report.html   one offline file: inline CSS, no scripts, no remote fonts or images (a Content Security Policy
                blocks any network request); the only outside links are the two branding links (footer and
                closing card); the QR code is drawn inline
  report.pdf    real text objects (selectable, searchable), standard Helvetica, page numbers, page breaks;
                characters outside Latin-1 are replaced safely
  report.docx   a minimal WordprocessingML package with real headings, tables and the QR code as a small PNG
  report.md     plain Markdown (UTF-8): headings, numbered lists, notes as quotes and tables as pipe tables;
                page text is escaped so it cannot start Markdown structure, links or HTML; the branding line
                at the end holds the two branding links
  report.json   the model itself (invisible format characters such as U+202E are written as JSON escapes)
  findings.csv  one row per finding; coverage.csv  one row per catalogue. Cells that start with = + - @ (or a
                tab or carriage return), also after leading spaces or line breaks, get a leading ' so a
                spreadsheet treats them as text, never a formula.
  book.html, book.pdf   only when --formats names "book": one page for each answered check, with the dated pictures of
                the --proof folder. The PDF is printed by an installed Chrome, Chromium or Edge, with the network
                switched off; without one, only book.html is written.

Invisible format characters (Unicode category Cf, for example the bidi override U+202E) are removed from the
text of every format except JSON, so page text cannot reorder or hide what the reader sees. The zero-width
joiner and non-joiner (U+200D, U+200C) are kept because Indic scripts and emoji need them.

Text from audited pages is untrusted data: it is escaped in every format and never followed. The report never
promises rankings. Exit codes: 0 fine, 2 input rejected. Python 3.8+ standard library only.
"""
import argparse
import base64
import csv
import datetime
import html
import io
import json
import os
import re
import sys
import struct
import unicodedata
import urllib.parse
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evidence_model as em   # noqa: E402

FORMATS = ("html", "pdf", "docx", "md", "json", "csv")
FILE_NAMES = {"html": "report.html", "pdf": "report.pdf", "docx": "report.docx", "md": "report.md",
              "json": "report.json", "csv": "findings.csv"}
BOOK = "book"   # the check book: made only when it is asked for by name
REPORT_TITLE = "Organic Visibility Audit"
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
    return ", ".join(ids[:limit]) + f" and {len(ids) - limit} more (the JSON file, made on request, lists all)"


SCOPE_NOTE = ("This report records what was observed at the time shown. It is a good-faith technical opinion on search visibility, not a security test, a legal opinion or a certificate. Websites change; check a finding again before you act on it or share it.")


def _short(value, limit=300):
    s = value if isinstance(value, str) else em._short_json(value, limit)
    s = clean(s)
    return s if len(s) <= limit else s[:limit - 3] + "..."


# ---------------------------------------------------------------- QR code
# The QR code on the closing card holds REPO_URL (QR version 8, error correction level H, byte mode, mask chosen
# by the standard rules), stored as 49 rows of 49 modules in hex, so no QR library is needed. tests check its
# size, its three finder patterns and that QR_TEXT equals REPO_URL.
QR_TEXT = REPO_URL
QR_ROWS = (
    "1fda8e263117f", "10565f7fe7f41", "175422e09635d", "174b7d2a43a5d", "1746e2fc3385d", "105ee1c564441",
    "1fd555555557f", "0016ecc590600", "075ae7fc1bbe7", "029e2546500c8", "165e84693c437", "16aabb4ef23b3",
    "0a6221102376c", "1884969240afc", "1ed5c73ccdf3b", "070174f710791", "1bc6a206433ec", "158afc8bf38fc",
    "1571520a6f5b9", "14b5c71b70f70", "1cff88b269f65", "02159945620c4", "11f4c27e3d5ff", "0f1b91c588f10",
    "1b52ec553f95d", "031227c453918", "15f0707d3fdf3", "139fa223d0da8", "1bfe7f472f69d", "1cb7bb6762bea",
    "18ee58464f66f", "06059e0a8cd33", "14df245703b5e", "1a0579ba8092c", "0ccb546ec56e7", "18b2dc1a52512",
    "07d0c6c26bb1d", "15ba3d21d31e8", "08c88bd6065e3", "0e1a9612d2898", "1c4b4d7cc3bfd", "001616444b910",
    "1fc9c45569d5b", "1041b9c5fcf13", "175a277e6bff7", "175f6464e3b9b", "175d06c854467", "104ec6db5a071",
    "1fcb93e5a343f",
)


def qr_matrix():
    """The QR code as rows of 0 and 1 (1 = dark module)."""
    return [[(int(r, 16) >> (48 - c)) & 1 for c in range(49)] for r in QR_ROWS]
# ---------------------------------------------------------------- the reader's part: plain words first
# Every report opens with the same reader's part in every format: an honest count of what was checked (no score or
# grade), the top three jobs, the 17 areas, and one checklist. The technical details follow under "For your web
# developer". All numbers come from the model; nothing is estimated. Plain words come from parameters.csv
# (plain_check, plain_fix, who) and, when the auditor wrote them, from findings.json (plain_why, done_when, effort, job).
AREAS = (("C05", "Can Google find your pages?"), ("C06", "Are the right pages in search?"),
         ("C03", "Titles and snippets"), ("C07", "Links and redirects"), ("C08", "Speed and loading"),
         ("C02", "Easy to move around"), ("C04", "Helpful, trustworthy content"), ("C01", "Matches what people search"),
         ("C15", "Checks for AI answers"), ("C09", "Extra search features"), ("C12", "Images and video"),
         ("C13", "Local and other languages"), ("C11", "Reputation and outside links"),
         ("C16", "Spam and policy safety"), ("C10", "Pages made in bulk"), ("C14", "Shops, news, special search"),
         ("C17", "Measuring and testing"))
STATE_LABEL = {"bad": "Problem found", "work": "Needs work", "pass": "Nothing flagged", "open": "Not checked yet"}
STATE_ORDER = ("bad", "work", "pass", "open")
# Why a check is still open, by the method it needs, and how the reader can close it.
OPEN_REASON = {
    "OWNER-DATA": ("your own Google Search Console or Bing account data", "Export your Search Console data and share it"),
    "LIVE-SEARCH": ("live searches, some by hand", "Search for your site and note what shows"),
    "MODEL-REVIEW": ("a reading of your pages, or facts only you know", "Run the page review, or share the facts"),
    "RENDER": ("a test in a real browser", "Open the pages in a browser and note what shows"),
    "FIELD-DATA": ("real-visitor speed data", "Share a Search Console Core Web Vitals or PageSpeed Insights real-user report"),
    "SCRIPT-HTML": ("the automatic scan", "Run the scan again"),
    "SCRIPT-HTTP": ("the automatic scan, with network access", "Run the scan again with network access"),
    "SCRIPT-CRAWL": ("the automatic scan of several pages", "Run the scan again with a page crawl"),
    "REFERENCE": ("a background check", "Run the audit again"),
}
# The same for checks that were tried, but could not be answered (NOT-VERIFIABLE).
TRIED_REASON = {
    "OWNER-DATA": ("data that only you have, such as Search Console, Bing or server records",
                   "Share an export or a screenshot of the report that is named"),
    "LIVE-SEARCH": ("search results that this audit could not see", "Search by hand and note what shows"),
    "MODEL-REVIEW": ("facts that the public pages do not show", "Share the facts"),
    "RENDER": ("a browser test that was not possible here", "Open the pages in a browser and note what shows"),
    "FIELD-DATA": ("speed data from real visitors, which is not public for this site", "Share a Search Console Core Web Vitals or PageSpeed Insights real-user report"),
    "SCRIPT-HTML": ("an answer of the live server that this audit could not see", "Run the scan again on a computer that can reach the website"),
    "SCRIPT-HTTP": ("an answer of the live server that this audit could not see", "Run the scan again on a computer that can reach the website"),
    "OWNER-KEY": ("records or keys that only you have", "Share the record that is named"),   # F104 and F105 (IndexNow)
    "SCRIPT-CRAWL": ("pages that this audit did not read", "Run the scan again with a larger page crawl"),
}
OWNER_KEYS = ("F104", "F105")


def _tried_method(fid, method):
    return "OWNER-KEY" if fid in OWNER_KEYS else method


METHODS_USED = (("MODEL-REVIEW", "page review"), ("RENDER", "browser test"),
                ("LIVE-SEARCH", "live search"), ("FIELD-DATA", "real-visitor data"), ("OWNER-DATA", "account data"))
REAL_RESULTS = ("PASS", "WARN", "FAIL", "INFO")   # results that show a method was really used
WHO_FROM_ROLE = {"Developer or hosting administrator": "Web developer", "Developer or content editor": "Web developer",
                 "Content editor": "Writer", "Site owner": "Owner"}
PASSED_FIRST = ("F138", "F116", "F107", "F041", "F049", "F038", "F157", "F145")
MAX_PASSED_SHOWN = 5
TOP_JOBS = 3
DONE_DEFAULT = "A new audit shows this check as passed."
DETAILS = ("short", "full")
SHORT_NOTE = "This is the short report. A separate full report lists every check with its evidence."
FULL_NOTE = "This is the full report: every check with its evidence. The short report has only what most readers need."
RETEST_ONCE = "After a fix, run the audit again: the same check should then read PASS."
SCOPE_CHIP = "SEO · AEO · GEO · Local · Image · Video"
SNAPSHOT_CHIP = "A snapshot of today, not a ranking promise"
NO_SCORE = "No score or grade. Real counts only."
BLOCKED_NEXT = ("There is no job list yet, because the page could not be read. Ask the site owner to allow the scan, or save "
                "the page in a browser and audit the saved file. Do not try to get around the block.")
BLOCKED_NONE = "Not known yet: the page could not be read, so its checks did not run."
NOTHING_FLAGGED_NOTE = ("\"Nothing flagged\" means no problem in the checks that ran; the open checks are still "
                        "unknown.")
CLOSING_TITLE = "Made with Organic Visibility Audit Skill by Rudrabha Mukherjee"
CLOSING_TEXT = "A free, open-source project. Scan the code, or open:"
# The page text a reader sees never carries factor IDs or status codes: they are for the web developer's part.
_ID_GROUP = re.compile(r"\s*\([^()]*\bF\d{3}(?:\.\d{2})?\b[^()]*\)")
_ID_BARE = re.compile(r"\bF\d{3}(?:\.\d{2})?\b")
# codes and file names of this tool: a blind-spot code in brackets, scan.json, proof/picture-002.jpg
_BLIND_SPOT = re.compile(r"\s*\((?:see )?(?:blind[- ]spots? )?B[0-9]{2}(?:\s*(?:[/,]|and)\s*B[0-9]{2})*\)")
_FILE_NAME = re.compile(r"\b(?:file:)?(?:\S*/)?(?:picture-[0-9]{3}\.(?:jpe?g|png)|scan\.json)\b")
_AUDIT_FILE = re.compile(r"\bfile:(?:[^\s/]*/)*([^\s/]*[^\s/.,;:)])")
_STATUS_WORD = re.compile(r"\b(NOT-VERIFIABLE|NOT-APPLICABLE|PASS|WARN|FAIL)\b")
_STATUS_PLAIN_WORD = {"NOT-VERIFIABLE": "not checkable", "NOT-APPLICABLE": "does not apply", "PASS": "passed",
                      "WARN": "needs work", "FAIL": "problem"}
_SOURCES = {}


def _plain_text(text):
    """Text for the reader's part: factor IDs and status codes taken out, spaces tidied."""
    s = _ID_GROUP.sub("", clean(text))
    s = _ID_BARE.sub("", s)
    s = _BLIND_SPOT.sub("", s)
    s = _FILE_NAME.sub(lambda m: "the pictures" if "picture" in m.group(0) else "the scan results", s)
    s = _AUDIT_FILE.sub(r"the audit file \1", s)
    s = _STATUS_WORD.sub(lambda m: _STATUS_PLAIN_WORD[m.group(1)], s)
    return re.sub(r"\s+([,.;:])", r"\1", " ".join(s.split()))


def _n(count, one, many):
    return f"{count} {one if count == 1 else many}"


def _guidance(fid, cat):
    """The name of the first official or standard source listed for a factor (sources.csv). Names only: the HTML
    report links to nothing outside except the two branding links."""
    if not _SOURCES:
        try:
            with open(os.path.join(em._ref_dir(), "sources.csv"), encoding="utf-8") as f:
                _SOURCES.update({r["ref"]: r["source"] for r in csv.DictReader(f)})
        except OSError:
            _SOURCES["-"] = ""
    row = cat["website"].get(fid) or cat["field_checks"].get(fid) or {}
    for ref in re.split(r"[^0-9]+", row.get("source_refs") or ""):
        if _SOURCES.get(ref):
            return _SOURCES[ref]
    return ""


def _plain_of(f, cat):
    return f.get("plain") or em.plain_words(f["factor_id"], cat)


MAX_WHY = 240
_SOURCE_FIRST = re.compile(r"^(?:https?://|file:)\S+,? (?:(?:read|checked|opened)(?: on)? )?[0-9]{4}-[0-9]{2}-[0-9]{2}\s*[:,.-]\s*")
_READ_PAGE = re.compile(r"(https?://[^\s<>\"')\]]+)[^0-9]{0,40}?([0-9]{4}-[0-9]{2}-[0-9]{2})")


def _measured(values, limit=260):
    """A scanner result's values as words ("pages checked: 11; issues: none"), whole items only."""
    out = ""
    for k, v in (values or {}).items():
        if isinstance(v, (dict, list)) and v:
            v = em._short_json(v, 120)
        v = {None: "not known", True: "yes", False: "no"}.get(v, v) if v is None or isinstance(v, bool) else v
        item = f"{k.replace('_', ' ')}: {'none' if v in ([], {}, '') else v}"
        if len(out) + len(item) + 2 > limit:
            if out:
                break
            item = _short(item, limit)
        out += ("; " if out else "") + item
    return clean(out)


def _saw(f, obs, limit):
    """What we saw, for the tables: the auditor's evidence, or the scanner's note with what it measured."""
    text = f["what_we_saw"] or ""
    if f["source"] == "scanner":
        o = next((obs[i] for i in f["evidence_ids"] if i in obs and obs[i]["raw_status"] == f["status"]), None)
        found = _measured(o["values"]) if o else ""
        if found:
            text = ("" if text.startswith(("{", "[")) else text + " ") + f"Measured: {found}."
    return _short(text, limit)


def _pages_read(model):
    """Every page named with a read date in the auditor's evidence: (address, date, factor IDs)."""
    pages = {}
    for o in model["observations"]:
        if o["kind"] == "model-finding":
            for url, day in _READ_PAGE.findall(str(o["values"].get("evidence") or "") + " " + str(o.get("note") or "")):
                ids = pages.setdefault((url.rstrip(".,;:"), day), [])
                if o["factor_id"] not in ids:
                    ids.append(o["factor_id"])
    return [[url, day, ", ".join(ids)] for (url, day), ids in sorted(pages.items())]


def _first_sentences(text, limit=MAX_WHY):
    """Whole sentences up to the limit; a single long sentence is cut at a word with an ellipsis."""
    if len(text) <= limit:
        return text
    out = ""
    for part in re.split(r"(?<=[.!?])\s+", text):
        if len(out) + len(part) + 1 > limit:
            break
        out = (out + " " + part).strip()
    return out or text[:limit].rsplit(" ", 1)[0] + "\u2026"


def _without_pointers(text):
    """The sentences that do not point to another check by its ID ("... is checked under F149."): without the ID,
    such a sentence would end in the middle. IDs in round brackets are taken out later and do no harm."""
    parts = re.split(r"(?<=[.!?])\s+", text)
    return " ".join(p for p in parts if not _ID_BARE.search(_ID_GROUP.sub("", p)))


def _why(f, plain):
    if plain.get("why"):
        return _first_sentences(_plain_text(plain["why"]))
    saw = _SOURCE_FIRST.sub("", (f.get("what_we_saw") or "").strip())
    if f["source"] == "scanner" and not saw.startswith(("{", "[")):
        saw = _without_pointers(saw)
    if saw and not saw.startswith(("{", "[")):
        return _first_sentences(_plain_text(saw))
    return plain.get("check") or _plain_text(f["title"])


def _methods_used(model):
    """The methods that gave at least one real result. A scanner result counts as the scan, whatever the factor's own
    method is; "could not be checked" and "does not apply" never count as use."""
    obs = {o["obs_id"]: o for o in model["observations"]}
    used = set()
    for f in model["findings"]:
        for oid in f["evidence_ids"]:
            o = obs.get(oid) or {}
            # A note about real-visitor or account data is not yet use of that data: it takes a verdict (for account
            # data, at least evidence).
            if o.get("kind") == "model-finding" and o["raw_status"] == "INFO" and (
                    f["method"] == "FIELD-DATA" or f["method"] == "OWNER-DATA" and not o["values"].get("evidence")):
                continue
            if o.get("raw_status") in REAL_RESULTS:
                used.add("browser test" if o["render_state"] == "rendered" and o["kind"] == "scanner-result" else
                         "scan" if o["kind"] == "scanner-result" else dict(METHODS_USED).get(f["method"], "page review"))
    return [label for label in ("scan",) + tuple(v for _k, v in METHODS_USED) if label in used]


_ANSWERED = re.compile(r"The site answered ([0-9]{3})")


def _hero_numbers(man, n_fix, problems, improve):
    """(big text, line under it, small line) for the first box of the report."""
    if man["run_state"] == "blocked":
        return ("Blocked" if _ANSWERED.match(man.get("run_state_reason") or "") else "Not read", "page not read",
                "no result about the site")
    return (str(n_fix), ("thing" if n_fix == 1 else "things") + " to fix",
            f"{_n(problems, 'problem', 'problems')} · {improve} to improve")


def reader(model):
    """The plain-words data for the first part of every report."""
    cat = em.load_catalogue()
    man, cov = model["manifest"], model["coverage"]
    web = cov["website"]
    by = web["by_status"]
    total = web["total"]
    open_n = web["unassessed"] + by["NOT-VERIFIABLE"]
    website = [f for f in model["findings"] if f["catalogue"] == "website"]
    open_by, tried = {}, {}
    for f in website:
        if f["status"] == "NOT-VERIFIABLE":
            m = _tried_method(f["factor_id"], f["method"])
            open_by[m] = open_by.get(m, 0) + 1
            tried[m] = tried.get(m, 0) + 1
    for method, block in (web.get("by_method") or {}).items():
        if block["unassessed"]:
            open_by[method] = open_by.get(method, 0) + block["unassessed"]
    if sum(open_by.values()) != open_n:                # an older model without by_method: one honest group
        open_by = {"": open_n} if open_n else {}
    reasons = {}
    for m, n in open_by.items():
        for count, words in ((tried.get(m, 0), TRIED_REASON), (n - tried.get(m, 0), OPEN_REASON)):
            key = words.get(m) or OPEN_REASON.get(m, ("more checks", "Run the full audit"))
            reasons[key] = reasons.get(key, 0) + count
    groups = [(n,) + key for key, n in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0])) if n]
    used = _methods_used(model)
    chips = [SCOPE_CHIP] + (["Methods used: " + ", ".join(used)] if used else [])
    if "account data" not in used and not (_reading(model) or {"chosen": ""})["chosen"].startswith("The pages with"):
        chips.append("No account data connected")
    chips.append(SNAPSHOT_CHIP)

    # ---- things to fix: severity first, then FAIL before WARN; findings with the same job text become one job
    issues = sorted([f for f in model["findings"] if f["status"] in ("FAIL", "WARN")], key=em.issue_rank)
    items = {}
    for f in issues:
        p = _plain_of(f, cat)
        key = p.get("job") or f["factor_id"].split(".")[0]
        items.setdefault(key, []).append((f, p))
    jobs = []
    for members in items.values():
        f0, p0 = members[0]
        why_src = next(((f, p) for f, p in members if p.get("why")), members[0])
        jobs.append({
            "title": p0.get("job") or p0.get("fix") or _plain_text(f0["title"]),
            "why": _why(*why_src),
            "who": next((p["who"] for _f, p in members if p.get("who")), None)
            or WHO_FROM_ROLE.get(f0["owner_role"], "Owner"),
            "effort": next((p["effort"].capitalize() for _f, p in members if p.get("effort")), None),
            "done_when": next((p["done_when"] for _f, p in members if p.get("done_when")), DONE_DEFAULT),
            "guidance": _guidance(f0["factor_id"], cat),
            "state": "bad" if any(f["status"] == "FAIL" for f, _p in members) else "work",
            "count": len(members)})

    # ---- the 17 areas, areas with problems first
    totals, seen = {}, {}
    for row in cat["website"].values():
        totals[row["category"][:3]] = totals.get(row["category"][:3], 0) + 1
    for f in website:
        seen.setdefault(cat["website"][f["factor_id"]]["category"][:3], []).append(f["status"])
    areas = []
    for n, (code, name) in enumerate(AREAS):
        st, T = seen.get(code, []), totals.get(code, 0)
        bad, work, ok, notes = st.count("FAIL"), st.count("WARN"), st.count("PASS"), st.count("INFO")
        still = T - len(st) + st.count("NOT-VERIFIABLE")
        state = "bad" if bad else "work" if work else "pass" if (ok or notes) else "open"
        state = "open" if man["run_state"] == "blocked" else state
        bits = ([_n(bad, "problem", "problems")] if bad else []) + ([f"{work} to fix"] if work else []) \
            + ([f"{ok} passed"] if ok else []) + ([_n(notes, "note", "notes")] if notes else []) \
            + [f"{still} of {T} still open"]
        areas.append({"name": name, "state": state, "line": " · ".join(bits), "_order": (STATE_ORDER.index(state), n)})
    areas.sort(key=lambda a: a.pop("_order"))

    # ---- passed examples
    passed = [f for f in website if f["status"] == "PASS"]
    first = [f for fid in PASSED_FIRST for f in passed if f["factor_id"] == fid]
    shown = (first + [f for f in passed if f not in first])[:MAX_PASSED_SHOWN]
    passed_items = [{"text": _plain_of(f, cat).get("check") or _plain_text(f["title"]),
                     "guidance": _guidance(f["factor_id"], cat)} for f in shown]

    n_fix, problems = by["WARN"] + by["FAIL"], by["FAIL"]
    target = man["inputs"].get("target") or ""
    host = re.sub(r"^https?://", "", target).split("/", 1)[0] or "Website not recorded"
    blocked = man["run_state"] == "blocked"
    if blocked:
        code = _ANSWERED.match(man.get("run_state_reason") or "")
        headline = (f"The page could not be read: the website answered {code.group(1)}, so the scan stopped. Nothing "
                    "is known about it yet." if code else
                    "The website could not be read in this run, so nothing is known about it yet.")
        sub = "It refused the request or could not be reached. This is not a fault found on the site."
    else:
        checked_n = by["PASS"] + n_fix
        notes_n = by["INFO"]
        na_n = by["NOT-APPLICABLE"]
        headline = f"{checked_n} of {total} checks gave a pass or fix result. {_n(n_fix, 'thing', 'things')} to fix."
        parts = [f"{by['PASS']} passed", f"{n_fix} need work"]
        if notes_n:
            parts.append(_n(notes_n, "info note", "info notes"))
        if na_n:
            parts.append(f"{na_n} did not apply")
        parts.append(f"{open_n} still open")
        sub = f"Of {total} website factors: " + ", ".join(parts) + "."
        if open_by.get("OWNER-DATA"):
            sub += (f" {open_by['OWNER-DATA']} of the {open_n} open checks need data that only you have, such as "
                    "Search Console, Bing or analytics reports.")
        sub += " Open checks are not known to be fine."
        if man["run_state"] == "partial":
            sub += " The run did not finish, so these numbers are partial."
    return {
        "meta": f"{host} · {_plain_time(man['generated_at'])}", "chips": chips,
        "blocked": blocked,
        "hero": {"blocked": blocked, "kpi": _hero_numbers(man, n_fix, problems, by["WARN"]), "fix": n_fix,
                 "problems": problems, "improve": by["WARN"], "open": open_n, "total": total,
                 "headline": headline, "sub": sub, "cited": _cited_line(model),
                 "segments": [("pass", "Passed", by["PASS"]), ("work", "Need work", n_fix), ("info", "Notes", by["INFO"]),
                              ("na", "Do not apply", by["NOT-APPLICABLE"]), ("open", "Still open", open_n)]},
        "jobs": jobs, "findings_to_fix": n_fix, "areas": areas, "open_groups": groups, "open": open_n,
        "owner_open": open_by.get("OWNER-DATA", 0) + open_by.get("FIELD-DATA", 0),
        "notes": by["INFO"], "passed": passed_items, "passed_total": by["PASS"],
    }


# What only the owner can see, and how to share it. The words are the same in every report and in the book.
OWNER_STEPS = ("Open Google Search Console and choose your website.",
               "Open Performance, then Pages, press Export and choose CSV.",
               "Open Pages under Indexing, and press Export.",
               "Open Links, and press Export external links.",
               "Send the files in the chat and ask for the audit to be updated. Never send a password.")


def _owner_ask(n):
    """(heading, text) of the polite request for the owner's own data; n: checks that stay open without it."""
    return (f"Your own data can answer up to {_n(n, 'more check', 'more checks')}",
            "This report is less complete without data that only you can see, such as your Google Search Console. That data "
            "shows which searches and which pages bring you visitors. Sharing it is your choice. If your AI app has a "
            "read-only Search Console tool, you can connect that instead. By hand it works like this:")


def _reading(model):
    """How the pages were chosen (scanner result F162), or None: {"line", "types", "pages", "faults"}."""
    ev = next((o["values"] for o in model["observations"] if o["factor_id"] == "F162" and isinstance(o["values"], dict)
               and isinstance(o["values"].get("page_types"), list)), None)
    if not ev:
        return None
    many = "{:,}".format
    def whole(v):
        return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0
    long_part = ev.get("long_scan") if isinstance(ev.get("long_scan"), dict) else {}
    source = long_part if isinstance(long_part.get("page_types"), list) else ev
    types = [t for t in source["page_types"] if isinstance(t, dict)]
    n = whole(ev.get("other_pages_read"))
    line = f"Pages read: the start page and {_n(many(n), 'other page', 'other pages') if n != 1 else '1 other page'}."
    listed = whole(ev.get("addresses_in_the_sitemap"))
    if listed:
        line += f" The sitemap lists {'' if ev.get('all_sitemap_files_read') else 'at least '}{many(listed)} {'address' if listed == 1 else 'addresses'}."
    if long_part:
        days = [str(long_part.get(k))[:10] for k in ("first_read_utc", "last_read_utc")]
        line += (f" A long scan read {many(whole(long_part.get('pages_read')))} pages of {many(whole(long_part.get('pages_known')))} "
                 f"known addresses, {'on ' + days[0] if days[0] == days[1] else 'from ' + days[0] + ' to ' + days[1]}.")
    elif listed > n + 1:
        line += " So this audit is a sample."
    chosen = ("The pages with the most clicks in your own search data were read first. The other pages are an estimate." if
              str(ev.get("pages_chosen_by")).startswith("the owner") else
              "The pages were chosen by an estimate: the menu, the links between the pages, and some pages of each type. "
              "Your own search data would show which pages matter most.")
    rows = []
    for t in types:
        faults = t.get("faults") if isinstance(t.get("faults"), dict) else {}
        rows.append(["/* (top level)" if t.get("addresses_like") == "/*" else clean(t.get("addresses_like") or "-"), many(whole(t.get("known"))), many(whole(t.get("read"))),
                     "; ".join(f"{whole(v)} with {k}" for k, v in faults.items()) or ("none of these faults" if t.get("read") else "not read")])
    pages = [[clean(p.get("url") or "-"), clean(p["why_chosen"])] for p in (ev.get("sample") if isinstance(ev.get("sample"), list) else [])
             if isinstance(p, dict) and isinstance(p.get("why_chosen"), str)]
    return {"line": line, "chosen": chosen, "types": rows, "pages": pages}


READ_TYPES = ["Addresses like", "Known", "Read", "Found on the pages read"]


def _reading_blocks(B, model, full):
    got = _reading(model)
    if not got:
        return
    B.append(("h3", "Which pages were read"))
    B.append(("p", got["line"] + " " + got["chosen"]))
    if got["types"]:
        B.append(("p", "The page types are read from the addresses. The table counts the pages with a fault in the title, "
                       "description, headings, images or page language."))
        B.append(("table", "Pages by type", READ_TYPES, got["types"], [0.3, 0.12, 0.12, 0.46]))
    if full and got["pages"]:
        B.append(("table", "Why each page was chosen", ["Page", "Reason"], got["pages"], [0.6, 0.4]))


def _short_details(B, model):
    """The short report: only the findings to fix, with their evidence, and the limits of the run."""
    issues = sorted([f for f in model["findings"] if f["status"] in ("FAIL", "WARN")], key=em.issue_rank)
    B.append(("h3", "What to fix, with the evidence"))
    obs = {o["obs_id"]: o for o in model["observations"]}
    if issues:
        B.append(("p", RETEST_ONCE))
        B.append(("table", "Findings to fix", ["Factor", "Status", "Severity", "What we saw", "How to fix it"],
                  [[f"{f['factor_id']} {f['title']}", f["status"], f["severity"] or "-", _saw(f, obs, 700),
                    f["fix"]] for f in issues], [0.18, 0.08, 0.11, 0.36, 0.27]))
    else:
        B.append(("p", BLOCKED_NONE if model["manifest"]["run_state"] == "blocked" else
                  "Nothing to fix from the checks that ran."))
    _reading_blocks(B, model, False)
    limits = [_short(g["text"], 300) for g in model["gaps"] if g["kind"] not in ("not-verifiable", "unassessed")]
    if limits:
        B.append(("h3", "Limits of this run"))
        B.append(("list", limits))


def _full_details(B, model):
    """The full report: every finding, observation, coverage number and gap."""
    man, cov = model["manifest"], model["coverage"]
    web = cov["website"]
    ordered = sorted(model["findings"], key=lambda f: (em.STATUS_WEIGHT.get(f["status"], 9), f["factor_id"]))
    B.append(("h2", "Every finding with its evidence", "findings"))
    B.append(("p", "Status, severity and evidence are separate. Severity is the default for the status unless the "
                   "findings file stated one. " + RETEST_ONCE))
    obs = {o["obs_id"]: o for o in model["observations"]}
    rows = [[f["finding_id"], f"{f['factor_id']} {f['title']}", f["status"], f["severity"] or "-",
             f"{f['method']} / {f['layer']}", _saw(f, obs, em.MAX_SAW),
             f["fix"] if f["status"] in ("FAIL", "WARN") else
             f"Reason: {_short(f['exception_reason'], 400)}" if f.get("exception_reason") and f["exception_reason"] not in f["what_we_saw"]
             else "-",
             ", ".join(f["evidence_ids"]) + (f" (disagree: {', '.join(f['contradictions'])})" if f["contradictions"] else "")]
            for f in ordered]
    if rows:
        B.append(("table", "Findings", ["Finding ID", "Factor", "Status", "Severity", "Method / layer", "What we saw",
                                        "Fix or reason", "Evidence IDs"],
                  rows, [0.121, 0.11, 0.134, 0.083, 0.124, 0.19, 0.115, 0.123]))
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
        B.append(("table", "Gaps", ["Gap ID", "Kind", "Factors", "What is missing", "How the auditor can close it"], rows,
                  [0.08, 0.12, 0.25, 0.3, 0.25]))
    else:
        B.append(("p", "No gap was recorded."))
    _reading_blocks(B, model, True)
    pages = _pages_read(model)
    if pages:
        B.append(("h2", "Pages read as evidence", "sources"))
        B.append(("table", "Pages read", ["Page", "Read on", "Used for"], pages, [0.5, 0.12, 0.38]))


def outline(model, detail="full"):
    """The report as a list of blocks. detail: "short" (what the reader needs, and what to fix with its evidence) or
    "full" (every check, observation and gap). The reader's part uses its own kinds ('meta', 'chips', 'hero', 'jobs',
    'areas', 'checks', 'passed', 'closing'); the rest are ('title'|'h2'|'h3'|'p'|'note', text[, anchor]),
    ('list', [text]) and ('table', caption, headers, rows, widths). HTML, PDF, DOCX and Markdown all render this
    same list."""
    if detail not in DETAILS:
        raise em.ModelError([f"unknown detail {detail!r}; choose from {', '.join(DETAILS)}"])
    full = detail == "full"
    man, cov, summ = model["manifest"], model["coverage"], model["summary"]
    R = reader(model)
    B = [("meta", R["meta"]), ("title", REPORT_TITLE),
         ("table", "Report details", ["Detail", "Value"], [list(r) for r in details(man)], [0.2, 0.8]), ("chips", R["chips"]), ("note", SCOPE_NOTE),
         ("note", FULL_NOTE if full else SHORT_NOTE)]
    B.append(("h2", "At a glance", "glance"))
    B.append(("hero", R["hero"]))
    if _reading(model) and not R["blocked"]:
        B.append(("p", _reading(model)["line"]))
    jobs = R["jobs"]
    top = jobs[:TOP_JOBS]
    B.append(("h2", "Your top job" if len(top) == 1 else f"Your top {len(top)} jobs" if top else "Your top jobs", "jobs"))
    if top:
        B.append(("jobs", top))
    else:
        B.append(("p", BLOCKED_NEXT if R["blocked"] else
                  "No job is needed from the checks that ran. The open checks are not known to be fine."))
    B.append(("h2", f"{len(AREAS)} areas", "areas"))
    B.append(("areas", R["areas"]))
    B.append(("note", NOTHING_FLAGGED_NOTE))
    B.append(("h2", "Your checklist", "checklist"))
    B.append(("h3", "Things to fix (not known yet)" if R["blocked"] and not jobs else
              f"Things to fix ({_n(R['findings_to_fix'], 'finding', 'findings')} in {_n(len(jobs), 'job', 'jobs')})"))
    if jobs:
        B.append(("checks", [dict(j, top=n < TOP_JOBS, say_done=n < TOP_JOBS or j["done_when"] != DONE_DEFAULT)
                             for n, j in enumerate(jobs)]))
    else:
        B.append(("p", BLOCKED_NONE if R["blocked"] else "Nothing to fix from the checks that ran."))
    B.append(("h3", f"Still open ({R['open']})"))
    if R["open_groups"]:
        rows = [[str(n), need, how] for n, need, how in R["open_groups"]] + [[str(R["open"]), "Total still open", ""]]
        B.append(("table", "Why they are open", ["Checks", "What they need", "How to close them"], rows, [0.12, 0.44, 0.44]))
    else:
        B.append(("p", "Every check got an answer in this run."))
    if R["owner_open"] and not R["blocked"]:
        heading, text = _owner_ask(R["owner_open"])
        B.append(("h3", heading))
        B.append(("p", text))
        B.append(("list", list(OWNER_STEPS)))
    B.append(("h3", f"Notes for you ({R['notes']})"))
    B.append(("p", "Useful background, not problems. The section for your web developer lists them all." if R["notes"] and full else
                   "Useful background, not problems. The full report lists them all." if R["notes"]
                   else "No notes in this run."))
    B.append(("h3", f"Passed in this run ({R['passed_total']})"))
    if R["passed"]:
        B.append(("passed", R["passed"]))
    more = R["passed_total"] - len(R["passed"])
    if more > 0:
        B.append(("p", f"+ {more} more passed. " + ("See \"For your web developer\" for every check and its evidence."
                                                    if full else "The full report lists every check and its evidence.")))

    # ---- for your web developer: the numbers, then what to fix (short report) or every check (full report)
    web, fc = cov["website"], cov["field_checks"]
    target = man["inputs"].get("target") or "not recorded"
    B.append(("h2", "For your web developer", "expert"))
    B.append(("p", ("Everything below is for the person who does the work: every number, every finding with its "
                    "evidence, and what the audit could not check." if full else
                    "This part is for the person who does the work: the numbers, what to fix with the evidence, and the "
                    "limits of this run.") + " Values quoted from pages are untrusted data."))
    B.append(("p", _headline(model)))
    rows = [[f"{s} ({STATUS_PLAIN[s]})", str(web["by_status"][s]), str(fc["by_status"][s])] for s in em.RUN_STATUSES]
    rows += [["No result yet", str(web["unassessed"]), str(fc["unassessed"])],
             ["Total", str(web["total"]), str(fc["total"])]]
    B.append(("table", "Results in numbers", ["Result", "Website factors", "Field checks"], rows, [0.5, 0.25, 0.25]))
    B.append(("p", f"The first page counts the {web['total']} website factors only. The {fc['total']} field checks are "
                   "extra, finer checks and are counted apart."))
    cc = cov.get("coverage_check") or {}
    if "factors_cited" in cc:
        rows = [["Website factors cited with a dated source", str(cc["factors_cited"])],
                ["Cited: official page", str(cc.get("factors_cited_official", "not recorded"))],
                ["Cited: observed on the site or elsewhere", str(cc.get("factors_cited_observed", "not recorded"))],
                ["Auto-checked by the scanner (not cited)", str(cc.get("factors_auto_checked", "not recorded"))]]
        B.append(("table", "Evidence in numbers", ["Measure", "Count"], rows, [0.6, 0.4]))
    if full:
        _full_details(B, model)
    else:
        _short_details(B, model)
    B.append(("h2", "About this audit", "about"))
    B.append(("p", f"Target: {target} (input: {man['inputs'].get('mode')}). Run ID: {man['run_id']}."))
    B.append(("p", f"Automatic scan: started {_plain_time(man['started_at'], man['generated_at'])}, finished "
                   f"{_plain_time(man['finished_at'], man['generated_at']) if man['finished_at'] else 'not recorded (the run did not finish)'}. "
                   f"Report made {_plain_time(man['generated_at'])}."))
    if man["run_state"] == "blocked":
        state_text = "Scan state: blocked" + (f" ({man['run_state_reason']})" if man.get("run_state_reason") else "") + "."
    elif man["run_state"] == "partial":
        state_text = ("Scan state: partial"
                      + (f" ({man['run_state_reason']})" if man.get("run_state_reason") else "")
                      + f". Audit coverage: partial ({web['assessed']} of {web['total']} website factors have a status; "
                      f"{web['unassessed']} unassessed).")
    elif web["unassessed"] > 0:
        state_text = (f"Scan state: finished. Audit coverage: partial ({web['assessed']} of {web['total']} website "
                      f"factors have a status; {web['unassessed']} unassessed).")
    else:
        state_text = (f"Scan state: finished. Audit coverage: complete (all {web['total']} website factors have a "
                      "recorded status; 0 unassessed).")
    B.append(("p", f"Method: {em.TOOL_NAME} {man['tool_version']}, catalogue {man['catalogue']['id']} "
                   f"v{man['catalogue']['version']}. {state_text}"))
    B.append(("p", f"Observations recorded: {summ['observations']}. Audit defects: {summ['audit_defects']}."))
    B.append(("note", summ["no_ranking_promise"]))
    if man.get("untrusted_data_notice"):
        B.append(("note", man["untrusted_data_notice"]))
    B.append(("note", f"Report model {model['schema']} {model['schema_version']}, run {man['run_id']}."))
    B.append(("closing", {"title": CLOSING_TITLE, "text": CLOSING_TEXT, "links": (REPO_URL, BRAND_URL),
                          "credit": brand_line(model)}))
    return [tuple(clean(x) if isinstance(x, str) else x for x in b) for b in B]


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


def _plain_time(iso, zone_of=None):
    """'2026-12-11T09:30:00+01:00' -> '11 December 2026, 09:30 (UTC+01:00)'; anything else is returned as given.
    zone_of: another time whose time zone is used, so that one report shows one time zone."""
    try:
        d = datetime.datetime.fromisoformat(iso)
        zone = datetime.datetime.fromisoformat(zone_of).tzinfo if zone_of else None
        d = d.astimezone(zone) if zone and d.tzinfo else d
    except (TypeError, ValueError):
        return str(iso)
    off = d.strftime("%z")
    off = f"UTC{off[:3]}:{off[3:]}" if off else "time zone not recorded"
    return f"{d.day} {d.strftime('%B %Y, %H:%M')} ({off})"


def _two_times(iso):
    """A time with its time zone and, when that is not UTC, the same moment in UTC."""
    text = _plain_time(iso)
    try:
        d = datetime.datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return text
    if d.tzinfo is None:
        return text
    if not d.utcoffset():
        return text.replace("(UTC+00:00)", "UTC")
    u = d.astimezone(datetime.timezone.utc)
    return f"{text}, which is {u.day} {u.strftime('%B %Y, %H:%M')} UTC"


def details(man, made="Report made"):
    """[(name, value)] for the start of every report and of the chat reply. The names of the AI app and the model are
    given by the app or the user: a script cannot check them, so a missing name is shown as not stated."""
    by = man.get("made_by") if isinstance(man.get("made_by"), dict) else {}
    return [("Website", (man.get("inputs") or {}).get("target") or "not recorded"),
            (made, _two_times(man["generated_at"])),
            ("AI app", by.get("app") or "not stated"), ("AI model", by.get("model") or "not stated"),
            ("Skill", f"{CREDIT[:-1]} v{man['tool_version']}")]


def _name(text, option):
    """The name of an app or a model as one short line."""
    text = " ".join(clean(text or "").split())
    if len(text) > 80:
        raise em.ModelError([f"{option} must be a short name (at most 80 characters)"])
    return text


def _made_by(a):
    return {"app": _name(a.ai_app, "--ai-app"), "model": _name(a.ai_model, "--ai-model")}


def _headline(model):
    man, web = model["manifest"], model["coverage"]["website"]
    by = web["by_status"]
    if man["run_state"] == "blocked":
        return ("The site could not be audited in this run: access was refused or failed. No finding about the site "
                "is made. " + (man.get("run_state_reason") or ""))
    nv, un = by["NOT-VERIFIABLE"], web["unassessed"]
    text = (f"{web['total'] - nv - un} of {web['total']} website checks have an answer: {by['FAIL']} FAIL, {by['WARN']} "
            f"WARN, {by['PASS']} PASS, {by['INFO']} INFO and {by['NOT-APPLICABLE']} NOT-APPLICABLE. Still open: "
            f"{nv} could not be checked (NOT-VERIFIABLE) and {un} with no result yet.")
    if man["run_state"] == "partial":
        text += " The run did not finish, so these numbers are partial."
    return text



# ---------------------------------------------------------------- HTML
# Colours give at least 4.5:1 contrast for text on white; saffron is decoration only, never text. Every status has
# its own shape as well as its colour (circle with a tick, triangle, octagon, dashed square, circle with an i), and
# every bar segment its own pattern, so the report also works in black and white and for colour-blind readers.
INK, MUTED, GREEN, AMBER, RED, BLUE, SAFFRON = "#111827", "#4b5563", "#166534", "#9a3412", "#b91c1c", "#1e40af", "#ff9933"
CSS = f"""
*{{box-sizing:border-box}}body{{margin:0;background:#f3f4f6;font:14px/1.55 system-ui,-apple-system,"Segoe UI",Arial,sans-serif;color:{INK}}}
.wrap{{max-width:1000px;margin:0 auto;padding:26px 16px 36px}}
.meta{{font-size:12.5px;font-weight:600;color:{MUTED};margin:0 0 6px}}h1{{font-size:32px;margin:0;letter-spacing:-.01em}}
.scope{{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0 0;padding:0;list-style:none}}.chip{{font-size:12.5px;background:#fff;border:1px solid #d1d5db;border-radius:999px;padding:2px 11px}}
.accent{{height:5px;background:{SAFFRON};border-radius:3px;margin:18px 0 12px}}.note{{color:{MUTED};font-size:13px;margin:6px 0}}
.card{{background:#fff;border-radius:14px;box-shadow:0 1px 3px rgba(17,24,39,.08),0 6px 18px rgba(17,24,39,.05);padding:22px 26px;margin:16px 0}}
h2{{font-size:20px;margin:0 0 14px}}h3{{font-size:16px;margin:20px 0 6px}}p{{margin:6px 0}}.i{{width:20px;height:20px;flex:none;vertical-align:-4px}}
.hero{{display:flex;gap:24px;align-items:flex-start;flex-wrap:wrap}}.kpi{{border-radius:12px;padding:16px 20px;min-width:200px}}
.kpi .n{{font-size:54px;font-weight:800;line-height:1}}.kpi .w{{font-size:36px}}.kpi .t{{font-size:15px;font-weight:600;margin-top:4px}}.kpi .s{{font-size:13px;font-weight:400}}
.k1{{background:#fff7ed;border:2px solid {AMBER};color:{AMBER}}}.k2{{background:#f9fafb;border:2px dashed {MUTED}}}
.lead{{flex:1;min-width:280px}}.lead .h{{font-size:17px;font-weight:600}}
.bar{{display:flex;height:22px;border-radius:6px;overflow:hidden;border:1px solid #9ca3af;margin:12px 0 8px}}.bar span{{display:block;height:100%}}
.legend{{display:flex;flex-wrap:wrap;gap:6px 16px;font-size:13px;margin:0;padding:0;list-style:none}}.legend li{{display:flex;align-items:center;gap:6px}}
.sw{{width:14px;height:14px;border:1px solid {INK};border-radius:3px;flex:none}}
.s-pass{{background:{GREEN}}}.s-work{{background:{AMBER};background-image:repeating-linear-gradient(45deg,transparent 0 3px,rgba(255,255,255,.55) 3px 5px)}}
.s-info{{background:{BLUE};background-image:radial-gradient(rgba(255,255,255,.65) 1.1px,transparent 1.3px);background-size:5px 5px}}
.s-na{{background:#e5e7eb}}.s-open{{background:#fff;background-image:repeating-linear-gradient(90deg,#9ca3af 0 1.5px,transparent 1.5px 5px)}}
.jobs{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px}}
.job{{border:1px solid #e5e7eb;border-left:5px solid {AMBER};border-radius:12px;padding:16px 18px;display:flex;flex-direction:column}}
.job.bad{{border-left-color:{RED}}}.job h3{{font-size:17px;margin:2px 0 6px}}.job .why{{color:#374151;margin:0 0 10px;flex:1}}
.pills{{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}}.pill{{font-size:12.5px;border-radius:999px;padding:2px 10px;background:#f3f4f6;border:1px solid #d1d5db}}
.done{{font-size:13px;border-top:1px dashed #d1d5db;padding-top:8px;margin:0}}
.areas{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;margin:0;padding:0;list-style:none}}
.area{{border:1px solid #e5e7eb;border-radius:10px;padding:10px 12px}}.area .t{{font-weight:600}}
.area .s{{font-size:13px;font-weight:600;margin:3px 0 1px}}.area .c{{font-size:12.5px;color:{MUTED}}}
.st-bad{{color:{RED}}}.st-work{{color:{AMBER}}}.st-pass{{color:{GREEN}}}.st-open{{color:{MUTED}}}
.checks{{margin:0;padding:0;list-style:none}}.item{{display:grid;grid-template-columns:26px 1fr;gap:10px;padding:12px 0;border-top:1px solid #eceef1}}
.item h4{{margin:0;font-size:15px}}.item p{{margin:3px 0 0;color:#374151}}.box{{font-size:16px;line-height:1.3}}
.todo{{font-weight:600}}.srcl{{font-size:12.5px;color:{MUTED}!important}}
.tag{{font-size:11px;font-weight:700;background:#fff7ed;color:{AMBER};border:1px solid {AMBER};border-radius:999px;padding:1px 8px;margin-left:6px;vertical-align:2px}}
.tablewrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;margin:8px 0 16px;font-size:13px}}
caption{{text-align:left;font-weight:600;padding:4px 0}}th,td{{border-bottom:1px solid #e5e7eb;padding:6px 8px;vertical-align:top;text-align:left;overflow-wrap:anywhere}}
th{{color:{MUTED};font-size:12px;text-transform:uppercase;letter-spacing:.04em}}tr:target{{outline:3px solid {BLUE}}}
.st-FAIL{{color:{RED};font-weight:700}}.st-WARN{{color:{AMBER};font-weight:700}}.st-PASS{{color:{GREEN};font-weight:700}}
.closing{{display:flex;gap:20px;align-items:center}}.closing svg{{display:block;flex:none}}.closing>div{{flex:1;min-width:0;overflow-wrap:anywhere}}
.lbl{{font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:{MUTED};margin:0 0 4px}}
@media (max-width:560px){{.closing{{flex-direction:column;align-items:flex-start}}}}
a{{color:{BLUE}}}a:focus{{outline:3px solid {BLUE};outline-offset:2px}}
footer.brand{{max-width:1000px;margin:0 auto;padding:0 16px 24px;color:{MUTED};font-size:12.5px}}
@media print{{body{{background:#fff}}.card{{box-shadow:none;border:1px solid #d1d5db;break-inside:avoid-page}}h2,h3{{break-after:avoid}}tr,.item,.job,.area{{break-inside:avoid}}a{{color:inherit}}}}
"""
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'"
_ID_TOKEN = re.compile(r"\b(FD-(?:F\d{3}(?:\.\d{2})?|Y\d{3})-[0-9a-f]{6}|O-[0-9a-f]{12}|G-\d{3})\b")
_SVG = '<svg viewBox="0 0 24 24" class="i" aria-hidden="true" focusable="false">{}</svg>'
ICONS = {
    "pass": _SVG.format(f'<circle cx="12" cy="12" r="10" fill="{GREEN}"/><path d="M7.5 12.3l3 3 6-6.3" stroke="#fff" '
                        'stroke-width="2.4" fill="none" stroke-linecap="round" stroke-linejoin="round"/>'),
    "work": _SVG.format(f'<path d="M12 2.5l10.2 18H1.8z" fill="{AMBER}"/><path d="M12 9v5.5" stroke="#fff" '
                        'stroke-width="2.4" stroke-linecap="round"/><circle cx="12" cy="17.4" r="1.4" fill="#fff"/>'),
    "bad": _SVG.format(f'<path d="M8 2h8l6 6v8l-6 6H8l-6-6V8z" fill="{RED}"/><path d="M8.5 8.5l7 7M15.5 8.5l-7 7" '
                       'stroke="#fff" stroke-width="2.4" stroke-linecap="round"/>'),
    "open": _SVG.format(f'<rect x="2.5" y="2.5" width="19" height="19" rx="3" fill="#fff" stroke="{MUTED}" '
                        f'stroke-width="1.8" stroke-dasharray="3.2 2.4"/><path d="M9.6 9.4a2.5 2.5 0 1 1 3.4 2.3c-.7.3-1 '
                        f'.8-1 1.5v.6" stroke="{MUTED}" stroke-width="2" fill="none" stroke-linecap="round"/>'
                        f'<circle cx="12" cy="17.3" r="1.2" fill="{MUTED}"/>'),
    "info": _SVG.format(f'<circle cx="12" cy="12" r="9" fill="#fff" stroke="{BLUE}" stroke-width="2"/><path d="M12 10.5v6" '
                        f'stroke="{BLUE}" stroke-width="2.4" stroke-linecap="round"/><circle cx="12" cy="7.4" r="1.4" fill="{BLUE}"/>'),
}


def _html_cell(text, known):
    """Escape first; then turn known model IDs into internal links (#id). Nothing else becomes markup."""
    esc = html.escape(text, quote=True)
    out = _ID_TOKEN.sub(lambda m: f'<a href="#{m.group(1)}">{m.group(1)}</a>' if m.group(1) in known else m.group(1), esc)
    if text in em.RUN_STATUSES:
        out = f'<span class="st-{text}">{out}</span>'
    return out


def qr_svg(cell=3, quiet=4):
    """The QR code as inline SVG (one path, no image file, nothing loaded)."""
    m = qr_matrix()
    size = (len(m) + 2 * quiet) * cell
    d = "".join(f"M{(x + quiet) * cell} {(y + quiet) * cell}h{cell}v{cell}h-{cell}z"
                for y, row in enumerate(m) for x, v in enumerate(row) if v)
    return (f'<svg width="{size}" height="{size}" viewBox="0 0 {size} {size}" role="img" '
            f'aria-label="QR code for {html.escape(REPO_URL, quote=True)}"><rect width="{size}" height="{size}" '
            f'fill="#fff"/><path d="{d}" fill="{INK}"/></svg>')


def _html_reader(kind, data, e):
    if kind == "meta":
        return f'<p class="meta">{e(data)}</p>'
    if kind == "chips":
        return ('<ul class="scope" aria-label="What this audit covers">' + "".join(f'<li class="chip">{e(c)}</li>' for c in data)
                + '</ul><div class="accent" aria-hidden="true"></div>')
    if kind == "hero":
        h = data
        total = max(1, sum(n for _k, _l, n in h["segments"]))
        bar = "".join(f'<span class="s-{k}" style="width:{100.0 * n / total:.2f}%"></span>' for k, _l, n in h["segments"] if n)
        label = "; ".join(f"{lab} {n}" for _k, lab, n in h["segments"])
        return ('<div class="hero">'
                f'<div class="kpi k1"><div class="{"n w" if h["blocked"] else "n"}">{e(h["kpi"][0])}</div><div class="t">{e(h["kpi"][1])}<br>'
                f'<span class="s">{e(h["kpi"][2])}</span></div></div>'
                f'<div class="kpi k2"><div class="n">{h["open"]}</div><div class="t">of {h["total"]} checks still open</div></div>'
                f'<div class="lead"><p class="h">{e(h["headline"])}</p><p>{e(h["sub"])}</p>'
                f'<div class="bar" role="img" aria-label="{e("Results of " + str(h["total"]) + " checks: " + label)}">{bar}</div>'
                '<ul class="legend">' + "".join(f'<li><span class="sw s-{k}" aria-hidden="true"></span>{e(lab)} <b>{n}</b></li>'
                                                for k, lab, n in h["segments"])
                + f'</ul><p class="note">{e(NO_SCORE)}</p><p class="note">{e(h["cited"])}</p></div></div>')
    if kind == "jobs":
        out = ['<div class="jobs">']
        for n, j in enumerate(data, 1):
            pills = f'<span class="pill"><b>Who:</b> {e(j["who"])}</span>' + (
                f'<span class="pill"><b>Effort:</b> {e(j["effort"])}</span>' if j["effort"] else "")
            out.append(f'<div class="job {j["state"]}"><h3>{ICONS[j["state"]]} {n}. {e(j["title"])}</h3>'
                       f'<p class="why">{e(j["why"])}</p><div class="pills">{pills}</div>'
                       f'<p class="done"><span aria-hidden="true">&#9744;</span> <b>Done when:</b> {e(j["done_when"])}</p></div>')
        return "".join(out) + "</div>"
    if kind == "areas":
        return ('<ul class="areas">' + "".join(
            f'<li class="area"><div class="t">{e(a["name"])}</div><div class="s st-{a["state"]}">{ICONS[a["state"]]} '
            f'{e(STATE_LABEL[a["state"]])}</div><div class="c">{e(a["line"])}</div></li>' for a in data) + "</ul>")
    if kind == "checks":
        out = ['<ul class="checks">']
        for j in data:
            tag = '<span class="tag">Top job</span>' if j["top"] else ""
            extra = f'<p class="todo">Done when: {e(j["done_when"])}</p>' if j["say_done"] else ""
            src = f"Who: {j['who']}" + (f" · Effort: {j['effort']}" if j["effort"] else "") + (
                f" · Official guidance: {j['guidance']}" if j["guidance"] else "")
            out.append(f'<li class="item"><span class="box" aria-hidden="true">&#9744;</span><div><h4>{e(j["title"])} {tag}</h4>'
                       f'<p>{e(j["why"])}</p>{extra}<p class="srcl">{e(src)}</p></div></li>')
        return "".join(out) + "</ul>"
    if kind == "passed":
        return ('<ul class="checks">' + "".join(
            f'<li class="item">{ICONS["pass"]}<div><h4>{e(p["text"])}</h4>'
            + (f'<p class="srcl">Official guidance: {e(p["guidance"])}</p>' if p["guidance"] else "") + "</div></li>"
            for p in data) + "</ul>")
    if kind == "closing":
        links = "<br>".join(f'<a href="{e(u)}" rel="noopener noreferrer">{e(u.split("//", 1)[1])}</a>' for u in data["links"])
        return (f'<div class="closing">{qr_svg()}<div><p class="lbl">About this report</p><h2>{e(data["title"])}</h2><p>{e(data["text"])}</p>'
                f'<p>{links}</p><p class="note">{e(data["credit"])}</p></div></div>')
    return ""


def render_html(model, detail="full"):
    blocks = outline(model, detail)
    known = {f["finding_id"] for f in model["findings"]} | {o["obs_id"] for o in model["observations"]} \
        | {g["gap_id"] for g in model["gaps"]} if detail == "full" else set()   # the short report has no such rows
    e = lambda s: html.escape(clean(s), quote=True)   # noqa: E731
    man = model["manifest"]
    target = re.sub(r"^https?://", "", man["inputs"].get("target") or "").split("/", 1)[0]
    title = f"{REPORT_TITLE}: {target or 'report'} - run {man['run_id']}"
    out = ["<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
           f'<meta http-equiv="Content-Security-Policy" content="{html.escape(CSP, quote=False)}">',
           '<meta name="referrer" content="no-referrer">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f"<title>{e(title)}</title>", f"<style>{CSS}</style>", "</head>", "<body>", '<main class="wrap">']
    in_card = False
    for b in blocks:
        kind = b[0]
        if kind in ("h2", "closing") and in_card:
            out.append("</section>")
            in_card = False
        if kind == "title":
            out.append(f"<h1>{e(b[1])}</h1>")
        elif kind == "h2":
            out.append(f'<section class="card" aria-labelledby="{e(b[2])}"><h2 id="{e(b[2])}">{e(b[1])}</h2>')
            in_card = True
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
        elif kind == "closing":
            out.append('<section class="card" aria-label="About this report">' + _html_reader(kind, b[1], e) + "</section>")
        else:
            out.append(_html_reader(kind, b[1], e))
    if in_card:
        out.append("</section>")
    out.append("</main>")
    out.append('<footer class="brand"><p>Made with <strong>' + e(CREDIT[:-1]) + "</strong> v"
               + e(man["tool_version"]) + " &middot; "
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


def _rgb(hexcolour):
    h = hexcolour.lstrip("#")
    return tuple(int(h[i:i + 2], 16) / 255.0 for i in (0, 2, 4))


def _fill(hexcolour):
    return b"%.3f %.3f %.3f rg" % _rgb(hexcolour)


def _stroke(hexcolour):
    return b"%.3f %.3f %.3f RG" % _rgb(hexcolour)


_K = 0.5523   # Bezier handle length for a quarter circle


def _round_rect(x, y, w, h, r):
    """Path operators for a rectangle with rounded corners (x, y is the lower left corner)."""
    r = min(r, w / 2, h / 2)
    k = r * _K
    return (b"%.2f %.2f m %.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c "
            b"%.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c h"
            % (x + r, y, x + w - r, y, x + w - r + k, y, x + w, y + r - k, x + w, y + r, x + w, y + h - r,
               x + w, y + h - r + k, x + w - r + k, y + h, x + w - r, y + h, x + r, y + h, x + r - k, y + h, x,
               y + h - r + k, x, y + h - r, x, y + r, x, y + r - k, x + r - k, y, x + r, y))


def _circle(cx, cy, r):
    k = r * _K
    return (b"%.2f %.2f m %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c "
            b"%.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c h"
            % (cx + r, cy, cx + r, cy + k, cx + k, cy + r, cx, cy + r, cx - k, cy + r, cx - r, cy + k, cx - r, cy,
               cx - r, cy - k, cx - k, cy - r, cx, cy - r, cx + k, cy - r, cx + r, cy - k, cx + r, cy))


def _icon(kind, x, y, s):
    """A status shape of size s with its lower left corner at x, y: circle with a tick (passed), triangle with !
    (needs work), octagon with x (problem), dashed square with ? (open), circle with i (note)."""
    c, u = x + s / 2, s / 24.0
    if kind == "pass":
        return (_fill(GREEN) + b" " + _circle(c, y + s / 2, 10 * u) + b" f 1 1 1 RG %.2f w 1 J 1 j "
                b"%.2f %.2f m %.2f %.2f l %.2f %.2f l S 0 G 0 g" % (2.4 * u, x + 7.5 * u, y + s - 12.3 * u,
                                                                      x + 10.5 * u, y + s - 15.3 * u, x + 16.5 * u, y + s - 9 * u))
    if kind == "work":
        return (_fill(AMBER) + b" %.2f %.2f m %.2f %.2f l %.2f %.2f l h f 1 1 1 RG %.2f w 1 J %.2f %.2f m %.2f %.2f l S "
                b"1 1 1 rg " % (c, y + s - 2.5 * u, x + 22.2 * u, y + s - 20.5 * u, x + 1.8 * u, y + s - 20.5 * u, 2.4 * u,
                                c, y + s - 9 * u, c, y + s - 14.5 * u) + _circle(c, y + s - 17.4 * u, 1.4 * u) + b" f 0 G 0 g")
    if kind == "bad":
        pts = [(8, 2), (16, 2), (22, 8), (22, 16), (16, 22), (8, 22), (2, 16), (2, 8)]
        path = b" ".join(b"%.2f %.2f %s" % (x + px * u, y + s - py * u, b"m" if n == 0 else b"l")
                         for n, (px, py) in enumerate(pts))
        return (_fill(RED) + b" " + path + b" h f 1 1 1 RG %.2f w 1 J %.2f %.2f m %.2f %.2f l %.2f %.2f m %.2f %.2f l S 0 G 0 g"
                % (2.4 * u, x + 8.5 * u, y + s - 8.5 * u, x + 15.5 * u, y + s - 15.5 * u, x + 15.5 * u, y + s - 8.5 * u,
                   x + 8.5 * u, y + s - 15.5 * u))
    if kind == "open":
        return (b"1 1 1 rg " + _stroke(MUTED) + b" %.2f w [%.2f %.2f] 0 d " % (1.8 * u, 3.2 * u, 2.4 * u)
                + _round_rect(x + 2.5 * u, y + 2.5 * u, 19 * u, 19 * u, 3 * u) + b" B [] 0 d " + _fill(MUTED)
                + b" " + _circle(c, y + s - 17.3 * u, 1.3 * u) + b" f " + _stroke(MUTED)
                + b" %.2f w 1 J %.2f %.2f m %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c S 0 G 0 g"
                % (2 * u, x + 9.4 * u, y + s - 9.2 * u, x + 9.4 * u, y + s - 6 * u, x + 14.8 * u, y + s - 6 * u,
                   x + 14.8 * u, y + s - 9.4 * u, x + 14.8 * u, y + s - 11.6 * u, c, y + s - 11.6 * u, c, y + s - 14.2 * u))
    if kind == "info":
        return (b"1 1 1 rg " + _stroke(BLUE) + b" %.2f w " % (2 * u) + _circle(c, y + s / 2, 9 * u) + b" B "
                + b"%.2f w 1 J %.2f %.2f m %.2f %.2f l S " % (2.4 * u, c, y + s - 10.5 * u, c, y + s - 16.5 * u)
                + _fill(BLUE) + b" " + _circle(c, y + s - 7.4 * u, 1.4 * u) + b" f 0 G 0 g")
    return b""


def _checkbox(x, y, s):
    return _stroke(INK) + b" 0.9 w %.2f %.2f %.2f %.2f re S 0 G" % (x, y, s, s)


def _pattern(kind, x, y, w, h):
    """A bar segment: a colour plus its own pattern (stripes, dots, vertical lines), clipped to the segment."""
    if w <= 0:
        return b""
    base = {"pass": GREEN, "work": AMBER, "info": BLUE, "na": "#e5e7eb", "open": "#ffffff"}[kind]
    ops = [b"q " + _fill(base) + b" %.2f %.2f %.2f %.2f re f" % (x, y, w, h),
           b"%.2f %.2f %.2f %.2f re W n" % (x, y, w, h)]
    if kind == "work":
        ops.append(b"1 1 1 RG 0.9 w " + b" ".join(b"%.2f %.2f m %.2f %.2f l" % (x + i, y, x + i + h, y + h)
                                                    for i in range(-int(h), int(w) + 1, 4)) + b" S")
    elif kind == "info":
        ops.append(b"1 1 1 rg " + b" ".join(b"%.2f %.2f %.2f %.2f re" % (x + i + 1.5, y + j + 1.5, 1.1, 1.1)
                                             for i in range(0, int(w) + 1, 4) for j in range(0, int(h), 4)) + b" f")
    elif kind == "open":
        ops.append(_stroke("#9ca3af") + b" 0.8 w " + b" ".join(b"%.2f %.2f m %.2f %.2f l" % (x + i, y, x + i, y + h)
                                                              for i in range(1, int(w) + 1, 4)) + b" S")
    ops.append(b"Q")
    return b" ".join(ops)


class _PdfLayout:
    def __init__(self):
        self.pages, self.ops, self.y, self.annots = [], None, 0.0, []
        self.new_page()

    def new_page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.annots.append([])
        self.y = PAGE_H - MARGIN

    def ensure(self, h):
        if self.y - h < MARGIN + 18:
            self.new_page()

    def text(self, x, y, s, size, bold=False, colour=None):
        self.ops.append((_fill(colour) + b" " if colour else b"") + b"BT /" + (b"F2" if bold else b"F1")
                        + b" %.1f Tf %.2f %.2f Td (" % (size, x, y) + pdf_escape(s) + b") Tj ET" + (b" 0 g" if colour else b""))

    def lines(self, text, size, bold=False, indent=0.0, gap=4.0, lead=None, colour=None, width=None):
        lead = lead or size * 1.3
        for line in wrap(text, size, (width or BODY) - indent, bold):
            self.ensure(lead)
            self.y -= lead
            self.text(MARGIN + indent, self.y + 2, line, size, bold, colour)
        self.y -= gap

    def link(self, x, y, w, h, url):
        self.annots[-1].append((x, y, w, h, url))

    def table(self, headers, rows, widths, size=7.2):
        lead, pad = size * 1.25, 3.0
        cols = [w * BODY for w in widths]

        def cell_lines(cells, bold):
            return [wrap(c, size, w - 2 * pad, bold) for c, w in zip(cells, cols)]

        def draw(ls, bold, fill):
            h = max(len(x) for x in ls) * lead + 2 * pad
            top = self.y
            if fill:
                self.ops.append(b"0.95 g %.2f %.2f %.2f %.2f re f 0 g" % (MARGIN, top - h, BODY, h))
            x = MARGIN
            for col_lines, w in zip(ls, cols):
                yy = top - pad
                for line in col_lines:
                    yy -= lead
                    self.text(x + pad, yy + 2, line, size, bold)
                x += w
            self.ops.append(b"0.8 G 0.4 w %.2f %.2f m %.2f %.2f l S 0 G" % (MARGIN, top - h, MARGIN + BODY, top - h))
            self.y = top - h

        head_h = max(len(x) for x in cell_lines(headers, True)) * lead + 2 * pad
        self.ensure(head_h + lead * 2 + 2 * pad)
        head = cell_lines(headers, True)
        draw(head, True, True)
        for r in rows:
            ls = cell_lines(r, False)
            for at in range(0, max(len(x) for x in ls), 60):     # a very long row goes on in the next one
                part = [x[at:at + 60] for x in ls]
                if self.y - max(len(x) for x in part) * lead - 2 * pad < MARGIN + 18:
                    self.new_page()
                    draw(head, True, True)       # the header row repeats on each new page
                draw(part, False, False)
        self.y -= 8


def _pdf_reader(L, kind, data):
    """Draw one block of the reader's part with vector shapes (no images, no fonts beyond Helvetica)."""
    if kind == "meta":
        L.lines(data, 8.5, bold=True, colour=MUTED, gap=2)
    elif kind == "chips":
        x, size, h = MARGIN, 7.5, 13.0
        L.ensure(h + 14)
        L.y -= h + 2
        for chip in data:
            w = text_width(pdf_latin1(chip), size) + 14
            if x + w > MARGIN + BODY:
                x = MARGIN
                L.y -= h + 4
            L.ops.append(b"1 1 1 rg " + _stroke("#d1d5db") + b" 0.6 w " + _round_rect(x, L.y, w, h, h / 2) + b" B 0 G 0 g")
            L.text(x + 7, L.y + 3.8, chip, size)
            x += w + 5
        L.y -= 10
        L.ops.append(_fill(SAFFRON) + b" " + _round_rect(MARGIN, L.y - 3.5, BODY, 3.5, 1.7) + b" f 0 g")
        L.y -= 12
    elif kind == "hero":
        h = data
        L.ensure(150)
        top = L.y
        for n, (big, line1, line2, style) in enumerate((
                h["kpi"] + ("k1",),
                (str(h["open"]), f"of {h['total']} checks", "still open", "k2"))):
            x = MARGIN + n * 128
            if style == "k1":
                L.ops.append(_fill("#fff7ed") + b" " + _stroke(AMBER) + b" 1.5 w " + _round_rect(x, top - 82, 118, 78, 8) + b" B 0 G 0 g")
                colour = AMBER
            else:
                L.ops.append(_fill("#f9fafb") + b" " + _stroke(MUTED) + b" 1.5 w [3 2] 0 d " + _round_rect(x, top - 82, 118, 78, 8)
                             + b" B [] 0 d 0 G 0 g")
                colour = INK
            L.text(x + 10, top - 40, big, 30 if len(big) < 6 else 22, True, colour)
            L.text(x + 10, top - 56, line1, 9, True, colour)
            L.text(x + 10, top - 68, line2, 7.5, False, colour)
        x0, width = MARGIN + 262, BODY - 262
        L.y = top
        for line in wrap(h["headline"], 10.5, width, True):
            L.y -= 13
            L.text(x0, L.y + 2, line, 10.5, True)
        for line in wrap(h["sub"], 8, width):
            L.y -= 10.5
            L.text(x0, L.y + 2, line, 8, False, MUTED)
        L.y -= 16
        total = max(1, sum(n for _k, _l, n in h["segments"]))
        x = x0
        for k, _lab, n in h["segments"]:
            w = width * n / total
            L.ops.append(_pattern(k, x, L.y, w, 11))
            x += w
        L.ops.append(_stroke("#9ca3af") + b" 0.6 w %.2f %.2f %.2f %.2f re S 0 G" % (x0, L.y, width, 11))
        L.y -= 6
        x, row_y = x0, L.y - 9
        for k, lab, n in h["segments"]:
            item = f"{lab} {n}"
            w = text_width(pdf_latin1(item), 7.5) + 18
            if x + w > MARGIN + BODY:
                x, row_y = x0, row_y - 11
            L.ops.append(_pattern(k, x, row_y - 1, 8, 8) + b" " + _stroke(INK) + b" 0.5 w %.2f %.2f 8 8 re S 0 G" % (x, row_y - 1))
            L.text(x + 11, row_y, item, 7.5)
            x += w
        L.y = row_y - 6
        for line in wrap(NO_SCORE, 7, width) + wrap(h["cited"], 7, width):
            L.y -= 9
            L.text(x0, L.y + 2, line, 7, False, MUTED)
        L.y = min(L.y, top - 90) - 6
    elif kind == "jobs":
        for n, j in enumerate(data, 1):
            why = wrap(j["why"], 8.5, BODY - 40)
            title = wrap(f"{n}. {j['title']}", 11, BODY - 44, True)
            done = wrap(f"Done when: {j['done_when']}", 8, BODY - 40)
            h = 30 + (len(title) - 1) * 13 + len(why) * 11 + 34 + (len(done) - 1) * 10
            L.ensure(h + 8)
            top = L.y
            L.ops.append(b"1 1 1 rg " + _stroke("#e5e7eb") + b" 0.8 w " + _round_rect(MARGIN, top - h, BODY, h, 8) + b" B 0 G 0 g")
            L.ops.append(_fill(RED if j["state"] == "bad" else AMBER) + b" %.2f %.2f 4 %.2f re f 0 g" % (MARGIN, top - h, h))
            L.ops.append(_icon(j["state"], MARGIN + 14, top - 22, 13))
            for k, line in enumerate(title):
                L.text(MARGIN + 32, top - 19 - 13 * k, line, 11, True)
            yy = top - 26 - 13 * (len(title) - 1)
            for line in why:
                yy -= 11
                L.text(MARGIN + 14, yy, line, 8.5, False, "#374151")
            yy -= 14
            L.text(MARGIN + 14, yy, f"Who: {j['who']}" + (f"   Effort: {j['effort']}" if j["effort"] else ""), 8, True)
            yy -= 14
            L.ops.append(_checkbox(MARGIN + 14, yy - 1, 7))
            for k, line in enumerate(done):
                L.text(MARGIN + 26, yy - 10 * k, line, 8)
            L.y = top - h - 8
    elif kind == "areas":
        cols, gap = 3, 6.0
        w = (BODY - gap * (cols - 1)) / cols
        for i in range(0, len(data), cols):
            h = 32.0 + 8.4 * max(len(wrap(a["line"], 6.8, w - 12)) for a in data[i:i + cols])
            L.ensure(h + gap)
            top = L.y
            for c, a in enumerate(data[i:i + cols]):
                x = MARGIN + c * (w + gap)
                L.ops.append(b"1 1 1 rg " + _stroke("#e5e7eb") + b" 0.8 w " + _round_rect(x, top - h, w, h, 6) + b" B 0 G 0 g")
                L.text(x + 7, top - 12, a["name"], 8.2, True)
                L.ops.append(_icon(a["state"], x + 7, top - 25, 9))
                colour = {"bad": RED, "work": AMBER, "pass": GREEN, "open": MUTED}[a["state"]]
                L.text(x + 19, top - 23, STATE_LABEL[a["state"]], 7.6, True, colour)
                for k, line in enumerate(wrap(a["line"], 6.8, w - 12)):
                    L.text(x + 7, top - 34 - 8.4 * k, line, 6.8, False, MUTED)
            L.y = top - h - gap
    elif kind == "checks":
        for j in data:
            why = wrap(j["why"], 8.5, BODY - 18)
            src = f"Who: {j['who']}" + (f" · Effort: {j['effort']}" if j["effort"] else "") + (
                f" · Official guidance: {j['guidance']}" if j["guidance"] else "")
            srcl = wrap(src, 7.2, BODY - 18)
            title = wrap(j["title"] + ("   [Top job]" if j["top"] else ""), 9.5, BODY - 18, True)
            done = wrap("Done when: " + j["done_when"], 8, BODY - 18, True) if j["say_done"] else []
            h = 14 + (len(title) - 1) * 12 + len(why) * 11 + (2 + 10 * len(done) if done else 0) + len(srcl) * 9 + 8
            L.ensure(h)
            top = L.y
            L.ops.append(b"0.92 G 0.5 w %.2f %.2f m %.2f %.2f l S 0 G" % (MARGIN, top, MARGIN + BODY, top))
            L.ops.append(_checkbox(MARGIN, top - 12, 8))
            for k, line in enumerate(title):
                L.text(MARGIN + 16, top - 11 - 12 * k, line, 9.5, True)
            yy = top - 14 - 12 * (len(title) - 1)
            for line in why:
                yy -= 11
                L.text(MARGIN + 16, yy, line, 8.5, False, "#374151")
            yy -= 2 if done else 0
            for line in done:
                yy -= 10
                L.text(MARGIN + 16, yy, line, 8, True)
            for line in srcl:
                yy -= 9
                L.text(MARGIN + 16, yy, line, 7.2, False, MUTED)
            L.y = top - h
    elif kind == "passed":
        for p in data:
            L.ensure(24)
            top = L.y
            L.ops.append(_icon("pass", MARGIN, top - 12, 10))
            L.text(MARGIN + 16, top - 10, p["text"], 9, True)
            if p["guidance"]:
                L.text(MARGIN + 16, top - 20, "Official guidance: " + p["guidance"], 7.2, False, MUTED)
            L.y = top - 26
    elif kind == "closing":
        m = qr_matrix()
        cell, quiet = 2.2, 4
        size = (len(m) + 2 * quiet) * cell
        h = size + 16
        L.ensure(h + 10)
        top = L.y - 6
        L.ops.append(b"1 1 1 rg " + _stroke("#d1d5db") + b" 0.8 w " + _round_rect(MARGIN, top - h, BODY, h, 10) + b" B 0 G 0 g")
        qx, qy = MARGIN + 8, top - 8 - size
        L.ops.append(_fill(INK) + b" " + b" ".join(
            b"%.2f %.2f %.2f %.2f re" % (qx + (c + quiet) * cell, qy + size - (r + quiet + 1) * cell, cell, cell)
            for r, row in enumerate(m) for c, v in enumerate(row) if v) + b" f 0 g")
        x = qx + size + 14
        L.text(x, top - 18, "ABOUT THIS REPORT", 7, True, MUTED)
        L.text(x, top - 32, data["title"], 11, True)
        L.text(x, top - 46, data["text"], 8.5)
        yy = top - 62
        for u in data["links"]:
            label = u.split("//", 1)[1]
            L.text(x, yy, label, 8.5, False, BLUE)
            L.link(x, yy - 2, text_width(label, 8.5), 10, u)
            yy -= 13
        for line in wrap(data["credit"], 6.8, BODY - (x - MARGIN) - 10)[:4]:
            yy -= 9
            L.text(x, yy, line, 6.8, False, MUTED)
        L.y = top - h - 8


def _not_latin1(obj):
    """True if some text would lose characters in the PDF (outside Latin-1 after the punctuation mapping)."""
    if isinstance(obj, str):
        return any(ord(c) > 255 for ch in obj for c in _PUNCT.get(ch, ch))
    if isinstance(obj, dict):
        return any(_not_latin1(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_not_latin1(x) for x in obj)
    return False


FOOT_SIZE = 6.8
PDF_LOSS_NOTE = ("Some characters in this report (for example non-Latin scripts) cannot be shown with the PDF's "
                 "standard fonts and appear as '?'. Use the HTML, DOCX or Markdown report for the full text.")


def render_pdf(model, detail="full"):
    L = _PdfLayout()
    blocks = list(outline(model, detail))
    if _not_latin1(blocks):   # never lose text silently: say so on the first page
        blocks.insert(3, ("note", PDF_LOSS_NOTE))
    for b in blocks:
        kind = b[0]
        if kind == "title":
            L.lines(b[1], 22, bold=True, gap=4)
        elif kind == "h2":
            L.ensure(70)
            L.y -= 10
            L.lines(b[1], 14, bold=True, gap=6)
        elif kind == "h3":
            L.ensure(40)
            L.y -= 4
            L.lines(b[1], 10.5, bold=True, gap=3)
        elif kind == "p":
            L.lines(b[1], 9)
        elif kind == "note":
            L.lines(b[1], 8, colour=MUTED)
        elif kind == "list":
            for n, item in enumerate(b[1], 1):
                L.lines(f"{n}. {item}", 9, indent=6)
        elif kind == "table":
            _, caption, headers, rows, widths = b
            L.ensure(30)
            L.lines(caption, 8.5, bold=True, gap=2)
            L.table(headers, rows, widths)
        else:
            _pdf_reader(L, kind, b[1])
    run_id = model["manifest"]["run_id"]
    n_pages = len(L.pages)
    brand = f"Made with {CREDIT[:-1]} v{model['manifest']['tool_version']}  |  "
    links, x = [], MARGIN + text_width(brand, FOOT_SIZE)
    for u in BRAND_LINKS:
        label = u.split("//", 1)[1]
        links.append((x, text_width(label, FOOT_SIZE), u))
        x += text_width(label + "  |  ", FOOT_SIZE)
    brand += "  |  ".join(u.split("//", 1)[1] for u in BRAND_LINKS)
    y_brand = MARGIN - 12
    for i, ops in enumerate(L.pages, 1):
        ops.append(_fill(MUTED) + b" BT /F1 %.1f Tf %.2f %.2f Td (" % (FOOT_SIZE, MARGIN, y_brand) + pdf_escape(brand) + b") Tj ET")
        ops.append(b"BT /F1 %.1f Tf %.2f %.2f Td (" % (FOOT_SIZE, MARGIN, y_brand - 10)
                   + pdf_escape(f"Run {run_id}   Page {i} of {n_pages}") + b") Tj ET 0 g")

    objs = {}
    objs[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    objs[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
    objs[5] = (b"<< /Title (" + pdf_escape(f"{REPORT_TITLE} - run {run_id}") + b") /Producer ("
               + pdf_escape(f"{em.TOOL_NAME} report_render.py") + b") >>")
    kids, nxt, footer_ids = [], 6, []

    def annot(lx, ly, lw, lh, u):
        nonlocal nxt
        objs[nxt] = (b"<< /Type /Annot /Subtype /Link /Border [0 0 0] /Rect [%.2f %.2f %.2f %.2f] "
                     % (lx, ly, lx + lw, ly + lh) + b"/A << /S /URI /URI (" + pdf_escape(u) + b") >> >>")
        nxt += 1
        return nxt - 1

    for lx, lw, u in links:   # clickable footer links, shared by every page
        footer_ids.append(annot(lx, y_brand - 2, lw, 9, u))
    for ops, page_links in zip(L.pages, L.annots):
        ids = footer_ids + [annot(*a) for a in page_links]
        annots = b"/Annots [" + b" ".join(b"%d 0 R" % a for a in ids) + b"] "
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


def qr_png(scale=4, quiet=4):
    """The QR code as a small greyscale PNG (standard library only: zlib and struct)."""
    m = qr_matrix()
    n = (len(m) + 2 * quiet) * scale
    rows = []
    for y in range(n):
        r = y // scale - quiet
        line = bytearray(b"\x00")                      # filter type 0 for each scan line
        for x in range(n):
            c = x // scale - quiet
            line.append(0 if 0 <= r < len(m) and 0 <= c < len(m) and m[r][c] else 255)
        rows.append(bytes(line))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
WP_NS = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Default Extension="png" ContentType="image/png"/>'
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
    'Target="footer1.xml"/>'
    '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
    'Target="media/qr.png"/>'
    + "".join(f'<Relationship Id="rDoc{n}" Type="{R_NS}/hyperlink" Target="{u}" TargetMode="External"/>'
              for n, u in enumerate(BRAND_LINKS, 1)) + '</Relationships>')
FOOTER_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    + "".join(f'<Relationship Id="rLink{n}" Type="{R_NS}/hyperlink" Target="{u}" TargetMode="External"/>'
              for n, u in enumerate(BRAND_LINKS, 1)) + '</Relationships>')
DOCX_SYMBOL = {"pass": "\u2713", "work": "\u25b2", "bad": "\u2716", "open": "?", "info": "i"}
DOCX_COLOUR = {"pass": GREEN, "work": AMBER, "bad": RED, "open": MUTED, "info": BLUE}
# Word's own shading patterns, so the bar also reads in black and white: solid, stripes, dots, plain, lines.
DOCX_SHADE = {"pass": ("clear", "auto", GREEN), "work": ("thinDiagStripe", "FFFFFF", AMBER),
              "info": ("pct25", "FFFFFF", BLUE), "na": ("clear", "auto", "#e5e7eb"),
              "open": ("thinVertStripe", "9CA3AF", "#ffffff")}


def _docx_footer(model):
    """Footer on every page: the method name and version, then the two links (clickable)."""
    run = '<w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>'
    link = ('<w:hyperlink r:id="rLink{n}"><w:r><w:rPr><w:color w:val="1E40AF"/><w:u w:val="single"/>'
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
    '<w:color w:val="111827"/><w:sz w:val="20"/><w:lang w:val="en-GB"/></w:rPr></w:rPrDefault>'
    '<w:pPrDefault><w:pPr><w:spacing w:after="100"/></w:pPr></w:pPrDefault></w:docDefaults>'
    '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>'
    + _style("Title", "Title", 48, True, extra='<w:pPr><w:spacing w:after="120"/></w:pPr>')
    + _style("Heading1", "heading 1", 30, True, extra='<w:pPr><w:keepNext/><w:spacing w:before="360" w:after="120"/>'
             '<w:outlineLvl w:val="0"/></w:pPr>')
    + _style("Heading2", "heading 2", 24, True, extra='<w:pPr><w:keepNext/><w:spacing w:before="240" w:after="80"/>'
             '<w:outlineLvl w:val="1"/></w:pPr>')
    + _style("Note", "Note", 18, extra='<w:pPr><w:spacing w:after="80"/></w:pPr><w:rPr><w:color w:val="4B5563"/></w:rPr>')
    + _style("TableText", "Table text", 16, extra='<w:pPr><w:spacing w:after="0"/></w:pPr>')
    + '<w:style w:type="table" w:styleId="ReportTable"><w:name w:val="Report table"/><w:tblPr><w:tblBorders>'
    + "".join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="D1D5DB"/>'
              for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
    + '</w:tblBorders><w:tblCellMar><w:left w:w="80" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar>'
    '</w:tblPr></w:style></w:styles>')
DOCX_BODY_TWIPS = 11906 - 2 * 1000
_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _x(text):
    return html.escape(clean(text), quote=False)


def _run(text, bold=False, size=None, colour=None):
    rpr = ("<w:b/>" if bold else "") + (f'<w:color w:val="{colour.lstrip("#").upper()}"/>' if colour else "") \
        + (f'<w:sz w:val="{size}"/>' if size else "")
    return f'<w:r>{"<w:rPr>" + rpr + "</w:rPr>" if rpr else ""}<w:t xml:space="preserve">{_x(text)}</w:t></w:r>'


def _p(runs, style=None, after=None, keep=False):
    ppr = (f'<w:pStyle w:val="{style}"/>' if style else "") + ("<w:keepNext/>" if keep else "") \
        + (f'<w:spacing w:after="{after}"/>' if after is not None else "")
    return f'<w:p>{"<w:pPr>" + ppr + "</w:pPr>" if ppr else ""}{"".join(runs)}</w:p>'


def _para(text, style=None, bold=False):
    return _p([_run(text, bold)], style)


def _cell(paras, width, fill=None, left=None, shade=None):
    tcpr = f'<w:tcW w:w="{width}" w:type="dxa"/>'
    if left:
        tcpr += f'<w:tcBorders><w:left w:val="single" w:sz="36" w:space="0" w:color="{left.lstrip("#").upper()}"/></w:tcBorders>'
    if shade:
        val, colour, f = shade
        tcpr += f'<w:shd w:val="{val}" w:color="{colour}" w:fill="{f.lstrip("#").upper()}"/>'
    elif fill:
        tcpr += f'<w:shd w:val="clear" w:color="auto" w:fill="{fill.lstrip("#").upper()}"/>'
    return f'<w:tc><w:tcPr>{tcpr}</w:tcPr>{"".join(paras) or "<w:p/>"}</w:tc>'


def _grid(rows, widths, style="ReportTable", height=None):
    """A table from rows of ready-made cells."""
    trpr = "<w:trPr><w:cantSplit/>" + (f'<w:trHeight w:val="{height}" w:hRule="exact"/>' if height else "") + "</w:trPr>"
    look = f'<w:tblStyle w:val="{style}"/>' if style else ""
    return (f'<w:tbl><w:tblPr>{look}<w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/>'
            '</w:tblPr><w:tblGrid>' + "".join(f'<w:gridCol w:w="{w}"/>' for w in widths) + "</w:tblGrid>"
            + "".join(f"<w:tr>{trpr}{''.join(r)}</w:tr>" for r in rows) + "</w:tbl>")


def _docx_table(headers, rows, widths):
    tw = [max(300, int(w * DOCX_BODY_TWIPS)) for w in widths]
    out = ['<w:tbl><w:tblPr><w:tblStyle w:val="ReportTable"/><w:tblW w:w="5000" w:type="pct"/>'
           '<w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>' + "".join(f'<w:gridCol w:w="{w}"/>' for w in tw)
           + "</w:tblGrid>"]

    def row(cells, header):
        trpr = "<w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>" if header else "<w:trPr><w:cantSplit/></w:trPr>"
        shade = '<w:shd w:val="clear" w:color="auto" w:fill="F3F4F6"/>' if header else ""
        return ("<w:tr>" + trpr + "".join(
            f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{shade}</w:tcPr>'
            f'<w:p><w:pPr><w:pStyle w:val="TableText"/></w:pPr><w:r>{"<w:rPr><w:b/></w:rPr>" if header else ""}'
            f'<w:t xml:space="preserve">{_x(c)}</w:t></w:r></w:p></w:tc>' for c, w in zip(cells, tw)) + "</w:tr>")

    out.append(row(headers, True))
    out += [row(r, False) for r in rows]
    out.append("</w:tbl>")
    return "".join(out)


def _docx_qr(size_emu=1188720):
    return (f'<w:p><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{size_emu}" '
            f'cy="{size_emu}"/><wp:docPr id="1" name="QR code" descr="QR code for {_x(REPO_URL)}"/>'
            '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData '
            'uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic '
            'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="1" '
            'name="qr.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rId3"/><a:stretch>'
            f'<a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{size_emu}" '
            f'cy="{size_emu}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic>'
            '</a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>')


def _docx_reader(kind, data):
    W = DOCX_BODY_TWIPS
    if kind == "meta":
        return _p([_run(data, True, 18, MUTED)], after=40)
    if kind == "chips":
        return _p([_run("   \u00b7   ".join(data), size=17)], after=60) + \
            _grid([[_cell([_p([], after=0)], W, fill=SAFFRON)]], [W], style=None, height=80)
    if kind == "hero":
        h = data
        k1 = [_p([_run(h["kpi"][0], True, 56, AMBER)], after=0), _p([_run(h["kpi"][1], True, 20, AMBER)], after=0),
              _p([_run(h["kpi"][2], size=17, colour=AMBER)])]
        k2 = [_p([_run(str(h["open"]), True, 56)], after=0), _p([_run(f"of {h['total']} checks still open", True, 20)])]
        out = [_grid([[_cell(k1, W // 2, fill="#fff7ed", left=AMBER), _cell(k2, W - W // 2, fill="#f9fafb", left=MUTED)]],
                     [W // 2, W - W // 2]),
               _p([_run(h["headline"], True, 24)], after=40), _p([_run(h["sub"], size=19, colour=MUTED)])]
        segs = [(k, n) for k, _l, n in h["segments"] if n]
        total = max(1, sum(n for _k, n in segs))
        widths = [max(20, int(W * n / total)) for _k, n in segs]
        if segs:
            out.append(_grid([[_cell([_p([], after=0)], w, shade=DOCX_SHADE[k]) for (k, _n2), w in zip(segs, widths)]],
                             widths, height=300))
        out.append(_p([_run(f"{lab} {n}    ", size=18) for _k, lab, n in h["segments"]]
                      + [_run("(bar patterns: solid, stripes, dots, plain, lines)", size=16, colour=MUTED)]))
        out += [_p([_run(NO_SCORE, size=17, colour=MUTED)], after=40), _p([_run(h["cited"], size=17, colour=MUTED)])]
        return "".join(out)
    if kind == "jobs":
        rows = []
        for n, j in enumerate(data, 1):
            colour = DOCX_COLOUR[j["state"]]
            rows.append([_cell([
                _p([_run(DOCX_SYMBOL[j["state"]] + " ", True, 22, colour), _run(f"{n}. {j['title']}", True, 24)], after=40),
                _p([_run(j["why"], size=19)], after=60),
                _p([_run("Who: ", True, 18), _run(j["who"], size=18)]
                   + ([_run("    Effort: ", True, 18), _run(j["effort"], size=18)] if j["effort"] else []), after=40),
                _p([_run("\u2610 Done when: ", True, 18), _run(j["done_when"], size=18)])], W, left=colour)])
        return _grid(rows, [W]) + _p([], after=0)
    if kind == "areas":
        w = W // 3
        rows = []
        for i in range(0, len(data), 3):
            cells = [_cell([_p([_run(a["name"], True, 18)], after=20),
                            _p([_run(DOCX_SYMBOL[a["state"]] + " " + STATE_LABEL[a["state"]], True, 17,
                                     DOCX_COLOUR[a["state"]])], after=20),
                            _p([_run(a["line"], size=15, colour=MUTED)], after=0)], w) for a in data[i:i + 3]]
            cells += [_cell([_p([], after=0)], w) for _ in range(3 - len(cells))]
            rows.append(cells)
        return _grid(rows, [w, w, w])
    if kind == "checks":
        out = []
        for j in data:
            src = f"Who: {j['who']}" + (f" · Effort: {j['effort']}" if j["effort"] else "") + (
                f" · Official guidance: {j['guidance']}" if j["guidance"] else "")
            out.append(_p([_run("\u2610  " + j["title"], True, 21)] + ([_run("   Top job", True, 16, AMBER)] if j["top"] else []),
                          after=20, keep=True))
            out.append(_p([_run(j["why"], size=19)], after=20, keep=True))
            if j["say_done"]:
                out.append(_p([_run("Done when: " + j["done_when"], True, 18)], after=20, keep=True))
            out.append(_p([_run(src, size=16, colour=MUTED)], after=140))
        return "".join(out)
    if kind == "passed":
        return "".join(_p([_run(DOCX_SYMBOL["pass"] + "  ", True, 20, GREEN), _run(p["text"], True, 19)]
                          + ([_run("   Official guidance: " + p["guidance"], size=16, colour=MUTED)] if p["guidance"] else []),
                          after=80) for p in data)
    if kind == "closing":
        links = []
        for n, u in enumerate(data["links"], 1):
            links.append(_p([f'<w:hyperlink r:id="rDoc{n}"><w:r><w:rPr><w:color w:val="1E40AF"/><w:u w:val="single"/>'
                             f'</w:rPr><w:t>{_x(u.split("//", 1)[1])}</w:t></w:r></w:hyperlink>'], after=20))
        text = [_p([_run(data["title"], True, 26)], after=60), _p([_run(data["text"], size=19)], after=40)] + links \
            + [_p([_run(data["credit"], size=15, colour=MUTED)])]
        return _p([], after=200) + _grid([[_cell([_docx_qr()], 2200), _cell(text, W - 2200)]], [2200, W - 2200])
    return ""


def render_docx(model, detail="full"):
    body = []
    for b in outline(model, detail):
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
        else:
            body.append(_docx_reader(kind, b[1]))
    sect = ('<w:sectPr><w:footerReference w:type="default" r:id="rId2"/><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1000" w:right="1000" w:bottom="1000" '
            'w:left="1000" w:header="500" w:footer="500" w:gutter="0"/></w:sectPr>')
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
           f'<w:document xmlns:w="{W_NS}" xmlns:r="{R_NS}" xmlns:wp="{WP_NS}"><w:body>' + "".join(body) + sect
           + "</w:body></w:document>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", CONTENT_TYPES), ("_rels/.rels", ROOT_RELS),
                           ("word/_rels/document.xml.rels", DOC_RELS), ("word/styles.xml", STYLES),
                           ("word/document.xml", doc), ("word/footer1.xml", _docx_footer(model)),
                           ("word/_rels/footer1.xml.rels", FOOTER_RELS), ("word/media/qr.png", qr_png())):
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data if isinstance(data, bytes) else data.encode("utf-8"))
    return buf.getvalue()


# ---------------------------------------------------------------- Markdown
def _md_cell(text):
    return _md_text(text).replace("|", "\\|").replace("\n", " ").strip() or "-"


def _md_text(text):
    """Escape the characters that would start Markdown structure or HTML in text taken from pages."""
    t = " ".join(clean(text).splitlines()).replace("\\", "\\\\")
    for ch in "<>[]`*_":
        t = t.replace(ch, "\\" + ch)
    return re.sub(r"^(\s*)([#=~]|[+-](?=[\s-]))", r"\1\\\2", re.sub(r"^(\s*\d{1,9})([.)]\s)", r"\1\\\2", t))


MD_SYMBOL = {"pass": "\u2713", "work": "\u25b2", "bad": "\u2716", "open": "?"}


def _md_reader(kind, data):
    t = _md_text
    if kind == "meta":
        return t(data)
    if kind == "chips":
        return " · ".join(t(c) for c in data)
    if kind == "hero":
        h = data
        return "\n\n".join([
            f"**{h['kpi'][0]}{': ' if h['blocked'] else ' '}{h['kpi'][1]}** ({h['kpi'][2]}) · **{h['open']} of {h['total']} checks still open**",
            f"**{t(h['headline'])}** {t(h['sub'])}",
            "| " + " | ".join(t(lab) for _k, lab, _n2 in h["segments"]) + " |\n|" + "---|" * len(h["segments"])
            + "\n| " + " | ".join(str(n) for _k, _l, n in h["segments"]) + " |",
            "> " + t(NO_SCORE) + " " + t(h["cited"])])
    if kind == "jobs":
        return "\n\n".join(
            f"### {n}. {t(j['title'])}\n\n{t(j['why'])}\n\n- **Who:** {t(j['who'])}"
            + (f" · **Effort:** {t(j['effort'])}" if j["effort"] else "") + f"\n- [ ] **Done when:** {t(j['done_when'])}"
            for n, j in enumerate(data, 1))
    if kind == "areas":
        return "| Area | Status | Counts |\n|---|---|---|\n" + "\n".join(
            f"| {_md_cell(a['name'])} | {MD_SYMBOL[a['state']]} {STATE_LABEL[a['state']]} | {_md_cell(a['line'])} |" for a in data)
    if kind == "checks":
        return "\n".join(
            f"- [ ] **{t(j['title'])}**" + (" (top job)" if j["top"] else "") + f": {t(j['why'])}"
            + (f" Done when: {t(j['done_when'])}" if j["say_done"] else "")
            + f" *Who: {t(j['who'])}" + (f" · Effort: {t(j['effort'])}" if j["effort"] else "")
            + (f" · Official guidance: {t(j['guidance'])}" if j["guidance"] else "") + "*" for j in data)
    if kind == "passed":
        return "\n".join(f"- {MD_SYMBOL['pass']} {t(p['text'])}" + (f" *Official guidance: {t(p['guidance'])}*" if p["guidance"] else "")
                         for p in data)
    if kind == "closing":
        return (f"## {t(data['title'])}\n\n{t(data['text'])} "
                + " · ".join(f"[{u.split('//', 1)[1]}]({u})" for u in data["links"]) + f"\n\n> {t(data['credit'])}")
    return ""


def render_markdown(model, detail="full"):
    out = []
    for b in outline(model, detail):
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
        else:
            out.append(_md_reader(kind, b[1]))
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


def safe_cell(value):
    """A spreadsheet-safe cell: text that could start a formula gets a leading single quote. Leading spaces or
    line breaks do not hide a formula: " =1+1" and "\\n=1+1" are quoted too."""
    s = clean(value)
    if s.startswith(FORMULA_START) or s.lstrip().startswith(FORMULA_START[:4]):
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


# ---------------------------------------------------------------- the check book
# One page for each check that got an answer: the question, what we found, the proof (dated pictures from the proof
# folder of seo_scan.py --browser, and what the scan measured), what to do and the official page behind it. It is made
# only when --formats names "book": book.html, one file with its pictures inside, and book.pdf when a browser is
# installed. Like every other report it loads nothing from the network and gives real counts, no score and no grade.
BOOK_LABEL = {"FAIL": "Problem", "WARN": "To improve", "PASS": "Passed", "INFO": "Note", "OPEN": "Still open",
              "NOT-APPLICABLE": "Does not apply"}
BOOK_MEANS = {"FAIL": "It does not work. Fix it first.", "WARN": "Something should change.", "PASS": "It works.",
              "INFO": "Good to know. No fault.", "OPEN": "Nobody could see it in this audit, so nothing is claimed.",
              "NOT-APPLICABLE": "The check is for another kind of website."}
BOOK_METHODS = {"MODEL-REVIEW": "the page review", "OWNER-DATA": "the owner's data", "FIELD-DATA": "the data of real visitors",
                "LIVE-SEARCH": "a live search", "RENDER": "the browser test"}
BOOK_LEAD = {"FAIL": "This does not work. The table shows what the test found.", "WARN": "This should be better. The table shows what the test found.",
             "PASS": "Yes. The test found no fault here.", "INFO": "This is what the test found. It is not a fault by itself."}
BOOK_ICONS = {
    "FAIL": '<path d="M8 1h8l7 7v8l-7 7H8l-7-7V8z"/><path d="M8 8l8 8M16 8l-8 8" stroke="#fff" stroke-width="2.6"/>',
    "WARN": f'<circle cx="12" cy="12" r="12" fill="{SAFFRON}"/><path d="M12 5.5v8" stroke="#0a0a0a" stroke-width="3"/><circle cx="12" cy="17.6" r="1.8"/>',
    "PASS": f'<circle cx="12" cy="12" r="12"/><path d="M6.5 12.5l3.6 3.6 7.2-8" fill="none" stroke="{SAFFRON}" stroke-width="2.8"/>',
    "INFO": '<circle cx="12" cy="12" r="11" fill="#fff" stroke="#0a0a0a" stroke-width="1.6"/><path d="M12 10.5v7.5" stroke="#0a0a0a" stroke-width="2.6"/><circle cx="12" cy="7" r="1.6"/>',
    "OPEN": '<circle cx="12" cy="12" r="11" fill="#fff" stroke="#0a0a0a" stroke-width="1.6" stroke-dasharray="3 2"/><text x="12" y="17" text-anchor="middle" font-size="14" font-weight="700">?</text>',
    "NOT-APPLICABLE": '<circle cx="12" cy="12" r="11" fill="#fff" stroke="#0a0a0a" stroke-width="1.6"/><path d="M7 12h10" stroke="#0a0a0a" stroke-width="2.4"/>'}
OFFICIAL_TOOLS = (
    ("pagespeed", "PageSpeed Insights", "Google", "https://pagespeed.web.dev/analysis?url={}",
     "How fast a page is and how well it is built, on a phone and on a computer. When enough people visit, it also shows data from real visitors."),
    ("rich-results", "Rich Results Test", "Google", "https://search.google.com/test/rich-results?url={}",
     "Which special results Google can show for a page, and what is missing in its structured data."),
    ("schema-validator", "Schema Markup Validator", "Schema.org", "https://validator.schema.org/#url={}",
     "Whether the structured data on a page is written correctly, for every type and not only the ones Google uses."),
    ("structured-data-guide", "Structured data guide", "Google", "https://developers.google.com/search/docs/appearance/structured-data/search-gallery",
     "The list of special results in Google Search, with the rules for each one."))
WORD_LIST = (
    ("AI answers", "Answers that a search engine or an AI tool writes itself, with or without links to websites."),
    ("Cache", "A stored copy that makes the next visit faster."), ("Canonical address", "The one address that a page names as the right one."),
    ("Crawler", "A program that reads pages for a search engine or an AI tool. Also called a robot."),
    ("Index", "The list of pages that a search engine knows and can show."),
    ("Main part of the page (LCP)", "The largest picture or text on the first screen."),
    ("Meta description", "The short text that a page offers for search results."), ("Redirect", "A step that sends a visitor from one address to another."),
    ("robots.txt", "A small file with rules for crawlers."), ("Search Console", "Google's free tool for website owners."),
    ("Sitemap", "A file that lists the pages of a website."), ("Status 200, 301, 404", "Short answers of a server: the page opens, it has moved for good, it is not there."),
    ("Structured data", "Extra code that tells search engines what a page is about."))
BOOK_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'"
BOOK_CSS = f"""
@page{{size:176mm 250mm;margin:13mm 14mm 17mm;@bottom-left{{content:"SITE";font:8.5pt Arial,sans-serif;color:#444}}@bottom-right{{content:"Page " counter(page) " of " counter(pages);font:700 8.5pt Arial,sans-serif;color:#0a0a0a}}}}
@page dark{{margin:0;background:#0a0a0a;@bottom-left{{content:none}}@bottom-right{{content:none}}}}
*{{box-sizing:border-box;margin:0;padding:0}}body{{font:12.5pt/1.38 "Liberation Sans",Arial,"Noto Sans","Noto Sans Devanagari",sans-serif;color:#0a0a0a;background:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact}}a{{color:inherit}}
.pg{{break-before:page}}.dark{{page:dark;background:#0a0a0a;color:#fff;height:250mm;padding:18mm 16mm;overflow:hidden}}
h2{{font-size:28pt;line-height:1.08;letter-spacing:-.5pt;padding-bottom:4mm;margin-bottom:5mm;border-bottom:1.6mm solid {SAFFRON};overflow-wrap:anywhere}}h2.mid{{font-size:22pt;padding-bottom:3mm;margin-bottom:4mm}}h3{{font-size:18.5pt;line-height:1.15;margin:3mm 0 2.6mm}}h4{{font-size:11pt;margin:0 0 1mm}}
.lead{{font-size:14pt;margin-bottom:4mm}}.small{{font-size:10.5pt;color:#333;margin-top:3mm}}.mt{{margin-top:6mm}}ul,ol{{padding-left:6mm}}
.cover .top{{color:{SAFFRON};font-weight:700;font-size:16pt}}.cover h1{{font-size:44pt;letter-spacing:-1.2pt;line-height:1.02;margin:26mm 0 7mm;overflow-wrap:anywhere}}.cover h1.long{{font-size:27pt}}.cover .sub{{font-size:21pt;line-height:1.25}}
.cover dl{{margin-top:14mm;border-top:.6mm solid {SAFFRON}}}.cover dl div{{display:flex;justify-content:space-between;gap:6mm;border-bottom:.25mm solid #555;padding:3mm 0;font-size:13pt}}.cover dt{{color:#ddd;white-space:nowrap}}.cover dd{{font-weight:700;text-align:right}}.cover .by{{margin-top:16mm;font-size:13pt;font-weight:700}}
.op{{padding-top:62mm}}.op>p:first-child{{color:{SAFFRON};font-weight:700;font-size:17pt;margin-bottom:3mm}}.op h2{{font-size:38pt}}.op dl{{display:flex;flex-wrap:wrap;gap:5mm 9mm;margin-top:16mm}}.op dt{{font-size:34pt;font-weight:700;line-height:1}}.op dd{{font-size:12pt}}.op .o dt{{color:{SAFFRON}}}
svg.st{{width:8mm;height:8mm;flex:none;display:block}}.hd{{display:flex;align-items:center;gap:3mm;font-size:11pt}}.hd span{{flex:1;font-weight:700}}.hd small{{font-weight:400;color:#555;margin-left:3mm;font-size:9.5pt}}.hd em{{font-style:normal;font-weight:700;border:.4mm solid #0a0a0a;border-radius:5mm;padding:.6mm 4mm}}.hd .WARN{{background:{SAFFRON}}}.hd .PASS,.hd .FAIL{{background:#0a0a0a;color:#fff}}
.saw{{border-left:1.4mm solid {SAFFRON};padding-left:4mm;margin-bottom:4mm;font-size:13pt;line-height:1.36;overflow-wrap:anywhere}}
.pf{{display:flex;gap:5mm;align-items:flex-start;margin-bottom:3mm}}figure{{flex:1;min-width:0;break-inside:avoid;margin-bottom:3mm}}figure img{{display:block;max-width:100%;max-height:88mm;border:.3mm solid #999}}figure.phone{{flex:0 0 42mm}}.cut{{width:100%;background-size:100% auto;background-repeat:no-repeat;border:.3mm solid #999}}.sp figure.phone{{flex-basis:36mm}}
figcaption{{font-size:9pt;line-height:1.35;margin-top:1.2mm;color:#333;overflow-wrap:anywhere}}figcaption b{{color:#0a0a0a;display:block}}
table{{width:100%;border-collapse:collapse;font-size:10pt;line-height:1.28;margin-bottom:3mm}}caption{{text-align:left;font-size:9pt;color:#333;padding-bottom:1mm}}th{{text-align:left;border-bottom:.5mm solid #0a0a0a;padding:.8mm 1.4mm .8mm 0;font-size:9pt;vertical-align:bottom}}td{{border-bottom:.2mm solid #ccc;padding:1mm 1.4mm 1mm 0;vertical-align:top;overflow-wrap:anywhere}}.kv td:first-child{{width:42%;color:#333}}.kv td:last-child{{font-weight:600}}
.two{{display:grid;grid-template-columns:1fr 1fr;gap:6mm;border-top:.5mm solid #0a0a0a;padding-top:2.4mm;font-size:11pt;line-height:1.34;break-inside:avoid;break-before:avoid}}.ck .kv{{break-inside:avoid}}.two p{{margin-bottom:1mm}}.do p:first-of-type{{font-weight:600}}.ba a{{font-weight:700;display:block;margin-bottom:1mm;overflow-wrap:anywhere}}
.na{{display:flex;gap:4mm;border-bottom:.3mm solid #999;padding:3mm 0;break-inside:avoid}}.na>div{{flex:1;min-width:0}}.na b{{display:block;font-size:12.5pt;line-height:1.2;margin:.6mm 0}}.na p{{font-size:11pt;overflow-wrap:anywhere}}.na small{{font-size:9pt;color:#444}}
.rows a{{display:flex;align-items:center;gap:4mm;text-decoration:none;border-bottom:.3mm solid #999;padding:2.6mm 0;font-size:13.5pt;line-height:1.2;font-weight:700;break-inside:avoid}}.rows i{{background:{SAFFRON};border-radius:50%;width:9mm;height:9mm;line-height:9mm;text-align:center;font-style:normal;flex:none}}.rows span{{flex:1}}.rows em,.toc em,.ix em{{font-style:normal;font-weight:400;font-size:10.5pt;white-space:nowrap}}
.job{{border-bottom:.3mm solid #999;padding-bottom:2.6mm;break-inside:avoid}}.job>a{{border:0;padding-bottom:.6mm}}.job p{{padding-left:13mm;font-size:10.5pt}}.rows p a{{display:inline;border:0;padding:0;font-size:inherit;font-weight:400;text-decoration:underline}}
.toc a{{display:flex;justify-content:space-between;gap:4mm;text-decoration:none;border-bottom:.25mm solid #bbb;padding:1.7mm 0;font-size:12.5pt}}.toc a.b{{font-weight:700;border-bottom:.6mm solid {SAFFRON};padding-top:3mm}}.toc a.i{{padding-left:6mm}}
.ix a{{display:flex;gap:2.5mm;text-decoration:none;font-size:9.8pt;line-height:1.25;border-bottom:.2mm solid #ccc;padding:1.1mm 0;break-inside:avoid}}.ix svg.st{{width:4.2mm;height:4.2mm}}.ix b{{width:9mm;flex:none}}.ix span{{flex:1}}.ih{{border-bottom:.7mm solid {SAFFRON};padding:3mm 0 1mm;font-size:13pt;margin:0;break-after:avoid}}
.ky{{list-style:none;padding:0}}.ky li{{display:flex;gap:3.5mm;align-items:center;padding:1.8mm 0;border-bottom:.25mm solid #bbb}}.ky b{{width:38mm;flex:none}}.wd dt{{font-weight:700;margin-top:2.4mm}}.wd dd{{font-size:11.5pt;border-bottom:.25mm solid #bbb;padding-bottom:1.6mm}}.li li{{margin-bottom:1.8mm}}.num td{{text-align:right}}.num td:first-child,.num th:first-child{{text-align:left;font-weight:600}}.num th{{text-align:right}}.num .z{{color:#999}}.num .w{{background:{SAFFRON};font-weight:700}}.nd{{border-bottom:.3mm solid #999;padding:3mm 0;break-inside:avoid}}.nd b{{font-size:14pt}}.end{{display:flex;gap:6mm;align-items:center;margin-top:8mm;break-inside:avoid}}.end svg{{flex:none}}.end p{{overflow-wrap:anywhere;font-size:10.5pt}}
@media screen{{body{{background:#e9e5dd;padding:4mm 0}}.pg,.dark{{width:min(176mm,96vw);margin:0 auto 5mm;background:#fff;padding:13mm min(14mm,5vw);box-shadow:0 1px 6px rgba(0,0,0,.25)}}.dark{{background:#0a0a0a;height:auto;min-height:200mm}}}}
@media screen and (max-width:640px){{.pf,.two{{display:block}}.two section+section{{margin-top:4mm}}.cover h1{{font-size:30pt}}h2{{font-size:22pt}}.op h2{{font-size:28pt}}table{{font-size:9.5pt}}figure.phone{{max-width:60%}}}}
"""


def load_proof(folder):
    """proof.json and its pictures. Only picture files that stand in the folder itself are read, and only real JPEG,
    PNG or WebP data."""
    if not folder:
        return {"pages": [], "pictures": []}
    data, _digest = em.load_json(os.path.join(folder, "proof.json"), "proof.json")
    if not isinstance(data, dict) or data.get("kind") != "proof" or not all(isinstance(data.get(k), list) for k in ("pages", "pictures")):
        raise em.ModelError(["proof.json: it is not a proof list written by seo_scan.py or --add-picture"])
    pics = []
    for i, p in enumerate(data["pictures"]):
        name = p.get("file") if isinstance(p, dict) else None
        path = os.path.join(folder, str(name))
        if not isinstance(name, str) or name != os.path.basename(name) or os.path.islink(path) or not os.path.isfile(path):
            raise em.ModelError([f"proof.json: pictures[{i}] names no picture file in the folder"])
        if not isinstance(p.get("checks") or [], list) or not _known_time(p.get("taken_at")):
            raise em.ModelError([f"proof.json: pictures[{i}] needs a list of checks and the time it was taken, for example 2026-12-27T10:47:11+05:30"])
        pics.append(dict(p, _src=_picture_data(path)))
    return {"pages": [p for p in data["pages"] if isinstance(p, dict) and isinstance(p.get("views"), dict)], "pictures": pics,
            "site": data.get("site")}


def _same_audit(data, manifest):
    """Refuses pictures of another website, and returns a line for the user when this tool took pictures before the
    scan started. Pictures added by hand can be older."""
    import seo_http
    host = lambda url: seo_http.bare_host(seo_http.safe_host(str(url or "")) or "")   # noqa: E731
    site, target = data.get("site"), host(manifest["inputs"]["target"])
    if site and target and site != target:
        raise em.ModelError([f"proof.json: the pictures show {seo_http.cap(str(site), 80)}, but the scan is about {target}. Use the folder of this audit"])
    start = manifest["started_at"]
    if not _known_time(start):
        return []
    old = [p for p in data["pictures"] if "tool" not in p
           and datetime.datetime.fromisoformat(p["taken_at"]) < datetime.datetime.fromisoformat(start)]
    return [f"NOTE: {len(old)} of the {len(data['pictures'])} pictures were taken before this scan started. "
            "Check that they belong to this audit."] if old else []


PICTURE_KINDS = ((b"\xff\xd8\xff", "jpeg", ".jpg"), (b"\x89PNG\r\n\x1a\n", "png", ".png"), (b"RIFF", "webp", ".webp"))
MAX_PICTURE = 8 * 1024 * 1024


def _picture_kind(data):
    return next(((m, end) for magic, m, end in PICTURE_KINDS if data.startswith(magic) and (m != "webp" or data[8:12] == b"WEBP")), None)


def _picture_data(path):
    with open(path, "rb") as f:
        data = f.read(MAX_PICTURE + 1)
    kind = _picture_kind(data)
    if not kind or len(data) > MAX_PICTURE:
        raise em.ModelError([f"{os.path.basename(path)}: not a JPEG, PNG or WebP picture of at most 8 MB"])
    return f"data:image/{kind[0]};base64,{base64.b64encode(data).decode()}"


def _picture_size(src):
    """(width, height) in pixels of a PNG or JPEG data address; None for anything else."""
    size = _header_size(src)
    return size if size and min(size) > 0 else None


def _header_size(src):
    data = base64.b64decode(src.split(",", 1)[1])
    if data.startswith(b"\x89PNG") and len(data) > 24:
        return struct.unpack(">II", data[16:24])
    i = 2
    while data.startswith(b"\xff\xd8") and i + 9 < len(data) and data[i] == 0xFF:
        if data[i + 1] in (0xC0, 0xC1, 0xC2):
            return struct.unpack(">HH", data[i + 5:i + 9])[::-1]
        i += 2 + struct.unpack(">H", data[i + 2:i + 4])[0]
    return None


def _known_time(value):
    try:
        return datetime.datetime.fromisoformat(value).tzinfo is not None
    except (TypeError, ValueError):
        return False


def _zone(text):
    m = re.fullmatch(r"([+-])([01][0-9]):([0-5][0-9])", text or "")
    if not m:
        raise em.ModelError(["--utc-offset must look like +05:30 or -04:00"])
    return datetime.timezone((1 if m.group(1) == "+" else -1) * datetime.timedelta(hours=int(m.group(2)), minutes=int(m.group(3))))


def add_picture(a):
    """--add-picture: copy one picture (for example of an official test tool, or one the owner sent) into the proof
    folder and write it into proof.json with its page, time and checks."""
    if not a.proof or not a.page or not _known_time(a.taken_at):
        raise em.ModelError(["--add-picture needs --proof, --page and --taken-at (with the time zone, for example 2026-12-27T10:47:11+05:30)"])
    checks = [c.strip().upper() for c in (a.checks or "").split(",") if c.strip()]
    unknown = [c for c in checks if c not in em.load_catalogue()["website"]]
    if unknown:
        raise em.ModelError([f"--checks: unknown check(s) {', '.join(unknown)}"])
    try:
        with open(a.add_picture, "rb") as f:
            data = f.read(MAX_PICTURE + 1)
    except OSError as e:
        raise em.ModelError([f"the picture cannot be read ({type(e).__name__})"])
    kind = _picture_kind(data)
    if not kind or len(data) > MAX_PICTURE:
        raise em.ModelError(["the picture must be a JPEG, PNG or WebP file of at most 8 MB"])
    import seo_http   # only here and for the PDF: the other formats need no other module
    proof = seo_http.Proof(a.proof)
    name = proof.new_file(kind[1])
    em.write_bytes_atomic(os.path.join(a.proof, name), data, False)
    proof.data["pictures"].append({"file": name, "page": a.page, "view": "", "taken_at": a.taken_at, "caption": a.caption or "Picture",
                                   "checks": checks, "marked": False, "from": a.picture_from or "added by hand",
                                   "tool": a.official_tool or ""})
    proof.save()
    return name


def _book_rows(values, most=14):
    """A scan result's values as rows of plain words. Lists are shortened, and the row says so."""
    most_items = 6
    def words(v, depth=0):
        if v is None:
            return "not known"
        if isinstance(v, bool):
            return "yes" if v else "no"
        if isinstance(v, dict):
            return "; ".join(f"{k.replace('_', ' ')}: {words(x, depth + 1)}" for k, x in list(v.items())[:8]) or "none"
        if isinstance(v, list):
            return "none" if not v else (", " if not any(isinstance(x, (dict, list)) or len(str(x)) > 30 for x in v) else "; " if depth else "\n").join(
                words(x, depth + 1) for x in v[:most_items]) + (f" and {len(v) - most_items} more" if len(v) > most_items else "")
        return str(v)
    skip = ("tested_in", "browser", "pages_opened")
    return [(k.replace("_", " ").capitalize(), _short(words(v), 380)) for k, v in list(values.items()) if k not in skip][:most]


def _sources_of(fid, cat):
    """[(name, address)] of the official or standard pages behind a check, at most three."""
    if "urls" not in _SOURCES:
        try:
            with open(os.path.join(em._ref_dir(), "sources.csv"), encoding="utf-8") as f:
                _SOURCES["urls"] = {r["ref"]: (r["source"], r["url"]) for r in csv.DictReader(f)}
        except OSError:
            _SOURCES["urls"] = {}
    row = cat["website"].get(fid) or {}
    return [_SOURCES["urls"][r] for r in re.split(r"[^0-9]+", row.get("source_refs") or "") if r in _SOURCES["urls"]][:3]


def _capital(text):
    """A capital first letter for a sentence; an address, a file name or a word such as "llms.txt" stays as it is."""
    word = text.split(" ", 1)[0]
    return text if re.search(r"[./_<=]\w|[A-Z]", word) else text[:1].upper() + text[1:]


class _Book:
    def __init__(self, model, proof, zone=None, pages=None):
        self.m, self.proof, self.zone, self.pages = model, proof, zone, pages or {}
        self.cat, self.man, self.R = em.load_catalogue(), model["manifest"], reader(model)
        self.obs = {o["obs_id"]: o for o in model["observations"]}
        self.found = {f["factor_id"]: f for f in model["findings"] if f["catalogue"] == "website"}
        self.target = self.man["inputs"].get("target") or ""
        self.host = re.sub(r"^https?://", "", self.target).split("/", 1)[0] or "Website"
        self.names, self.sources, self.styles = dict(AREAS), {}, {}
        self.order = [(n, code) for n, (code, _name) in enumerate(AREAS, 1)]
        self.numbers = {}
        for code, _name in AREAS:
            for fid, row in self.cat["website"].items():
                if row["category"].startswith(code):
                    self.numbers[fid] = len(self.numbers) + 1

    e = staticmethod(lambda s: html.escape(clean(s), quote=True))

    def iso(self, iso):
        if self.zone:
            try:
                return datetime.datetime.fromisoformat(iso).astimezone(self.zone).isoformat()
            except (TypeError, ValueError):
                pass
        return iso

    def time(self, iso):
        return _plain_time(self.iso(iso))

    def icon(self, st):
        return f'<svg class="st" viewBox="0 0 24 24" role="img" aria-label="{BOOK_LABEL[st]}">{BOOK_ICONS[st]}</svg>'

    def page_of(self, anchor):
        n = self.pages.get(anchor)
        return f"<em>Page {n}</em>" if n else "<em></em>"

    def state(self, fid):
        f = self.found.get(fid)
        return "OPEN" if f is None or f["status"] == "NOT-VERIFIABLE" else f["status"]

    def question(self, fid):
        q = em.plain_words(fid, self.cat).get("check") or self.cat["website"][fid]["parameter"]
        q = re.sub(r"^Background: ", "", q)
        return q[:1].upper() + q[1:]

    def image(self, p, note, tall):
        """One picture, at most `tall` mm high. Its data stands once in the page's style, however often it is shown."""
        size = _picture_size(p["_src"])
        if not size:
            return f'<img src="{p["_src"]}" alt="{self.e(note)}">'
        w, h = size
        return f'<div class="cut {self.css(p)}" role="img" aria-label="{self.e(note)}" style="aspect-ratio:{w}/{h};width:min(100%,{tall * w / h:.1f}mm)"></div>'

    def css(self, p):
        name = "pic" + re.sub(r"[^0-9a-z]", "", p["file"].lower())
        self.styles[name] = f'.{name}{{background-image:url({p["_src"]})}}'
        return name

    def figure(self, p, tall=88):
        view = {"phone": " phone"}.get(p.get("view"), "")
        note = (p.get("caption") or "Picture") + (" (marked in orange)" if p.get("marked") else "")
        who = f' Source: {p["from"]}.' if p.get("from") else ""
        return (f'<figure class="shot{view}">{self.image(p, note, tall)}<figcaption><b>{self.e(note)}</b>'
                f'{self.e("Taken " + self.time(p["taken_at"]) + "." + who)}<br>{self.e(p.get("page") or "")}</figcaption></figure>')

    def pictures(self, fid, words):
        own = [p for p in self.proof["pictures"] if fid in (p.get("checks") or [])]
        if not own:       # a page that the evidence names, when the browser took its picture
            named = {u.rstrip("/.,;:") for u in re.findall(r"https?://[^\s<>\"')\]]+", words)}
            own = [p for p in self.proof["pictures"] if not p.get("marked") and not p.get("tool") and p.get("view") == "computer"
                   and (p.get("page") or "").rstrip("/") in named and p.get("caption", "").startswith("The page on")][:1]
        own.sort(key=lambda p: p.get("view") == "phone")
        return own[:2]

    def basis(self, fid):
        src = _sources_of(fid, self.cat)
        for name, url in src:
            self.sources[url] = name
        return ('<section class="ba"><h4>Based on</h4>' + "".join(f'<a href="{self.e(u)}" rel="noopener noreferrer">{self.e(n)}</a>' for n, u in src)
                + ("" if src else "<p>The judgement of this audit. No official page is named for it.</p>") + "</section>")

    def do(self, f):
        p = _plain_of(f, self.cat)
        if f["status"] not in ("FAIL", "WARN"):
            return '<section class="do"><h4>What to do</h4><p>Nothing.</p></section>'
        who = p.get("who") or WHO_FROM_ROLE.get(f["owner_role"], "Owner")
        fix = p.get("job") or p.get("fix") or ""
        more = f["fix"] if f["source"] != "scanner" and f["fix"] and f["fix"] != fix else ""
        return ('<section class="do"><h4>What to do</h4>' + f"<p>{self.e(fix)}</p>" + (f"<p>{self.e(_short(more, 400))}</p>" if more else "")
                + f"<p>Who: {self.e(who)}" + (f". Effort: {self.e(p['effort'])}" if p.get("effort") else "") + "</p>"
                + (f"<p>Done when: {self.e(p['done_when'])}</p>" if p.get("done_when") else "") + "</section>")

    def check(self, fid):
        f, e = self.found[fid], self.e
        group = [self.obs[i] for i in f["evidence_ids"] if i in self.obs]
        scan = [o for o in group if o["kind"] == "scanner-result" and o["values"]]
        told = [o for o in group if o["kind"] == "model-finding"]
        saw = (f["what_we_saw"] or "").strip()
        plain = _plain_of(f, self.cat)
        lead = "" if saw.startswith(("{", "[")) else _first_sentences(_plain_text(_SOURCE_FIRST.sub("", saw)), 420)
        rule = ""
        if scan and not told:     # the scan's own note says how it judged; the answer itself comes first, in plain words
            lead, rule = BOOK_LEAD[f["status"]], re.sub("|".join(BOOK_METHODS), lambda m: BOOK_METHODS[m.group(0)], lead)
        lead = _capital(lead or BOOK_LEAD[f["status"]])
        proof, issue = "", f["status"] in ("FAIL", "WARN")
        pics = self.pictures(fid, " ".join(str(o["values"].get("evidence") or "") + " " + str(o.get("note") or "") for o in told))
        if pics:
            proof += '<div class="pf">' + "".join(self.figure(p, 48 if issue else 58 if told else 76) for p in pics) + "</div>"
        for o in scan[:1]:
            how = "Browser test" if o["values"].get("tested_in") == "browser" else "Automatic scan"
            rows = _book_rows(o["values"], 14 if not pics else 4 if issue else 6)
            if rows:
                proof += (f'<table class="kv"><caption>{how}, {e(self.time(o["observed_at"]))}</caption>' + "".join(
                    f"<tr><td>{e(a)}</td><td>{e(b).replace(chr(10), '<br>')}</td></tr>" for a, b in rows) + "</table>")
        for o in told[:1]:
            words = str(o["values"].get("evidence") or "").strip()
            source = _SOURCE_FIRST.match(words)
            if source and _capital(_plain_text(words[source.end():])) == lead:     # the answer above already says it: name only the source
                words = source.group(0).strip(" :,.-")
            words = _capital(_plain_text(words))
            if words and words != lead:
                proof += f'<table class="kv"><caption>Where we saw it</caption><tr><td colspan="2">{e(_short(words, 700))}</td></tr></table>'
        if not proof and "://" not in lead:
            proof = '<p class="small">This is a note. No picture, test result or page address was recorded for it.</p>'
        why = f'<p class="small">Why it matters: {e(plain["why"])}</p>' if plain.get("why") else ""
        if rule:
            why = f'<p class="small">About this test: {e(rule)}</p>' + why
        return (f'<article class="pg ck" id="{fid}"><header class="hd">{self.icon(f["status"])}<span>Check {self.numbers[fid]} of {len(self.numbers)}'
                f'<small>{fid}</small></span><em class="{f["status"]}">{BOOK_LABEL[f["status"]]}</em></header><h3>{e(self.question(fid))}</h3>'
                f'<div class="saw">{e(lead)}{why}</div>{proof}<div class="two">{self.do(f)}{self.basis(fid)}</div></article>')

    def card(self, fid, st):
        row, f = self.cat["website"][fid], self.found.get(fid)
        for name, url in _sources_of(fid, self.cat)[:1]:
            self.sources[url] = name
        if st == "OPEN":
            words = _capital(_short(_plain_text(f["exception_reason"]), 260)) if f else ""
            need, how = (TRIED_REASON if f else OPEN_REASON).get(
                _tried_method(fid, row.get("check_method")) if f else row.get("check_method"), ("more checks", "Run the full audit"))
            if not words or words.startswith("Not available in this audit: "):     # no reason of its own: say the need once
                words = f"It needs {need}."
            words = f"{words} {how}."
        else:
            words = _capital(_short(_plain_text(f["exception_reason"] or f["what_we_saw"]), 320))
            words = "This website has nothing of this kind." if words.startswith(("{", "[")) or not words else words
        return (f'<div class="na" id="{fid}">{self.icon(st)}<div><small>Check {self.numbers[fid]} of {len(self.numbers)} · {fid}</small>'
                f"<b>{self.e(self.question(fid))}</b><p>{self.e(words)}</p></div></div>")

    def chapter(self, n, code):
        ids = [i for i, r in self.cat["website"].items() if r["category"].startswith(code)]
        count = {s: sum(1 for i in ids if self.state(i) == s) for s in BOOK_LABEL}
        name = self.names[code]
        rank = {"FAIL": 0, "WARN": 1}
        shown = sorted([i for i in ids if self.state(i) not in ("OPEN", "NOT-APPLICABLE")], key=lambda i: (rank.get(self.state(i), 2), self.numbers[i]))
        out = [f'<section class="dark op" id="c{n}"><p>Chapter {n}</p><h2>{self.e(name)}</h2><dl>' + "".join(
            f'<div class="{"o" if s in ("FAIL", "WARN") else ""}"><dt>{count[s]}</dt><dd>{BOOK_LABEL[s]}</dd></div>' for s in BOOK_LABEL if count[s]) + "</dl></section>"]
        out += [self.check(i) for i in shown]
        for st, title, lead in (("OPEN", "Still open", "Nobody could see these in this audit. They are not known to be fine."),
                                ("NOT-APPLICABLE", "Does not apply", "These checks are for other kinds of websites.")):
            cards = [self.card(i, st) for i in ids if self.state(i) == st]
            if cards:
                out.append(f'<section class="pg"><h2 class="mid">{title}: {self.e(name)}</h2><p class="lead">{lead}</p>{"".join(cards)}</section>')
        return "".join(out)

    def tools(self):
        link = urllib.parse.quote(self.target, safe="")
        out = ['<section class="pg" id="tools"><h2>Official test tools</h2><p class="lead">These free tools belong to Google and Schema.org. '
               "Their results are their own. This book gives no score.</p>"]
        have = {}
        for p in self.proof["pictures"]:
            if p.get("tool"):
                have.setdefault(p["tool"], []).append(p)
        for key, name, owner, url, what in OFFICIAL_TOOLS:
            url = url.format(link)
            line = ("The pictures are on the next pages." if have.get(key) else "Read it when you change the structured data of a page."
                    if key == "structured-data-guide" else "Not opened in this audit. Open the link, wait for the result and take a picture of it.")
            out.append(f'<div class="nd"><b>{self.e(name)}</b> <small>by {owner}</small><p>{self.e(what)}</p>'
                       f'<p class="small"><a href="{self.e(url)}" rel="noopener noreferrer">{self.e(_short(url, 120))}</a><br>{line}</p></div>')
        out.append("</section>")
        for key, name, _o, _u, _w in OFFICIAL_TOOLS:
            for p in have.get(key, []):
                out.append(self.long_picture(name, p))
        return "".join(out)

    def long_picture(self, name, p):
        """A tool's result, large enough to read: a long picture runs over several pages (at most five)."""
        w, h = _picture_size(p["_src"]) or (1, 1)
        step = int(w * 1.24)        # the part of the picture that fits on one page
        if w < 1 or h <= step:
            return f'<section class="pg big"><h2 class="mid">{self.e(name)}</h2>{self.figure(p, 185)}</section>'
        parts, css, out = min(5, -(-h // step)), self.css(p), []
        for i in range(parts):
            part = min(step, h - i * step)
            top = 100 * i * step / (h - part) if h > part else 0
            note = f'{p.get("caption") or name}, part {i + 1} of {parts}' + (" (the rest is not shown)" if i == 4 and h > 5 * step else "")
            out.append(f'<section class="pg big"><h2 class="mid">{self.e(name)}</h2><figure><div class="cut {css}" role="img" aria-label="{self.e(note)}" '
                       f'style="aspect-ratio:{w}/{part};background-position:0 {top:.3f}%"></div><figcaption><b>{self.e(note)}</b>'
                       f'{self.e("Taken " + self.time(p["taken_at"]) + ". Source: " + (p.get("from") or name) + ".")}<br>{self.e(p.get("page") or "")}</figcaption></figure></section>')
        return "".join(out)

    def site_pages(self):
        pages = self.proof["pages"]
        if not pages:
            return ""
        by = {p["file"]: p for p in self.proof["pictures"]}
        out = [f'<section class="dark op" id="pages"><p>Part 1</p><h2>The pages we opened</h2><p class="lead">{_n(len(pages), "page", "pages")}, '
               "on a phone screen and on a computer screen.</p></section>"]
        for p in pages:
            pc, ph = p["views"].get("computer") or {}, p["views"].get("phone") or {}
            facts = pc or ph
            pics = "".join(self.figure(by[p[k]], 78) for k in ("phone_picture", "computer_picture") if p.get(k) in by)
            rows = [("Title", facts.get("title")), ("Description", facts.get("description") or "none"), ("Main heading", "; ".join(facts.get("h1") or []) or "none"),
                    ("Main part appears", " and ".join(f"{v['main_part_ms'] / 1000:.1f} s {w}" for v, w in ((ph, "on the phone screen"), (pc, "on the computer screen")) if v.get("main_part_ms")) or "not measured"),
                    ("Size and files", f"{facts.get('kilobytes', 0)} KB, {facts.get('requests', 0)} files"), ("Links", facts.get("links")),
                    ("Fits a phone screen", "not measured" if not ph else "no" if ph.get("wider_by", 0) > 4 else "yes"),
                    ("Script errors", len(pc.get("script_errors") or [])), ("Files that failed", len(pc.get("failed_files") or []))]
            out.append(f'<section class="pg sp"><h2 class="mid">{self.e(_short(facts.get("title") or p.get("url"), 90))}</h2><div class="pf">{pics}</div>'
                       f'<table class="kv"><caption>Browser test, {self.e(self.time(p.get("opened_at")))}. One visit from this computer, not real visitors.</caption>'
                       + "".join(f"<tr><td>{a}</td><td>{self.e(b)}</td></tr>" for a, b in rows) + "</table></section>")
        return "".join(out)

    def job(self, n, group):
        """One job in "What to improve": its name with the page of its first check, then the other checks it settles."""
        f, plain = group[0], _plain_of(group[0], self.cat)
        row = (f'<a href="#{f["factor_id"]}"><i>{n}</i><span>{self.e(plain.get("job") or plain.get("fix") or f["title"])}</span>'
               f'{self.page_of(f["factor_id"])}</a>')
        if len(group) == 1:
            return row
        more = ", ".join(f'<a href="#{x}">check {self.numbers[x]}' + (f" (page {self.pages[x]})" if x in self.pages else "") + "</a>"
                         for x in (g["factor_id"] for g in group[1:]))
        return f'<div class="job">{row}<p>The same job also settles {more}.</p></div>'

    def tested_until(self):
        """The end of the scan, or the time of the last picture when that is later."""
        times = [self.man["finished_at"]] + [p["taken_at"] for p in self.proof["pictures"]]
        return max((t for t in times if _known_time(t)), key=datetime.datetime.fromisoformat, default=self.man["finished_at"])

    def html(self):
        e, R, man = self.e, self.R, self.man
        issues = sorted([f for f in self.found.values() if f["status"] in ("FAIL", "WARN")], key=em.issue_rank)
        total = {s: sum(1 for i in self.numbers if self.state(i) == s) for s in BOOK_LABEL}
        done = len(self.numbers) - total["OPEN"]
        chapters = "".join(self.chapter(n, code) for n, code in self.order)
        shots, marked = len(self.proof["pictures"]), any(p.get("marked") for p in self.proof["pictures"])
        cover = (f'<section class="dark cover"><p class="top">{REPORT_TITLE}</p><h1{" class=long" if len(self.host) > 18 else ""}>{e(self.host)}</h1>'
                 '<p class="sub">The check book.<br>Every check, one by one.</p><dl>'
                 f"<div><dt>{len(self.numbers)} checks</dt><dd>{done} answered, {total['OPEN']} still open</dd></div>"
                 f"<div><dt>Pictures</dt><dd>{shots or 'none in this audit'}</dd></div><div><dt>Tested</dt><dd>{e(self.time(man['started_at']))}</dd></div>"
                 + "".join(f"<div><dt>{e(a)}</dt><dd>{e(b)}</dd></div>" for a, b in [
                     ("Book made", _two_times(self.iso(man["generated_at"])))] + details(man)[2:4]) + f"</dl><p class=\"by\">Organic Visibility Audit Skill v{e(man['tool_version'])}<br>by Rudrabha Mukherjee</p></section>")
        parts = [("how", "How to read this book", ""), ("glance", "The result", ""), ("improve", "What to improve", ""), ("tools", "Official test tools", ""),
                 ("need", "What is still needed", "")] + ([("pages", "Part 1: The pages we opened", "b")] if self.proof["pages"] else []) + [
                 ("c1", f"Part 2: All {len(self.numbers)} checks", "b")] + [(f"c{n}", f"{n}. {self.names[c]}", "i") for n, c in self.order] + [
                 ("index", "Part 3: Lists at the end", "b"), ("index", "List of all checks", "i"), ("words", "Word list", "i"),
                 ("sources", "Official pages behind the checks", "i"), ("about", "How this was done", "i")]
        toc = '<nav class="pg toc" id="contents"><h2>Contents</h2>' + "".join(
            f'<a class="{c}" href="#{a}"><span>{e(t)}</span>{self.page_of(a)}</a>' for a, t, c in parts) + "</nav>"
        how = ('<section class="pg" id="how"><h2>How to read this book</h2><p class="lead">Each answered check has its own page, and all pages look the same.</p><ol class="li">'
               "<li><b>The question</b> we asked.</li><li><b>What we found.</b></li><li><b>The proof:</b> a dated picture, a test result, or the page where we saw it. A note without proof says so.</li>"
               "<li><b>What to do,</b> and who does it.</li><li><b>Based on:</b> the official page behind the check.</li></ol><h4 class=\"mt\">The answers</h4><ul class=\"ky\">"
               + "".join(f"<li>{self.icon(s)}<b>{BOOK_LABEL[s]}</b><span>{BOOK_MEANS[s]}</span></li>" for s in BOOK_LABEL) + "</ul></section>")
        head = "".join(f"<th>{BOOK_LABEL[s]}</th>" for s in BOOK_LABEL)
        body = ""
        for n, code in self.order:
            ids = [i for i, r in self.cat["website"].items() if r["category"].startswith(code)]
            cells = [(s, sum(1 for i in ids if self.state(i) == s)) for s in BOOK_LABEL]
            body += f'<tr><td><a href="#c{n}">{n}. {e(self.names[code])}</a></td>' + "".join(
                f'<td class="{"z" if not v else "w" if s in ("FAIL", "WARN") else ""}">{v}</td>' for s, v in cells) + "</tr>"
        body += "<tr><td>All chapters</td>" + "".join(f"<td><b>{total[s]}</b></td>" for s in BOOK_LABEL) + "</tr>"
        glance = (f'<section class="pg" id="glance"><h2>The result</h2><p class="lead">{e(R["hero"]["headline"])}</p><table class="num"><tr><th>Chapter</th>{head}</tr>{body}</table>'
                  f'<p class="small">{e(NO_SCORE)} {e(R["hero"]["sub"])}</p></section>')
        jobs = {}       # findings with the same job stand together, as in the short report
        for f in issues:
            jobs.setdefault(_plain_of(f, self.cat).get("job") or f["factor_id"], []).append(f)
        rows = "".join(self.job(n, group) for n, group in enumerate(jobs.values(), 1))
        first = "The most important point comes first."
        if len(jobs) < len(issues):
            first = f"{len(issues)} checks to fix, in {_n(len(jobs), 'job', 'jobs')}." + (" The most important job comes first." if len(jobs) > 1 else "")
        improve = (f'<section class="pg rows" id="improve"><h2>What to improve</h2><p class="lead">{first if issues else e(BLOCKED_NONE if R["blocked"] else "Nothing to fix from the checks that ran.")}</p>{rows}</section>')
        need = ('<section class="pg" id="need"><h2>What is still needed</h2><p class="lead">'
                + ("Some answers are only in your hands, and others need one more test. Each one is your choice. Never send a password.</p>" if R["open_groups"] else "Nothing. Every check has an answer.</p>")
                + "".join(f'<div class="nd"><b>{e(how_)}</b><p>{_n(count, "check is", "checks are")} open. {"It needs" if count == 1 else "They need"} {e(why)}.</p></div>' for count, why, how_ in R["open_groups"])
                + (f'<h4 class="mt">{e(_owner_ask(R["owner_open"])[0])}</h4><p>{e(_owner_ask(R["owner_open"])[1])}</p><ol class="li">'
                   + "".join(f"<li>{e(x)}</li>" for x in OWNER_STEPS) + "</ol>" if R["owner_open"] and not R["blocked"] else "") + "</section>")
        index = '<section class="pg ix" id="index"><h2>List of all checks</h2>' + "".join(
            f'<h4 class="ih">{n}. {e(self.names[code])}</h4>' + "".join(
                f'<a href="#{i}">{self.icon(self.state(i))}<b>{self.numbers[i]}</b><span>{e(self.question(i))}</span>{self.page_of(i)}</a>'
                for i, r in self.cat["website"].items() if r["category"].startswith(code)) for n, code in self.order) + "</section>"
        words = '<section class="pg" id="words"><h2>Word list</h2><dl class="wd">' + "".join(f"<dt>{e(a)}</dt><dd>{e(b)}</dd>" for a, b in WORD_LIST) + "</dl></section>"
        read, got = _pages_read(self.m), _reading(self.m)
        chosen = "" if not got else (
            f'<h4 class="mt">Which pages were read</h4><p>{e(got["line"])} {e(got["chosen"])}</p><table><tr>' + "".join(f"<th>{e(h)}</th>" for h in READ_TYPES)
            + "</tr>" + "".join("<tr>" + "".join(f"<td>{e(x)}</td>" for x in row) + "</tr>" for row in got["types"]) + "</table>"
            + ("<table><tr><th>Page</th><th>Why it was chosen</th></tr>" + "".join(f"<tr><td>{e(u)}</td><td>{e(w)}</td></tr>" for u, w in got["pages"]) + "</table>" if got["pages"] else ""))
        sources = ('<section class="pg" id="sources"><h2>Official pages behind the checks</h2><table><tr><th>Page</th><th>Address</th></tr>' + "".join(
            f'<tr><td>{e(n)}</td><td><a href="{e(u)}" rel="noopener noreferrer">{e(u)}</a></td></tr>' for u, n in sorted(self.sources.items(), key=lambda x: x[1].lower())) + "</table>" + chosen
            + ('<h4 class="mt">Pages read in this audit</h4><table><tr><th>Page</th><th>Read on</th></tr>' + "".join(f"<tr><td>{e(u)}</td><td>{e(d)}</td></tr>" for u, d, _i in read) + "</table>" if read else "") + "</section>")
        limits = [g["text"] for g in self.m["gaps"] if g["kind"] not in ("not-verifiable", "unassessed")]
        used = _methods_used(self.m)
        about = (f'<section class="pg" id="about"><h2>How this was done</h2><ul class="li"><li>Website: {e(self.target or "not recorded")}</li>'
                 f"<li>Tested: {e(self.time(man['started_at']))} to {e(self.time(self.tested_until()) if man['finished_at'] else 'not recorded')}</li>"
                 f"<li>Methods that gave a result: {e(', '.join(used) or 'none')}</li><li>{e(R['hero']['cited'])}</li>"
                 + (f"<li>{_n(shots, 'picture', 'pictures')}" + (". The orange boxes were added to show the place. Nothing else was changed.</li>" if marked else ", shown as saved.</li>") if shots else "<li>No picture was taken in this audit. The proof is what the scan measured and the pages that were read.</li>")
                 + "".join(f"<li>{e(_short(_plain_text(x), 300))}</li>" for x in limits[:12]) + "</ul>"
                 f'<p class="small">{e(SCOPE_NOTE)}</p><p class="small">{e(self.m["summary"]["no_ranking_promise"])}</p>'
                 f'<div class="end">{qr_svg(2)}<p>{e(brand_line(self.m))}<br><a href="{BRAND_URL}" rel="noopener noreferrer">{BRAND_URL}</a><br><a href="{REPO_URL}" rel="noopener noreferrer">{REPO_URL}</a></p></div></section>')
        part2 = f'<section class="dark op"><p>Part 2</p><h2>All {len(self.numbers)} checks</h2></section>'
        css = BOOK_CSS.replace('"SITE"', json.dumps(re.sub(r"[^A-Za-z0-9.:-]", "", self.host)))
        inside = (cover + toc + how + glance + improve + self.tools() + need + self.site_pages() + part2 + chapters + index + words + sources + about)
        return ('<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
                f'<meta http-equiv="Content-Security-Policy" content="{html.escape(BOOK_CSP, quote=False)}"><meta name="referrer" content="no-referrer">'
                f'<meta name="viewport" content="width=device-width, initial-scale=1"><title>{REPORT_TITLE}: {e(self.host)}, the check book</title><style>{css}{"".join(self.styles.values())}</style></head><body>'
                + inside + "</body></html>")


_PAGE_OBJ = re.compile(rb"(?m)^([0-9]+) 0 obj\s*<<[^>]*?/Type\s*/Page\b", re.S)


MAX_PRINTS = 5


def _page_numbers(pdf):
    """{anchor: page number} from the named places in a PDF that the browser wrote; {} when they cannot be read."""
    objects = {int(m.group(1)): m.end() for m in re.finditer(rb"(?m)^([0-9]+) 0 obj\b", pdf)}
    kids, todo, seen = [], [], set()
    root = re.search(rb"/Type\s*/Catalog\b.*?/Pages ([0-9]+) 0 R", pdf, re.S)
    if root:
        todo = [int(root.group(1))]
    while todo:
        n = todo.pop(0)
        if n in seen or n not in objects:
            continue
        seen.add(n)
        body = pdf[objects[n]:pdf.find(b"endobj", objects[n])]
        inner = re.search(rb"/Kids\s*\[(.*?)\]", body, re.S)
        if inner:
            todo = [int(x) for x in re.findall(rb"([0-9]+) 0 R", inner.group(1))] + todo
        else:
            kids.append(n)
    number = {n: i for i, n in enumerate(kids, 1)}
    out = {}
    for name, page in re.findall(rb"/([A-Za-z][A-Za-z0-9]*)\s*\[\s*([0-9]+) 0 R\s*/XYZ", pdf):
        if int(page) in number:
            out[name.decode()] = number[int(page)]
    return out


def book_pdf(render, browser_path=None):
    """The book as a PDF, printed by the installed browser with the network switched off. The first print shows on
    which page each check stands, the next one carries these numbers in the lists. The numbers can make a list longer
    and move the pages after it, so the book is printed again until every number is right."""
    import seo_http
    with seo_http.Browser(browser_path, offline=True) as b:
        def show(pages):
            path = os.path.join(b.profile, "book.html")
            with open(path, "w", encoding="utf-8") as f:
                f.write(render(pages))
            return b.print_file(path)
        pdf = show(None)
        pages = _page_numbers(pdf)
        for _ in range(MAX_PRINTS - 1):
            if not pages:
                break
            pdf, used = show(pages), pages
            pages = _page_numbers(pdf)
            if pages == used:
                break
        return pdf


def render_book(model, out_dir, proof=None, utc_offset=None, browser_path=None, overwrite=True):
    """Write book.html, and book.pdf when a browser is installed. Returns (files written, lines to tell the user)."""
    em.validate_model(model, em.load_catalogue())
    zone, data = _zone(utc_offset) if utc_offset else None, load_proof(proof)
    render, tell = lambda pages: _Book(model, data, zone, pages).html(), _same_audit(data, model["manifest"])   # noqa: E731
    os.makedirs(out_dir, exist_ok=True)
    em.write_bytes_atomic(os.path.join(out_dir, "book.html"), render(None).encode("utf-8", "replace"), overwrite)
    import seo_http
    try:
        em.write_bytes_atomic(os.path.join(out_dir, "book.pdf"), book_pdf(render, browser_path), overwrite)
    except seo_http.BROWSER_TROUBLE as e:
        return ["book.html"], tell + [f"book.pdf was not made: {e}. Open book.html in a browser, choose Print, then Save as PDF."]
    return ["book.html", "book.pdf"], tell


RENDERERS = {"html": render_html, "pdf": render_pdf, "docx": render_docx, "md": render_markdown,
             "json": render_json, "csv": render_csv}


def output_names(formats, detail="both"):
    """[(file name, format, detail)] for the chosen formats. The short report is report.<format> and the full report
    is report-full.<format>; JSON and CSV hold all the data, so they have one version."""
    out = []
    for fmt in formats:
        if fmt == BOOK:
            continue
        if fmt in ("json", "csv"):
            out.append((FILE_NAMES[fmt], fmt, None))
            if fmt == "csv":
                out.append(("coverage.csv", "coverage", None))
            continue
        for d in DETAILS if detail == "both" else (detail,):
            name = FILE_NAMES[fmt]
            out.append((name if d == "short" else name.replace("report.", "report-full."), fmt, d))
    return out


def render_all(model, out_dir, formats=FORMATS, overwrite=True, detail="both"):
    """Validate the model once, then write each requested format atomically. Returns the file names written.
    detail: "short", "full" or "both" (two files for each of HTML, PDF, DOCX and Markdown)."""
    em.validate_model(model, em.load_catalogue())
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for name, fmt, d in output_names(formats, detail):
        data = render_coverage_csv(model) if fmt == "coverage" else RENDERERS[fmt](model, d) if d else RENDERERS[fmt](model)
        em.write_bytes_atomic(os.path.join(out_dir, name), data, overwrite)
        written.append(name)
    return written


def parse_formats(text):
    fmts = [f.strip().lower() for f in (text or "").split(",") if f.strip()]
    bad = [f for f in fmts if f not in FORMATS + (BOOK,)]
    if bad or not fmts:
        raise em.ModelError([f"unknown format(s): {', '.join(bad) or '(none)'}; choose from {', '.join(FORMATS + (BOOK,))}"])
    return list(dict.fromkeys(fmts))


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser(description="Render one report model to HTML, PDF, DOCX, Markdown, JSON and CSV (offline).")
    ap.add_argument("--input", help="scan.json, findings.json or a report model")
    ap.add_argument("--out-dir", help="folder for the reports (created when missing)")
    ap.add_argument("--formats", default=",".join(FORMATS), help="comma-separated: " + ",".join(FORMATS) + "; and book (the check book: one page for each answered check)")
    ap.add_argument("--detail", choices=DETAILS + ("both",), default="both",
                    help="short: report.* with what most readers need; full: report-full.* with every check; both (default)")
    ap.add_argument("--coverage", help="coverage.json from coverage_check.py verify")
    ap.add_argument("--findings", help="findings.json (model findings)")
    ap.add_argument("--overwrite", action="store_true", help="replace report files that already exist in --out-dir")
    ap.add_argument("--proof", help="folder with pictures and proof.json from seo_scan.py --browser (for the book)")
    ap.add_argument("--utc-offset", help="time zone for the times in the reports, for example +05:30 (default: as recorded)")
    ap.add_argument("--ai-app", help="name of the AI app that runs the audit, shown at the start of every report")
    ap.add_argument("--ai-model", help="name of the AI model, as the app shows it (leave it out when it is not known)")
    ap.add_argument("--chat-start", action="store_true", help="print the first lines of the chat reply, with the time from this computer's clock, and stop")
    ap.add_argument("--browser-path", help="program file of the browser that prints book.pdf, when it is not found by itself")
    ap.add_argument("--add-picture", metavar="FILE", help="add one picture to the --proof folder and stop")
    ap.add_argument("--page", help="with --add-picture: the web address that the picture shows")
    ap.add_argument("--taken-at", help="with --add-picture: when it was taken, for example 2026-12-27T10:47:11+05:30")
    ap.add_argument("--checks", help="with --add-picture: the checks that it proves, for example F194,F195")
    ap.add_argument("--caption", help="with --add-picture: what it shows, in a few words")
    ap.add_argument("--picture-from", help="with --add-picture: who or what made it, for example \"the site owner\"")
    ap.add_argument("--official-tool", choices=[t[0] for t in OFFICIAL_TOOLS], help="with --add-picture: the official tool whose result it shows")
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--utc-offset" in argv[:-1]:            # "-04:00" after a space would be read as another option
        n = argv.index("--utc-offset")
        argv[n:n + 2] = ["--utc-offset=" + argv[n + 1]]
    a = ap.parse_args(argv)
    try:
        if a.add_picture:
            print("Added " + add_picture(a))
            return 0
        made_by, zone = _made_by(a), _zone(a.utc_offset) if a.utc_offset else None
        if a.chat_start:
            if not a.input:
                ap.error("--chat-start needs --input")
            man = em.model_from_files(a.input, coverage=a.coverage, findings=a.findings)["manifest"]
            now = datetime.datetime.now(zone) if zone else datetime.datetime.now().astimezone()
            print("  \n".join(f"**{k}:** {_md_text(v)}" for k, v in details(
                dict(man, made_by=made_by, generated_at=now.replace(microsecond=0).isoformat()), "Reply written")))
            return 0
        if not a.input or not a.out_dir:
            ap.error("--input and --out-dir are required")
        fmts = parse_formats(a.formats)
        names = [n for n, _f, _d in output_names(fmts, a.detail)] + (["book.html", "book.pdf"] if BOOK in fmts else [])
        if os.path.islink(a.out_dir):
            raise em.ModelError([f"{a.out_dir} is a link; give a normal folder"])
        why = [w for w in (em.output_problem(os.path.join(a.out_dir, n), a.overwrite) for n in names) if w]
        if why:
            raise em.ModelError(why)
        model = em.model_from_files(a.input, coverage=a.coverage, findings=a.findings)
        if any(made_by.values()):
            model["manifest"]["made_by"] = made_by
        if zone:
            model["manifest"]["generated_at"] = datetime.datetime.fromisoformat(model["manifest"]["generated_at"]).astimezone(zone).isoformat()
        try:
            written, tell = render_all(model, a.out_dir, fmts, a.overwrite, a.detail), []
            if BOOK in fmts:
                more, tell = render_book(model, a.out_dir, a.proof, a.utc_offset, a.browser_path, a.overwrite)
                written += more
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
    for line in tell:
        print(line, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
