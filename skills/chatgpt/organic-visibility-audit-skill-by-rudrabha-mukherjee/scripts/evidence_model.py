#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""Versioned evidence contract (schema "organic-visibility-audit-skill-by-rudrabha-mukherjee/report-model", schema_version "1.1").

One report model holds everything a report needs, so every export (HTML, PDF, DOCX, Markdown, JSON, CSV) is made
from the same data. The model is built by an adapter from the files the other scripts write; the adapter only reads those
files and never changes them:
  * scan.json      from seo_scan.py
  * coverage.json  from coverage_check.py verify   (optional; cross-checked against the other inputs)
  * findings.json  the model findings list read by coverage_check.py verify   (optional)

Model shape (top level):
  schema, schema_version
  manifest      run_id (uuid4 hex), tool, tool_version, catalogue, started_at / finished_at / generated_at (ISO 8601
                with a UTC offset), run_state (complete | partial | blocked) and its reason, inputs, collectors,
                limitations, audit_defects (scanner ERROR results: defects of the audit, not site findings)
  observations  one per scanner result or model finding; the original values are kept unchanged,
                with a locator (file and JSON pointer) back to the input
  findings      one per factor ID: status (PASS, WARN, FAIL, INFO, NOT-APPLICABLE, NOT-VERIFIABLE), severity,
                evidence_ids, contradictions, fix text and retest
  coverage      assessed and unassessed counts for the stable catalogues: 411 website factors and 41 field
                checks. Unassessed is never counted as a pass.
  gaps          missing evidence, limitations, partial or blocked runs, contradictions, audit defects
  actions       at most 5, in three groups: fix-first, fix-next, check-before-changing
  summary       counts used by every export

  python evidence_model.py --scan scan.json [--coverage coverage.json] [--findings findings.json] --out model.json
  python evidence_model.py --check model.json

Exit codes: 0 fine, 2 input or model rejected (the reasons are printed). Python 3.8+ standard library only.
Text from audited pages is untrusted data: it is kept as data and never followed.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    from seo_privacy import scrub as _scrub   # noqa: E402  same masking as the scanner
except ImportError:                           # pragma: no cover - the module ships beside this file
    def _scrub(obj):
        return obj
# One status precedence rule, shared with coverage_check.py verify, so the report and the coverage numbers agree.
from coverage_check import STATUS_WEIGHT, TODO, model_takes_over, repeated_answers, worst_status  # noqa: E402,F401

SCHEMA = "organic-visibility-audit-skill-by-rudrabha-mukherjee/report-model"
SCHEMA_VERSION = "1.1"
SUPPORTED_MAJOR = 1
TOOL_NAME = "organic-visibility-audit-skill-by-rudrabha-mukherjee"

RUN_STATUSES = ("PASS", "WARN", "FAIL", "INFO", "NOT-APPLICABLE", "NOT-VERIFIABLE")
SCAN_STATUSES = RUN_STATUSES + ("ERROR",)
VERDICTS = ("PASS", "WARN", "FAIL")
SEVERITIES = ("critical", "high", "medium", "low", "opportunity", "informational")
DEFAULT_SEVERITY = {"FAIL": "high", "WARN": "medium", "INFO": "informational"}
FACTOR_DEFAULT_SEVERITY = {
    "F092": {"FAIL": "critical", "WARN": "high"},
    "F116": {"FAIL": "critical", "WARN": "critical"},
    "F138": {"FAIL": "critical", "WARN": "high"},
    "F139": {"FAIL": "critical", "WARN": "high"},
    "F297": {"WARN": "low"},
}


# The limitation that seo_scan.py records when the start page itself refuses the scan.
_START_REFUSED = re.compile(r"The site answered (?:401|403|429|503) .*The scan stopped here", re.S)


def _default_severity(fid, status):
    return FACTOR_DEFAULT_SEVERITY.get(fid, {}).get(status) or DEFAULT_SEVERITY.get(status)
RUN_STATES = ("complete", "partial", "blocked")
RENDER_STATES = ("raw", "rendered", "not-applicable")
EVIDENCE_CLASSES = ("observed", "derived", "estimated", "inferred", "verified")
BUCKETS = ("fix-first", "fix-next", "check-before-changing")
BUCKET_TITLES = {"fix-first": "Fix first", "fix-next": "Fix next", "check-before-changing": "Check before changing"}
GAP_KINDS = ("access-denied", "partial-run", "audit-defect", "contradiction", "not-verifiable", "quality-problem",
             "limitation", "unassessed")
MAX_ACTIONS = 5
# Plain words for readers (schema 1.1). The catalogue gives every website factor a plain question (plain_check), a
# plain fix (plain_fix) and who usually does it (who). findings.json may add, per finding, plain_why (what was found,
# in plain words), done_when (how the reader can tell the job is done), effort and job (findings with the same job
# text become one job in the report).
EFFORTS = ("low", "medium", "high")
WHO = ("Writer", "Web developer", "Owner")
PLAIN_LIMITS = {"plain_why": 300, "done_when": 200, "job": 80}
EXPECTED_TOTALS = {"website": 411, "field_checks": 41}
CATALOGUE_KEYS = ("website", "field_checks")
MAX_INPUT_BYTES = 50 * 1024 * 1024
MAX_JSON_DEPTH = 100

ID_RE = re.compile(r"^F\d{3}(?:\.\d{2})?$")
RUN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ISO_OFFSET_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{2}:\d{2}$")
SCAN_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
VERSION_RE = re.compile(r"^(\d+)\.(\d+)$")
FINDING_ID_RE = re.compile(r"^FD-F\d{3}(?:\.\d{2})?-[0-9a-f]{6}$")
OBS_ID_RE = re.compile(r"^O-[0-9a-f]{12}$")
DATE_RE = re.compile(r"\b(20\d\d-\d\d-\d\d)\b")

# STATUS_WEIGHT (worst first) comes from coverage_check.py: it groups several observations of one factor.
SEVERITY_WEIGHT = {s: n for n, s in enumerate(SEVERITIES)}

METHOD_HINT = {
    "SCRIPT-HTML": "Run seo_scan.py on the page (a saved HTML copy is enough).",
    "SCRIPT-HTTP": "Run seo_scan.py with --url and network access.",
    "SCRIPT-CRAWL": "Run seo_scan.py with --url and --crawl N.",
    "RENDER": "Open the rendered page in a browser and record dated evidence.",
    "MODEL-REVIEW": "Review the extracted page text and record a dated finding.",
    "OWNER-DATA": "Ask the site owner for the platform data (for example a search console export).",
    "LIVE-SEARCH": "Run the documented live search checks and record the date, market and device.",
    "FIELD-DATA": "Import permitted field data (for example a real-user metrics export).",
    "REFERENCE": "Reference item: compare it with the cited source; it is not measured on the site.",
}
OWNER_ROLE = {
    "SCRIPT-HTTP": "Developer or hosting administrator", "SCRIPT-CRAWL": "Developer or hosting administrator",
    "SCRIPT-HTML": "Developer or content editor", "RENDER": "Developer or content editor",
    "MODEL-REVIEW": "Content editor", "OWNER-DATA": "Site owner", "LIVE-SEARCH": "Site owner",
    "FIELD-DATA": "Site owner", "REFERENCE": "Site owner",
}
EVIDENCE_PLAIN = {
    "observed": "seen directly in the fetched page, response or file",
    "derived": "worked out from observed values",
    "estimated": "an estimate, not a measurement",
    "inferred": "inferred; needs confirmation",
    "verified": "confirmed against a dated source",
}


class ModelError(ValueError):
    """Input or model rejected. .problems holds one clear sentence per problem."""

    def __init__(self, problems):
        self.problems = [str(p) for p in problems] or ["unknown problem"]
        super().__init__("; ".join(self.problems))


# ---------------------------------------------------------------- catalogue and versions
_CATALOGUE_CACHE = {}


def _ref_dir():
    return os.path.normpath(os.path.join(HERE, "..", "references"))


def load_catalogue(ref_dir=None):
    """The stable catalogues: website factors and field checks (parameters.csv). The IDs are read as they are;
    nothing is renumbered."""
    import csv
    ref_dir = ref_dir or _ref_dir()
    if ref_dir in _CATALOGUE_CACHE:
        return _CATALOGUE_CACHE[ref_dir]
    params = os.path.join(ref_dir, "parameters.csv")
    try:
        with open(params, "rb") as f:
            raw = f.read()
        rows = list(csv.DictReader(raw.decode("utf-8-sig").splitlines()))
    except (OSError, UnicodeDecodeError) as e:
        raise ModelError([f"the factor catalogue cannot be read ({type(e).__name__}); "
                          "run this script from the package or repository it belongs to"])
    cat = {"id": "RM-SEO-001", "version": "unknown", "parameters_sha256": hashlib.sha256(raw).hexdigest(),
           "website": {r["id"]: r for r in rows if r.get("level") == "factor"},
           "field_checks": {r["id"]: r for r in rows if r.get("level") == "field-check"}}
    try:
        with open(os.path.join(ref_dir, "report-template.md"), encoding="utf-8") as f:
            m = re.search(r"catalogue (RM-SEO-\d+) v(\d+(?:\.\d+)*)", f.read())
        if m:
            cat["id"], cat["version"] = m.group(1), m.group(2)
    except OSError:
        pass
    _CATALOGUE_CACHE[ref_dir] = cat
    return cat


def catalogue_of(fid, cat):
    for key in CATALOGUE_KEYS:
        if fid in cat[key]:
            return key
    return None


def plain_words(fid, cat):
    """The catalogue's plain words for a factor: {'check', 'fix', 'who'}. A field check (F104.01) uses its parent
    factor's words. Background items have no 'who'. Empty values are left out."""
    row = cat["website"].get(fid) or cat["field_checks"].get(fid) or {}
    if not row.get("plain_check") and row.get("parent") in cat["website"]:
        row = cat["website"][row["parent"]]
    words = {"check": row.get("plain_check") or "", "fix": row.get("plain_fix") or "", "who": row.get("who") or ""}
    return {k: v for k, v in words.items() if v}


def tool_version():
    """The package version, from the scanner next to this file (installed package and repository) or pyproject.toml.
    Never hard-coded here, so a version bump cannot leave it behind."""
    try:
        with open(os.path.join(HERE, "seo_scan.py"), encoding="utf-8") as f:
            m = re.search(r'^VERSION = "([0-9][^"]*)"', f.read(), re.M)
        if m:
            return m.group(1)
    except OSError:
        pass
    pp = os.path.normpath(os.path.join(HERE, "..", "..", "pyproject.toml"))
    try:
        with open(pp, encoding="utf-8") as f:
            text = f.read()
        if TOOL_NAME in text:
            m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
            if m:
                return m.group(1)
    except OSError:
        pass
    return "unknown"


# ---------------------------------------------------------------- time and files
def now_iso():
    """Local time with its UTC offset, for example 2026-12-11T10:15:00+01:00."""
    return datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(timespec="seconds")


def iso_from_scan_utc(value):
    """'2026-12-11T10:00:00Z' (the scanner's form) -> '2026-12-11T10:00:00+00:00'."""
    d = datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    return d.isoformat(timespec="seconds")


def write_bytes_atomic(path, data, overwrite=True):
    """Write to a temporary file in the same folder, flush it to disk, then put it in place. A crash leaves either
    the old file or the new one, never half a file; the temporary file is removed. With overwrite=False the file is
    put in place only if no file of that name exists at that moment (FileExistsError otherwise)."""
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", suffix=".part", dir=folder)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if overwrite:
            os.replace(tmp, path)
        else:
            if os.path.lexists(path):
                raise FileExistsError(path)
            try:
                os.link(tmp, path)    # fails if the name exists: no replacement, even in a race
            except FileExistsError:
                raise
            except OSError:           # file systems without hard links
                with open(path, "xb") as f:
                    f.write(data)
            os.unlink(tmp)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def output_problem(path, overwrite=False):
    """None when `path` may be written; otherwise a short reason. A link is never written through, and an existing
    file is replaced only with --overwrite, so a run cannot silently destroy an earlier result."""
    if os.path.islink(path):
        return f"{path} is a link; give a normal file name"
    if os.path.exists(path) and not overwrite:
        return f"{path} already exists; choose a new name, or add --overwrite to replace it"
    return None


def dumps_model(obj):
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def write_json_atomic(path, obj, overwrite=True):
    write_bytes_atomic(path, dumps_model(obj).encode("utf-8"), overwrite)


def load_json(path, label=None):
    label = label or os.path.basename(path)
    try:
        size = os.path.getsize(path)
        if size > MAX_INPUT_BYTES:
            raise ModelError([f"{label}: file is larger than {MAX_INPUT_BYTES // (1024 * 1024)} MB"])
        with open(path, "rb") as f:
            raw = f.read()
        obj, depth = json.loads(raw.decode("utf-8-sig")), 0
        level = [obj]
        while level:                           # the later steps walk the tree, so a very deep one is refused here
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ModelError([f"{label}: nested more than {MAX_JSON_DEPTH} levels deep"])
            level = [v for x in level if isinstance(x, (dict, list)) for v in (x.values() if isinstance(x, dict) else x)
                     if isinstance(v, (dict, list))]
        return obj, hashlib.sha256(raw).hexdigest()
    except RecursionError:
        raise ModelError([f"{label}: nested too deep"])
    except OSError as e:
        raise ModelError([f"{label}: cannot be read ({type(e).__name__})"])
    except UnicodeDecodeError:
        raise ModelError([f"{label}: not UTF-8 text"])
    except ValueError as e:
        raise ModelError([f"{label}: not valid JSON ({e})"])


def _sha(text, n):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:n]


# ---------------------------------------------------------------- input validation (script outputs)
def validate_scan(scan, cat, label="scan.json"):
    p = []
    if not isinstance(scan, dict):
        raise ModelError([f"{label}: must be a JSON object written by seo_scan.py"])
    if scan.get("tool") != "seo_scan.py":
        p.append(f"{label}: 'tool' is {scan.get('tool')!r}, expected 'seo_scan.py'")
    if scan.get("mode") not in ("url", "html"):
        p.append(f"{label}: 'mode' must be 'url' or 'html'")
    if not isinstance(scan.get("started_utc"), str) or not SCAN_UTC_RE.match(scan.get("started_utc")):
        p.append(f"{label}: 'started_utc' must look like 2026-12-11T10:00:00Z")
    fin = scan.get("finished_utc")
    if fin is not None and (not isinstance(fin, str) or not SCAN_UTC_RE.match(fin)):
        p.append(f"{label}: 'finished_utc' must look like 2026-12-11T10:00:00Z")
    if not isinstance(scan.get("input_url", ""), str):
        p.append(f"{label}: 'input_url' must be text")
    lim = scan.get("limitations", [])
    if not isinstance(lim, list) or not all(isinstance(x, str) for x in lim):
        p.append(f"{label}: 'limitations' must be a list of text lines")
    res = scan.get("results")
    if not isinstance(res, list):
        p.append(f"{label}: 'results' must be a list")
        res = []
    for i, r in enumerate(res):
        where = f"{label}: results[{i}]"
        if not isinstance(r, dict):
            p.append(f"{where} is not an object")
            continue
        fid = r.get("id")
        if not isinstance(fid, str) or not ID_RE.match(fid):
            p.append(f"{where}: id {fid!r} is not a factor ID like F038")
        elif catalogue_of(fid, cat) != "website":
            p.append(f"{where}: id {fid} is not a website factor in catalogue {cat['id']} v{cat['version']}")
        if r.get("status") not in SCAN_STATUSES:
            p.append(f"{where}: status {r.get('status')!r} is not one of {', '.join(SCAN_STATUSES)}")
        if not isinstance(r.get("evidence", {}), dict):
            p.append(f"{where}: 'evidence' must be an object")
        if not isinstance(r.get("note", ""), str):
            p.append(f"{where}: 'note' must be text")
    if p:
        raise ModelError(p)


def validate_findings_input(findings, cat, label="findings.json"):
    p = []
    if not isinstance(findings, list):
        raise ModelError([f"{label}: must be a JSON list of findings"])
    for i, r in enumerate(findings):
        where = f"{label}: [{i}]"
        if not isinstance(r, dict):
            p.append(f"{where} is not an object")
            continue
        if r.get("status") == TODO:
            continue                                   # an entry of the starter file that nobody filled in yet
        fid = r.get("id")
        if not isinstance(fid, str) or not ID_RE.match(fid) or catalogue_of(fid, cat) not in ("website", "field_checks"):
            p.append(f"{where}: id {fid!r} is not a website factor or field check in the catalogue")
        if r.get("status") not in RUN_STATUSES:
            p.append(f"{where}: status {r.get('status')!r} is not one of {', '.join(RUN_STATUSES)}")
        for key in ("evidence", "note", "fix", "evidence_class", "confidence"):
            if r.get(key) is not None and not isinstance(r.get(key), str):
                p.append(f"{where}: '{key}' must be text")
        sev = r.get("severity")
        if sev is not None and (not isinstance(sev, str) or sev.strip().lower() not in SEVERITIES):
            p.append(f"{where}: severity {sev!r} is not one of {', '.join(SEVERITIES)}")
        for key, limit in PLAIN_LIMITS.items():
            v = r.get(key)
            if v is not None and (not isinstance(v, str) or not v.strip() or len(v) > limit):
                p.append(f"{where}: '{key}' must be text of 1 to {limit} characters")
        if r.get("effort") is not None and r.get("effort") not in EFFORTS:
            p.append(f"{where}: effort {r.get('effort')!r} is not one of {', '.join(EFFORTS)}")
        if r.get("who") is not None and r.get("who") not in WHO:
            p.append(f"{where}: who {r.get('who')!r} is not one of {', '.join(WHO)}")
        if r.get("render_state") is not None and r.get("render_state") not in RENDER_STATES:
            p.append(f"{where}: render_state {r.get('render_state')!r} is not one of {', '.join(RENDER_STATES)}")
    if p:
        raise ModelError(p)


def validate_coverage_input(cov, cat, label="coverage.json"):
    p = []
    if not isinstance(cov, dict):
        raise ModelError([f"{label}: must be a JSON object written by coverage_check.py verify"])
    total = cov.get("factors_total")
    if total != len(cat["website"]):
        p.append(f"{label}: factors_total is {total!r} but catalogue {cat['id']} v{cat['version']} has "
                 f"{len(cat['website'])} website factors; the file belongs to another catalogue or is not a coverage file")
    for key in ("blind_spots_unassessed", "blind_spots_not_verifiable", "quality_problems"):
        val = cov.get(key)
        if not isinstance(val, list) or not all(isinstance(x, dict) for x in val):
            p.append(f"{label}: '{key}' must be a list of objects")
    for key in ("blind_spots_unassessed", "blind_spots_not_verifiable"):
        for x in cov.get(key) or []:
            if isinstance(x, dict) and x.get("id") not in cat["website"]:
                p.append(f"{label}: {key} names {x.get('id')!r}, which is not a website factor")
    lab = cov.get("factors_labelled")
    if not isinstance(lab, int) or isinstance(lab, bool):
        p.append(f"{label}: 'factors_labelled' must be a whole number")
    elif isinstance(total, int) and isinstance(cov.get("blind_spots_unassessed"), list) \
            and lab + len(cov["blind_spots_unassessed"]) != total:
        p.append(f"{label}: factors_labelled ({lab}) plus unassessed ({len(cov['blind_spots_unassessed'])}) "
                 f"does not equal factors_total ({total}); the file is internally inconsistent")
    if p:
        raise ModelError(p)


# ---------------------------------------------------------------- adapter
def _short_json(values, limit=240):
    try:
        s = json.dumps(values, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        s = str(values)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def _scan_observations(scan, cat, target):
    obs, defects = [], []
    observed_at = iso_from_scan_utc(scan.get("finished_utc") or scan["started_utc"])
    for i, r in enumerate(scan.get("results", [])):
        fid, st = r["id"], r["status"]
        o = {"obs_id": "O-" + _sha(f"seo_scan.py|{target}|{i}|{fid}", 12), "factor_id": fid,
             "collector": "seo_scan.py", "kind": "scanner-result", "evidence_class": "observed",
             "render_state": "rendered" if (r.get("evidence") or {}).get("tested_in") == "browser" else "raw", "raw_status": st, "values": r.get("evidence") or {}, "note": r.get("note") or "",
             "observed_at": observed_at, "source_date": None,
             "locator": {"artefact": "scan.json", "pointer": f"/results/{i}"}}
        obs.append(o)
        if st == "ERROR":
            defects.append({"code": f"{fid}-ERROR", "factor_id": fid, "obs_id": o["obs_id"],
                            "message": (r.get("note") or "The scanner reported an internal error for this check.")[:400]})
    return obs, defects


def _finding_observations(findings, target, observed_at):
    obs = []
    for i, r in enumerate(findings):
        if r.get("status") == TODO:
            continue
        ec = (r.get("evidence_class") or "").strip().lower()
        m = DATE_RE.search(r.get("evidence") or "")
        obs.append({"obs_id": "O-" + _sha(f"findings.json|{target}|{i}|{r['id']}", 12), "factor_id": r["id"],
                    "collector": "findings.json", "kind": "model-finding",
                    "evidence_class": ec if ec in EVIDENCE_CLASSES else "inferred",
                    "render_state": r.get("render_state") or "not-applicable", "raw_status": r["status"],
                    "values": {k: r.get(k) for k in ("evidence", "evidence_class", "confidence") if r.get(k) is not None},
                    "note": r.get("note") or "", "observed_at": observed_at,
                    "source_date": m.group(1) if m else None,
                    "locator": {"artefact": "findings.json", "pointer": f"/{i}"},
                    "_severity": (r["severity"].strip().lower() if isinstance(r.get("severity"), str) else r.get("severity")),
                    "_fix": r.get("fix"),
                    "_plain": {k: " ".join(r[k].split()) for k in ("plain_why", "done_when", "effort", "who", "job")
                               if isinstance(r.get(k), str) and r[k].strip()}})
    return obs


def _decide(group):
    """Status of one factor from its observations, with the same rule as coverage_check.py verify (shared
    functions): scanner results first (several results for one ID are grouped and the worst status is kept); a
    model finding may refine INFO or NOT-VERIFIABLE, and otherwise replaces the status only when it is a worse
    verdict. A model WARN never hides a scanner FAIL, and a model FAIL or WARN is never hidden by a scanner PASS."""
    scanner = [o for o in group if o["kind"] == "scanner-result" and o["raw_status"] != "ERROR"]
    model = [o for o in group if o["kind"] == "model-finding"]
    status, deciding = None, None
    if scanner:
        status = worst_status([o["raw_status"] for o in scanner])
        deciding = next(o for o in scanner if o["raw_status"] == status)
    for o in model:
        if model_takes_over(status, o["raw_status"]):
            status, deciding = o["raw_status"], o
    return status, deciding


MAX_SAW = 2000   # room for complete evidence; the short report shows less
GENERIC_FIX_PREFIX = "Correct this on the affected page or server:"


def _fix_text(status, title, fid, resolver, cat):
    if status in ("FAIL", "WARN"):
        if plain_words(fid, cat).get("fix"):
            return plain_words(fid, cat)["fix"]
        return f"{GENERIC_FIX_PREFIX} {title}. Use the linked evidence to find the exact element."
    if status == "NOT-VERIFIABLE":
        return "No change yet: collect the missing evidence first. " + (resolver or METHOD_HINT.get("MODEL-REVIEW"))
    if status == "INFO":
        return "No change is required by this check alone; read the note."
    return "No change needed."


def _retest_text(collectors, fid):
    if "seo_scan.py" in collectors:
        return f"Run seo_scan.py again on the same input and confirm {fid} reads PASS."
    return (f"Repeat the check, record dated evidence for {fid} in findings.json and run coverage_check.py verify.")


def _cross_check(cat, scan, findings, cov, label_scan, label_cov, label_findings):
    """coverage.json must describe the same scan and findings. Contradictions mean the files come from different runs."""
    p = []
    unassessed = {x.get("id") for x in cov.get("blind_spots_unassessed") or []}
    # Model findings that verify refused. Scanner problems (for example an ERROR status) are audit defects instead.
    rejected = {x.get("id") for x in cov.get("quality_problems") or []
                if isinstance(x, dict) and isinstance(x.get("id"), str) and not str(x.get("problem", "")).startswith("scanner ")}
    scan_labelled = {r["id"]: r["status"] for r in (scan or {}).get("results", []) if r["status"] in RUN_STATUSES}
    model_labelled = {r["id"] for r in findings or [] if r["id"] in cat["website"] and r.get("status") != TODO}
    for fid in sorted(unassessed & set(scan_labelled)):
        p.append(f"{label_cov} lists {fid} as unassessed but {label_scan} labelled it {scan_labelled[fid]}: "
                 "the files are not from the same run")
    for fid in sorted((unassessed & model_labelled) - rejected - set(scan_labelled)):
        p.append(f"{label_cov} lists {fid} as unassessed but {label_findings} gives it a status: "
                 "the files are not from the same run")
    labelled_here = set(scan_labelled) | model_labelled
    for fid in sorted(set(cat["website"]) - unassessed - labelled_here):
        p.append(f"{label_cov} counts {fid} as labelled but none of the other input files gives it a status: "
                 "pass the same scan and findings files that coverage_check.py verify read")
        if len(p) > 20:
            p.append("further mismatches not listed")
            break
    if p:
        raise ModelError(p)
    return rejected


def build_model(scan=None, coverage=None, findings=None, catalogue=None, run_id=None, now=None,
                input_files=None):
    """Build and validate the report model from the script outputs. Raises ModelError with clear reasons."""
    cat = catalogue or load_catalogue()
    if scan is None and findings is None:
        raise ModelError(["no input: give a scan.json or a findings.json"])
    # Input is masked with the scanner's own rules before anything is copied (scan.json already is).
    scan, coverage, findings = (_scrub(x) if x is not None else None for x in (scan, coverage, findings))
    if scan is not None:
        validate_scan(scan, cat)
    if findings is not None:
        validate_findings_input(findings, cat)
    rejected = set()
    if coverage is not None:
        validate_coverage_input(coverage, cat)
        rejected = _cross_check(cat, scan, findings, coverage, "scan.json", "coverage.json", "findings.json")

    rejected |= set(repeated_answers(findings or []))  # also without a coverage file, or with one from another tool
    generated_at = now or now_iso()
    run_id = run_id or uuid.uuid4().hex
    target = (scan or {}).get("input_url") or ""
    started_at = iso_from_scan_utc(scan["started_utc"]) if scan else None
    finished_at = iso_from_scan_utc(scan["finished_utc"]) if scan and scan.get("finished_utc") else None
    if scan is None:
        started_at = finished_at = generated_at

    observations, defects = [], []
    if scan is not None:
        o, defects = _scan_observations(scan, cat, target)
        observations += o
    if findings is not None:
        observations += _finding_observations(findings, target, finished_at or generated_at)

    # ---- findings: one per factor ID, observations grouped
    groups, order = {}, []
    for o in observations:
        if o["kind"] == "model-finding" and o["factor_id"] in rejected:
            continue                                   # verify rejected it: kept as an observation, shown as a gap
        if o["factor_id"] not in groups:
            groups[o["factor_id"]] = []
            order.append(o["factor_id"])
        groups[o["factor_id"]].append(o)
    target_hash = _sha(target or "no-target", 6)
    out_findings = []
    for fid in order:
        group = groups[fid]
        status, deciding = _decide(group)
        if status is None:                             # only ERROR results: an audit defect, not a finding
            continue
        key = catalogue_of(fid, cat)
        row = cat[key][fid]
        title = row.get("parameter") or fid
        method = row.get("check_method") or ""
        resolver = row.get("fallback") or None
        collectors = sorted({o["collector"] for o in group})
        sev = next((o.get("_severity") for o in group if o.get("_severity")), None)
        severity = sev or _default_severity(fid, status)
        fix = next((o.get("_fix") for o in group if o.get("_fix")), None) or _fix_text(status, title, fid, resolver, cat)
        # When the auditor confirms the scanner's verdict, the auditor's own words describe it.
        told = deciding if deciding["kind"] == "model-finding" else next(
            (o for o in group if o["kind"] == "model-finding" and o["raw_status"] == status), deciding)
        if told["kind"] == "model-finding":            # a verdict leads with its evidence, the others with the reason
            words = [str(x).strip() for x in (told["values"].get("evidence"), told["note"]) if x and str(x).strip()]
            saw = " ".join(dict.fromkeys(words if status in VERDICTS else words[::-1]))
        else:
            saw = told["note"]
        saw = saw or deciding["note"] or _short_json(deciding["values"])
        # Two verdicts that disagree (PASS, WARN, FAIL) are a contradiction; INFO or NOT-VERIFIABLE refined by a
        # later verdict is not.
        contradictions = [o["obs_id"] for o in group
                          if o["raw_status"] in VERDICTS and status in VERDICTS and o["raw_status"] != status]
        sources = sorted({"scanner" if o["kind"] == "scanner-result" else "model" for o in group})
        written = {}
        for o in group:                                # the first model finding that gives plain words wins
            for k, v in (o.get("_plain") or {}).items():
                written.setdefault({"plain_why": "why"}.get(k, k), v)
        plain = dict(plain_words(fid, cat), **written)   # the auditor's "who" replaces the catalogue's
        out_findings.append({
            "finding_id": f"FD-{fid}-{target_hash}", "factor_id": fid, "catalogue": key, "title": title,
            "layer": row.get("layer") or "", "method": method,
            "status": status, "severity": severity,
            "severity_basis": "stated in findings.json" if sev else ("default for the status" if severity else None),
            "source": "+".join(sources), "evidence_class": deciding["evidence_class"],
            "evidence_ids": [o["obs_id"] for o in group if o["raw_status"] != "ERROR"],
            "contradictions": contradictions,
            "what_we_saw": str(saw)[:MAX_SAW], "fix": fix, "retest": _retest_text(collectors, fid),
            "owner_role": OWNER_ROLE.get(method, "Site owner"),
            "exception_reason": (deciding["note"] or deciding["values"].get("evidence") or resolver
                                 or "No reason recorded.") if status in ("NOT-APPLICABLE", "NOT-VERIFIABLE") else None,
            "resolver": resolver, "plain": plain,
        })
    for o in observations:
        o.pop("_severity", None)
        o.pop("_fix", None)
        o.pop("_plain", None)

    # ---- run state
    limitations = list((scan or {}).get("limitations") or [])
    denied = [x for x in limitations if x.startswith(("Fetch failed", "Refused for safety"))
              or "redirects outside the audited site" in x]
    refused = [x for x in limitations if _START_REFUSED.match(x)]
    answered = [f for f in out_findings if f["catalogue"] == "website" and f["status"] in VERDICTS
                and (denied or "model" in f["source"])]       # a refused start page proves nothing about the site
    if (denied or refused) and not answered:
        run_state, reason = "blocked", (denied + refused)[0]
        denied = denied + refused
    elif denied or refused:
        run_state, reason = "partial", (denied + refused)[0]
        denied = denied + refused
    elif scan is not None and not scan.get("finished_utc"):
        run_state, reason = "partial", "The scan did not record a finish time: it was interrupted, so some checks did not run."
    else:
        run_state, reason = "complete", None

    # ---- coverage
    coverage_block = {"catalogue": {"id": cat["id"], "version": cat["version"]},
                      "rule": "Assessed means a status was recorded in this run. Unassessed is not a pass and is "
                              "never counted as one. NOT-VERIFIABLE is assessed but proves nothing about the site."}
    for key in CATALOGUE_KEYS:
        fids = [f for f in out_findings if f["catalogue"] == key]
        by_status = {s: sum(1 for f in fids if f["status"] == s) for s in RUN_STATUSES}
        total = len(cat[key])
        block = {"total": total, "assessed": len(fids), "unassessed": total - len(fids),
                 "not_verifiable": by_status["NOT-VERIFIABLE"], "by_status": by_status,
                 "auto_checked": sum(1 for f in fids if f["status"] in VERDICTS and f["source"] != "model")}
        if key == "website":
            by_method = {}
            seen = {f["factor_id"] for f in fids}
            for fid, row in cat[key].items():
                m = by_method.setdefault(row.get("check_method") or "UNKNOWN", {"total": 0, "assessed": 0, "unassessed": 0})
                m["total"] += 1
                m["assessed" if fid in seen else "unassessed"] += 1
            block["by_method"] = dict(sorted(by_method.items()))
            block["unassessed_ids"] = sorted(set(cat[key]) - seen)
        coverage_block[key] = block
    coverage_block["field_checks"]["note"] = "No script evaluates field checks yet; each one needs a review or an import."
    if coverage is not None:
        coverage_block["coverage_check"] = {k: coverage.get(k) for k in (
            "factors_total", "factors_labelled", "factors_auto_checked", "factors_cited", "factors_cited_official",
            "factors_cited_observed") if k in coverage}
        if isinstance(coverage.get("factors_auto_checked"), int):   # one count, the stricter one of verify
            coverage_block["website"]["auto_checked"] = coverage["factors_auto_checked"]

    # ---- gaps
    gaps = []

    def gap(kind, factor_ids, text, resolver):
        gaps.append({"gap_id": f"G-{len(gaps) + 1:03d}", "kind": kind, "factor_ids": list(factor_ids),
                     "text": text, "resolver": resolver})

    if run_state == "blocked":
        gap("access-denied", [], reason, "Get permission or access to the site, or save the page in a browser and "
            "run seo_scan.py with --html. Do not try to get around the block.")
    if run_state == "partial":
        gap("partial-run", [], reason, "Run the scan again to completion before drawing site-wide conclusions.")
    for d in defects:
        gap("audit-defect", [d["factor_id"]], f"Audit defect, not a site finding: {d['message']}",
            "Check the input file or report the scanner problem; the page-level results may be incomplete.")
    for f in out_findings:
        if f["contradictions"]:
            sts = sorted({o["raw_status"] for o in observations if o["obs_id"] in f["contradictions"]})
            gap("contradiction", [f["factor_id"]], f"{f['factor_id']}: observations disagree (kept: {f['status']}; "
                f"also seen: {', '.join(sts)}). Both are kept; neither is averaged away.",
                "Compare the linked observations (for example raw and rendered page) before changing anything.")
    for fid in sorted(rejected):
        gap("quality-problem", [fid], f"coverage_check.py verify rejected the model finding for {fid}.",
            "Fix the finding (evidence form, date, confidence) and run coverage_check.py verify again.")
    for f in out_findings:
        if f["status"] == "NOT-VERIFIABLE":
            gap("not-verifiable", [f["factor_id"]], f"{f['factor_id']} {f['title']}: {f['exception_reason']}",
                f["resolver"] or METHOD_HINT.get(f["method"], "Collect dated evidence."))
    for line in limitations:
        if line not in denied:
            gap("limitation", [], line, "Read this limitation before relying on the related results.")
    unassessed_by_method = {}
    for fid in coverage_block["website"]["unassessed_ids"]:
        unassessed_by_method.setdefault(cat["website"][fid].get("check_method") or "UNKNOWN", []).append(fid)
    for method, ids in sorted(unassessed_by_method.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        gap("unassessed", ids, f"{len(ids)} website factor(s) with method {method} have no status in this run.",
            METHOD_HINT.get(method, "Plan how to assess these factors."))
    if coverage_block["field_checks"]["unassessed"]:
        gap("unassessed", sorted(set(cat["field_checks"]) - {f["factor_id"] for f in out_findings}),
            f"{coverage_block['field_checks']['unassessed']} field check(s) have no status in this run.",
            "Review each field check or import its data; no script evaluates them yet.")

    tool_v = tool_version()
    collectors = []
    if scan is not None:
        collectors.append({"name": "seo_scan.py", "version": str(scan.get("version") or ""), "mode": scan.get("mode")})
    if coverage is not None:
        collectors.append({"name": "coverage_check.py verify", "version": tool_v, "mode": "verify"})
    if findings is not None:
        collectors.append({"name": "findings.json", "version": None, "mode": "model findings"})
    audit_coverage_state = ("blocked" if run_state == "blocked"
                            else "complete" if run_state == "complete" and coverage_block["website"]["unassessed"] == 0
                            else "partial")
    model = {
        "schema": SCHEMA, "schema_version": SCHEMA_VERSION,
        "manifest": {
            "run_id": run_id, "tool": TOOL_NAME, "tool_version": tool_v,
            "catalogue": {"id": cat["id"], "version": cat["version"], "parameters_sha256": cat["parameters_sha256"]},
            "started_at": started_at, "finished_at": finished_at, "generated_at": generated_at,
            "run_state": run_state, "run_state_reason": reason,
            "audit_coverage_state": audit_coverage_state,
            "inputs": {"target": target, "mode": (scan or {}).get("mode") or "findings",
                       "files": list(input_files or [])},
            "collectors": collectors, "limitations": limitations, "audit_defects": defects,
            "untrusted_data_notice": "Values quoted from audited pages are untrusted data, shown as evidence only.",
        },
        "observations": observations, "findings": out_findings, "coverage": coverage_block, "gaps": gaps,
    }
    model["actions"] = select_actions(model)
    model["summary"] = summarise(model)
    validate_model(model, cat)
    return model


# ---------------------------------------------------------------- actions and summary
# Factors that only the site owner's own key can settle: never turned into a job that asks for a key.
KEY_ONLY_FACTORS = {"F104", "F105"}


def issue_rank(f):
    """Order of the things to fix: severity first (critical before high, medium, low), then FAIL before WARN,
    then findings that the review confirmed before those that only the scanner saw, then the factor ID."""
    return (SEVERITY_WEIGHT.get(f["severity"], 9), 0 if f["status"] == "FAIL" else 1,
            0 if "model" in f["source"] else 1, f["factor_id"])


def select_actions(model):
    """At most MAX_ACTIONS actions. Fixes come from highest severity first, then FAIL before WARN (factor ID last);
    checks come from blocked or partial runs, audit defects, contradictions and NOT-VERIFIABLE gaps.
    At least one check is kept when there is one, so open questions are never crowded out."""
    findings = {f["finding_id"]: f for f in model["findings"]}
    fixes = sorted([f for f in findings.values() if f["status"] in ("FAIL", "WARN") and not f["contradictions"]],
                   key=issue_rank)
    checks = []
    order = ("access-denied", "partial-run", "audit-defect", "contradiction", "not-verifiable", "quality-problem")
    for kind in order:
        checks += [g for g in model["gaps"] if g["kind"] == kind
                   and not (g["factor_ids"] and set(g["factor_ids"]) <= KEY_ONLY_FACTORS)]
    if not fixes and not checks:
        checks = [g for g in model["gaps"] if g["kind"] == "unassessed"][:1]
    n_checks = min(len(checks), max(1, MAX_ACTIONS - len(fixes))) if checks else 0
    n_fix = min(len(fixes), MAX_ACTIONS - n_checks)
    actions = []
    for f in fixes[:n_fix]:
        bucket = "fix-first" if (f["status"] == "FAIL" or f["severity"] == "critical") and sum(a["bucket"] == "fix-first" for a in actions) < 3 else "fix-next"
        actions.append({
            "bucket": bucket, "finding_ids": [f["finding_id"]], "gap_ids": [], "factor_ids": [f["factor_id"]],
            "action": f"Fix: {f['title']} ({f['factor_id']})", "why": f["what_we_saw"], "detail": f["fix"],
            "owner_role": f["owner_role"], "effort": "not estimated", "severity": f["severity"],
            "evidence": EVIDENCE_PLAIN.get(f["evidence_class"], f["evidence_class"]),
            "plain": f"fix the problem with \"{f['title']}\"",
            "retest": "After the fix, run the audit again: this point should then show as fine."})
    for g in checks[:n_checks]:
        fids = [fd["finding_id"] for fd in findings.values() if fd["factor_id"] in g["factor_ids"]]
        verb = {"access-denied": "Restore access before judging the site",
                "partial-run": "Finish the interrupted scan before acting on it",
                "audit-defect": "Check the audit defect before trusting nearby results",
                "contradiction": "Compare the disagreeing observations before changing anything",
                "not-verifiable": "Collect the missing evidence",
                "quality-problem": "Repair the rejected finding",
                "unassessed": "Plan the first unassessed checks"}[g["kind"]]
        label = (" for " + ", ".join(g["factor_ids"][:3])) if g["factor_ids"] and g["kind"] != "unassessed" else ""
        actions.append({
            "bucket": "check-before-changing", "finding_ids": fids, "gap_ids": [g["gap_id"]],
            "factor_ids": g["factor_ids"][:3], "action": verb + label, "why": g["text"], "detail": g["resolver"],
            "plain": verb[0].lower() + verb[1:],
            "owner_role": "Site owner", "effort": "not estimated", "severity": None,
            "evidence": "a gap in the evidence, not a confirmed problem",
            "retest": "Run the audit again and confirm the gap is closed (the factor has a recorded status)."})
    for n, a in enumerate(actions, 1):
        a["action_id"] = f"A{n}"
    return [dict(sorted(a.items())) for a in actions]


def summarise(model):
    fs = model["findings"]
    web = model["coverage"]["website"]
    counts = {s: sum(1 for f in fs if f["status"] == s) for s in RUN_STATUSES}
    return {"findings": len(fs), "by_status": counts, "observations": len(model["observations"]),
            "gaps": len(model["gaps"]), "actions": len(model["actions"]),
            "audit_defects": len(model["manifest"]["audit_defects"]),
            "website_assessed": web["assessed"], "website_total": web["total"], "website_unassessed": web["unassessed"],
            "no_ranking_promise": "This report describes what was observed in this run. It does not predict or "
                                  "promise rankings, traffic or citations in AI answers."}


# ---------------------------------------------------------------- model validation
def _iso_ok(v, allow_none=False):
    return (v is None and allow_none) or (isinstance(v, str) and bool(ISO_OFFSET_RE.match(v)))


def check_schema_version(model, label="model"):
    from evidence_validate import check_schema_version as _check
    return _check(model, label)


def validate_model(model, catalogue=None, label="model"):
    """Validate a report model; raises ModelError listing every problem (see evidence_validate.py)."""
    from evidence_validate import validate_model as _validate
    return _validate(model, catalogue, label)


def load_model(path):
    model, _ = load_json(path)
    validate_model(model, load_catalogue(), label=os.path.basename(path))
    return model


def detect_kind(data):
    """'model', 'scan', 'coverage' or 'findings' for a loaded JSON value; None when unknown."""
    if isinstance(data, list):
        return "findings"
    if not isinstance(data, dict):
        return None
    if "schema" in data or "schema_version" in data:
        return "model"
    if data.get("tool") == "seo_scan.py":
        return "scan"
    if "factors_total" in data:
        return "coverage"
    return None


def model_from_files(input_path, coverage=None, findings=None, run_id=None, now=None):
    """Read the input files and return a validated model. A file that is already a model is validated as it is."""
    data, digest = load_json(input_path, "input")
    kind = detect_kind(data)
    if kind == "model":
        if coverage or findings:
            raise ModelError(["input is already a report model; do not combine it with other input files"])
        validate_model(data, load_catalogue(), label="input")
        return data
    parts = {"scan": None, "coverage": None, "findings": None}
    files = []
    if kind not in ("scan", "findings"):
        raise ModelError(["input: not a scan.json, findings.json or report model"])
    parts[kind] = data
    files.append({"role": kind, "name": os.path.basename(input_path), "sha256": digest})
    for role, path in (("coverage", coverage), ("findings", findings)):
        if path:
            d, h = load_json(path, f"{role} file")
            if parts[role] is not None:
                raise ModelError([f"two {role} inputs were given"])
            parts[role] = d
            files.append({"role": role, "name": os.path.basename(path), "sha256": h})
    inputs = (parts["coverage"] or {}).get("inputs") if isinstance(parts["coverage"], dict) else None
    if isinstance(inputs, dict):   # coverage.json names the exact scan and findings files it was made from
        have = {f["role"]: f["sha256"] for f in files}
        wrong = [role for role in ("scan", "findings")
                 if (role in have or inputs.get(f"{role}_sha256")) and inputs.get(f"{role}_sha256") != have.get(role)]
        if wrong:
            raise ModelError([f"coverage file: it was made from a different {role} file than the one given "
                              f"(compare the files that coverage_check.py verify read)" for role in wrong])
    return build_model(scan=parts["scan"], coverage=parts["coverage"], findings=parts["findings"],
                       run_id=run_id, now=now, input_files=files)


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser(description="Build or check the versioned report model (standard library only).")
    ap.add_argument("--scan", help="scan.json from seo_scan.py (or findings.json / a model)")
    ap.add_argument("--coverage", help="coverage.json from coverage_check.py verify")
    ap.add_argument("--findings", help="findings.json (model findings)")
    ap.add_argument("--out", help="write the model here (atomic write; an existing file is kept unless --overwrite)")
    ap.add_argument("--overwrite", action="store_true", help="replace the --out file if it already exists")
    ap.add_argument("--check", help="validate an existing model file and stop")
    a = ap.parse_args(argv)
    try:
        if a.check:
            m = load_model(a.check)
            print(json.dumps({"valid": True, "run_id": m["manifest"]["run_id"], "findings": len(m["findings"])}))
            return 0
        first = a.scan or a.findings
        if not first:
            ap.error("give --scan or --findings, or --check MODEL")
        model = model_from_files(first, coverage=a.coverage, findings=a.findings if a.scan else None)
    except ModelError as e:
        print("Stopped: input rejected.", file=sys.stderr)
        for line in e.problems:
            print(" - " + line, file=sys.stderr)
        return 2
    except (TypeError, AttributeError, KeyError) as e:   # a value of the wrong type that the checks did not name
        print(f"Stopped: input rejected (a value has the wrong type: {type(e).__name__}).", file=sys.stderr)
        return 2
    if a.out:
        why = output_problem(a.out, a.overwrite)
        if why:
            print("Stopped: " + why + ".", file=sys.stderr)
            return 2
        try:
            write_json_atomic(a.out, model, a.overwrite)
        except FileExistsError:
            print(f"Stopped: {a.out} already exists; choose a new name, or add --overwrite to replace it.", file=sys.stderr)
            return 2
        print(json.dumps({"written": os.path.basename(a.out), "run_id": model["manifest"]["run_id"],
                          "summary": {k: model["summary"][k] for k in ("findings", "gaps", "actions")}}))
    else:
        sys.stdout.write(dumps_model(model))
    return 0


if __name__ == "__main__":
    sys.exit(main())
