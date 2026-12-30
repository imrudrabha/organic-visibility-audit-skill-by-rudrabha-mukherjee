#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""Plan an audit and prove its coverage (the blind-spot identifier).

1) plan    : which parameters can run with the tools you have, and in what cheap-first order.
   python coverage_check.py plan --have network,browser,search [--scope page|site|full]
2) verify  : merge scanner results and model findings. Reports three numbers: LABELLED (factors that have a valid
   recorded status), AUTO-CHECKED (PASS/WARN/FAIL from the scanner's heuristics) and CITED (PASS/WARN/FAIL whose evidence names
   a dated source). CITED is split into OFFICIAL (cites a page on references/official-hosts.txt) and OBSERVED
   (cites any other address, usually the audited site). CITED means only that the source is named in the right form:
   this script does not open it or check that it supports the finding. Invalid entries are rejected as quality
   problems.
   python coverage_check.py verify --scan scan.json --findings findings.json [--plan plan.json] [--out coverage.json]
                                   [--require-complete]
   Exit codes: 0 fine, 2 quality problems, 3 unassessed factors with --require-complete.

3) start   : write a starter findings.json: one entry for every factor that still needs an answer, marked TO-DO.
   Methods your tools cannot run, and owner data you do not have, are filled in as NOT-VERIFIABLE with the reason.
   --not-applicable names groups that the site does not have (for example shop,video); they become NOT-APPLICABLE.
   python coverage_check.py start --scan scan.json --plan plan.json --not-applicable shop,video --out findings.json
4) fill    : put your answers (a JSON list with only the fields you judged) into findings.json. Repeat per category.
   python coverage_check.py fill --findings findings.json --answers answers.json --source "https://example.org/ read 2026-12-18"

findings.json is a list of objects: {"id": "F061" (a website factor) or "F104.01" (a field check), "status": "PASS|WARN|FAIL|INFO|NOT-VERIFIABLE|NOT-APPLICABLE",
"evidence_class": "Observed", "evidence": "...", "confidence": "high|medium|low", "note": "..."}.
PASS, WARN and FAIL need an allowed evidence_class, an allowed confidence and evidence that names its source:
  * a scanner result that exists in scan.json with the same status, written "scan:F061=PASS" (counted as auto-checked), or
  * an https address plus the date it was read (YYYY-MM-DD), or
  * "file:<name>" (saved page, screenshot, owner export) plus the date (YYYY-MM-DD).
INFO, NOT-VERIFIABLE and NOT-APPLICABLE need a real reason (evidence or note of at least 10 characters).
One text may answer at most 3 checks (PASS, WARN, FAIL or INFO). When the same words stand on more, all of them are
rejected: look at each check again and write what you saw for it, or mark it NOT-VERIFIABLE.
With --plan, PASS/WARN/FAIL for a method that the plan marked as blocked (tool not available) are rejected.
Field checks (parameters.csv rows with level "field-check", IDs like F104.01) are accepted with the same rules and
counted separately (field_checks_*); the website factor numbers (factors_*) cover the 411 factors only.
Several results for one ID: the worst status wins (FAIL, WARN, NOT-VERIFIABLE, INFO, PASS, NOT-APPLICABLE). A model
finding may refine INFO or NOT-VERIFIABLE; otherwise it replaces a status only when it is a worse verdict, so a model
WARN never hides a scanner FAIL. evidence_model.py imports the same rule (STATUS_WEIGHT, worst_status,
model_takes_over) so the report and this check agree.
Standard library only; no network use.
"""
import argparse, csv, datetime, hashlib, json, os, re, sys
import urllib.parse
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
PARAMS = os.path.join(HERE, "..", "references", "parameters.csv")
NEEDS = {"SCRIPT-HTML": {"html"}, "SCRIPT-HTTP": {"network"}, "SCRIPT-CRAWL": {"network"}, "RENDER": {"browser"},
         "FIELD-DATA": {"owner-data"}, "MODEL-REVIEW": {"html"}, "LIVE-SEARCH": {"search"}, "OWNER-DATA": {"owner-data"},
         "REFERENCE": set()}
TOOL_NAMES = set().union(*NEEDS.values())   # html, network, browser, search, owner-data
ORDER = ["REFERENCE", "SCRIPT-HTML", "SCRIPT-HTTP", "SCRIPT-CRAWL", "MODEL-REVIEW", "FIELD-DATA", "RENDER",
         "LIVE-SEARCH", "OWNER-DATA"]
TODO = "TO-DO"   # the status of a starter entry that is not filled in yet: never a result
FINAL = {"PASS", "WARN", "FAIL", "INFO", "NOT-VERIFIABLE", "NOT-APPLICABLE"}
EVIDENCE_CLASSES = {"verified", "observed", "derived", "estimated", "inferred"} | {m.lower() for m in NEEDS}
CONFIDENCE = {"high", "medium", "moderate", "low"}
MIN_EVIDENCE = 20
MIN_REASON = 10
SCAN_REF = re.compile(r"\bscan(?:\.json)?\s*[:#]\s*([A-Z]{1,2}\d{3}(?:\.\d{2})?)\s*[=:]\s*(PASS|WARN|FAIL|INFO|NOT-VERIFIABLE|NOT-APPLICABLE)\b")
HTTPS_REF = re.compile(r"https://[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
FILE_REF = re.compile(r"\bfile:\s*[^\s,;]{1,260}\.[A-Za-z0-9]{1,5}\b")   # bounded: linear on hostile text
DATE_REF = re.compile(r"\b20\d{2}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b")
HOSTS = os.path.join(HERE, "..", "references", "official-hosts.txt")
URL_TOKEN = re.compile(r"https://[^\s<>\"'`]{1,2000}")   # bounded: linear on hostile text
FIELD_CHECK_LEVELS = ("field-check", "field_check")   # parameters.csv writes "field-check"

# One precedence rule for several statuses of one ID, shared with evidence_model.py. Worst first.
STATUS_WEIGHT = {"FAIL": 0, "WARN": 1, "NOT-VERIFIABLE": 2, "INFO": 3, "PASS": 4, "NOT-APPLICABLE": 5}
REFINABLE = ("INFO", "NOT-VERIFIABLE")


def worst_status(statuses):
    """The worst of several statuses for one ID (FAIL before WARN before NOT-VERIFIABLE, INFO, PASS,
    NOT-APPLICABLE). Used for duplicate scanner results, so the order of the results never matters."""
    return min(statuses, key=lambda s: STATUS_WEIGHT.get(s, len(STATUS_WEIGHT)))


def model_takes_over(current, new):
    """True when a model finding with status `new` replaces the recorded status `current` of the same ID.
    It fills an empty slot, refines INFO or NOT-VERIFIABLE, or is a worse verdict (PASS, WARN, FAIL) than the
    recorded one. It never replaces a worse status: a model WARN or PASS never hides a scanner FAIL."""
    if current is None or current in REFINABLE:
        return True
    return new in ("PASS", "WARN", "FAIL") and STATUS_WEIGHT.get(new, 99) < STATUS_WEIGHT.get(current, 99)


# Groups of factors that a site either has or does not have. The auditor names a group only after looking.
GROUPS = {
    "shop": ("nothing is sold on this site", "F204 F205 F318 F319 F320 F321 F322 F323 F324 F325 F326 F327 F328 F329 F330 "
             "F331 F332"),
    "reviews": ("this site publishes no reviews or ratings", "F206 F333 F334"),
    "video": ("this site has no video", "F210 F278 F279 F280 F281 F282 F283 F284 F285 F286 F287 F288 F289 F290 F291 F292 "
              "F293 F294"),
    "podcast": ("this site has no podcast or audio episodes", "F295"),
    "local-business": ("this site is not for a local business", "F203 F311 F312 F313 F314 F315 F316 F404"),
    "languages": ("this site has one language version", "F296 F298 F299 F300 F301 F302 F309"),
    "news": ("this site is not a news publisher", "F335 F336"),
    "jobs-events": ("this site has no job adverts, events or livestreams", "F134 F135 F208 F209 F217 F343"),
    "forum": ("visitors cannot post on this site", "F213 F342 F394 F399"),
    "courses": ("this site has no courses or question sets", "F214 F215"),
    "recipes": ("this site has no recipes", "F212"),
    "films": ("this site has no film lists", "F216"),
    "datasets": ("this site publishes no dataset", "F207 F341"),
    "app": ("this site has no page about software or an app", "F218 F346"),
    "paywall": ("this site has no paywall", "F220 F344"),
    "site-move": ("no site move was seen or reported", "F154 F155"),
    "filters": ("this site has no filter or internal search pages", "F035 F129"),
}
NO_TOOL = {
    "OWNER-DATA": "Not available in this audit: it needs data that only the site owner has, such as Search Console, Bing or server records.",
    "RENDER": "No browser tool was available in this audit.",
    "LIVE-SEARCH": "No web search tool was available in this audit.",
    "FIELD-DATA": "Not available in this audit: real-visitor speed data (Core Web Vitals / CrUX) needs a report that the site owner shares.",
}


def _load_json(path, kind):
    """Read a JSON input file. Unreadable or wrongly shaped input stops with exit code 2 and a clear message
    (a quality problem), never with a traceback."""
    try:
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        print(f"cannot read {path}: {type(e).__name__}", file=sys.stderr)
        sys.exit(2)
    if not isinstance(data, kind):
        print(f"{path} must contain a JSON {'object' if kind is dict else 'list'}", file=sys.stderr)
        sys.exit(2)
    return data


def official_hosts():
    """Hosts of first-party documentation (references/official-hosts.txt). Empty if the file is missing."""
    try:
        with open(HOSTS, encoding="utf-8") as f:
            return {l.strip().lower() for l in f if l.strip() and not l.lstrip().startswith("#")}
    except OSError:
        return set()


def real_date(evidence):
    """True if the evidence holds a date in YYYY-MM-DD form that exists on the calendar (not 2026-02-31)."""
    for m in DATE_REF.finditer(evidence):
        try:
            datetime.date.fromisoformat(m.group(0))
            return True
        except ValueError:
            continue
    return False


def cited_hosts(evidence):
    """Host of every complete https address in the evidence, read with the URL parser. An address with a user
    name or password, or a port that cannot be read, gives no host."""
    out = []
    for token in URL_TOKEN.findall(evidence):
        try:
            s = urllib.parse.urlsplit(token.rstrip(".,;:)]}'\""))
            _port = s.port   # noqa: F841  (raises ValueError for a broken port)
        except ValueError:
            continue
        if s.scheme == "https" and s.hostname and "@" not in s.netloc:
            out.append(s.hostname.lower().rstrip("."))
    return out


def cites_official(evidence, hosts):
    """True if the evidence cites an https address on an official host or one of its subdomains."""
    for h in cited_hosts(evidence):
        h = h[4:] if h.startswith("www.") else h
        if any(h == o or h.endswith("." + o) for o in hosts):
            return True
    return False


def evidence_kind(evidence, scan_status, fid=None, status=None):
    """Return ('cited' or 'scanner', None) when the evidence names a real source, or (None, problem).
    Scanner-only evidence counts only when it names this exact ID (fid) with the same verdict (status) that the
    scanner recorded; a different verdict needs its own dated evidence."""
    if len(evidence) < MIN_EVIDENCE or not re.search(r"[A-Za-z]{3}", evidence):
        return None, f"evidence too short or not descriptive (at least {MIN_EVIDENCE} characters)"
    dated = real_date(evidence)
    if ((HTTPS_REF.search(evidence) and cited_hosts(evidence)) or FILE_REF.search(evidence)) and dated:
        return "cited", None
    refs = SCAN_REF.findall(evidence)
    if refs:
        bad = [f"{i}={st}" for i, st in refs if st not in scan_status.get(i, ())]
        if bad:
            return None, f"scanner reference(s) {bad} do not match scan.json"
        if fid and not any(i == fid for i, _st in refs):
            return None, f"the scanner reference(s) are for other IDs, not {fid}"
        if fid and status and not any(i == fid and s == status for i, s in refs):
            return None, (f"the scanner recorded a different verdict for {fid}; to report {status}, give dated "
                          "evidence (an https address or file plus the read date)")
        return "scanner", None
    return None, ("evidence names no checkable source: give scan:<ID>=<STATUS> from scan.json, or an https address "
                  "plus the read date (YYYY-MM-DD), or file:<name> plus the date")


MAX_SAME_TEXT = 3     # one page can settle a few checks at once; the same words on more show that nobody looked
_SOURCE_PART = re.compile(r"https?://\S+|\bfile:\S+|\bscan(?:\.json)?\s*[:#]\s*\S+|\bscan\.json\b|\b[A-Z]{1,2}\d{2,3}(?:\.\d{2})?\b", re.I)


def _own_words(entry, row):
    """The words of an answer without its source, numbers and the name of its check, to compare answers."""
    text = str(entry.get("evidence") or "").strip() or str(entry.get("note") or "")
    text = _SOURCE_PART.sub(" ", text).lower()
    for name in (row.get("parameter"), row.get("plain_check")):
        if name:
            text = text.replace(name.lower().rstrip("?."), " ")
    text = re.sub(r"\b(?:read|checked|opened)(?: on)?\s+(?=\d{4}-\d{2}-\d{2})", " ", text)
    return " ".join(re.sub(r"[\d!-/:-@\[-`{-~\u2013\u2014\u2026\u201c\u201d\u2018\u2019]+", " ", text).split())


def repeated_answers(entries, params=None):
    """{id: number of checks} for the answers whose words stand on more than MAX_SAME_TEXT different checks. An
    answer that points to its own scanner result needs no own words, and a background check (REFERENCE), an open
    check or one that does not apply may share its reason."""
    rows = {r["id"]: r for r in (load_params() if params is None else params)}
    groups = defaultdict(dict)
    for e in entries:
        fid = e.get("id") if isinstance(e, dict) else None
        if not isinstance(fid, str) or fid not in rows or e.get("status") not in ("PASS", "WARN", "FAIL", "INFO"):
            continue
        if rows[fid]["check_method"] == "REFERENCE" or any(i == fid for i, _s in SCAN_REF.findall(str(e.get("evidence") or ""))):
            continue
        groups[_own_words(e, rows[fid])].setdefault(fid.split(".")[0], []).append(fid)
    return {fid: len(checks) for checks in groups.values() if len(checks) > MAX_SAME_TEXT
            for ids in checks.values() for fid in ids}


def _same_text(count):
    return (f"the same words answer {count} checks (at most {MAX_SAME_TEXT}): look at each check and write what you saw "
            "for it, or mark it NOT-VERIFIABLE")


def load_params():
    with open(PARAMS, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def plan(args):
    have = {h.strip() for h in args.have.split(",") if h.strip()}
    unknown = sorted(have - TOOL_NAMES)
    if unknown:
        sys.exit(f"unknown tool name(s) in --have: {', '.join(unknown)} (use: {', '.join(sorted(TOOL_NAMES))})")
    have |= {"html"}
    rows = [r for r in load_params() if r["level"] == "factor"]
    if args.scope == "page":
        rows = [r for r in rows if "page" in r["layer"].split("+")]
    elif args.scope == "site":
        rows = [r for r in rows if "site" in r["layer"].split("+") or "page" in r["layer"].split("+")]   # no off-site factors
    by = defaultdict(list)
    for r in rows:
        ok = NEEDS[r["check_method"]] <= have
        by[(ORDER.index(r["check_method"]), r["check_method"], ok)].append(r["id"])
    out = {"tools_available": sorted(have), "scope": args.scope, "steps": [], "blocked": []}
    for (_order, m, ok), ids in sorted(by.items()):
        entry = {"method": m, "count": len(ids), "token_cost_tier": next(r["token_cost_tier"] for r in rows if r["check_method"] == m),
                 "ids": ids}
        (out["steps"] if ok else out["blocked"]).append(entry)
    out["runnable"] = sum(s["count"] for s in out["steps"])
    out["blocked_count"] = sum(s["count"] for s in out["blocked"])
    left_out = sum(1 for r in load_params() if r["level"] == "factor") - len(rows)
    if left_out:
        print(f"NOTE: the scope '{args.scope}' leaves out {left_out} of the 411 factors. For all of them, and for the check book, "
              "use --scope full.", file=sys.stderr)
    s = json.dumps(out, indent=1)
    if args.out:
        write_output(args.out, s, args.overwrite)
    print(json.dumps({k: out[k] for k in ("tools_available", "runnable", "blocked_count")}) if args.out else s)


VERDICTS = {"PASS", "WARN", "FAIL"}


def start(args):
    """Write a starter findings.json, so that nobody types the fixed part of several hundred entries by hand."""
    rows = [r for r in load_params() if r["level"] == "factor" or (args.field_checks and r["level"] in FIELD_CHECK_LEVELS)]
    names = [g.strip().lower() for g in (args.not_applicable or "").split(",") if g.strip()]
    unknown = [g for g in names if g not in GROUPS]
    if unknown:
        sys.exit(f"unknown group(s): {', '.join(unknown)} (use: {', '.join(GROUPS)})")
    absent = {fid: GROUPS[g][0] for g in names for fid in GROUPS[g][1].split()}
    plan_data = _load_json(args.plan, dict)
    blocked = {x.get("method") for x in plan_data.get("blocked") or [] if isinstance(x, dict)}
    in_scope = {i for k in ("steps", "blocked") for x in plan_data.get(k) or [] if isinstance(x, dict)
                for i in x.get("ids") or []}
    seen = {}
    for r in (_load_json(args.scan, dict).get("results") or []) if args.scan else []:
        if isinstance(r, dict) and r.get("status") in FINAL:
            seen.setdefault(r.get("id"), []).append(r["status"])
    out, counts = [], Counter()
    for r in rows:
        fid, parent, m = r["id"], r["parent"] or r["id"], r["check_method"]
        if in_scope and parent not in in_scope:
            continue
        # The scanner's result is final for its own factors. For the others it is only a first signal to review.
        if fid in seen and (m.startswith("SCRIPT") or worst_status(seen[fid]) not in REFINABLE):
            continue
        if parent in absent:
            out.append({"id": fid, "status": "NOT-APPLICABLE", "note": f"Does not apply: {absent[parent]}."})
        elif m in blocked and m in NO_TOOL:
            out.append({"id": fid, "status": "NOT-VERIFIABLE", "note": NO_TOOL[m]})
        else:
            e = {"id": fid, "check": r["plain_check"] or r["parameter"], "method": m, "status": TODO,
                 "evidence_class": "observed", "confidence": "", "evidence": "", "note": ""}
            if fid in seen:
                e["scanner_signal"] = "see " + fid + " in scan.json"
            out.append(e)
        counts[out[-1]["status"]] += 1
    write_output(args.out, _one_per_line(out), args.overwrite)
    print(json.dumps({"written": args.out, "entries": len(out), "to_do": counts[TODO],
                      "filled_not_applicable": counts["NOT-APPLICABLE"],
                      "filled_not_verifiable": counts["NOT-VERIFIABLE"]}))
    print("status: PASS, WARN, FAIL, INFO, NOT-VERIFIABLE or NOT-APPLICABLE. confidence: high, medium or low.")
    print("PASS, WARN and FAIL need evidence with an https address and the read date. The other three need only a note.")
    print("For WARN and FAIL you may add: " + PLAIN_FIELDS)
    print("Sample answers.json: " + SAMPLE)
    print("Groups for --not-applicable (name one only when its sentence is true): "
          + "; ".join(f"{g} = {why}" for g, (why, _ids) in GROUPS.items()))


PLAIN_FIELDS = ("severity (critical, high, medium, low, opportunity, informational), fix, plain_why (up to 300 characters), "
                "done_when (up to 200), effort (low, medium, high), who (Writer, Web developer, Owner), job (up to 80).")
SAMPLE = ('[{"id": "F061", "status": "PASS", "confidence": "medium", "evidence": "https://example.org/report read '
          '2026-12-18: the page gives its own survey figures."}, {"id": "F033", "status": "NOT-APPLICABLE", "note": '
          '"No two pages cover the same topic."}]')


def _one_per_line(entries):
    """A JSON list with one entry per line: short to read, and one line changes when one answer changes."""
    return "[\n" + ",\n".join(json.dumps(e, ensure_ascii=False) for e in entries) + "\n]\n"


def fill(args):
    """Put answers into findings.json. Only the named fields of the named entries change."""
    findings, answers = _load_json(args.findings, list), _load_json(args.answers, list)
    known = {r["id"] for r in load_params()}
    problems = []
    for i, a in enumerate(answers):
        if not isinstance(a, dict) or a.get("id") not in known:
            problems.append(f"answer {i + 1}: unknown or missing id")
        elif a.get("status") not in FINAL:
            problems.append(f"{a['id']}: status must be one of {', '.join(sorted(FINAL))}")
    if args.source and not (real_date(args.source) and (cited_hosts(args.source) or FILE_REF.search(args.source))):
        problems.append("--source must name an https address or file:<name>, and the read date (YYYY-MM-DD)")
    if os.path.islink(args.findings):
        problems.append(f"{args.findings} is a link; give a normal file name")
    def stop_on(problems):
        if problems:
            print("Nothing was changed:\n - " + "\n - ".join(problems), file=sys.stderr)
            sys.exit(2)
    stop_on(problems)
    by = {e.get("id"): n for n, e in enumerate(findings) if isinstance(e, dict)}
    for a in answers:
        a = dict(a)
        ev = str(a.get("evidence") or "")
        if args.source and a["status"] in VERDICTS and ev and not (
                cited_hosts(ev) or FILE_REF.search(ev) or SCAN_REF.search(ev)):
            a["evidence"] = f"{args.source.strip().rstrip(':')}: {ev}"
        old = findings[by[a["id"]]] if a["id"] in by else {}
        new = {k: v for k, v in dict(old, **a).items() if k not in ("check", "method", "scanner_signal") and v != ""}
        if a["status"] not in VERDICTS and "evidence" not in a:
            new.pop("evidence_class", None)
            if old.get("status") in VERDICTS:      # the old proof belonged to the old verdict
                new.pop("evidence", None)
        elif a["status"] in VERDICTS:
            new.setdefault("evidence_class", "observed")
        if a["id"] in by:
            findings[by[a["id"]]] = new
        else:
            by[a["id"]] = len(findings)
            findings.append(new)
    same = repeated_answers(findings)
    refused = defaultdict(list)
    for fid in sorted({a["id"] for a in answers} & set(same)):
        refused[same[fid]].append(fid)
    stop_on([f"{', '.join(ids)}: {_same_text(count)}" for count, ids in sorted(refused.items())])
    write_output(args.findings, _one_per_line(findings), True)
    left = [e["id"] for e in findings if isinstance(e, dict) and e.get("status") == TODO]
    print(json.dumps({"answers": len(answers), "still_to_do": len(left), "next": left[:10]}))


def verify(args):
    """Separate numbers:
    labelled     = the factor has a valid final status (any of FINAL);
    auto_checked = PASS, WARN or FAIL from the scanner's heuristics (or a model finding that only cites scan.json);
    cited        = PASS, WARN or FAIL from a model finding with an allowed evidence class and confidence, and evidence
                   that cites an https address or a file plus the date (the form is checked, not the content).
    INFO, NOT-VERIFIABLE and NOT-APPLICABLE are labelled, never cited, and need a real reason. Invalid entries are
    quality problems and count as unassessed. Exit code 2 when there are quality problems (3 with --require-complete
    and gaps)."""
    params = load_params()
    hosts = official_hosts()
    factors = {r["id"]: r for r in params if r["level"] == "factor"}
    field_checks = {r["id"]: r for r in params if r["level"] in FIELD_CHECK_LEVELS}
    known = dict(factors, **field_checks)
    # got holds website factors and field checks; they are counted apart below. scan_status keeps every status
    # the scanner reported for an ID, so "scan:F398=PASS" matches when any F398 result is PASS.
    got, bad, scan_status, scanner_errors = {}, [], {}, []
    if args.scan:
        scan_data = _load_json(args.scan, dict)
        if not isinstance(scan_data.get("results"), list):
            print(f"{args.scan}: the \"results\" field must be a list", file=sys.stderr)
            sys.exit(2)
        for r in scan_data["results"]:
            if not isinstance(r, dict):
                bad.append({"id": None, "problem": "scanner result is not an object"})
                continue
            fid, st = r.get("id"), r.get("status")
            if not isinstance(fid, str) or fid not in known:
                continue
            if st == "ERROR":
                # The scanner could not evaluate this factor (status ERROR, for example for unparseable HTML).
                # That is a gap in the evidence, not a quality problem of the findings: the factor
                # stays unassessed and is listed under scanner_errors.
                scanner_errors.append({"id": fid, "problem": "the scanner reported ERROR (no evaluation)"})
                continue
            if not isinstance(st, str) or st not in FINAL:
                bad.append({"id": fid, "problem": f"scanner status '{st}' is not a valid final status"})
                continue
            scan_status.setdefault(fid, set()).add(st)
            prev = got.get(fid)
            if prev is None or worst_status([prev["status"], st]) != prev["status"]:   # worst wins, order-free
                got[fid] = {"status": st, "source": "scanner", "cited": False, "auto": st in VERDICTS}
    blocked, todo = set(), []
    if getattr(args, "plan", None):
        plan_data = _load_json(args.plan, dict)
        if not isinstance(plan_data.get("blocked"), list):
            print(f"{args.plan}: the \"blocked\" field must be a list", file=sys.stderr)
            sys.exit(2)
        blocked = {x.get("method") for x in plan_data["blocked"]
                   if isinstance(x, dict) and isinstance(x.get("method"), str)}
    if args.findings:
        findings = _load_json(args.findings, list)
        same = repeated_answers(findings, params)
        for r in findings:
            if not isinstance(r, dict):
                bad.append({"id": None, "problem": "finding is not an object"})
                continue
            fid, st = r.get("id"), r.get("status")
            if st == TODO:
                todo.append(fid)                       # not filled in yet: the factor stays unassessed
                continue
            if not isinstance(fid, str) or fid not in known:
                bad.append({"id": fid if isinstance(fid, str) else repr(fid)[:40],
                            "problem": "unknown factor or field-check id"})
                continue
            if not isinstance(st, str):
                bad.append({"id": fid, "problem": "status is not text"})
                continue
            if st not in FINAL:
                bad.append({"id": fid, "problem": f"status '{st}' is not a valid final status"})
                continue
            evidence = " ".join(str(r.get("evidence") or "").split())
            note = " ".join(str(r.get("note") or "").split())
            problems, kind = [], None
            if st in VERDICTS:
                ec = str(r.get("evidence_class") or "").strip().lower()
                if not ec:
                    problems.append("no evidence_class")
                elif ec not in EVIDENCE_CLASSES:
                    problems.append(f"evidence_class '{r.get('evidence_class')}' is not allowed")
                conf = str(r.get("confidence") or "").strip().lower()
                if not conf:
                    problems.append("no confidence level")
                elif conf not in CONFIDENCE:
                    problems.append(f"confidence '{r.get('confidence')}' is not allowed (high, medium or moderate, low; "
                                    "use NOT-VERIFIABLE when the evidence is insufficient)")
                if not evidence:
                    problems.append("no evidence")
                else:
                    kind, why = evidence_kind(evidence, scan_status, fid, st)
                    if why:
                        problems.append(why)
                method = known[fid]["check_method"]
                if method in blocked:
                    problems.append(f"the plan marked {method} as blocked (tool not available), so {st} cannot be verified")
            else:
                reason = evidence or note
                if len(reason) < MIN_REASON or not re.search(r"[A-Za-z]{3}", reason):
                    problems.append(f"no real reason given (evidence or note of at least {MIN_REASON} characters)")
            if fid in same:
                problems.append(_same_text(same[fid]))
            if problems:
                bad.append({"id": fid, "problem": "model finding rejected: " + ", ".join(problems)})
                continue
            prev = got.get(fid)
            # Same rule as evidence_model._decide: refine INFO / NOT-VERIFIABLE, otherwise the worst verdict wins.
            if model_takes_over(prev["status"] if prev else None, st):
                got[fid] = {"status": st, "source": "model", "cited": kind == "cited", "auto": kind == "scanner",
                            "official": kind == "cited" and cites_official(evidence, hosts),
                            "confidence": r.get("confidence"), "evidence_class": r.get("evidence_class")}
    missing, unverifiable = [], []
    for fid, p in factors.items():
        g = got.get(fid)
        if not g:
            missing.append({"id": fid, "parameter": p["parameter"], "method": p["check_method"], "resolver": p["fallback"]})
        elif g["status"] == "NOT-VERIFIABLE":
            unverifiable.append({"id": fid, "parameter": p["parameter"], "method": p["check_method"], "resolver": p["fallback"]})
    web_got = {fid: g for fid, g in got.items() if fid in factors}
    fc_got = {fid: g for fid, g in got.items() if fid in field_checks}
    statuses = Counter(g["status"] for g in web_got.values())
    cited = sum(1 for g in web_got.values() if g["cited"])
    auto = sum(1 for g in web_got.values() if g.get("auto") and not g["cited"])
    official = sum(1 for g in web_got.values() if g.get("official"))
    n = len(factors)
    report = {
        # SHA-256 of the exact files read, so the report tool can refuse a coverage file from another run.
        "inputs": {"scan_sha256": file_sha256(args.scan), "findings_sha256": file_sha256(args.findings)},
        "factors_total": n,
        "factors_labelled": sum(statuses.values()),
        "factors_cited": cited,
        "factors_cited_official": official,
        "factors_cited_observed": cited - official,
        "labelled_percent": round(100 * (n - len(missing)) / n, 1),
        "cited_percent": round(100 * cited / n, 1),
        "factors_auto_checked": auto,
        "auto_checked_percent": round(100 * auto / n, 1),
        "plan_used": bool(getattr(args, "plan", None)),
        "status_counts": dict(statuses),
        "field_checks_total": len(field_checks),
        "field_checks_labelled": len(fc_got),
        "field_checks_cited": sum(1 for g in fc_got.values() if g["cited"]),
        "field_check_status_counts": dict(Counter(g["status"] for g in fc_got.values())),
        "blind_spots_unassessed": missing,
        "blind_spots_not_verifiable": unverifiable,
        "findings_to_do": todo,
        "quality_problems": bad,
        "scanner_errors": scanner_errors,
        "rule": "'Labelled' only counts the factors that have a recorded status. 'Auto-checked' factors come from the scanner's "
                "heuristics and must be reported separately. Only 'cited' factors name a dated source. 'Cited' does "
                "not mean checked: never call these findings 'verified' or 'proven' in the report. "
                "Report 'cited' in two parts: 'official' cites a page on references/official-hosts.txt; "
                "'observed' cites any other address (usually the audited site itself or a named file), "
                "not an official guideline. This script checks only the form of the evidence (address, host and "
                "date): it does not open the page or check that the page supports the finding. "
                "The report may not say 'complete' while blind_spots_unassessed is non-empty, and must show both numbers. "
                "Every NOT-VERIFIABLE item must appear in the report's limitations with its resolver.",
    }
    s =json.dumps(report, indent=1, ensure_ascii=False)
    if args.out:
        write_output(args.out, s, args.overwrite)
    print(json.dumps({k: report[k] for k in ("factors_total", "factors_labelled", "factors_auto_checked", "factors_cited",
                                             "factors_cited_official", "factors_cited_observed",
                                             "labelled_percent", "auto_checked_percent", "cited_percent",
                                             "status_counts", "field_checks_labelled")}, indent=1))
    print(f"unassessed: {len(missing)}  not verifiable: {len(unverifiable)}  quality problems: {len(bad)}"
          + (f"  still TO-DO in findings.json: {len(todo)}" if todo else ""))
    if bad:
        sys.exit(2)
    if getattr(args, "require_complete", False) and missing:
        sys.exit(3)


def show(args):
    """Print only the factor rows asked for, so the AI does not read the whole parameters.csv."""
    ids = {i.strip().upper() for i in (args.ids or "").split(",") if i.strip()}
    rows = [r for r in load_params() if r["level"] == "factor"]
    if ids:
        rows = [r for r in rows if r["id"].upper() in ids]
    if args.method:
        rows = [r for r in rows if r["check_method"].upper() == args.method.upper()]
    if args.category:
        rows = [r for r in rows if r["category"].lower().startswith(args.category.lower())]
    if args.list_categories:
        cats = {}
        for r in rows:
            cats[r["category"]] = cats.get(r["category"], 0) + 1
        for c in sorted(cats):
            print(f"{c} ({cats[c]})")
        return
    if not (ids or args.method or args.category):
        print("Give --ids, --method or --category (or --list-categories). Printing all 411 factors is what this command avoids.")
        sys.exit(2)
    notes = list(dict.fromkeys(r["fallback"] or "-" for r in rows))   # many rows share a fallback: print each once
    for n, text in enumerate(notes, 1):
        print(f"fallback {n}: {text}")
    for r in rows:
        print(f"{r['id']} | {r['parameter']} | {r['category']} | {r['check_method']}"
              + (" | myth guard" if r["myth_guard"] == "yes" else "")
              + f" | fallback {notes.index(r['fallback'] or '-') + 1} | sources: {r['source_refs'] or '-'}")
    print(f"{len(rows)} factor(s)")


def file_sha256(path):
    """SHA-256 of a file's bytes, or None when no file was given or it cannot be read."""
    if not path:
        return None
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def output_problem(path, overwrite=False):
    """None when `path` may be written; otherwise a short reason. A link is never written through, and an existing
    file is replaced only with --overwrite, so a run cannot silently destroy an earlier result."""
    if os.path.islink(path):
        return f"{path} is a link; give a normal file name"
    if os.path.exists(path) and not overwrite:
        return f"{path} already exists; choose a new name, or add --overwrite to replace it"
    return None


def write_output(path, text, overwrite=False):
    """Write text to path. Without overwrite the file is created exclusively, so a file that appeared after the
    first check (another run, for example) is never replaced. A link is never written through."""
    why = output_problem(path, overwrite)
    if why:
        raise SystemExit("Stopped: " + why + ".")
    try:
        with open(path, "w" if overwrite else "x", encoding="utf-8", errors="backslashreplace") as f:
            f.write(text)
    except FileExistsError:
        raise SystemExit(f"Stopped: {path} already exists; choose a new name, or add --overwrite to replace it.")


def main():
    if hasattr(sys.stdout, "reconfigure"):   # a pipe may use a legacy code page and fail on non-Latin text or emoji
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("plan"); p1.add_argument("--have", default=""); p1.add_argument("--scope", default="full", choices=["page", "site", "full"]); p1.add_argument("--out"); p1.add_argument("--overwrite", action="store_true")
    p2 = sub.add_parser("verify"); p2.add_argument("--scan"); p2.add_argument("--findings"); p2.add_argument("--out"); p2.add_argument("--overwrite", action="store_true", help="replace --out if it exists"); p2.add_argument("--plan", help="plan.json from 'plan'; verdicts for blocked methods are rejected"); p2.add_argument("--require-complete", action="store_true", help="exit 3 if any factor is unassessed")
    p3 = sub.add_parser("show", help="print only the factor rows you need (by id, check method or category)")
    p3.add_argument("--ids", help="comma list, for example F039,F162"); p3.add_argument("--method", help="check method, for example MODEL-REVIEW")
    p3.add_argument("--category", help="category or its start, for example C04"); p3.add_argument("--list-categories", action="store_true")
    p4 = sub.add_parser("start", help="write a starter findings.json with one entry per factor that needs an answer")
    p4.add_argument("--plan", required=True, help="plan.json from 'plan'"); p4.add_argument("--scan", help="scan.json, to leave out what the scanner answered")
    p4.add_argument("--not-applicable", help="comma list of groups the site does not have: " + ", ".join(GROUPS))
    p4.add_argument("--field-checks", action="store_true", help="add the 41 finer field checks")
    p4.add_argument("--out", required=True); p4.add_argument("--overwrite", action="store_true", help="replace --out if it exists")
    p5 = sub.add_parser("fill", help="put your answers into findings.json")
    p5.add_argument("--findings", required=True); p5.add_argument("--answers", required=True, help="JSON list with your answers")
    p5.add_argument("--source", help="page and read date for answers whose evidence names no source, for example "
                                     "\"https://example.org/ read 2026-12-18\"")
    a = ap.parse_args()
    if getattr(a, "out", None):
        why = output_problem(a.out, a.overwrite)
        if why:
            raise SystemExit("Stopped: " + why + ".")
    {"plan": plan, "verify": verify, "show": show, "start": start, "fill": fill}[a.cmd](a)


if __name__ == "__main__":
    main()
