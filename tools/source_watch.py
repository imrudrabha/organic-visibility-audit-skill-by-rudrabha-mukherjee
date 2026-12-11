#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../NOTICE and ../LICENSE.
"""Official source watch (a maintainer tool, not part of the skill packages): checks the source pages in
shared/references/sources.csv and lists the ones that
broke, moved, changed their title or changed their main text since the saved baseline.

Why: official guidance changes often. A changed page means the factors that cite it
must be re-read before the next version. This script finds those pages without any AI model.

Usage
  python tools/source_watch.py --out watch.json [--baseline tools/sources-baseline.json] [--summary watch.md]
  python tools/source_watch.py --write-baseline tools/sources-baseline.json      (record today's state)

What it compares per address: status code, final address, page title, and a fingerprint (SHA-256) and length of the
page's main text (main or article when present, otherwise the body without navigation, header, footer and aside;
dates, times and "last updated" labels are removed first; PDF files are fingerprinted as bytes). A changed
fingerprint means "re-read this page"; it can still be caused by cosmetic edits. Sources that were already broken or
moved in the baseline are listed as BASELINE-PROBLEM. Titles that read like instructions are withheld.
It reuses the scanner's safe fetch (public addresses only, GET only, 1 request per second, time and size limits)
and stores only addresses, status codes, titles, fingerprints and lengths. Duplicate addresses are checked once.
A network error is retried once. Python 3.8+ standard library only.
"""
import argparse, csv, hashlib, html, json, os, platform, re, subprocess, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared", "scripts"))
import seo_scan  # noqa: E402  (the skill's scanner: safe fetch, masking)

VERSION = "1.0.0"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SOURCES = os.path.join(HERE, "..", "shared", "references", "sources.csv")
RETRY_WAIT = 5
# Fingerprint method. "main-text": main content only (main/article when present, otherwise body without nav, header,
# footer and aside), dates and times removed, PDF hashed as bytes. Rows made with another method (or none) are not
# compared on content, because the numbers would differ for every page.
FP_METHOD = "main-text"
SKIP_TAGS = {"script", "style", "noscript", "template", "svg", "head", "iframe", "object", "canvas", "math"}
RAW_TEXT_TAGS = {"script", "style"}
CHROME_TAGS = {"nav", "header", "footer", "aside"}
MAIN_TAGS = {"main", "article"}
_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?"
DATE_RES = [re.compile(x, re.I) for x in (
    r"\b\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:z|[+-]\d{2}:?\d{2})?)?\b",
    r"\b\d{1,2}(?:st|nd|rd|th)?\s+" + _MONTH + r",?\s+\d{4}\b",
    r"\b" + _MONTH + r"\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4}\b",
    r"\b\d{1,2}[/.]\d{1,2}[/.]\d{2,4}\b",
    r"\b\d{1,2}:\d{2}(?::\d{2})?\s*(?:[ap]\.?m\.?|utc|gmt)?\b",
    r"(?:\u00a9|\(c\)|copyright)\s*\d{4}(?:\s*[-–]\s*\d{4})?",
    r"\b(?:last\s+(?:updated|modified|reviewed)|updated(?:\s+on)?|published(?:\s+on)?)\s*:?",
    r"\b(?:utc|gmt|ist)\b",
)]


_TAG_NAME = re.compile(r"(/?)\s*([A-Za-z][A-Za-z0-9:-]{0,40})")   # used on inner.lstrip(): one \s* run only


class _Parsed:
    def __init__(self):
        self.title = None
        self.all_parts, self.main_parts = [], []


def _parse(raw):
    """Linear-time text extraction with str.find (a regular expression or html.parser would be slow on unclosed
    tags). An unclosed tag or comment ends the text. Heuristic, not a full HTML parser."""
    out, pos, n = _Parsed(), 0, len(raw)
    lower = raw.lower()
    skip = chrome = main = 0
    in_title = False
    def text(t):
        if not t:
            return
        if in_title:
            if len(out.title or "") < 2000:
                out.title = ((out.title or "") + t[:2000])[:2000]
            return
        if skip:
            return
        if main:
            out.main_parts.append(t)
        if not chrome:
            out.all_parts.append(t)
    while pos < n:
        lt = raw.find("<", pos)
        if lt < 0:
            text(raw[pos:])
            break
        text(raw[pos:lt])
        if raw.startswith("<!--", lt):
            end = raw.find("-->", lt + 4)
            if end < 0:
                break
            pos = end + 3
            continue
        gt = raw.find(">", lt + 1)
        if gt < 0:
            break                       # unclosed tag: the rest is not text
        inner = raw[lt + 1:gt]
        pos = gt + 1
        m = _TAG_NAME.match(inner.lstrip())
        if not m:
            if not inner[:1].isalpha() and inner[:1] not in ("/", "!", "?"):
                text("<" + inner + ">")
            continue
        closing, tag = m.group(1) == "/", m.group(2).lower()
        self_closing = inner.rstrip().endswith("/")
        if tag == "title":
            if not closing and out.title is None:
                in_title, out.title = True, ""
            elif closing:
                in_title = False
        elif in_title:
            continue
        elif tag in SKIP_TAGS:
            if closing:
                skip = max(0, skip - 1)
            elif not self_closing:
                skip += 1
                if tag in RAW_TEXT_TAGS:        # script or style: jump straight to the end tag ('<' is allowed inside)
                    end = lower.find("</" + tag, pos)
                    if end < 0:
                        break
                    pos = end
        elif tag in CHROME_TAGS:
            chrome = max(0, chrome - 1) if closing else chrome + 1
        elif tag in MAIN_TAGS:
            main = max(0, main - 1) if closing else main + 1
        else:
            text(" ")                    # a tag separates words
    out.title = html.unescape(out.title) if out.title is not None else None
    out.all_parts = [html.unescape("".join(out.all_parts))]
    out.main_parts = [html.unescape("".join(out.main_parts))] if "".join(out.main_parts).strip() else []
    return out


def page_text(raw):
    """Visible main text of a page: main/article text when present, otherwise the body without navigation."""
    p = _parse(raw)
    return " ".join(" ".join(p.main_parts or p.all_parts).split())


_LONE_PUNCT = re.compile(r"(?<=\s)[.,:;()\-]+(?=\s)")


def normalise_for_fingerprint(text):
    """Remove dates, times and 'last updated' labels, so a date-only change does not alarm."""
    for rx in DATE_RES:
        text = rx.sub(" ", text)
    text = _LONE_PUNCT.sub(" ", " " + text + " ")      # punctuation left behind by a removed date
    return " ".join(text.split())


def describe(body, headers):
    body, headers = body or b"", headers or {}
    ctype = str({str(k).lower(): v for k, v in headers.items()}.get("content-type", "")).lower()
    if "pdf" in ctype or body[:5] == b"%PDF-":
        return "", hashlib.sha256(body).hexdigest()[:16], len(body)       # binary fingerprint for PDF files
    p = _parse(seo_scan.decode(body, headers))
    title = seo_scan.mask(" ".join((p.title or "").split()), limit=200)
    if title and seo_scan.instruction_like(title):
        title = "[title withheld: instruction-like text]"
    text = normalise_for_fingerprint(" ".join(" ".join(p.main_parts or p.all_parts).split()))
    return title, hashlib.sha256(text.encode("utf-8")).hexdigest()[:16], len(text)


def official_scope(allowed):
    """fetch(allow=...) rule: only https addresses on the official hosts. Checked before every request and
    every redirect hop, so an unofficial or plain-http address is never contacted."""
    allowed = {seo_scan.bare_host(h) for h in allowed}
    def allow(u):
        s = seo_scan.seo_fetch.safe_split(u)   # None for a bad port or a broken IPv6 host
        if s is None:
            return "the address could not be read"
        if s.scheme != "https":
            return "not an https address"
        if seo_scan.bare_host(s.hostname) not in allowed:
            return "the host is not on the official list"
        return None
    return allow


def check_one(url, allowed=None):
    """Fetch one source page. With `allowed` (a set of hosts), only https addresses on those hosts are
    contacted, also across redirects."""
    scope = official_scope(allowed) if allowed is not None else None
    r = seo_scan.fetch(url, "GET", max_bytes=2_000_000, allow=scope)
    if r.get("status") is None and not r.get("refused"):
        time.sleep(RETRY_WAIT)
        r = seo_scan.fetch(url, "GET", max_bytes=2_000_000, allow=scope)
    return r


def official_hosts():
    """The hosts in shared/references/official-hosts.txt (comment lines skipped)."""
    path = os.path.join(HERE, os.pardir, "shared", "references", "official-hosts.txt")
    with open(path, encoding="utf-8") as f:
        return {line.strip() for line in f if line.strip() and not line.startswith("#")}


def check(rows, limit=None, allowed=None):
    """Check each source page once. Only https addresses on the official hosts are contacted (also across
    redirects); `allowed` defaults to official-hosts.txt."""
    allowed = official_hosts() if allowed is None else allowed
    out, by_url = [], {}
    for row in rows:
        url = (row.get("url") or "").strip()
        if url.startswith(("http://", "https://")):
            by_url.setdefault(url, []).append(row.get("ref", ""))
    for url, refs in list(by_url.items())[: limit or None]:
        r = check_one(url, allowed)
        title, fp, length = describe(r.get("body"), r.get("headers")) if r.get("status") == 200 else ("", "", 0)
        out.append({"refs": refs, "url": url, "status": r.get("status"), "final_url": seo_scan.mask(seo_scan.mask_url(r.get("final_url")), limit=0),
                    "moved": bool(r.get("final_url") and r.get("final_url") != url),
                    "title": title, "text_sha256_16": fp, "text_length": length, "fp_method": FP_METHOD,
                    "error": seo_scan.scrub(r.get("error"))})
    return out


def _baseline_row_ok(r):
    """The fields compare() reads have the type this script writes (a wrong type would stop the run later)."""
    def whole(v):
        return v is None or (isinstance(v, int) and not isinstance(v, bool))
    def text(v):
        return v is None or isinstance(v, str)
    refs = r.get("refs")
    return (isinstance(r.get("url"), str) and whole(r.get("status")) and whole(r.get("text_length"))
            and (refs is None or (isinstance(refs, list) and all(isinstance(x, str) for x in refs)))
            and all(text(r.get(k)) for k in ("ref", "title", "final_url", "error", "fp_method", "text_sha256_16")))


def load_baseline(path):
    """Read and check a baseline file before any request is made. A missing, unreadable or wrongly shaped file
    stops with a clear message (exit code 2), never with a traceback after the pages were already requested."""
    try:
        with open(path, encoding="utf-8-sig") as f:
            base = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        print(f"Stopped: the baseline file cannot be read ({type(e).__name__}).", file=sys.stderr)
        sys.exit(2)
    rows = base.get("results") if isinstance(base, dict) else base
    if not isinstance(rows, list) or not all(isinstance(r, dict) and _baseline_row_ok(r) for r in rows):
        print("Stopped: the baseline file must be a list of results, or an object with a \"results\" list, "
              "where every result has a \"url\" and fields of the right type.", file=sys.stderr)
        sys.exit(2)
    return base


def _base_rows(base):
    rows = base.get("results", base) if isinstance(base, dict) else base
    return {b["url"]: b for b in rows}


def _public_url(url):
    """An address as it is written to files and printed: user names, passwords, secret-looking parameters and
    path tokens masked (mask_url)."""
    return seo_scan.mask_url(url) if isinstance(url, str) else url


def _public(result):
    """The result as it is written to files: addresses and error texts masked. Fingerprints and lengths are left
    as they are (the number masks would change them). Rows keep their own addresses until here, so the baseline
    comparison sees the real addresses."""
    out = dict(result)
    out["changes"] = [dict(c, url=_public_url(c.get("url")), detail=seo_scan.scrub(c.get("detail")))
                      for c in result.get("changes", [])]
    out["results"] = [dict(n, url=_public_url(n.get("url")), final_url=_public_url(n.get("final_url")),
                           error=seo_scan.scrub(n.get("error"))) for n in result.get("results", [])]
    return out


def compare(now, base, current_urls, flag_baseline_problems=True):
    """Lists changes between today's rows and a baseline. Content is compared only when both rows use the same
    fingerprint method. With flag_baseline_problems, a source that was already broken or moved in the baseline (and
    still is) is listed as BASELINE-PROBLEM, so a broken baseline row cannot hide a problem for ever."""
    old = _base_rows(base)
    changes = []
    for n in now:
        ref = ",".join(n["refs"])
        b = old.get(n["url"]) or old.get(_public_url(n["url"]))   # a baseline file holds masked addresses
        if b is None:
            changes.append({"kind": "NEW", "ref": ref, "url": n["url"], "detail": "not in baseline"})
            continue
        if n["status"] != b.get("status"):
            kind = "BROKEN" if (n["status"] or 0) >= 400 or n["status"] is None else "STATUS"
            if kind == "STATUS" and b.get("status") != 200 and n["status"] == 200:
                kind = "RECOVERED"
            changes.append({"kind": kind, "ref": ref, "url": n["url"],
                            "detail": f"status {b.get('status')} -> {n['status']} {n.get('error') or ''}".strip()})
        if n["status"] == 200 and b.get("status") == 200:
            if n["final_url"] != b.get("final_url"):
                changes.append({"kind": "MOVED", "ref": ref, "url": n["url"], "detail": f"now ends at {n['final_url']}"})
            if n["title"] and b.get("title") and n["title"] != b.get("title"):
                changes.append({"kind": "TITLE", "ref": ref, "url": n["url"],
                                "detail": f"title was '{b.get('title')}', now '{n['title']}'"})
            if (b.get("text_sha256_16") and n.get("fp_method") == b.get("fp_method")
                    and n["text_sha256_16"] != b.get("text_sha256_16")):
                old_len = b.get("text_length") or 0
                pct = round(100 * (n["text_length"] - old_len) / old_len, 1) if old_len else None
                changes.append({"kind": "CONTENT", "ref": ref, "url": n["url"],
                                "detail": f"visible text changed (length {old_len} -> {n['text_length']}, {pct}%): re-read it"})
        if flag_baseline_problems and n["status"] is not None:
            b_moved = b.get("final_url") and b.get("final_url") not in (
                n["url"], _public_url(n["url"]), seo_scan.mask(_public_url(n["url"]), limit=0))
            if b.get("status") != 200 and n["status"] == b.get("status"):
                changes.append({"kind": "BASELINE-PROBLEM", "ref": ref, "url": n["url"],
                                "detail": f"the baseline already had status {b.get('status')} and it still does: "
                                          "find a working official address"})
            elif b.get("status") == 200 and n["status"] == 200 and b_moved and n["final_url"] == b.get("final_url"):
                changes.append({"kind": "BASELINE-PROBLEM", "ref": ref, "url": n["url"],
                                "detail": f"the baseline already ended at another address ({b.get('final_url')}): "
                                          "check that the source still says what the catalogue cites"})
    known = set(current_urls) | {_public_url(u) for u in current_urls}
    for url, b in old.items():
        if url not in known:
            changes.append({"kind": "REMOVED", "ref": ",".join(b.get("refs") or [b.get("ref", "")]), "url": url,
                            "detail": "in the baseline but not in sources.csv"})
    return changes


def provenance():
    commit = ""
    try:
        commit = subprocess.run(["git", "-C", HERE, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return {"tool": "source_watch", "version": VERSION, "python": platform.python_version(), "commit": commit or None,
            "run_id": os.environ.get("GITHUB_RUN_ID")}


def content_not_compared(now, base):
    """Rows whose content could not be compared because the baseline used another fingerprint method."""
    old = _base_rows(base) if base is not None else {}
    return sum(1 for n in now if n["url"] in old and n.get("status") == 200 and old[n["url"]].get("status") == 200
               and n.get("fp_method") != old[n["url"]].get("fp_method"))


def _safe_md(value, limit=300):
    """Strip ANSI escapes, control/BiDi chars, newlines, HTML brackets and Markdown link syntax for safe summary output."""
    s = seo_scan.scrub(seo_scan._strip_unsafe_chars(str(value if value is not None else "")))   # URLs: mask_url
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = s.replace("|", "/").replace("`", "'").replace("<", "(").replace(">", ")").replace("[", "(").replace("]", ")")
    s = " ".join(s.split())
    return s[:limit] + ("..." if len(s) > limit else "") if limit and len(s) > limit else s


def summary_md(now, changes, base_used, dup_count, not_compared=0):
    ok = sum(1 for n in now if n["status"] == 200)
    lines = ["## Official source watch", "",
             f"Checked {len(now)} unique source pages ({dup_count} duplicate address(es) in sources.csv checked once): "
             f"{ok} answered 200, {len(now) - ok} did not.", ""]
    if base_used:
        lines += [f"Changes since the baseline: {len(changes)}", ""]
        if not_compared:
            lines += [f"{not_compared} page(s) were not compared on content, because the baseline used another "
                      f"fingerprint method. Write a new baseline (--write-baseline) to compare content next time.", ""]
        if changes:
            lines += ["| Kind | Ref | Page | Detail |", "|---|---|---|---|"]
            lines += [f"| {_safe_md(c['kind'], 40)} | {_safe_md(c['ref'], 40)} | {_safe_md(c['url'], 200)} | {_safe_md(c['detail'], 300)} |" for c in changes]
            lines += ["", "Re-read each changed page, update the factors that cite it, and record a new version. "
                          "CONTENT changes can be cosmetic; BROKEN can be a temporary block of automated requests."]
    else:
        lines += ["No baseline given: nothing to compare."]
    no_title = [n for n in now if n["status"] == 200 and not n["title"]]
    if no_title:
        lines += ["", f"{len(no_title)} page(s) answered 200 without a title (check they are the right pages)."]
    bad = [n for n in now if n["status"] != 200]
    if bad:
        lines += ["", "Pages that did not answer 200:"]
        lines += [f"- {_safe_md(','.join(n['refs']), 40)} {_safe_md(n['url'], 200)}: {_safe_md(n['status'], 20)} {_safe_md(n.get('error') or '', 200)}".rstrip() for n in bad]
    return "\n".join(lines) + "\n"


def main():
    if hasattr(sys.stdout, "reconfigure"):   # a pipe may use a legacy code page and fail on non-Latin text or emoji
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sources", default=DEFAULT_SOURCES)
    ap.add_argument("--baseline", help="earlier output or baseline JSON to compare with")
    ap.add_argument("--out", help="write the full result as JSON")
    ap.add_argument("--summary", help="write a Markdown summary")
    ap.add_argument("--write-baseline", help="write today's state as the new baseline")
    ap.add_argument("--limit", type=int, help="check only the first N unique addresses (for tests)")
    a = ap.parse_args()

    base = load_baseline(a.baseline) if a.baseline else None   # checked before any page is requested
    try:
        with open(a.sources, encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        print(f"Stopped: the sources file cannot be read ({type(e).__name__}).", file=sys.stderr)
        sys.exit(2)
    urls = [u for u in ((r.get("url") or "").strip() for r in rows) if u.startswith(("http://", "https://"))]
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    now = check(rows, a.limit)
    changes = compare(now, base, set(urls)) if base is not None else []
    result = {**provenance(), "started_utc": started, "checked_unique": len(now),
              "duplicate_addresses": len(urls) - len(set(urls)), "changes": changes, "results": now}
    # Titles and errors are already masked where they are made; addresses are masked on the way out (_public);
    # fingerprints must not be masked.
    for path in (a.out, a.write_baseline):
        if path:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                json.dump(_public(result), f, ensure_ascii=False, indent=1)
    md = summary_md(now, changes, base is not None, len(urls) - len(set(urls)), content_not_compared(now, base))
    if a.summary:
        with open(a.summary, "w", encoding="utf-8", newline="\n") as f:
            f.write(md)
    print(md)


if __name__ == "__main__":
    main()
