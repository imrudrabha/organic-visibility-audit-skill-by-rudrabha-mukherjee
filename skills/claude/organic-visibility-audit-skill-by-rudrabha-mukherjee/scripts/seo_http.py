#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""HTTP protocol checks for the SEO evidence scanner (part of seo_scan.py; run that script, not this module).

F139 (HTTP 204 seen in the answers the scan already received, no extra request), F140 (one GET with
"Range: bytes=0-0" to the audited page), F104 (the IndexNow key file, only when the site owner supplies the key)
and F105 (IndexNow notifications, which cannot be seen from outside). Every request goes through the safe fetcher
(seo_fetch.fetch) with its scope, size, time and redirect limits.
Python 3.8+ standard library only.
"""
import re, urllib.parse
from seo_privacy import mask
from seo_fetch import RANGE_HEADER, fetch, safe_split, same_origin_scope
from seo_page import result


# ---------------------------------------------------------------- F139: 204 No Content
def status_204_check(observed):
    """F139 from answers already received. observed: list of {"where", "status", "headers"} (the audited page;
    the crawl adds its own pages through a merge entry). No request is sent for this check."""
    seen = [o for o in observed if o.get("status") is not None]
    hits = [o for o in seen if o["status"] == 204]
    ev = {"responses_checked": len(seen), "answers_204": len(hits),
          "where": [mask(o.get("where", ""), 150) for o in hits[:5]],
          "with_content_length_header": sum(1 for o in hits if "content-length" in (o.get("headers") or {}))}
    if not seen:
        return result("F139", "NOT-VERIFIABLE", ev, "No HTTP answer was received, so no status can be checked.")
    if not hits:
        return result("F139", "NOT-APPLICABLE", ev,
                      "No 204 answer was seen. Whether addresses that have nothing to return (for example form or "
                      "beacon endpoints) answer 204 cannot be seen from outside; this tool does not send requests to "
                      "them. The site owner can check this in the server configuration or logs.")
    notes = ["A page answered 204 No Content. Google's crawlers then get no content and cannot process the page "
             "(Google, HTTP status codes); a page meant for search should answer 200 with its content."]
    if ev["with_content_length_header"]:
        notes.append("A 204 answer carried a Content-Length header, which RFC 9110 (section 8.6) says a server must "
                     "not send with 204.")
    return result("F139", "WARN", ev, " ".join(notes))


# ---------------------------------------------------------------- F140: 206 Partial Content
_CONTENT_RANGE = re.compile(r"bytes 0-0/([0-9]+|\*)")


GOOD_MS, POOR_MS = 800, 1800   # web.dev: good is 0.8 seconds or less, poor is more than 1.8 seconds
TTFB_SAMPLES = 3


def response_time_check(resp):
    """F183 from several samples: the first answer and two more GETs of the same address (same origin, no redirect
    followed, at most 1 KB read). The auditor's own network can easily add half a second, so it is a WARN only when
    every sample is in the poor range. Returns None when no more samples could be taken."""
    times = [resp["ttfb_ms"]] if isinstance(resp.get("ttfb_ms"), int) else []
    if resp["status"] != 200:
        return None
    for _ in range(TTFB_SAMPLES - 1):
        r = fetch(resp["final_url"], follow=False, max_bytes=1024, allow=same_origin_scope(resp["final_url"]))
        if r["status"] != 200 or not isinstance(r.get("ttfb_ms"), int):
            break
        times.append(r["ttfb_ms"])
    if len(times) < TTFB_SAMPLES:
        return None
    middle, slow = sorted(times)[len(times) // 2], min(times) > POOR_MS
    return result("F183", "WARN" if slow else "INFO",
                  {"ttfb_ms_samples": times, "ttfb_ms_middle_value": middle, "good_up_to_ms": GOOD_MS, "poor_over_ms": POOR_MS},
                  "Three lab samples from the auditor's network, not real-user data (F181, F182). "
                  + ("All three are in the poor range: confirm it with data from real visitors." if slow else
                     "The middle value is in the good range." if middle <= GOOD_MS else
                     "The middle value is above the good range, but the auditor's own connection may be the cause: "
                     "check it with data from real visitors."))


def range_check(resp):
    """F140: one GET with Range: bytes=0-0 to the audited page's final address (same origin, no redirect
    followed, at most 1 KB read, no compression asked for). RFC 9110, sections 14 and 15.3.7."""
    url, st, h = resp["final_url"], resp["status"], resp["headers"]
    advertised = (h.get("accept-ranges") or "").strip().lower()
    if st != 200:
        return result("F140", "NOT-APPLICABLE", {"status": st}, "Only checked for a page that answers 200.")
    r = fetch(url, follow=False, max_bytes=1024, allow=same_origin_scope(url), headers={RANGE_HEADER: "bytes=0-0"})
    cr = (r["headers"].get("content-range") or "").strip()
    ev = {"range_sent": "bytes=0-0", "answer_status": r["status"], "accept_ranges_on_full_answer": mask(advertised, 40),
          "content_range": mask(cr, 60), "bytes_received": len(r.get("body") or b"")}
    if r["status"] is None:
        return result("F140", "NOT-VERIFIABLE", dict(ev, error=r.get("error")), "The range request got no answer.")
    if r["status"] == 206:
        if not _CONTENT_RANGE.fullmatch(cr):
            return result("F140", "FAIL", ev,
                          "The server answered 206 Partial Content without a valid Content-Range header for the "
                          "byte asked for. RFC 9110 (section 15.3.7.1) says a single-part 206 must carry one.")
        if ev["bytes_received"] > 1:
            return result("F140", "WARN", ev, "The server answered 206 but sent more than the one byte asked for.")
        return result("F140", "PASS", ev, "The server answers a byte-range request with 206 Partial Content and a "
                                          "matching Content-Range header (RFC 9110, section 15.3.7). This matters "
                                          "for large files, media and resumed downloads; normal page crawling "
                                          "fetches whole pages.")
    if r["status"] == 200:
        if advertised == "bytes":
            return result("F140", "WARN", ev,
                          "The page says Accept-Ranges: bytes but answered a range request with the whole page (200). "
                          "A server may ignore Range (RFC 9110, section 14.2), but then it should not advertise it.")
        return result("F140", "INFO", ev,
                      "The server ignores range requests and sends the whole page (200). RFC 9110 allows this; range "
                      "support is optional and matters mainly for large files and media, which this check does not test.")
    if r["status"] == 416:
        return result("F140", "WARN", ev, "The server answered 416 Range Not Satisfiable for the first byte of a "
                                          "page that has content; the range bytes=0-0 is satisfiable (RFC 9110, "
                                          "section 15.5.17).")
    return result("F140", "WARN", ev, "An unexpected status (%s) for a byte-range request." % r["status"])


# ---------------------------------------------------------------- F104 and F105: IndexNow
_INDEXNOW_KEY = re.compile(r"[A-Za-z0-9-]{8,128}")
_INDEXNOW_NOTE = ("IndexNow is an optional protocol of some search engines (IndexNow documentation). The key file "
                  "is named after a key that only the site owner knows, and no standard place on a page or in "
                  "robots.txt names it, so this tool never guesses file names. ")


def _key_scope(location_path):
    """Folder that a key file covers: the documentation says a key file in /catalog/ covers URLs under /catalog/."""
    return location_path.rsplit("/", 1)[0] + "/"


def _key_file_scope(origin_parts):
    """fetch(allow=...) rule for the key file: the audited host only, and never from https down to plain http
    (checked before the first request and before every redirect hop)."""
    host = (origin_parts.hostname or "").lower()
    secure = origin_parts.scheme == "https"
    def allow(u):
        s = safe_split(u)
        if s is None or s.scheme not in ("http", "https") or (s.hostname or "").lower() != host:
            return "the address is outside the audited host"
        if secure and s.scheme != "https":
            return "a change from https to plain http is not followed"
        return None
    return allow


def indexnow_checks(origin, page_url, key=None, key_location=None):
    """[F104, F105]. Without a key from the owner: no request, F104 NOT-VERIFIABLE. With a key: at most one GET
    for the key file on the audited host (the root file {key}.txt, or the owner's keyLocation on the same host).
    The key itself is never written to the output (only its length)."""
    f105 = result("F105", "NOT-VERIFIABLE", {"key_supplied": bool(key)},
                  "Whether the site sends IndexNow notifications when pages are added, changed or removed cannot be "
                  "seen from outside: notifications go from the site to the search engines, not to visitors. The "
                  "owner can show the publishing system's IndexNow log or settings, or the submission report in a "
                  "participating search engine's webmaster tools (answers 200 or 202 mean accepted). A valid key "
                  "file (F104) shows only that submissions can be verified, not that they are sent.")
    if not key:
        return [result("F104", "NOT-VERIFIABLE", {"key_supplied": False},
                       _INDEXNOW_NOTE + "To check the key file, run the scan with --indexnow-key, or with "
                       "--indexnow-key-from-env and the INDEXNOW_KEY environment variable (and --indexnow-key-location when the file is not at the "
                       "site root)."), f105]
    ev = {"key_supplied": True, "key_length": len(key), "key_format_valid": bool(_INDEXNOW_KEY.fullmatch(key))}
    if not ev["key_format_valid"]:
        return [result("F104", "WARN", ev, "The supplied key does not have the IndexNow form: 8 to 128 characters, "
                                           "only a-z, A-Z, 0-9 and '-'. No request was sent."), f105]
    o = safe_split(origin)
    if key_location:
        loc = urllib.parse.urljoin(origin + "/", key_location)
        sp = safe_split(loc)
        if sp is None or sp.scheme not in ("http", "https") or (sp.hostname or "").lower() != (o.hostname or "").lower():
            return [result("F104", "WARN", dict(ev, key_location="not on the audited host"),
                           "The key location must be on the same host as the URLs it covers (IndexNow documentation). "
                           "It was not fetched."), f105]
        where = "keyLocation given by the owner"
    else:
        loc = origin + "/" + key + ".txt"
        sp = safe_split(loc)
        where = "site root ({key}.txt)"
    ev["key_file_location"] = where
    scope = _key_scope(sp.path or "/")
    page_path = (safe_split(page_url) or sp).path or "/"
    ev["covers_audited_page"] = page_path.startswith(scope)
    r = fetch(loc, max_bytes=1024, allow=_key_file_scope(o))
    ev["key_file_status"] = r["status"]
    if r["status"] is None:
        return [result("F104", "NOT-VERIFIABLE", dict(ev, error=mask((r.get("error") or "").replace(key, "<key>"), 120)),
                       "The key file request got no answer."), f105]
    body = (r.get("body") or b"").decode("utf-8-sig", "replace").strip()
    ev["key_file_matches_key"] = r["status"] == 200 and body == key
    ev["content_type"] = mask((r["headers"].get("content-type") or "").split(";", 1)[0], 40)
    if r["status"] != 200:
        return [result("F104", "FAIL", ev, "The key file does not answer 200. Search engines then reject submissions "
                                           "for this host (403, key not valid; IndexNow documentation)."), f105]
    if not ev["key_file_matches_key"]:
        return [result("F104", "FAIL", ev, "The key file answers 200 but does not contain exactly the supplied key "
                                           "(UTF-8 text). Submissions would be rejected as key not valid."), f105]
    if not ev["covers_audited_page"]:
        return [result("F104", "WARN", ev, "The key file is valid, but its folder does not include the audited page. "
                                           "A key file covers only URLs under its own folder (IndexNow "
                                           "documentation)."), f105]
    return [result("F104", "PASS", ev, "The key file is on the audited host, answers 200 and contains the key, and "
                                       "its folder covers the audited page. The host and URL list of each "
                                       "submission can only be checked in the owner's submission log (F105)."), f105]
