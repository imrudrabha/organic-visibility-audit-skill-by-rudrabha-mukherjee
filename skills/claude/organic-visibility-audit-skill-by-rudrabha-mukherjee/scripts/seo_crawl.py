#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""Bounded same-site crawl for the SEO evidence scanner (part of seo_scan.py; run that script, not this module).

Fetches a sample of the site's own pages (robots.txt respected, exact origin only, never more than the page
limit) and reads the link graph, the sitemap and the pages' text blocks to report click depth (F029), hierarchy
(F022), orphan pages and sitemap coverage (F030, F031, F409), URL forms and parameters (F127, F128), duplicate and
boilerplate content (F226, F236, F237), hreflang return links (F299), sitemap lastmod against page dates (F110),
topic hubs, contextual links and categories (F021, F024, F027, in seo_links.py) and 204 answers (F139).
Python 3.8+ standard library only.
"""
import collections, datetime, hashlib, re, urllib.parse
from html.parser import HTMLParser
from seo_privacy import mask
from seo_fetch import UA, bare_host, decode, fetch, safe_split, same_origin_scope
from seo_page import TRACKING_PARAMS, analyse_html, result, shown
from seo_robots import parse_robots, path_and_query, product_token, robots_allows, robots_state
from seo_links import _FILE_EXT, PageChoice, _crawl_norm, link_facts, page_kind, page_types, parse_facts, spread, structure_results
from seo_http import status_204_check


_W3C_DATE = re.compile(r"([0-9]{4})(?:-([0-9]{2})(?:-([0-9]{2})(?:T[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?"
                       r"(?:Z|[+-][0-9]{2}:[0-9]{2}))?)?)?")


def lastmod_date(value):
    """(year, month, day) of a W3C Datetime lastmod value (a missing month or day counts as 1), or None if the
    value is not a valid W3C Datetime (sitemaps.org) or names a date that does not exist."""
    m = _W3C_DATE.fullmatch((value or "").strip())
    if not m:
        return None
    y, mo, d = int(m.group(1)), int(m.group(2) or 1), int(m.group(3) or 1)
    try:
        datetime.date(y, mo, d)
    except ValueError:
        return None
    return (y, mo, d)


CF_EMAIL_PATH = "/cdn-cgi/l/email-protection"


CF_EMAIL_NOTE = ("Links to /cdn-cgi/l/email-protection are Cloudflare's e-mail address obfuscation. That address answers "
                 "404 to tools that do not run JavaScript, by design; browsers show the e-mail address. They were not "
                 "fetched and are not broken links. At most, offer a plain contact page link as a Low note.")


# ---------------------------------------------------------------- text blocks (F226, F236, F237)
_BLOCK_TAGS = {"address", "article", "aside", "blockquote", "br", "dd", "details", "dialog", "div", "dl", "dt",
               "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr",
               "li", "main", "nav", "ol", "p", "pre", "section", "summary", "table", "td", "th", "tr", "ul", "option",
               "button", "label", "title"}
_SKIP_TAGS = {"script", "style", "noscript", "template"}
_MAX_BLOCKS = 5000
_TEXT_CAP = 4096   # characters kept per block before hashing


class _BlockParser(HTMLParser):
    """Splits visible text into blocks at block-level tags. Only a short hash and the length of each block are
    kept (never the text), so pages can be compared for shared boilerplate without storing their content."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks, self._buf, self._len, self._skip = {}, [], 0, 0

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP_TAGS:
            self._skip += 1
        elif tag in _BLOCK_TAGS:
            self._flush()

    def handle_startendtag(self, tag, attrs):
        if tag in _BLOCK_TAGS:
            self._flush()

    def handle_endtag(self, tag):
        if tag in _SKIP_TAGS:
            self._skip = max(0, self._skip - 1)
        elif tag in _BLOCK_TAGS:
            self._flush()

    def handle_data(self, data):
        if self._skip or self._len >= _TEXT_CAP:
            return
        part = data[:_TEXT_CAP - self._len]
        self._buf.append(part)
        self._len += len(part)

    def _flush(self):
        text = " ".join("".join(self._buf).split()).lower()
        self._buf, self._len = [], 0
        if text and len(self.blocks) < _MAX_BLOCKS:
            key = hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=8).hexdigest()
            self.blocks.setdefault(key, len(text))


def text_blocks(html):
    """{block hash: characters} for the visible text blocks of a page, or None if the markup cannot be read."""
    bp = _BlockParser()
    try:
        bp.feed((html or "") + " ")    # no close(): see seo_links.parse_facts
    except Exception:
        return None
    bp._flush()
    return bp.blocks


_QUEUE_MAX = 2000


_DEEP = 3   # heuristic: more clicks than this from the start page is reported (no official limit)


MAX_CRAWL_DELAY = 10.0


def _crawl_delay(groups):
    """Seconds asked by a Crawl-delay line in the group that applies to this tool (own group, else '*'); None when
    there is none. The crawl waits at least seo_fetch.DELAY, and is skipped when the site asks for more than
    MAX_CRAWL_DELAY."""
    if not groups:
        return None
    token = product_token(UA)
    own = [g for g in groups if token in g["agents"]]
    vals = []
    for g in own or [g for g in groups if "*" in g["agents"]]:
        for v in g.get("crawl_delay", []):
            try:
                vals.append(float(str(v).strip()))
            except ValueError:
                pass
    vals = [v for v in vals if v == v and v > 0]
    return max(vals) if vals else None


def crawl(start_url, internal_urls, limit, groups=None, state=None, start_links=None, site=None, start_stats=None,
          priority_urls=None, only_priority=False):
    """Same as _crawl, but honours a Crawl-delay for this tool while it runs (at least 1 second); a delay over
    MAX_CRAWL_DELAY skips the crawl."""
    import seo_fetch
    if groups is None or state is None:
        start = urllib.parse.urlsplit(start_url)
        rb = fetch("{0.scheme}://{0.netloc}/robots.txt".format(start), allow=same_origin_scope(start_url))
        state = robots_state(rb)
        groups, _ = parse_robots(decode(rb["body"], rb["headers"]) if state == "ok" else "")
    old = seo_fetch.DELAY
    d = _crawl_delay(groups)
    if d and d > MAX_CRAWL_DELAY:
        return [result("F162", "NOT-VERIFIABLE", dict({"sample": [], "crawl_delay_seconds": d}, **_priority_not_crawled(
                           priority_urls, "robots.txt asks for a longer wait than this tool allows")),
                       f"Crawl skipped: robots.txt asks for {d:g} seconds between requests, more than this tool waits "
                       f"({MAX_CRAWL_DELAY:g} s). Check the pages by hand or with the owner's own tools.")]
    if d:
        seo_fetch.DELAY = max(old, d)
    try:
        return _crawl(start_url, internal_urls, limit, groups, state, start_links, site, start_stats,
                      priority_urls=priority_urls, only_priority=only_priority)
    finally:
        seo_fetch.DELAY = old


def _crawl(start_url, internal_urls, limit, groups=None, state=None, start_links=None, site=None, start_stats=None,
           priority_urls=None, only_priority=False):
    """Bounded same-site sample. Only the start page's own host (with or without www.) is fetched.
    If robots.txt is unreachable, nothing is crawled (RFC 9309: treat as disallow).
    Pages are counted by their final URL after redirects, so several URLs that redirect to one page
    are one page, not duplicates.

    The queue is priority_urls (same origin only), the pages with most clicks in the owner's search data, language
    versions, internal_urls (in order), some sitemap addresses of every page type, then links found on fetched pages,
    never more than `limit` fetches. PageChoice then chooses, so that a small sample holds menu pages and content.
    start_links: the start page's own links (click depth 1); by default internal_urls.
    site: the `extra` dict of analyse_site (sitemap URLs, completeness and lastmod values), or None; it may carry
    "owner_pages", the rows of seo_links.owner_pages().
    start_stats: analyse_html stats of the start page (its hreflang links and optional text_blocks), or None.
    priority_urls: optional owner-supplied URLs to sample first (still subject to exact origin, robots.txt and limit);
    F162 gives the outcome of each one. only_priority: read those and no other page.
    Besides F032, F029 and F162, the sample gives F022, F030, F031, F409, F127, F128, F226, F236, F237, F021, F024
    and F027, and "merge" entries for F299, F110, F139 (a 204 seen) and the checks in EACH_PAGE that
    merge_crawl_results() joins with the start page's own results. start_stats may carry "link_facts" (seo_links.page_link_checks) for the start page."""
    norm = _crawl_norm
    start = urllib.parse.urlsplit(start_url)
    if groups is None or state is None:
        rb = fetch("{0.scheme}://{0.netloc}/robots.txt".format(start), allow=same_origin_scope(start_url))
        state = robots_state(rb)
        groups, _ = parse_robots(decode(rb["body"], rb["headers"]) if state == "ok" else "")
    if state == "unreachable":
        return [result("F162", "NOT-VERIFIABLE", dict({"sample": [], "robots_state": state}, **_priority_not_crawled(
                           priority_urls, "robots.txt could not be read")),
                       "Crawl skipped: robots.txt is unreachable, which crawlers must treat as a full disallow.")]
    site = site or {}
    in_origin = same_origin_scope(start_url)   # the robots.txt rules belong to this exact origin
    def allow(u):          # checked before the first request and before every redirect hop
        return in_origin(u) or (None if robots_allows(groups, UA, path_and_query(u)) else "robots.txt disallows it for this tool")
    start_n = norm(start_url)
    seen, pages, titles, skipped_other_host, cf_email = {start_n}, [], {}, 0, 0
    seen_final = {start_n}
    start_links = list(internal_urls) if start_links is None else list(start_links)
    start_read = not (start_stats or {}).get("not_read")
    outcome = {}           # what happened to each address given with --urls
    for pu in dict.fromkeys(priority_urls or ()):
        sp = safe_split(pu)
        if sp is None or sp.scheme.lower() not in ("http", "https") or not sp.hostname:
            outcome[pu] = "not read: not a full web address"
        elif in_origin(pu) is not None:
            outcome[pu] = "not read: it is on another host"
            skipped_other_host += 1
        elif norm(pu) == start_n:
            outcome[pu] = "read: it is the start page" if start_read else "not read: it is the start page, which could not be read"
        elif sp.path.startswith(CF_EMAIL_PATH) or _FILE_EXT.search(sp.path):
            outcome[pu] = "not read: it is a file, not a page"
        elif not robots_allows(groups, UA, path_and_query(pu)):
            outcome[pu] = "not read: robots.txt does not allow it"
    priority = [pu for pu in dict.fromkeys(priority_urls or ()) if pu not in outcome]
    alternates = [u for _, u in (start_stats or {}).get("hreflang", []) if in_origin(u) is None]
    languages = max(3, limit // 5)     # a site in many languages must not fill the sample with its start pages
    listed = [u for u in site.get("sitemap_all") or site.get("sitemap_locs") or [] if in_origin(u) is None]
    owner = _owner_figures(site.get("owner_pages"), start, norm)
    best = [] if only_priority else [u for u in owner if u != start_n][:max(1, (limit - len(priority)) * 6 // 10)]
    head = priority if only_priority else list(dict.fromkeys(priority + best + alternates[:languages]))
    queue = list(dict.fromkeys(head + ([] if only_priority else list(internal_urls) + alternates[languages:] + spread(listed))))
    queued = {norm(u) for u in queue}
    choice = PageChoice({norm(u) for u in (start_stats or {}).get("menu_urls") or []}, listed, owner)
    choice.know(u for u in queue if in_origin(u) is None and not _FILE_EXT.search(urllib.parse.urlsplit(u).path))
    first, named = len(head), {norm(u) for u in priority}
    other_language = {norm(u) for u in alternates}
    turn, dated = 0, []
    graph = {start_n: {norm(u) for u in start_links if in_origin(u) is None}}
    choice.on_start = graph[start_n]
    all_links = list(start_links)
    alias, info, statuses, seen_204 = {}, {}, {}, []
    answers, stopped = {}, False
    if start_stats and "title" in start_stats:
        # The start page was read by the caller (analyse_html): it takes part in the cross-page checks (F032, F226,
        # F236, F237, F409, F128, F110) with its real title, first heading, noindex and text blocks when provided.
        titles.setdefault(start_stats.get("title"), []).append(start_n)
        info[start_n] = {"url": start_url, "title": start_stats.get("title"), "h1": start_stats.get("h1"),
                         "noindex": bool(start_stats.get("noindex")),
                         "canonical_elsewhere": bool(start_stats.get("canonical_elsewhere")),
                         "blocks": start_stats.get("text_blocks"),
                         "hreflang": start_stats.get("hreflang", []), "date_modified": start_stats.get("date_modified"),
                         "facts": start_stats.get("link_facts"), "description": start_stats.get("description")}
    while queue and len(pages) < limit:
        if first:
            u, first = queue.pop(0), first - 1
        else:
            u = choice.next(queue, turn)
        u = u.split("#")[0]
        try:
            s = urllib.parse.urlsplit(u)
        except ValueError:
            skipped_other_host += 1
            continue
        if in_origin(u):
            skipped_other_host += 1
            continue
        if s.path.startswith(CF_EMAIL_PATH):
            cf_email += 1      # Cloudflare e-mail obfuscation: answers 404 to tools without JavaScript, by design
            continue
        if norm(u) in seen or _FILE_EXT.search(s.path):
            continue
        seen.add(norm(u))
        if not robots_allows(groups, UA, path_and_query(u)):
            continue
        why = ("named by the user" if norm(u) in named else choice.why(u) if norm(u) in owner or norm(u) not in other_language
               else "another language version of the start page")
        choice.read[page_kind(u)] += not choice.is_hub(u)      # menu pages have turns of their own
        turn += 1
        r = fetch(u, allow=allow)
        answers[norm(u)] = _answer_words(r)
        if r["status"] in (401, 403, 429, 503):   # refused, blocked or rate-limited: stop crawling (methodology)
            pages.append({"url": mask(u, 150), "status": r["status"], "crawl_stopped_here": True})
            stopped = True
            break
        if r.get("out_of_scope"):
            pages.append({"url": mask(u, 150), "status": None, "not_fetched": mask(r["error"], 120),
                          "redirected_to": mask(r["final_url"], 150)})
            continue
        final = norm(r.get("final_url") or u)
        if final != norm(u):
            alias[norm(u)] = final
        if final != norm(u) and final in seen_final:
            pages.append({"url": mask(u, 150), "status": r["status"], "redirects_to_page_already_sampled": True})
            continue
        seen_final.add(final)
        statuses[norm(u)] = statuses[final] = r["status"]
        if r["status"] == 204:
            seen_204.append({"where": u, "status": 204, "headers": r["headers"]})
        if r["status"] != 200 or "html" not in str(r["headers"].get("content-type", "")).lower():
            pages.append({"url": mask(u, 150), "status": r["status"]}); continue
        html = decode(r["body"], r["headers"])
        res, st = analyse_html(html, r["final_url"], r["headers"])
        by = {x["id"]: x for x in res}
        title = st.get("title")   # the F038 evidence may hold a withheld marker instead of the title
        titles.setdefault(title, []).append(final)
        pages.append({"url": mask(u, 150), "status": r["status"], "hops": len(r["chain"]), "why_chosen": why,
                      "issues": [x["id"] for x in res if x["status"] in ("FAIL", "WARN")]})
        dated.append((r["final_url"], final, by.get("F074"), by.get("F075")))
        site.setdefault("pages_read", []).append(r["final_url"])
        for l in st.get("external_urls", []):
            site.setdefault("outside_links", {}).setdefault(l, r["final_url"])
        links = [l for l in st.get("internal_urls", []) if in_origin(l) is None]
        graph[final] = {norm(l) for l in links}
        choice.saw_links(graph[final])
        all_links += st.get("internal_urls", [])
        f121 = by.get("F121") or {}
        info[final] = {"url": r["final_url"], "title": title, "h1": st.get("h1"), "noindex": bool(st.get("noindex")),
                       "canonical_elsewhere": f121.get("status") == "INFO" and f121.get("evidence", {}).get("count", 0) > 0,
                       "blocks": text_blocks(html), "hreflang": st.get("hreflang", []),
                       "date_modified": st.get("date_modified"), "facts": link_facts(parse_facts(html), r["final_url"]),
                       "description": st.get("description"), "page_checks": {i: by[i]["status"] for i in EACH_PAGE if i in by}}
        for l in links if not only_priority else ():
            if len(queued) < _QUEUE_MAX and norm(l) not in queued:
                queued.add(norm(l))
                queue.append(l)
                choice.know([l])
    dup_titles = {}
    for k, v in titles.items():
        if k and len(v) > 1:
            shown_k = shown(k, 80, "title")
            dup_titles[shown_k] = dup_titles.get(shown_k, 0) + len(v)
    titled = sum(len(v) for v in titles.values())
    if titled < 2:
        out = [result("F032", "NOT-VERIFIABLE", {"pages_compared": titled, "duplicate_titles_in_sample": {}},
                      "At least two readable pages are needed to compare titles.")]
    else:
        out = [result("F032", "WARN" if dup_titles else "PASS", {"pages_compared": titled,
                                                                 "duplicate_titles_in_sample": dup_titles},
                      "Duplicate titles in a sample can signal competing pages; confirm intent in MODEL-REVIEW.")]
    # ------------------------------------------------ link graph: click depth, hierarchy, orphans, sitemap coverage
    depth = _link_depths(graph, start_n, alias)
    tried = seen | seen_final | set(alias.values())
    pending = {alias.get(t, t) for links in graph.values() for t in links} - tried
    def crawlable(t):
        sp = safe_split(t)
        return (sp is not None and not _FILE_EXT.search(sp.path) and not sp.path.startswith(CF_EMAIL_PATH)
                and robots_allows(groups, UA, path_and_query(t)))
    complete = start_read and not any(crawlable(t) for t in pending)
    sampled_info = {f: i for f, i in info.items() if f != start_n}   # click depth is measured from the start page
    out.append(_depth_result(sampled_info, depth, pages, complete, start_url))
    out.append(_hierarchy_result(sampled_info, depth))
    out += _sitemap_link_results(site, info, depth, alias, complete, in_origin, norm)
    # ------------------------------------------------ URL forms and parameters
    out.append(_url_form_result(all_links))
    out.append(_parameter_page_result(all_links, info, alias, groups, norm))
    # ------------------------------------------------ duplicate and boilerplate content
    out += _content_results(info)
    # ------------------------------------------------ joined with the start page's own results by merge_crawl_results
    rec = _hreflang_return_links(start_n, (start_stats or {}).get("hreflang", []), info, alias, in_origin, norm)
    if rec:
        out.append(rec)
    sampled = {f: {"url": i["url"], "facts": i["facts"], "noindex": i["noindex"]} for f, i in info.items()
               if i["facts"] is not None}
    if (start_stats or {}).get("link_facts"):
        sampled.setdefault(start_n, {"url": start_url, "facts": start_stats["link_facts"],
                                     "noindex": bool(start_stats.get("noindex"))})
    out += structure_results(sampled, statuses, [u for u in site.get("sitemap_locs") or [] if in_origin(u) is None][:5000],
                             complete, norm)
    if seen_204:
        out.append(dict(status_204_check(seen_204), merge=True))
    out += _date_signals(dated, site, alias, norm)
    known_long, facts_long = site.get("long_scan") or ({}, {})
    more = {f: i for f, i in known_long.items() if f != start_n and f not in info}
    out += _each_page_results(dict(more, **sampled_info), dict(more, **info), max(len(listed), facts_long.get("pages_known", 0)))
    lm = _lastmod_vs_page_dates(site, info, alias, norm)
    if lm:
        out.append(lm)
    for pu in priority:
        outcome[pu] = answers.get(norm(pu)) or ("not read: the site refused an earlier page, so the crawl stopped" if stopped
                                                else f"not read: over the limit of {limit} pages")
    asked = {"priority_pages": [{"url": mask(pu, 150), "outcome": outcome[pu]} for pu in dict.fromkeys(priority_urls)]
             } if priority_urls else {}
    if facts_long:
        asked["long_scan"] = facts_long
    out.append(result("F162", "INFO", dict({"other_pages_read": len(sampled_info), "addresses_in_the_sitemap": len(listed),
                                           "all_sitemap_files_read": bool(site.get("sitemap_complete")),
                                           "pages_chosen_by": "the owner's search data first, then an estimate" if best else "an estimate from menu, links and page types",
                                           "page_types": page_types(sampled_info.values(), choice, EACH_PAGE),
                                           "sample": pages[:limit], "skipped_other_host_entries": skipped_other_host}, **asked,
                                           **({"cloudflare_email_links_not_fetched": cf_email} if cf_email else {})),
                      CF_EMAIL_NOTE if cf_email else ""))
    return out


def _answer_words(r):
    """What a requested page answered, in plain words for the --urls list."""
    if r.get("out_of_scope"):
        return "not read: it redirects to an address that this scan does not open"
    if r["status"] is None:
        return "not read: no usable answer"
    if r["status"] != 200:
        return f"not read: it answered {r['status']}"
    return "read" if "html" in str(r["headers"].get("content-type", "")).lower() else "not read: it is not an HTML page"


def _priority_not_crawled(priority_urls, why):
    return {"priority_pages": [{"url": mask(pu, 150), "outcome": "not read: " + why} for pu in dict.fromkeys(priority_urls)]
            } if priority_urls else {}


def priority_limitation(results):
    """One line for the report when pages given with --urls were not read, with the reason for each."""
    asked = [p for r in results if r["id"] == "F162" for p in r["evidence"].get("priority_pages", [])]
    left = [p for p in asked if not p["outcome"].startswith("read")]
    if not left:
        return []
    shown_left = "; ".join(f"{p['url']} ({p['outcome'][len('not read: '):]})" for p in left[:5])
    return [f"{len(left)} of {len(asked)} priority pages were not read: {shown_left}"
            + (f"; and {len(left) - 5} more, listed in the scan file." if len(left) > 5 else ".")]


def _link_depths(graph, start, alias):
    """Shortest known click path from the start page over the observed links (breadth-first search)."""
    depth, frontier = {start: 0}, [start]
    while frontier:
        nxt = []
        for n in frontier:
            for m in graph.get(n, ()):
                m = alias.get(m, m)
                if m not in depth:
                    depth[m] = depth[n] + 1
                    nxt.append(m)
        frontier = nxt
    return depth


_SAMPLE_NOTE = "SAMPLE: links on pages that were not fetched are not known."


def _owner_figures(rows, start, norm):
    """{address on this origin: (clicks, impressions)}, most clicks first. http, https and "www." forms of the same
    host are read as the audited form."""
    out = {}
    for u, clicks, views in rows or ():
        s = safe_split(u)
        if s is None or bare_host(s.hostname) != bare_host(start.hostname) or _FILE_EXT.search(s.path):
            continue
        n = norm(urllib.parse.urlunsplit((start.scheme, start.netloc, s.path or "/", s.query, "")))
        a, b = out.get(n, (0, 0))
        out[n] = (a + clicks, b + views)
    return dict(sorted(out.items(), key=lambda x: (-x[1][0], -x[1][1])))


def _depth_result(info, depth, pages, complete, start_url):
    if not info:
        return result("F029", "NOT-VERIFIABLE", {"sampled_pages": len(pages), "html_pages_read": 0},
                      "No sampled page could be read, so no link path is known.")
    known = {f: depth.get(f) for f in info}
    dist = collections.Counter(d for d in known.values() if d is not None)
    no_path = [f for f, d in known.items() if d is None]
    deep = [f for f, d in known.items() if d is not None and d > _DEEP]
    ev = {"sampled_pages": len(pages), "html_pages_read": len(info), "measured_from": mask(start_url, 150),
          "click_depth_of_sampled_pages": {str(k): v for k, v in sorted(dist.items())},
          "deepest_known_click_depth_any_url": max(depth.values()), "urls_with_a_known_path": len(depth) - 1,
          "sampled_pages_without_a_known_link_path": len(no_path), "deeper_than_3_clicks": len(deep),
          "deep_examples": [mask(info[f]["url"], 150) for f in deep[:5]], "link_graph_complete": complete}
    base = ("Click depth is the shortest known chain of links from the audited start page (breadth-first over the "
            "links seen on fetched pages). ")
    if deep:
        return result("F029", "WARN", ev, base + "Some sampled pages are more than 3 clicks from the start page "
                      "(a heuristic threshold, no official limit). Important pages should be reachable in a few "
                      "clicks. " + ("" if complete else _SAMPLE_NOTE))
    if no_path:
        return result("F029", "INFO", ev, base + "Some sampled pages came only from the sitemap and no fetched page "
                      "links to them. " + ("" if complete else _SAMPLE_NOTE))
    return result("F029", "PASS", ev, base + "Every sampled page has a known link path of at most 3 clicks. "
                  + ("" if complete else _SAMPLE_NOTE))


def _hierarchy_result(info, depth):
    urls = [f for f in depth] or list(info)
    if not info:
        return result("F022", "NOT-VERIFIABLE", {"html_pages_read": 0}, "No sampled page could be read.")
    segs = [[x for x in urllib.parse.urlsplit(u).path.split("/") if x] for u in urls]
    by_depth = collections.Counter(len(x) for x in segs)
    sections = collections.Counter(x[0] for x in segs if x)
    folder_vs_click = [(len(sg), depth.get(u)) for u, sg in zip(urls, segs) if depth.get(u) is not None]
    deeper_folders = sum(1 for f, c in folder_vs_click if f >= 4 and c is not None and c <= 1)
    return result("F022", "INFO",
                  {"urls_considered": len(urls), "path_segments": {str(k): v for k, v in sorted(by_depth.items())},
                   "top_level_sections": {mask(k, 40): v for k, v in sections.most_common(10)},
                   "top_level_section_count": len(sections),
                   "max_path_segments": max(by_depth) if by_depth else 0,
                   "deep_folders_linked_from_start_page": deeper_folders},
                  "Structure as seen in the URLs found by the sample (folders and their sizes) and in the links "
                  "between them. Google and Yandex advise a clear, logical hierarchy; there is no required depth. "
                  "Review whether the sections match the site's topics. " + _SAMPLE_NOTE)


def _sitemap_link_results(site, info, depth, alias, complete, in_origin, norm):
    locs = site.get("sitemap_locs")
    if not locs:
        why = ("A sitemap index was read, but no same-origin child sitemap URLs could be read, so the page list is unknown."
               if site.get("sitemap_is_index") else "No URL sitemap was read, so there is no page list to compare.")
        return [result(fid, "NOT-VERIFIABLE", {"sitemap_urls": 0}, why) for fid in ("F030", "F031", "F409")]
    sm = {alias.get(norm(l), norm(l)) for l in locs if in_origin(l) is None}
    linked = set(depth)
    orphans = sorted(sm - linked)
    ev30 = {"sitemap_urls_on_this_origin": len(sm), "sitemap_urls_with_a_known_link": len(sm & linked),
            "orphan_candidates": len(orphans), "examples": [mask(u, 150) for u in orphans[:5]],
            "link_graph_complete": complete}
    if not sm:
        r30 = result("F030", "NOT-VERIFIABLE", ev30, "The sitemap lists no address on this site, so there is nothing to compare.")
    elif not orphans and not site.get("sitemap_complete"):
        r30 = result("F030", "NOT-VERIFIABLE", ev30, "The sitemap was not read completely. The part that was read is linked "
                                                     "from the site, but pages in the rest are not known.")
    elif not orphans:
        r30 = result("F030", "PASS", ev30, "Every sitemap URL on this origin is linked from a page the sample read.")
    elif complete:
        r30 = result("F030", "WARN", ev30,
                     "These sitemap URLs are not linked from any page reachable from the start page (the whole link "
                     "graph was read). Pages only in a sitemap are harder to find and get few internal signals.")
    else:
        r30 = result("F030", "INFO", ev30, "Orphan candidates only: these sitemap URLs had no link from the pages "
                     "the sample read. " + _SAMPLE_NOTE + " Confirm with a full crawl.")
    sitemap_only = [f for f in info if f not in linked and f in sm]
    ev31 = {"sampled_pages": len(info), "reached_by_links": sum(1 for f in info if f in linked),
            "sitemap_only": len(sitemap_only), "examples": [mask(info[f]["url"], 150) for f in sitemap_only[:5]],
            "share_of_sitemap_urls_with_known_link": round(len(sm & linked) / len(sm), 3) if sm else None,
            "link_graph_complete": complete}
    if not info:
        r31 = result("F031", "NOT-VERIFIABLE", ev31, "No sampled page could be read.")
    elif not sitemap_only:
        r31 = result("F031", "PASS", ev31, "Every sampled page can also be reached through links, not only through "
                                           "the sitemap.")
    else:
        r31 = result("F031", "WARN" if complete else "INFO", ev31,
                     "Some sampled pages were found only through the sitemap. Google: a sitemap helps discovery but "
                     "does not replace links from relevant pages. " + ("" if complete else _SAMPLE_NOTE))
    eligible = [f for f, i in info.items() if not i["noindex"] and not i["canonical_elsewhere"]]
    missing = [f for f in eligible if f not in sm]
    ev409 = {"indexable_sampled_pages": len(eligible), "missing_from_sitemap": len(missing),
             "examples": [mask(info[f]["url"], 150) for f in missing[:5]], "sitemap_urls_on_this_origin": len(sm),
             "sitemap_read_completely": bool(site.get("sitemap_complete"))}
    if not eligible:
        r409 = result("F409", "NOT-VERIFIABLE", ev409, "No indexable sampled page to compare with the sitemap.")
    elif not site.get("sitemap_complete"):
        r409 = result("F409", "NOT-VERIFIABLE", ev409, "The sitemap was not read completely, so a missing page "
                                                       "cannot be told from a page beyond the part read.")
    elif not sm:
        r409 = result("F409", "NOT-VERIFIABLE", ev409, "The sitemap lists no address on this site, so there is nothing to compare.")
    elif missing:
        r409 = result("F409", "WARN", ev409,
                      "Indexable pages found through links are missing from the sitemap. A sitemap should list every "
                      "page you want in search results (its canonical URL). Pages with noindex or a canonical to "
                      "another URL are not counted.")
    else:
        r409 = result("F409", "PASS", ev409, "Every indexable sampled page is in the sitemap.")
    return [r30, r31, r409]


_SESSION_PARAMS = re.compile(r"^(sid|sessionid|session_id|sessid|phpsessid|jsessionid|aspsessionid\w*|cfid|cftoken)$", re.I)


_INDEX_FILE = re.compile(r"/(?:index|default)\.(?:html?|php|aspx?|jsp)$", re.I)


_SORT_PARAMS = re.compile(r"^(sort|sortby|sort_by|order|orderby|order_by|dir|direction|view|display|layout|mode|"
                          r"per_page|perpage|limit|show|pagesize|page_size|items_per_page|grid|list)$", re.I)


_FACET_PARAMS = re.compile(r"^(filter|filters|f|facet|facets|color|colour|size|brand|price|min_price|max_price|"
                           r"price_min|price_max|rating|material|tag|tags|attr|attribute)$", re.I)


def _params(u):
    s = safe_split(u)
    return [k for k, _ in urllib.parse.parse_qsl(s.query, keep_blank_values=True)] if s and s.query else []


def _url_form_result(links):
    links = list(dict.fromkeys(l for l in links if l))[:5000]
    if not links:
        return result("F127", "NOT-VERIFIABLE", {"internal_links": 0}, "No links to the site's own pages were found.")
    tracking = [l for l in links if any(TRACKING_PARAMS.match(k) for k in _params(l))]
    session = [l for l in links if any(_SESSION_PARAMS.match(k) for k in _params(l))
               or ";jsessionid=" in l.lower() or ";sid=" in l.lower()]
    index_files = [l for l in links if _INDEX_FILE.search((safe_split(l) or urllib.parse.urlsplit("")).path)]
    forms = sorted({"%s://%s" % (x.scheme.lower(), (x.hostname or "").lower())
                    for x in (safe_split(l) for l in links) if x is not None})
    ev = {"internal_links_checked": len(links), "with_tracking_parameters": len(tracking),
          "with_session_ids": len(session), "to_index_file_names": len(index_files),
          "protocol_and_host_forms": [mask(f, 80) for f in forms[:5]],
          "examples": [mask(l, 150) for l in (tracking + session + index_files)[:5]]}
    problems = []
    if tracking:
        problems.append("internal links carry tracking parameters (utm_ and similar)")
    if session:
        problems.append("internal links carry session IDs")
    if index_files:
        problems.append("internal links name the index file (for example /index.html) beside the folder address")
    if len(forms) > 1:
        problems.append("internal links use more than one protocol or host form (http or https, www or not)")
    if problems:
        return result("F127", "WARN", ev,
                      "Alternate forms of the same URL found in the sample: " + "; ".join(problems) + ". Each form is a "
                      "separate URL for crawlers and splits signals; link the preferred form and canonicalise or "
                      "redirect the others (Google, canonicalisation). " + _SAMPLE_NOTE)
    return result("F127", "PASS", ev, "Internal links in the sample use one protocol and host form, without tracking "
                                      "parameters, session IDs or index file names. Host variants (www, http and https) are a separate check.")


def _parameter_page_result(links, info, alias, groups, norm):
    found = {}
    for l in links:
        keys = _params(l)
        kinds = sorted({"sort or display" for k in keys if _SORT_PARAMS.match(k)} |
                       {"filter or facet" for k in keys if _FACET_PARAMS.match(k)})
        if kinds:
            found.setdefault(norm(l), (l, kinds))
    if not found:
        return result("F128", "NOT-APPLICABLE", {"parameter_urls": 0},
                      "No sort, display or filter parameters in the internal links of the sample.")
    blocked, controlled, uncontrolled, unknown = [], [], [], []
    for n, (l, _kinds) in found.items():
        page = info.get(alias.get(n, n))
        if not robots_allows(groups or [], "Googlebot", path_and_query(l)):
            blocked.append(l)
        elif page and (page["noindex"] or page["canonical_elsewhere"]):
            controlled.append(l)
        elif page:
            uncontrolled.append(l)
        else:
            unknown.append(l)
    ev = {"parameter_urls": len(found), "blocked_by_robots_txt": len(blocked),
          "sampled_with_noindex_or_canonical_elsewhere": len(controlled),
          "sampled_indexable_self_canonical": len(uncontrolled), "not_sampled": len(unknown),
          "examples": [mask(l, 150) for l in (uncontrolled + unknown)[:5]]}
    note = ("Google (faceted navigation) advises keeping crawlers out of sort and filter URLs that add no new content, "
            "with robots.txt rules or URL fragments; noindex and canonical links are weaker signals.")
    if uncontrolled:
        return result("F128", "WARN", ev, "Sampled sort or filter pages are crawlable and indexable with no canonical "
                                          "to the main page. " + note)
    if unknown:
        return result("F128", "INFO", ev, "Some sort or filter URLs were not sampled, so their control is unknown. "
                                          + note)
    return result("F128", "PASS", ev, "Every sort or filter URL found is blocked by robots.txt or, when sampled, "
                                      "has noindex or a canonical to another URL. " + note)


_THIN_CHARS, _THIN_SHARE, _EMPTY_CHARS = 150, 0.25, 100


def _content_results(info):
    pages = [(f, i) for f, i in info.items() if i["blocks"] is not None]
    n = len(pages)
    if n >= 3:
        counts = collections.Counter(k for _, i in pages for k in i["blocks"])
        boiler = {k for k, c in counts.items() if c >= max(3, -(-n // 2))}
    else:
        boiler = set()
    uniq = {f: {k: v for k, v in i["blocks"].items() if k not in boiler} for f, i in pages}
    # F226: duplicate titles, duplicate first headings and near-identical substantive text
    def groups_of(key):
        g = collections.defaultdict(list)
        for f, i in info.items():
            if i.get(key):
                g[i[key]].append(f)
        return [v for v in g.values() if len(v) > 1]
    dup_t, dup_h = groups_of("title"), groups_of("h1")
    near = []
    keys = list(uniq)
    for a in range(len(keys)):
        for b in range(a + 1, len(keys)):
            x, y = set(uniq[keys[a]]), set(uniq[keys[b]])
            if x and y and len(x & y) / len(x | y) >= 0.9:
                near.append((keys[a], keys[b]))
    ev226 = {"pages_compared": len(info), "duplicate_title_groups": len(dup_t), "duplicate_h1_groups": len(dup_h),
             "near_identical_text_pairs": len(near), "method": "exact title and first h1; text blocks compared by "
             "hash after removing blocks shared by at least three pages and half of the pages (Jaccard 0.9 or more)",
             "examples": [[mask(info[a]["url"], 150), mask(info[b]["url"], 150)] for a, b in near[:3]]}
    if len(info) < 2:
        r226 = result("F226", "NOT-VERIFIABLE", ev226, "At least two sampled pages are needed for a comparison.")
    elif dup_t or dup_h or near:
        r226 = result("F226", "WARN", ev226, "Sampled pages share a title, a main heading or nearly all of their own "
                      "text. Each page should have a unique title, a heading for its own intent and its own data; "
                      "otherwise they compete or look like duplicates (Google, scaled content). " + _SAMPLE_NOTE)
    else:
        r226 = result("F226", "PASS", ev226, "Titles, first headings and substantive text differ between sampled pages.")
    # F236: own text compared with text shared across the sample (boilerplate)
    if n < 3:
        r236 = result("F236", "NOT-VERIFIABLE", {"pages_compared": n},
                      "At least three readable sampled pages are needed to tell shared boilerplate from page content.")
        r237 = result("F237", "NOT-VERIFIABLE", {"pages_compared": n},
                      "At least three readable sampled pages are needed to tell an empty page from boilerplate.")
        return [r226, r236, r237]
    stats = []
    for f, i in pages:
        total = sum(i["blocks"].values())
        own = sum(uniq[f].values())
        stats.append((f, own, round(own / total, 3) if total else 0.0))
    thin = [(f, own, sh) for f, own, sh in stats if own < _THIN_CHARS and sh < _THIN_SHARE]
    shares = sorted(sh for _, _, sh in stats)
    ev236 = {"pages_compared": n, "boilerplate_blocks": len(boiler), "median_own_text_share": shares[len(shares) // 2],
             "mostly_boilerplate_pages": len(thin),
             "examples": [{"url": mask(info[f]["url"], 150), "own_text_chars": own, "own_text_share": sh}
                          for f, own, sh in thin[:5]]}
    r236 = result("F236", "WARN" if thin else "PASS", ev236,
                  ("Some sampled pages have very little text of their own (under %d characters and under %d%% of the "
                   "page) beside the shared template. Heuristic thresholds; confirm in MODEL-REVIEW. " % (
                       _THIN_CHARS, int(_THIN_SHARE * 100)) if thin else
                   "Every sampled page has text of its own beside the shared template. ")
                  + "Only hashes and lengths of text blocks are compared; no page text is stored.")
    # F237: parameter (filter) pages that are empty but answer 200 and are indexable
    params = [(f, own) for f, own, _ in stats if [k for k in _params(info[f]["url"]) if not TRACKING_PARAMS.match(k)]]
    empty = [f for f, own in params if own < _EMPTY_CHARS and not info[f]["noindex"] and not info[f]["canonical_elsewhere"]]
    ev237 = {"sampled_parameter_pages": len(params), "empty_and_indexable": len(empty),
             "examples": [mask(info[f]["url"], 150) for f in empty[:5]]}
    if not params:
        r237 = result("F237", "NOT-APPLICABLE", ev237, "No sampled page had query parameters (filters).")
    elif empty:
        r237 = result("F237", "WARN", ev237,
                      "Filter pages with almost no content of their own answer 200 and can be indexed. Google (faceted "
                      "navigation) advises answering 404 for filter combinations with no results. Heuristic: under %d "
                      "characters of own text." % _EMPTY_CHARS)
    else:
        r237 = result("F237", "PASS", ev237, "Sampled filter pages have content of their own, or noindex, or a "
                                             "canonical to another URL.")
    return [r226, r236, r237]


def _hreflang_return_links(start_n, start_alts, info, alias, in_origin, norm):
    """F299 return links between fetched pages: when page A lists page B as a language version and B was fetched,
    B must list A too (Google: missing return links make the annotations ignored)."""
    alts = {start_n: start_alts or []}
    for f, i in info.items():
        alts[f] = i["hreflang"]
    targets = {f: {alias.get(norm(u), norm(u)) for _, u in a} for f, a in alts.items()}
    checked, missing, not_fetched, other_origin = 0, [], 0, 0
    for f, a in alts.items():
        for _, u in a:
            t = alias.get(norm(u), norm(u))
            if t == f:
                continue
            if in_origin(u) is not None:
                other_origin += 1
            elif t not in info and t != start_n:
                not_fetched += 1
            else:
                checked += 1
                if f not in targets[t]:
                    missing.append({"page": mask(f, 150), "lists": mask(t, 150)})
    if not checked:
        return None
    ev = {"return_links_checked": True, "pairs_checked": checked, "missing_return_links": len(missing),
          "examples": missing[:5], "alternates_not_fetched": not_fetched, "alternates_on_other_origins": other_origin}
    return dict(result("F299", "WARN" if missing else "PASS", ev,
                       "Some language versions do not link back to the page that lists them. Google: if page A links "
                       "to page B, B must link back to A, or the hreflang annotations may be ignored." if missing else
                       "Every fetched language version links back to the page that lists it."), merge=True)


# Page checks whose answer must hold for every page read, not only for the start page: the fault in plain words.
EACH_PAGE = {"F038": "no title", "F039": "no main heading", "F040": "no headings, or a heading level left out",
             "F041": "no meta description", "F186": "images without a stated width and height",
             "F267": "image file names that say nothing", "F268": "images without an alt attribute",
             "F297": "no language named in the code"}
_SHARED = {"F038": ("title", "the same title as another page"),
           "F041": ("description", "the same meta description as another page")}


def words_hash(text):
    """A short fingerprint of a title or description: enough to find the same words again, without keeping them.
    A fingerprint made earlier stays as it is."""
    if isinstance(text, bytes):
        return text
    return hashlib.sha256(" ".join(text.split()).encode("utf-8", "replace")).digest()[:12]


def _each_page_results(others, info, listed):
    """Merge entries for the checks in EACH_PAGE: which of the other pages read have the fault, by address.
    others: the pages read besides the start page; info: these and the start page; listed: addresses in the sitemap."""
    out = []
    seen = {"other_pages_read": len(others)}
    if listed:
        seen["addresses_in_the_sitemap"] = listed
    for fid, fault in EACH_PAGE.items():
        if not others:
            out.append(dict(result(fid, "INFO", dict(seen), "Only the start page was read, so this says nothing about "
                                                             "the other pages."), merge=True, keep_status=True))
            continue
        states = {f: i["page_checks"].get(fid) for f, i in others.items()}
        bad = [f for f, state in states.items() if state in ("WARN", "FAIL") or fid == "F040" and state == "INFO"]
        ev, notes = dict(seen, other_pages_with_this_fault=len(bad)), []
        status = max((states[f] for f in bad), key=_RANK.get, default="PASS")
        def addresses(found):
            return [mask(info[f]["url"], 150) for f in found]
        def named(found):
            more = len(found) - 5
            return ", ".join(addresses(found[:5])) + (f" and {more} more" if more > 0 else "")
        if bad:
            ev["pages_with_this_fault"] = addresses(bad[:50])
            notes.append(f"Found on {len(bad)} of {len(others)} other pages read: {fault} ({named(bad)}).")
        if fid in _SHARED:
            key, words = _SHARED[fid]
            groups = collections.defaultdict(list)
            for f, i in info.items():      # a hidden page, or a copy that names its main page, does not compete
                if i.get(key) and not i["noindex"] and not i["canonical_elsewhere"]:
                    groups[words_hash(i[key])].append(f)
            same = [f for g in groups.values() if len(g) > 1 for f in g]
            ev["pages_that_share_it"] = addresses(same[:50])
            if same:
                status = max(status, "WARN", key=_RANK.get)
                notes.append(f"Found on {len(same)} pages: {words} ({named(same)}).")
        if not notes:
            notes.append(f"The {len(others)} other pages read do not have this fault." if len(others) > 1 else
                         "The one other page read does not have this fault.")
        out.append(dict(result(fid, status, ev, " ".join(notes)), merge=True))
    return out


def _date_signals(dated, site, alias, norm):
    """First signals for F074 and F075 from the sampled pages, joined with the start page's own results: pages whose
    dates disagree, pages that the sitemap says changed more than 31 days after the page says so, and pages with
    dates that have passed."""
    lastmod = {alias.get(norm(loc), norm(loc)): lm for loc, lm in site.get("sitemap_lastmod") or []}
    ask, passed, common = [], [], collections.Counter()
    worst = "INFO"
    for url, final, f74, f75 in dated:
        if f74:
            ev = f74["evidence"]
            questions = list(ev["date_questions"])
            a, b = lastmod_date(str(lastmod.get(final) or "")[:10]), lastmod_date(str(ev["modified"] or ev["published"])[:10])
            if a and b and (datetime.date(*a) - datetime.date(*b)).days > 31:
                questions.append("the sitemap gives a later change date than the page")
            if questions:
                ask.append({"url": mask(url, 150), "published": ev["published"], "modified": ev["modified"],
                            "later_dates_in_the_text": ev["later_dates_in_the_text"],
                            "sitemap_lastmod": mask(str(lastmod.get(final) or ""), 40) or None, "date_questions": questions})
                worst = "WARN" if f74["status"] == "WARN" else worst
        if f75:
            common.update(f75["evidence"]["dates_that_have_passed"])
        if f75 and f75["evidence"]["event_dates_that_have_passed"]:
            passed.append({"url": mask(url, 150), "event_dates": f75["evidence"]["event_dates_that_have_passed"]})
    out = []
    if ask:
        out.append(dict(result("F074", worst, {"sampled_pages_with_date_questions": len(ask), "sampled_pages": ask[:10]},
                               "First signal only: on some sampled pages the dates disagree. Read each page before you "
                               "judge it."), merge=True))
    everywhere = sorted(d for d, n in common.items() if n >= 3 and 2 * n >= len(dated))
    if passed or everywhere:
        out.append(dict(result("F075", "INFO", {"sampled_pages_with_past_events": passed[:10],
                                                "passed_dates_on_most_sampled_pages": everywhere[-5:]},
                               "First signal only: some sampled pages describe events that are over." if passed else
                               "The same passed date stands on most sampled pages: look for an old notice in the page "
                               "template."), merge=True))
    return out


def _lastmod_vs_page_dates(site, info, alias, norm):
    """F110, second part: sitemap lastmod compared with the page's own modified date (dateModified or
    article:modified_time) for sampled pages that are in the sitemap."""
    pairs = site.get("sitemap_lastmod") or []
    if not pairs or not info:
        return None
    by = {}
    for loc, lm in pairs:
        by.setdefault(alias.get(norm(loc), norm(loc)), lm)
    older, compared = [], 0
    for f, i in info.items():
        if f not in by or not i.get("date_modified"):
            continue
        a, b = lastmod_date(by[f][:10]), lastmod_date(str(i["date_modified"])[:10])
        if a is None or b is None:
            continue
        compared += 1
        if a < b:
            older.append({"url": mask(i["url"], 150), "sitemap_lastmod": mask(by[f], 40),
                          "page_date_modified": mask(i["date_modified"], 40)})
    if not compared:
        return None
    ev = {"page_dates_compared": compared, "sitemap_lastmod_older_than_page": len(older), "examples": older[:5]}
    return dict(result("F110", "WARN" if older else "PASS", ev,
                       "For some sampled pages the sitemap lastmod is older than the page's own modified date, so "
                       "the sitemap does not show the latest change." if older else
                       "Sitemap lastmod values are not older than the sampled pages' own modified dates."), merge=True)


_RANK = {"PASS": 0, "NOT-APPLICABLE": 0, "INFO": 1, "NOT-VERIFIABLE": 1, "WARN": 2, "FAIL": 3}


def merge_crawl_results(results, crawl_results):
    """Add the crawl's results to the page and site results. Entries marked "merge" (such as F299 and F110) add their
    evidence to the result with the same ID: the status becomes the more serious one, and a PASS from the crawl
    turns an INFO that only lacked this evidence into PASS. A merge entry without a base result is added for
    F299, F139, F074 and F075 and dropped for the others (no result to join). Every result keeps one entry per ID."""
    out = list(results)
    for r in crawl_results:
        if not r.pop("merge", False):
            out.append(r)
            continue
        keep_status = r.pop("keep_status", False)
        base = next((x for x in out if x["id"] == r["id"]), None)
        if base is None:
            if r["id"] in ("F299", "F139", "F074", "F075"):
                out.append(r)
            continue
        ev = dict(base["evidence"])
        ev.update({"crawl_" + k if k in ev and k not in ("return_links_checked", "page_dates_compared") else k: v
                   for k, v in r["evidence"].items()})
        status = base["status"]
        if not keep_status and _RANK.get(r["status"], 1) > _RANK.get(status, 1):
            status = r["status"]
        elif r["status"] == "PASS" and status == "INFO" and r["id"] == "F299" and ev.get("self_reference"):
            status = "PASS"
        note = " ".join(x for x in (base.get("note", ""), r.get("note", "")) if x)
        if r["id"] in EACH_PAGE and base["status"] == "PASS" and r["status"] != "PASS" and "pages_with_this_fault" in r["evidence"]:
            note = "The start page itself has no such fault. " + r["note"]
        if r["id"] == "F139" and status == r["status"]:
            note = r.get("note", "")          # the crawl saw a 204: the start page's "none seen" note does not hold
        if r["id"] == "F074" and not base["evidence"].get("date_questions"):
            note = "The start page's own dates agree. " + r.get("note", "")
        if r["id"] == "F299":
            note = note.replace("Return links on the other pages are not checked here (needs fetching them).", "").strip()
        out[out.index(base)] = result(r["id"], status, ev, note)
    return out
