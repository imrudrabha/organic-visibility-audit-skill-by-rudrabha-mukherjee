#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""Link, identifier and site-structure checks for the SEO evidence scanner (part of seo_scan.py; run that
script, not this module).

Page checks: Unicode domain names and fragments (F161), schema.org vocabulary, types and identifiers (F196),
and qualification of links that look paid or affiliate (F250, a heuristic). Crawl checks over the pages the
bounded crawl already fetched: topic hubs (F021), contextual links (F024), and categories and tags (F027).
Date checks: first signals for dates that disagree (F074) or have passed (F075).
Page choice: which pages a crawl reads first, and why (PageChoice), also from the owner's own search data.
No request is sent here. Page text is untrusted data; only counts, masked addresses and short labels are kept.
Python 3.8+ standard library only.
"""
import collections, csv, datetime, io, json, math, re, urllib.parse, zipfile, zlib
from html.parser import HTMLParser
from seo_privacy import _MONTHS, mask
from seo_fetch import bare_host, safe_host, safe_join, safe_split
from seo_page import meta_get, result
from seo_robots import robots_canon

_MAX_ANCHORS, _MAX_IDS, _MAX_ITEMS, _STACK_MAX, _TEXT_CAP = 5000, 5000, 500, 1000, 200
_TEMPLATE_TAGS = {"nav", "header", "footer", "aside"}
_TEMPLATE_ROLES = {"navigation", "banner", "contentinfo", "complementary"}
_BLOCKS = {"p", "div", "li", "section", "article", "aside", "figure", "td", "dd", "blockquote"}
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
# Short visible labels that disclose a paid or affiliate link (English only; heuristic).
_LABEL_TEXT = re.compile(r"\s*[\[(]?\s*(?:sponsored(?: (?:link|post|content))?|advertisement|advertorial|ad|"
                         r"paid (?:partnership|content|post|link)|affiliate(?: links?| disclosure)?|partner link)"
                         r"\s*[\])]?\s*[:.]?\s*", re.I)
_LABEL_WORD = re.compile(r"\b(?:sponsored|advertisement|advertorial|affiliate link)\b", re.I)
_LABEL_ATTR = re.compile(r"(?:^|[\s_-])(?:sponsored|sponsor|advertorial|affiliate|paid-?content)(?:$|[\s_-])", re.I)


class _FactsParser(HTMLParser):
    """One pass over a page for F024, F161, F196 and F250: anchors with their region and disclosure labels,
    element ids, JSON-LD blocks, microdata items, canonical and hreflang addresses. Every list is bounded."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors, self.ids, self.jsonld, self.items, self.link_urls = [], set(), [], [], []
        self.itemtype_without_scope = 0
        self._stack, self._anchor, self._jsonld = [], None, None

    def _in_template(self):
        return any(e["template"] for e in self._stack)

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        for k in ("id", "name") if tag == "a" else ("id",):
            if a.get(k) and len(self.ids) < _MAX_IDS:
                self.ids.add(a[k])
        if "itemtype" in a or "itemscope" in a or "itemid" in a:
            if "itemscope" in a and len(self.items) < _MAX_ITEMS:
                self.items.append({"itemtype": a.get("itemtype", "").split(), "itemid": a.get("itemid") if "itemid" in a else None})
            elif "itemtype" in a:
                self.itemtype_without_scope += 1
        if tag == "link" and a.get("href"):
            rel = a.get("rel", "").lower().split()
            if "canonical" in rel or ("alternate" in rel and a.get("hreflang")):
                self.link_urls.append(("canonical" if "canonical" in rel else "hreflang", a["href"]))
        if tag == "script" and a.get("type", "").split(";", 1)[0].strip().lower() == "application/ld+json":
            self._jsonld = []
        if tag == "a" and self._anchor is None and len(self.anchors) < _MAX_ANCHORS:
            rel = [t for t in re.split(r"[\s,]+", a.get("rel", "").lower()) if t]
            self._anchor = {"href": a.get("href") if "href" in a else None, "rel": rel, "text": "",
                            "template": self._in_template(),
                            "blocks": [e for e in reversed(self._stack) if e["tag"] in _BLOCKS][:3],
                            "label": bool(_LABEL_ATTR.search(" ".join((a.get("class", ""), a.get("id", "")))))}
        if tag in _VOID or len(self._stack) >= _STACK_MAX:
            return
        marks = " ".join((a.get("class", ""), a.get("id", ""), " ".join(k for k in a if k.startswith("data-"))))
        self._stack.append({"tag": tag, "template": tag in _TEMPLATE_TAGS or a.get("role", "").lower() in _TEMPLATE_ROLES,
                            "label": bool(_LABEL_ATTR.search(marks))})

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "a" and self._anchor is not None:
            self.anchors.append(self._anchor)
            self._anchor = None
        elif tag == "script" and self._jsonld is not None:
            if len(self.jsonld) < 50:
                self.jsonld.append("".join(self._jsonld))
            self._jsonld = None
        for i in range(len(self._stack) - 1, max(-1, len(self._stack) - 50), -1):
            if self._stack[i]["tag"] == tag:
                del self._stack[i:]
                break

    def handle_data(self, data):
        if self._jsonld is not None:
            self._jsonld.append(data)
            return
        if self._anchor is not None and len(self._anchor["text"]) < _TEXT_CAP:
            self._anchor["text"] += data[:_TEXT_CAP]
        if len(data) <= 60 and _LABEL_TEXT.fullmatch(data):
            for e in reversed(self._stack):          # the label marks its nearest block (links beside it)
                if e["tag"] in _BLOCKS:
                    e["label"] = True
                    break


def parse_facts(html):
    p = _FactsParser()
    try:
        # Not followed by close(): on broken markup, some Python versions then read the rest again for every "<", which
        # takes minutes on a large page. The space lets the parser hand over text that ends in "&".
        p.feed((html or "") + " ")
    except Exception:
        return None
    if p._anchor is not None:
        p.anchors.append(p._anchor)
    return p


def _internal(base_url, href):
    """Absolute address without its fragment when href points to the page's own site, else None."""
    h = (href or "").strip()
    if not h or h.startswith(("#", "mailto:", "tel:")) or h.lower().startswith("javascript:"):
        return None
    absu = safe_join(base_url, h)
    if not absu or safe_split(absu) is None:
        return None
    host = safe_host(base_url)
    return absu.split("#")[0] if host and bare_host(safe_host(absu)) == bare_host(host) else None


def link_facts(parsed, base_url):
    """Compact facts for the crawl checks: internal link targets and the ones outside template regions."""
    if parsed is None or not base_url:
        return {"internal": [], "content_internal": [], "template_regions": False}
    internal, content = [], []
    for an in parsed.anchors:
        u = _internal(base_url, an["href"])
        if u:
            internal.append(u)
            if not an["template"]:
                content.append(u)
    return {"internal": list(dict.fromkeys(internal))[:500], "content_internal": list(dict.fromkeys(content))[:500],
            "template_regions": any(an["template"] for an in parsed.anchors)}


# ---------------------------------------------------------------- F161: Unicode domain names and fragments
def _idna(host):
    """(ASCII form, problem). Python's codec follows IDNA 2003 (RFC 3490); browsers use UTS 46, which differs
    for a few characters, so a refusal here is a strong hint, not proof."""
    if len(host) > 253:
        return None, "longer than 253 characters"
    try:
        return host.encode("idna").decode("ascii").lower(), None
    except UnicodeError:
        return None, "cannot be converted to the ASCII (punycode) form"


def _fragment_route(frag):
    return frag.startswith(("/", "!"))


def unicode_and_fragment_check(parsed, base_url):
    if not base_url or parsed is None:
        return result("F161", "NOT-VERIFIABLE", {}, "No page address (or no readable HTML), so hosts and links "
                                                    "cannot be checked.")
    host = (safe_split(base_url) or urllib.parse.urlsplit("")).hostname or ""
    page_host = {"unicode_form": any(ord(c) > 127 for c in host), "punycode_form": "xn--" in host}
    _, bad_page = _idna(host) if host else (None, None)
    page_host["converts_to_ascii"] = bad_page is None
    forms, bad_hosts, routes, broken_targets, checked = collections.defaultdict(set), [], [], [], 0
    for an in parsed.anchors:
        h = (an["href"] or "").strip()
        if not h or h.startswith(("mailto:", "tel:")) or h.lower().startswith("javascript:"):
            continue
        if h.startswith("#"):
            frag = urllib.parse.unquote(h[1:])
            if _fragment_route(frag):
                routes.append(h)
            elif frag and frag.lower() != "top" and not frag.startswith(":~:") and frag not in parsed.ids:
                broken_targets.append(h)
            continue
        absu = safe_join(base_url, h)
        sp = safe_split(absu) if absu else None
        if sp is None or sp.scheme not in ("http", "https") or not sp.hostname:
            continue
        checked += 1
        if sp.fragment and _fragment_route(sp.fragment) and bare_host(sp.hostname) == bare_host(host):
            routes.append(absu)
        hn = sp.hostname
        if any(ord(c) > 127 for c in hn) or "xn--" in hn:
            ascii_form, problem = _idna(hn)
            if problem:
                bad_hosts.append(hn)
            else:
                forms[ascii_form].add("unicode" if any(ord(c) > 127 for c in hn) else "punycode")
    frag_in_links = [kind for kind, u in parsed.link_urls if "#" in u and u.split("#", 1)[1]]
    mixed = sorted(k for k, v in forms.items() if len(v) > 1)
    ev = {"page_host": page_host, "links_checked": checked, "idn_hosts_linked": len(forms),
          "idn_hosts_in_both_forms": len(mixed), "invalid_idn_hosts": len(bad_hosts),
          "invalid_examples": [mask(x, 80) for x in bad_hosts[:3]],
          "fragment_route_links": len(routes), "route_examples": [mask(x, 120) for x in routes[:3]],
          "canonical_or_hreflang_with_fragment": len(frag_in_links),
          "in_page_links_without_matching_id": len(broken_targets),
          "checked": "the page host, the host of every http(s) link (IDNA 2003 conversion), '#/' and '#!' route "
                     "fragments, fragments in canonical and hreflang links, and in-page '#' targets"}
    problems = []
    if bad_page or bad_hosts:
        problems.append("a host name cannot be converted to its ASCII (punycode) form, so it may not resolve")
    if routes:
        problems.append("links use '#/' or '#!' fragments as page addresses; Google says it generally does not "
                        "support URL fragments and advises not to use them to change content (use the History API)")
    if frag_in_links:
        problems.append("a canonical or hreflang address carries a fragment, which search engines drop")
    base = (" Unicode and punycode forms of one host are the same address (RFC 5890); using both is shown for "
            "consistency only." if mixed else "")
    base += (" Some in-page '#' links name no id on this page (a broken jump link)." if broken_targets else "")
    if problems:
        text = "; ".join(problems)
        return result("F161", "WARN", ev, text[:1].upper() + text[1:] + "." + base)
    return result("F161", "PASS", ev, "Host names convert to their ASCII form and no link uses fragments as page "
                                      "addresses. This page's links only." + base)


# ---------------------------------------------------------------- F196: vocabulary, type and identifiers
_SCHEMA_IRI = re.compile(r"https?://schema\.org/?", re.I)
_TYPE_NAME = re.compile(r"[A-Z][A-Za-z0-9]*")
_ENTITY = {"organization", "person", "website", "webpage", "localbusiness", "corporation", "ngo"}


def _schema_context(ctx):
    if isinstance(ctx, str):
        return bool(_SCHEMA_IRI.fullmatch(ctx.strip()))
    if isinstance(ctx, list):
        return any(_schema_context(c) for c in ctx)
    if isinstance(ctx, dict):
        return any(isinstance(ctx.get(k), str) and _SCHEMA_IRI.fullmatch(ctx[k].strip()) for k in ("@vocab", "schema"))
    return False


def _walk(obj, out, depth=0):
    if depth > 30 or len(out) > 2000:
        return
    if isinstance(obj, list):
        for o in obj:
            _walk(o, out, depth + 1)
    elif isinstance(obj, dict):
        out.append(obj)
        for v in obj.values():
            if isinstance(v, (list, dict)):
                _walk(v, out, depth + 1)


def _type_names(raw):
    vals = raw if isinstance(raw, list) else [raw]
    out = []
    for v in vals:
        if not isinstance(v, str):
            out.append((None, "other"))
            continue
        v = v.strip()
        if v.lower().startswith(("http://", "https://")):
            out.append((v.rstrip("/").rsplit("/", 1)[-1], "schema" if _SCHEMA_IRI.match(v) else "other"))
        else:
            out.append((v.split(":", 1)[1] if v.lower().startswith("schema:") else v, "schema"))
    return out


def vocabulary_check(parsed, base_url):
    if parsed is None:
        return result("F196", "NOT-VERIFIABLE", {}, "The HTML could not be read.")
    tops, objs, parse_errors = [], [], 0
    for raw in parsed.jsonld:
        try:
            data = json.loads(raw.strip())
        except Exception:
            parse_errors += 1
            continue
        for top in (data if isinstance(data, list) else [data]):
            if isinstance(top, dict):
                tops.append(top)
                _walk(top, objs)
    no_context = sum(1 for t in tops if "@context" not in t)
    other_vocab = sum(1 for t in tops if "@context" in t and not _schema_context(t["@context"]))
    typed = [o for o in objs if "@type" in o]
    bad_types, other_types, by_id, blank, invalid_ids, entities_no_id = [], 0, {}, 0, 0, 0
    for o in typed:
        names = _type_names(o["@type"])
        for n, vocab in names:
            if vocab == "other":
                other_types += 1
            elif not n or not _TYPE_NAME.fullmatch(n):
                bad_types.append(n or "(not text)")
        if "@id" not in o and {(n or "").lower() for n, _ in names} & _ENTITY:
            entities_no_id += 1
    for o in objs:
        if "@id" not in o:
            continue
        i = o["@id"]
        if not isinstance(i, str) or not i.strip():
            invalid_ids += 1
            continue
        if i.startswith("_:"):
            blank += 1
            continue
        key = safe_join(base_url, i.strip()) if base_url else i.strip()
        names = {(n or "").lower() for n, _ in _type_names(o["@type"])} - {""} if "@type" in o else set()
        if names:
            by_id.setdefault(key, []).append(names)
    conflicts = [k for k, sets in by_id.items() if any(not (a & b) for a in sets for b in sets)]
    md_bad, md_types, md_ids = 0, 0, 0
    for it in parsed.items:
        for t in it["itemtype"]:
            md_types += 1
            sp = safe_split(t)
            if sp is None or sp.scheme not in ("http", "https") or not sp.hostname or \
                    not _TYPE_NAME.fullmatch(sp.path.rstrip("/").rsplit("/", 1)[-1] or "-"):
                md_bad += 1
        md_ids += it["itemid"] is not None
    ev = {"jsonld_top_level_objects": len(tops), "jsonld_typed_objects": len(typed),
          "top_level_without_context": no_context, "top_level_other_vocabulary": other_vocab,
          "type_names_not_in_schema_org_form": len(bad_types), "examples": [mask(b, 40) for b in bad_types[:5]],
          "types_from_other_vocabularies": other_types,
          "ids": len(by_id), "blank_node_ids": blank, "invalid_ids": invalid_ids, "ids_used_for_unrelated_types": len(conflicts),
          "main_entities_without_id": entities_no_id, "microdata_items": len(parsed.items),
          "microdata_itemtypes": md_types, "microdata_itemtypes_not_absolute_url": md_bad, "microdata_itemids": md_ids,
          "itemtype_without_itemscope": parsed.itemtype_without_scope, "jsonld_parse_errors_see_F194": parse_errors}
    if not tops and not parsed.items and not parsed.itemtype_without_scope:
        return result("F196", "NOT-APPLICABLE", ev, "No JSON-LD or microdata on this page.")
    problems = []
    if no_context:
        problems.append("JSON-LD without @context (use \"@context\": \"https://schema.org\")")
    if bad_types:
        problems.append("type names that are not in schema.org form (types start with a capital letter and have no "
                        "spaces; names are case-sensitive)")
    if md_bad or parsed.itemtype_without_scope:
        problems.append("microdata itemtype values that are not absolute URLs such as https://schema.org/Person, or "
                        "itemtype without itemscope (HTML microdata rules)")
    if conflicts or invalid_ids:
        problems.append("one @id used for objects of unrelated types, or an @id that is not text")
    tail = (" Type names are checked for form only; whether each exists in the current schema.org release, and "
            "the engine's required properties, need a validator. A stable @id (an absolute URL with a fragment, "
            "for example https://example.org/#organization) lets other objects and pages refer to one entity"
            + ("; %d main entities have none (optional)." % entities_no_id if entities_no_id else ".")
            + (" Blank-node ids (_:) are local to this page." if blank else ""))
    if problems:
        return result("F196", "WARN", ev, "Found: " + "; ".join(problems) + "." + tail)
    return result("F196", "PASS", ev, "Structured data uses the schema.org vocabulary with well-formed types and "
                                      "identifiers." + tail)


# ---------------------------------------------------------------- F250: paid and affiliate links (heuristic)
_AFFILIATE_PARAMS = re.compile(r"^(aff|aff_id|affid|aff_sub|affsub|affiliate|affiliate_id|affiliateid|partner_id|"
                               r"partnerid|clickref|subid|sub_id)$", re.I)
_REDIRECT_PATHS = {"go", "out", "recommends", "recommend", "refer", "visit", "aff", "affiliate", "affiliates"}


def paid_link_check(parsed, base_url):
    if parsed is None or not base_url:
        return result("F250", "NOT-VERIFIABLE", {}, "No page address (or no readable HTML), so outbound links "
                                                    "cannot be told from the site's own.")
    host = bare_host(safe_host(base_url))
    candidates = []
    outbound = 0
    for an in parsed.anchors:
        absu = safe_join(base_url, (an["href"] or "").strip()) if an["href"] else ""
        sp = safe_split(absu) if absu else None
        if sp is None or sp.scheme not in ("http", "https") or not sp.hostname:
            continue
        own = bare_host(sp.hostname) == host
        outbound += not own
        segs = [x for x in sp.path.split("/") if x]
        why = []
        if any(_AFFILIATE_PARAMS.match(k) for k, _ in urllib.parse.parse_qsl(sp.query, keep_blank_values=True)):
            why.append("affiliate parameter")
        if own and len(segs) >= 2 and segs[0].lower() in _REDIRECT_PATHS:
            why.append("own redirect path (/%s/...)" % segs[0].lower())
        if an["label"] or any(b["label"] for b in an["blocks"]) or _LABEL_WORD.search(an["text"]):
            why.append("labelled sponsored, advertisement or affiliate")
        if why and (not own or why != ["labelled sponsored, advertisement or affiliate"]):
            candidates.append((absu, why, "sponsored" in an["rel"] or "nofollow" in an["rel"], own))
    bad = [c for c in candidates if not c[2]]
    strong = [c for c in bad if not c[3] or len(c[1]) > 1]
    ev = {"outbound_links": outbound, "links_that_look_paid_or_affiliate": len(candidates),
          "qualified_with_sponsored_or_nofollow": len(candidates) - len(bad), "unqualified": len(bad),
          "unqualified_examples": [{"url": mask(u, 120), "why": w} for u, w, _q, _o in bad[:5]],
          "method": "heuristic: affiliate query parameters, own /go/ or /out/ style redirect paths, and English "
                    "disclosure labels on or next to the link"}
    note = (" Google: mark advertisements and paid placements with rel=\"sponsored\" (\"nofollow\" is still "
            "accepted); paid links that pass ranking credit break the spam policies. This is a heuristic on this "
            "page's links: it cannot see payments, and no match does not prove that no link is paid.")
    if not candidates:
        return result("F250", "NOT-APPLICABLE", ev, "No link on this page looks paid or affiliate." + note)
    if strong:
        return result("F250", "WARN", ev, "Some links that look paid or affiliate have neither rel=\"sponsored\" nor "
                                          "rel=\"nofollow\"." + note)
    if bad:
        return result("F250", "INFO", ev, "Only weak signs (an own redirect path) on unqualified links; confirm "
                                          "whether they lead to paid or affiliate offers." + note)
    return result("F250", "PASS", ev, "Every link that looks paid or affiliate carries rel=\"sponsored\" or "
                                      "rel=\"nofollow\"." + note)


def page_link_checks(html, base_url):
    """[F161, F196, F250] and the link facts the crawl uses (for the start page)."""
    parsed = parse_facts(html)
    return ([unicode_and_fragment_check(parsed, base_url), vocabulary_check(parsed, base_url),
             paid_link_check(parsed, base_url)], link_facts(parsed, base_url))


# ---------------------------------------------------------------- crawl checks: F021, F024, F027
_SAMPLE = "SAMPLE: only the pages the bounded crawl fetched are used; links on other pages are not known."
_TAXONOMY = {"category", "categories", "tag", "tags", "topic", "topics", "archive", "archives", "label", "labels",
             "subject", "subjects"}
_DATE_SEG = re.compile(r"(?:19|20)[0-9]{2}|0?[1-9]|1[0-2]")


def _segs(u):
    sp = safe_split(u)
    return [x for x in (sp.path if sp else "").split("/") if x]


def _origin(u):
    sp = safe_split(u)
    return "%s://%s" % (sp.scheme, sp.netloc) if sp else ""


def structure_results(pages, statuses, sitemap_urls, complete, norm):
    """pages: {normalised final URL: {"url", "facts", "noindex"}} for every fetched HTML page (start page included).
    statuses: {normalised URL: HTTP status} of every address the crawl tried. Returns [F021, F024, F027]."""
    if not pages:
        return [result(f, "NOT-VERIFIABLE", {"html_pages_read": 0}, "No sampled page could be read.")
                for f in ("F021", "F024", "F027")]
    links = {f: {norm(u) for u in p["facts"].get("internal", [])} - {f} for f, p in pages.items()}
    known = set(pages) | {u for v in links.values() for u in v} | {norm(u) for u in sitemap_urls}
    return [_hubs(pages, links, known, statuses, complete),
            _contextual(pages, norm), _taxonomy(pages, known, norm)]


def _hubs(pages, links, known, statuses, complete):
    details = collections.defaultdict(set)
    for u in known:
        s = _segs(u)
        if len(s) >= 2 and s[0].lower() not in _TAXONOMY:
            details[s[0]].add(u)
    sections, problems, unknown = [], [], 0
    any_origin = _origin(next(iter(pages)))
    for sec, ds in sorted(details.items(), key=lambda kv: -len(kv[1]))[:20]:
        if len(ds) < 3:
            continue
        root = any_origin + "/" + sec
        cands = [f for f in pages if _segs(f)[:1] == [sec] and len(_segs(f)) == 1] or \
                [f for f in pages if _segs(f)[:1] == [sec] and len(links[f] & ds) >= 3]
        hub = max(cands, key=lambda f: len(links[f] & ds)) if cands else None
        fetched_details = [f for f in ds if f in pages]
        row = {"section": mask("/" + sec + "/", 60), "detail_urls_known": len(ds),
               "root_status": statuses.get(root), "hub": mask(pages[hub]["url"], 150) if hub else None,
               "hub_links_to_share": round(len(links[hub] & ds) / len(ds), 2) if hub else None,
               "detail_pages_fetched": len(fetched_details),
               "detail_pages_linking_to_hub": sum(1 for f in fetched_details if hub and hub in links[f])}
        sections.append(row)
        if row["root_status"] is not None and row["root_status"] >= 400:
            problems.append("the section address /%s/ answers %s" % (mask(sec, 40), row["root_status"]))
        elif hub and complete and row["hub_links_to_share"] < 0.5:
            problems.append("the hub of /%s/ links to fewer than half of its known pages" % mask(sec, 40))
        elif not hub:
            unknown += 1
    ev = {"sections_with_3_or_more_detail_urls": len(sections), "sections": sections[:10],
          "link_graph_complete": complete,
          "method": "sections are first path folders; a hub is the folder's own page, or a page in the folder that "
                    "links to at least 3 of its pages (heuristic thresholds)"}
    why = (" Google and Bing advise a clear hierarchy in which important pages are linked from relevant pages; "
           "there is no required hub format.")
    if not sections:
        return result("F021", "INFO" if not complete else "NOT-APPLICABLE", ev,
                      "No folder with at least three pages was seen, so there is no topic section to check." + why
                      + ("" if complete else " " + _SAMPLE))
    if problems:
        return result("F021", "WARN", ev, "Found: " + "; ".join(problems) + "." + why + ("" if complete else " " + _SAMPLE))
    if unknown:
        return result("F021", "INFO", ev, "No hub page was fetched for %d section(s), so their links are unknown."
                      % unknown + why + " " + _SAMPLE)
    return result("F021", "PASS", ev, "Every section seen has a hub page that links to its pages." + why
                  + ("" if complete else " " + _SAMPLE))


def _contextual(pages, norm):
    n = len(pages)
    counts = collections.Counter(u for p in pages.values() for u in {norm(x) for x in p["facts"].get("content_internal", [])})
    shared = {u for u, c in counts.items() if n >= 3 and c >= max(3, -(-n // 2))}
    per = {f: len({norm(x) for x in p["facts"].get("content_internal", [])} - shared - {f}) for f, p in pages.items()}
    none = [f for f, c in per.items() if c == 0]
    vals = sorted(per.values())
    ev = {"pages_checked": n, "median_contextual_links": vals[len(vals) // 2], "pages_without_contextual_links": len(none),
          "examples": [mask(pages[f]["url"], 150) for f in none[:5]], "links_shared_by_most_pages_removed": len(shared),
          "pages_with_marked_template_regions": sum(1 for p in pages.values() if p["facts"].get("template_regions")),
          "method": "links to the site's own pages outside nav, header, footer and aside (and their ARIA roles), "
                    "minus links found on at least three pages and half of the sample (heuristic)"}
    note = (" Google: links help it find pages and understand them; link to related pages where it helps the "
            "reader, with descriptive anchor text. " + _SAMPLE)
    if none and len(none) * 2 >= n:
        return result("F024", "WARN", ev, "At least half of the sampled pages have no link in their main content to "
                                          "another page of the site." + note)
    if none:
        return result("F024", "INFO", ev, "Some sampled pages have no link in their main content to another page of "
                                          "the site." + note)
    return result("F024", "PASS", ev, "Every sampled page links from its main content to other pages of the site." + note)


def _term_key(t):
    t = re.sub(r"[-_+\s]|%20", "", t.lower())
    return t[:-1] if len(t) > 3 and t.endswith("s") else t


def _taxonomy(pages, known, norm):
    terms = collections.defaultdict(lambda: collections.defaultdict(set))
    tax_urls = set()
    for u in known:
        s = _segs(u)
        for i, seg in enumerate(s[:-1]):
            if seg.lower() in _TAXONOMY:
                kind = seg.lower().rstrip("s").replace("categorie", "category")
                term = urllib.parse.unquote(s[i + 1])
                terms[kind][_term_key(term)].add(term)
                tax_urls.add(u)
                break
        else:
            if s and all(_DATE_SEG.fullmatch(x) for x in s) and len(s[0]) == 4:
                tax_urls.add(u)
    variants = [sorted(v) for kind in terms.values() for v in kind.values() if len(v) > 1]
    fetched = [f for f in tax_urls if f in pages and not pages[f]["noindex"]]
    thin = [f for f in fetched
            if len({norm(x) for x in pages[f]["facts"].get("content_internal", [])} - tax_urls - {f}) <= 1]
    ev = {"taxonomy_urls_seen": len(tax_urls), "terms_by_kind": {k: len(v) for k, v in terms.items()},
          "terms_with_spelling_variants": len(variants), "variant_examples": [[mask(x, 40) for x in v[:3]] for v in variants[:3]],
          "taxonomy_pages_fetched": len(fetched), "fetched_taxonomy_pages_listing_at_most_one_page": len(thin),
          "method": "folders named category, tag, topic, archive, label or subject followed by a term, and year or "
                    "year/month archives; terms compared without case, separators and a final 's' (heuristic)"}
    note = (" Categories and tags help people and crawlers find related pages when each term has one spelling and "
            "lists several pages. " + _SAMPLE)
    if not tax_urls:
        return result("F027", "NOT-APPLICABLE", ev, "No category, tag or archive addresses were seen. Not every "
                                                    "site needs them." + note)
    problems = []
    if variants:
        problems.append("the same term appears in more than one spelling (case, separator or plural), which splits "
                        "its pages over several addresses")
    if thin:
        problems.append("some indexable category or tag pages list at most one page (thin archive pages)")
    if problems:
        return result("F027", "WARN", ev, "Found: " + "; ".join(problems) + "." + note)
    return result("F027", "PASS", ev, "Category, tag and archive addresses use one spelling per term"
                  + (" and the fetched ones list several pages." if fetched else ".") + note)


# ---------------------------------------------------------------- dates (F074, F075)
def day_of(value):
    """The calendar day of an ISO date or date-time, or None."""
    try:
        return datetime.date.fromisoformat(str(value or "").strip()[:10])
    except ValueError:
        return None


def _text_day(groups):
    """The earliest day a written date can mean ('December 2022' is 1 December 2022), or None."""
    d1, month, d2, year = groups
    try:
        return datetime.date(int(year), _MONTHS.index(month.lower()) + 1, int(d1 or d2 or 1))
    except ValueError:
        return None


def date_checks(p, ld_objs, metas, today=None):
    """First signals for F074 (do the page's dates agree?) and F075 (has anything on the page expired?). Only dates
    are kept, never the text around them. Returns (results, modified date as written). The reviewer decides: a date alone
    does not show whether a page is out of date."""
    today = today or datetime.date.today()

    def named(prop, meta):
        found = {o[prop] for o in ld_objs if isinstance(o.get(prop), str)} or p.date_props.get(prop) or set()
        if len(found) == 1:
            return next(iter(found))
        return None if found else meta_get(metas, meta, "property")   # several dates: a list of pages, not one page
    pub, mod = named("datePublished", "article:published_time"), named("dateModified", "article:modified_time")
    dp, dm = day_of(pub), day_of(mod)
    out = []
    last = dm or dp
    written = sorted({d for d in map(_text_day, p.text_dates) if d})
    later = [d.isoformat() for d in written if last and last + datetime.timedelta(days=31) < d <= today]
    problems = []
    if dp and dm and dm < dp:
        problems.append("the modified date is before the published date")
    if dp and dp > today + datetime.timedelta(days=1) or dm and dm > today + datetime.timedelta(days=1):
        problems.append("a published or modified date is in the future")
    if later:
        problems.append("the text mentions a date after the page's own last date")
    if last:
        shown_days = {d for d in map(day_of, p.times) if d}
        ev = {"published": mask(str(pub), 40) if pub else None, "modified": mask(str(mod), 40) if mod else None,
              "time_elements": sorted(d.isoformat() for d in shown_days)[-5:], "later_dates_in_the_text": later[-5:],
              "date_questions": problems}
        out.append(result("F074", "WARN" if problems and not (len(problems) == 1 and later) else "INFO", ev,
                          "First signal only: " + ("; ".join(problems) + ". Read the page and compare its visible dates."
                                                   if problems else "no disagreement in the dates the page declares. "
                                                   "Compare them with the dates visitors see.")))
    own = {dp, dm}
    past = sorted({d for d in map(day_of, p.times) if d and d < today and d not in own})
    events = sorted({d.isoformat() for o in ld_objs for k in ("endDate", "startDate")
                     for d in [day_of(o.get(k)) if isinstance(o.get(k), str) else None] if d and d < today}
                    | {d.isoformat() for k in ("endDate", "startDate") for d in map(day_of, p.date_props.get(k) or ()) if d and d < today})
    if past or events:
        out.append(result("F075", "INFO", {"dates_that_have_passed": [d.isoformat() for d in past[-10:]],
                                           "event_dates_that_have_passed": events[-10:]},
                          "First signal only: these dates have passed. Open the page and see what each one belongs to. "
                          "An old notice, offer or event should be updated or removed; the date of an article is fine."))
    return out, mod


# ---------------------------------------------------------------- which pages to read first
def _crawl_norm(u):
    """An address in the form the crawl uses to compare pages. "/a" and "/a/" stay apart: a server may
    serve different pages or a redirect at each, so both can be sampled."""
    s = safe_split((u or "").split("#")[0])
    if s is None:
        return u
    return urllib.parse.urlunsplit((s.scheme, (s.hostname or "").lower(), robots_canon(s.path or "/"),
                                    robots_canon(s.query), ""))


# Addresses that are files or feeds, not pages.
_FILE_EXT = re.compile(r"\.(pdf|jpe?g|png|gif|webp|avif|ico|svg|zip|mp4|mp3|docx?|xlsx?|xml|rss|atom|json|txt|ics|csv|css|js)$"
                       r"|/feed/?$", re.I)
# Pages that tell little about the site's content: read last.
_LATE = re.compile(r"(?:^|[/_-])(?:privacy|cookies?|terms|legal|disclaimer|imprint|impressum|gdpr|licen[cs]es?|refunds?|"
                   r"returns?|shipping|log-?in|sign-?in|sign-?up|register|account|cart|basket|checkout|search|tags?|"
                   r"authors?)(?:[/_.-]|$)|/page/[0-9]+/?$", re.I)
_LANGUAGE = re.compile(r"[a-z]{2}(?:[-_][a-z]{2})?", re.I)
PER_KIND, QUEUE_START = 60, 2000      # addresses of one page type, and of all types, that wait at the start


def is_late(url):
    s = safe_split(url)
    return s is None or bool(s.query) or bool(_LATE.search(s.path))


def page_kind(url):
    """The page type that an address suggests: "/products/*" for "/products/red-shoe" and "/en/products/red-shoe",
    "/*" for pages at the top level. An estimate: only the address is read."""
    s = safe_split(url)
    parts = [x for x in (s.path if s else "").split("/") if x]
    if len(parts) > 1 and _LANGUAGE.fullmatch(parts[0]):
        parts = parts[1:]
    return "/*" if len(parts) < 2 else "/" + parts[0].lower()[:60] + "/*" * (min(len(parts), 3) - 1)


def spread(addresses, per_kind=PER_KIND, most=QUEUE_START):
    """A small, even selection of a long address list: some of each page type, taken over the whole list, so that
    pages listed late have the same chance as the first ones."""
    kinds = collections.defaultdict(list)
    for u in addresses:
        kinds[page_kind(u)].append(u)
    picked = []
    for group in kinds.values():
        step = max(1.0, len(group) / per_kind)
        picked.append([group[int(n * step)] for n in range(min(per_kind, len(group)))])
    turns = [group[n] for n in range(per_kind) for group in picked if n < len(group)]
    return turns[:most]


class PageChoice:
    """Chooses the next page to read, and says why. Pages of the main menu (or, without one, top-level pages) and
    pages of content take turns, so that a small sample holds both. Content comes from the page type of which the
    smallest share was read (a large type gets somewhat more pages than a small one), and there the page that most
    of the pages read so far link to, with more weight for a link on the start page. Legal, sign-in, search and tag
    pages come last. This is an estimate from the public pages; owner (address -> (clicks, impressions)) holds real figures when the site owner shares them."""

    def __init__(self, menu=(), listed=(), owner=None):
        self.menu, self.owner = set(menu), owner or {}
        self.known = collections.Counter()
        self.read, self.links, self._seen = collections.Counter(), collections.Counter(), set()
        self.on_start = set()          # the addresses that the start page links to: the site itself puts them first
        self.know(listed)

    def know(self, addresses):
        for u in addresses:
            n = _crawl_norm(u)
            if n not in self._seen:
                self._seen.add(n)
                self.known[page_kind(u)] += 1

    def saw_links(self, targets):
        """targets: the addresses that one page links to, each once."""
        self.links.update(targets)

    def is_hub(self, u):
        if self.menu:
            return _crawl_norm(u) in self.menu
        return len([x for x in urllib.parse.urlsplit(u).path.split("/") if x]) <= 1

    def share(self, kind):
        return self.read[kind] / (1 + math.log10(max(1, self.known[kind])))

    def weight(self, u):
        n = _crawl_norm(u)
        return self.links[n] + (3 if n in self.on_start else 0)

    def next(self, queue, turn):
        def key(n_u):
            n, u = n_u
            hub = self.is_hub(u)
            return (is_late(u), hub != (turn % 2 == 0), 0 if hub else self.share(page_kind(u)),
                    0 if hub else -self.weight(u), n)
        n, _u = min(enumerate(queue), key=key)
        return queue.pop(n)

    def why(self, u):
        """One short reason for the report."""
        n, kind = _crawl_norm(u), page_kind(u)
        if n in self.owner:
            clicks, views = self.owner[n]
            return f"the owner's search data: {clicks} clicks, {views} impressions"
        if n in self.menu:
            return "in the main menu"
        if n in self.on_start:
            return "estimate: the start page links to it"
        if self.links[n] >= 3:
            return f"estimate: {self.links[n]} of the pages read before it link to it"
        if self.known[kind] < 2:
            return f"estimate: the only known address like {kind}"
        return f"estimate: an example of {self.known[kind]} known addresses like {kind}"


def page_types(infos, choice, faults):
    """What was read of each page type, the largest types first, with the faults found there. infos: pages read
    (url and page_checks); faults: check -> its fault in plain words."""
    read, bad = collections.Counter(), collections.defaultdict(collections.Counter)
    for i in infos:
        kind = page_kind(i["url"])
        read[kind] += 1
        for fid, words in faults.items():
            if i["page_checks"].get(fid) in ("WARN", "FAIL"):
                bad[kind][words] += 1
    order = sorted(set(read) | set(choice.known), key=lambda k: (-max(choice.known[k], read[k]), k))
    return [{"addresses_like": mask(k, 80), "known": max(choice.known[k], read[k]), "read": read[k],
             "faults": dict(bad[k])} for k in order[:20]]


# ---------------------------------------------------------------- the owner's own search data
OWNER_FILE_MAX = 20 * 1024 * 1024


def _owner_number(value):
    value = (value or "").strip()
    if re.fullmatch(r"[0-9]+\.[0-9]{1,2}", value):
        return int(float(value))
    digits = re.sub(r"[^0-9]", "", value)
    return int(digits[:15]) if digits else 0


def _owner_rows(raw):
    """[(address, clicks, impressions)] of one table with web addresses in one column, else []."""
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")
    first = text.split("\n", 1)[0]
    rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=max(",;\t", key=first.count)))
    if len(rows) < 2:
        return []
    page = next((n for n, x in enumerate(rows[1]) if re.match(r"https?://", x.strip(), re.I)), None)
    if page is None:
        return []
    names = [x.strip().lower() for x in rows[0]]
    clicks = next((n for n, x in enumerate(names) if "click" in x), page + 1)
    views = next((n for n, x in enumerate(names) if "impression" in x), clicks + 1)
    return [(r[page].strip(), _owner_number(r[clicks] if clicks < len(r) else ""),
             _owner_number(r[views] if views < len(r) else "")) for r in rows[1:]
            if page < len(r) and re.match(r"https?://", r[page].strip(), re.I)]


def owner_pages(path):
    """The page list of the site owner's search data: the CSV file or the zip file that Search Console exports, or
    any CSV with the columns page, clicks and impressions. Most clicks first. The file is only read; ValueError
    says in plain words why it cannot be used."""
    with open(path, "rb") as f:
        raw = f.read(OWNER_FILE_MAX + 1)
    if len(raw) > OWNER_FILE_MAX:
        raise ValueError("the file is larger than 20 MB")
    tables = [raw]
    if raw[:4] == b"PK\x03\x04":
        tables = []
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                for item in [i for i in z.infolist() if i.filename.lower().endswith(".csv")][:20]:
                    if item.file_size <= OWNER_FILE_MAX:
                        with z.open(item) as f:
                            tables.append(f.read(OWNER_FILE_MAX))
        except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, OSError, EOFError, ValueError):
            raise ValueError("the zip file cannot be opened")
    for table in tables:
        try:
            rows = _owner_rows(table)
        except (csv.Error, UnicodeError):
            rows = []
        if rows:
            return sorted(rows, key=lambda r: (-r[1], -r[2]))
    raise ValueError("it has no table with page addresses. Export the Performance report as CSV and use the file, or "
                     "its table of pages")
