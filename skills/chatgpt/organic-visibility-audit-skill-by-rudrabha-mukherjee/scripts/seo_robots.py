#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""robots.txt rules for the SEO evidence scanner (part of seo_scan.py; run that script, not this module).

Parsing, RFC 9309 group choice and rule matching (longest match, Allow wins a tie, '*' and '$', percent-encoding
normalisation, case-sensitive paths), and the robots.txt factor checks F091, F093, F094 and F363 to F368.
Python 3.8+ standard library only.
"""
import collections, functools, re, urllib.parse
from seo_privacy import mask
from seo_fetch import safe_split
from seo_page import result


def parse_robots(text):
    groups, cur, sitemaps, saw_rule = [], None, [], True
    for raw in (text or "").lstrip("﻿").splitlines():
        raw = raw.lstrip("﻿")
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        k = k.lower()
        if k == "user-agent":
            if cur is None or saw_rule:
                cur = {"agents": [], "rules": []}; groups.append(cur); saw_rule = False
            cur["agents"].append(v.lower())
        elif k in ("allow", "disallow") and cur is not None:
            cur["rules"].append((k, v)); saw_rule = True
        elif k == "sitemap":
            sitemaps.append(v)
        elif k == "crawl-delay" and cur is not None:
            cur.setdefault("crawl_delay", []).append(v)   # recorded for F362 only; it does not affect grouping
    return groups, sitemaps


def content_signals(text):
    """Every Content-Signal line, wherever it stands. It is an extra record outside the robots.txt standard
    (RFC 9309, section 2.2.4), so it is collected on its own and never changes how crawler groups are formed."""
    out = []
    for raw in (text or "").lstrip("\ufeff").splitlines():
        line = raw.lstrip("\ufeff").split("#", 1)[0].strip()
        if ":" in line:
            k, v = [x.strip() for x in line.split(":", 1)]
            if k.lower() == "content-signal":
                out.append(v)
    return out


OPENAI_BOTS = ("OAI-SearchBot", "GPTBot", "ChatGPT-User")


ANTHROPIC_BOTS = ("ClaudeBot", "Claude-SearchBot", "Claude-User")


def bot_access(groups, bots, path):
    """For each crawler: allowed for this path and for the home page, which group its rules come from, and any
    Crawl-delay lines in that group (a non-standard extension; only some crawlers support it)."""
    out = {}
    for b in bots:
        token = product_token(b)
        own = [g for g in groups if token in g["agents"]]
        star = [g for g in groups if "*" in g["agents"]]
        entry = {"allowed_this_path": robots_allows(groups, b, path or "/"), "allowed_home": robots_allows(groups, b, "/"),
                 "rules_from": "its own group" if own else ("the * group" if star else "no group (no rules apply)")}
        delays = [d for g in (own or star) for d in g.get("crawl_delay", [])]
        if delays:
            entry["crawl_delay"] = [mask(d, 20) for d in delays[:3]]
        out[b] = entry
    return out


def product_token(agent):
    """'Googlebot', 'Mozilla/5.0 (compatible; Googlebot/2.1)' style -> the crawler's product token, lower case."""
    a = agent.strip().lower()
    m = re.search(r"compatible;\s*([a-z0-9_-]+)", a)
    return m.group(1) if m else re.split(r"[/\s;(]", a, maxsplit=1)[0]


def robots_rule_matches(rule, path):
    """RFC 9309 / Google matching without regular expressions (linear time, no backtracking):
    '*' matches any run of characters, '$' at the end of the rule anchors it to the end of the path.
    The literal pieces between the stars are found from left to right, each at its earliest place."""
    end_anchor = rule[-1:] == "$"
    pieces = (rule[:-1] if end_anchor else rule).split("*")
    head, tail = pieces[0], pieces[-1]
    if len(pieces) == 1:                      # no star: a plain prefix, or the whole path when anchored
        return path == head if end_anchor else path.startswith(head)
    if path[:len(head)] != head:
        return False
    cursor = len(head)
    for piece in pieces[1:-1]:
        if piece:
            found = path.find(piece, cursor)
            if found == -1:
                return False
            cursor = found + len(piece)
    if end_anchor:                            # the last piece must sit at the very end, after the cursor
        tail_start = len(path) - len(tail)
        return tail_start >= cursor and path[tail_start:] == tail
    return tail == "" or path.find(tail, cursor) != -1


_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


_HEXDIGITS = frozenset("0123456789abcdefABCDEF")


@functools.lru_cache(maxsize=8192)
def robots_canon(text):
    """Comparison form of a robots.txt path pattern or a URL path (RFC 9309, section 2.2.2): characters outside
    printable ASCII (and spaces) are percent-encoded as UTF-8, percent-encoded unreserved characters
    (letters, digits, '-', '.', '_', '~') are decoded, and other percent-encodings keep their meaning with the hex
    digits in upper case (so '%2F' never becomes '/'). Letter case is kept: matching is case-sensitive.
    Linear time."""
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "%" and i + 2 < n and text[i + 1] in _HEXDIGITS and text[i + 2] in _HEXDIGITS:
            c = chr(int(text[i + 1:i + 3], 16))
            out.append(c if c in _UNRESERVED else "%" + text[i + 1:i + 3].upper())
            i += 3
            continue
        if " " < ch <= "~":
            out.append(ch)
        else:
            out.append("".join("%%%02X" % b for b in ch.encode("utf-8", "surrogatepass")))
        i += 1
    return "".join(out)


def robots_decision(groups, agent, path, use_star=True, fallback=None):
    """RFC 9309 decision for one crawler and one path (the path must include the query string).

    Group choice: the groups whose user-agent equals the crawler's product token (case-insensitive) are merged;
    with none, the groups of `fallback` (a crawler whose rules this one documents it follows), then the '*'
    groups (unless use_star is False). agent=None means a crawler that is named nowhere: only '*' applies.
    Rule choice: the longest matching pattern (in octets, after robots_canon) wins; Allow wins a tie.
    Returns {"allowed", "rule": (kind, pattern) or None, "tie", "rules_from"}."""
    chosen, source = [], None
    if agent is not None:
        token = product_token(agent)
        chosen = [g for g in groups if token in g["agents"]]
        source = "its own group" if chosen else None
        if not chosen and fallback:
            ft = product_token(fallback)
            chosen = [g for g in groups if ft in g["agents"]]
            source = f"the {fallback} group" if chosen else None
    if not chosen and use_star:
        chosen = [g for g in groups if "*" in g["agents"]]
        source = "the * group" if chosen else None
    p = robots_canon(path or "/")
    best, allow, rule, tie = -1, True, None, False
    for g in chosen:
        for k, v in g["rules"]:
            if k not in ("allow", "disallow") or (k == "disallow" and v == ""):
                continue
            cv = robots_canon(v)
            if robots_rule_matches(cv, p) and len(cv) >= best:
                if len(cv) > best:
                    tie = False
                elif rule is not None and rule[0] != k:
                    tie = True
                if len(cv) > best or k == "allow":
                    allow, rule = k == "allow", (k, v)
                best = len(cv)
    return {"allowed": allow, "rule": rule, "tie": tie, "rules_from": source or "no group (no rules apply)"}


def robots_allows(groups, agent, path):
    """RFC 9309: the group whose user-agent equals the crawler's product token (case-insensitive) wins;
    groups with the same token are merged; otherwise the '*' groups apply. 'path' must include the query.
    Paths and patterns are compared in their RFC 9309 percent-encoded form (robots_canon)."""
    return robots_decision(groups, agent, path)["allowed"]


_KNOWN_ROBOTS_KEYS = {"user-agent", "allow", "disallow", "sitemap", "crawl-delay", "content-signal", "host", "clean-param"}


def robots_lint(text):
    """Line-level facts for F091 that parse_robots does not keep: rules before any user-agent line (they belong to
    no group, so crawlers ignore them), user-agent values that are not a plain product token, empty user-agent
    values and lines that are not 'key: value' records or use an unknown key."""
    before, odd_agents, empty_agents, unknown, seen_agent = 0, [], 0, 0, False
    for raw in (text or "").lstrip("﻿").splitlines():
        line = raw.lstrip("﻿").split("#", 1)[0].strip()
        if not line:
            continue
        if ":" not in line:
            unknown += 1
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        k = k.lower()
        if k == "user-agent":
            seen_agent = True
            if not v:
                empty_agents += 1
            elif v != "*" and not re.fullmatch(r"[A-Za-z_-]+", v):
                odd_agents.append(v)
        elif k in ("allow", "disallow"):
            before += 0 if seen_agent else 1
        elif k not in _KNOWN_ROBOTS_KEYS:
            unknown += 1
    return {"rules_before_any_user_agent": before, "user_agent_values_not_plain_tokens": odd_agents,
            "empty_user_agent_values": empty_agents, "unrecognised_lines": unknown}


def _robots_state_result(fid, state):
    """NOT-VERIFIABLE for an unreachable robots.txt, NOT-APPLICABLE for an absent one, else None."""
    if state == "unreachable":
        return result(fid, "NOT-VERIFIABLE", {"robots_state": state},
                      "robots.txt could not be read (network error, 429 or 5xx), so its rules cannot be checked.")
    if state == "absent":
        return result(fid, "NOT-APPLICABLE", {"robots_state": state},
                      "No robots.txt (4xx other than 429): there are no groups or rules, so every crawler may fetch "
                      "every path (RFC 9309, section 2.3.1.3).")
    return None


def _path_rules(groups):
    return [(k, v) for g in groups for k, v in g["rules"] if k in ("allow", "disallow") and v]


def robots_group_check(groups, state, lint):
    """F091: user-agent groups as RFC 9309 crawlers read them."""
    early = _robots_state_result("F091", state)
    if early:
        return early
    counts = collections.Counter(a for g in groups for a in set(g["agents"]))
    ev = {"groups": len(groups), "has_star_group": "*" in counts,
          "tokens_in_several_groups_merged": sorted(mask(a, 60) for a, c in counts.items() if c > 1)[:20],
          "groups_without_allow_or_disallow": sum(1 for g in groups if not any(k in ("allow", "disallow")
                                                                               for k, _ in g["rules"])),
          "rules_before_any_user_agent": lint["rules_before_any_user_agent"],
          "user_agent_values_not_plain_tokens": [mask(a, 60) for a in lint["user_agent_values_not_plain_tokens"][:10]],
          "empty_user_agent_values": lint["empty_user_agent_values"], "unrecognised_lines": lint["unrecognised_lines"]}
    problems = []
    if lint["rules_before_any_user_agent"]:
        problems.append("Allow or Disallow lines appear before any User-agent line; they belong to no group and "
                        "RFC 9309 crawlers ignore them.")
    if lint["user_agent_values_not_plain_tokens"] or lint["empty_user_agent_values"]:
        problems.append("A User-agent value should be a crawler's plain product token (letters, '_' and '-'), such "
                        "as 'Googlebot', not a full user-agent string or a version; some crawlers will not match it.")
    if not groups:
        return result("F091", "WARN" if problems else "INFO", ev, " ".join(problems) or
                      "robots.txt has no User-agent group, so it sets no rules for any crawler.")
    note = ("RFC 9309: a crawler obeys the group that names its product token (case-insensitive); several groups "
            "naming the same token are merged; only a crawler named nowhere follows the '*' group.")
    return result("F091", "WARN" if problems else "PASS", ev, " ".join(problems + [note]))


def robots_precedence_check(groups, state, page_path):
    """F093: wildcards, end anchors and rule precedence (longest match wins, Allow wins a tie)."""
    early = _robots_state_result("F093", state)
    if early:
        return early
    rules = _path_rules(groups)
    if not rules:
        return result("F093", "NOT-APPLICABLE", {"robots_state": state, "path_rules": 0},
                      "robots.txt has no non-empty Allow or Disallow rule, so there is no precedence to check.")
    bad_start = [v for _, v in rules if not v.startswith(("/", "*"))]
    mid_dollar = [v for _, v in rules if "$" in v[:-1]]
    decisions = []
    for agent, label in (("Googlebot", "Googlebot"), ("Bingbot", "Bingbot"), (None, "a crawler named nowhere (*)")):
        for path in dict.fromkeys([page_path or "/", "/"]):
            d = robots_decision(groups, agent, path)
            decisions.append({"crawler": label, "path": mask(path, 120), "allowed": d["allowed"],
                              "deciding_rule": f"{d['rule'][0]}: {mask(d['rule'][1], 100)}" if d["rule"] else None,
                              "tie_between_allow_and_disallow": d["tie"], "rules_from": d["rules_from"]})
    ev = {"path_rules": len(rules), "rules_with_wildcard": sum(1 for _, v in rules if "*" in v),
          "rules_with_end_anchor": sum(1 for _, v in rules if v.endswith("$")),
          "rules_not_starting_with_slash_or_star": [mask(v, 80) for v in bad_start[:10]],
          "rules_with_dollar_not_at_end": [mask(v, 80) for v in mid_dollar[:10]], "decisions": decisions}
    problems = []
    if bad_start:
        problems.append("Some path rules do not start with '/' or '*'. RFC 9309 path patterns start with '/'; "
                        "crawlers may ignore such a rule or read it differently.")
    if mid_dollar:
        problems.append("A '$' anchors a rule only as its last character; elsewhere it is not an end anchor and "
                        "crawlers may read it differently.")
    return result("F093", "WARN" if problems else "PASS", ev, " ".join(problems + [
        "The most specific (longest) matching rule wins and Allow wins a tie (RFC 9309, section 2.2.2; Google "
        "robots.txt specification). '*' matches any characters and a final '$' anchors the end of the path."]))


_CASE_PAIRS_MAX = 300


def robots_encoding_check(groups, state, paths):
    """F094: percent-encoding equivalence and case-sensitive matching, tested on real paths of the site."""
    early = _robots_state_result("F094", state)
    if early:
        return early
    all_rules = _path_rules(groups)
    budget, rules_by_group = _CASE_PAIRS_MAX, []   # at most 300 rules in all are compared (bounded time)
    for g in groups:
        rs = [(k, v) for k, v in g["rules"] if k in ("allow", "disallow") and v][:budget]
        budget -= len(rs)
        if rs:
            rules_by_group.append(rs)
        if budget <= 0:
            break
    if not all_rules:
        return result("F094", "NOT-APPLICABLE", {"robots_state": state, "path_rules": 0},
                      "robots.txt has no non-empty Allow or Disallow rule to compare with the site's paths.")
    paths = list(dict.fromkeys(p for p in paths if p))[:200]
    near, enc_equal, n_near = [], [], 0
    for rs in rules_by_group:
        for path in paths:
            cp = robots_canon(path)
            kinds_exact = {k for k, v in rs if robots_rule_matches(robots_canon(v), cp)}
            for k, v in rs:
                cv = robots_canon(v)
                exact = robots_rule_matches(cv, cp)
                if exact != robots_rule_matches(v, path) and len(enc_equal) < 5:
                    enc_equal.append({"rule": mask(v, 80), "path": mask(path, 120)})
                if not exact and k not in kinds_exact and cv.lower() != cv.upper() \
                        and robots_rule_matches(cv.lower(), cp.lower()):
                    n_near += 1
                    if len(near) < 5:
                        near.append({"rule": f"{k}: {mask(v, 80)}", "path": mask(path, 120)})
    ev = {"robots_state": state, "path_rules": len(all_rules), "rules_compared": sum(map(len, rules_by_group)),
          "paths_checked": len(paths),
          "rules_with_percent_encoding": sum(1 for _, v in all_rules if re.search(r"%[0-9A-Fa-f]{2}", v)),
          "rules_with_non_ascii_characters": sum(1 for _, v in all_rules if any(ord(c) > 126 for c in v)),
          "case_only_near_misses": n_near, "near_miss_examples": near,
          "matches_only_after_percent_normalisation": enc_equal}
    if n_near:
        return result("F094", "WARN", ev,
                      "A rule differs from a real path of the site only in letter case, so it does not apply to that "
                      "path: robots.txt matching is case-sensitive (RFC 9309, section 2.2.2; Google). Confirm which "
                      "form was meant. Paths checked: the audited page, the home page and the sitemap sample.")
    return result("F094", "PASS", ev,
                  "Paths and rules are compared after RFC 9309 percent-encoding normalisation (non-ASCII characters "
                  "encoded as UTF-8, encoded unreserved characters decoded) and case-sensitively. No rule missed a "
                  "checked path only because of letter case. Paths checked: the audited page, the home page and the "
                  "sitemap sample.")


# Each entry: factor, robots.txt tokens, special group rules, note. Tokens and behaviour are taken from each
# provider's own crawler page (sources.csv refs 194, 196, 199, 203, 30, 164, 208 and 150).
NAMED_CRAWLERS = (
    ("F363", ("PerplexityBot", "Perplexity-User"), {},
     "Perplexity: PerplexityBot surfaces sites in Perplexity search; Perplexity-User fetches pages a user asked "
     "for and, Perplexity says, generally ignores robots.txt. Perplexity publishes IP address lists for both; this "
     "tool does not check IP addresses (it sees no server logs). Record the site's intent; do not judge it."),
    ("F364", ("meta-webindexer", "meta-externalagent", "meta-externalfetcher"), {},
     "Meta: meta-webindexer helps Meta AI cite pages; meta-externalagent crawls for AI and other uses; "
     "meta-externalfetcher fetches links at a user's request and, Meta says, may bypass robots.txt. Record the "
     "site's intent; do not judge it."),
    ("F365", ("Applebot", "Applebot-Extended"), {"Applebot": {"fallback": "Googlebot"}},
     "Apple: Applebot crawls for Apple's search features; when robots.txt does not name Applebot but names "
     "Googlebot, Applebot follows the Googlebot rules (Apple). Applebot-Extended crawls nothing: it only controls "
     "whether pages Applebot crawled may be used to train Apple's models. Record the site's intent; do not judge it."),
    ("F366", ("DuckAssistBot",), {},
     "DuckDuckGo: DuckAssistBot fetches pages for DuckAssist answers. Brave Search's crawler has no robots.txt "
     "token of its own; Brave says it does not crawl what Googlebot may not crawl, so the Googlebot result is shown "
     "for it. Record the site's intent; do not judge it."),
    ("F367", ("YandexAdditional", "YandexAdditionalBot"), {"*": {"use_star": False}},
     "Yandex: a YandexAdditional or YandexAdditionalBot group keeps page content out of Yandex's AI answers (Search "
     "with Alice) without removing the page from Yandex Search. Yandex's robot list marks these tokens as not "
     "following the general '*' group, so only a group that names them is counted. Record the site's intent."),
    ("F368", ("Google-GeminiNotebook", "Google-NotebookLM", "APIs-Google"), {},
     "Google lists the Gemini notebook fetcher (Google-GeminiNotebook; formerly Google-NotebookLM) and APIs-Google "
     "as user-triggered fetchers, which generally ignore robots.txt: the result shows what the file says, not what "
     "these fetchers will do. Google-Extended (under F099) is the robots.txt control for Gemini model use."),
)


def named_crawler_checks(groups, state, page_path):
    """One INFO result per factor F363-F368: for each named token, whether the file names it, which group applies
    and whether the audited page and the home page are allowed. Unreachable robots.txt gives NOT-VERIFIABLE."""
    out = []
    named = {a for g in groups for a in g["agents"]}
    for fid, tokens, special, note in NAMED_CRAWLERS:
        if state == "unreachable":
            out.append(result(fid, "NOT-VERIFIABLE", {"robots_state": state}, "robots.txt could not be read."))
            continue
        access = {}
        for t in tokens:
            opts = dict(special.get("*", {}), **special.get(t, {}))
            here = robots_decision(groups, t, page_path or "/", **opts)
            home = robots_decision(groups, t, "/", **opts)
            access[t] = {"named_in_robots_txt": product_token(t) in named, "allowed_this_path": here["allowed"],
                         "allowed_home": home["allowed"], "rules_from": here["rules_from"]}
        ev = {"robots_state": state, "access": access}
        if fid == "F366":
            g = robots_decision(groups, "Googlebot", page_path or "/")
            ev["brave_search_crawler"] = {"own_token": None, "googlebot_allowed_this_path": g["allowed"],
                                          "googlebot_rules_from": g["rules_from"]}
        out.append(result(fid, "INFO", ev, note))
    return out


def path_and_query(url):
    s = safe_split(url) or urllib.parse.urlsplit("")
    return (s.path or "/") + ("?" + s.query if s.query else "")


def robots_incomplete(rb):
    """True if a 2xx robots.txt answer is only part of the file: cut short, broken off, or a partial (206) answer."""
    return rb.get("status") == 206 or bool(rb.get("truncated")) or bool(rb.get("problem"))


def robots_state(rb):
    """'ok' (a complete 2xx answer; an empty body means no rules), 'absent' (4xx except 429: no rules), or
    'unreachable' (429, 5xx, network error, refusal, or a 2xx answer that was not read completely: a missing rule
    could allow a page the site disallows, so treat it as disallow all). Google treats 429 like a server error."""
    if rb["error"] or rb["status"] is None:
        return "unreachable"
    if 200 <= rb["status"] < 300:
        return "unreachable" if robots_incomplete(rb) else "ok"
    if 400 <= rb["status"] < 500 and rb["status"] != 429:
        return "absent"
    return "unreachable"
