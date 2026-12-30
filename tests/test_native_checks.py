# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""25 SCRIPT-* catalogue factors checked by the scanner, the hreflang return-link
check, and the F114 parser. Each check is tested with a problem found, no problem found, not enough data
(NOT-VERIFIABLE or NOT-APPLICABLE) and an edge case. Synthetic pages and fake responses only; no network.
Crawler tokens are read from the scanner's own table."""
import csv, json, os, re, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "shared" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import seo_scan as s   # noqa: E402
import evidence_model, report_render, seo_links   # noqa: E402

O = "https://example.test"
HTML = {"content-type": "text/html; charset=utf-8"}
CHECKED_IDS = ("F091", "F093", "F094", "F363", "F364", "F365", "F366", "F367", "F368", "F022", "F030", "F031", "F409",
       "F144", "F145", "F146", "F143", "F165", "F148", "F127", "F128", "F226", "F236", "F237", "F110")
SEARCH_BOT = s.NAMED_CRAWLERS[2][2][s.NAMED_CRAWLERS[2][1][0]]["fallback"]   # the crawler F365 falls back to


def by_id(results):
    return {r["id"]: r for r in results}


def server(routes, calls=None):
    """_one_request stand-in. routes: address -> (status, headers, body) or a function(method, extra) -> tuple."""
    def one(url, method, max_bytes, extra=None):
        if calls is not None:
            calls.append((url, method, dict(extra or {})))
        v = routes.get(url, (404, {"content-type": "text/html"}, b"missing"))
        if callable(v):
            v = v(method, extra or {})
        st, hd, body = v
        return st, dict(hd), (body if method == "GET" else b""), False, None, 1, 1
    return one


def run_site(routes, path="/"):
    with mock.patch.object(s, "_one_request", server(routes)), mock.patch.object(s, "DELAY", 0):
        res, extra = s.analyse_site(O, path)
    return by_id(res), extra


def robots(text):
    return {O + "/robots.txt": (200, {"content-type": "text/plain"}, text.encode())}


def page(title, h1, own="", links=(), head="", lang_links=()):
    nav = "".join(f"<li><a href='{l}'>Go to {l}</a></li>" for l in links)
    alt = "".join(f"<link rel='alternate' hreflang='{c}' href='{u}'>" for c, u in lang_links)
    return (f"<html lang='en'><head><title>{title}</title>{alt}{head}</head><body>"
            "<header><p>Shared header text that appears on every single page of this test site</p></header>"
            f"<nav><ul>{nav}</ul></nav><main><h1>{h1}</h1><p>{own}</p></main>"
            "<footer><p>Shared footer text with the address, the opening hours and the copyright line</p></footer>"
            "</body></html>").encode()


def text(n, word):
    return " ".join(f"{word}{i}" for i in range(n))


def run_crawl(routes, start_links, extra_queue=(), limit=20, robots_text="User-agent: *\nAllow: /\n", site=None,
              start_stats=None):
    g, _ = s.parse_robots(robots_text)
    with mock.patch.object(s, "_one_request", server(routes)), mock.patch.object(s, "DELAY", 0):
        out = s.crawl(O + "/", list(start_links) + list(extra_queue), limit, g, "ok", start_links=list(start_links),
                      site=site, start_stats=start_stats)
    return out


# ---------------------------------------------------------------- catalogue and count
class Catalogue(unittest.TestCase):
    def test_checked_ids_are_script_factors_and_emitted(self):
        with open(REPO / "shared" / "references" / "parameters.csv", encoding="utf-8-sig", newline="") as f:
            rows = {r["id"]: r for r in csv.DictReader(f)}
        src = "\n".join(p.read_text(encoding="utf-8") for p in SCRIPTS.glob("seo_*.py"))
        for fid in CHECKED_IDS:
            self.assertEqual(rows[fid]["level"], "factor", fid)
            self.assertTrue(rows[fid]["check_method"].startswith("SCRIPT-"), fid)
            self.assertIn(f'"{fid}"', src, fid)

    def test_all_120_script_factors(self):   # together with tests/test_native_checks_more.py and test_scanner_depth.py
        with open(REPO / "shared" / "references" / "parameters.csv", encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
        script = {r["id"] for r in rows if r["level"] == "factor" and r["check_method"].startswith("SCRIPT")}
        src = "\n".join(p.read_text(encoding="utf-8") for p in SCRIPTS.glob("seo_*.py"))
        self.assertEqual((len(script), len(set(re.findall(r'"(F\d{3})"', src)) & script)), (120, 120))

    def test_modules_stay_under_1000_lines(self):
        for p in SCRIPTS.glob("seo_*.py"):
            self.assertLess(len(p.read_text(encoding="utf-8").splitlines()), 1000, p.name)


# ---------------------------------------------------------------- 1. robots.txt matching (F091, F093, F094)
class RobotsMatching(unittest.TestCase):
    def test_percent_encoding_normalisation(self):
        c = s.robots_canon
        self.assertEqual(c("/café"), "/caf%C3%A9")
        self.assertEqual(c("/caf%c3%a9"), "/caf%C3%A9")
        self.assertEqual(c("/%7euser/%62az"), "/~user/baz")
        self.assertEqual(c("/a%2fb"), "/a%2Fb")             # an encoded '/' keeps its meaning
        self.assertEqual(c("/sale%"), "/sale%")               # a lone '%' stays as written
        g, _ = s.parse_robots("User-agent: *\nDisallow: /caf%C3%A9\n")
        self.assertFalse(s.robots_allows(g, "x", "/café/menu"))
        self.assertTrue(s.robots_allows(g, "x", "/Café/menu"))   # case-sensitive

    def test_longest_match_allow_wins_tie_and_wildcards(self):
        g, _ = s.parse_robots("User-agent: *\nDisallow: /shop\nAllow: /shop/item\nDisallow: /*.pdf$\n"
                              "Allow: /page\nDisallow: /page\n")
        d = s.robots_decision(g, None, "/shop/item/1")
        self.assertEqual((d["allowed"], d["rule"]), (True, ("allow", "/shop/item")))
        self.assertFalse(s.robots_allows(g, "x", "/shop/other"))
        self.assertFalse(s.robots_allows(g, "x", "/docs/a.pdf"))
        self.assertTrue(s.robots_allows(g, "x", "/docs/a.pdf?x=1"))
        tie = s.robots_decision(g, None, "/page")
        self.assertEqual((tie["allowed"], tie["tie"]), (True, True))

    def test_group_choice(self):
        g, _ = s.parse_robots("User-agent: *\nDisallow: /\n\nUser-agent: OneBot\nAllow: /\n\nUser-agent: onebot\n"
                              "Disallow: /x\n")
        self.assertTrue(s.robots_allows(g, "OneBot", "/a"))           # own groups merged, '*' ignored
        self.assertFalse(s.robots_allows(g, "ONEBOT", "/x"))
        self.assertFalse(s.robots_allows(g, "OtherBot", "/a"))
        self.assertEqual(s.robots_decision(g, "Other", "/a", use_star=False)["rules_from"], "no group (no rules apply)")
        self.assertEqual(s.robots_decision(g, "Other", "/a", fallback="OneBot")["rules_from"], "the OneBot group")

    def test_F091_groups(self):
        ok, _ = run_site(robots("User-agent: *\nDisallow: /tmp/\n\nUser-agent: OneBot\nAllow: /\n"))
        self.assertEqual(ok["F091"]["status"], "PASS")
        self.assertTrue(ok["F091"]["evidence"]["has_star_group"])
        bad, _ = run_site(robots("Disallow: /early/\nUser-agent: OneBot/2.1\nDisallow: /x\n"))
        self.assertEqual(bad["F091"]["status"], "WARN")
        self.assertEqual(bad["F091"]["evidence"]["rules_before_any_user_agent"], 1)
        self.assertEqual(len(bad["F091"]["evidence"]["user_agent_values_not_plain_tokens"]), 1)
        down, _ = run_site({O + "/robots.txt": (503, {}, b"")})
        self.assertEqual(down["F091"]["status"], "NOT-VERIFIABLE")
        none, _ = run_site({})
        self.assertEqual(none["F091"]["status"], "NOT-APPLICABLE")

    def test_F093_precedence(self):
        ok, _ = run_site(robots("User-agent: *\nDisallow: /private/\nAllow: /private/open$\n"), path="/private/open")
        self.assertEqual(ok["F093"]["status"], "PASS")
        star = [d for d in ok["F093"]["evidence"]["decisions"] if "(*)" in d["crawler"] and d["path"] == "/private/open"][0]
        self.assertEqual((star["allowed"], star["deciding_rule"]), (True, "allow: /private/open$"))
        bad, _ = run_site(robots("User-agent: *\nDisallow: private\nDisallow: /a$b\n"))
        self.assertEqual(bad["F093"]["status"], "WARN")
        empty, _ = run_site(robots("User-agent: *\nDisallow:\n"))
        self.assertEqual(empty["F093"]["status"], "NOT-APPLICABLE")
        down, _ = run_site({O + "/robots.txt": (500, {}, b"")})
        self.assertEqual(down["F093"]["status"], "NOT-VERIFIABLE")

    def test_F094_case_and_encoding(self):
        sm = (b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>' + O.encode()
              + b'/private/report</loc></url><url><loc>' + O.encode() + b'/caf%c3%a9</loc></url></urlset>')
        routes = dict(robots("User-agent: *\nDisallow: /Private/\nDisallow: /café\n"))
        routes[O + "/sitemap.xml"] = (200, {"content-type": "application/xml"}, sm)
        r, _ = run_site(routes)
        self.assertEqual(r["F094"]["status"], "WARN")
        self.assertEqual(r["F094"]["evidence"]["case_only_near_misses"], 1)
        self.assertEqual(len(r["F094"]["evidence"]["matches_only_after_percent_normalisation"]), 1)
        routes[O + "/robots.txt"] = (200, {}, "User-agent: *\nDisallow: /private/\nDisallow: /Private/\n".encode())
        r, _ = run_site(routes)
        self.assertEqual(r["F094"]["status"], "PASS")   # the lower-case rule covers it: no near miss
        down, _ = run_site({O + "/robots.txt": (429, {}, b"")})
        self.assertEqual(down["F094"]["status"], "NOT-VERIFIABLE")

    def test_disallow_rules_block_the_page(self):
        r, _ = run_site(robots("User-agent: *\nDisallow: /\n"))
        self.assertEqual(r["F092"]["status"], "FAIL")
        r, _ = run_site(robots("User-agent: *\nDisallow: /*?\n"), path="/p?x=1")
        self.assertEqual(r["F092"]["status"], "FAIL")
        self.assertTrue(s.robots_rule_matches("/fish*", "/fish.html"))
        self.assertFalse(s.robots_rule_matches("/*.php$", "/filename.php?parameters"))

    def test_hostile_robots_file_stays_fast(self):
        import time
        text = "".join(f"User-agent: Bot{i}\n" + "".join(f"Disallow: /*a*b*{j}\n" for j in range(50)) for i in range(400))
        g, _ = s.parse_robots(text)
        paths = ["/" + "a" * 300 + str(i) for i in range(200)]
        t0 = time.monotonic()
        r = s.robots_encoding_check(g, "ok", paths)
        s.robots_precedence_check(g, "ok", paths[0])
        s.robots_group_check(g, "ok", s.robots_lint(text))
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual((r["evidence"]["path_rules"], r["evidence"]["rules_compared"]), (20000, 300))


# ---------------------------------------------------------------- 2. named crawlers (F363-F368)
class NamedCrawlers(unittest.TestCase):
    def test_one_result_each_with_own_group(self):
        first = s.NAMED_CRAWLERS[0][1][0]
        r, _ = run_site(robots(f"User-agent: *\nAllow: /\n\nUser-agent: {first}\nDisallow: /\n"))
        for fid, tokens, _sp, _n in s.NAMED_CRAWLERS:
            self.assertEqual(r[fid]["status"], "INFO", fid)
            self.assertEqual(set(r[fid]["evidence"]["access"]), set(tokens), fid)
        a = r["F363"]["evidence"]["access"][first]
        self.assertEqual((a["named_in_robots_txt"], a["allowed_this_path"], a["rules_from"]), (True, False, "its own group"))

    def test_documented_fallback_and_no_star_group(self):
        apple = s.NAMED_CRAWLERS[2][1][0]
        r, _ = run_site(robots(f"User-agent: *\nAllow: /\n\nUser-agent: {SEARCH_BOT}\nDisallow: /\n"))
        a = r["F365"]["evidence"]["access"][apple]
        self.assertEqual((a["allowed_home"], a["rules_from"]), (False, f"the {SEARCH_BOT} group"))
        self.assertFalse(r["F366"]["evidence"]["brave_search_crawler"]["googlebot_allowed_this_path"])
        r, _ = run_site(robots("User-agent: *\nDisallow: /\n"))
        for t, a in r["F367"]["evidence"]["access"].items():
            self.assertEqual((a["allowed_home"], a["rules_from"]), (True, "no group (no rules apply)"), t)

    def test_unreachable_and_absent(self):
        r, _ = run_site({O + "/robots.txt": (503, {}, b"")})
        self.assertTrue(all(r[f]["status"] == "NOT-VERIFIABLE" for f in ("F363", "F364", "F365", "F366", "F367", "F368")))
        r, _ = run_site({})
        self.assertEqual(r["F368"]["status"], "INFO")
        self.assertTrue(all(a["allowed_home"] for a in r["F368"]["evidence"]["access"].values()))


# ---------------------------------------------------------------- 3. hreflang return links (F299)
class HreflangReturnLinks(unittest.TestCase):
    def base(self, url, langs):
        html = page("Home", "Home", text(40, "w"), lang_links=langs).decode()
        res, stats = s.analyse_html(html, url, HTML)
        return res, stats

    def test_return_link_present_and_missing(self):
        langs = [("en", O + "/"), ("fr", O + "/fr/")]
        res, stats = self.base(O + "/", langs)
        good = {O + "/fr/": (200, HTML, page("Accueil", "Accueil", text(40, "f"), lang_links=langs))}
        merged = by_id(s.merge_crawl_results(res, run_crawl(good, [], start_stats=stats)))
        self.assertEqual(merged["F299"]["status"], "PASS")
        self.assertTrue(merged["F299"]["evidence"]["return_links_checked"])
        self.assertEqual(merged["F299"]["evidence"]["missing_return_links"], 0)
        bad = {O + "/fr/": (200, HTML, page("Accueil", "Accueil", text(40, "f"), lang_links=[("fr", O + "/fr/")]))}
        merged = by_id(s.merge_crawl_results(res, run_crawl(bad, [], start_stats=stats)))
        self.assertEqual(merged["F299"]["status"], "WARN")
        self.assertEqual(merged["F299"]["evidence"]["missing_return_links"], 1)

    def test_not_fetched_alternate_leaves_the_page_result(self):
        res, stats = self.base(O + "/", [("en", O + "/"), ("de", "https://other.test/de/")])
        merged = by_id(s.merge_crawl_results(res, run_crawl({}, [], start_stats=stats)))
        self.assertFalse(merged["F299"]["evidence"]["return_links_checked"])
        self.assertEqual(merged["F299"]["status"], "INFO")
        self.assertEqual(sum(1 for r in s.merge_crawl_results(res, []) if r["id"] == "F299"), 1)


# ---------------------------------------------------------------- 4. depth, orphans, sitemap coverage
def linked_site(extra_pages=None):
    r = {O + "/a": (200, HTML, page("A", "A", text(60, "a"), links=["/b", "/c"])),
         O + "/b": (200, HTML, page("B", "B", text(60, "b"), links=["/a"])),
         O + "/c": (200, HTML, page("C", "C", text(60, "c"), links=["/a"])),
         O + "/orphan": (200, HTML, page("Orphan", "Orphan", text(60, "o")))}
    r.update(extra_pages or {})
    return r


class DepthOrphansCoverage(unittest.TestCase):
    def test_orphan_and_missing_from_sitemap(self):
        site = {"sitemap_locs": [O + "/", O + "/a", O + "/b", O + "/orphan"], "sitemap_complete": True}
        out = by_id(run_crawl(linked_site(), [O + "/a", O + "/b"], [O + "/orphan"], site=site))
        self.assertEqual(out["F030"]["status"], "WARN")
        self.assertEqual(out["F030"]["evidence"]["orphan_candidates"], 1)
        self.assertEqual(out["F031"]["status"], "WARN")
        self.assertEqual(out["F409"]["status"], "WARN")              # /c is linked but not in the sitemap
        self.assertEqual(out["F409"]["evidence"]["missing_from_sitemap"], 1)
        self.assertEqual(out["F029"]["status"], "INFO")              # /orphan has no link path
        self.assertEqual(out["F022"]["status"], "INFO")

    def test_all_linked_and_listed(self):
        site = {"sitemap_locs": [O + "/", O + "/a", O + "/b", O + "/c"], "sitemap_complete": True}
        out = by_id(run_crawl(linked_site(), [O + "/a", O + "/b"], site=site))
        for fid in ("F029", "F030", "F031", "F409"):
            self.assertEqual(out[fid]["status"], "PASS", fid)
        self.assertEqual(out["F029"]["evidence"]["click_depth_of_sampled_pages"], {"1": 2, "2": 1})

    def test_deep_chain(self):
        chain = {O + f"/p{i}": (200, HTML, page(f"P{i}", f"P{i}", text(60, f"p{i}x"), links=[f"/p{i + 1}"]))
                 for i in range(1, 7)}
        out = by_id(run_crawl(chain, [O + "/p1"]))
        self.assertEqual(out["F029"]["status"], "WARN")
        self.assertEqual(out["F029"]["evidence"]["deeper_than_3_clicks"], 3)

    def test_no_sitemap_or_no_pages(self):
        out = by_id(run_crawl(linked_site(), [O + "/a"]))
        for fid in ("F030", "F031", "F409"):
            self.assertEqual(out[fid]["status"], "NOT-VERIFIABLE", fid)
        out = by_id(run_crawl({}, [O + "/missing"]))
        self.assertEqual((out["F029"]["status"], out["F022"]["status"]), ("NOT-VERIFIABLE", "NOT-VERIFIABLE"))

    def test_partial_sample_is_not_a_verdict(self):
        site = {"sitemap_locs": [O + "/a", O + "/x1", O + "/x2"], "sitemap_complete": True}
        out = by_id(run_crawl(linked_site(), [O + "/a"], limit=1, site=site))
        self.assertEqual(out["F030"]["status"], "INFO")             # links on unfetched pages are unknown
        self.assertFalse(out["F030"]["evidence"]["link_graph_complete"])

    def test_crawl_keeps_limit_and_scope(self):
        calls = []
        g, _ = s.parse_robots("User-agent: *\nDisallow: /c\n")
        with mock.patch.object(s, "_one_request", server(linked_site(), calls)), mock.patch.object(s, "DELAY", 0):
            out = s.crawl(O + "/", [O + "/a", "https://other.test/x"], 2, g, "ok")
        fetched = [u for u, _m, _e in calls]
        self.assertEqual(fetched, [O + "/a", O + "/b"])            # /c disallowed, other host never contacted
        self.assertEqual([r["id"] for r in out][:2], ["F032", "F029"])
        self.assertEqual(out[-1]["id"], "F162")


# ---------------------------------------------------------------- 5. status meanings (F144, F145, F146)
def resp(status, headers=None, body=b"", url=O + "/p"):
    return {"status": status, "headers": headers or {}, "final_url": url, "chain": [], "body": body, "ttfb_ms": 5,
            "truncated": False}


class StatusMeanings(unittest.TestCase):
    def test_F144(self):
        f = lambda st, h=None: by_id(s.analyse_http(resp(st, h)))["F144"]
        self.assertEqual(f(401)["status"], "WARN")
        self.assertEqual(f(401, {"www-authenticate": 'Basic realm="x"'})["status"], "INFO")
        self.assertEqual(f(403)["status"], "INFO")
        self.assertEqual(f(200)["status"], "NOT-APPLICABLE")

    def test_F146(self):
        f = lambda st, body=b"": by_id(s.analyse_http(resp(st, HTML, body)))["F146"]
        self.assertEqual(f(503)["status"], "WARN")
        self.assertEqual(f(429)["status"], "WARN")
        self.assertEqual(f(500)["status"], "FAIL")
        self.assertEqual(f(200, b"<html><title>502 Bad Gateway</title></html>")["status"], "WARN")
        self.assertEqual(f(200, b"<html><title>Gateway shoes and boots</title></html>")["status"], "INFO")

    def test_F145_with_the_missing_page_probe(self):
        def probe(answer):
            with mock.patch.object(s, "fetch", lambda *a, **k: dict(answer, chain=answer.get("chain", []))):
                return by_id(s.soft_404_checks(O))
        self.assertEqual(probe({"status": 404, "error": None})["F145"]["status"], "PASS")
        self.assertEqual(probe({"status": 410, "error": None})["F145"]["status"], "PASS")
        r = probe({"status": 200, "error": None, "chain": [{"status": 302}]})
        self.assertEqual((r["F145"]["status"], r["F147"]["status"]), ("FAIL", "FAIL"))
        self.assertEqual(probe({"status": 400, "error": None})["F145"]["status"], "WARN")
        self.assertEqual(probe({"status": 403, "error": None})["F145"]["status"], "NOT-VERIFIABLE")
        self.assertEqual(probe({"status": None, "error": "timeout"})["F145"]["status"], "NOT-VERIFIABLE")


# ---------------------------------------------------------------- 6. conditional requests (F143, F165)
ETAG = '"v1"'


def cond_server(mode, body=b"<html>same</html>"):
    def answer(method, extra):
        base = {"content-type": "text/html", "etag": ETAG, "cache-control": "max-age=60"}
        inm = extra.get("If-None-Match")
        if mode == "correct" and inm == ETAG:
            return 304, {"etag": ETAG, "cache-control": "max-age=60"}, b""
        if mode == "always304" and extra:
            return 304, {"etag": ETAG, "cache-control": "max-age=60"}, b""
        if mode == "bare304" and inm == ETAG:
            return 304, {}, b""
        return 200, base, body
    return {O + "/p": answer}


class ConditionalRequests(unittest.TestCase):
    def run_checks(self, mode, headers=None, calls=None):
        r = resp(200, headers or {"content-type": "text/html", "etag": ETAG, "cache-control": "max-age=60"},
                 b"<html>same</html>")
        with mock.patch.object(s, "_one_request", server(cond_server(mode), calls)), mock.patch.object(s, "DELAY", 0):
            return by_id(s.conditional_checks(r))

    def test_correct_304(self):
        calls = []
        r = self.run_checks("correct", calls=calls)
        self.assertEqual((r["F143"]["status"], r["F165"]["status"]), ("PASS", "PASS"))
        self.assertEqual([c[2] for c in calls][0], {"If-None-Match": ETAG})
        self.assertNotEqual(calls[1][2]["If-None-Match"], ETAG)

    def test_validators_ignored_or_wrong_304(self):
        r = self.run_checks("ignore")
        self.assertEqual((r["F143"]["status"], r["F165"]["status"]), ("WARN", "PASS"))
        self.assertEqual(self.run_checks("always304")["F165"]["status"], "FAIL")
        r = self.run_checks("bare304")
        self.assertEqual(r["F165"]["status"], "WARN")
        self.assertEqual(set(r["F165"]["evidence"]["headers_missing_from_304"]), {"etag", "cache-control"})

    def test_no_validators_or_no_200(self):
        r = self.run_checks("ignore", headers={"content-type": "text/html"})
        self.assertEqual((r["F143"]["status"], r["F165"]["status"]), ("INFO", "NOT-APPLICABLE"))
        r = by_id(s.conditional_checks(resp(404)))
        self.assertEqual((r["F143"]["status"], r["F165"]["status"]), ("NOT-APPLICABLE", "NOT-APPLICABLE"))

    def test_fetch_never_sends_other_headers(self):
        calls = []
        with mock.patch.object(s, "_one_request", server({}, calls)), mock.patch.object(s, "DELAY", 0):
            for bad in ({"Cookie": "a=b"}, {"Authorization": "x"}, {"If-None-Match": 'a"\r\nX-Evil: 1'},
                        {"If-None-Match": "x" * 300}):
                r = s.fetch(O + "/p", headers=bad)
                self.assertTrue(r["refused"], bad)
        self.assertEqual(calls, [])

    def test_conditional_request_never_follows_a_redirect(self):
        calls = []
        routes = {O + "/p": (301, {"location": O + "/q"}, b"")}
        with mock.patch.object(s, "_one_request", server(routes, calls)), mock.patch.object(s, "DELAY", 0):
            r = s.fetch(O + "/p", headers={"If-None-Match": ETAG})
        self.assertEqual((r["status"], len(calls)), (301, 1))


# ---------------------------------------------------------------- 7. GET and HEAD (F148)
class GetAndHead(unittest.TestCase):
    def check(self, head):
        routes = {O + "/p": lambda m, e: head if m == "HEAD" else (200, HTML, b"x")}
        with mock.patch.object(s, "_one_request", server(routes)), mock.patch.object(s, "DELAY", 0):
            return s.get_head_check(resp(200, HTML, b"x"))

    def test_same_differs_refused(self):
        self.assertEqual(self.check((200, HTML, b""))["status"], "PASS")
        self.assertEqual(self.check((405, HTML, b""))["status"], "WARN")
        r = self.check((200, dict(HTML, **{"x-robots-tag": "noindex"}), b""))
        self.assertEqual((r["status"], r["evidence"]["headers_that_differ"]), ("WARN", ["x-robots-tag"]))
        self.assertEqual(self.check((404, HTML, b""))["status"], "WARN")

    def test_no_answer(self):
        with mock.patch.object(s, "fetch", lambda *a, **k: {"status": None, "error": "timeout", "headers": {}}):
            self.assertEqual(s.get_head_check(resp(200, HTML))["status"], "NOT-VERIFIABLE")


# ---------------------------------------------------------------- 8. tracking and filter parameters (F127, F128)
class Parameters(unittest.TestCase):
    def test_F127(self):
        bad = {O + "/a": (200, HTML, page("A", "A", text(50, "a"), links=["/b?utm_source=news", "/index.html"]))}
        out = by_id(run_crawl(bad, [O + "/a"]))
        self.assertEqual(out["F127"]["status"], "WARN")
        self.assertEqual((out["F127"]["evidence"]["with_tracking_parameters"],
                          out["F127"]["evidence"]["to_index_file_names"]), (1, 1))
        good = {O + "/a": (200, HTML, page("A", "A", text(50, "a"), links=["/b", "/c?page=2"]))}
        self.assertEqual(by_id(run_crawl(good, [O + "/a"]))["F127"]["status"], "PASS")
        self.assertEqual(by_id(run_crawl({}, []))["F127"]["status"], "NOT-VERIFIABLE")

    def test_F128(self):
        routes = {O + "/list": (200, HTML, page("List", "List", text(50, "l"), links=["/list?sort=price"])),
                  O + "/list?sort=price": (200, HTML, page("List sorted", "List", text(50, "m")))}
        self.assertEqual(by_id(run_crawl(routes, [O + "/list"]))["F128"]["status"], "WARN")
        routes[O + "/list?sort=price"] = (200, HTML, page("List sorted", "List", text(50, "m"),
                                                          head=f"<link rel='canonical' href='{O}/list'>"))
        self.assertEqual(by_id(run_crawl(routes, [O + "/list"]))["F128"]["status"], "PASS")
        blocked = by_id(run_crawl(routes, [O + "/list"], robots_text="User-agent: *\nDisallow: /*?sort=\n"))["F128"]
        self.assertEqual((blocked["status"], blocked["evidence"]["blocked_by_robots_txt"]), ("PASS", 1))
        self.assertEqual(by_id(run_crawl(routes, [O + "/list"], limit=1))["F128"]["status"], "INFO")
        plain = {O + "/a": (200, HTML, page("A", "A", text(50, "a"), links=["/b"]))}
        self.assertEqual(by_id(run_crawl(plain, [O + "/a"]))["F128"]["status"], "NOT-APPLICABLE")


# ---------------------------------------------------------------- 9. duplicate and boilerplate content (F226, F236, F237)
class Content(unittest.TestCase):
    def test_unique_pages_pass(self):
        out = by_id(run_crawl(linked_site(), [O + "/a", O + "/b", O + "/c"]))
        for fid in ("F226", "F236"):
            self.assertEqual(out[fid]["status"], "PASS", fid)
        self.assertEqual(out["F237"]["status"], "NOT-APPLICABLE")

    def test_duplicates_and_thin_pages(self):
        routes = linked_site({O + "/c": (200, HTML, page("A", "A", text(60, "a"), links=["/b", "/c"])),
                              O + "/d": (200, HTML, page("D", "D", "Tiny"))})
        out = by_id(run_crawl(routes, [O + "/a", O + "/b", O + "/c", O + "/d"]))
        self.assertEqual(out["F226"]["status"], "WARN")
        self.assertEqual(out["F226"]["evidence"]["duplicate_title_groups"], 1)
        self.assertEqual(out["F226"]["evidence"]["near_identical_text_pairs"], 1)
        self.assertEqual(out["F236"]["status"], "WARN")
        self.assertNotIn("Tiny", json.dumps(out))   # page text is never stored, only hashes and lengths

    def test_empty_filter_page(self):
        routes = linked_site({O + "/shop?color=green": (200, HTML, page("Shop green", "Shop", ""))})
        out = by_id(run_crawl(routes, [O + "/a", O + "/b", O + "/c", O + "/shop?color=green"]))
        self.assertEqual(out["F237"]["status"], "WARN")
        routes[O + "/shop?color=green"] = (200, HTML, page("Shop green", "Shop", "", head="<meta name='robots' content='noindex'>"))
        out = by_id(run_crawl(routes, [O + "/a", O + "/b", O + "/c", O + "/shop?color=green"]))
        self.assertEqual(out["F237"]["status"], "PASS")

    def test_too_few_pages(self):
        out = by_id(run_crawl(linked_site(), [O + "/a"], limit=1))
        for fid in ("F226", "F236", "F237"):
            self.assertEqual(out[fid]["status"], "NOT-VERIFIABLE", fid)

    def test_F032_competing_pages_warn(self):
        routes = linked_site({O + "/c": (200, HTML, page("A", "Other", text(60, "z")))})
        out = by_id(run_crawl(routes, [O + "/a", O + "/c"]))
        self.assertEqual(out["F032"]["status"], "WARN")


# ---------------------------------------------------------------- 10. sitemap lastmod (F110)
def sitemap(entries):
    urls = "".join(f"<url><loc>{O}{p}</loc>" + (f"<lastmod>{d}</lastmod>" if d else "") + "</url>" for p, d in entries)
    return (200, {"content-type": "application/xml"},
            f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'.encode())


class Lastmod(unittest.TestCase):
    def f110(self, entries):
        r, extra = run_site({O + "/sitemap.xml": sitemap(entries)})
        return r["F110"], extra

    def test_values(self):
        same = [(f"/p{i}", "2026-11-30T10:00:00+00:00") for i in range(6)]
        self.assertEqual(self.f110(same)[0]["status"], "WARN")
        varied = [(f"/p{i}", f"2026-11-{10 + i:02d}") for i in range(6)]
        r, extra = self.f110(varied)
        self.assertEqual(r["status"], "PASS")
        self.assertEqual(extra["sitemap_lastmod"][0], (O + "/p0", "2026-11-10"))
        self.assertEqual(self.f110([("/a", "30/11/2026"), ("/b", "2026-02-30")])[0]["evidence"]["invalid_w3c_datetime"], 2)
        self.assertEqual(self.f110([("/a", "2999-01-01")])[0]["status"], "WARN")
        self.assertEqual(self.f110([("/a", None)])[0]["status"], "NOT-APPLICABLE")
        self.assertEqual(s.lastmod_date("2026-12-11T10:00:00.5+01:00"), (2026, 12, 11))
        self.assertIsNone(s.lastmod_date("2026-12-11 10:00"))

    def test_compared_with_page_dates(self):
        art = ("<script type='application/ld+json'>{\"@type\":\"Article\",\"headline\":\"h\","
               "\"dateModified\":\"2026-12-01\"}</script>")
        routes = {O + "/a": (200, HTML, page("A", "A", text(50, "a"), head=art))}
        site = {"sitemap_locs": [O + "/a"], "sitemap_complete": True, "sitemap_lastmod": [(O + "/a", "2026-11-01")]}
        crawl_out = run_crawl(routes, [O + "/a"], site=site)
        base = [s.result("F110", "PASS", {"page_dates_compared": False}, "base")]
        merged = by_id(s.merge_crawl_results(base, crawl_out))
        self.assertEqual(merged["F110"]["status"], "WARN")
        self.assertEqual(merged["F110"]["evidence"]["sitemap_lastmod_older_than_page"], 1)
        site["sitemap_lastmod"] = [(O + "/a", "2026-12-05")]
        merged = by_id(s.merge_crawl_results(base, run_crawl(routes, [O + "/a"], site=site)))
        self.assertEqual(merged["F110"]["status"], "PASS")
        self.assertNotIn("F110", by_id(s.merge_crawl_results([], run_crawl(routes, [O + "/a"], site=site))))


# ---------------------------------------------------------------- 11. F114: unparseable HTML
class UnparseableHtml(unittest.TestCase):
    def test_not_verifiable_instead_of_error(self):
        with mock.patch.object(s, "_parse_page", side_effect=AssertionError("parse error")):
            res, stats = s.analyse_html("<html><![x</html>", O + "/", HTML)
        self.assertEqual([(r["id"], r["status"]) for r in res], [("F114", "NOT-VERIFIABLE")])
        self.assertFalse(res[0]["evidence"]["page_checks_run"])
        self.assertEqual(stats, {})
        self.assertNotIn("ERROR", {r["status"] for r in res})

    def test_coverage_check_accepts_it(self):
        with mock.patch.object(s, "_parse_page", side_effect=AssertionError("parse error")):
            res, _ = s.analyse_html("<html><![x</html>", O + "/", HTML)
        error_result = [{"id": "F114", "status": "ERROR", "evidence": {}}]
        for results, expect_errors in ((res, 0), (error_result, 1)):
            with tempfile.TemporaryDirectory() as d:
                scan = Path(d) / "scan.json"
                scan.write_text(json.dumps({"results": results}), encoding="utf-8")
                out = Path(d) / "cov.json"
                p = subprocess.run([sys.executable, "-I", str(SCRIPTS / "coverage_check.py"), "verify", "--scan",
                                    str(scan), "--out", str(out)], capture_output=True, text=True, timeout=120)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                rep = json.loads(out.read_text(encoding="utf-8"))
                self.assertEqual(rep["quality_problems"], [])
                self.assertEqual(len(rep["scanner_errors"]), expect_errors)
                self.assertIn("F114", [x["id"] for x in rep["blind_spots_not_verifiable"] + rep["blind_spots_unassessed"]])

    def test_invalid_status_is_a_quality_problem(self):
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "scan.json"
            scan.write_text(json.dumps({"results": [{"id": "F038", "status": "MAYBE"}]}), encoding="utf-8")
            p = subprocess.run([sys.executable, "-I", str(SCRIPTS / "coverage_check.py"), "verify", "--scan", str(scan)],
                               capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 2)


# ---------------------------------------------------------------- whole scan: these results appear once each
class WholeScan(unittest.TestCase):
    def test_main_with_crawl(self):
        start = page("Home", "Home", text(50, "h"), links=["/a", "/b", "/c"]).replace(
            b"</head>", b"<link rel='alternate' hreflang='en' href='" + O.encode() + b"/'></head>")
        routes = dict(linked_site(), **robots("User-agent: *\nAllow: /\n"))
        routes[O + "/"] = (200, dict(HTML, etag='"e1"'), start)
        routes[O + "/sitemap.xml"] = sitemap([("/", "2026-11-01"), ("/a", "2026-11-02"), ("/b", "2026-11-03"),
                                              ("/c", "2026-11-04")])
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(s, "_one_request", server(routes)), mock.patch.object(s, "DELAY", 0), \
                mock.patch.object(sys, "argv", ["seo_scan.py", "--permission-confirmed", "--url", O + "/", "--crawl", "10",
                                                "--out", os.path.join(d, "o.json")]):
            s.main()
            rep = json.loads(Path(d, "o.json").read_text(encoding="utf-8"))
        ids = [r["id"] for r in rep["results"]]
        for fid in CHECKED_IDS + ("F299",):
            self.assertEqual(ids.count(fid), 1, fid)
        self.assertNotIn("ERROR", {r["status"] for r in rep["results"]})


class PriorityUrlsAndStartBlocks(unittest.TestCase):
    def test_start_page_text_blocks_included_in_boilerplate(self):
        shared = "".join(f"<p>Boilerplate line number {i} appears on every page.</p>" for i in range(6))
        home_html = (f"<html><head><title>Home</title></head><body><h1>Home</h1>{shared}"
                     "<p>Unique intro.</p></body></html>")
        p1 = page("One", "One", text(60, "one")).replace(b"</body>", shared.encode() + b"</body>")
        p2 = page("Two", "Two", text(60, "two")).replace(b"</body>", shared.encode() + b"</body>")
        routes = {O + "/p1": (200, HTML, p1), O + "/p2": (200, HTML, p2)}
        start_stats = {"title": "Home", "h1": "Home", "noindex": False, "canonical_elsewhere": False,
                       "text_blocks": s.text_blocks(home_html)}
        out = by_id(run_crawl(routes, [O + "/p1", O + "/p2"], limit=2, start_stats=start_stats))
        self.assertEqual(out["F236"]["evidence"]["pages_compared"], 3)
        self.assertEqual(out["F236"]["status"], "WARN")

    def test_priority_urls_fetched_first_and_off_origin_skipped(self):
        calls = []
        routes = {O + "/sign-up": (200, HTML, page("Sign up", "Sign up", text(40, "su"))),
                  O + "/checkout": (200, HTML, page("Checkout", "Checkout", text(40, "co"))),
                  O + "/about": (200, HTML, page("About", "About", text(40, "ab")))}
        g, _ = s.parse_robots("User-agent: *\nAllow: /\n")
        with mock.patch.object(s, "_one_request", server(routes, calls)), mock.patch.object(s, "DELAY", 0):
            s.crawl(O + "/", [O + "/about"], 2, g, "ok",
                    priority_urls=[O + "/sign-up", O + "/checkout", "https://other.test/secret"])
        fetched = [u for u, _m, _e in calls]
        self.assertEqual(fetched, [O + "/sign-up", O + "/checkout"])
        self.assertFalse([u for u in fetched if "other.test" in u])

# ---------------------------------------------------------------- whole runs, from the scan to the report
SMAP = "http://www.sitemaps.org/schemas/sitemap/0.9"


def smap(urls, index=False):
    outer, inner = ("sitemapindex", "sitemap") if index else ("urlset", "url")
    body = "".join(f"<{inner}><loc>{u}</loc></{inner}>" for u in urls)
    return 200, {"content-type": "application/xml"}, f'<{outer} xmlns="{SMAP}">{body}</{outer}>'.encode()


def small_site(**over):
    """Three linked pages, a robots.txt that names the sitemap, and the sitemap itself."""
    links = ["/a", "/b"]
    r = dict(robots("User-agent: *\nAllow: /\nSitemap: " + O + "/sitemap.xml\n"),
             **{O + "/": (200, HTML, page("Home", "Home", text(60, "h"), links)),
                O + "/a": (200, HTML, page("Alpha", "Alpha", text(60, "a"), links)),
                O + "/b": (200, HTML, page("Beta", "Beta", text(60, "b"), links)),
                O + "/sitemap.xml": smap([O + "/", O + "/a", O + "/b"])})
    r.update({O + k: v for k, v in over.items()})
    return r


def scan_site(routes, *args, calls=None):
    with tempfile.TemporaryDirectory() as d, \
            mock.patch.object(s, "_one_request", server(routes, calls)), mock.patch.object(s, "DELAY", 0), \
            mock.patch.object(sys, "argv", ["seo_scan.py", "--permission-confirmed", "--url", O + "/", "--out", os.path.join(d, "o.json")] + list(args)):
        try:
            s.main()
        finally:
            s.STOPPED.clear()         # the stop state belongs to one run
        return json.loads(Path(d, "o.json").read_text(encoding="utf-8"))


def reports(rep, findings=None):
    """The rendered text of the short and the full report, in Markdown and HTML."""
    model = evidence_model.build_model(scan=rep, findings=findings)
    out = []
    for detail in report_render.DETAILS:
        out += [report_render.render_markdown(model, detail), report_render.render_html(model, detail)]
    return model, [t.decode("utf-8") if isinstance(t, bytes) else t for t in out]


class HiddenPagesFirst(unittest.TestCase):
    def test_noindex_is_critical_and_the_first_job(self):
        bare = b"<html><head><meta name='robots' content='noindex'></head><body><p>x</p></body></html>"
        model, texts = reports(scan_site(small_site(**{"/": (200, HTML, bare)})))
        f116 = next(f for f in model["findings"] if f["factor_id"] == "F116")
        self.assertEqual((f116["status"], f116["severity"]), ("WARN", "critical"))
        self.assertTrue([f for f in model["findings"] if f["status"] == "FAIL" and f["severity"] == "high"])
        self.assertEqual(model["actions"][0]["factor_ids"], ["F116"])
        self.assertEqual(model["actions"][0]["bucket"], "fix-first")
        self.assertIn("hiding it intentional", report_render.reader(model)["jobs"][0]["why"])
        for t in texts:
            self.assertIn("hiding it intentional", t)


class RefusedStartPage(unittest.TestCase):
    def test_the_report_says_blocked_and_lists_no_fault(self):
        for status in (401, 403, 429, 503):
            for headers in ({}, {"retry-after": "120"}, {"x-robots-tag": "noindex", "content-type": "text/html"}):
                with self.subTest(status=status, headers=headers):
                    calls = []
                    rep = scan_site(small_site(**{"/": (status, headers, b"no")}), calls=calls)
                    self.assertEqual(len(calls), 1)
                    self.assertFalse([r["id"] for r in rep["results"] if r["status"] in ("PASS", "WARN", "FAIL")])
                    model, texts = reports(rep)
                    self.assertEqual(model["manifest"]["run_state"], "blocked")
                    for t in texts:
                        self.assertIn(f"the website answered {status}", t)
                        self.assertIn("Blocked", t)
                        for wrong in ("0 things to fix", "things to fix<", "No job is needed", "Nothing to fix"):
                            self.assertNotIn(wrong, t.replace("0</div>", "0 "))

    def test_a_review_with_a_verdict_makes_the_run_partial(self):
        rep = scan_site(small_site(**{"/": (403, {}, b"no")}))
        found = [{"id": "F061", "status": "PASS", "confidence": "medium", "evidence_class": "observed",
                  "evidence": O + "/ read 2026-12-18: the page gives its own survey figures."}]
        model, _ = reports(rep, found)
        self.assertEqual(model["manifest"]["run_state"], "partial")


class ErrorStartPage(unittest.TestCase):
    def test_status_and_site_checks_only(self):
        for status in (404, 410, 500):
            with self.subTest(status=status):
                rep = scan_site(small_site(**{"/": (status, HTML, page("Oops", "Oops"))}), "--crawl", "3")
                got = by_id(rep["results"])
                self.assertEqual(got["F138"]["status"], "FAIL")
                self.assertEqual(got["F107"]["status"], "PASS")
                for fid in ("F038", "F039", "F041", "F116", "F161"):
                    self.assertNotIn(fid, got)
                self.assertNotEqual(got["F030"]["status"], "WARN")     # the start page's links are not known
                self.assertTrue([x for x in rep["limitations"] if f"answered {status}" in x])


class SeveralSitemaps(unittest.TestCase):
    TWO = "User-agent: *\nAllow: /\nSitemap: " + O + "/sitemap.xml\nSitemap: "

    def test_every_declared_sitemap_is_read(self):
        r = small_site(**{"/sitemap.xml": smap([O + "/", O + "/a"]), "/two.xml": smap([O + "/b"])})
        r.update(robots(self.TWO + O + "/two.xml\n"))
        got = by_id(scan_site(r, "--crawl", "5")["results"])
        self.assertEqual([got[f]["status"] for f in ("F107", "F030", "F409")], ["PASS"] * 3)

    def test_a_sitemap_that_was_not_read_leaves_the_list_open(self):
        big = (200, {"content-type": "application/xml"}, smap([O + "/b"])[2])
        for name, line, answer, f107 in (
                ("missing", O + "/two.xml", (404, {}, b""), "WARN"), ("refused", O + "/two.xml", (403, {}, b""), "NOT-VERIFIABLE"),
                ("invalid", O + "/two.xml", (200, HTML, page("x", "x")), "WARN"), ("other host", "https://other.test/s.xml", big, "PASS"),
                ("no full address", "/two.xml", big, "WARN")):
            with self.subTest(name):
                calls = []
                r = small_site(**{"/sitemap.xml": smap([O + "/", O + "/a"]), "/two.xml": answer})
                r.update(robots(self.TWO + line + "\n"))
                got = by_id(scan_site(r, "--crawl", "5", calls=calls)["results"])
                self.assertEqual(got["F107"]["status"], f107)
                self.assertEqual([got[f]["status"] for f in ("F030", "F409")], ["NOT-VERIFIABLE"] * 2)
                self.assertFalse([u for u, _m, _e in calls if "other.test" in u])

    def test_the_number_of_declared_sitemaps_is_bounded(self):
        calls, n = [], s.MAX_DECLARED_SITEMAPS + 3
        r = small_site(**{f"/s{i}.xml": smap([O + "/", O + "/a", O + "/b"]) for i in range(n)})
        r.update(robots("User-agent: *\nAllow: /\n" + "".join(f"Sitemap: {O}/s{i}.xml\n" for i in range(n))))
        got = by_id(scan_site(r, "--crawl", "5", calls=calls)["results"])
        self.assertEqual(len({u for u, _m, _e in calls if u.endswith(".xml")}), s.MAX_DECLARED_SITEMAPS)
        self.assertEqual(got["F409"]["status"], "NOT-VERIFIABLE")

    def test_a_sitemap_without_this_sites_pages_is_no_pass(self):
        got = by_id(scan_site(small_site(**{"/sitemap.xml": smap(["https://other.test/x"])}), "--crawl", "5")["results"])
        self.assertEqual([got[f]["status"] for f in ("F030", "F409")], ["NOT-VERIFIABLE"] * 2)
        site = {"sitemap_locs": [O + "/a"], "sitemap_complete": False}
        got = by_id(run_crawl(small_site(), [O + "/a", O + "/b"], site=site))
        self.assertEqual(got["F030"]["status"], "NOT-VERIFIABLE")


class ChildSitemaps(unittest.TestCase):
    def run_index(self, c1, c2):
        got, extra = run_site(small_site(**{"/sitemap.xml": smap([O + "/c1.xml", O + "/c2.xml"], index=True),
                                            "/c1.xml": c1, "/c2.xml": c2}))
        return got, extra

    def test_failed_children_are_no_pass(self):
        gone, good = (404, {}, b""), smap([O + "/a"])
        got, _ = self.run_index(gone, gone)
        self.assertEqual(got["F107"]["status"], "WARN")
        self.assertIn("2 of 3 sitemap files", got["F107"]["note"])
        got, extra = self.run_index(good, gone)
        self.assertEqual((got["F107"]["status"], extra["sitemap_complete"]), ("WARN", False))
        self.assertIn("answered 404", got["F107"]["note"])
        self.assertEqual(self.run_index(good, (403, {}, b""))[0]["F107"]["status"], "NOT-VERIFIABLE")
        self.assertEqual(self.run_index(good, smap([O + "/b"]))[0]["F107"]["status"], "PASS")

    def test_child_addresses_are_checked(self):
        got, _ = self.run_index(smap([O + "/a", "/relative", "https:///no-host"]), smap(["https://other.test/x"]))
        ev = got["F106"]["evidence"]
        self.assertEqual((got["F106"]["status"], ev["relative_urls"], ev["other_host_urls"]), ("WARN", 2, 1))
        self.assertEqual(self.run_index(smap([O + "/a"]), smap([O + "/b"]))[0]["F106"]["status"], "PASS")


class SitemapAndRobotsAnswers(unittest.TestCase):
    def test_the_real_answer_is_reported(self):
        for status, verdict in ((403, "NOT-VERIFIABLE"), (500, "WARN")):
            got, _ = run_site(small_site(**{"/sitemap.xml": (status, {}, b"")}))
            self.assertEqual(got["F107"]["status"], verdict)
            self.assertIn(f"answered {status}", got["F107"]["note"])
            self.assertNotIn("No sitemap found", got["F107"]["note"])

        def slow(method, extra):
            raise TimeoutError("timed out")
        got, _ = run_site(small_site(**{"/sitemap.xml": slow}))
        self.assertEqual(got["F107"]["status"], "NOT-VERIFIABLE")
        self.assertIn("timed out", got["F107"]["note"])

    def test_a_sitemap_line_needs_a_full_address(self):
        got, _ = run_site(dict(small_site(), **robots("User-agent: *\nAllow: /\nSitemap: /sitemap.xml\n")))
        for fid in ("F095", "F107"):
            self.assertEqual(got[fid]["status"], "WARN")
            self.assertIn("full address, with http:// or https://", got[fid]["note"])

    def test_an_unreachable_robots_file_leaves_f095_open(self):
        got, _ = run_site(small_site(**{"/robots.txt": (500, {}, b"")}))
        self.assertEqual(got["F095"]["status"], "NOT-VERIFIABLE")
        got, _ = run_site(small_site(**{"/robots.txt": (404, {}, b"")}))
        self.assertEqual(got["F095"]["status"], "WARN")


class PriorityPages(unittest.TestCase):
    def outcomes(self, rep):
        return {p["url"].replace(O, ""): p["outcome"] for p in by_id(rep["results"])["F162"]["evidence"]["priority_pages"]}

    def test_only_the_named_pages_are_read_and_each_has_an_outcome(self):
        calls = []
        r = small_site(**{"/one": (200, HTML, page("One", "One", text(50, "o"), ["/a", "/b"]))})
        r.update(robots("User-agent: *\nDisallow: /private\nSitemap: " + O + "/sitemap.xml\n"))
        rep = scan_site(r, "--urls", "/one,/private/x,https://other.test/y,pricing,/gone,/", calls=calls)
        got = self.outcomes(rep)
        self.assertEqual(got["/one"], "read")
        self.assertIn("robots.txt", got["/private/x"])
        self.assertIn("another host", got["https://other.test/y"])
        self.assertIn("not a full web address", got["pricing"])
        self.assertIn("404", got["/gone"])
        self.assertIn("start page", got["/"])
        asked = {u for u, _m, _e in calls}
        self.assertFalse(asked & {O + "/a", O + "/b", O + "/private/x", "https://other.test/y"})
        self.assertTrue([x for x in rep["limitations"] if x.startswith("4 of 6 priority pages were not read")])

    def test_pages_over_the_limit_are_named(self):
        r = small_site(**{f"/p{i}": (200, HTML, page(f"P{i}", f"P{i}", text(50, f"p{i}x"))) for i in range(3)})
        got = self.outcomes(scan_site(r, "--crawl", "2", "--urls", "/p0,/p1,/p2"))
        self.assertEqual((got["/p0"], got["/p1"]), ("read", "read"))
        self.assertIn("over the limit of 2 pages", got["/p2"])

    def test_an_unreachable_robots_file_is_given_as_the_reason(self):
        got = self.outcomes(scan_site(small_site(**{"/robots.txt": (500, {}, b"")}), "--urls", "/a"))
        self.assertIn("robots.txt could not be read", got["/a"])


class AddressForms(unittest.TestCase):
    PAIRS = (("/caf\u00e9", "/caf%C3%A9"), ("/caf\u00e9", "/caf%c3%a9"), ("/%7Euser", "/~user"),
             ("/\u0938\u0947\u0935\u093e?\u0915=\u0916", "/%E0%A4%B8%E0%A5%87%E0%A4%B5%E0%A4%BE?%E0%A4%95=%E0%A4%96"))

    def test_one_form_for_one_address(self):
        for a, b in self.PAIRS:
            self.assertEqual(s._crawl_norm(O + a), s._crawl_norm(O + b))
            self.assertEqual(s.norm_url(O + a), s.norm_url(O + b))
        self.assertNotEqual(s._crawl_norm(O + "/a%2Fb"), s._crawl_norm(O + "/a/b"))
        self.assertNotEqual(s._crawl_norm(O + "/A"), s._crawl_norm(O + "/a"))

    def test_linked_and_listed_pages_match_in_a_crawl(self):
        r = small_site(**{"/": (200, HTML, page("Home", "Home", text(50, "h"), [a for a, _ in self.PAIRS[1:]])),
                          "/sitemap.xml": smap([O + "/"] + [O + b for _, b in self.PAIRS[1:]])})
        for n, (a, b) in enumerate(self.PAIRS[1:]):
            r[O + a] = r[O + b] = (200, HTML, page(f"P{n}", f"P{n}", text(50, f"p{n}x")))
        got = by_id(scan_site(r, "--crawl", "8")["results"])
        self.assertEqual([got[f]["status"] for f in ("F030", "F409")], ["PASS", "PASS"])


class PageEncoding(unittest.TestCase):
    TITLE = "\u041f\u0440\u0438\u0432\u0435\u0442"

    def test_meta_tag_names_the_encoding(self):
        for tag in ("<meta charset='windows-1251'>", '<META CHARSET=windows-1251 />',
                    '<meta http-equiv="Content-Type" content="text/html; charset=windows-1251">'):
            body = f"<html><head>{tag}<title>{self.TITLE}</title></head><body></body></html>".encode("cp1251")
            self.assertIn(self.TITLE, s.decode(body, {"content-type": "text/html"}))
            with tempfile.TemporaryDirectory() as d:
                saved, out = Path(d, "p.html"), Path(d, "o.json")
                saved.write_bytes(body)
                with mock.patch.object(sys, "argv", ["seo_scan.py", "--html", str(saved), "--base-url", O + "/", "--out", str(out)]):
                    s.main()
                got = by_id(json.loads(out.read_text(encoding="utf-8"))["results"])
            self.assertEqual(got["F038"]["evidence"]["title"], self.TITLE)

    def test_the_header_wins_and_unsafe_names_are_ignored(self):
        body = "<meta charset='windows-1251'><title>caf\u00e9</title>".encode("utf-8")
        self.assertIn("caf\u00e9", s.decode(body, {"content-type": "text/html; charset=utf-8"}))
        for tag in (b"<meta charset='punycode'>", b"<!-- <meta charset='windows-1251'> -->", b"<meta charset='utf-16'>",
                    b"<meta name='description' content='charset=windows-1251'>"):
            self.assertIn("caf\u00e9", s.decode(tag + "caf\u00e9".encode("utf-8"), {}), tag)

    def test_bad_byte_in_declared_encoding_uses_replacement(self):
        body = (f"<html><head><meta charset='windows-1251'><title>{self.TITLE}</title></head>"
                "<body>").encode("cp1251") + b"\x98</body></html>"
        out = s.decode(body, {"content-type": "text/html"})
        self.assertIn(self.TITLE, out)
        self.assertIn("\ufffd", out)


class EmptySitemapAndErrorSize(unittest.TestCase):
    def test_empty_xml_sitemap_warns_in_f107(self):
        empty = b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"/>'
        r = small_site(**{"/sitemap.xml": (200, {"content-type": "application/xml"}, empty)})
        got = by_id(scan_site(r)["results"])
        self.assertEqual(got["F107"]["status"], "WARN")
        self.assertIn("0 entries", got["F107"]["note"])
        self.assertEqual(got["F112"]["status"], "PASS")

    def test_error_start_page_marks_f166_not_verifiable(self):
        for status in (404, 500):
            r = small_site(**{"/": (status, HTML, b"<html><title>Err</title><body>Error</body></html>")})
            got = by_id(scan_site(r)["results"])
            self.assertEqual(got["F166"]["status"], "NOT-VERIFIABLE", status)
            self.assertEqual(got["F138"]["status"], "FAIL", status)


class TitlesInsideImages(unittest.TestCase):
    def title(self, html):
        return by_id(s.analyse_html(html, O + "/", {"content-type": "text/html"}, True)[0])["F038"]

    def test_an_svg_title_is_not_the_page_title(self):
        svg = "<svg><title>Icon</title><path d='M0 0'></svg>"
        self.assertEqual(self.title(f"<html><head></head><body>{svg}<h1>x</h1></body></html>")["status"], "FAIL")
        self.assertEqual(self.title(f"<html>{svg}<p>x</p></html>")["status"], "FAIL")
        got = self.title(f"<html><head><noscript><img src='/x.gif'></noscript><title>Real</title></head><body>{svg}</body></html>")
        self.assertEqual((got["status"], got["evidence"]["title"]), ("PASS", "Real"))


class BrokenMarkupStaysFast(unittest.TestCase):
    def test_time_grows_with_the_size_of_the_page(self):
        for unit in ("<a ", "<", "<!--", "</", "<?", "<a b=\"", "&"):
            for read in (seo_links.parse_facts, s.text_blocks):
                t0 = time.perf_counter()
                read(unit * 40000)
                self.assertLess(time.perf_counter() - t0, 5, unit)

    def test_the_end_of_the_text_is_kept(self):
        self.assertEqual(len(s.text_blocks("<p>One</p>Fish &amp; chips & tea &")), 2)


class PlainReasons(unittest.TestCase):
    def test_no_reason_ends_in_the_middle(self):
        plain = {"check": "Is it fine?"}
        for saw, want in (("Good first part. The rest is checked under F149.", "Good first part."),
                          ("This is reported once, under F297.", "Is it fine?"), ("No fixed limit (see F406).", "No fixed limit.")):
            f = {"source": "scanner", "what_we_saw": saw, "title": "T"}
            self.assertEqual(report_render._why(f, plain), want)

    def test_reasons_of_a_poor_page_are_sentences(self):
        r = small_site(**{"/": (200, {"content-type": "text/html"}, b"<html><body><script type='application/ld+json'>{</script></body></html>")})
        model, _ = reports(scan_site(r, "--crawl", "3"))
        jobs = report_render.reader(model)["jobs"]
        self.assertGreater(len(jobs), 5)
        for j in jobs:
            self.assertRegex(j["why"], r"[.?!\u2026)]$")
            self.assertNotRegex(j["why"], r"\b(?:under|see|by|with|and|in|of|only)[.,]|^Syntax only|informational only")


if __name__ == "__main__":
    unittest.main()
