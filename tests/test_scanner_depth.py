# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Ten SCRIPT-* catalogue rows checked by the scanner (F090, F112, F119, F124, F141,
F149, F150, F160, F361, F362). Each check is tested on both sides (problem found and not found) with synthetic
pages and fake responses only. No network."""
import csv, sys, unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "shared" / "scripts"))
import seo_scan as s   # noqa: E402

CHECKED_IDS = ("F090", "F112", "F119", "F124", "F141", "F149", "F150", "F160", "F361", "F362")
H = {"content-type": "text/html; charset=utf-8"}


def page(head="", body="", url="https://e.test/a", headers=None):
    html = f"<html lang='en'><head><title>T</title>{head}</head><body><h1>H</h1>{body}</body></html>"
    res, _ = s.analyse_html(html, url, H if headers is None else headers)
    return {r["id"]: r for r in res}


def rows_of(name):
    with open(REPO / "shared" / "references" / name, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def fake_server(routes):
    def one(url, method, max_bytes):
        st, hd, body = routes.get(url, (404, {"content-type": "text/html"}, b"missing"))
        return st, dict(hd), body, False, None, 1, 1
    return one


def site(routes, origin="https://e.test", path="/"):
    with mock.patch.object(s, "_one_request", fake_server(routes)), mock.patch.object(s, "DELAY", 0):
        res, _ = s.analyse_site(origin, path)
    return {r["id"]: r for r in res}


class Catalogue(unittest.TestCase):
    def test_checked_ids_are_script_rows_with_an_official_source(self):
        rows = {r["id"]: r for r in rows_of("parameters.csv")}
        src = {r["ref"]: r for r in rows_of("sources.csv")}
        for fid in CHECKED_IDS:
            self.assertTrue(rows[fid]["check_method"].startswith("SCRIPT-"), fid)
            refs = [x for x in rows[fid]["source_refs"].split(";") if x]
            self.assertTrue(refs, fid)
            self.assertTrue(any(src[x]["authority"] in ("official", "standard") for x in refs), fid)

    def test_scanner_emits_147_ids_and_120_of_120_script_factors(self):
        # 129 from the scan alone and 18 more from the browser tests
        # includes the SCRIPT-* factors of tests/test_native_checks.py and test_native_checks_more.py
        import inspect, re   # noqa: E401
        text = "\n".join(f.read_text(encoding="utf-8") for f in (REPO / "shared" / "scripts").glob("seo_*.py"))
        ids = set(re.findall(r'"(F\d{3})"', text))
        rows = rows_of("parameters.csv")
        script = {r["id"] for r in rows if r["check_method"].startswith("SCRIPT")}
        script_factors = {r["id"] for r in rows if r["check_method"].startswith("SCRIPT") and r["level"] == "factor"}
        import seo_http
        others = "\n".join(f.read_text(encoding="utf-8") for f in (REPO / "shared" / "scripts").glob("seo_*.py") if f.name != "seo_http.py")
        browser = set(re.findall(r'"(F\d{3})"', inspect.getsource(seo_http.browser_results))) - set(re.findall(r'"(F\d{3})"', others))
        factors = {r["id"] for r in rows if r["level"] == "factor"}
        self.assertEqual(len(factors), 411)
        self.assertEqual(ids - factors, set())
        self.assertEqual(len(ids), 147)
        self.assertEqual((len(ids - browser), len(browser)), (129, 18))
        self.assertEqual(len(script), 152)          # 120 factors and 32 field checks
        self.assertEqual(len(script_factors), 120)
        self.assertEqual(len(ids & script_factors), 120)
        self.assertTrue(set(CHECKED_IDS) <= ids)


class PageChecks(unittest.TestCase):
    def test_F150_refresh_redirect(self):
        r = page(head="<meta http-equiv='refresh' content='0; url=https://e.test/new'>")["F150"]
        self.assertEqual(r["status"], "WARN")
        self.assertEqual(r["evidence"]["refresh_redirects"][0]["delay_seconds"], 0)
        self.assertIn("permanent", r["note"])
        r = page(head="<meta http-equiv='Refresh' content='5;https://e.test/later'>")["F150"]
        self.assertIn("delayed", r["note"])
        self.assertEqual(page(headers=dict(H, refresh="0; url=/x"))["F150"]["status"], "WARN")

    def test_F150_script_redirect_is_only_a_hint(self):
        r = page(body="<script>window.location.replace('https://e.test/b')</script>")["F150"]
        self.assertEqual((r["status"], r["evidence"]["script_redirect_patterns"]), ("INFO", 1))
        self.assertEqual(page(body="<script>if (location == x) {}</script>")["F150"]["status"], "PASS")
        self.assertEqual(page()["F150"]["status"], "PASS")

    def test_refresh_target_parsing(self):
        self.assertEqual(s.refresh_target("0; URL='https://e.test/x'"), (0, "https://e.test/x"))
        self.assertEqual(s.refresh_target("30"), (30, None))
        self.assertEqual(s.refresh_target(""), (None, None))

    def test_F119_internal_nofollow_and_page_level_nofollow(self):
        self.assertEqual(page(body="<a href='/b' rel='nofollow'>b</a>")["F119"]["status"], "WARN")
        self.assertEqual(page(head="<meta name='robots' content='index, nofollow'>", body="<a href='/b'>b</a>")["F119"]["status"], "WARN")
        ok = page(body="<a href='/b'>b</a><a href='https://other.test/' rel='nofollow sponsored'>ad</a>")["F119"]
        self.assertEqual((ok["status"], ok["evidence"]["internal_links_with_nofollow"]), ("PASS", 0))

    def test_F124_links_to_another_host_form(self):
        r = page(head="<link rel='canonical' href='https://e.test/a'>",
                 body="<a href='http://e.test/b'>b</a><a href='https://www.e.test/c'>c</a><a href='/d'>d</a>")["F124"]
        self.assertEqual((r["status"], r["evidence"]["links_to_another_form"]), ("WARN", 2))
        self.assertEqual(r["evidence"]["preferred_from"], "the canonical link")
        self.assertEqual(page(body="<a href='/b'>b</a><a href='https://e.test/c'>c</a>")["F124"]["status"], "PASS")
        self.assertEqual(page(body="<a href='https://other.test/'>x</a>")["F124"]["status"], "INFO")

    def test_F160_case_slash_encoding_and_query_order(self):
        r = page(body="<a href='/Shoes/'>a</a><a href='/shoes'>b</a><a href='/x?a=1&b=2'>c</a><a href='/x?b=2&a=1'>d</a>"
                      "<a href='/caf%C3%A9'>e</a><a href='/café'>f</a>")["F160"]
        self.assertEqual((r["status"], r["evidence"]["variant_groups"]), ("WARN", 3))
        self.assertEqual(page(body="<a href='/shoes'>a</a><a href='/shoes#top'>b</a><a href='/boots'>c</a>")["F160"]["status"], "PASS")

    def test_saved_html_without_url_is_not_verifiable(self):
        res, _ = s.analyse_html("<html><body><a href='/b'>b</a></body></html>", None, {}, headers_available=False)
        r = {x["id"]: x for x in res}
        self.assertEqual((r["F124"]["status"], r["F160"]["status"]), ("NOT-VERIFIABLE", "NOT-VERIFIABLE"))


class HttpAndSiteChecks(unittest.TestCase):
    def resp(self, status, headers=None):
        return {"status": status, "headers": headers or {}, "final_url": "https://e.test/", "chain": [], "body": b"",
                "ttfb_ms": 10}

    def test_F149_retry_after(self):
        r = {x["id"]: x for x in s.analyse_http(self.resp(503, {"retry-after": "120"}))}["F149"]
        self.assertEqual(r["status"], "PASS")
        self.assertEqual({x["id"]: x for x in s.analyse_http(self.resp(429))}["F149"]["status"], "WARN")

    def test_F149_retry_after_must_be_valid(self):
        """Only a value clients can read passes, not any non-empty value."""
        def f149(v):
            return {x["id"]: x for x in s.analyse_http(self.resp(503, {"retry-after": v}))}["F149"]
        for good in ("0", "120", "Wed, 21 Oct 2026 07:28:00 GMT"):
            self.assertEqual(f149(good)["status"], "PASS", good)
        for bad in ("soon", "-5", "1.5", "2026-10-21", "Wed, 21 Oct 2026 07:28:00"):
            r = f149(bad)
            self.assertEqual((r["status"], r["evidence"]["retry_after_valid"]), ("WARN", False), bad)
        self.assertEqual({x["id"]: x for x in s.analyse_http(self.resp(200))}["F149"]["status"], "NOT-APPLICABLE")

    def test_F149_follows_rfc_9110_date_forms(self):
        """Impossible dates and non-ASCII digits are refused; long delays and the two obsolete date forms, which
        recipients must accept (RFC 9110, section 5.6.7), pass."""
        form = s.retry_after_form
        self.assertEqual(form("120"), "seconds")
        self.assertEqual(form("12345678901234"), "seconds")                   # no length limit in the RFC
        self.assertEqual(form("Wed, 21 Oct 2026 07:28:00 GMT"), "imf-fixdate")
        self.assertEqual(form("Sun, 31 Dec 2028 23:59:60 GMT"), "imf-fixdate")   # leap second
        self.assertEqual(form("Thu, 29 Feb 2024 10:00:00 GMT"), "imf-fixdate")   # leap year
        self.assertEqual(form("Wednesday, 21-Oct-26 07:28:00 GMT"), "rfc850 (obsolete)")
        self.assertEqual(form("Wed Oct 21 07:28:00 2026"), "asctime (obsolete)")
        self.assertEqual(form("Thu Oct  1 07:28:00 2026"), "asctime (obsolete)")
        for bad in ("\u0661\u0662\u0660", "\uff11\uff12\uff10", "Wed, 99 Oct 2026 07:28:00 GMT",
                    "Wed, 21 Oct 2026 25:00:00 GMT", "Wed, 21 Oct 2026 07:61:00 GMT", "Fri, 29 Feb 2026 10:00:00 GMT",
                    "Wed, 31 Apr 2026 10:00:00 GMT", "wed, 21 oct 2026 07:28:00 gmt", "Wed, 21 Oct 2026 07:28:00 UTC",
                    "Wed, 21-Oct-26 07:28:00 GMT", "Wed Oct 21 07:28:00 26", "+120", " "):
            self.assertIsNone(form(bad), repr(bad))
        r = {x["id"]: x for x in s.analyse_http(self.resp(503, {"retry-after": "Wed Oct 21 07:28:00 2026"}))}["F149"]
        self.assertEqual((r["status"], r["evidence"]["retry_after_form"]), ("PASS", "asctime (obsolete)"))
        self.assertIn("obsolete form", r["note"])

    def test_F149_edge_cases(self):
        """Only HTTP whitespace is trimmed, a leap second is valid only at
        23:59:60, the day name must match the date, and the RFC 850 50-year rule compares the whole timestamp."""
        import time
        form = s.retry_after_form
        self.assertEqual(form(" \t120\t "), "seconds")
        self.assertIsNone(form(" 120 "))                                   # no-break spaces are not HTTP whitespace
        self.assertIsNone(form("Sun, 06 Nov 1994 08:49:60 GMT"))                    # a leap second only at 23:59:60
        self.assertEqual(form("Sat, 31 Dec 2016 23:59:60 GMT"), "imf-fixdate")
        self.assertIsNone(form("Thu, 21 Oct 2026 07:28:00 GMT"))                    # 21 Oct 2026 is a Wednesday
        self.assertIsNone(form("Thursday, 21-Oct-26 07:28:00 GMT"))
        self.assertIsNone(form("Thu Oct 21 07:28:00 2026"))
        now = time.struct_time((2026, 12, 8, 12, 0, 0, 1, 342, 0))
        self.assertEqual(s._rfc850_year(76, (12, 8, 11, 59, 59), now), 2076)       # just under 50 years ahead
        self.assertEqual(s._rfc850_year(76, (12, 8, 12, 0, 1), now), 1976)        # just over: the past century
        self.assertEqual(s._rfc850_year(26, (1, 1, 0, 0, 0), now), 2026)
        self.assertEqual(s._rfc850_year(99, (1, 1, 0, 0, 0), now), 1999)

    def test_F361_F362_bot_groups_and_crawl_delay(self):
        robots = (b"User-agent: *\nDisallow: /private\n\nUser-agent: GPTBot\nDisallow: /\n\n"
                  b"User-agent: ClaudeBot\nCrawl-delay: 2\nDisallow: /private\n")
        r = site({"https://e.test/robots.txt": (200, {"content-type": "text/plain"}, robots)})
        oa = r["F361"]["evidence"]["access"]
        self.assertFalse(oa["GPTBot"]["allowed_this_path"])
        self.assertEqual(oa["GPTBot"]["rules_from"], "its own group")
        self.assertTrue(oa["OAI-SearchBot"]["allowed_this_path"])
        an = r["F362"]["evidence"]["access"]
        self.assertEqual(an["ClaudeBot"]["crawl_delay"], ["2"])
        self.assertEqual(an["Claude-User"]["rules_from"], "the * group")
        self.assertEqual((r["F361"]["status"], r["F362"]["status"]), ("INFO", "INFO"))

    def test_crawl_delay_does_not_change_grouping_or_rules(self):
        g, _ = s.parse_robots("User-agent: a\nCrawl-delay: 5\nUser-agent: b\nDisallow: /x\n")
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["agents"], ["a", "b"])
        self.assertFalse(s.robots_allows(g, "a", "/x"))

    def test_F361_F362_not_verifiable_when_robots_is_unreachable(self):
        r = site({"https://e.test/robots.txt": (503, {"content-type": "text/plain"}, b"")})
        self.assertEqual((r["F361"]["status"], r["F362"]["status"]), ("NOT-VERIFIABLE", "NOT-VERIFIABLE"))

    def test_F090_scope_and_redirects(self):
        r = site({})["F090"]
        self.assertEqual((r["status"], r["evidence"]["applies_only_to"]), ("INFO", "https://e.test"))
        hops = {"https://e.test/robots.txt": (301, {"location": "https://e.test/r1"}, b"")}
        for i in range(1, 6):
            hops[f"https://e.test/r{i}"] = (301, {"location": f"https://e.test/r{i + 1}"}, b"")
        r = site(hops)["F090"]
        self.assertEqual((r["status"], r["evidence"]["redirect_hops"]), ("WARN", 6))

    def test_F112_sitemap_formats(self):
        xml = b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://e.test/</loc></url></urlset>'
        self.assertEqual(site({"https://e.test/sitemap.xml": (200, {}, xml)})["F112"]["evidence"]["format"], "xml")
        r = site({"https://e.test/sitemap.xml": (200, {}, b"https://e.test/\nhttps://e.test/b\n")})["F112"]
        self.assertEqual((r["status"], r["evidence"]["format"]), ("PASS", "text"))
        self.assertNotIn("F112", site({}))

    def test_F141_permanent_or_temporary_host_moves(self):
        perm = {"http://e.test/": (301, {"location": "https://e.test/"}, b""), "https://e.test/": (200, H, b"ok"),
                "http://www.e.test/": (308, {"location": "https://e.test/"}, b""),
                "https://www.e.test/": (301, {"location": "https://e.test/"}, b"")}
        self.assertEqual(site(perm)["F141"]["status"], "PASS")
        temp = dict(perm, **{"http://e.test/": (302, {"location": "https://e.test/"}, b"")})
        r = site(temp)["F141"]
        self.assertEqual((r["status"], r["evidence"]["variants_with_temporary_redirects"]), ("WARN", ["http://e.test/"]))
        self.assertEqual(site({"https://e.test/": (200, H, b"ok")})["F141"]["status"], "INFO")


class PageChoice(unittest.TestCase):
    """A small sample holds menu pages and content; legal pages come last and feeds are never read as pages."""

    def test_crawl_reads_content_before_legal_pages(self):
        O, calls = "https://e.test", []
        def doc(links, menu=""):
            return ("<html><head><title>T</title></head><body><nav>" + menu + "</nav><main>" + "".join(
                f"<a href='{u}'>{u}</a>" for u in links) + "</main></body></html>").encode()
        menu = "".join(f"<a href='{u}'>m</a>" for u in ("/about/", "/accessibility/", "/articles/", "/contact/"))
        articles = [f"/articles/story-{n}/" for n in range(1, 6)]
        routes = {O + u: (200, H, doc([])) for u in ("/about/", "/accessibility/", "/contact/", "/privacy/", "/terms/", *articles)}
        routes[O + "/articles/"] = (200, H, doc(articles))
        start = doc(["/privacy/", "/terms/", "/feed.xml", "/feed/", "/articles/story-1/"], menu).decode()
        _res, stats = s.analyse_html(start, O + "/", H)
        self.assertEqual(stats["menu_urls"], [O + u for u in ("/about/", "/accessibility/", "/articles/", "/contact/")])
        def one(url, method, max_bytes):
            calls.append(url[len(O):])
            return fake_server(routes)(url, method, max_bytes)
        with mock.patch.object(s, "_one_request", one), mock.patch.object(s, "DELAY", 0):
            s.crawl(O + "/", stats["internal_urls"], 8, [], "ok", start_stats=stats)
        self.assertEqual(len(calls), 8)
        self.assertIn("/articles/", calls[:6])
        self.assertGreaterEqual(sum(u.startswith("/articles/story") for u in calls), 4)
        self.assertFalse({"/privacy/", "/terms/", "/feed.xml", "/feed/"} & set(calls))

    def test_section_with_fewest_pages_comes_next(self):
        import seo_links
        q = ["https://e.test/a/1", "https://e.test/a/2", "https://e.test/b/1"]
        choice = seo_links.PageChoice(listed=q)
        choice.read["/a/*"] += 1
        got = choice.next(q, 1)
        self.assertEqual((got, len(q)), ("https://e.test/b/1", 2))

    def test_unclosed_tags_do_not_turn_the_page_into_a_menu(self):
        _res, stats = s.analyse_html("<nav><ul><li><a href='/m'>m</a></nav><p><a href='/c'>c</a>", "https://e.test/", H)
        self.assertEqual(stats["menu_urls"], ["https://e.test/m"])


class DateSignals(unittest.TestCase):
    """F074 and F075 get a first signal from dates. Only dates are kept, never the text around them."""

    def test_text_later_than_the_last_change(self):
        r = page("<meta property='article:modified_time' content='2022-01-18T10:00:00+05:30'>",
                 "<main><p>The report of December 2022 changed this.</p></main>")["F074"]
        self.assertEqual((r["status"], r["evidence"]["later_dates_in_the_text"]), ("INFO", ["2022-12-01"]))
        self.assertNotIn("changed this", str(r))
        same = page("<meta property='article:modified_time' content='2022-01-18'>", "<p>Written on 18 January 2022.</p>")["F074"]
        self.assertEqual(same["evidence"]["date_questions"], [])

    def test_impossible_dates_are_a_warning(self):
        md = "<time itemprop='datePublished' datetime='2024-05-02'>x</time><time itemprop='dateModified' datetime='2024-05-01'>y</time>"
        self.assertEqual(page(body=md)["F074"]["status"], "WARN")
        self.assertEqual(page("<meta property='article:published_time' content='2999-01-01'>")["F074"]["status"], "WARN")

    def test_a_list_of_articles_has_no_date_of_its_own(self):
        item = "<article><time itemprop='datePublished' datetime='{}'>x</time></article>"
        self.assertNotIn("F074", page(body=item.format("2021-12-29") + item.format("2021-06-30")))

    def test_passed_dates(self):
        r = page(body="<p>First full edition: <time datetime='2020-11-30T23:00+05:30'>30 November</time></p>")
        self.assertEqual(r["F075"]["evidence"]["dates_that_have_passed"], ["2020-11-30"])
        self.assertNotIn("F074", r)                          # the page declares no date of its own
        self.assertNotIn("F075", page(body="<time datetime='2999-01-01'>later</time>"))
        for bad in ("2020-13-40", "soon", ""):
            self.assertNotIn("F075", page(body=f"<time datetime='{bad}'>x</time>"), bad)

    def test_sampled_pages_and_the_sitemap(self):
        O = "https://e.test"
        html = b"<html><head><title>T</title><meta property='article:modified_time' content='2022-01-18'></head><body><h1>A</h1></body></html>"
        with mock.patch.object(s, "_one_request", fake_server({O + "/a": (200, H, html)})), mock.patch.object(s, "DELAY", 0):
            out = s.crawl(O + "/", [O + "/a"], 3, [], "ok", site={"sitemap_lastmod": [[O + "/a", "2026-12-01"]]})
        r = {x["id"]: x for x in s.merge_crawl_results([], out)}["F074"]
        self.assertEqual(r["evidence"]["sampled_pages"][0]["date_questions"], ["the sitemap gives a later change date than the page"])


    def test_the_same_passed_date_on_every_page_points_to_the_template(self):
        O = "https://e.test"
        html = b"<html><head><title>T</title></head><body><h1>A</h1><p><time datetime='2020-11-30'>soon</time></p></body></html>"
        routes = {O + f"/p{n}": (200, H, html) for n in range(4)}
        with mock.patch.object(s, "_one_request", fake_server(routes)), mock.patch.object(s, "DELAY", 0):
            out = {r["id"]: r for r in s.crawl(O + "/", list(routes), 6, [], "ok")}
        self.assertEqual(out["F075"]["evidence"]["passed_dates_on_most_sampled_pages"], ["2020-11-30"])


class ResponseTime(unittest.TestCase):
    def check(self, *times, status=200):
        left = list(times[1:])
        def fetch(url, **kw):
            t = left.pop(0)
            return {"status": 200 if t else None, "ttfb_ms": t}
        with mock.patch.object(s, "fetch", fetch):
            return s.response_time_check({"status": status, "final_url": "https://e.test/", "ttfb_ms": times[0]})

    def test_only_three_slow_answers_are_a_warning(self):
        r = self.check(2400, 120, 130)
        self.assertEqual((r["status"], r["evidence"]["ttfb_ms_middle_value"]), ("INFO", 130))
        self.assertEqual(self.check(985, 453, 859)["status"], "INFO")
        self.assertEqual(self.check(985, 900, 859)["status"], "INFO")
        self.assertEqual(self.check(1985, 1900, 1859)["status"], "WARN")

    def test_too_few_samples(self):
        self.assertIsNone(self.check(2400, None))
        self.assertIsNone(self.check(2400, status=404))
        r = {x["id"]: x for x in s.analyse_http({"status": 200, "headers": {}, "final_url": "https://e.test/", "chain": [],
                                                  "body": b"", "ttfb_ms": 2400, "truncated": False})}["F183"]
        self.assertEqual(r["status"], "INFO")                  # one sample alone never becomes a job


class SitemapIndexAndFallbacks(unittest.TestCase):
    NS = "http://www.sitemaps.org/schemas/sitemap/0.9"

    def _index(self, locs):
        return (f'<sitemapindex xmlns="{self.NS}">'
                + "".join(f"<sitemap><loc>{u}</loc></sitemap>" for u in locs)
                + "</sitemapindex>").encode()

    def _urlset(self, locs, extra_ns="", item_extra=""):
        return (f'<urlset xmlns="{self.NS}" {extra_ns}>'
                + "".join(f"<url><loc>{u}</loc>{item_extra}</url>" for u in locs)
                + "</urlset>").encode()

    def test_index_reads_same_origin_children_and_merges_extensions(self):
        O, calls = "https://e.test", []
        routes = {
            O + "/sitemap.xml": (200, {"content-type": "application/xml"},
                                 self._index([O + "/s1.xml", O + "/s2.xml"])),
            O + "/s1.xml": (200, {"content-type": "application/xml"},
                            self._urlset([O + "/", O + "/a"],
                                         'xmlns:image="http://www.google.com/schemas/sitemap-image/1.1"',
                                         "<image:image><image:loc>https://e.test/i.png</image:loc></image:image>")),
            O + "/s2.xml": (200, {"content-type": "application/xml"},
                            self._urlset([O + "/b"],
                                         'xmlns:video="http://www.google.com/schemas/sitemap-video/1.1"',
                                         "<video:video><video:title>V</video:title></video:video>")),
        }
        with mock.patch.object(s, "_one_request", fake_server(routes)), mock.patch.object(s, "DELAY", 0):
            orig = s._one_request
            def rec(url, method, max_bytes):
                calls.append(url)
                return orig(url, method, max_bytes)
            with mock.patch.object(s, "_one_request", rec):
                res, extra = s.analyse_site(O, "/")
        by = {r["id"]: r for r in res}
        self.assertEqual(by["F107"]["evidence"]["child_sitemaps_read"], 2)
        self.assertEqual(by["F107"]["evidence"]["child_sitemaps_total"], 2)
        self.assertTrue(by["F113"]["evidence"]["image_ext"])
        self.assertTrue(by["F113"]["evidence"]["video_ext"])
        self.assertEqual(extra["sitemap_locs"], [O + "/", O + "/a", O + "/b"])
        self.assertTrue(extra["sitemap_complete"])
        self.assertIn(O + "/s1.xml", calls)
        self.assertIn(O + "/s2.xml", calls)

    def test_index_caps_children_at_5_and_skips_off_origin(self):
        O, calls = "https://e.test", []
        children = [O + f"/s{i}.xml" for i in range(1, 8)] + ["https://cdn.other.test/ext.xml"]
        routes = {O + "/sitemap.xml": (200, {"content-type": "application/xml"}, self._index(children))}
        for i in range(1, 8):
            routes[O + f"/s{i}.xml"] = (200, {"content-type": "application/xml"}, self._urlset([O + f"/p{i}"]))
        base = fake_server(routes)
        def rec(url, method, max_bytes):
            calls.append(url)
            return base(url, method, max_bytes)
        with mock.patch.object(s, "_one_request", rec), mock.patch.object(s, "DELAY", 0):
            res, extra = s.analyse_site(O, "/")
        fetched = [c for c in calls if "/s" in c and c.endswith(".xml") and not c.endswith("sitemap.xml")]
        self.assertEqual(len(fetched), 5)
        self.assertFalse([c for c in calls if "other.test" in c])
        self.assertFalse(extra["sitemap_complete"])
        f409 = {r["id"]: r for r in s._sitemap_link_results(
            extra, {O + "/p1": {"noindex": False, "canonical_elsewhere": False, "url": O + "/p1"}},
            {O + "/p1": 1}, {}, True, s.same_origin_scope(O + "/"), s._crawl_norm)}["F409"]
        self.assertEqual(f409["status"], "NOT-VERIFIABLE")
        self.assertEqual({r["id"]: r for r in res}["F107"]["evidence"]["child_sitemaps_read"], 5)

    def test_fallback_probes_sitemap_index_and_wp_sitemap(self):
        O = "https://e.test"
        routes = {O + "/wp-sitemap.xml": (200, {"content-type": "application/xml"}, self._urlset([O + "/"]))}
        with mock.patch.object(s, "_one_request", fake_server(routes)), mock.patch.object(s, "DELAY", 0):
            res, extra = s.analyse_site(O, "/")
        f107 = {r["id"]: r for r in res}["F107"]
        self.assertEqual(f107["status"], "PASS")
        self.assertEqual(f107["evidence"]["sitemap_url"], O + "/wp-sitemap.xml")
        self.assertEqual(extra["sitemap_locs"], [O + "/"])


if __name__ == "__main__":
    unittest.main()
