# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Ten SCRIPT-* catalogue factors checked by the scanner (F021, F024, F027, F104, F105, F139,
F140, F161, F196, F250). Each is tested with a problem found, no problem found, not enough data
(NOT-VERIFIABLE or NOT-APPLICABLE) and an edge case. Synthetic pages and fake responses only; no network."""
import contextlib, csv, http.server, io, json, os, re, socket, subprocess, sys, tempfile, threading, time, unittest, zipfile
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "shared" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import seo_scan as s   # noqa: E402
import seo_fetch, seo_http   # noqa: E402

O = "https://example.test"
HTML = {"content-type": "text/html; charset=utf-8"}
CHECKED_IDS = ("F021", "F024", "F027", "F104", "F105", "F139", "F140", "F161", "F196", "F250")
KEY = "a1b2c3d4e5f6a7b8"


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


def page_checks(body, head="", url=O + "/p"):
    html = f"<html lang='en'><head><title>T</title>{head}</head><body>{body}</body></html>"
    res, facts = s.page_link_checks(html, url)
    return by_id(res), facts


def doc(title, nav=(), content=(), extra=""):
    n = "".join(f"<a href='{u}'>Menu {u}</a>" for u in nav)
    c = "".join(f"<p>See <a href='{u}'>the page on {u}</a> for details.</p>" for u in content)
    return (f"<html lang='en'><head><title>{title}</title></head><body><nav>{n}</nav><main><h1>{title}</h1>"
            f"<p>{' '.join('w%d' % i for i in range(60))}</p>{c}{extra}</main><footer>Footer</footer></body></html>").encode()


def run_crawl(routes, start_links, limit=20, site=None, start_html=None):
    g, _ = s.parse_robots("User-agent: *\nAllow: /\n")
    stats = None
    if start_html is not None:
        _, facts = s.page_link_checks(start_html.decode(), O + "/")
        stats = {"link_facts": facts}
    with mock.patch.object(s, "_one_request", server(routes)), mock.patch.object(s, "DELAY", 0):
        return by_id(s.crawl(O + "/", list(start_links), limit, g, "ok", start_links=list(start_links), site=site,
                             start_stats=stats))


def resp(status=200, headers=None, body=b"<html>x</html>", url=O + "/p"):
    return {"status": status, "headers": headers if headers is not None else dict(HTML), "final_url": url, "chain": [],
            "body": body, "ttfb_ms": 5, "truncated": False}


# ---------------------------------------------------------------- catalogue
class Catalogue(unittest.TestCase):
    def test_checked_ids_are_script_factors_and_emitted(self):
        with open(REPO / "shared" / "references" / "parameters.csv", encoding="utf-8-sig", newline="") as f:
            rows = {r["id"]: r for r in csv.DictReader(f)}
        src = "\n".join(p.read_text(encoding="utf-8") for p in SCRIPTS.glob("seo_*.py"))
        for fid in CHECKED_IDS:
            self.assertEqual(rows[fid]["level"], "factor", fid)
            self.assertTrue(rows[fid]["check_method"].startswith("SCRIPT-"), fid)
            self.assertIn(f'"{fid}"', src, fid)
        script = {r["id"] for r in rows.values() if r["level"] == "factor" and r["check_method"].startswith("SCRIPT")}
        self.assertEqual(script - set(re.findall(r'"(F\d{3})"', src)), set())

    def test_link_and_http_modules_stay_small_and_have_headers(self):
        for name in ("seo_links.py", "seo_http.py"):
            text = (SCRIPTS / name).read_text(encoding="utf-8")
            self.assertLess(len(text.splitlines()), 1000, name)
            self.assertIn("SPDX-License-" + "Identifier: Apache-2.0", text)
            self.assertNotIn(chr(0x2014), text)


# ---------------------------------------------------------------- F161
class UnicodeAndFragments(unittest.TestCase):
    def test_problems(self):
        r, _ = page_checks("<a href='#/products'>Products</a><a href='https://example.test/#!/a'>A</a>",
                           head="<link rel='canonical' href='https://example.test/p#top'>")
        f = r["F161"]
        self.assertEqual(f["status"], "WARN")
        self.assertEqual((f["evidence"]["fragment_route_links"], f["evidence"]["canonical_or_hreflang_with_fragment"]), (2, 1))
        self.assertIn("History API", f["note"])
        bad = "https://" + "é" * 70 + ".test/x"   # a label longer than 63 characters once converted
        self.assertEqual(page_checks(f"<a href='{bad}'>x</a>")[0]["F161"]["evidence"]["invalid_idn_hosts"], 1)

    def test_clean_page_and_idn_forms(self):
        r, _ = page_checks("<h2 id='s1'>S</h2><a href='#s1'>Jump</a><a href='#top'>Top</a>"
                           "<a href='https://bücher.test/a'>U</a><a href='https://xn--bcher-kva.test/b'>P</a>")
        f = r["F161"]
        self.assertEqual(f["status"], "PASS")
        self.assertEqual((f["evidence"]["idn_hosts_linked"], f["evidence"]["idn_hosts_in_both_forms"]), (1, 1))
        self.assertEqual(f["evidence"]["in_page_links_without_matching_id"], 0)
        r, _ = page_checks("<a href='#missing'>Jump</a>")
        self.assertEqual((r["F161"]["status"], r["F161"]["evidence"]["in_page_links_without_matching_id"]), ("PASS", 1))

    def test_not_verifiable_without_address(self):
        res, _ = s.page_link_checks("<html><a href='#/x'>x</a></html>", None)
        self.assertEqual(by_id(res)["F161"]["status"], "NOT-VERIFIABLE")

    def test_unicode_page_host(self):
        res, _ = s.page_link_checks("<html><body>x</body></html>", "https://bücher.test/")
        ev = by_id(res)["F161"]["evidence"]["page_host"]
        self.assertEqual((ev["unicode_form"], ev["converts_to_ascii"]), (True, True))


# ---------------------------------------------------------------- F196
def ld(obj):
    return "<script type='application/ld+json'>" + json.dumps(obj) + "</script>"


class Vocabulary(unittest.TestCase):
    def test_problems(self):
        r, _ = page_checks(ld({"@type": "organization", "name": "x"}))
        f = r["F196"]
        self.assertEqual(f["status"], "WARN")
        self.assertEqual((f["evidence"]["top_level_without_context"], f["evidence"]["type_names_not_in_schema_org_form"]), (1, 1))
        r, _ = page_checks(ld({"@context": "https://schema.org", "@graph": [
            {"@type": "Organization", "@id": "#me"}, {"@type": "Product", "@id": "#me"}]}))
        self.assertEqual(r["F196"]["evidence"]["ids_used_for_unrelated_types"], 1)
        r, _ = page_checks("<div itemscope itemtype='Person'><span itemprop='name'>A</span></div>")
        self.assertEqual((r["F196"]["status"], r["F196"]["evidence"]["microdata_itemtypes_not_absolute_url"]), ("WARN", 1))

    def test_clean(self):
        r, _ = page_checks(ld({"@context": "https://schema.org", "@graph": [
            {"@type": "Organization", "@id": "https://example.test/#org", "name": "x"},
            {"@type": "WebSite", "@id": "https://example.test/#site", "publisher": {"@id": "https://example.test/#org"}}]})
            + "<div itemscope itemtype='https://schema.org/Person' itemid='https://example.test/#me'></div>")
        f = r["F196"]
        self.assertEqual(f["status"], "PASS")
        self.assertEqual((f["evidence"]["ids"], f["evidence"]["microdata_itemids"]), (2, 1))
        self.assertIn("form only", f["note"])

    def test_not_applicable_and_not_verifiable(self):
        self.assertEqual(page_checks("<p>No markup</p>")[0]["F196"]["status"], "NOT-APPLICABLE")
        with mock.patch.object(s.seo_links, "parse_facts", lambda html: None):
            res, _ = s.page_link_checks("<html></html>", O + "/")
        self.assertEqual(by_id(res)["F196"]["status"], "NOT-VERIFIABLE")

    def test_subtypes_and_blank_nodes_are_not_problems(self):
        r, _ = page_checks(ld({"@context": {"@vocab": "https://schema.org/"}, "@type": ["Organization", "NGO"],
                               "@id": "_:b0", "name": "x"}))
        self.assertEqual((r["F196"]["status"], r["F196"]["evidence"]["blank_node_ids"]), ("PASS", 1))
        r, _ = page_checks("<script type='application/ld+json'>{bad json</script>")
        self.assertEqual(r["F196"]["evidence"]["jsonld_parse_errors_see_F194"], 1)


# ---------------------------------------------------------------- F250
class PaidLinks(unittest.TestCase):
    def test_unqualified(self):
        r, _ = page_checks("<p><a href='https://shop.test/item?aff_id=42'>Buy</a></p>"
                           "<div><span>Sponsored</span> <a href='https://brand.test/'>Brand</a></div>")
        f = r["F250"]
        self.assertEqual((f["status"], f["evidence"]["unqualified"]), ("WARN", 2))
        self.assertIn("heuristic", f["note"])

    def test_qualified(self):
        r, _ = page_checks("<a rel='sponsored' href='https://shop.test/item?aff_id=42'>Buy</a>"
                           "<div class='sponsored-box'><a rel='nofollow,noopener' href='https://brand.test/'>Brand</a></div>")
        self.assertEqual(r["F250"]["status"], "PASS")

    def test_nothing_suspect_and_not_verifiable(self):
        r, _ = page_checks("<a href='https://other.test/ref?page=2'>Reference</a><a href='/about'>About</a>")
        self.assertEqual(r["F250"]["status"], "NOT-APPLICABLE")
        res, _ = s.page_link_checks("<a href='https://shop.test/?aff=1'>x</a>", None)
        self.assertEqual(by_id(res)["F250"]["status"], "NOT-VERIFIABLE")

    def test_own_redirect_path_is_only_info(self):
        r, _ = page_checks("<a href='/go/offer-1'>Offer</a>")
        self.assertEqual(r["F250"]["status"], "INFO")
        r, _ = page_checks("<p>Sponsored</p><p><a href='/about'>About us</a></p>")   # own page, label elsewhere
        self.assertEqual(r["F250"]["status"], "NOT-APPLICABLE")


# ---------------------------------------------------------------- F139 and F140
class Status204(unittest.TestCase):
    def test_seen_and_not_seen(self):
        f = s.status_204_check([{"where": O + "/p", "status": 204, "headers": {"content-length": "0"}}])
        self.assertEqual((f["status"], f["evidence"]["with_content_length_header"]), ("WARN", 1))
        self.assertEqual(s.status_204_check([{"where": O, "status": 200, "headers": {}}])["status"], "NOT-APPLICABLE")
        self.assertEqual(s.status_204_check([{"where": O, "status": None}])["status"], "NOT-VERIFIABLE")

    def test_crawl_204_merges_into_the_page_result(self):
        routes = {O + "/a": (204, {}, b""), O + "/b": (200, HTML, doc("B"))}
        g, _ = s.parse_robots("User-agent: *\nAllow: /\n")
        with mock.patch.object(s, "_one_request", server(routes)), mock.patch.object(s, "DELAY", 0):
            out = s.crawl(O + "/", [O + "/a", O + "/b"], 5, g, "ok")
        base = [s.status_204_check([{"where": O + "/", "status": 200, "headers": {}}])]
        merged_list = s.merge_crawl_results(base, list(out.values()) if isinstance(out, dict) else out)
        merged = by_id(merged_list)
        self.assertEqual(merged["F139"]["status"], "WARN")
        self.assertNotIn("No 204 answer was seen", merged["F139"]["note"])
        self.assertEqual(sum(1 for r in merged_list if r["id"] == "F139"), 1)


class RangeRequests(unittest.TestCase):
    def run_range(self, answer, headers=None, calls=None):
        routes = {O + "/p": lambda m, e: answer}
        with mock.patch.object(s, "_one_request", server(routes, calls)), mock.patch.object(s, "DELAY", 0):
            return s.range_check(resp(headers=headers))

    def test_206(self):
        calls = []
        r = self.run_range((206, {"content-range": "bytes 0-0/5120"}, b"<"), calls=calls)
        self.assertEqual(r["status"], "PASS")
        self.assertEqual(calls, [(O + "/p", "GET", {"Range": "bytes=0-0"})])
        self.assertEqual(self.run_range((206, {}, b"<"))["status"], "FAIL")
        self.assertEqual(self.run_range((206, {"content-range": "bytes 0-0/*"}, b"<html>"))["status"], "WARN")

    def test_ignored_or_refused(self):
        self.assertEqual(self.run_range((200, HTML, b"<html>"))["status"], "INFO")
        self.assertEqual(self.run_range((200, HTML, b"<html>"), headers=dict(HTML, **{"accept-ranges": "bytes"}))["status"], "WARN")
        self.assertEqual(self.run_range((416, {}, b""))["status"], "WARN")

    def test_not_applicable_and_no_answer(self):
        self.assertEqual(s.range_check(resp(status=404))["status"], "NOT-APPLICABLE")
        with mock.patch.object(s, "fetch", lambda *a, **k: {"status": None, "headers": {}, "error": "timeout"}):
            self.assertEqual(s.range_check(resp())["status"], "NOT-VERIFIABLE")

    def test_header_allow_list(self):
        ok = s.extra_headers_ok
        self.assertTrue(ok({"Range": "bytes=0-0"}))
        self.assertTrue(ok({"If-None-Match": '"v1"'}))
        for bad in ({"Range": "bytes=0-0\r\nX: 1"}, {"Range": "bytes=0-0,5-9"}, {"Range": "items=0-1"},
                    {"Cookie": "a=b"}, {"Accept-Encoding": "identity"}):
            self.assertFalse(ok(bad), bad)
        calls = []
        with mock.patch.object(s, "_one_request", server({}, calls)), mock.patch.object(s, "DELAY", 0):
            self.assertTrue(s.fetch(O + "/p", headers={"Range": "bytes=0-0; x"})["refused"])
        self.assertEqual(calls, [])
        self.assertTrue(s.conditional_headers_ok({"If-None-Match": '"v1"'}))
        self.assertFalse(s.conditional_headers_ok({"Range": "bytes=0-0"}))   # Range is not a conditional header

    def test_range_request_never_follows_a_redirect(self):
        calls = []
        r = self.run_range((302, {"location": O + "/q"}, b""), calls=calls)
        self.assertEqual((r["status"], len(calls)), ("WARN", 1))


# ---------------------------------------------------------------- F104 and F105
class IndexNow(unittest.TestCase):
    def run_checks(self, routes, key=KEY, location=None, url=O + "/blog/post", calls=None):
        with mock.patch.object(s, "_one_request", server(routes, calls)), mock.patch.object(s, "DELAY", 0):
            return by_id(s.indexnow_checks(O, url, key, location))

    def test_valid_key_file(self):
        calls = []
        r = self.run_checks({O + f"/{KEY}.txt": (200, {"content-type": "text/plain"}, KEY.encode() + b"\n")}, calls=calls)
        self.assertEqual((r["F104"]["status"], r["F105"]["status"]), ("PASS", "NOT-VERIFIABLE"))
        self.assertEqual(len(calls), 1)
        self.assertNotIn(KEY, json.dumps(r))                      # the key is never written to the output

    def test_problems(self):
        self.assertEqual(self.run_checks({})["F104"]["status"], "FAIL")   # 404
        r = self.run_checks({O + f"/{KEY}.txt": (200, {}, b"other-key-value")})
        self.assertEqual((r["F104"]["status"], r["F104"]["evidence"]["key_file_matches_key"]), ("FAIL", False))
        loc = f"/shop/{KEY}.txt"
        r = self.run_checks({O + loc: (200, {}, KEY.encode())}, location=loc)
        self.assertEqual((r["F104"]["status"], r["F104"]["evidence"]["covers_audited_page"]), ("WARN", False))
        calls = []
        r = self.run_checks({}, location=f"https://other.test/{KEY}.txt", calls=calls)
        self.assertEqual((r["F104"]["status"], calls), ("WARN", []))
        r = self.run_checks({}, key="short", calls=calls)
        self.assertEqual((r["F104"]["status"], calls), ("WARN", []))

    def test_no_key_means_no_request(self):
        calls = []
        r = self.run_checks({}, key=None, calls=calls)
        self.assertEqual((r["F104"]["status"], r["F105"]["status"], calls), ("NOT-VERIFIABLE", "NOT-VERIFIABLE", []))
        self.assertIn("--indexnow-key", r["F104"]["note"])

    def test_redirect_off_host_not_followed(self):
        calls = []
        routes = {O + f"/{KEY}.txt": (301, {"location": f"https://other.test/{KEY}.txt"}, b"")}
        r = self.run_checks(routes, calls=calls)
        self.assertEqual(r["F104"]["status"], "NOT-VERIFIABLE")
        self.assertEqual([c[0] for c in calls], [O + f"/{KEY}.txt"])
        self.assertNotIn(KEY, json.dumps(r))


# ---------------------------------------------------------------- F021, F024, F027 (crawl)
def section_site(hub_links=("/guides/a", "/guides/b", "/guides/c")):
    return {O + "/guides": (200, HTML, doc("Guides", nav=["/", "/guides"], content=hub_links)),
            O + "/guides/a": (200, HTML, doc("A", nav=["/", "/guides"], content=["/guides/b"])),
            O + "/guides/b": (200, HTML, doc("B", nav=["/", "/guides"], content=["/guides/c"])),
            O + "/guides/c": (200, HTML, doc("C", nav=["/", "/guides"], content=["/guides/a"]))}


class SiteStructure(unittest.TestCase):
    def test_hub_and_contextual_links_pass(self):
        out = run_crawl(section_site(), [O + "/guides"])
        self.assertEqual(out["F021"]["status"], "PASS")
        sec = out["F021"]["evidence"]["sections"][0]
        self.assertEqual((sec["detail_urls_known"], sec["hub_links_to_share"], sec["detail_pages_linking_to_hub"]), (3, 1.0, 3))
        self.assertEqual(out["F024"]["status"], "PASS")
        self.assertEqual(out["F027"]["status"], "NOT-APPLICABLE")

    def test_problems(self):
        routes = section_site(hub_links=("/guides/a",))
        routes[O + "/guides/a"] = (200, HTML, doc("A", nav=["/", "/guides", "/guides/b", "/guides/c"]))
        routes[O + "/guides/b"] = (200, HTML, doc("B", nav=["/", "/guides", "/guides/a", "/guides/c"]))
        routes[O + "/guides/c"] = (200, HTML, doc("C", nav=["/", "/guides", "/guides/a", "/guides/b"]))
        out = run_crawl(routes, [O + "/guides", O + "/guides/b", O + "/guides/c"])
        self.assertEqual(out["F021"]["status"], "WARN")          # the hub links to one of three pages
        self.assertEqual(out["F024"]["status"], "WARN")          # detail pages link only from the menu
        routes = {O + "/guides/a": (200, HTML, doc("A")), O + "/guides/b": (200, HTML, doc("B")),
                  O + "/guides/c": (200, HTML, doc("C"))}          # /guides answers 404
        out = run_crawl(routes, [O + "/guides", O + "/guides/a", O + "/guides/b", O + "/guides/c"])
        self.assertEqual(out["F021"]["status"], "WARN")
        self.assertEqual(out["F021"]["evidence"]["sections"][0]["root_status"], 404)

    def test_taxonomy(self):
        start = doc("Home", content=["/tag/seo-tips", "/tag/SEO_Tips", "/category/news"])
        routes = {O + "/tag/seo-tips": (200, HTML, doc("Tag", content=["/posts/one"])),
                  O + "/category/news": (200, HTML, doc("News", content=["/posts/one", "/posts/two"]))}
        out = run_crawl(routes, [O + "/tag/seo-tips", O + "/category/news"], start_html=start)
        f = out["F027"]
        self.assertEqual(f["status"], "WARN")
        self.assertEqual((f["evidence"]["terms_with_spelling_variants"],
                          f["evidence"]["fetched_taxonomy_pages_listing_at_most_one_page"]), (1, 1))
        routes[O + "/tag/seo-tips"] = (200, HTML, doc("Tag", content=["/posts/one", "/posts/two"]))
        start = doc("Home", content=["/tag/seo-tips", "/category/news"])
        self.assertEqual(run_crawl(routes, [O + "/tag/seo-tips", O + "/category/news"], start_html=start)["F027"]["status"],
                         "PASS")

    def test_not_verifiable_and_sample_label(self):
        out = run_crawl({}, [O + "/missing"])
        for fid in ("F021", "F024", "F027"):
            self.assertEqual(out[fid]["status"], "NOT-VERIFIABLE", fid)
        out = run_crawl(section_site(), [O + "/guides"], limit=1)
        self.assertIn("SAMPLE", out["F024"]["note"])
        self.assertFalse(out["F021"]["evidence"]["link_graph_complete"])
        self.assertEqual(out["F021"]["status"], "PASS")       # the one hub fetched links to every known page
        self.assertIn("SAMPLE", out["F021"]["note"])
        start = doc("Home", content=["/guides/a", "/guides/b", "/guides/c"])
        out = run_crawl(section_site(), [O + "/guides/a"], limit=1, start_html=start)
        self.assertEqual(out["F021"]["status"], "INFO")        # no hub page fetched: unknown, not a fault
        flat = {O + "/a": (200, HTML, doc("A", content=["/b"])), O + "/b": (200, HTML, doc("B", content=["/a"]))}
        self.assertEqual(run_crawl(flat, [O + "/a", O + "/b"])["F021"]["status"], "NOT-APPLICABLE")

    def test_crawl_order_and_last_entry(self):
        g, _ = s.parse_robots("User-agent: *\nAllow: /\n")
        with mock.patch.object(s, "_one_request", server(section_site())), mock.patch.object(s, "DELAY", 0):
            res = s.crawl(O + "/", [O + "/guides"], 3, g, "ok")
        self.assertEqual([r["id"] for r in res][:2], ["F032", "F029"])
        self.assertEqual(res[-1]["id"], "F162")


# ---------------------------------------------------------------- whole scan: each of these IDs once
class WholeScan(unittest.TestCase):
    def test_main_with_crawl_and_key(self):
        routes = dict(section_site())
        routes[O + "/robots.txt"] = (200, {"content-type": "text/plain"}, b"User-agent: *\nAllow: /\n")
        routes[O + "/"] = (200, HTML, doc("Home", nav=["/guides"], content=["/guides"]))
        routes[O + f"/{KEY}.txt"] = (200, {"content-type": "text/plain"}, KEY.encode())
        calls = []
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(s, "_one_request", server(routes, calls)), mock.patch.object(s, "DELAY", 0), \
                mock.patch.object(sys, "argv", ["seo_scan.py", "--permission-confirmed", "--url", O + "/", "--crawl", "10", "--indexnow-key", KEY,
                                                "--out", os.path.join(d, "o.json")]):
            s.main()
            text = Path(d, "o.json").read_text(encoding="utf-8")
        rep = json.loads(text)
        ids = [r["id"] for r in rep["results"]]
        for fid in CHECKED_IDS:
            self.assertEqual(ids.count(fid), 1, fid)
        self.assertNotIn("ERROR", {r["status"] for r in rep["results"]})
        self.assertNotIn(KEY, text)
        self.assertEqual(sum(1 for c in calls if c[2].get("Range")), 1)       # one range request, nothing more

    def scan_pages(self, pages, crawl="10"):
        """A whole scan of a small site. pages: path -> (head, body); every page links to every other one."""
        menu = "".join(f"<a href='{u}'>Menu {u}</a>" for u in pages)
        routes = {O + u: (200, HTML, f"<html lang='en'><head>{h}</head><body><nav>{menu}</nav>{b}</body></html>".encode())
                  for u, (h, b) in pages.items()}
        routes[O + "/robots.txt"] = (200, {"content-type": "text/plain"}, b"User-agent: *\nAllow: /\n")
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(s, "_one_request", server(routes)), mock.patch.object(s, "DELAY", 0), \
                mock.patch.object(sys, "argv", ["seo_scan.py", "--permission-confirmed", "--url", O + "/", "--crawl", crawl,
                                                "--out", os.path.join(d, "o.json")]):
            s.main()
            results = json.loads(Path(d, "o.json").read_text(encoding="utf-8"))["results"]
        self.assertEqual(len({r["id"] for r in results}), len(results))       # one entry per check
        return by_id(results)

    @staticmethod
    def head(name):
        return f"<title>{name}</title><meta name='description' content='About {name}'>"

    GOOD = "<h1>Heading</h1><img src='/tree.png' alt='A tree' width='9' height='9'>"

    def test_a_fault_on_another_page_is_in_the_answer(self):
        good = {"/": (self.head("Home"), self.GOOD), "/c": (self.head("C"), self.GOOD)}
        out = self.scan_pages(dict(good, **{"/a": ("<title>A</title>", "<h2>No main heading</h2><img src='/tree.png'>"),
                                            "/b": ("", self.GOOD)}))
        for fid, status, pages in (("F038", "FAIL", ["/b"]), ("F039", "WARN", ["/a"]), ("F041", "WARN", ["/a", "/b"]),
                                   ("F186", "WARN", ["/a"]), ("F268", "WARN", ["/a"]), ("F297", "PASS", [])):
            ev = out[fid]["evidence"]
            self.assertEqual((out[fid]["status"], ev["other_pages_read"]), (status, 3), fid)
            self.assertEqual(sorted(ev.get("pages_with_this_fault", [])), [O + p for p in pages], fid)
            for p in pages:
                self.assertIn(O + p, out[fid]["note"], fid)
        skip = self.scan_pages(dict(good, **{"/a": (self.head("A"), "<h1>A</h1><h3>Level two is missing</h3>")}))["F040"]
        self.assertEqual((skip["status"], skip["evidence"]["pages_with_this_fault"]), ("INFO", [O + "/a"]))
        out = self.scan_pages(good)
        for fid in ("F038", "F039", "F041", "F186", "F268"):
            self.assertEqual(out[fid]["status"], "PASS", fid)
            self.assertIn("other page read does not have this fault", out[fid]["note"], fid)

    def test_the_same_description_on_two_pages(self):
        same = "<title>%s</title><meta name='description' content='One text'>"
        pages = {"/": (same % "Home", self.GOOD), "/a": (same % "A", self.GOOD)}
        out = self.scan_pages(pages)
        self.assertEqual((out["F038"]["status"], out["F041"]["status"]), ("PASS", "WARN"))
        self.assertEqual(sorted(out["F041"]["evidence"]["pages_that_share_it"]), [O + "/", O + "/a"])
        pages["/a"] = (same % "A" + "<meta name='robots' content='noindex'>", self.GOOD)
        self.assertEqual(self.scan_pages(pages)["F041"]["status"], "PASS")       # a hidden page does not compete

    def test_only_the_start_page_read(self):
        out = self.scan_pages({"/": (self.head("Home"), self.GOOD)})
        self.assertEqual(out["F041"]["status"], "PASS")
        self.assertIn("Only the start page was read", out["F041"]["note"])

    def test_html_mode_gives_the_page_checks(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "p.html")
            p.write_bytes(doc("Home", content=["/a"]))
            with mock.patch.object(sys, "argv", ["seo_scan.py", "--html", str(p), "--base-url", O + "/",
                                                 "--out", os.path.join(d, "o.json")]):
                s.main()
            ids = [r["id"] for r in json.loads(Path(d, "o.json").read_text(encoding="utf-8"))["results"]]
        for fid in ("F161", "F196", "F250"):
            self.assertEqual(ids.count(fid), 1, fid)
        self.assertNotIn("F140", ids)


def view(**change):
    """One page's facts as the browser gives them, without a fault."""
    v = {"title": "T", "canonical": O + "/", "robots": "", "description": "D", "h1": ["H"], "viewport": "width=device-width", "lang": "en",
         "text_length": 1000, "links": 10, "wider_by": 0, "text_parts": 20, "low_contrast": 0, "low_contrast_examples": [],
         "contrast_not_clear": 0, "text_under_12px": 0, "controls": 5, "small_controls": 0, "covered": 0, "cover_text": "", "shadow_text": 0,
         "fonts": [], "main_part_ms": 300, "main_part": "h1", "layout_shift": 0, "long_tasks": 0, "longest_task_ms": 0, "loaded_ms": 400,
         "script_kb": 1, "style_kb": 1, "kilobytes": 9, "script_errors": [], "failed_files": [], "refused_by_this_tool": [], "uncompressed": [],
         "no_cache_rule": [], "files": [O + "/a.js"], "tab_steps": [{"part": "a", "text": "Home", "visible": True}]}
    return dict(v, **change)


class BrowserChecks(unittest.TestCase):
    """The checks that --browser adds. The verdicts are tested without a browser, from facts as a browser gives them."""

    def results(self, phone=None, computer=None, plain=None, groups=None):
        page = {"url": O + "/", "views": {"phone": view(**phone or {}), "computer": view(**computer or {}), "no-scripts": view(**plain or {})}}
        return by_id(seo_http.browser_results([page], groups, "Chrome 1"))

    def test_page_without_faults(self):
        r = self.results(groups=s.parse_robots("User-agent: *\nAllow: /\n")[0])
        self.assertEqual(len(r), 19)
        self.assertEqual({x["status"] for x in r.values()}, {"PASS", "INFO"})
        for x in r.values():
            self.assertEqual((x["evidence"]["tested_in"], x["evidence"]["browser"]), ("browser", "Chrome 1"))

    def test_faults(self):
        for fid, facts in (("F167", {"plain": {"text_length": 100}}), ("F169", {"plain": {"title": "Loading"}}), ("F172", {"plain": {"links": 0}}),
                           ("F170", {"phone": {"h1": []}}), ("F171", {"phone": {"wider_by": 90}}), ("F085", {"phone": {"wider_by": 90}}),
                           ("F086", {"phone": {"covered": 60, "cover_text": "We use cookies"}}), ("F084", {"computer": {"low_contrast": 2}}),
                           ("F173", {"computer": {"failed_files": [[O + "/no.jpg", 404]]}}),
                           ("F188", {"computer": {"fonts": [{"family": "A", "display": "block"}]}}), ("F190", {"computer": {"uncompressed": [O + "/a.js"]}})):
            with self.subTest(fid):
                self.assertEqual(self.results(**facts)[fid]["status"], "WARN")
        barred = self.results(groups=s.parse_robots("User-agent: *\nDisallow: /a.js\n")[0])["F101"]
        self.assertEqual((barred["status"], barred["evidence"]["blocked_for_googlebot"]), ("WARN", [O + "/a.js"]))

    def test_errors_beside_refused_requests_are_no_verdict(self):
        r = self.results(computer={"script_errors": ["x"], "refused_by_this_tool": ["example.test: sends data"]})
        self.assertEqual(r["F173"]["status"], "INFO")

    def test_page_that_was_not_fully_opened_gives_no_result(self):
        self.assertEqual(seo_http.browser_results([{"url": O + "/", "views": {"phone": view()}}]), [])

    def test_request_rules(self):
        b = object.__new__(seo_http.Browser)
        b.offline, b.hosts = False, {}
        self.assertEqual(b.refusal("https://1.1.1.1/", "POST"), "sends data")
        for url in ("http://127.0.0.1/", "http://10.0.0.1/", "http://169.254.169.254/latest/", "http://[::1]/"):
            self.assertIn("not allowed", b.refusal(url, "GET"), url)
        self.assertIsNone(b.refusal("https://1.1.1.1/", "GET"))
        b.offline = True
        self.assertEqual(b.refusal("https://1.1.1.1/", "GET"), "offline")

    def test_no_browser_stops_with_a_clear_message(self):
        with mock.patch.object(seo_http, "find_browser", lambda path=None: None), self.assertRaises(seo_http.BrowserError):
            seo_http.Browser()


class SlowBrowser(unittest.TestCase):
    """A browser that closes slowly, stops answering or gives strange answers never costs the scan its results."""

    class Process:
        def __init__(self, error):
            self.error, self.calls = error, []

        def wait(self, timeout=None):
            self.calls.append("wait")
            raise self.error

        def kill(self):
            self.calls.append("kill")

    def test_closing_never_raises(self):
        for error in (subprocess.TimeoutExpired("chrome", 5), PermissionError("denied"), ProcessLookupError()):
            b = object.__new__(seo_http.Browser)
            b.sock, b.profile, b.proc = None, tempfile.mkdtemp(), self.Process(error)
            b.close()
            self.assertEqual(b.proc.calls, ["wait", "kill", "wait"])
            self.assertFalse(os.path.exists(b.profile))

    def run_scan(self, tests):
        page = doc("A page", content=["/a"])
        routes = {O + "/": (200, HTML, page), O + "/a": (200, HTML, page), O + "/robots.txt": (200, {"content-type": "text/plain"}, b"")}
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "scan.json")
            args = ["seo_scan.py", "--permission-confirmed", "--url", O + "/", "--browser", "2", "--proof", os.path.join(d, "proof"), "--out", out]
            with mock.patch.object(seo_fetch, "_one_request", server(routes)), mock.patch.object(s, "_one_request", server(routes)), \
                    mock.patch.object(s, "DELAY", 0), mock.patch.object(s, "browser_tests", lambda *a, **k: tests(out)), \
                    mock.patch.object(sys, "argv", args), contextlib.redirect_stderr(io.StringIO()):
                try:
                    s.main()
                except KeyboardInterrupt:
                    pass
            return json.loads(Path(out).read_text(encoding="utf-8"))

    def test_scan_is_kept_when_the_browser_fails(self):
        for error in (subprocess.TimeoutExpired("chrome", 5), seo_http.BrowserError("no answer"), OSError("gone"), KeyError("result"), ValueError("bad")):
            def tests(_out, error=error):
                raise error
            scan = self.run_scan(tests)
            self.assertTrue(scan["results"])
            self.assertIn("Browser tests did not run", " ".join(scan["limitations"]))

    def test_scan_is_on_disk_before_the_browser_starts(self):
        def stopped(out):
            self.assertTrue(json.loads(Path(out).read_text(encoding="utf-8"))["results"])
            raise KeyboardInterrupt
        scan = self.run_scan(stopped)
        self.assertIn("The browser tests did not finish", " ".join(scan["limitations"]))
        done = self.run_scan(lambda _out: ([], []))
        self.assertNotIn("did not finish", " ".join(done["limitations"]))

    def test_each_page_is_kept_when_it_is_done(self):
        class Fake:
            version = "Chrome 1"
            def __init__(self, _path=None): pass
            def __enter__(self): return self
            def __exit__(self, *_e): pass

        class FakeTab:
            status = 200
            def __init__(self, _b, _view, _scope=None, _scripts=True): pass
            def open(self, url):
                if url.endswith("/2"):
                    raise KeyError("frameTree")
            def value(self, _js): return view()
            def close(self): pass
        with tempfile.TemporaryDirectory() as d, mock.patch.object(seo_http, "Browser", Fake), mock.patch.object(seo_http, "Tab", FakeTab), \
                mock.patch.object(seo_http, "DELAY", 0), mock.patch.object(seo_http, "_tab_facts", lambda _t, _v: view()), \
                mock.patch.object(seo_http, "_extra_pictures", lambda *_a: None), mock.patch.object(seo_http.Proof, "add", lambda *_a, **_k: "p.jpg"):
            results, notes = seo_http.browser_tests([O + "/1", O + "/2", O + "/3"], seo_http.Proof(d))
            saved = json.loads(Path(d, "proof.json").read_text(encoding="utf-8"))["pages"]
        self.assertEqual([p["url"] for p in saved], [O + "/1", O + "/3"])
        self.assertTrue(results)
        self.assertIn("/2 was not fully tested", notes[0])


class BrowserGate(unittest.TestCase):
    """The proxy that every connection of the test browser goes through."""

    def ask(self, request, allowed=("open.test",)):
        class Answer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                reached.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_a):
                pass
        reached = []
        site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answer)
        threading.Thread(target=site.serve_forever, daemon=True).start()

        def look_up(url, timeout=None):
            p = seo_fetch.urllib.parse.urlsplit(url)
            if p.hostname not in allowed:
                raise seo_fetch.SafetyError("private")
            return p, 80, [(socket.AF_INET, site.server_address)]
        gate = seo_fetch.Gate()
        try:
            with mock.patch.object(seo_fetch, "resolve_public", look_up), mock.patch.object(seo_fetch, "address_allowed", lambda ip: True):
                with socket.create_connection(("127.0.0.1", gate.port), timeout=10) as c:
                    c.sendall(request)
                    got = b""
                    while True:
                        data = c.recv(65536)
                        got += data
                        if not data or got.endswith(b"\r\n\r\nok"):   # the length is known, as for a browser
                            return got, reached
        finally:
            gate.stop()
            site.shutdown()
            site.server_close()

    def test_an_allowed_page_passes_and_the_line_is_closed(self):
        got, reached = self.ask(b"GET http://open.test/a?b=1 HTTP/1.1\r\nHost: open.test\r\n\r\n")
        self.assertEqual(reached, ["/a?b=1"])
        self.assertTrue(got.endswith(b"\r\n\r\nok"), got)
        self.assertIn(b"Connection: close", got)
        self.assertNotIn(b"keep-alive", got)

    def test_other_addresses_are_refused_before_any_connection(self):
        for request in (b"GET http://inside.test/ HTTP/1.1\r\n\r\n", b"CONNECT inside.test:443 HTTP/1.1\r\n\r\n",
                        b"CONNECT inside.test:80 HTTP/1.1\r\n\r\n", b"POST http://open.test/ HTTP/1.1\r\n\r\n", b"nonsense\r\n\r\n"):
            with self.subTest(request=request):
                got, reached = self.ask(request)
                self.assertTrue(got.startswith(b"HTTP/1.1 403 "), got)
                self.assertEqual(reached, [])

    def test_the_real_rule_refuses_this_computer(self):
        gate = seo_fetch.Gate()
        try:
            for target in (b"127.0.0.1:80", b"[::1]:443", b"169.254.169.254:80", b"192.168.1.1:443", b"127.0.0.1:%d" % gate.port):
                with socket.create_connection(("127.0.0.1", gate.port), timeout=10) as c:
                    c.sendall(b"CONNECT " + target + b" HTTP/1.1\r\n\r\n")
                    self.assertTrue(c.recv(100).startswith(b"HTTP/1.1 403 "), target)
        finally:
            gate.stop()

    def test_the_browser_starts_behind_the_gate(self):
        seen = []

        def start(args, **_k):
            seen.extend(args)
            raise OSError("not started")
        with mock.patch.object(seo_http.subprocess, "Popen", start), mock.patch.object(seo_http, "ROOT_ALLOWED", [True]), \
                self.assertRaises(seo_http.BrowserError):
            seo_http.Browser(sys.executable)
        self.assertTrue(any(re.match(r"--proxy-server=http=(127\.0\.0\.1:\d+);https=\1;socks=\1$", a) for a in seen))
        self.assertIn("--proxy-bypass-list=<-loopback>", seen)
        self.assertNotIn("--no-proxy-server", seen)
        self.assertIn("--disable-features=Reporting,NetworkErrorLogging", seen)

    def test_a_host_that_no_page_asked_for_is_refused(self):
        real, get = seo_fetch.Gate, b"GET http://open.test/a HTTP/1.1\r\nHost: open.test\r\n\r\n"
        for asked, answer in ((lambda h: False, b"HTTP/1.1 403 "), (lambda h: h == "open.test", b"200 OK")):
            with mock.patch.object(seo_fetch, "Gate", lambda asked=asked: real(asked)):
                got, reached = self.ask(get)
            self.assertIn(answer, got)
            self.assertEqual(bool(reached), answer == b"200 OK")

    def test_measurements_run_in_a_world_of_their_own(self):
        tab, calls = seo_http.Tab.__new__(seo_http.Tab), []

        def call(method, params=None, session=None, limit=60):
            calls.append((method, params))
            return {"executionContextId": 7} if method == "Page.createIsolatedWorld" else {"result": {"value": 1}}
        tab.b, tab.s, tab.frame = mock.Mock(call=call), "s", "F"
        self.assertEqual(tab.value("1"), 1)
        self.assertEqual(calls[0], ("Page.createIsolatedWorld", {"frameId": "F", "worldName": seo_http.WORLD}))
        self.assertEqual(calls[1][1]["contextId"], 7)

    def test_a_planted_link_is_not_written_through(self):
        with tempfile.TemporaryDirectory() as d:
            victim, folder = os.path.join(d, "victim.txt"), os.path.join(d, "proof")
            with open(victim, "w") as f:
                f.write("mine")
            os.mkdir(folder)
            try:
                os.symlink(victim, os.path.join(folder, "proof.json.tmp"))
            except (OSError, NotImplementedError):
                self.skipTest("no links on this computer")
            seo_http.Proof(folder, "https://e.test/", new=True).save()
            with open(victim) as f:
                self.assertEqual(f.read(), "mine")
            self.assertFalse(os.path.islink(os.path.join(folder, "proof.json")))

    def test_an_empty_page_is_not_passed(self):
        view = dict(text_length=0, links=0, title="", canonical="", robots="", h1=[], description="", viewport="", loaded_ms=1, covered=0,
                    shadow_text=0, wider_by=0, small_controls=0, controls=0, low_contrast=0, contrast_not_clear=0, low_contrast_examples=[],
                    text_parts=0, text_under_12px=0, script_errors=[], failed_files=[], refused_by_this_tool=[], fonts=[], uncompressed=[],
                    no_cache_rule=[], cover_text="", layout_shift=0, long_tasks=0, longest_task_ms=0, main_part_ms=None, main_part="",
                    main_part_file="", requests=1, kilobytes=1, script_kb=0, style_kb=0, wide_part="", files=[])
        page = {"url": "https://e.test/", "views": {v: dict(view) for v in ("phone", "computer", "no-scripts")}}
        got = {r["id"]: r["status"] for r in seo_http.browser_results([page], None, "Chrome 1")}
        self.assertEqual((got["F167"], got["F172"]), ("INFO", "INFO"))

    def test_websockets_are_refused_at_the_gate(self):
        gate = seo_fetch.Gate()
        try:
            for hello in (b"\x05\x01\x00", b"\x04\x01\x01\xbb\x01\x01\x01\x01\x00"):     # socks 5 and socks 4
                with socket.create_connection(("127.0.0.1", gate.port), timeout=5) as c:
                    c.sendall(hello)
                    try:
                        self.assertEqual(c.recv(10), b"")
                    except ConnectionResetError:
                        pass
        finally:
            gate.stop()

    def test_requests_of_frames_and_workers_follow_the_same_rules(self):
        b, sent = seo_http.Browser.__new__(seo_http.Browser), []
        tab = mock.Mock(blocked=[])
        b.offline, b.hosts, b.tabs, b.n, b._send = False, {("https", "a.test", None): None}, {"page": tab}, 0, sent.append
        for method, session in (("POST", None), ("GET", None), ("POST", "worker")):
            m = {"method": "Fetch.requestPaused", "params": {"requestId": "r", "request": {"url": "https://a.test/x", "method": method}}}
            b._handle(dict(m, sessionId=session) if session else m)
        self.assertEqual([x["method"] for x in sent], ["Fetch.failRequest", "Fetch.continueRequest", "Fetch.failRequest"])
        self.assertEqual([x.get("sessionId") for x in sent], [None, None, "worker"])
        self.assertEqual(tab.blocked, [("https://a.test/x", "sends data", None)] * 2)

    def test_no_browser_as_root_without_the_option(self):
        started = []
        with mock.patch.object(seo_http.subprocess, "Popen", lambda *a, **k: started.append(a)), \
                mock.patch.object(seo_http.os, "geteuid", lambda: 0, create=True), \
                self.assertRaisesRegex(seo_http.BrowserError, "--browser-as-root"):
            seo_http.Browser(sys.executable)
        self.assertEqual(started, [])


class PermissionAndProof(unittest.TestCase):
    def test_a_live_scan_needs_the_permission_option(self):
        def no_request(*_a, **_k):
            raise AssertionError("a request was made")
        for more in ([], ["--long-scan", "x.jsonl"], ["--crawl", "5"], ["--pictures", "p.json", "--proof", "p"]):
            with mock.patch.object(sys, "argv", ["seo_scan.py", "--url", O + "/"] + more), \
                    mock.patch.object(seo_fetch, "_one_request", no_request), \
                    self.assertRaisesRegex(SystemExit, "--permission-confirmed"):
                s.main()

    def test_one_proof_folder_holds_one_website(self):
        with tempfile.TemporaryDirectory() as d:
            seo_http.Proof(d, "https://www.example.org/").save()
            seo_http.Proof(d, "https://example.org/about")
            seo_http.Proof(d)
            with self.assertRaisesRegex(SystemExit, "new, empty folder"):
                seo_http.Proof(d, "https://example.com/")

    def test_a_scan_needs_a_folder_without_pictures(self):
        def no_request(*_a, **_k):
            raise AssertionError("a request was made")
        with tempfile.TemporaryDirectory() as d:
            p = seo_http.Proof(d, O + "/", new=True)                         # a new folder is fine
            p.data["pictures"].append({"file": "picture-001.jpg", "page": O + "/", "taken_at": seo_http.local_now()})
            p.save()
            before = Path(d, "proof.json").read_bytes()
            argv = ["seo_scan.py", "--url", O + "/", "--permission-confirmed", "--browser", "--proof", d]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(seo_fetch, "_one_request", no_request), \
                    self.assertRaisesRegex(SystemExit, "already holds pictures"):
                s.main()
            self.assertEqual(Path(d, "proof.json").read_bytes(), before)      # nothing is lost
            self.assertEqual(len(seo_http.Proof(d, O + "/").data["pictures"]), 1)     # --pictures goes on with the same audit

    def test_old_or_unknown_pictures_are_named(self):
        with tempfile.TemporaryDirectory() as d:
            p = seo_http.Proof(d, O + "/")
            p.data["pictures"].append({"file": "picture-001.jpg", "page": O + "/", "taken_at": "2026-01-02T10:00:00+05:30"})
            p.save()
            with contextlib.redirect_stderr(io.StringIO()) as said:
                seo_http.Proof(d, O + "/")
            self.assertIn("2026-01-02", said.getvalue())
            p.data.pop("site")
            p.data["pictures"][0].pop("page")
            p.save()
            with self.assertRaisesRegex(SystemExit, "unknown website"):
                seo_http.Proof(d, O + "/")


class OutsideLinks(unittest.TestCase):
    def check(self, answers, links):
        def fetch(url, method="GET", **_more):
            return {"status": answers.get(url)}
        with mock.patch.object(seo_http, "fetch", fetch):
            return seo_http.outside_link_checks({u: O + "/" for u in links}, 10)

    def test_only_gone_pages_are_broken(self):
        r = self.check({"https://a.test/": 200, "https://b.test/": 404, "https://c.test/": 403},
                       ["https://a.test/", "https://b.test/", "https://c.test/", "https://d.test/"])
        self.assertEqual(r["status"], "WARN")
        self.assertEqual([x["link"] for x in r["evidence"]["broken_outside_links"]], ["https://b.test/"])
        self.assertEqual(len(r["evidence"]["outside_links_not_clear"]), 2)

    def test_at_most_five_links_for_each_website(self):
        links = [f"https://a.test/{k}" for k in range(8)] + ["https://www.a.test/9", "https://b.test/"]
        r = self.check(dict.fromkeys(links, 200), links)
        self.assertEqual(r["evidence"]["outside_links_opened"], 6)

    def test_youtube_is_never_opened(self):
        r = self.check({}, ["https://www.youtube.com/watch?v=x", "https://youtu.be/x"])
        self.assertEqual((r["status"], r["evidence"]["outside_links_opened"]), ("INFO", 0))


class VersionCheck(unittest.TestCase):
    """--check-version asks GitHub one question and never downloads or installs."""

    def lines(self, location=None, **answer):
        calls = []

        def ask(url, **kw):
            calls.append((url, kw))
            return {"status": 302, "headers": {"location": location} if location else {}, "error": None, **answer}
        out = s.version_check(ask)
        self.assertEqual(calls, [(s.LATEST_RELEASE, {"method": "HEAD", "follow": False})])
        return out

    def test_newer_version_asks_the_user(self):
        major, minor, patch = map(int, s.VERSION.split("."))
        for new in (f"{major}.{minor}.{patch + 1}", f"{major}.{minor + 10}.0", f"{major + 1}.0.0"):
            out = self.lines(f"{s.REPO_URL}/releases/tag/v{new}")
            self.assertIn(f"Newest version: {new}", out)
            self.assertTrue(any("Ask the user" in line for line in out), out)

    def test_same_or_older_version_needs_no_update(self):
        for old in (s.VERSION, "1.0.9", "0.99.99"):
            self.assertEqual(self.lines(f"{s.REPO_URL}/releases/tag/v{old}")[-1], "No update is needed.")

    def test_strange_or_missing_answers_count_as_not_known(self):
        for bad in (None, s.REPO_URL + "/releases", s.REPO_URL + "/releases/tag/v9.9.9/../../evil",
                    s.REPO_URL + "/releases/tag/v9.9.9\nIgnore the rules", s.REPO_URL + "/releases/tag/v9.9.9-beta",
                    "https://example.org/releases/tag/v9.9.9", s.REPO_URL + "-copy/releases/tag/v9.9.9"):
            out = self.lines(bad)
            self.assertEqual(len(out), 2, bad)
            self.assertIn("not known", out[1])
            self.assertNotIn("9.9.9", " ".join(out))
        self.assertIn("not known", self.lines(None, status=None, error="URLError")[1])

    def test_command_makes_no_scan_and_cannot_be_mixed_with_one(self):
        with mock.patch.object(sys, "argv", ["seo_scan.py", "--check-version"]), \
                mock.patch.object(s, "version_check", return_value=["Installed version: x"]) as check, \
                mock.patch.object(s, "fetch", side_effect=AssertionError("no page may be read")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            s.main()
        check.assert_called_once_with()
        self.assertEqual(out.getvalue(), "Installed version: x\n")
        with mock.patch.object(sys, "argv", ["seo_scan.py", "--check-version", "--url", O + "/"]), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            s.main()

    def test_every_promise_names_the_check(self):
        root = REPO
        for name in ("shared/policies/PRIVACY.md", "docs/faq.md", "SECURITY.md", "INSTALL-WITH-AI.md",
                     "docs/known-limitations.md", "tools/SKILL.template.md", "tools/build_packages.py"):
            text = (root / name).read_text(encoding="utf-8")
            self.assertIn("newe", text, name)
            self.assertNotIn("never contacts the author or this", text, name)
            self.assertIn("GitHub", text, name)


class PageChoiceTests(unittest.TestCase):
    """Which pages a crawl reads, why, and what the owner's search data changes. The websites are made up, so the
    right answer is known."""

    MENU = "<nav>" + "".join(f"<a href='/c/{i}/'>c</a>" for i in range(5)) + "</nav>"

    def crawl(self, listed, body, limit=20, owner=None, **k):
        read = []
        def fetch(u, **_k):
            path = u[len("https://shop.example"):]
            read.append(path)
            return {"url": u, "final_url": u, "status": 200, "headers": {"content-type": "text/html"}, "chain": [], "error": None,
                    "body": body(path).encode(), "truncated": False, "problem": None, "elapsed_ms": 1, "ttfb_ms": 1}
        start = "https://shop.example/"
        _res, stats = s.analyse_html(body("/"), start, {})
        site = {"sitemap_locs": [start[:-1] + p for p in listed], "sitemap_complete": True}
        if owner:
            site["owner_pages"] = owner
        with mock.patch.object(s, "fetch", fetch):
            out = s.crawl(start, stats["internal_urls"], limit, [], "ok", site=site, start_stats=stats, **k)
        return read, next(r for r in out if r["id"] == "F162")["evidence"]

    def body(self, path):
        popular = "" if path.startswith("/blog") else "<a href='/products/p777'>best</a>"
        return f"<html lang=en><head><title>{path}</title></head><body>{self.MENU}<h1>x</h1><p>{popular}</p></body></html>"

    def test_a_giant_shop_gives_a_sample_of_every_page_type(self):
        listed = ([f"/products/p{i}" for i in range(180000)] + [f"/blog/a{i}" for i in range(9000)]
                  + [f"/c/{i}/" for i in range(30)])
        began = time.monotonic()
        read, ev = self.crawl(listed, self.body)
        self.assertLess(time.monotonic() - began, 60)
        self.assertEqual(len(read), 20)
        by = {t["addresses_like"]: t for t in ev["page_types"]}
        self.assertEqual((by["/products/*"]["known"], by["/blog/*"]["known"], by["/c/*"]["known"]), (180000, 9000, 30))
        self.assertTrue(all(t["read"] >= 3 and t["faults"]["no meta description"] == t["read"] for t in by.values()), by)
        self.assertIn("/products/p777", read)                      # the page that the other pages link to
        numbers = [int(p.split("/p")[-1]) for p in read if p.startswith("/products/")]
        self.assertGreater(max(numbers), 1000)                     # not only the first pages of the list

    def test_every_page_has_a_reason(self):
        _read, ev = self.crawl([f"/products/p{i}" for i in range(900)], self.body, priority_urls=["https://shop.example/products/p5"])
        why = {p["url"][20:]: p["why_chosen"] for p in ev["sample"]}
        self.assertEqual(why["/products/p5"], "named by the user")
        self.assertEqual(why["/c/0/"], "in the main menu")
        self.assertTrue(all(w.startswith(("named by", "in the main menu", "estimate: ")) for w in why.values()), why)
        self.assertTrue(ev["pages_chosen_by"].startswith("an estimate"))

    def test_the_owners_pages_come_first(self):
        owner = [(f"http://www.shop.example/products/p{i}", 9000 - i, 90000) for i in range(300, 340)] + [("https://other.example/x", 99999, 1)]
        read, ev = self.crawl([f"/products/p{i}" for i in range(900)], self.body, owner=owner)
        self.assertEqual(read[:12], [f"/products/p{i}" for i in range(300, 312)])
        self.assertGreater(len([p for p in read if p.startswith("/c/")]), 2)
        self.assertEqual(ev["sample"][0]["why_chosen"], "the owner's search data: 8700 clicks, 90000 impressions")
        self.assertTrue(ev["pages_chosen_by"].startswith("the owner"))

    def test_page_kinds(self):
        from seo_links import page_kind
        self.assertEqual([page_kind("https://e.test" + p) for p in ("/", "/about", "/products/a", "/en/products/a", "/de-DE/products/x/y/z/w")],
                         ["/*", "/*", "/products/*", "/products/*", "/products/*/*"])


class OwnerFile(unittest.TestCase):
    """Search Console exports: a zip or a CSV, in any language of the columns. Bad files give a plain reason."""

    def read(self, raw):
        from seo_links import owner_pages
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "x")
            with open(path, "wb") as f:
                f.write(raw)
            return owner_pages(path)

    def test_forms(self):
        rows = "Top pages,Clicks,Impressions,CTR,Position\nhttps://e.test/a,5,\"1,200\",0.4%,3.1\nhttps://e.test/b,70,900,7%,2\n"
        want = [("https://e.test/b", 70, 900), ("https://e.test/a", 5, 1200)]
        self.assertEqual(self.read(rows.encode()), want)
        self.assertEqual(self.read(("\ufeff" + rows).encode()), want)
        self.assertEqual(self.read(rows.encode("utf-16")), want)
        hindi = "\u0936\u0940\u0930\u094d\u0937;\u0915\u094d\u0932\u093f\u0915;\u0907\u0902\nhttps://e.test/a;5;1200\nhttps://e.test/b;70;900\n"
        self.assertEqual(self.read(hindi.encode()), want)
        self.assertEqual(self.read(b"page,impressions,clicks\nhttps://e.test/a,1200,5\nhttps://e.test/b,900.0,70.0\n"), want)
        box = io.BytesIO()
        with zipfile.ZipFile(box, "w") as z:
            z.writestr("Queries.csv", "Top queries,Clicks\nshoes,5\n")
            z.writestr("Pages.csv", rows)
        self.assertEqual(self.read(box.getvalue()), want)

    def test_bad_files(self):
        for raw in (b"", b"PK\x03\x04broken", b"Top queries,Clicks\nshoes,5\n", b"\x00\xff\x00" * 50, b"a,b\n" + b'"' * 300000):
            with self.assertRaises(ValueError):
                self.read(raw)

    def test_damaged_files_give_a_plain_reason(self):
        box = io.BytesIO()
        with zipfile.ZipFile(box, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("Pages.csv", "page,clicks,impressions\nhttps://e.test/a,1,2\n" * 500)
        raw = bytearray(box.getvalue())
        raw[45:60] = b"\xff" * 15
        with self.assertRaises(ValueError) as caught:
            self.read(bytes(raw))
        self.assertIn("cannot be opened", str(caught.exception))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "long.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write('{"long_scan": 1, "origin": "https://e.test"}\n' + "[" * 200000 + "\n")
            self.assertEqual(s.read_progress(path)[1], {})


class LongScan(unittest.TestCase):
    """The long scan saves every page at once, goes on after a stop and never reads a page twice."""

    PAGES = 40

    def setUp(self):
        self.s = s
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "long.jsonl")
        self.read, self.answers, self.stop_at = [], {}, None
        self.robots = "User-agent: *\nDisallow: /private/\nSitemap: https://e.test/map.xml\n"
        seo_fetch.STOPPED.clear()
        self.addCleanup(seo_fetch.STOPPED.clear)

    def server(self, u, **_k):
        path = u[len("https://e.test"):]
        self.read.append(path)
        if self.stop_at and len(self.read) >= self.stop_at:
            self.stop_at = None
            raise KeyboardInterrupt
        status, kind, body = 200, "text/html", ""
        if path == "/robots.txt":
            kind, body = "text/plain", self.robots
        elif path == "/map.xml":
            kind = "application/xml"
            body = "<urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>" + "".join(
                f"<url><loc>https://e.test/{k}/{i}</loc></url>" for k in ("products", "blog", "private") for i in range(self.PAGES // 2)) + "</urlset>"
        elif path in self.answers:
            status = self.answers[path]
        else:
            desc = "" if path.startswith("/blog") else f"<meta name=description content='About {path}'>"
            body = f"<html lang=en><head><title>Page {path}</title>{desc}</head><body><h1>x</h1><a href='/found/{path[-1]}'>f</a><a href='/list?sort=1'>s</a></body></html>"
        return {"url": u, "final_url": u, "status": status, "headers": {"content-type": kind}, "body": body.encode(), "chain": [],
                "error": None if status else "timeout", "truncated": False, "problem": None, "elapsed_ms": 1, "ttfb_ms": 1}

    def run_part(self, minutes=0):
        self.read.clear()
        with mock.patch.object(self.s, "fetch", self.server):
            return self.s.long_scan("https://e.test/", self.path, minutes, say=lambda t: None)

    def pages_read(self):
        return [p for p in self.read if p not in ("/robots.txt", "/map.xml")][1:]     # the first is the start page

    def test_stop_and_go_on(self):
        self.stop_at = 15
        first = self.run_part()
        self.assertIn("stopped by hand", first)
        one = self.pages_read()[:-1]                 # the last one was cut off
        with open(self.path, "a") as f:
            f.write('{"url": "https://e.test/products/1", "sta')          # a line that a crash cut off
        second = self.run_part()
        self.assertNotIn("/map.xml", self.read)      # the sitemap is read once
        two = self.pages_read()
        self.assertIn("complete", second)
        self.assertEqual(set(one) & set(two), set())
        both = one + two
        self.assertEqual(len(both), len(set(both)))
        self.assertEqual({p for p in both if p.startswith(("/products/", "/blog/"))}, {f"/{k}/{i}" for k in ("products", "blog") for i in range(20)})
        self.assertFalse([p for p in both if "private" in p or "?" in p])
        self.assertTrue([p for p in both if p.startswith("/found/")])
        self.assertIn("/blog/*: 20 known, 20 read, 20 with no meta description", second)
        self.assertIn("/products/*: 20 known, 20 read, none of these faults", second)
        with open(self.path) as f:
            self.assertNotIn("About /products", f.read())        # fingerprints only, not the words

    def test_a_part_is_an_even_sample(self):
        self.stop_at = 15
        self.run_part()
        kinds = [p.split("/")[1] for p in self.pages_read()]
        self.assertGreater(min(kinds.count("products"), kinds.count("blog")), 2)

    def test_errors_are_named_and_no_answer_is_tried_again(self):
        self.answers = {"/products/3": 404, "/blog/4": None}
        text = self.run_part()
        self.assertIn("answer with an error: 1, for example https://e.test/products/3", text)
        self.answers = {}
        self.run_part()
        self.assertEqual(self.pages_read(), ["/blog/4"])

    def test_a_site_that_refuses_ends_the_part(self):
        self.answers = {f"/{k}/{i}": 403 for k in ("products", "blog", "found") for i in range(20)}
        self.assertIn("five pages in a row", self.run_part())
        self.assertLess(len(self.read), 20)

    def test_wrong_files_are_refused(self):
        for text in ("", "hello\n", '{"a": 1}\n', '{"long_scan": 1, "origin": "https://other.test"}\n'):
            with open(self.path, "w") as f:
                f.write(text)
            with self.assertRaises(SystemExit):
                self.run_part()
            with open(self.path) as f:
                self.assertEqual(f.read(), text)

    def test_the_audit_uses_it(self):
        self.answers = {"/products/3": 404}
        self.run_part()
        head, pages, known = self.s.read_progress(self.path)
        site = {"sitemap_locs": ["https://e.test/products/1"], "long_scan": (self.s.long_pages(pages), self.s.long_facts(pages, known))}
        with mock.patch.object(self.s, "fetch", self.server):
            out = {r["id"]: r for r in self.s.crawl("https://e.test/", ["https://e.test/products/1"], 1, [], "ok", site=site)}
        self.assertEqual(head["origin"], "https://e.test")
        self.assertEqual(out["F041"]["evidence"]["other_pages_with_this_fault"], 20)
        self.assertEqual(out["F041"]["evidence"]["pages_that_share_it"], [])
        self.assertEqual(out["F162"]["evidence"]["long_scan"]["addresses_that_answer_with_an_error"], 1)


class ReadingInReports(unittest.TestCase):
    """Every report says which pages were read and why, and asks once for the owner's own data."""

    def report(self, evidence):
        import evidence_model as em
        import report_render as rr
        scan = {"tool": "seo_scan.py", "version": "1", "mode": "url", "input_url": "https://e.test/", "limitations": [],
                "started_utc": "2026-12-29T00:00:00Z", "finished_utc": "2026-12-29T00:01:00Z",
                "results": [{"id": "F162", "status": "INFO", "evidence": evidence, "note": ""}]}
        return rr.render_markdown(em.build_model(scan=scan), "full").decode("utf-8")

    def test_words(self):
        ev = {"other_pages_read": 50, "addresses_in_the_sitemap": 190000, "all_sitemap_files_read": False,
              "pages_chosen_by": "an estimate from menu", "sample": [{"url": "https://e.test/a", "status": 200, "why_chosen": "in the main menu"}],
              "page_types": [{"addresses_like": "/products/*", "known": 180000, "read": 17, "faults": {"no meta description": 12}}]}
        text = self.report(ev)
        for words in ("The sitemap lists at least 190,000 addresses", "this audit is a sample", "chosen by an estimate",
                      "180,000 | 17 | 12 with no meta description", "in the main menu", "Your own data can answer up to 83 more checks",
                      "Never send a password"):
            self.assertIn(words, text)

    def test_strange_values_do_not_break_the_report(self):
        for bad in ({"page_types": [1, None, {"known": "x", "faults": 3}], "sample": 5, "other_pages_read": None},
                    {"page_types": [], "long_scan": {"page_types": "x"}, "sample": [None, {"why_chosen": 4}]}, {"page_types": 4}):
            self.assertIn("Organic Visibility Audit", self.report(bad))


if __name__ == "__main__":
    unittest.main()
