# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Tests for the scope check before every request, official HTTPS-only freshness checks, DNS inside the time limit,
and documents that match the code.

The redirect tests count the addresses actually contacted, not only the results accepted. No network access.
"""
import json
import pathlib
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "shared" / "scripts"))
sys.path.insert(0, str(REPO / "tools"))

import seo_scan as s        # noqa: E402
import source_watch as sw   # noqa: E402


def fake_server(routes, calls):
    """_one_request stand-in: routes maps address -> (status, headers, body). Records every address contacted."""
    def one(url, method, max_bytes):
        calls.append(url)
        st, hd, body = routes.get(url, (404, {"content-type": "text/html"}, b"missing"))
        return st, hd, body, False, None, 1, 1
    return one


class ScopeBeforeEveryRequest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.p = [mock.patch.object(s, "DELAY", 0)]
        for p in self.p:
            p.start()

    def tearDown(self):
        for p in self.p:
            p.stop()

    def test_redirect_off_site_is_reported_not_fetched(self):
        routes = {"https://e.test/a": (301, {"location": "https://other.test/x"}, b"")}
        with mock.patch.object(s, "_one_request", fake_server(routes, self.calls)):
            r = s.fetch("https://e.test/a", allow=s.same_site_scope("e.test"))
        self.assertTrue(r["out_of_scope"])
        self.assertEqual(self.calls, ["https://e.test/a"], "the off-site address was contacted")

    def test_www_variant_stays_in_scope(self):
        routes = {"https://e.test/": (301, {"location": "https://www.e.test/"}, b""),
                  "https://www.e.test/": (200, {"content-type": "text/html"}, b"ok")}
        with mock.patch.object(s, "_one_request", fake_server(routes, self.calls)):
            r = s.fetch("https://e.test/", allow=s.same_site_scope("e.test"))
        self.assertEqual(r["status"], 200)

    def test_crawl_redirect_to_disallowed_path_is_not_fetched(self):
        g, _ = s.parse_robots("User-agent: *\nDisallow: /private/\n")
        routes = {"https://e.test/a": (302, {"location": "https://e.test/private/x"}, b""),
                  "https://e.test/b": (302, {"location": "https://other.test/y"}, b"")}
        with mock.patch.object(s, "_one_request", fake_server(routes, self.calls)):
            out = s.crawl("https://e.test/", ["https://e.test/a", "https://e.test/b"], 10, g, "ok")
        self.assertEqual(self.calls, ["https://e.test/a", "https://e.test/b"])
        sample = json.dumps(out)
        self.assertIn("robots.txt disallows", sample)
        self.assertIn("another origin", sample)

    def test_sitemap_on_another_host_is_not_fetched(self):
        robots = b"User-agent: *\nAllow: /\nSitemap: https://cdn.other.test/sitemap.xml\n"
        routes = {"https://e.test/robots.txt": (200, {"content-type": "text/plain"}, robots)}
        with mock.patch.object(s, "_one_request", fake_server(routes, self.calls)):
            res, _extra = s.analyse_site("https://e.test", "/")
        self.assertFalse([c for c in self.calls if "other.test" in c], "an off-site sitemap was contacted")
        f107 = [r for r in res if r["id"] == "F107"][0]
        self.assertEqual(f107["status"], "NOT-VERIFIABLE")

    def test_start_page_redirecting_off_site_is_explained(self):
        routes = {"https://e.test/": (301, {"location": "https://elsewhere.test/"}, b"")}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(s, "_one_request", fake_server(routes, self.calls)), \
                mock.patch.object(sys, "argv", ["seo_scan.py", "--permission-confirmed", "--url", "https://e.test/", "--out", str(pathlib.Path(d) / "o.json")]):
            s.main()
            rep = json.loads((pathlib.Path(d) / "o.json").read_text(encoding="utf-8"))
        self.assertEqual(self.calls, ["https://e.test/"])
        self.assertTrue(any("outside the audited site" in x for x in rep["limitations"]))


class FreshnessOnlyOfficialHttps(unittest.TestCase):
    def test_unofficial_or_http_redirect_is_never_contacted(self):
        calls = []
        routes = {"https://developers.google.com/a": (301, {"location": "https://evil.test/a"}, b""),
                  "https://developers.google.com/b": (301, {"location": "http://developers.google.com/b"}, b"")}
        with mock.patch.object(s, "DELAY", 0), mock.patch.object(sw, "RETRY_WAIT", 0), \
                mock.patch.object(s, "_one_request", fake_server(routes, calls)):
            ra = sw.check_one("https://developers.google.com/a", allowed={"developers.google.com"})
            rb = sw.check_one("https://developers.google.com/b", allowed={"developers.google.com"})
        self.assertEqual(calls, ["https://developers.google.com/a", "https://developers.google.com/b"])
        self.assertTrue(ra["out_of_scope"] and rb["out_of_scope"])


class DnsInsideTheTimeLimit(unittest.TestCase):
    def test_slow_dns_stops_at_the_limit(self):
        def slow(*a, **k):
            time.sleep(3)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with mock.patch.object(socket, "getaddrinfo", slow):
            t0 = time.time()
            with self.assertRaises(TimeoutError):
                s.resolve_public("https://e.test/", timeout=0.3)
            self.assertLess(time.time() - t0, 2)


class DocumentsMatchTheCode(unittest.TestCase):
    def test_youtube_owner_checklist_sends_nothing_to_youtube(self):
        privacy = (REPO / "shared" / "policies" / "PRIVACY.md").read_text(encoding="utf-8")
        self.assertIn("Nothing is deleted automatically, except the scripts' own temporary files.", privacy)
        self.assertIn("The owner checklist itself makes no requests to YouTube or Google.", privacy)
        guide = (REPO / "shared" / "references" / "platforms" / "youtube.md").read_text(encoding="utf-8")
        self.assertIn("never call any YouTube or Google API", guide)

    def test_antigravity_workspace_folder(self):
        text = (REPO / "INSTALL-WITH-AI.md").read_text(encoding="utf-8")
        self.assertIn("| Antigravity | `gemini` | `~/.gemini/config/skills/` | `.agents/skills/` |", text)


if __name__ == "__main__":
    unittest.main()
