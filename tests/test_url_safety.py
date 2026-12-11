# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""One address that Python cannot read must never stop a scan.

Addresses such as http://[::1/a (a broken IPv6 host) or https://e.test:abc/
(a port that is not a number) make Python raise ValueError. Page links, iframes, scripts, canonical links, redirects
and plain-text sitemaps read every address with seo_fetch.safe_split,
safe_host or safe_join. These tests feed such addresses into each place. Offline only; synthetic data.
"""
import os
import sys
import unittest
import warnings
from unittest import mock

warnings.simplefilter("ignore", ResourceWarning)
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "shared", "scripts"))
import seo_fetch                       # noqa: E402
import seo_scan as s                   # noqa: E402
from test_scanner_hardening import NS, base_site, mk, page, results, site   # noqa: E402

BAD = ("http://[::1/a", "https://[abc]/b", "https://e.test:abc/c", "https://e.test:99999/d", "http://[::1]:x/e")


class Helpers(unittest.TestCase):
    def test_safe_split_refuses_unreadable_addresses(self):
        for u in BAD:
            self.assertIsNone(seo_fetch.safe_split(u), u)
            self.assertEqual(seo_fetch.safe_host(u), "", u)
        self.assertEqual(seo_fetch.safe_host("HTTPS://WWW.Example.COM/a"), "www.example.com")
        self.assertEqual(seo_fetch.safe_host(None), "")
        self.assertEqual(seo_fetch.safe_join("https://e.test/", "http://[::1/a"), "")
        self.assertEqual(seo_fetch.safe_join("https://e.test/a/", "b"), "https://e.test/a/b")

    def test_origin_of_never_raises(self):
        for u in BAD:
            self.assertIsNone(seo_fetch.origin_of(u), u)


class PageNeverStops(unittest.TestCase):
    def test_every_address_attribute(self):
        for u in BAD:
            html = page(head=f'<link rel="canonical" href="{u}"><link rel="alternate" hreflang="en" href="{u}">'
                             f'<script src="{u}"></script>',
                        body=f'<main><h1>T</h1><a href="{u}">x</a><a href="/ok">ok</a><iframe src="{u}"></iframe>'
                             f'<img src="{u}" alt="a"></main>')
            r = results(html)                       # must not raise
            self.assertEqual(r["F023"]["evidence"]["internal_links"], 1, u)
        r = results(page(), base="http://[::1/a")  # an unreadable page address is not a crash either
        self.assertIn("F023", r)


class RedirectNeverStops(unittest.TestCase):
    def test_unreadable_redirect_target(self):
        def one(url, method, max_bytes):
            return 301, {"location": "http://[::1/a"}, b"", False, None, 1, 1
        with mock.patch.object(s, "_one_request", one), mock.patch.object(s, "DELAY", 0):
            r = s.fetch("https://e.test/")
        self.assertEqual(r["error"], "the redirect target could not be read")

    def test_secret_check_treats_unreadable_as_other_host(self):
        self.assertTrue(seo_fetch._secret_to_other_host("https://e.test/", "http://[::1/a"))


class SitemapsNeverStop(unittest.TestCase):
    def test_text_sitemap_any_letter_case(self):
        info, problem = s.parse_sitemap(b"HTTPS://www.example.com/a\nHttp://www.example.com/b\n")
        self.assertIsNone(problem)
        self.assertEqual(info["locs"], ["HTTPS://www.example.com/a", "Http://www.example.com/b"])
        r = site(base_site(**{"https://www.example.com/sitemap.xml": mk(200, b"HTTPS://www.example.com/a\n")}))
        self.assertEqual((r["F106"]["status"], r["F106"]["evidence"]["relative_urls"]), ("PASS", 0))

    def test_bad_ports_are_not_valid_absolute_urls(self):
        body = (f'<urlset xmlns="{NS}"><url><loc>https://www.example.com:abc/a</loc></url>'
                f'<url><loc>https://other.example:99999/b</loc></url></urlset>').encode()
        r = site(base_site(**{"https://www.example.com/sitemap.xml": mk(200, body)}))
        self.assertEqual((r["F106"]["status"], r["F106"]["evidence"]["relative_urls"],
                          r["F106"]["evidence"]["other_host_urls"]), ("WARN", 2, 0))


if __name__ == "__main__":
    unittest.main()
