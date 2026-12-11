# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Verdicts when a site blocks, rate-limits or gives too little to compare, and a few address edge cases."""

import pathlib
import sys
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "shared" / "scripts"))

import seo_crawl   # noqa: E402
import seo_fetch   # noqa: E402
import seo_page    # noqa: E402
import seo_site    # noqa: E402


def answer(status, body=b"", headers=None, calls=None):
    def fetch(url, **kw):
        if calls is not None:
            calls.append(url)
        return {"url": url, "final_url": url, "status": status, "headers": headers or {}, "body": body,
                "chain": [], "error": None if status else "OSError: no answer"}
    return fetch


def stopped(url, **kw):
    return {"url": url, "final_url": url, "status": None, "headers": {}, "body": b"", "chain": [],
            "refused": True, "error": "not fetched: the scan stopped sending requests to this site (429)"}


class Clean(unittest.TestCase):
    def setUp(self):
        seo_fetch.STOPPED.clear()
        seo_fetch.STOP_ON_LIMIT[0] = False

    tearDown = setUp


class TitlesNeedTwoPages(Clean):
    def test_no_readable_page_is_not_a_pass(self):
        with mock.patch.object(seo_crawl, "fetch", answer(404)):
            out = {r["id"]: r for r in seo_crawl._crawl("https://example.org/", ["https://example.org/a"], 5,
                                                        groups=[], state="ok", start_stats={"title": "Home"})}
        self.assertEqual(out["F032"]["status"], "NOT-VERIFIABLE")

    def test_crawl_stops_at_a_block(self):
        calls = []
        links = ["https://example.org/a", "https://example.org/b", "https://example.org/c"]
        with mock.patch.object(seo_crawl, "fetch", answer(403, calls=calls)):
            seo_crawl._crawl("https://example.org/", links, 5, groups=[], state="ok", start_stats={"title": "Home"})
        self.assertEqual(len(calls), 1)


class StoppedScan(Clean):
    def test_host_variants_not_checked(self):
        with mock.patch.object(seo_site, "fetch", stopped):
            out = {r["id"]: r for r in seo_site.analyse_site("https://example.org", "/")[0]}
        self.assertEqual(out["F157"]["status"], "NOT-VERIFIABLE")
        self.assertEqual(out["F141"]["status"], "NOT-VERIFIABLE")

    def test_soft_404_unknown_when_blocked_or_silent(self):
        for fake in (answer(403), answer(429), stopped):
            with mock.patch.object(seo_site, "fetch", fake):
                out = {r["id"]: r for r in seo_site.soft_404_checks("https://example.org")}
            self.assertEqual(out["F147"]["status"], "NOT-VERIFIABLE")
            self.assertEqual(out["F145"]["status"], "NOT-VERIFIABLE")

    def test_every_429_or_503_stops_the_run(self):
        for status in (429, 503):
            seo_fetch.STOPPED.clear()
            seo_fetch.STOP_ON_LIMIT[0] = True
            with mock.patch.object(seo_fetch, "_one_request", return_value=(status, {}, b"", False, None, 1, 1)), \
                 mock.patch.object(seo_fetch, "resolve_public", return_value="93.184.216.34"):
                seo_fetch.fetch("https://example.org/")
            self.assertTrue(seo_fetch.stop_reason(), status)


class ValidatorAnswer(Clean):
    resp = {"final_url": "https://example.org/", "status": 200, "headers": {"etag": '"v1"'}, "body": b"hi",
            "truncated": False}

    def check(self, status):
        with mock.patch.object(seo_site, "fetch", answer(status)):
            return seo_site.conditional_checks(self.resp)[1]["status"]

    def test_only_a_full_answer_passes(self):
        self.assertEqual(self.check(200), "PASS")
        self.assertEqual(self.check(429), "NOT-VERIFIABLE")
        self.assertEqual(self.check(403), "NOT-VERIFIABLE")
        self.assertEqual(self.check(500), "WARN")


class EveryRobotsTag(Clean):
    def test_snippet_controls_from_all_tags(self):
        html = ('<html><head><meta name="robots" content="index, follow"><meta name="robots" content="nosnippet">'
                '<meta name="googlebot" content="max-snippet:0"></head><body><h1>Hi</h1></body></html>')
        out = {r["id"]: r for r in seo_page.analyse_html(html, "https://example.org/", {}, headers_available=True)[0]}
        self.assertTrue(out["F359"]["evidence"]["nosnippet"])
        self.assertEqual(out["F359"]["evidence"]["max_snippet"], ["max-snippet:0"])
        self.assertEqual(len(out["F357"]["evidence"]["directives_seen"]), 3)


class Addresses(Clean):
    def test_ipv6_literal_variants_are_valid(self):
        calls = []
        with mock.patch.object(seo_site, "fetch", answer(None, calls=calls)):
            seo_site.analyse_site("https://[2606:4700:4700::1111]", "/")
        variants = [u for u in calls if u.endswith("::1111]/")]
        self.assertEqual(variants, ["http://[2606:4700:4700::1111]/", "https://[2606:4700:4700::1111]/"])
        self.assertFalse([u for u in calls if "www." in u])

    def test_orchid_v2_refused(self):
        self.assertFalse(seo_fetch.address_allowed("2001:20::1"))


if __name__ == "__main__":
    unittest.main()
