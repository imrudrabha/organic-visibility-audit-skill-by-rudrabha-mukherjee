# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Two patterns that are not faults.
A heading with language versions in separate lang elements, and Cloudflare's e-mail obfuscation link.
No network access; synthetic data only.
"""
import json
import pathlib
import sys
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "shared" / "scripts"))

import seo_scan as s   # noqa: E402

BILINGUAL = ('<html lang="en"><head><title>T</title></head><body>'
             '<h1><span class="t"><span lang="en">The Sample Library</span><span lang="hi">नमूना पुस्तकालय</span></span></h1>'
             '<a href="/about"><span lang="en">About</span><span lang="hi">परिचय</span></a>'
             '<p>Some text.</p></body></html>')


class LanguageVersions(unittest.TestCase):
    def test_heading_text_is_not_glued(self):
        p = s.PageParser(); p.feed(BILINGUAL)
        h1 = [t for h, t in p.headings if h == "h1"][0]
        self.assertEqual(h1, "The Sample Library नमूना पुस्तकालय")
        self.assertEqual(p.h1_langs, ["en", "hi"])
        about = [a for a in p.anchors if a["href"] == "/about"][0]
        self.assertEqual(about["text"], "About परिचय")

    def test_f039_explains_a_language_switch(self):
        res, _ = s.analyse_html(BILINGUAL, "https://e.test/", {"content-type": "text/html"})
        f039 = [r for r in res if r["id"] == "F039"][0]
        self.assertEqual(f039["status"], "PASS")
        self.assertEqual(f039["evidence"]["h1_language_versions"], ["en", "hi"])
        self.assertIn("not hidden-text spam", json.dumps(f039, ensure_ascii=False))

    def test_plain_heading_unchanged(self):
        p = s.PageParser(); p.feed("<h1>Plain <b>bold</b> title</h1>")
        self.assertEqual(p.headings[0], ("h1", "Plain bold title"))
        self.assertEqual(p.h1_langs, [])


class CloudflareEmailLink(unittest.TestCase):
    def test_not_fetched_and_explained(self):
        calls = []
        def one(url, method, max_bytes):
            calls.append(url)
            return 200, {"content-type": "text/html"}, b"<html><head><title>A</title></head><body>x</body></html>", False, None, 1, 1
        g, _ = s.parse_robots("User-agent: *\nAllow: /\n")
        with mock.patch.object(s, "_one_request", one), mock.patch.object(s, "DELAY", 0):
            out = s.crawl("https://e.test/", ["https://e.test/cdn-cgi/l/email-protection#6f0c00",
                                              "https://e.test/about"], 10, g, "ok")
        self.assertEqual(calls, ["https://e.test/about"])
        f162 = [r for r in out if r["id"] == "F162"][0]
        self.assertEqual(f162["evidence"]["cloudflare_email_links_not_fetched"], 1)
        self.assertIn("not broken links", json.dumps(f162))

    def test_method_names_both_patterns(self):
        text = (REPO / "shared" / "references" / "blind-spots.md").read_text(encoding="utf-8")
        self.assertIn("/cdn-cgi/l/email-protection", text)
        self.assertIn("separate `lang` elements", text)


if __name__ == "__main__":
    unittest.main()
