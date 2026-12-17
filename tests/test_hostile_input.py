# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Hostile pages and files can neither crash nor stall the scripts. Each test uses a probe that would stall code
with slow patterns or buffers without a limit (from 10 seconds to many minutes on the larger probes). The time
limits are generous. No network."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "shared" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import seo_fetch      # noqa: E402
import seo_page       # noqa: E402
import seo_site       # noqa: E402
import seo_privacy    # noqa: E402

BASE = "https://example.com/"


def statuses(html):
    return {(r["id"], r["status"]) for r in seo_page.analyse_html(html, BASE, {})[0]}


def run(args, **kw):
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    return subprocess.run([sys.executable, "-I"] + [str(a) for a in args], capture_output=True, env=env, timeout=300, **kw)


class Timed(unittest.TestCase):
    def assertFast(self, fn, limit):
        t = time.monotonic()
        out = fn()
        self.assertLess(time.monotonic() - t, limit)
        return out


class HostilePages(Timed):
    def test_huge_refresh_delay(self):
        self.assertEqual(seo_page.refresh_target("5; url=https://x/"), (5, "https://x/"))
        self.assertEqual(seo_page.refresh_target("0.5;https://x/")[1], "https://x/")
        self.assertEqual(seo_page.refresh_target("1" * 5000)[0], 10 ** 9)
        self.assertEqual(seo_page.refresh_target("0000000005")[0], 5)
        self.assertEqual(seo_page.refresh_target("0;url=x"), (0, "x"))
        self.assertFast(lambda: seo_page.refresh_target("1" * 20000 + "x"), 1)
        got = statuses('<html><head><meta http-equiv="refresh" content="' + "1" * 5000 + '"><title>t</title></head><body><h1>x</h1></body></html>')
        self.assertNotIn("ERROR", {s for _, s in got})
        self.assertGreater(len(got), 10)

    def test_odd_tabindex_and_aria_level(self):
        for attr in ('tabindex="²"', 'tabindex="--1"', 'role="heading" aria-level="²"', 'tabindex="99999999999999999999"'):
            got = statuses(f"<html><head><title>t</title></head><body><h1>x</h1><div {attr}>y</div></body></html>")
            self.assertNotIn(("F114", "ERROR"), got, attr)
            self.assertGreater(len(got), 10, attr)

    def test_unclosed_heading_with_many_small_tags(self):
        html = "<html><body><h1><a href='/x'>" + "a<i>" * 1000000
        self.assertFast(lambda: seo_page.analyse_html(html, BASE, {}), 45)

    def test_indented_link_text_is_kept(self):
        # raw white space must not use up the text limit, so a link with real text never looks empty
        html = ('<html><head><title>t</title></head><body><h1>' + "\n " * 3000 + 'Main heading</h1><a href="/x">'
                + ('<span>\n' + ' ' * 40 + '</span>') * 120 + 'Real text</a></body></html>')
        p = seo_page.PageParser()
        p.feed(html)
        self.assertEqual([a["text"] for a in p.anchors], ["Real text"])
        self.assertEqual(p.headings, [("h1", "Main heading")])
        got = {r["id"]: r for r in seo_page.analyse_html(html, BASE, {})[0]}
        self.assertEqual(got["F025"]["evidence"]["empty_anchor_texts"], 0)

    def test_long_json_ld_still_read_whole(self):
        big = json.dumps({"@context": "https://schema.org", "@type": "Organization", "description": "x " * 20000})
        p = seo_page.PageParser()
        p.feed("<html><head><script type='application/ld+json'>" + big + "</script></head></html>")
        self.assertEqual(p.jsonld, [big])

    def test_expanding_characters_are_normalised_in_pieces(self):
        for s in ("abc ½ ﬁ", "é" * 3000 + " x", ("word " * 2000) + "ﷺ" * 10):
            self.assertEqual(seo_privacy.nfkc(s), unicodedata.normalize("NFKC", s))
        # no spaces, and characters that join without a combining class: every offset
        for unit in ("\uff76\uff9e", "\u1100\u1161", "\u1100\u1161\u11a8", "\u0dd9\u0dcf", "\u0b47\u0b3e", "\u0cbf\u0cd5"):
            for off in range(4):
                t = "x" * off + unit * 3000
                self.assertEqual(seo_privacy.nfkc(t), unicodedata.normalize("NFKC", t), (unit, off))
        self.assertFast(lambda: seo_privacy.nfkc("ﷺ" * 400000), 10)
        self.assertFast(lambda: seo_page.analyse_html("<html><body><p>" + "ﷺ" * 300000 + "</p></body></html>", BASE, {}), 30)

    def test_lone_surrogates_are_removed(self):
        self.assertEqual(seo_privacy.scrub("ab\ud800c"), "abc") if hasattr(seo_privacy, "scrub") else None
        with tempfile.TemporaryDirectory() as d:
            page = Path(d) / "surr.html"
            page.write_text('<html><head><title>t</title><script type="application/ld+json">{"@type":"Organization\\ud800"}'
                            "</script></head><body><h1>x</h1></body></html>", encoding="utf-8")
            out = Path(d) / "out.json"
            r = run([SCRIPTS / "seo_scan.py", "--html", page, "--base-url", BASE, "--out", out])
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-600:])
            self.assertTrue(json.loads(out.read_text(encoding="utf-8"))["results"])

    def test_hindi_title_to_a_pipe(self):
        with tempfile.TemporaryDirectory() as d:
            page = Path(d) / "hindi.html"
            page.write_text("<html><head><title>नमस्ते दुनिया 🙂</title></head><body><h1>x</h1></body></html>", encoding="utf-8")
            r = run([SCRIPTS / "seo_scan.py", "--html", page, "--base-url", BASE])
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-600:])
            self.assertIn("results", json.loads(r.stdout.decode("utf-8")))


class HostileFiles(Timed):
    def test_page_charset_limited_to_web_encodings(self):
        self.assertEqual(seo_fetch._web_codec("windows-1252"), "cp1252")
        self.assertEqual(seo_fetch._web_codec("UTF-8"), "utf-8")
        self.assertEqual(seo_fetch._web_codec("Shift_JIS"), "shift_jis")
        for bad in ("punycode", "unicode_escape", "rot13", "base64", "nonsense"):
            self.assertIsNone(seo_fetch._web_codec(bad), bad)
        body = b"a" * 400000
        self.assertEqual(self.assertFast(lambda: seo_fetch.decode(body, {"content-type": "text/html; charset=punycode"}), 2), "a" * 400000)

    def test_llms_txt_brackets(self):
        self.assertFast(lambda: seo_site.llms_txt_facts(200, b"[" * 160000), 2)
        self.assertEqual(seo_site.llms_txt_facts(200, b"# T\n\n- [a](https://x/a)\n")["markdown_links"], 1)

    def test_coverage_check_bad_json_is_a_reported_problem(self):
        cc = SCRIPTS / "coverage_check.py"
        with tempfile.TemporaryDirectory() as d:
            def put(name, data):
                p = Path(d) / name
                p.write_text(json.dumps(data) if not isinstance(data, str) else data, encoding="utf-8")
                return p
            cases = ([["--findings", put("f1.json", [{"id": ["F038"], "status": "PASS"}])], 2],
                     [["--findings", put("f2.json", [{"id": "F038", "status": {}}])], 2],
                     [["--scan", put("s1.json", [])], 2],
                     [["--scan", put("s2.json", {"results": [1]})], 2],
                     [["--scan", put("s3.json", {"results": []}), "--plan", put("p1.json", [1])], 2],
                     [["--findings", put("f3.json", "{not json")], 2])
            for extra, code in cases:
                r = run([cc, "verify"] + extra)
                err = r.stderr.decode("utf-8", "replace")
                self.assertNotIn("Traceback", err, extra)
                self.assertEqual(r.returncode, code, (extra, err[-300:]))


if __name__ == "__main__":
    unittest.main()
