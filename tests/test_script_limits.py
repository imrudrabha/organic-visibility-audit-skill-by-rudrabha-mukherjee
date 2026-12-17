# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Tests for these kinds of problem across the scripts: slow patterns on long runs of spaces or '<', buffers that
grow without limit, addresses read without the safe reader, and input files that are missing or wrongly shaped.
The time limits are generous. No network."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "shared" / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(REPO / "tools"))
import coverage_check  # noqa: E402
import seo_fetch      # noqa: E402
import seo_page       # noqa: E402
import seo_site       # noqa: E402
import source_watch   # noqa: E402


def run(args, **kw):
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    return subprocess.run([sys.executable, "-I"] + [str(a) for a in args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env, timeout=300, **kw)


class Timed(unittest.TestCase):
    def assertFast(self, fn, limit):
        t = time.monotonic()
        out = fn()
        self.assertLess(time.monotonic() - t, limit)
        return out


class SlowPatterns(Timed):
    def test_refresh_value_with_many_leading_spaces(self):
        # a pattern that tries every split of the spaces needs about 46 seconds for 20,000 spaces
        self.assertEqual(self.assertFast(lambda: seo_page.refresh_target(" " * 50000 + "x"), 1), (None, None))
        self.assertFast(lambda: seo_page.refresh_target("5" + " " * 50000 + "x"), 1)
        self.assertEqual(seo_page.refresh_target(" \t 5 ; url = 'https://x/' "), (5, "https://x/"))
        self.assertEqual(seo_page.refresh_target("  0;url=x"), (0, "x"))

    def test_link_header_with_many_angle_brackets(self):
        # An HTTP Link header can be about 64 KB; one made of '<' must be read within the time limit.
        self.assertEqual(self.assertFast(lambda: seo_page.link_header_canonicals("<" * 65000), 1), [])
        self.assertEqual(seo_page.link_header_canonicals('<https://x/a>; rel="canonical", <https://x/b>; rel=alternate'),
                         ["https://x/a"])


class GrowingBuffers(Timed):
    def test_unclosed_h1_with_many_language_marks(self):
        p = seo_page.PageParser()
        p.feed("<h1>" + "<i lang=x>" * 20000)
        self.assertLessEqual(len(p.h1_langs), seo_page._LANGS_MAX)
        self.assertLessEqual(len(p._cur_heading[1]), seo_page._BUF_CAP)
        p = seo_page.PageParser()
        p.feed('<h1><span lang="en">Hello</span><span lang="hi">Namaste</span></h1>')
        self.assertEqual(p.h1_langs, ["en", "hi"])
        self.assertIn("Hello Namaste", " ".join(t for _, t in p.headings))


class Addresses(unittest.TestCase):
    def test_ipv6_host_keeps_its_brackets(self):
        self.assertEqual(seo_page.norm_url("https://[2606:4700:4700::1111]/a"), "https://[2606:4700:4700::1111]/a")
        self.assertEqual(seo_page.norm_url("https://[2606:4700::1]:8443/a"), "https://[2606:4700::1]:8443/a")
        self.assertEqual(seo_page.norm_url("HTTPS://Example.COM:443"), "https://example.com/")
        self.assertEqual(seo_page.norm_url("http://[::1/a"), "http://[::1/a")   # unreadable: kept as written

    def test_scopes_refuse_unreadable_addresses(self):
        self.assertEqual(seo_fetch.same_site_scope("example.com")("https://example.com:abc/"), "the address could not be read")
        self.assertEqual(source_watch.official_scope({"example.com"})("https://[zz/"), "the address could not be read")
        self.assertIsNone(source_watch.official_scope({"example.com"})("https://example.com/a"))

class InputFiles(unittest.TestCase):
    def test_coverage_check_refuses_fields_that_are_not_lists(self):
        with tempfile.TemporaryDirectory() as d:
            good_scan = Path(d) / "scan.json"
            good_scan.write_text('{"results": []}', encoding="utf-8")
            findings = Path(d) / "f.json"
            findings.write_text("[]", encoding="utf-8")
            for name, body, field in (("scan", '{"results": "bad"}', "results"), ("scan", "{}", "results"),
                                      ("plan", '{"blocked": {"a": 1}}', "blocked")):
                bad = Path(d) / "bad.json"
                bad.write_text(body, encoding="utf-8")
                args = ["verify", "--scan", bad if name == "scan" else good_scan, "--findings", findings]
                if name == "plan":
                    args += ["--plan", bad]
                r = run([SCRIPTS / "coverage_check.py"] + args)
                self.assertEqual(r.returncode, 2, (body, r.stdout[-200:]))
                self.assertIn(field, r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_missing_saved_html(self):
        r = run([SCRIPTS / "seo_scan.py", "--html", "no-such-file-11120.html", "--base-url", "https://example.com/"])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("cannot be read", r.stderr)

    def test_source_watch_checks_the_baseline_before_any_request(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "sources.csv"
            src.write_text("ref,url\nS1,https://example.com/\n", encoding="utf-8")
            for body in ("not json", '{"results": "bad"}', '[{"no_url": 1}]'):
                base = Path(d) / "base.json"
                base.write_text(body, encoding="utf-8")
                with mock.patch.object(source_watch, "check", side_effect=AssertionError("a page was requested")), \
                        mock.patch.object(sys, "argv", ["source_watch.py", "--sources", str(src), "--baseline", str(base)]), \
                        mock.patch("sys.stderr"):
                    with self.assertRaises(SystemExit) as e:
                        source_watch.main()
                self.assertEqual(e.exception.code, 2, body)
            with mock.patch.object(sys, "argv", ["source_watch.py", "--sources", str(Path(d) / "missing.csv")]), \
                    mock.patch("sys.stderr"):
                with self.assertRaises(SystemExit) as e:
                    source_watch.main()
            self.assertEqual(e.exception.code, 2)


class HostileInputs(Timed):
    """Hostile inputs that must not stall the scripts."""

    def test_language_marks_after_many_headings(self):
        html = "<h2>x</h2>" * 20000 + "<h1>a</h1><h1>" + "<i lang=x>" * 20000
        self.assertFast(lambda: seo_page.PageParser().feed(html), 10)

    def test_llms_txt_link_count_on_open_links(self):
        self.assertEqual(self.assertFast(lambda: seo_site.llms_txt_facts(200, b"[a](" * 50000, None)["markdown_links"], 2), 0)
        self.assertEqual(seo_site.llms_txt_facts(200, b"# T\n- [Docs](https://x/a)\n", None)["markdown_links"], 1)

    def test_source_page_tag_with_many_spaces(self):
        self.assertFast(lambda: source_watch.describe(("<" + " " * 40000 + ">").encode(), {}), 2)
        self.assertEqual(source_watch.describe(b"<html><title>Hello</title></html>", {})[0], "Hello")
        title = self.assertFast(lambda: source_watch.describe(("<title>" + "\ufdfa" * 100000).encode(), {})[0], 10)
        self.assertLessEqual(len(title or ""), 2003)

    def test_file_evidence_with_many_file_words(self):
        self.assertFast(lambda: coverage_check.FILE_REF.search("file:" * 20000), 2)
        self.assertTrue(coverage_check.FILE_REF.search("see file: scan.json 2026-12-11"))

    def test_expanding_characters_in_detection_and_masking(self):
        seo_page.detection_text("x")   # builds the format-character table once
        self.assertFast(lambda: seo_page.detection_text("\ufdfa" * 100000), 10)
        self.assertEqual(seo_page.detection_text("ig\u200bnore"), "ignore")
        out = self.assertFast(lambda: seo_page.mask("\ufdfa" * 200000, limit=160), 5)
        self.assertLessEqual(len(out), 163)
        for text in ("x" * 9000 + " mail a@b.example", "mail a@b.example " + "x" * 9000,
                     "\u200b" * 20000 + "mail a@b.example " + "x" * 9000):
            self.assertNotIn("a@b.example", seo_page.mask(text, limit=160))

    def test_deeply_nested_files(self):
        with tempfile.TemporaryDirectory() as d:
            deep = Path(d) / "deep.json"
            deep.write_text("[" * 100000, encoding="utf-8")
            r = run([SCRIPTS / "coverage_check.py", "verify", "--findings", deep])
            self.assertEqual(r.returncode, 2)
            self.assertNotIn("Traceback", r.stderr)

    def test_baseline_rows_with_wrong_field_types(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "sources.csv"
            src.write_text("ref,url\nS1,https://example.com/\n", encoding="utf-8")
            for row in ({"url": "https://example.com/", "text_length": "7"}, {"url": "https://example.com/", "refs": 5},
                        {"url": "https://example.com/", "ref": [1]}, {"url": "https://example.com/", "status": "200"}):
                base = Path(d) / "base.json"
                base.write_text(json.dumps({"results": [row]}), encoding="utf-8")
                with mock.patch.object(source_watch, "check", side_effect=AssertionError("a page was requested")), \
                        mock.patch.object(sys, "argv", ["source_watch.py", "--sources", str(src), "--baseline", str(base)]), \
                        mock.patch("sys.stderr"):
                    with self.assertRaises(SystemExit) as e:
                        source_watch.main()
                self.assertEqual(e.exception.code, 2, row)


if __name__ == "__main__":
    unittest.main()
