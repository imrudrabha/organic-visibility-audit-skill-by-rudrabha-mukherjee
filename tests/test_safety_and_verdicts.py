# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Request safety, robots.txt reading, evidence rules, output files and PDF text."""

import os
import pathlib
import socket
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "shared" / "scripts"))

import coverage_check as cc          # noqa: E402
import report_render as rr           # noqa: E402
import seo_fetch                     # noqa: E402
import seo_robots                    # noqa: E402
import seo_site                      # noqa: E402


def fake_server(routes, calls):
    def one(url, method, max_bytes):
        calls.append(url)
        st, hd, body = routes.get(url, (404, {"content-type": "text/html"}, b"missing"))
        return st, hd, body, False, None, 1, 1
    return one


class Redirects(unittest.TestCase):
    def test_https_to_http_is_reported_not_followed(self):
        calls = []
        routes = {"https://e.test/": (301, {"location": "http://e.test/"}, b""), "http://e.test/": (200, {}, b"ok")}
        with mock.patch.object(seo_fetch, "_one_request", fake_server(routes, calls)), \
                mock.patch.object(seo_fetch, "DELAY", 0):
            r = seo_fetch.fetch("https://e.test/", allow=seo_fetch.same_site_scope("e.test"))
        self.assertEqual(calls, ["https://e.test/"])
        self.assertTrue(r.get("downgrade"))
        self.assertIn("https down to plain http", r["error"])

    def test_http_to_https_upgrade_is_followed(self):
        calls = []
        routes = {"http://e.test/": (301, {"location": "https://e.test/"}, b""), "https://e.test/": (200, {}, b"ok")}
        with mock.patch.object(seo_fetch, "_one_request", fake_server(routes, calls)), \
                mock.patch.object(seo_fetch, "DELAY", 0):
            r = seo_fetch.fetch("http://e.test/", allow=seo_fetch.same_site_scope("e.test"))
        self.assertEqual(r["status"], 200)
        self.assertEqual(len(calls), 2)

    def test_only_a_definite_no_such_host_counts_as_absent(self):
        for code, word in ((11001, "no such host"), (-2, None), (11002, "not a definite answer")):
            with mock.patch.object(seo_fetch, "_lookup", side_effect=socket.gaierror(code, "x")):
                with self.assertRaises(seo_fetch.SafetyError) as c:
                    seo_fetch.resolve_public("https://e.test/")
            if word:
                self.assertIn(word, str(c.exception))


class Robots(unittest.TestCase):
    def test_content_signal_does_not_split_a_group(self):
        text = "User-agent: *\nContent-Signal: search=yes, ai-train=no\nUser-agent: GPTBot\nDisallow: /\n"
        groups, _ = seo_robots.parse_robots(text)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["agents"], ["*", "gptbot"])
        self.assertEqual(seo_robots.content_signals(text), ["search=yes, ai-train=no"])

    def test_signal_before_any_group_is_kept(self):
        self.assertEqual(seo_robots.content_signals("Content-Signal: search=yes\nUser-agent: *\nAllow: /\n"),
                         ["search=yes"])

    def test_incomplete_robots_file_is_not_trusted(self):
        for extra in ({"truncated": True}, {"problem": "connection closed"}, {"status": 206}):
            rb = dict({"error": None, "status": 200, "body": b"User-agent: *\nDisallow: /a", "headers": {}}, **extra)
            self.assertEqual(seo_robots.robots_state(rb), "unreachable", extra)
        self.assertEqual(seo_robots.robots_state({"error": None, "status": 200, "body": b""}), "ok")

    def test_crawl_is_skipped_when_robots_is_cut_short(self):
        import seo_crawl
        calls = []
        def one(url, method, max_bytes):
            calls.append(url)
            if url.endswith("/robots.txt"):
                return 200, {"content-type": "text/plain"}, b"User-agent: *\nAllow: /", True, None, 1, 1
            return 200, {"content-type": "text/html"}, b"<html></html>", False, None, 1, 1
        with mock.patch.object(seo_fetch, "_one_request", one), mock.patch.object(seo_fetch, "DELAY", 0):
            out = seo_crawl.crawl("https://e.test/", ["https://e.test/a"], 5, None, None)
        self.assertEqual(calls, ["https://e.test/robots.txt"])
        self.assertEqual(out[0]["status"], "NOT-VERIFIABLE")

    def test_any_2xx_is_a_readable_file(self):
        self.assertEqual(seo_robots.robots_state({"error": None, "status": 204}), "ok")
        self.assertEqual(seo_robots.robots_state({"error": None, "status": 404}), "absent")
        self.assertEqual(seo_robots.robots_state({"error": None, "status": 503}), "unreachable")


class Evidence(unittest.TestCase):
    def test_impossible_date_is_not_a_date(self):
        self.assertIsNone(cc.evidence_kind("Read https://developers.google.com/search/docs on 2026-02-31", {})[0])
        self.assertEqual(cc.evidence_kind("Read https://developers.google.com/search/docs on 2026-02-28", {})[0], "cited")

    def test_official_host_is_read_with_the_url_parser(self):
        hosts = {"developers.google.com"}
        self.assertTrue(cc.cites_official("see https://developers.google.com/search 2026-12-11", hosts))
        self.assertFalse(cc.cites_official("see https://developers.google.com@evil.example/x 2026-12-11", hosts))
        self.assertFalse(cc.cites_official("see https://developers.google.com.evil.example/x 2026-12-11", hosts))

    def test_scanner_reference_must_be_for_this_factor_and_verdict(self):
        status = {"F001": {"PASS"}, "F360.01": {"INFO"}, "F050": {"FAIL"}}
        self.assertIsNone(cc.evidence_kind("The scanner says scan:F001=PASS for the page", status, "F050", "PASS")[0])
        self.assertEqual(cc.evidence_kind("The scanner says scan:F001=PASS for the page", status, "F001", "PASS")[0],
                         "scanner")
        self.assertIsNone(cc.evidence_kind("Field check result scan:F360.01=INFO here", status, "F360", "INFO")[0])
        kind, why = cc.evidence_kind("The scanner says scan:F050=FAIL for the page", status, "F050", "PASS")
        self.assertIsNone(kind)
        self.assertIn("different verdict", why)


class OutputFiles(unittest.TestCase):
    def test_existing_file_is_kept_unless_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "scan.json")
            self.assertIsNone(seo_fetch.output_problem(p))
            pathlib.Path(p).write_text("old", encoding="utf-8")
            self.assertIn("--overwrite", seo_fetch.output_problem(p))
            self.assertIsNone(seo_fetch.output_problem(p, overwrite=True))
            self.assertIn("--overwrite", cc.output_problem(p))

    def test_link_is_never_written_through(self):
        with tempfile.TemporaryDirectory() as d:
            target, link = os.path.join(d, "t.json"), os.path.join(d, "l.json")
            pathlib.Path(target).write_text("x", encoding="utf-8")
            try:
                os.symlink(target, link)
            except (OSError, NotImplementedError):
                self.skipTest("this system does not allow creating links")
            self.assertIn("link", seo_fetch.output_problem(link, overwrite=True))


class PdfText(unittest.TestCase):
    def test_lost_characters_are_announced(self):
        blocks = [("title", "Report"), ("p", "\u0928\u092e\u0938\u094d\u0924\u0947")]
        self.assertTrue(rr._not_latin1(blocks))
        self.assertFalse(rr._not_latin1([("title", "Report \u2014 caf\u00e9")]))


class PageSize(unittest.TestCase):
    def test_cut_short_page_is_not_verifiable(self):
        resp = {"status": 200, "headers": {"content-type": "text/html"}, "body": b"x" * 10, "truncated": True,
                "ttfb_ms": 5, "final_url": "https://e.test/", "chain": [], "error": None}
        f166 = [r for r in seo_site.analyse_http(resp) if r["id"] == "F166"][0]
        self.assertEqual(f166["status"], "NOT-VERIFIABLE")
        self.assertIn("response_bytes_read", f166["evidence"])


class ExclusiveWrites(unittest.TestCase):
    def test_write_never_replaces_a_file_that_appeared_later(self):
        import evidence_model as em
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "out.json")
            pathlib.Path(p).write_text("first run", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                em.write_bytes_atomic(p, b"second run", overwrite=False)
            with self.assertRaises(SystemExit):
                seo_fetch.write_output(p, "second run")
            self.assertEqual(pathlib.Path(p).read_text(encoding="utf-8"), "first run")
            self.assertEqual(os.listdir(d), ["out.json"])   # no temporary file left behind
            seo_fetch.write_output(p, "replaced", overwrite=True)
            self.assertEqual(pathlib.Path(p).read_text(encoding="utf-8"), "replaced")


class SameRun(unittest.TestCase):
    def test_coverage_from_another_scan_is_refused(self):
        import json
        import evidence_model as em
        fix = REPO / "tests" / "fixtures" / "report"
        cov = json.loads((fix / "mixed-defect.coverage.json").read_text(encoding="utf-8"))
        cov["inputs"] = {"scan_sha256": "0" * 64, "findings_sha256": None}
        with tempfile.TemporaryDirectory() as d:
            cp = os.path.join(d, "coverage.json")
            pathlib.Path(cp).write_text(json.dumps(cov), encoding="utf-8")
            with self.assertRaises(em.ModelError) as c:
                em.model_from_files(str(fix / "mixed-defect.scan.json"), coverage=cp)
        self.assertIn("different scan file", str(c.exception.problems))


class PlatformRules(unittest.TestCase):
    def test_youtube_pages_are_never_fetched_by_the_scanner(self):
        for u in ("https://www.youtube.com/@x", "https://youtu.be/dQw4w9WgXcQ", "https://m.youtube.com/watch?v=a",
                  "https://www.youtube-nocookie.com/embed/a", "https://i.ytimg.com/vi/a/0.jpg"):
            with self.assertRaises(seo_fetch.SafetyError, msg=u):
                seo_fetch.resolve_public(u)
        self.assertFalse(seo_fetch.is_youtube_host("notyoutube.example"))

    def test_crawl_delay_is_honoured_and_capped(self):
        import seo_crawl
        g = lambda d, a="*": [{"agents": [a], "rules": [], "crawl_delay": [d]}]
        self.assertEqual(seo_crawl._crawl_delay(g("5")), 5.0)
        self.assertEqual(seo_crawl._crawl_delay(g("600")), 600.0)
        out = seo_crawl.crawl("https://e.test/", [], 5, g("600"), "ok")
        self.assertEqual(out[0]["status"], "NOT-VERIFIABLE")
        self.assertIn("Crawl skipped", out[0]["note"] if "note" in out[0] else str(out[0]))
        self.assertIsNone(seo_crawl._crawl_delay(g("soon")))
        self.assertIsNone(seo_crawl._crawl_delay([]))

    def test_user_agent_names_the_project_page(self):
        self.assertIn("+https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee", seo_fetch.UA)



class StopWhenAsked(unittest.TestCase):
    def setUp(self):
        seo_fetch.STOPPED.clear()

    def tearDown(self):
        seo_fetch.STOPPED.clear()
        seo_fetch.STOP_ON_LIMIT[0] = False

    def test_no_more_requests_to_any_host_variant_after_429(self):
        calls = []
        def one(url, method, max_bytes, extra=None):
            calls.append(url)
            return 429, {"retry-after": "60"}, b"", False, None, 1, 1
        seo_fetch.STOP_ON_LIMIT[0] = True
        with mock.patch.object(seo_fetch, "_one_request", one), mock.patch.object(seo_fetch, "DELAY", 0):
            seo_fetch.fetch("https://slow.test/a")
            second = seo_fetch.fetch("https://www.slow.test/b")
        self.assertEqual(calls, ["https://slow.test/a"])
        self.assertIn("stopped sending requests", second["error"])

    def test_exactly_one_request_when_the_first_page_is_blocked(self):
        import seo_scan
        for code in (401, 403):
            calls = []
            def one(url, method, max_bytes, extra=None, calls=calls, code=code):
                calls.append((method, url))
                return code, {"content-type": "text/html"}, b"<html>blocked</html>", False, None, 1, 1
            with tempfile.TemporaryDirectory() as d:
                out = os.path.join(d, "scan.json")
                argv = ["seo_scan.py", "--permission-confirmed", "--url", "https://blocked.test/", "--out", out]
                with mock.patch.object(seo_fetch, "_one_request", one), mock.patch.object(seo_fetch, "DELAY", 0), \
                        mock.patch.object(sys, "argv", argv):
                    seo_scan.main()
                text = pathlib.Path(out).read_text(encoding="utf-8")
            self.assertEqual(len(calls), 1, (code, calls))
            self.assertIn("The scan stopped here", text)


if __name__ == "__main__":
    unittest.main()
