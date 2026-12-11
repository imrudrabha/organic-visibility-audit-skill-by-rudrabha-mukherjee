# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""seo_scan.py is made of eight modules (seo_privacy, seo_fetch, seo_page, seo_site, seo_robots, seo_crawl, seo_links and seo_http). These tests check that each module imports on its own,
that seo_scan gives one interface, and that the command line works with python -I from another folder.
Synthetic data only, no network."""
import importlib, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "shared" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import seo_scan as s   # noqa: E402

MODULES = ("seo_privacy", "seo_fetch", "seo_page", "seo_robots", "seo_links", "seo_http", "seo_crawl", "seo_site")


class Modules(unittest.TestCase):
    def test_each_module_imports(self):
        for name in MODULES:
            m = importlib.import_module(name)
            self.assertTrue(m.__doc__ and "seo_scan.py" in m.__doc__, name)
            header = "SPDX-License-" + "Identifier: Apache-2.0"   # split so the REUSE tool does not read it as this file's licence
            self.assertIn(header, (SCRIPTS / (name + ".py")).read_text(encoding="utf-8"))

    def test_each_module_has_its_own_part(self):
        import seo_privacy, seo_fetch, seo_page, seo_site
        for m, names in ((seo_privacy, ("mask", "mask_url", "scrub", "secret_key")),
                         (seo_fetch, ("fetch", "address_allowed", "resolve_public", "SafetyError", "UA", "MAX_BYTES")),
                         (seo_page, ("PageParser", "analyse_html", "instruction_like", "result", "hreflang_valid")),
                         (seo_site, ("parse_robots", "robots_allows", "parse_sitemap", "analyse_site", "crawl"))):
            for n in names:
                self.assertIn(n, vars(m), f"{m.__name__}.{n}")

    def test_seo_scan_gives_every_name_of_the_modules(self):
        for name in MODULES:
            m = importlib.import_module(name)
            for k in vars(m):
                if not k.startswith("__"):
                    self.assertTrue(hasattr(s, k), f"seo_scan.{k}")
        for k in ("mask", "fetch", "analyse_html", "crawl", "INJECTION_RX", "_ANSI_ESC", "bare_host", "decode", "main"):
            self.assertTrue(callable(getattr(s, k)) or getattr(s, k) is not None, k)

    def test_safety_limits(self):
        self.assertEqual(s.MAX_BYTES, 5 * 1024 * 1024)
        self.assertEqual((s.TIMEOUT, s.TOTAL_TIMEOUT, s.MAX_REDIRECTS, s.DELAY), (15, 30, 10, 1.0))
        self.assertEqual(s.ALLOWED_PORTS, {80, 443})
        self.assertEqual(s.SITEMAP_MAX, 50 * 1024 * 1024)
        self.assertTrue(s.UA.startswith("organic-visibility-audit-skill-by-rudrabha-mukherjee/"))

    def test_replacing_a_name_on_seo_scan_reaches_the_modules(self):
        import seo_fetch, seo_site
        with mock.patch.object(s, "DELAY", 0), mock.patch.object(s, "fetch", lambda *a, **k: "fake"):
            self.assertEqual(seo_fetch.DELAY, 0)
            self.assertEqual(seo_site.fetch(), "fake")
        self.assertEqual(seo_fetch.DELAY, 1.0)
        self.assertIs(seo_site.fetch, seo_fetch.fetch)

    def test_command_line_works_with_isolated_python_from_another_folder(self):
        with tempfile.TemporaryDirectory() as d:
            page = Path(d) / "p.html"
            page.write_text("<html lang='en'><head><title>T</title></head><body><h1>H</h1></body></html>", encoding="utf-8")
            out = Path(d) / "o.json"
            r = subprocess.run([sys.executable, "-I", str(SCRIPTS / "seo_scan.py"), "--html", str(page), "--out", str(out)],
                               capture_output=True, text=True, cwd=d, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn('"tool": "seo_scan.py"', out.read_text(encoding="utf-8"))

    def test_modules_stay_small_enough_to_read(self):
        for name in MODULES + ("seo_scan",):
            n = len((SCRIPTS / (name + ".py")).read_text(encoding="utf-8").splitlines())
            self.assertLess(n, 1000, name)


if __name__ == "__main__":
    unittest.main()
