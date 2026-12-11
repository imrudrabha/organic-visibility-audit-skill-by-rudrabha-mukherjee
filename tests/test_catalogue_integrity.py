# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Integrity of the catalogues (parameters.csv, platforms/youtube-factors.csv, sources.csv, official-hosts.txt). No network."""
import csv, json, re, subprocess, sys, tempfile, unittest, urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
REF = REPO / "shared" / "references"
METHODS = {"FIELD-DATA", "LIVE-SEARCH", "MODEL-REVIEW", "OWNER-DATA", "REFERENCE", "RENDER", "SCRIPT-CRAWL", "SCRIPT-HTML", "SCRIPT-HTTP"}
YOUTUBE_METHODS = {"OWNER-CHECK", "OWNER-CHECK+MODEL-REVIEW", "OWNER-STUDIO", "OWNER-STUDIO+MODEL-REVIEW", "MODEL-REVIEW",
                   "REFERENCE", "SCRIPT-HTML"}


def _bare(host):
    """Drop one leading "www." (str.removeprefix needs Python 3.9; the scripts support 3.8)."""
    return host[4:] if host.startswith("www.") else host


def rows(name):
    with open(REF / name, encoding="utf-8", newline="") as f:
        return list(csv.reader(f))


class Catalogue(unittest.TestCase):
    def test_parameters_rows_are_well_formed(self):
        r = rows("parameters.csv")
        head = r[0]
        self.assertEqual(len(r) - 1, 452)
        self.assertEqual([x[0] for x in r[1:] if len(x) != len(head)], [])     # a stray comma shifts the columns
        cm, refs = head.index("check_method"), head.index("source_refs")
        self.assertEqual({x[cm] for x in r[1:]} - METHODS, set())
        source_ids = {x[0] for x in rows("sources.csv")[1:]}
        for x in r[1:]:
            for ref in filter(None, (s.strip() for s in x[refs].replace(";", ",").split(","))):
                self.assertIn(ref, source_ids, f"{x[0]} cites unknown source {ref}")

    def test_source_refs_are_plain_numbers_of_listed_sources(self):
        r = rows("parameters.csv")
        refs = r[0].index("source_refs")
        source_ids = {x[0] for x in rows("sources.csv")[1:]}
        bad = [(x[0], token) for x in r[1:] if x[refs] for token in x[refs].split(";")
               if not re.fullmatch(r"\d+", token) or token not in source_ids]
        self.assertEqual(bad, [])     # one form only: numbers joined by ";", no spaces, each a ref in sources.csv

    def test_youtube_owner_checklist_rows_are_well_formed(self):
        r = rows("platforms/youtube-factors.csv")
        head = r[0]
        self.assertEqual([x[0] for x in r[1:]], [f"Y{n:03d}" for n in range(1, 67)])
        self.assertEqual([x[0] for x in r[1:] if len(x) != len(head)], [])
        self.assertEqual({x[head.index("check_method")] for x in r[1:]} - YOUTUBE_METHODS, set())
        urls = {x[rows("sources.csv")[0].index("url")] for x in rows("sources.csv")[1:]}
        for x in r[1:]:
            self.assertIn(x[head.index("source_url")], urls, f"{x[0]} links to a page that is not in sources.csv")

    def test_sources_rows_and_official_hosts_agree(self):
        r = rows("sources.csv")
        head = r[0]
        self.assertEqual([x[0] for x in r[1:] if len(x) != len(head)], [])
        auth = head.index("authority")
        hosts = {_bare(line.strip().lower()) for line in (REF / "official-hosts.txt").read_text(encoding="utf-8").splitlines()
                 if line.strip() and not line.startswith("#")}
        for x in r[1:]:
            host = _bare((urllib.parse.urlsplit(x[head.index("url")]).hostname or "").lower())
            if not host:
                continue
            if x[auth] in ("official", "standard"):
                self.assertIn(host, hosts, f"source {x[0]} is {x[auth]} but its host is not in official-hosts.txt")
            else:
                self.assertNotIn(host, hosts, f"source {x[0]} is {x[auth]} but its host is in official-hosts.txt")

    def test_audit_workflow_steps_run_offline(self):
        """Three scanner commands on a saved page: all must exit 0."""
        scripts = REPO / "shared" / "scripts"
        with tempfile.TemporaryDirectory() as d:
            for args in (["seo_scan.py", "--html", str(REPO / "tests" / "structured-data-microdata.html"), "--base-url", "https://example.com/",
                          "--out", f"{d}/scan.json"],
                         ["coverage_check.py", "plan", "--have", "network", "--out", f"{d}/plan.json"],
                         ["coverage_check.py", "verify", "--scan", f"{d}/scan.json", "--out", f"{d}/coverage.json"]):
                r = subprocess.run([sys.executable, "-I", str(scripts / args[0])] + args[1:], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, args[0] + " " + r.stderr[-500:])
            cov = json.loads(Path(d, "coverage.json").read_text(encoding="utf-8"))
            self.assertEqual(cov["factors_cited"], 0)       # a scan alone never makes anything 'cited'


if __name__ == "__main__":
    unittest.main()
