# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Every web address in the public files points to an official source, a licence body,
a reserved example address or this project's own pages. No network."""
import re, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OFFICIAL = {line.strip().lower() for line in
            (REPO / "shared/references/official-hosts.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")}
OTHER_ALLOWED = {
    "rudrabha.com",                                   # the author's own site
    "github.com", "cli.github.com", "docs.github.com",  # hosting (paths checked below)
    "www.apache.org", "creativecommons.org",          # licence texts
    "opensource.org", "reuse.software",               # licence bodies
    "mirrors.creativecommons.org", "www.python.org", "www.w3.org", "opendefinition.org", "api.reuse.software",  # official logos
    "doi.org", "zenodo.org", "orcid.org",             # citation and author records
    "img.shields.io", "raw.githubusercontent.com", "docs.astral.sh",  # Ruff badge
    "policies.google.com", "search.yahoo.com", "www.googleapis.com",  # official service addresses
    "schemas.openxmlformats.org",                     # file format name space
    "antigravity.google", "code.claude.com", "learn.chatgpt.com",  # official install help pages
    "claude.ai",                                      # official app page for uploading a skill
    "example.com", "example.org", "host.invalid", "www", "x",  # reserved or placeholder examples
}
OWN_REPO = "https://github.com/imrudrabha/"
URL = re.compile(r"https?://([A-Za-z0-9.-]+)(/[^\s)\"'<>`]*)?")
SKIP = ("dist/", "skills/", ".build-stage/", "tests/", ".git/")


def host_ok(host):
    h = host.lower().rstrip(".")
    base = h[4:] if h.startswith("www.") else h
    return (h in OTHER_ALLOWED or base in OFFICIAL
            or any(base.endswith("." + o) for o in OFFICIAL))


class AllowedLinks(unittest.TestCase):
    def test_every_link_is_official_or_own(self):
        bad = []
        for p in REPO.rglob("*"):
            rel = p.relative_to(REPO).as_posix()
            if not p.is_file() or rel.startswith(SKIP) or "__pycache__" in rel:
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for m in URL.finditer(text):
                host, path = m.group(1), m.group(2) or ""
                if not host_ok(host):
                    bad.append((rel, host))
                elif host.lower() == "github.com" and path and not m.group(0).startswith(OWN_REPO):
                    bad.append((rel, m.group(0)))
        self.assertEqual(bad, [], "links outside the allowed list")


if __name__ == "__main__":
    unittest.main()
