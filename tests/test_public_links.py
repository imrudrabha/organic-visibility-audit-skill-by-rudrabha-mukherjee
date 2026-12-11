# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""The repository has no broken links: no page links to a file that does not exist. No network."""
import posixpath, re, subprocess, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LINK_RE = [re.compile(r"""(?:src|href|srcset)\s*=\s*["']([^"'#:]+)(?=["'#])"""), re.compile(r"\]\(([^)#:\s]+)(?=[)#])")]


def in_git():
    top = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout
    return bool(top.strip()) and Path(top.strip()).resolve() == REPO


def public_files():
    """{path: path} for every file tracked by Git (outside Git: every file except build output and caches)"""
    if in_git():
        tracked = subprocess.run(["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True,
                                 check=True).stdout.splitlines()
    else:
        tracked = [p.relative_to(REPO).as_posix() for p in REPO.rglob("*") if p.is_file()]
        tracked = [t for t in tracked if not t.startswith(("dist/", ".build-stage/")) and "__pycache__" not in t]
    return {rel: rel for rel in tracked}


class PublicLinks(unittest.TestCase):
    def test_workflows_and_ignore_rules_are_present(self):
        files = public_files()
        for must in (".github/workflows/tests.yml", ".github/workflows/release.yml", ".gitignore"):
            self.assertIn(must, files)
        self.assertFalse([f for f in files if f.startswith(".github/") and not f.startswith(".github/workflows/")])
        ignore = (REPO / files[".gitignore"]).read_text(encoding="utf-8").splitlines()
        for must in ("dist/", "release-files/"):
            self.assertIn(must, ignore)

    def test_no_tracked_file_is_hidden_by_the_ignore_rules(self):
        """A tracked file that .gitignore matches would be missing from a new clone
        (for example a synthetic test page)."""
        if not in_git():
            self.skipTest("not a Git checkout")
        files = public_files()
        ignore = REPO / files[".gitignore"]
        hidden = subprocess.run(["git", "-C", str(REPO), "ls-files", "-ci", f"--exclude-from={ignore}"],
                                capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertEqual([h for h in hidden if h in files], [])

    def test_no_page_links_to_a_missing_file(self):
        files = public_files()
        broken = []
        for pub, src in sorted(files.items()):
            if not pub.endswith((".md", ".html")):
                continue
            text = (REPO / src).read_text(encoding="utf-8")
            for rx in LINK_RE:
                for x in set(rx.findall(text)):
                    if x.startswith(("mailto", "data", "javascript")) or x.endswith("/"):
                        continue
                    target = posixpath.normpath(posixpath.join(posixpath.dirname(pub), x.strip()))
                    if target not in files:
                        broken.append(f"{pub} -> {x}")
        self.assertEqual(broken, [])


if __name__ == "__main__":
    unittest.main()
