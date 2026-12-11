# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""tools/content_check.py: rule parsing, file and commit findings, history scanning, and that results name the place,
not the text (and in public logs only counts). Commit tests use a throwaway Git repository in a temporary folder,
isolated from the user's and the system's Git settings."""
import hashlib
import io
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
import content_check as c   # noqa: E402

RULES = """
# sample rules
[words]
sample-term-\\w+
[files]
docs/*
README.md
[hashes]
%s  README.md
[people]
owner@example.org
"""


class Parsing(unittest.TestCase):
    def test_bad_rules_are_refused(self):
        for bad in ("[other]\nx", "x\n[words]", "[words]\n(", "[hashes]\nnot-a-hash  a", "[words]\nx{4294967296}",
                    "[words]\n" + "(" * 2000 + ")" * 2000):
            with self.assertRaises(c.RulesError, msg=bad[:40]):
                c.parse_rules(bad)


class Files(unittest.TestCase):
    def setUp(self):
        self.files = {"README.md": b"hello\n", "docs/a.md": b"one\nhas sample-term-word here\n", "x.bin": b"\0\0",
                      "docs/sample-term-name.md": b"ok\n"}
        self.rules = c.parse_rules(RULES % hashlib.sha256(b"hello\n").hexdigest())

    def read(self, p):
        if p not in self.files:
            raise OSError(p)
        return self.files[p]

    def test_findings_name_the_place_not_the_text(self):
        found = c.Findings()
        skipped = c.check_files(list(self.files), self.rules, found, self.read)
        out = found.report(public=False)
        self.assertIn("file list: file x.bin", out)
        self.assertIn("item 1: file docs/a.md, line 2", out)
        self.assertIn("item 1: path docs/sample-term-name.md", out)
        self.assertEqual(skipped, 1)
        self.assertEqual(len(out), 3)

    def test_public_log_shows_only_counts(self):
        found = c.Findings()
        c.check_files(list(self.files), self.rules, found, self.read)
        out = found.report(public=True)
        self.assertEqual(out, ["file list: 1 finding(s)", "item 1: 2 finding(s)"])
        self.assertFalse(any("docs/" in line or "x.bin" in line for line in out))

    def test_changed_or_missing_protected_file(self):
        for files in ({"README.md": b"changed\n"}, {}):
            self.files = files
            found = c.Findings()
            c.check_files(list(files), self.rules, found, self.read)
            self.assertIn("protected item 1: missing or changed", found.report(public=False))


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class History(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        GIT_AUTHOR_NAME="Owner", GIT_AUTHOR_EMAIL="owner@example.org",
                        GIT_COMMITTER_NAME="Owner", GIT_COMMITTER_EMAIL="owner@example.org")
        self.git("init", "-q", "-b", "main")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args, env=None):
        return subprocess.run(["git", *args], cwd=self.dir, env=env or self.env, capture_output=True, check=True)

    def commit(self, name, text, env=None):
        pathlib.Path(self.dir, name).write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "update " + name, env=env)

    def run_check(self, rules, *args, actions=False):
        env = {"CONTENT_RULES": rules, "GITHUB_ACTIONS": "true" if actions else ""}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), redirect_stdout(out):
            cwd = os.getcwd()
            os.chdir(self.dir)
            try:
                code = c.main(list(args))
            finally:
                os.chdir(cwd)
        return code, out.getvalue()

    def test_word_added_then_removed_is_still_found(self):
        self.commit("a.md", "sample-term-word\n")
        self.commit("a.md", "clean now\n")
        code, out = self.run_check("[words]\nsample-term-\\w+", "--range", "HEAD")
        self.assertEqual(code, 1, out)
        self.assertIn("item 1: commit", out)
        self.assertNotIn("sample-term-word", out)
        code, _ = self.run_check("[words]\nsample-term-\\w+")          # without --range only the files count
        self.assertEqual(code, 0)

    def test_other_author_and_message_lines(self):
        self.commit("a.md", "x\n")
        other = dict(self.env, GIT_AUTHOR_EMAIL="someone@example.net")
        self.commit("b.md", "y\n", env=other)
        code, out = self.run_check("[people]\nowner@example.org", "--range", "HEAD")
        self.assertEqual(code, 1)
        self.assertEqual(out.count("people: commit"), 1)
        code, out = self.run_check("[words]\n^update b", "--range", "HEAD")
        self.assertEqual(code, 1)

    def test_clean_history_passes(self):
        self.commit("a.md", "x\n")
        code, out = self.run_check("[words]\nsample-term-\\w+\n[people]\nowner@example.org", "--range", "HEAD")
        self.assertEqual(code, 0, out)

    def test_public_log_hides_places(self):
        self.commit("a.md", "sample-term-word\n")
        code, out = self.run_check("[words]\nsample-term-\\w+", "--range", "HEAD", actions=True)
        self.assertEqual(code, 1)
        self.assertNotIn("a.md", out)
        self.assertNotIn("commit ", out)

    def test_empty_repository_and_shallow_clone_stop_with_2(self):
        code, _ = self.run_check("[words]\nx", "--range", "HEAD")
        self.assertEqual(code, 2)
        self.commit("a.md", "1\n")
        self.commit("a.md", "2\n")
        shallow = pathlib.Path(self.dir, "shallow")
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + pathlib.Path(self.dir).as_posix(), str(shallow)],
                       env=self.env, capture_output=True, check=True)
        saved, self.dir = self.dir, str(shallow)
        try:
            code, out = self.run_check("[words]\nx", "--range", "HEAD")
        finally:
            self.dir = saved
        self.assertEqual(code, 2, out)


class Main(unittest.TestCase):
    def test_missing_or_unreadable_rules_exit_2(self):
        for value in ("", "[nope]"):
            with mock.patch.dict(os.environ, {"CONTENT_RULES": value}), redirect_stdout(io.StringIO()):
                self.assertEqual(c.main([]), 2)


if __name__ == "__main__":
    unittest.main()
