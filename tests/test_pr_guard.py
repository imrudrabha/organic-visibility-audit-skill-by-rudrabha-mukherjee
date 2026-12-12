# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""tools/pr_guard.py: every finding, public logs show counts only, and missing rules, event or API stop the check.
Synthetic pull requests only; no network."""
import io, json, os, sys, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
import content_check as cc  # noqa: E402
import pr_guard as g  # noqa: E402

RULES = """
[words]
sample-term-\\w+
[files]
docs/*
README.md
.github/*
[people]
owner@example.org
noreply@github.com
"""
OWNER = {"name": "Owner", "email": "owner@example.org"}


def event(title="Fix a typo", body="Small fix.", ref="fix-typo", opener="owner", head_repo="owner/repo"):
    return {"repository": {"full_name": "owner/repo", "owner": {"login": "owner"}},
            "pull_request": {"number": 7, "title": title, "body": body, "commits": 1, "changed_files": 1,
                             "user": {"login": opener},
                             "head": {"ref": ref, "repo": {"full_name": head_repo} if head_repo else None}}}


def commit(message="Fix a typo", author=OWNER, committer=OWNER, sha="a" * 40):
    return {"sha": sha, "commit": {"author": author, "committer": committer, "message": message}}


def file(name="docs/a.md", patch="@@ -1 +1 @@\n-old\n+new", status="modified", previous=None):
    f = {"filename": name, "status": status, "patch": patch}
    if previous:
        f["previous_filename"] = previous
    return f


def labels(ev=None, commits=None, files=None, rules=RULES):
    found = cc.Findings()
    g.check(ev or event(), cc.parse_rules(rules), [commit()] if commits is None else commits,
            [file()] if files is None else files, found)
    return {label for label, _ in found.items}, {place for _, place in found.items}


class Findings(unittest.TestCase):
    def test_clean_pull_request_passes(self):
        self.assertEqual(labels(), (set(), set()))

    def test_words_in_title_description_and_branch_name(self):
        for kw, place in (("title", "title"), ("body", "description"), ("ref", "branch name")):
            _, places = labels(event(**{kw: "x sample-term-abc"}))
            self.assertEqual(places, {place}, kw)

    def test_empty_description_is_fine(self):
        self.assertEqual(labels(event(body=None))[0], set())

    def test_opener_must_be_the_owner(self):
        self.assertIn("opener", labels(event(opener="some-app[bot]"))[0])
        self.assertEqual(labels(event(opener="OWNER"))[0], set())

    def test_forks_are_refused(self):
        self.assertIn("fork", labels(event(head_repo="other/repo"))[0])
        self.assertIn("fork", labels(event(head_repo=None))[0])

    def test_commit_message_and_people(self):
        self.assertIn("item 1", labels(commits=[commit("Fix\n\nsample-term-trailer")])[0])
        other = {"name": "Agent", "email": "agent@example.com"}
        self.assertIn("people", labels(commits=[commit(author=other)])[0])
        self.assertIn("people", labels(commits=[commit(committer=other)])[0])
        web = {"name": "GitHub", "email": "noreply@github.com"}
        self.assertEqual(labels(commits=[commit(committer=web)])[0], set())

    def test_added_lines_only_not_removed_or_context(self):
        self.assertIn("item 1", labels(files=[file(patch="@@ -1 +1 @@\n+sample-term-x")])[0])
        self.assertEqual(labels(files=[file(patch="@@ -1 +1 @@\n-sample-term-x\n sample-term-y")])[0], set())

    def test_paths_file_list_and_renames(self):
        self.assertIn("file list", labels(files=[file("other/new.py")])[0])
        self.assertEqual(labels(files=[file("other/old.py", status="removed")])[0], set())
        self.assertIn("item 1", labels(files=[file("docs/sample-term-x.md")])[0])
        self.assertIn("item 1", labels(files=[file("docs/b.md", status="renamed", previous="docs/sample-term-y.md")])[0])

    def test_safety_files_cannot_change_in_a_pull_request(self):
        for name in (".github/workflows/tests.yml", "tools/content_check.py", "tools/pr_guard.py",
                     "tests/test_pr_guard.py"):
            self.assertIn("safety file", labels(files=[file(name)])[0], name)
        self.assertIn("safety file", labels(files=[file("docs/x.md", status="renamed",
                                                         previous=".github/workflows/w.yml")])[0])

    def test_too_many_commits_or_files(self):
        ev = event()
        ev["pull_request"]["commits"] = g.MAX_COMMITS + 1
        self.assertIn("size", labels(ev)[0])
        self.assertIn("size", labels(files=[file()] * (g.MAX_FILES + 1))[0])

    def test_no_word_rules_means_no_word_findings(self):
        self.assertEqual(labels(event(title="sample-term-x"), rules="[people]\nowner@example.org")[0], set())


class Main(unittest.TestCase):
    def run_main(self, ev, rules=RULES, public=True, fetch=None):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "event.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(ev, fh)
            env = {"GITHUB_EVENT_PATH": path, "GITHUB_REPOSITORY": "owner/repo", "GH_TOKEN": "t"}
            if rules is not None:
                env["CONTENT_RULES"] = rules
            if public:
                env["GITHUB_ACTIONS"] = "true"
            out = io.StringIO()

            def default_fetch(p, token, limit):
                return [commit()] if p.endswith("/commits") else [file()]
            with redirect_stdout(out):
                code = g.main(env, fetch or default_fetch)
            return code, out.getvalue()

    def test_clean_exits_zero(self):
        code, out = self.run_main(event())
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s)", out)

    def test_public_log_shows_counts_not_text(self):
        code, out = self.run_main(event(title="sample-term-secretword"))
        self.assertEqual(code, 1)
        self.assertNotIn("secretword", out)
        self.assertNotIn("title", out.replace("PR guard", ""))
        self.assertIn("item 1: 1 finding(s)", out)

    def test_private_log_names_the_place(self):
        _, out = self.run_main(event(title="sample-term-x"), public=False)
        self.assertIn("item 1: title", out)

    def test_missing_rules_event_or_api_stop_with_2(self):
        self.assertEqual(self.run_main(event(), rules=None)[0], 2)
        self.assertEqual(self.run_main(event(), rules="[bad]\nx")[0], 2)
        self.assertEqual(self.run_main({"repository": {}})[0], 2)

        def broken(p, token, limit):
            raise OSError("no network")
        self.assertEqual(self.run_main(event(), fetch=broken)[0], 2)


class Workflow(unittest.TestCase):
    def test_guard_workflow_runs_main_code_only(self):
        text = (REPO / ".github" / "workflows" / "pr-guard.yml").read_text(encoding="utf-8")
        self.assertIn("pull_request_target:", text)
        self.assertIn("run: python -I tools/pr_guard.py", text)
        self.assertNotRegex(text, r"head\.(ref|sha)|refs/pull|^\s*ref:")
        self.assertIn("persist-credentials: false", text)


if __name__ == "__main__":
    unittest.main()
