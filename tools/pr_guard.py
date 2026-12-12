#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Pull request guard: checks what a pull request would bring to main before it can be merged, with the same
CONTENT_RULES as tools/content_check.py (a repository secret).

It reads the pull request only through the GitHub API (title, description, branch name, opener, commits, changed
files and added lines). It never checks out or runs the pull request's code, so the workflow that runs it
(pr-guard.yml, trigger pull_request_target) always runs the reviewed version from main, which a pull request
cannot change.

Findings:
  title, description, branch name   a [words] item in the pull request's title, description or branch name
  opener                            the pull request was not opened by the repository owner
  fork                              the pull request comes from another repository
  commit                            a [words] item in a commit's author or committer name or message, or an
                                    author or committer e-mail not in [people]
  path, added line                  a [words] item in a changed file's path or in a line the pull request adds
  file list                         a new or renamed file that is not on the [files] list
  safety file                       the pull request changes a file that keeps the checks honest (SAFETY_FILES);
                                    those change only through a deliberate settings step by the owner
  size                              more commits or files than the API lists, so the check cannot see all of them

In GitHub Actions (public logs) only item labels and counts are printed, never the matched text.
Exit code 0 = no findings, 1 = findings, 2 = the rules, the event or the API cannot be read.

Usage (in the workflow):  python -I tools/pr_guard.py
Environment: CONTENT_RULES, GITHUB_EVENT_PATH, GITHUB_REPOSITORY, GITHUB_API_URL, GH_TOKEN. Standard library only.
"""
import fnmatch, json, os, re, sys, urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import content_check as cc  # noqa: E402

SAFETY_FILES = (".github/*", "tools/content_check.py", "tools/pr_guard.py", "tools/check_hosted_only.py",
                "tests/test_content_check.py", "tests/test_pr_guard.py", "tests/test_hosted_only.py")
MAX_COMMITS = 250     # the API lists at most 250 commits of a pull request
MAX_FILES = 3000      # and at most 3000 changed files


def matches(patterns, path):
    return any(fnmatch.fnmatchcase(path, p) for p in patterns)


def check(event, rules, commits, files, found):
    """Adds every finding to found. commits and files are the API lists for the pull request."""
    pr, repo = event["pull_request"], event["repository"]
    words = [re.compile(w, re.I) for w in rules["words"]]

    def scan(label, text):
        for i, rx in enumerate(words, 1):
            if rx.search(text or ""):
                found.add(f"item {i}", label)

    scan("title", pr.get("title"))
    scan("description", pr.get("body"))
    scan("branch name", pr["head"]["ref"])
    if pr["user"]["login"].lower() != repo["owner"]["login"].lower():
        found.add("opener", "pull request opener")
    head_repo = (pr["head"].get("repo") or {}).get("full_name")
    if head_repo != repo["full_name"]:
        found.add("fork", "pull request source")
    if pr.get("commits", 0) > MAX_COMMITS or len(commits) > MAX_COMMITS:
        found.add("size", "commits")
    if pr.get("changed_files", 0) > MAX_FILES or len(files) > MAX_FILES:
        found.add("size", "files")

    people = {p.lower() for p in rules["people"]}
    for c in commits:
        short, info = c["sha"][:7], c["commit"]
        a, m = info.get("author") or {}, info.get("committer") or {}
        if people and ((a.get("email") or "").lower() not in people or (m.get("email") or "").lower() not in people):
            found.add("people", f"commit {short}")
        scan(f"commit {short}", "\n".join([a.get("name") or "", m.get("name") or "", info.get("message") or ""]))

    for f in files:
        paths = [f["filename"]] + ([f["previous_filename"]] if f.get("previous_filename") else [])
        for p in paths:
            scan(f"path {p}", p)
            if matches(SAFETY_FILES, p):
                found.add("safety file", f"file {p}")
        if rules["files"] and f.get("status") != "removed" and not matches(rules["files"], f["filename"]):
            found.add("file list", f"file {f['filename']}")
        for n, line in enumerate((f.get("patch") or "").split("\n"), 1):
            if line.startswith("+") and not line.startswith("+++"):
                scan(f"added line in {f['filename']} (patch line {n})", line[1:])


def api_list(path, token, limit, base=None):
    """All pages of a GitHub API list, up to limit items. base is the API address GitHub Actions gives."""
    base = base or os.environ["GITHUB_API_URL"]
    if not base.startswith("https://"):
        raise ValueError("the API address must use https")
    out, page = [], 1
    while len(out) < limit:
        req = urllib.request.Request(f"{base}{path}?per_page=100&page={page}", headers={
            "Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "pr-guard"})
        with urllib.request.urlopen(req, timeout=30) as r:
            items = json.loads(r.read().decode("utf-8"))
        if not isinstance(items, list):
            raise ValueError("unexpected API answer")
        out += items
        if len(items) < 100:
            break
        page += 1
    return out


def main(env=os.environ, fetch=api_list):
    public = env.get("GITHUB_ACTIONS") == "true"
    if not env.get("CONTENT_RULES"):
        print("PR guard: the rules are not set (CONTENT_RULES).")
        return 2
    try:
        rules = cc.parse_rules(env["CONTENT_RULES"])
    except cc.RulesError as e:
        print(f"PR guard: the rules cannot be read ({e}).")
        return 2
    try:
        with open(env["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
            event = json.load(fh)
        number, name, token = event["pull_request"]["number"], env["GITHUB_REPOSITORY"], env.get("GH_TOKEN", "")
        commits = fetch(f"/repos/{name}/pulls/{number}/commits", token, MAX_COMMITS + 1)
        files = fetch(f"/repos/{name}/pulls/{number}/files", token, MAX_FILES + 1)
    except (OSError, KeyError, TypeError, ValueError):
        print("PR guard: the pull request or the API cannot be read.")
        return 2
    found = cc.Findings()
    check(event, rules, commits, files, found)
    for line in found.report(public):
        print(line)
    print(f"PR guard: {len(found.items)} finding(s); {len(commits)} commit(s) and {len(files)} file(s) checked.")
    return 1 if found.items else 0


if __name__ == "__main__":
    sys.exit(main())
