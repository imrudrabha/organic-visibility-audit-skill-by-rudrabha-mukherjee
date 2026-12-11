#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Content check: checks the tracked files and the commits against rules given in the CONTENT_RULES environment
variable (in the workflow: a repository secret, so the rules can change without a commit). Sections:

  [words]     one regular expression per line, matched without regard to letter case, against every line of every
              tracked text file, every tracked file path, and, for each commit in --range, its author and committer
              lines, its message and every line it added
  [files]     one path pattern per line (fnmatch, "*" also matches "/"); every tracked file must match one
  [hashes]    "<sha256>  <path>" per line; the file must exist and have exactly this SHA-256
  [people]    one e-mail address per line; every commit's author and committer must use one of them

Lines starting with "#" and empty lines are ignored; to match a literal "#" at the start, write "\\#". Leading and
trailing spaces of a line are ignored. Results name the item number and where it was found, not the matched text,
as secret scanners do. In GitHub Actions (public logs) only item numbers and counts are printed.
Exit code 0 = no findings, 1 = findings, 2 = the rules or the repository cannot be read.

Usage:  python -I tools/content_check.py [--range <git revision range>]
Standard library only.
"""
import argparse, fnmatch, hashlib, os, re, subprocess, sys

SECTIONS = ("words", "files", "hashes", "people")
TEXT_LIMIT = 5 * 1024 * 1024


class RulesError(ValueError):
    pass


def parse_rules(text):
    """{section: [lines]}; raises RulesError for an unknown section or a bad pattern or hash line."""
    rules, current = {s: [] for s in SECTIONS}, None
    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"\[(\w+)\]", line)
        if m:
            if m.group(1) not in SECTIONS:
                raise RulesError("unknown section")
            current = m.group(1)
            continue
        if current is None:
            raise RulesError("a rule line comes before any section")
        rules[current].append(line)
    for i, w in enumerate(rules["words"], 1):
        try:
            re.compile(w, re.I)
        except (re.error, OverflowError, RecursionError, ValueError):
            raise RulesError(f"word item {i} is not a valid pattern") from None
    for i, h in enumerate(rules["hashes"], 1):
        if not re.fullmatch(r"[0-9a-fA-F]{64}\s+\S.*", h):
            raise RulesError(f"hash item {i} is not '<sha256>  <path>'")
    return rules


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def text_of(data):
    return data.decode("utf-8", "replace")


def tracked_files():
    return [p for p in text_of(git("ls-files", "-z")).split("\0") if p]


class Findings:
    """Collects findings as (item label, place); prints places only when the log is private."""

    def __init__(self):
        self.items = []

    def add(self, label, place):
        self.items.append((label, place))

    def report(self, public):
        if public:
            counts = {}
            for label, _ in self.items:
                counts[label] = counts.get(label, 0) + 1
            return [f"{label}: {n} finding(s)" for label, n in sorted(counts.items())]
        return [f"{label}: {place}" for label, place in self.items]


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def check_files(paths, rules, found, read=read_bytes):
    """Files not on the file list, word items in file paths and lines, and changed or missing protected files.
    Returns the number of files not read as text (binary or very large)."""
    words = [re.compile(w, re.I) for w in rules["words"]]
    if rules["files"]:
        for p in paths:
            if not any(fnmatch.fnmatchcase(p, pat) for pat in rules["files"]):
                found.add("file list", f"file {p}")
    skipped = 0
    for p in paths:
        for i, rx in enumerate(words, 1):
            if rx.search(p):
                found.add(f"item {i}", f"path {p}")
        try:
            data = read(p)
        except OSError:
            continue
        if len(data) > TEXT_LIMIT or b"\0" in data[:8192]:
            skipped += 1
            continue
        for n, line in enumerate(text_of(data).split("\n"), 1):
            for i, rx in enumerate(words, 1):
                if rx.search(line):
                    found.add(f"item {i}", f"file {p}, line {n}")
    for i, h in enumerate(rules["hashes"], 1):
        digest, path = h.split(None, 1)
        try:
            ok = hashlib.sha256(read(path.strip())).hexdigest() == digest.lower()
        except OSError:
            ok = False
        if not ok:
            found.add(f"protected item {i}", "missing or changed")
    return skipped


def commits(rev_range):
    """[(sha, author e-mail, committer e-mail, text)] for the range. text holds the author and committer names, the
    message and every line the commit added (diff lines starting with '+')."""
    raw = text_of(git("log", "-z", "--format=%H%x1f%ae%x1f%ce%x1f%an%n%cn%n%B", rev_range))
    out = []
    for rec in raw.split("\0"):
        rec = rec.strip("\n")
        if not rec:
            continue
        fields = rec.split("\x1f", 3)
        if len(fields) != 4 or not re.fullmatch(r"[0-9a-f]{40,64}", fields[0]):
            raise RuntimeError("a commit record could not be read")
        sha, ae, ce, rest = fields
        diff = text_of(git("diff-tree", "-p", "--root", "-r", "--no-color", "--no-ext-diff", "--unified=0",
                           "--format=", sha))
        added = [ln[1:] for ln in diff.split("\n") if ln.startswith("+") and not ln.startswith("+++ ")]
        out.append((sha, ae, ce, rest + "\n" + "\n".join(added)))
    return out


def check_commits(items, rules, found):
    words = [re.compile(w, re.I) for w in rules["words"]]
    people = {p.lower() for p in rules["people"]}
    for sha, ae, ce, text in items:
        short = sha[:12]
        if people and (ae.lower() not in people or ce.lower() not in people):
            found.add("people", f"commit {short}")
        for addr in (ae, ce):
            for i, rx in enumerate(words, 1):
                if rx.search(addr):
                    found.add(f"item {i}", f"commit {short}, e-mail")
        for n, line in enumerate(text.split("\n"), 1):
            for i, rx in enumerate(words, 1):
                if rx.search(line):
                    found.add(f"item {i}", f"commit {short}, line {n}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--range", help="git revision range of the commits to check, for example HEAD")
    a = ap.parse_args(argv)
    text = os.environ.get("CONTENT_RULES", "")
    if not text.strip():
        print("Content check: the rules are not set (CONTENT_RULES).")
        return 2
    try:
        rules = parse_rules(text)
    except RulesError as e:
        print(f"Content check: the rules cannot be read ({e}).")
        return 2
    found = Findings()
    try:
        if a.range and text_of(git("rev-parse", "--is-shallow-repository")).strip() == "true":
            print("Content check: this is a shallow clone, so not every commit can be checked. Fetch the full history.")
            return 2
        skipped = check_files(tracked_files(), rules, found)
        if a.range:
            check_commits(commits(a.range), rules, found)
    except (subprocess.CalledProcessError, OSError, RuntimeError):
        print("Content check: the repository or the commit range cannot be read.")
        return 2
    for line in found.report(public=bool(os.environ.get("GITHUB_ACTIONS"))):
        print(line)
    print(f"Content check: {len(found.items)} finding(s); {skipped} binary or very large file(s) not read as text.")
    return 1 if found.items else 0


if __name__ == "__main__":
    sys.exit(main())
