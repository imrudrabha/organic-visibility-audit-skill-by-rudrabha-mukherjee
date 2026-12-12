#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
"""Enforce the repository's runner rule: every job runs on a fresh, standard GitHub-hosted runner, never on a
self-hosted runner, and no outside code can reach a token.

  python -I tools/check_hosted_only.py             checks .github/
  python -I tools/check_hosted_only.py --root DIR  checks DIR/.github/

Rules (any breach fails, exit code 1):
  H1  every job has exactly one of:  runs-on: ubuntu-latest  or  runs-on: ubuntu-24.04
      (standard x64 runners). ubuntu-24.04 is
      allowed only because Python 3.8, the oldest supported version, has no build for ubuntu-latest (26.04)
  H2  no job calls a reusable workflow (job-level "uses:"), because the called workflow could pick another runner
  H3  no other "runs-on" line, and the word "self-hosted" appears nowhere outside comments
  H4  only push and workflow_dispatch triggers: no pull_request_target, workflow_run, pull_request or schedule;
      the one exception is H10
  H5  every action is pinned to a full 40-character commit SHA (owner/name@<sha>); no local or Docker actions;
      'uses:' only as a plain step line (not inside {...} or [...], and not as a quoted key)
  H6  the workflow-level permissions block is exactly "contents: read"; wider rights only inside a job
  H7  plain block style only at workflow, trigger and job level (no {...} or [...], quoted keys, anchors, tabs
      or duplicate keys; 2-space indentation), so this line reader cannot be fooled by another way of writing
  H8  no Dependabot configuration file (.github/dependabot.yml): no version-update pull requests
  H9  no job 'container:' or 'services:' (their Docker images would not be pinned or checked)
  H10 only the file pr-guard.yml may use pull_request_target, as its only trigger, and it must never name the pull
      request's code (no "ref:" or "repository:" line, no head ref or SHA, no refs/pull): it runs main's code
      and reads the pull request through the API only
Standard-library Python 3.8+ only.
"""
import argparse, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = ("runs-on: ubuntu-latest", "runs-on: ubuntu-24.04")
ALLOWED_TRIGGERS = ("push", "workflow_dispatch")
GUARD_FILE, GUARD_TRIGGER = "pr-guard.yml", "pull_request_target"
PR_CODE_RE = re.compile(r"^\s*(?:-\s+)?(?:ref|repository)\s*:|head[._](?:ref|sha)|head\.repo|refs/pull|merge_commit_sha")
JOB_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(#.*)?$")
TOP_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(.*)$")
TRIGGER_RE = re.compile(r"^  ([A-Za-z_]+):\s*(#.*)?$")
JOB_KEY_RE = re.compile(r"^    [A-Za-z_][A-Za-z0-9_-]*:(\s|$)")
USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)")
ANY_USES_RE = re.compile(r"""(?:^\s*(?:-\s+)?|[{,\[]\s*)["']?uses["']?\s*:""")   # "uses" in a key position only
PINNED_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _content(line):
    return bool(line.strip()) and not line.lstrip().startswith("#")


def _block(lines, start):
    out = []
    for i in range(start + 1, len(lines)):
        if lines[i] and not lines[i].startswith((" ", "#")):
            break
        out.append((i, lines[i]))
    return out


def check_workflow(path):
    problems = []
    lines = path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if any(re.match(r"^\s*\t", l) for l in lines):
        problems.append("H7 tabs used for indentation")
    for i, l in enumerate(lines):
        if _content(l) and "self-hosted" in l.split("#")[0].lower():
            problems.append(f"H3 line {i + 1} mentions 'self-hosted'")
        code = l.split("#")[0] if _content(l) else ""
        if ANY_USES_RE.search(code) and (not USES_RE.match(code) or re.search(r"[{}\[\]]", code)):
            problems.append(f"H5 line {i + 1}: write 'uses:' as a plain step line (no {{...}}, [...] or quoted key)")
        m = USES_RE.match(l) if _content(l) else None
        if m and not PINNED_RE.match(m.group(1).strip("'\"")):
            problems.append(f"H5 line {i + 1}: action '{m.group(1)}' is not pinned to a full commit SHA")
    top = {}
    for i, l in enumerate(lines):
        if not l or l.startswith((" ", "#")):
            continue
        m = TOP_RE.match(l)
        if not m:
            problems.append(f"H7 line {i + 1} is not a plain 'key:' line at workflow level")
            continue
        if m.group(1) in top:
            problems.append(f"H7 duplicate workflow-level key '{m.group(1)}'")
        top[m.group(1)] = (i, m.group(2).split("#")[0].strip())
    # permissions
    if "permissions" not in top or top["permissions"][1]:
        problems.append("H6 workflow-level 'permissions:' block missing or not written as a block")
    else:
        perms = [l.split("#")[0].strip() for _, l in _block(lines, top["permissions"][0]) if _content(l)]
        if perms != ["contents: read"]:
            problems.append(f"H6 workflow-level permissions must be exactly 'contents: read' (found {perms})")
    # triggers
    if "on" not in top:
        problems.append("H7 no plain 'on:' block found")
    elif top["on"][1]:
        problems.append("H7 'on:' must be written as a block (one trigger per line), not on one line")
    else:
        body = [(i, l) for i, l in _block(lines, top["on"][0]) if _content(l)]
        triggers = []
        for i, l in body:
            if _indent(l) < 2 or _indent(l) == 3:
                problems.append(f"H7 line {i + 1}: unexpected indentation in 'on:'")
            elif _indent(l) == 2:
                m = TRIGGER_RE.match(l)
                if not m:
                    problems.append(f"H7 line {i + 1}: write each trigger as a plain 'name:' line")
                    continue
                triggers.append(m.group(1))
        if not triggers:
            problems.append("H7 no triggers found under 'on:'")
        guard = path.name == GUARD_FILE and GUARD_TRIGGER in triggers
        if guard and triggers != [GUARD_TRIGGER]:
            problems.append(f"H10 {GUARD_FILE} must have {GUARD_TRIGGER} as its only trigger")
        for t in triggers:
            if t not in ALLOWED_TRIGGERS and not (guard and t == GUARD_TRIGGER):
                problems.append(f"H4 trigger '{t}' is not allowed (only {', '.join(ALLOWED_TRIGGERS)})")
        if guard:
            for i, l in enumerate(lines):
                if _content(l) and PR_CODE_RE.search(l.split("#")[0]):
                    problems.append(f"H10 line {i + 1}: {GUARD_FILE} must not name the pull request's code")
    # jobs
    if "jobs" not in top:
        return problems + ["no 'jobs:' section found"]
    if top["jobs"][1]:
        return problems + ["H7 'jobs:' must be written as a block, not on one line"]
    jobs, current = {}, None
    for i, l in _block(lines, top["jobs"][0]):
        if not _content(l):
            if current:
                jobs[current].append(l)
            continue
        ind = _indent(l)
        if ind in (1, 3):
            problems.append(f"H7 line {i + 1}: unexpected indentation in 'jobs:'")
        elif ind == 2:
            m = JOB_RE.match(l)
            if not m:
                problems.append(f"H7 line {i + 1}: write each job as a plain 'name:' line (no {{...}}, quotes or anchors)")
                current = None
                continue
            if m.group(1) in jobs:
                problems.append(f"H7 duplicate job '{m.group(1)}'")
            current = m.group(1)
            jobs[current] = []
        else:
            if ind == 4 and not JOB_KEY_RE.match(l):
                problems.append(f"H7 line {i + 1}: job settings must be plain 'key:' lines (no quotes, flow style or merge keys)")
            if current:
                jobs[current].append(l)
    if not jobs:
        problems.append("no jobs found under 'jobs:'")
    for name, body in jobs.items():
        runs_on = [l.strip() for l in body if l.strip().startswith("runs-on:")]
        top_runs_on = [l for l in body if l.startswith("    runs-on:")]
        for key in ("container", "services"):
            if any(re.match(r"^    " + key + r":(\s|$)", l) for l in body):
                problems.append(f"H9 job '{name}' uses '{key}:' (Docker images are not allowed)")
        if any(l.startswith("    uses:") for l in body):
            problems.append(f"H2 job '{name}' calls a reusable workflow ('uses:' at job level)")
        if len(top_runs_on) != 1 or top_runs_on[0].split("#")[0].strip() not in REQUIRED:
            problems.append(f"H1 job '{name}' must have exactly one of {' or '.join(REQUIRED)} (found {runs_on or 'none'})")
        if len(runs_on) != len(top_runs_on):
            problems.append(f"H3 job '{name}' has another 'runs-on' line")
    return problems


def github_dir(root):
    return root / ".github"


def static_check(root):
    gh = github_dir(root)
    found = {}
    wf_dir = gh / "workflows"
    files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))) if wf_dir.exists() else []
    for f in files:
        p = check_workflow(f)
        if p:
            found[f.relative_to(root).as_posix()] = p
    for name in ("dependabot.yml", "dependabot.yaml"):
        if (gh / name).exists():
            found[(gh / name).relative_to(root).as_posix()] = ["H8 Dependabot configuration is not allowed"]
    return files, found


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=str(ROOT))
    a = ap.parse_args()
    root = Path(a.root)
    files, found = static_check(root)
    for f, ps in found.items():
        for p in ps:
            print(f"BREACH  {f}: {p}")
    if not files:
        print(f"No workflow files found in {github_dir(root).relative_to(root).as_posix()}/workflows.")
        sys.exit(1)
    ok = not found
    print(f"Hosted-only check: {len(files)} workflow file(s); "
          + ("every job runs on a standard GitHub-hosted runner, actions pinned, read-only by default." if ok else "RULE BROKEN."))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
