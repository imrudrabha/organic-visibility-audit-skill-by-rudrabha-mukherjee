# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Tests for the repository's runner rule (tools/check_hosted_only.py). No network."""
import sys, tempfile, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
import check_hosted_only as h  # noqa: E402

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
GOOD = f"""name: ok
on:
  push:
    branches:
      - "**"
  workflow_dispatch:
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@{SHA} # v7.0.1
      - run: echo hi
"""


def breaches(workflow_text, extra_files=()):
    with tempfile.TemporaryDirectory() as d:
        wf = Path(d) / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "w.yml").write_text(workflow_text, encoding="utf-8")
        for name in extra_files:
            (Path(d) / ".github" / name).write_text("version: 2\n", encoding="utf-8")
        _, found = h.static_check(Path(d))
        return [p for ps in found.values() for p in ps]


def codes(text, extra_files=()):
    return {p[:2] for p in breaches(text, extra_files)}


def guard_codes(text):
    with tempfile.TemporaryDirectory() as d:
        wf = Path(d) / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "pr-guard.yml").write_text(text, encoding="utf-8")
        _, found = h.static_check(Path(d))
        return {p[:3].strip() for ps in found.values() for p in ps}


class HostedOnly(unittest.TestCase):
    def test_this_repository_workflows_obey_the_rule(self):
        files, found = h.static_check(REPO)
        self.assertTrue(files)
        self.assertEqual(found, {})

    def test_good_workflow_passes(self):
        self.assertEqual(breaches(GOOD), [])

    def test_self_hosted_runner_is_caught(self):
        for label in ("[self-hosted, linux, x64]", "self-hosted", "[self-hosted]"):
            self.assertIn("H1", codes(GOOD.replace("ubuntu-latest", label)), label)
            self.assertIn("H3", codes(GOOD.replace("ubuntu-latest", label)), label)

    def test_other_or_larger_runner_is_caught(self):
        for label in ("windows-latest", "ubuntu-latest-16-cores", "${{ matrix.os }}", "[ubuntu-latest]"):
            self.assertIn("H1", codes(GOOD.replace("runs-on: ubuntu-latest", "runs-on: " + label)), label)

    def test_ubuntu_2404_is_allowed_for_the_oldest_python(self):
        self.assertEqual(breaches(GOOD.replace("runs-on: ubuntu-latest", "runs-on: ubuntu-24.04")), [])
        for label in ("ubuntu-22.04", "ubuntu-24.04-arm", "ubuntu-24.04-16-cores", "[ubuntu-24.04]"):
            self.assertIn("H1", codes(GOOD.replace("runs-on: ubuntu-latest", "runs-on: " + label)), label)

    def test_public_tests_run_on_newest_and_oldest_python(self):
        text = (h.github_dir(REPO) / "workflows" / "tests.yml").read_text(encoding="utf-8")
        self.assertIn('python-version: "3.8"', text)
        self.assertIn("  tests:\n    runs-on: ubuntu-latest\n", text)   # the required check keeps its name
        self.assertIn("--require-hashes -r tools/requirements-ci.txt", text)

    def test_second_runs_on_is_caught(self):
        text = GOOD.replace("      - run: echo hi\n", "      - run: echo hi\n        runs-on: self-hosted\n")
        self.assertIn("H3", codes(text))

    def test_reusable_workflow_is_caught(self):
        text = GOOD.replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    uses: x/y/.github/workflows/b.yml@main\n")
        self.assertIn("H2", codes(text))

    def test_dangerous_triggers_are_caught(self):
        for trig in ("pull_request_target", "workflow_run", "pull_request", "schedule", "issue_comment"):
            self.assertIn("H4", codes(GOOD.replace("  workflow_dispatch:\n", f"  {trig}:\n")), trig)

    def test_pr_guard_exception_is_narrow(self):
        guard = GOOD.replace("  push:\n    branches:\n      - \"**\"\n  workflow_dispatch:\n",
                             "  pull_request_target:\n    types:\n      - opened\n")
        self.assertIn("pull_request_target", guard)
        self.assertEqual(guard_codes(guard), set())
        self.assertIn("H4", codes(guard))                       # any other file name: refused
        self.assertIn("H10", guard_codes(guard.replace("  pull_request_target:\n", "  workflow_dispatch:\n  pull_request_target:\n")))
        for bad in ("        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
                    "        with:\n          repository: someone/fork\n",
                    "      - run: git fetch origin refs/pull/1/head\n",
                    "      - run: echo ${{ github.head_ref }}\n"):
            text = guard.replace("      - run: echo hi\n", "      - run: echo hi\n" + bad) if "run:" in bad else \
                guard.replace("# v7.0.1\n", "# v7.0.1\n" + bad)
            self.assertIn("H10", guard_codes(text), bad)

    def test_unpinned_or_local_action_is_caught(self):
        for ref in ("actions/checkout@v7", "actions/checkout@main", "./local-action", "docker://alpine:3",
                    f"actions/checkout@{SHA[:12]}"):
            self.assertIn("H5", codes(GOOD.replace(f"actions/checkout@{SHA}", ref)), ref)

    def test_wide_default_permissions_are_caught(self):
        self.assertIn("H6", codes(GOOD.replace("permissions:\n  contents: read\n", "permissions: write-all\n")))
        self.assertIn("H6", codes(GOOD.replace("permissions:\n  contents: read\n", "permissions:\n  contents: write\n")))
        self.assertIn("H6", codes(GOOD.replace("permissions:\n  contents: read\n", "")))

    def test_flow_style_and_tricks_are_refused(self):
        self.assertIn("H7", codes(GOOD.replace("on:\n  push:\n    branches:\n      - \"**\"\n  workflow_dispatch:\n", "on: [push]\n")))
        self.assertIn("H7", codes(GOOD.replace("  a:\n", "  \"a\":\n")))
        self.assertIn("H7", codes(GOOD.replace("    runs-on: ubuntu-latest\n", "\t runs-on: ubuntu-latest\n")))

    def test_uses_in_other_forms_is_caught(self):
        # flow-style and quoted 'uses' keys must be pinned too
        line = f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
        for bad in ("      - {uses: evil/action@main}\n", '      - "uses": evil/action@v1\n',
                    "      - 'uses': evil/action@v1\n", f"      - {{uses: actions/checkout@{SHA}}}\n"):
            self.assertIn("H5", codes(GOOD.replace(line, bad)), bad)
        self.assertEqual(breaches(GOOD), [])
        # the word "uses:" in a step name or a run command is not a key
        text = GOOD.replace("      - run: echo hi\n", "      - name: Show which steps uses: a pinned action\n"
                            "        run: grep -n \"uses:\" .github/workflows/*.yml\n")
        self.assertNotEqual(text, GOOD)
        self.assertEqual(breaches(text), [])

    def test_container_and_services_are_caught(self):
        for extra in ("    container: node:20\n", "    container:\n      image: alpine\n",
                      "    services:\n      db:\n        image: postgres\n"):
            self.assertIn("H9", codes(GOOD.replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n" + extra)), extra)

    def test_dependabot_is_caught(self):
        self.assertIn("H8", codes(GOOD, extra_files=("dependabot.yml",)))


if __name__ == "__main__":
    unittest.main()
