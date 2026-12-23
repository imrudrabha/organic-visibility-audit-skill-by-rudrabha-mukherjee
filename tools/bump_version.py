# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Change the current version number, and only the current version number.

  python -I tools/bump_version.py 1.2.3 --day 2026-12-31            change the files
  python -I tools/bump_version.py 1.2.3 --day 2026-12-31 --dry-run  only list what would change

A plain search and replace would also rewrite other sentences that hold the same number. This tool
replaces the old number only where it names the current version: "version X", "Version X", "VERSION X",
'version: "X"', 'version = "X"', "version **X**", "Audit vX", "Mukherjee vX", "mukherjee/X" (user agent) and "-vX.zip".
Every other mention (such as "fixed in 1.2.3" or a range such as "1.0.0 to 1.2.3") is left alone; the change log is
written by hand for each release. Standard library only.
"""
import argparse
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
FILES = ("CITATION.cff", "pyproject.toml", "README.md", "INSTALL-WITH-AI.md", "docs/install.md",
         "shared/references/platforms/youtube.md", "shared/references/report-template.md",
         "shared/scripts/seo_fetch.py", "shared/scripts/seo_scan.py",
         "tools/SKILL.template.md", "tools/build_packages.py", "tools/source_watch.py")
CURRENT_FORMS = r'((?:(?<!cff-)[Vv]ersion|VERSION)(?::\s*"?| = "|-| | \*\*)|Audit v|Mukherjee v|mukherjee/|-v|download/v|tags/v)'


def current_version():
    return re.search(r'^version:\s*"?([\d.]+)', (REPO / "CITATION.cff").read_text(encoding="utf-8"), re.M).group(1)


def bump_text(text, old, new):
    """(new text, number of replacements). The old number is replaced only in the forms listed above, and never
    when another digit or a dot and a digit follow it (so 1.2.3 never matches inside 1.2.30)."""
    rx = re.compile(CURRENT_FORMS + re.escape(old) + r"(?![0-9]|\.[0-9])")
    return rx.subn(lambda m: m.group(1) + new, text)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("new")
    ap.add_argument("--day", required=True, help="release day, YYYY-MM-DD (SKILL.template.md 'released', CITATION.cff 'date-released')")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    if not re.fullmatch(r"\d+\.\d+\.\d+", a.new) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", a.day):
        sys.exit("give the new version as 1.2.3 and the day as YYYY-MM-DD")
    old = current_version()
    total = 0
    for rel in FILES:
        p = REPO / rel
        text = p.read_text(encoding="utf-8")
        out, n = bump_text(text, old, a.new)
        if rel == "CITATION.cff":
            out, k = re.subn(r'(\ndate-released:\s*"?)\d{4}-\d{2}-\d{2}', r"\g<1>" + a.day, out)
            n += k
        if rel == "tools/SKILL.template.md":
            out, k = re.subn(r'(\n\s*released:\s*")\d{4}-\d{2}-\d{2}(")', r"\g<1>" + a.day + r"\2", out)
            n += k
        left = len(re.findall(re.escape(old) + r"(?![0-9]|\.[0-9])", out))
        print(f"{rel}: {n} change(s){f'; {left} other mention(s) of {old} left as they are' if left else ''}")
        total += n
        if not a.dry_run and out != text:
            with open(p, "w", encoding="utf-8", newline="\n") as f:   # Path.write_text(newline=) needs Python 3.10
                f.write(out)
    print(f"{'would change' if a.dry_run else 'changed'} {total} place(s): {old} -> {a.new}")


if __name__ == "__main__":
    main()
