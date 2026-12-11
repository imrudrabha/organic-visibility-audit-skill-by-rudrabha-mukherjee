#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
"""Make (or check) the SHA-256 lists attached to each release.

  python -I tools/make_checksums.py --out-dir release-files
      Needs a clean Git working tree (no uncommitted changes). Writes
        SHA256SUMS.txt          the release files in dist/: the five skill zips, the .skill copy of
                                the Claude zip and the single-file .md edition
        SOURCE-MANIFEST.sha256  every file tracked by Git at HEAD, hashed from Git's stored content
                                (so line-ending settings on your computer do not change the result)
      then checks both lists before saying OK.

  python -I tools/make_checksums.py --out-dir <folder> --zips-from-disk
      Same, but the zips are read from dist/ on disk instead of from Git (for a release built by the
      release workflow, where dist/ is not kept in Git). The source manifest still comes from Git.

  python -I tools/make_checksums.py --verify SHA256SUMS.txt --root <folder with the zips>
  python -I tools/make_checksums.py --verify SOURCE-MANIFEST.sha256 --root <clone or source folder>
      Fails (exit code 1) on: an empty list, a malformed line, a duplicate, an absolute or '..' path,
      a missing or changed file, or (for SHA256SUMS.txt) a zip in the folder that is not listed.
      If --root is a Git clone, the manifest is checked against the clone's Git content.

What this proves: your files are byte-for-byte the files the owner published.
What it does not prove: who made them (the lists are not signed), or that the content is safe.
Standard-library Python 3.8+ only.
"""
import argparse, hashlib, re, subprocess, sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
LINE_RE = re.compile(r"^([0-9a-f]{64})  (\S.*)$")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def git(root, *args, data=None):
    return subprocess.run(["git", "-C", str(root), *args], input=data, capture_output=True, check=True).stdout


def git_blobs(root):
    """{path: bytes} for every file tracked at HEAD, read from Git objects (not the working tree)."""
    entries = []
    for rec in git(root, "ls-tree", "-r", "-z", "HEAD").split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, kind, sha = meta.split(b" ")
        if kind == b"blob":
            entries.append((path.decode("utf-8"), sha.decode()))
    out = git(root, "cat-file", "--batch", data=("\n".join(s for _, s in entries) + "\n").encode())
    blobs, pos = {}, 0
    for path, _sha in entries:
        header_end = out.index(b"\n", pos)
        size = int(out[pos:header_end].split(b" ")[2])
        blobs[path] = out[header_end + 1: header_end + 1 + size]
        pos = header_end + 1 + size + 1
    return blobs


def safe_rel(rel):
    p = PurePosixPath(rel)
    return not (p.is_absolute() or re.match(r"^[A-Za-z]:", rel) or ".." in p.parts or "\\" in rel)


def parse_list(list_file):
    entries, problems, seen = [], [], set()
    for n, line in enumerate(Path(list_file).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        m = LINE_RE.match(line)
        if not m:
            problems.append(f"line {n}: malformed (expected '<64 hex>  <path>')")
            continue
        digest, rel = m.groups()
        if not safe_rel(rel):
            problems.append(f"line {n}: unsafe path {rel!r}")
        elif rel in seen:
            problems.append(f"line {n}: duplicate path {rel!r}")
        else:
            seen.add(rel)
            entries.append((digest, rel))
    if not entries and not problems:
        problems.append("the list is empty")
    return entries, problems


def verify(list_file, root):
    entries, problems = parse_list(list_file)
    blobs = git_blobs(root) if (root / ".git").exists() and Path(list_file).name != "SHA256SUMS.txt" else None
    for digest, rel in entries:
        if blobs is not None:
            data = blobs.get(rel)
        else:
            target = root / rel
            data = target.read_bytes() if target.is_file() else None
        if data is None:
            problems.append(f"MISSING  {rel}")
        elif sha256_bytes(data) != digest:
            problems.append(f"CHANGED  {rel}")
    if Path(list_file).name == "SHA256SUMS.txt":
        listed = {rel for _, rel in entries}
        extra = sorted(p.name for p in root.iterdir() if p.is_file() and is_release_file(p.name) and p.name not in listed)
        problems += [f"NOT LISTED  {name}" for name in extra]
    return entries, problems


RELEASE_EXT = (".zip", ".skill", ".md")   # the zips, the .skill copy and the single-file edition


def is_release_file(name):
    return name.lower().endswith(RELEASE_EXT)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", help="folder for SHA256SUMS.txt and SOURCE-MANIFEST.sha256")
    ap.add_argument("--verify", help="a list to check")
    ap.add_argument("--zips-from-disk", action="store_true", help="read the zips from dist/ on disk, not from Git (release workflow)")
    ap.add_argument("--root", default=None, help="folder the list's paths are relative to (default: dist/ for SHA256SUMS.txt, else the repository)")
    a = ap.parse_args()

    if a.verify:
        root = Path(a.root) if a.root else (ROOT / "dist" if Path(a.verify).name == "SHA256SUMS.txt" else ROOT)
        entries, problems = verify(a.verify, root)
        for p in problems:
            print(p)
        print(f"OK: all {len(entries)} listed files match." if not problems else f"FAILED: {len(problems)} problem(s).")
        sys.exit(1 if problems else 0)

    if not a.out_dir:
        ap.error("give --out-dir or --verify")
    if git(ROOT, "status", "--porcelain").strip():
        sys.exit("Refused: the working tree has uncommitted changes. Commit first, then make the lists.")
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    blobs = git_blobs(ROOT)
    if a.zips_from_disk:
        zip_data = {f"dist/{p.name}": p.read_bytes() for p in sorted((ROOT / "dist").iterdir())
                    if p.is_file() and is_release_file(p.name)}
    else:
        zip_data = {rel: blobs[rel] for rel in blobs if rel.startswith("dist/") and is_release_file(rel)}
    zips = sorted(zip_data)
    if not zips:
        sys.exit("No release files found in dist/: build (and, without --zips-from-disk, commit) first.")
    with open(out / "SHA256SUMS.txt", "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(f"{sha256_bytes(zip_data[z])}  {z[len('dist/'):]}\n" for z in zips))
    with open(out / "SOURCE-MANIFEST.sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(f"{sha256_bytes(blobs[rel])}  {rel}\n" for rel in sorted(blobs)))
    commit = git(ROOT, "rev-parse", "HEAD").decode().strip()
    _, p1 = verify(out / "SHA256SUMS.txt", ROOT / "dist")
    _, p2 = verify(out / "SOURCE-MANIFEST.sha256", ROOT)
    if p1 or p2:
        for p in p1 + p2:
            print(p)
        sys.exit("Self-check FAILED. Do not publish these lists.")
    print(f"OK: {len(zips)} release files and {len(blobs)} source files listed for commit {commit}; both lists re-checked.")


if __name__ == "__main__":
    main()
