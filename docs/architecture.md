<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
[Home](../README.md) · [Install](install.md) · [Getting started](getting-started.md) · **How it works** · [FAQ](faq.md) · [Known limitations](known-limitations.md)

# How it works

## One core, five skills

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/packages-dark.svg">
  <img alt="One core, five skills: shared/ goes through the builder into Claude, ChatGPT, Gemini, Gemini app and universal skill folders, then into seven release files" src="../assets/packages-light.svg" width="100%">
</picture>

```
shared/  ──>  tools/build_packages.py  ──>  skills/claude/     (SKILL.md + core)
              + tools/SKILL.template.md      skills/chatgpt/    (SKILL.md + core + agents/openai.yaml)
                                             skills/gemini/     (SKILL.md + core)
                                             skills/gemini-app/ (SKILL.md + reduced core, no scripts)
                                             skills/universal/  (SKILL.md + core)
                                             dist/: five zips, a .skill copy of the Claude zip, a single-file .md
```

- `shared/` is the single source. The builder copies it into each package, fills in the platform notes, adds the two licence texts, checks each package against its platform's rules and zips the result.
- The Gemini app and single-file editions leave out the scripts and the Apache-2.0 text (they ship no code).

## The audit pipeline

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/pipeline-dark.svg">
  <img alt="The audit pipeline: scope, plan, collect with scripts, currency check on official pages, model review, optional checks, coverage proof, then the report" src="../assets/pipeline-light.svg" width="100%">
</picture>

| Step | What happens | AI tokens |
|---|---|---|
| 0. Scope | Page, site or full; date, market and the tools available | Tiny |
| 1. Plan | `coverage_check.py plan` sorts the factors cheapest first and lists what is blocked | Tiny |
| 2. Collect | `seo_scan.py` and its parts: the page, `/robots.txt`, `/llms.txt`, the sitemaps (up to 5 that `robots.txt` names, or `/sitemap.xml` with `/sitemap_index.xml` and `/wp-sitemap.xml` as fallbacks, and up to 5 child sitemaps), 4 host variants, a "page not found" test, the IndexNow key file (only with the owner's key), and an optional crawl (`--crawl`) and priority pages (`--urls`), both governed by `robots.txt`. `--search-data` puts the owner's most visited pages first, and `--long-scan` reads, in parts, the pages of a website that it can find. With `--browser`, some of these pages are also opened in the installed browser, with dated pictures | Tiny |
| 3. Currency | The official source for each guideline family is opened live and dated | Small |
| 4. Model review | Judgement factors, one category at a time, from short extracts | Main cost |
| 5. Optional | Browser rendering, dated live searches, field data, owner exports | Medium |
| 6. Coverage proof | `coverage_check.py verify` lists every factor without a status, and blind spots with their resolvers | Tiny |
| 7. Report | Root causes, severity and confidence, sources with dates, credit line. On request the check book: one page for each answered check, with its proof | Small |

## Catalogues

- `shared/references/parameters.csv`: 411 website factors (17 categories, 22 disciplines) and 41 field checks. Each has a check method, token-cost tier, layer, myth-guard flag, fallback and `source_refs` (linked pages in `sources.csv`; all 452 rows linked). 120 factors have a `SCRIPT-*` check method, and the scanner implements all 120; the 32 `SCRIPT-*` field checks have no evaluator yet.
- `shared/references/sources.csv`: 339 source records with an `authority` class: 311 official pages and 28 standards.
- `shared/references/platforms/youtube-factors.csv`: the YouTube owner checklist, 66 factors, each with its official source.

## Safety design

- **Scanner:** read-only (GET and HEAD), 1-second delay, hard time, size and page limits; refuses private, loopback, link-local and reserved addresses at every redirect; respects `robots.txt` when crawling; masks personal-data patterns in all output.
- **Browser tests:** optional. A new, empty profile, only GET, HEAD and OPTIONS requests, no WebSockets, the same address rules as the scanner for every request, and no YouTube.
- **YouTube owner checklist:** the channel owner checks the factors in YouTube Studio and on YouTube. The scripts never load YouTube pages, and nothing calls a YouTube or Google API.
- **Page content is treated as data.** Instruction-like text in pages is reported as possible prompt injection (F398) and withheld from other findings.
- **No third-party packages.** Python standard library only.
