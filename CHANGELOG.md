<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Changelog

A fuller record (document control and version history) ships inside the skill zips as [records/CHANGELOG.md](shared/records/CHANGELOG.md).

## 1.2.1 (18 December 2026)

Clearer advice and a feedback answer.

- **Clearer advice:** the fix for menus and links now also fits a page that has no links at all.
- **Feedback:** the FAQ now says how to report a mistake or suggest an improvement.

## 1.2.0 (18 December 2026)

Better audits and a shorter report.

- **Two report files:** `report` is short and made to share: plain words first, then what to fix with its evidence. `report-full` lists every check and the pages read as evidence.
- **One set of totals:** every page of the report now gives the same numbers. The 41 field checks are counted apart.
- **Corrected:** the report names only the methods that gave a result; the person you name for a job is kept; evidence and "Done when" lines are no longer cut.
- **Better page choice:** a crawl reads menu pages and content pages in turn, leaves legal pages to the end and skips feeds.
- **Dates:** the scanner points out dates that disagree or have passed, so that the review can look at them.
- **Speed:** the server's answer time is measured three times, and only three very slow answers give a warning.
- **Starter file:** `coverage_check.py start` writes a `findings.json` with one entry for each factor that still needs an answer, and `fill` adds the answers. Groups such as a shop or video can be marked as not applicable in one step.
- **Clearer instructions:** repeated and unclear parts of the method were rewritten.

## 1.1.0 (17 December 2026)

A simpler report.

- **New report layout:** every report file (web page, PDF, Word, Markdown) now opens with real counts and no score, then the top three jobs, 17 areas and one checklist: things to fix, still open, notes and passed. Details for a web developer follow.
- **Plain words:** each of the 411 factors now has a plain question and a plain fix, and most also say who usually does the work.
- **Open checks are explained:** the report says why a check is still open and how to close it.
- **Chat reply:** the short reply in the chat now gives the same counts and the top three jobs.
- **Project link:** the web page, PDF and Word reports end with a QR code for the project page.
- **For developers:** the report model is now version 1.1, and `findings.json` accepts five optional fields for plain words: `plain_why`, `done_when`, `effort`, `who` and `job`.

## 1.0.1 (11 December 2026)

Fixes after an independent review.

- **More careful verdicts:** checks that could not be completed (because the site blocked or rate-limited the scan, or too few pages could be read) are now marked not verifiable instead of passed: duplicate titles, host variants and their redirects, the missing-page test and the cache-validator test.
- **Stops sooner:** the scanner now stops on every 429 or 503 answer, and a crawl stops at the first page that answers 401, 403, 429 or 503.
- **Robots tags:** snippet controls are read from every robots meta tag and X-Robots-Tag line, not only the first.
- **Addresses:** websites addressed by an IPv6 number are handled correctly, and one more reserved address range is refused.
- **Install notes:** updated upload steps for the Claude apps, ChatGPT and the Gemini app, Antigravity listed before Gemini CLI, and a few plain-English explanations added.

## 1.0.0 (11 December 2026)

First release.

- **Website audit (SEO, AEO, GEO):** a catalogue of 411 factors and 41 field checks, the method, the report template and 21 known blind spots with their resolvers.
- **YouTube owner checklist:** 66 factors for channels and videos, checked by the channel owner in YouTube Studio and on YouTube, each with a link to YouTube's official help page. The AI assistant can review titles, descriptions, thumbnails and Studio exports that the owner shows it.
- **Scripts** (Python standard library; not in the Gemini app and single-file editions): evidence scanner with safe fetching and privacy masking, planner and coverage check, and report renderer (PDF, Word, Markdown, web page).
- **Source register:** 339 records: 311 official pages and 28 standards.
- **Editions:** Claude, ChatGPT and Codex, Gemini, the Gemini app and any tool that reads Agent Skills, plus the `.skill` and single-file editions.
