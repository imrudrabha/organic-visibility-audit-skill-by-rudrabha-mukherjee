<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Changelog

A fuller record (document control and version history) ships inside the skill zips as [records/CHANGELOG.md](shared/records/CHANGELOG.md).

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
