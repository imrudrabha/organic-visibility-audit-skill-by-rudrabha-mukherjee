<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Document control, version history and changelog

| Field | Value |
|---|---|
| Title | Organic Visibility Audit Skill by Rudrabha Mukherjee |
| Purpose | End-to-end, evidence-based organic visibility audit (SEO, AEO, GEO) of any website from a catalogue of 411 factors and 41 field checks, for AI assistants that read Agent Skills |
| Document ID | organic-visibility-audit-skill-by-rudrabha-mukherjee |
| Current version | 1.0.0 |
| Status | v1.0.0 (11 December 2026): first release. See the changelog below |
| Created | 11 December 2026 |
| Last updated | 11 December 2026 |
| Conceived, designed and owned by | Rudrabha Mukherjee |
| Copyright | Copyright 2026 Rudrabha Mukherjee. Code Apache-2.0; documents and catalogues CC BY 4.0. See policies/NOTICE.md |
| Source catalogue | RM-SEO-001 v1.0.0, 11 December 2026 |

**Release steps.** Every change to the package contents is a new version, however small. For every release: (1) update the version and "Last updated" (date only) here and in SKILL.md `metadata.version`; (2) add a new top row to the version history below; (3) add a changelog entry; (4) rebuild all five packages (plus the `.skill` and `single-file` editions) so they stay consistent (`gemini-app` is a reduced copy of the same core). Versioning: major = method or structure changed; minor = new content; patch = corrections.

## Version history (newest first)

| Version | Date | Summary |
|---|---|---|
| 1.0.0 | 11 Dec 2026 | First release: website audit (411 factors, 41 field checks), YouTube owner checklist (66 factors), scripts, source register, notice, privacy and records |

## Changelog

### 1.0.0 (11 December 2026)

First release. The full packages contain the items below. This Gemini app edition has no scripts and no Apache-2.0 licence text (it ships no code):

- **Website audit (SEO, AEO, GEO):** a catalogue of 411 factors and 41 field checks (452 parameters in `references/parameters.csv`, catalogue RM-SEO-001 v1.0.0), the method, the report template and 21 known blind spots with their resolvers.
- **YouTube owner checklist:** 66 factors for channels and videos (`references/platforms/youtube-factors.csv`), checked by the channel owner in YouTube Studio and on YouTube, each with a link to YouTube's official help page. The AI assistant can review titles, descriptions, thumbnails and Studio exports that the owner shows it.
- **Scripts (full packages only; the Gemini app and single-file editions have none; Python standard library, no AI model in them):** evidence scanner with safe fetching and privacy masking, planner and coverage check, report renderer (PDF, Word, Markdown, web page).
- **Source register:** 339 records in `references/sources.csv`, each with its own web address: 311 official pages and 28 standards.
- **Policies and records:** notice, privacy (where data goes), the full licence texts (code Apache-2.0; documents and catalogues CC BY 4.0), and this record.
- **Editions:** packages for Claude, ChatGPT and Codex, Gemini, the Gemini app and any tool that reads Agent Skills, plus the `.skill` and single-file editions.
- **Tested status:** the automated tests run on GitHub for every push to a branch, and a release runs them again. App uploads and live audits in AI apps are not yet tested.
