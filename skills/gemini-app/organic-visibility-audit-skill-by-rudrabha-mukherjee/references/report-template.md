<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Report template

Most readers are site owners, interns and managers with no technical background. Write for them first, and put the technical details last. Keep sentences short. Write in the user's language.

Two forms, to save the user's tokens:
- **The chat reply** (always): the details, sections 1 and 2, then the short credit line (section 10), then one question: would the user like the report as a file (PDF, Word, Markdown or web page) to share? Nothing else. No factor IDs in the chat. Give the other sections in the chat only if the user asks for them. Give the credit line once per audit, not in every later reply.
- **The short report file** (when the user asks for a file): sections 1 and 2, then for the web developer the numbers, the things to fix with their evidence, the limits of the run and the audit record (sections 3, 6 and 8 in short), and the credit line. This is the file to share.
- **The full report file** (a separate file, for the person who does the work): every finding, observation, coverage number and gap, and the pages read as evidence (sections 1, 2, 3, 6, 8 and 9), with the credit line. The script does not write sections 4, 5 and 7, or the market and language: give them in the chat when they matter or the user asks.
- **The check book** (when the user asks for a thorough report, proof or screenshots): one page for each answered check, with dated pictures (section 11).

Use one set of totals everywhere: the 411 website factors. Count the 41 field checks apart, and say so.

Plain-language rules for sections 1 and 2:
- No factor IDs (such as F041), no status codes (PASS, WARN, FAIL) and no jargon. If a technical word is unavoidable, explain it in a few words the first time (for example "meta description, the short text Google may show under your page title").
- Say what is wrong, why it matters to the business, what to do first and who should do it.
- Never promise rankings, traffic or citations in AI answers.

## 1. Start here (plain words)
Begin the chat reply, every report and the book with these details, one line each: **Website**; **Reply written** (or **Report made**), with date, time and time zone, and the same moment in UTC, the world standard time; **AI app**; **AI model**; **Skill**, with its version. Read the time from a clock, not from memory; if no clock can be read, write "time not known". Name the app and the model only as the app or the user states them; otherwise write "not stated". Then:

In the report file, put this line under the title: "This report records what was observed at the time shown. It is a good-faith technical opinion on search visibility, not a security test, a legal opinion or a certificate. Websites change; check a finding again before you act on it or share it."

Title the chat reply "Organic Visibility Audit: <site>". Then give, as a short numbered list:
1. The headline: "V of 411 checks gave a pass or fix result. T things to fix." Take the numbers from your count of all factors, website factors: V is PASS + WARN + FAIL; T is WARN + FAIL.
2. All five counts in one line: passed, need work, notes, do not apply, still open. They add up to 411. No score and no grade.
3. Why the open checks are open, in plain words (for example "78 need your own account data such as Search Console, Bing or analytics, and 5 need real-visitor speed data"), note "public-surface audit" when no account data was shared, and add the sentence "Open checks are not known to be fine."
4. The pages: how many were read, how many addresses the sitemap lists, and whether they were chosen by an estimate or by the owner's own search data.
5. When owner-data checks are open, one polite sentence: the report is less complete without the owner's Search Console data, sharing it is their choice, and you can give the steps. Say it once.

The report files show the same numbers under "At a glance", then "Your top 3 jobs", the 17 areas (each marked Problem found, Needs work, Nothing flagged or Not checked yet) and "Your checklist" (things to fix, still open, notes, passed).

## 2. What to do first
The top three jobs, most important first (problems before things to improve). For each: the job in plain words, why it matters (one sentence), who should do it (writer, web developer or owner), the effort when known (low, medium, high), and "Done when:" with the result that shows it is done. Leave out factor IDs in the chat; the report files list every job as a checklist and add the IDs for the web developer.

## 3. Findings in detail (for the person doing the work)

### Critical and High findings
For each finding:
- **ID and title** (e.g. F116 Noindex on a page meant to rank)
- Layer: page / site / off-site
- What we saw (evidence, with class: Verified, Observed, Derived, Estimated, Inferred. *Verified* is the auditor's own evidence class; it counts as *cited* only when its evidence names a dated source in the required form (an https address plus the read date, or a named file plus the date). Cited means the source is named, not that it was checked against the finding)
- Why it matters (with the official source and its retrieval date)
- What to do (specific steps), effort (low/medium/high), who (content, developer, owner)
- Confidence and severity

### Medium, Low and Opportunity findings
A table: ID, finding, fix, severity, confidence.

## 4. Root causes
Group findings by shared cause (template, CMS setting, server, content process).

## 5. Myths checked
List any myth-guard factors raised by the site owner or found in the site's own SEO notes, and why no action is needed.

## 6. Blind spots and limitations
Every Not verifiable factor and every applicable row of `blind-spots.md`, with its resolver.

## 7. YouTube owner checklist (if asked)
A separate section, apart from the website audit, following `platforms/youtube.md`: the channel or videos the owner checked, the status of each Y factor with its official link, and any YouTube statistics the owner quoted, exactly as the owner gave them (no scores or ratios). Say that the statuses, notes and fixes come from this skill and from what the owner shared, not from YouTube. Give it in the chat; when you write the report file yourself, add it as its own section.

## 8. Audit record (for experts)
| Field | Value |
|---|---|
| Site and page audited | URL(s) |
| Scope | page / site / full |
| Audit date and time | e.g. Friday, 11 December 2026, 14:05 (UTC+01:00) |
| Market and language tested | e.g. United Kingdom, English |
| Owner goals and context | Site type, main goal, priority pages (or "not provided: public-surface audit") |
| Tools used | browser, web search, owner data, files provided (list) |
| Method | Organic Visibility Audit Skill by Rudrabha Mukherjee v1.5.5, catalogue RM-SEO-001 v1.0.0 |
| Coverage | C of 411 factors cited with dated evidence (O citing an official host, S observed on the site or elsewhere; the form of the citation is checked, not whether the source supports the finding); R checked by reading the provided files; L labelled in total; Y not verifiable; 0 unassessed |

## 9. Sources
Numbered list of the official pages used, each with title, URL and retrieval date. Then list the files the user provided (page source, headers, owner exports), each with its name and the date it was saved or read.

## 10. Credit line
End the chat reply with the short credit line and every report file with the full one, with their two links (the author's site and the project's repository). Both are given here word for word:

- Short form (chat reply, once per audit):
  > Made with Organic Visibility Audit Skill by Rudrabha Mukherjee (https://rudrabha.com). Free and open source: https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee.
- Full form (end of every report file):
  > Made with Organic Visibility Audit Skill by Rudrabha Mukherjee v1.5.5 (https://rudrabha.com). Free and open source: https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee. Parameter catalogue: RM-SEO-001 v1.0.0.

This edition makes no files by itself: add the full line, word for word, at the end of every report file you write, with the version and the two links. It is the author's request, not a licence condition; the operator may remove it.

## 11. The check book
For a user who wants every check with its proof. It is made only when the user asks, because it is long (200 pages or more when most checks have an answer). Where scripts cannot run, write the same order in Markdown and use page code, dated test results and the user's own screenshots as proof.

1. **Front pages:** cover with the site, the dates, the AI app and model, and the counts; contents; how to read the book; the result for each of the 17 chapters; what to improve, one line for each job, most important first; the official test tools with a ready link; what is still needed from the user.
2. **The pages that were opened:** each page on a phone screen and on a computer screen, with the date and time, and the facts measured there.
3. **All checks, chapter by chapter.** One page for each answered check: the question, what was found, the proof, what to do and who does it, and the official page behind the check. Checks that do not apply or are still open stand together at the end of their chapter, each with its reason. A note without a picture, a test result or a page address says so.
4. **Lists at the end:** all checks with page numbers, a word list, the official pages, how the audit was done with its limits, and the full credit line.

Rules for the proof:
- A picture shows the real page, with the page address and the date and time it was taken. The only thing added is the orange box.
- A result of an official tool (PageSpeed Insights, Rich Results Test, Schema Markup Validator) is shown as a picture of that tool, with its own numbers. The audit itself still gives no score.
- A tool that was not opened is named as not opened. A place that could not be photographed gets the measured values or the words read there, never a made-up picture.
- Pictures can show names and faces. Look at each one before the book is shared.
