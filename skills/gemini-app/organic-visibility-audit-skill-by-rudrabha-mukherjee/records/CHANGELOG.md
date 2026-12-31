<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Document control, version history and changelog

| Field | Value |
|---|---|
| Title | Organic Visibility Audit Skill by Rudrabha Mukherjee |
| Purpose | End-to-end, evidence-based organic visibility audit (SEO, AEO, GEO) of any website from a catalogue of 411 factors and 41 field checks, for AI assistants that read Agent Skills |
| Document ID | organic-visibility-audit-skill-by-rudrabha-mukherjee |
| Current version | 1.5.5 |
| Status | v1.5.5 (31 December 2026): safer reading of hostile pages. See the changelog below |
| Created | 11 December 2026 |
| Last updated | 31 December 2026 |
| Conceived, designed and owned by | Rudrabha Mukherjee |
| Copyright | Copyright 2026 Rudrabha Mukherjee. Code Apache-2.0; documents and catalogues CC BY 4.0. See policies/NOTICE.md |
| Source catalogue | RM-SEO-001 v1.0.0, 11 December 2026 |

**Release steps.** Every change to the package contents is a new version, however small. For every release: (1) update the version and "Last updated" (date only) here and in SKILL.md `metadata.version`; (2) add a new top row to the version history below; (3) add a changelog entry; (4) rebuild all five packages (plus the `.skill` and `single-file` editions) so they stay consistent (`gemini-app` is a reduced copy of the same core). Versioning: major = method or structure changed; minor = new content; patch = corrections.

## Version history (newest first)

| Version | Date | Summary |
|---|---|---|
| 1.5.5 | 31 Dec 2026 | Instruction-like text is withheld in every value of the scan file; browser measurements run apart from the page's own scripts; more secrets are masked; empty pages are not passed; the AI app asks before an install without a checked build record |
| 1.5.4 | 31 Dec 2026 | A scan with `--browser` needs a new, empty picture folder; the check book refuses pictures of another website and names pictures taken before the scan; exact words on what the browser tests refuse |
| 1.5.3 | 30 Dec 2026 | Browser tests refuse requests with data in their body in every part of a page, WebSockets and browser error reports; exact words on what a page can still send, what an AI app receives and what the signs mean |
| 1.5.2 | 30 Dec 2026 | Safer browser tests: every connection of an opened page passes the address rules; no browser as root by default; a permission option for live audits; exact words on privacy and licences; plain messages for damaged files |
| 1.5.1 | 29 Dec 2026 | Exact words about what the scripts contact, when a browser runs a page's own code, and which readings follow `robots.txt` |
| 1.5.0 | 29 Dec 2026 | Pages chosen by menu, links and page types, or by the owner's own search data, with the reason for each; results for each page type; a long scan that reads a whole website in parts; a polite question for the owner's data, and the steps in the report |
| 1.4.4 | 28 Dec 2026 | Eight page checks cover every page that was read and name the pages with a fault; shared descriptions are found; an audit reads up to 50 more pages |
| 1.4.3 | 28 Dec 2026 | Right page numbers in every check book, also with a long list of jobs; saved files are named as audit files |
| 1.4.2 | 28 Dec 2026 | One text can answer at most 3 checks; a clear rule for passed, note and open; the scan is kept when the browser stops; the AI app, model and time at the start of every report; a check for newer versions that asks first; a tidier check book; a shorter description; Antigravity steps and tested apps |
| 1.4.1 | 28 Dec 2026 | A clearer check book: each job once, notes without proof say so, an exact last page; help when an app cannot reach a website |
| 1.4.0 | 27 Dec 2026 | The check book, with one page for each answered check and dated screenshots as proof; browser tests for 18 more checks; pictures of official test tools; links to other websites |
| 1.3.2 | 25 Dec 2026 | HTML size check (`F166`) marked not verifiable on error start pages; empty sitemaps warn (`F107`); declared encodings keep replacement characters on bad bytes; speed fallback and doc wording aligned |
| 1.3.1 | 25 Dec 2026 | Hidden (`noindex`) pages ranked first; blocked and error start pages reported as such; several sitemaps and their child files checked; priority pages with a stated outcome; page encoding and address forms read correctly; clearer report wording |
| 1.3.0 | 24 Dec 2026 | Optional 5-question goal intake and free owner export guide; severity-first priority ranking; stricter owner-data and field-data gating; honest partial coverage wording; bounded child-sitemap reading and priority URLs |
| 1.2.1 | 18 Dec 2026 | Clearer advice for menus and links; the FAQ says how to report a mistake or suggest an improvement |
| 1.2.0 | 18 Dec 2026 | A short report to share and a full report with every check; one set of totals; better page choice in a crawl; first signals for old or disagreeing dates; answer time measured three times; a starter file for the answers |
| 1.1.0 | 17 Dec 2026 | A simpler report: real counts, top three jobs, 17 areas and one checklist; plain words for all 411 factors; QR code for the project page |
| 1.0.1 | 11 Dec 2026 | More careful verdicts when a site blocks or rate-limits the scan, stops on every 429 or 503, every robots tag read, IPv6 address hosts, updated install notes |
| 1.0.0 | 11 Dec 2026 | First release: website audit (411 factors, 41 field checks), YouTube owner checklist (66 factors), scripts, source register, notice, privacy and records |

## Changelog

### 1.5.5 (31 December 2026)

Closes gaps that a hostile web page could use, and masks more secrets. Update before you audit a website that you do not trust.

- **Text aimed at the AI app:** instruction-like text is now withheld in every value of the scan file and of the picture list, also in page settings, headers, `robots.txt` lines and script errors, and when it is hidden with special characters. Until now it was withheld only in some of them. It works by patterns and cannot find every such text.
- **Browser tests:** what the tool measures runs apart from the page's own scripts, so a page cannot simply fake its speed or contrast numbers. Connections to hosts that no opened page asked for, such as those of the browser's maker, are refused.
- **Masking:** common access keys, "Bearer" values, PAN numbers with hyphens and more secret-looking link values are masked. Dates such as "March 2026 a" stay readable.
- **Empty pages:** a page without any text or link is shown as a note, not as passed, in the two checks on text and links without scripts.
- **Files:** a planted link in the picture folder cannot redirect the picture list into another file. Very deeply nested files are refused with a plain message. Page text cannot start a heading or list in the Markdown report.
- **Installing with an AI app:** when the build record cannot be checked, the app asks you before it goes on.

### 1.5.4 (31 December 2026)

Keeps the pictures of separate audits apart. Update if you use `--browser` or `--pictures`.

- **A new folder for each audit:** a scan with `--browser` stops before its first request when the `--proof` folder already holds pictures. `--pictures` and `--add-picture` still add to the folder of the same audit.
- **Check book:** a folder with pictures of another website is refused. A note appears when pictures were taken before the scan started.
- **Open checks:** the book says once what a check still needs. A check that needs an answer of the live server says so, and not that it needs your records.
- **Scope:** the plan says how many of the 411 factors a smaller scope leaves out.
- **Exact words:** the privacy page says that the browser tests are designed to refuse data and WebSockets, and that this was tested with Chromium, not with every browser and version.
- **For developers:** the tests also count the 411 factors, the 129 checks of the scan and the 18 of the browser.

### 1.5.3 (30 December 2026)

Safer and more exact browser tests. Update if you use `--browser` or `--pictures`.

- **Browser tests:** forms and other requests with data in their body are refused in every part of an opened page, also in frames from other websites, workers and pop-up windows. WebSockets and the browser's own error reports are refused too. In versions 1.4.0 to 1.5.2, such parts of a page could send data this way, although the privacy page said that such requests are refused.
- **What still passes:** a page can send data in the address of a GET request. The privacy page now says so.
- **Pictures:** a folder with pictures of an unknown website is refused, and a note appears when a folder holds pictures of an earlier day. Use a new folder for each audit.
- **Exact words:** the pages say more exactly which requests go to other websites, what an AI app receives, when the browser runs without its own protection, and what the signs on the front page mean.

### 1.5.2 (30 December 2026)

Safer browser tests. Update if you use `--browser` or `--pictures`.

- **Browser tests:** every connection of an opened page passes the same address rules as the scanner's own requests, also from frames, shared workers, pop-up windows and WebSockets. In versions 1.4.0 to 1.5.1, a harmful page could reach addresses inside your own network this way.
- **Damaged files:** a damaged Search Console file or progress file gives a plain message.
- **Browser as administrator:** on Linux, the browser does not start as root without its own protection, unless you add `--browser-as-root` in a throw-away container.
- **Permission:** a command for a live audit needs `--permission-confirmed`.
- **Pictures:** one folder holds the pictures of one website only.
- **Links to other websites:** at most 5 for each website, and the advice is to look at a missing page by hand first.
- **Exact words:** the privacy page, the notice and the known limitations say more exactly what is requested, saved and licensed.

### 1.5.1 (29 December 2026)

Exact words about what the scripts contact.

- **Security page:** it names the cases in which the browser runs a page's own code, and the cases in which another website gets a request.
- **`robots.txt`:** the known limitations and the instructions name the long scan among the readings that follow `robots.txt`.
- **YouTube guide:** it gives one date, the day on which the official pages were checked.
- The checks and the scripts work as in 1.5.0.

### 1.5.0 (29 December 2026)

A better choice of pages, a scan for whole websites, and a clear request for your own data.

- **Choice of pages:** the scan chooses the pages by the menu, the links and the page types, and the report gives the reason for each page. It says plainly that this is an estimate.
- **Your own search data:** with your Search Console page list (`--search-data`), the pages with the most clicks are read first.
- **Page types:** for each type of page, the report says how many are known, how many were read and which faults were found.
- **Long scan:** `--long-scan` reads a whole website in parts, saves each page at once and goes on where it stopped. `--add-long-scan` uses the result in the audit.
- **A polite question:** the audit asks for your Search Console data and offers three choices: a connected tool, exported files, or go on without. It reminds you once and never asks for a password. The report shows the steps.

### 1.4.4 (28 December 2026)

Answers about "each page" now cover every page that was read.

- **All pages read:** eight page checks (title, main heading, heading order, meta description, image sizes, image file names, image alt text and page language) cover the start page and every other page that the scan read. In reports made with an earlier version, these answers are about the start page.
- **Addresses:** the answer names the pages that have the fault and says how many pages were read.
- **Same text twice:** the scan also finds pages that share one meta description.
- **More pages:** an audit reads up to 50 more pages instead of 10.

### 1.4.3 (28 December 2026)

Right page numbers in every check book.

- **Page numbers:** the book is printed again until every page number in its lists is right, also when the list of jobs needs a second page.
- **File names:** a file that the audit saved is named as "the audit file", so that readers know what it is.

### 1.4.2 (28 December 2026)

A more careful review, and a scan that keeps its results when the browser stops.

- **Review:** one text can answer at most 3 checks. The coverage check refuses it on more, and the report shows those checks as open, not as passed.
- **Status rule:** the method says when a check is passed, a note or open, so that audits are easier to compare.
- **Browser tests:** the scan is saved before the browser starts, and each page is saved when it is done. A browser that closes slowly or stops answering costs no results.
- **Details first:** the chat reply, every report and the book start with the website, the date and time (also in UTC), the AI app, the AI model and the version of the skill. A name that is not known is shown as "not stated".
- **Newer versions:** before an audit, the skill asks GitHub whether a newer version exists. If so, you choose: go on with the installed version, or update first. Nothing is installed without your yes, and nothing about the audit is sent. The privacy note, the FAQ and the security page describe it.
- **Time zones:** `--utc-offset` also reads times west of UTC, such as `-04:00`.
- **Check book:** whole sentences start with a capital letter, file names and codes of the tool are left out of the text, open points are grouped once, and "What to do" stays with its check.
- **Shorter description:** apps with many skills have less to load. The skill still starts only on request.
- **Install guide:** steps for Antigravity, and which apps were tested by hand.

### 1.4.1 (28 December 2026)

A clearer check book, and help when an app cannot reach a website.

- **What to improve:** the book lists each job once, with links to every check that the job settles.
- **Proof:** the cover says "Every check, one by one", and a note without a picture, a test result or a page address says so on its page.
- **How this was done:** the last page names orange boxes only when a picture has one, gives the time of the last picture, and says which checks the scanner did not do itself when it read a saved page.
- **Pictures:** the instructions say to wait until a page has stopped moving before taking a picture.
- **Install guide:** what to do when the Claude app cannot reach your website.

### 1.4.0 (27 December 2026)

The check book: one page for each answered check, with dated screenshots as proof.

- **Check book:** `--formats book` writes the whole audit as a book: contents, the result by chapter, what to improve, your pages on a phone and on a computer screen, then one page for each answered check with the question, what was found, the proof, what to do and the official page behind it. It is one web page file (`book.html`) and, with a browser on the computer, a PDF with page numbers.
- **Browser tests:** `--browser` opens pages in the Chrome, Chromium or Edge on your computer, as a phone, as a computer and with scripts switched off. It labels 18 more checks (147 of the 411 in all), such as text contrast, page width on a phone, failed files and content that needs scripts.
- **Dated screenshots:** `--proof` keeps the pictures with their page, date and time. `--pictures` photographs the places that the findings name and puts an orange box around them.
- **Your own pictures:** `--add-picture` adds a screenshot of an official test tool, such as PageSpeed Insights, or one that you took yourself. The book has a ready link to each tool.
- **Links to other websites:** `--outside-links` finds links that are gone (`F075`).
- **Privacy:** the privacy note says what a browser test loads and that pictures are not masked. The book is made with the network switched off.
- **Help pages:** the README names the ChatGPT plans that can upload a skill, and links to the contact page.

### 1.3.2 (25 December 2026)

Small corrections to error-page checks, empty sitemaps, page encoding and documentation wording.

- **Error start pages:** when the start page answers 400 or higher, the HTML size check (`F166`) is marked not verifiable instead of judging the error body.
- **Empty sitemaps:** a valid sitemap with zero addresses now gives a warning (`F107`) saying it has no addresses (0 entries).
- **Page encoding:** when a page declares a character encoding and contains an invalid byte, the scanner keeps that declared encoding with replacement characters instead of falling back to Latin-1.
- **Documentation wording:** real-user speed (`F178` to `F182`) fallback guidance matches the owner-data requirement, `known-limitations.md` aligns `--crawl` and `--urls` wording, `SKILL.md` privacy notes reflect up to 5 declared or fallback sitemaps and up to 5 child sitemaps, and `docs/install.md` keeps only current source-install wording.

### 1.3.1 (25 December 2026)

Corrections to verdicts, sitemaps, priority pages and report wording.

- **Hidden pages come first:** a page that tells search engines not to show it (`noindex`, `F116`) is now a critical finding at the top of the jobs, and the report asks you to confirm whether hiding it is intentional.
- **Blocked pages are named as blocked:** when the start page answers 401, 403, 429 or 503, the first screen says "Blocked: page not read". The refusal is not reported as a fault of the site.
- **Error pages:** when the start page answers 404, 410 or another error, the report keeps the status and the site checks and does not judge the content of the error page.
- **Sitemaps:** the scanner reads up to 5 sitemaps named in `robots.txt`. Child sitemaps get the same address checks. A sitemap that cannot be read is reported with its real answer, and the checks for unlinked or missing pages (`F030`, `F409`) stay open when the sitemaps were not read completely.
- **robots.txt:** when the file cannot be reached, the sitemap line check (`F095`) stays open. A `Sitemap:` line without a full address gets a clear message.
- **Priority pages:** `--urls` without `--crawl` reads only the pages you name, and the report says which of them were not read and why.
- **Text and addresses:** pages that name their encoding in a `<meta>` tag are read with it, and addresses such as `/café` and `/caf%C3%A9` count as one page, in any language.
- **Page title:** a `<title>` inside an inline SVG image is not taken for the page title.
- **Speed:** pages with badly broken HTML are read quickly on every supported Python version.
- **Clearer words:** the reasons in the report are full sentences. The privacy note, the architecture page and the blind-spot list describe what the scanner requests and what the speed checks need.

### 1.3.0 (24 December 2026)

Optional goal intake, owner export guide and audit accuracy fixes.

- **Optional quick intake:** the skill asks once for site type, main goal and visitor action, target country and language, priority URLs and optional free owner exports, with a "skip" option for an immediate public-surface audit.
- **Owner export guide:** `blind-spots.md` now lists the free screens and exports to share from Google Search Console, Bing Webmaster Tools, analytics, Google Business Profile, PageSpeed Insights / CrUX and server logs, with no logins or API keys.
- **Priority order:** issues now sort by severity first (so critical indexing blockers outrank minor metadata or language notes), and missing `<html lang>` (`F297`) is now a warning rather than a fail.
- **Owner-only and speed checks:** real-user speed checks (`FIELD-DATA`) and 14 owner-only factors (crawler logs, backlink exports, referral traffic, EXIF/IPTC, Yandex region, product feeds and local listings) now stay blocked until owner data is provided.
- **Honest coverage wording:** the report headline counts pass and fix verdicts separately from notes and not-applicable checks, and partial runs never print "complete" in the audit summary.
- **Sitemaps and priority URLs:** the scanner now checks `/sitemap_index.xml` and `/wp-sitemap.xml` when `/sitemap.xml` returns 404, reads up to 5 same-origin child sitemaps from a sitemap index, includes the start page in boilerplate checks, and accepts optional `--urls` priority pages.
- **Script-free and ChatGPT notes:** the ChatGPT settings file describes a website audit with labelled and cited coverage, and the script-free editions review the catalogue one category at a time.

### 1.2.1 (18 December 2026)

Clearer advice and a feedback answer.

- **Clearer advice:** the fix for menus and links now also fits a page that has no links at all.
- **Feedback:** the FAQ now says how to report a mistake or suggest an improvement.

### 1.2.0 (18 December 2026)

Better audits and a shorter report.

- **Two report files:** `report` is short and made to share: plain words first, then what to fix with its evidence. `report-full` lists every check and the pages read as evidence.
- **One set of totals:** every page of the report now gives the same numbers. The 41 field checks are counted apart.
- **Corrected:** the report names only the methods that gave a result; the person you name for a job is kept; evidence and "Done when" lines are no longer cut.
- **Better page choice:** a crawl reads menu pages and content pages in turn, leaves legal pages to the end and skips feeds.
- **Dates:** the scanner points out dates that disagree or have passed, so that the review can look at them.
- **Speed:** the server's answer time is measured three times, and only three very slow answers give a warning.
- **Starter file:** `coverage_check.py start` writes a `findings.json` with one entry for each factor that still needs an answer, and `fill` adds the answers. Groups such as a shop or video can be marked as not applicable in one step.
- **Clearer instructions:** repeated and unclear parts of the method were rewritten.

### 1.1.0 (17 December 2026)

A simpler report.

- **New report layout:** every report file (web page, PDF, Word, Markdown) now opens with real counts and no score, then the top three jobs, 17 areas and one checklist: things to fix, still open, notes and passed. Details for a web developer follow.
- **Plain words:** each of the 411 factors now has a plain question and a plain fix, and most also say who usually does the work.
- **Open checks are explained:** the report says why a check is still open and how to close it.
- **Chat reply:** the short reply in the chat now gives the same counts and the top three jobs.
- **Project link:** the web page, PDF and Word reports end with a QR code for the project page.
- **For developers:** the report model is now version 1.1, and `findings.json` accepts five optional fields for plain words: `plain_why`, `done_when`, `effort`, `who` and `job`.

### 1.0.1 (11 December 2026)

More careful verdicts and updated install notes.

- **More careful verdicts:** checks that could not be completed (because the site blocked or rate-limited the scan, or too few pages could be read) are now marked not verifiable instead of passed: duplicate titles, host variants and their redirects, the missing-page test and the cache-validator test.
- **Stops sooner:** the scanner now stops on every 429 or 503 answer, and a crawl stops at the first page that answers 401, 403, 429 or 503.
- **Robots tags:** snippet controls are read from every robots meta tag and X-Robots-Tag line, not only the first.
- **Addresses:** websites addressed by an IPv6 number are handled correctly, and one more reserved address range is refused.
- **Install notes:** updated upload steps for the Claude apps, ChatGPT and the Gemini app, Antigravity listed before Gemini CLI, and a few plain-English explanations added.

### 1.0.0 (11 December 2026)

First release. The full packages contain the items below. This Gemini app edition has no scripts and no Apache-2.0 licence text (it ships no code):

- **Website audit (SEO, AEO, GEO):** a catalogue of 411 factors and 41 field checks (452 parameters in `references/parameters.csv`, catalogue RM-SEO-001 v1.0.0), the method, the report template and 21 known blind spots with their resolvers.
- **YouTube owner checklist:** 66 factors for channels and videos (`references/platforms/youtube-factors.csv`), checked by the channel owner in YouTube Studio and on YouTube, each with a link to YouTube's official help page. The AI assistant can review titles, descriptions, thumbnails and Studio exports that the owner shows it.
- **Scripts (full packages only; the Gemini app and single-file editions have none; Python standard library, no AI model in them):** evidence scanner with safe fetching and privacy masking, planner and coverage check, report renderer (PDF, Word, Markdown, web page).
- **Source register:** 339 records in `references/sources.csv`, each with its own web address: 311 official pages and 28 standards.
- **Policies and records:** notice, privacy (where data goes), the full licence texts (code Apache-2.0; documents and catalogues CC BY 4.0), and this record.
- **Editions:** packages for Claude, ChatGPT and Codex, Gemini, the Gemini app and any tool that reads Agent Skills, plus the `.skill` and single-file editions.
- **Tested status:** the automated tests run on GitHub for every push to a branch, and a release runs them again. App uploads and live audits in AI apps are not yet tested.
