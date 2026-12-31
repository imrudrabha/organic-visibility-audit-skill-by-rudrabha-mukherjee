<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
[Home](../README.md) · [Install](install.md) · **Getting started** · [How it works](architecture.md) · [FAQ](faq.md) · [Known limitations](known-limitations.md)

# Getting started

## 1. Choose how you want to use it

| You want to... | Use |
|---|---|
| Ask an AI assistant to audit a site | The **skill** ([install](install.md)) |
| Run the checks yourself on your computer | The **scripts** in `shared/scripts/` (section 3) |

## 2. Your first audit with an AI assistant

1. Install the skill ([install guide](install.md)).
2. Ask: *"Audit the organic visibility of https://example.org"*.
3. The assistant:
   - asks once for an optional 5-question intake (site type, main goal and visitor action, target country and language, priority URLs, and your own search data: a connected tool, exported files, or go on without; say "skip" to run a public-surface audit immediately, leaving owner-data checks open);
   - runs the scanner (a plain script that calls no AI model);
   - checks the official guidance live, with dates;
   - reviews the content;
   - counts the factors that have a status, lists those still unassessed, and reports separately how many cite dated evidence;
   - replies with a short plain report: how many checks gave a pass or fix result, the real counts and the top three jobs, then the short credit line;
   - offers the report as a file (PDF, Word, Markdown or web page) and makes it only if you say yes. You get two files: a short report to share, and a full report with every check;
   - makes the check book if you ask for proof or screenshots: one page for each answered check, with dated pictures where your app can use a browser.
4. For a YouTube channel, ask: *"Give me the YouTube owner checklist for my channel @handle"* (section 5).

## 3. Your first audit with the scripts

You need Python 3.8 or newer. Nothing else. Run a live audit only on a network that allows direct connections: the scripts do not use a proxy server that is set on the computer.

First get a copy of this repository: on its GitHub page click the green **Code** button, then **Download ZIP**, unzip it and open a terminal in that folder. On macOS and Linux, type `python3` where the commands below say `python`, if `python` is not found.

```bash
# Website evidence (optional: add --urls https://example.org/pricing,https://example.org/contact for priority pages)
python shared/scripts/seo_scan.py --url https://example.org --permission-confirmed --crawl 10 --out scan.json

# The same with your Search Console page list (the exported CSV or zip file): the pages with the most clicks are read first
python shared/scripts/seo_scan.py --url https://example.org --permission-confirmed --crawl 50 --search-data Performance.zip --out scan.json

# All pages of a website that the scan can find, one after the other. Stop it with Ctrl+C; the same command goes on
python shared/scripts/seo_scan.py --url https://example.org --permission-confirmed --long-scan long-scan.jsonl

# Use the long scan in the audit
python shared/scripts/seo_scan.py --url https://example.org --permission-confirmed --crawl 50 --add-long-scan long-scan.jsonl --out scan.json

# Which factors can run with your tools, cheapest first
python shared/scripts/coverage_check.py plan --have network,search --out plan.json

# Optional: a starter file for your own answers (groups: things the site does not have)
python shared/scripts/coverage_check.py start --plan plan.json --scan scan.json --not-applicable shop,video --out findings.json

# Count coverage and list blind spots
python shared/scripts/coverage_check.py verify --scan scan.json --out coverage.json

# A short report (report.pdf) and a full report (report-full.pdf)
python shared/scripts/report_render.py --input scan.json --coverage coverage.json --out-dir report --formats pdf
```

**The check book.** With Chrome, Chromium or Edge on your computer, the scan can also test pages in the browser and take dated pictures. The book then has one page for each answered check, with its proof:

```bash
python shared/scripts/seo_scan.py --url https://example.org --permission-confirmed --crawl 10 --browser 10 --proof proof --out scan.json
python shared/scripts/coverage_check.py verify --scan scan.json --out coverage.json
python shared/scripts/report_render.py --input scan.json --coverage coverage.json --out-dir report --formats book --proof proof
```

Give each audit its own `--proof` folder: a scan with `--browser` stops when the folder already holds pictures.

To name your AI app and model at the start of a report, add `--ai-app` and `--ai-model`; `--utc-offset +01:00` shows the times in your time zone.

It writes `report/book.html` (one file) and `report/book.pdf`. The scripts alone give a status to up to 147 of the 411 checks; your AI assistant adds the rest. Add a picture of your own, such as a PageSpeed Insights result, with `report_render.py --add-picture` (see `--help`).

No internet? Save the page as HTML and run:

```bash
python shared/scripts/seo_scan.py --html saved-page.html --base-url https://example.org/page --out scan.json
```

## 4. Read the results

- `scan.json`: one result per checked factor (PASS, WARN, FAIL, INFO, NOT-VERIFIABLE, NOT-APPLICABLE, or ERROR if a check could not run), with the evidence.
- `coverage.json`: how many of the 411 factors have a status, how many are cited with dated evidence (the form is checked, not the content), and the steps to cover the rest. Read the cited number first.
- The full method: [shared/references/methodology.md](../shared/references/methodology.md).

## 5. YouTube

The YouTube owner checklist has 66 factors for channels and videos. You, the channel owner, check them in YouTube Studio and on YouTube. Each factor links to YouTube's official help page.

1. Ask your AI assistant for the checklist for your channel or video.
2. Check each point in YouTube Studio or on YouTube, and tell the assistant what you see.
3. If you like, show the assistant your titles, descriptions, thumbnails or Studio exports. It reviews them and gives each factor a status.

The assistant never loads YouTube pages and never calls a YouTube or Google API. It shows YouTube's numbers exactly as you give them. More: the [checklist guide](../shared/references/platforms/youtube.md) and [privacy](../shared/policies/PRIVACY.md).
