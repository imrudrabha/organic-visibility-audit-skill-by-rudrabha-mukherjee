<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
[Home](../README.md) · [Install](install.md) · [Getting started](getting-started.md) · [How it works](architecture.md) · [FAQ](faq.md) · **Known limitations**

# Known limitations

The audit-time list of blind spots, with how to resolve each one, is in [`shared/references/blind-spots.md`](../shared/references/blind-spots.md).

## What an audit can and cannot show

| Limit | What it means | What the skill does |
|---|---|---|
| An audit reads at most 51 pages | The scanner reads the start page and up to 50 more pages (`--crawl 50`). Eight page checks (title, main heading, heading order, meta description, image sizes, image file names, image alt text and page language) cover every page read and name the pages with a fault. Most other page checks look at the start page. For alt text, the scanner checks that it exists. Whether it describes the picture well is a matter for the review. | The report says how many pages were read and how many addresses the sitemap lists. On a larger site, treat the result as a sample. Name important pages with `--urls`, share your Search Console page list (`--search-data`), or let the long scan read the pages that it can find. |
| The choice of pages is an estimate | Without your own search data, the scanner cannot know which pages bring visitors. It goes by the menu, the links between the pages and the page types, and it reads page types from the addresses. In tests on made-up websites, it found about 6 to 7 of every 10 of the most visited pages when those pages also had more links, and about 4 to 6 when they did not. Real websites can differ. | The report gives the reason for each page and says "estimate". With your Search Console page list, the pages with the most clicks come first. |
| The long scan | It covers the eight page checks above and the answer of each address, not all 411 checks. It waits at least one second between pages, so 200,000 pages take more than two days of running time. It keeps up to 500,000 addresses and reads up to 200 sitemap files. It follows `robots.txt`. Addresses with a question mark are read only when the sitemap lists them. A page that no sitemap and no link names is not found. | It saves each page at once and goes on where it stopped. The sitemaps are read once; for pages that were added later, start a new file. The report names its dates and how many pages were read. |
| Owner data | The skill cannot sign in to Google or open your account. | It asks for your exported files, or uses a read-only tool that you connected to your AI app. Without them, the report names the checks that stay open. |
| Scripts check only part of the catalogue | The scanner can give a status to at most 129 website factor IDs, and to 147 with `--browser`. Some give only NOT-VERIFIABLE without the owner's data or `--crawl`. The rest need the AI model's review, a browser, live search or the owner's data. The 41 field checks have no script evaluator yet and are counted apart from the 411 website factors. | The coverage check reports factors labelled, auto-checked and cited separately, and lists every open factor. A status alone is not proof that a factor was checked. |
| No ranking weights | The cited official sources do not give a complete set of ranking weights that an audit could apply. | Severity and confidence, never scores. |
| Dates | The scanner compares the dates that a page declares with the dates in its text and in the sitemap. It cannot tell an old notice from a normal archive date. | It reports them as first signals; the review decides. |
| Pages that need JavaScript | The scanner runs page JavaScript only with `--browser` or `--pictures`, which need Chrome, Chromium or Edge on the computer. Most chat apps have none. | Without a browser, RENDER factors need a browser tool or are marked NOT-VERIFIABLE, with the resolver. |
| Browser tests | They are a few visits from one computer (up to three for each page), not data from real visitors. They open up to 25 pages. If the browser stops answering, the rest of the scan is kept and these checks stay open. Text over a picture or a colour change is not measured for contrast. | The report says so beside the numbers. Real-visitor speed still needs PageSpeed Insights or Search Console data. |
| Screenshots | Pictures need a browser. Apps without one show page code and test results as proof. A result of an official test tool is shown only when somebody opened that tool and added the picture. | The book names what was not opened. |
| Editions without scripts | The Gemini app and single-file editions have no scanner. | They work from page source, headers or files you provide, or the app's own browsing where it has it, and report those checks as labelled, not auto-checked. |
| Official guidance changes | Search engines change their documentation often. | The method asks the assistant to check the live official page and write down the date. |
| YouTube | The YouTube owner checklist has no script: the channel owner checks each factor in YouTube Studio and on YouTube. The assistant sees only what the owner shares. | Factors the owner could not check are marked NOT-VERIFIABLE, with the resolver. |
| Other platforms | Other social platforms and app stores are not covered. | Reported as out of scope, never guessed. |
| PDF reports and non-Latin text | The PDF report uses standard fonts. Characters outside Western European scripts (for example Hindi) show as "?", and the first page says so. | Use the web page, Word or Markdown report, or the check book, for such text. |
| Saved files | Scripts do not replace an existing output file. | Choose a new file name, or add `--overwrite`. |
| The AI model's review | Its quality depends on the AI model and its settings. Two audits of the same site can give different numbers of passes and notes, and an answer can be wrong. | Answers need a source and a date, and one text on more than 3 checks is refused. The script checks the form, not whether an answer is right, so open the named page before you act. |
| App testing | Tested by hand on 28 December 2026 with v1.4.1, on one website: the Claude app, Codex and Antigravity (the last two on Windows). Not yet tested end to end: Claude Code, ChatGPT, Gemini CLI, the Gemini app, and the universal and single-file editions. | Check a download before you use it, and read reports critically. |

## Security limits

| Limit | What it means |
|---|---|
| **Prompt injection** | An audited page can contain text aimed at the AI model, and the model may still be influenced by it. The scripts enforce the important limits themselves (no internal addresses, read-only requests, masking, time and size limits). Read reports critically. |
| **Your AI platform** | The skill runs inside your AI app, under that app's own sandbox and data rules. |
| **A signed build is not a safety proof** | A release's checksums and build record prove which workflow built a file from which tag, not that its content is right for you. |
| **Updates need your yes** | The skill looks for a newer version before an audit and asks you. It never updates itself. The check needs an app that can reach GitHub; without it, look at the [latest release](https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/releases/latest) yourself. Copies up to v1.4.1 do not have this check. |

## Network and data limits

| Limit | What it means |
|---|---|
| **`robots.txt` governs only the extra pages** | The page itself, `/robots.txt`, `/llms.txt`, the sitemaps (up to 5 same-origin sitemaps named in `robots.txt`, or `/sitemap.xml` with `/sitemap_index.xml` and `/wp-sitemap.xml` as fallbacks when it returns 404, and up to 5 same-origin child sitemaps from a sitemap index), up to 4 host variants, the "page not found" test and the IndexNow key file are requested before or without `robots.txt` rules. The extra pages of `--crawl`, `--urls` and `--long-scan` follow them; `--crawl` and `--urls` also keep to the page limit. With `--urls` but without `--crawl`, only those priority pages are read. The report lists each priority page that was not read, with the reason. |
| **Browser as administrator** | Chrome's own protection (its sandbox) cannot run for the root user on Linux. The browser tests therefore stop there. Run them as a normal user. The option `--browser-as-root` allows them without this protection; use it only in a throw-away container. The check book opens only a file on your computer, so it can still be made there, also without this protection. |
| **Pages can send data in an address** | The browser tests are designed to refuse forms, other requests with data in their body, and WebSockets. This was tested with Chromium, not with every browser and version. A GET request can still carry data in its address, for example to a visitor statistics service. |
| **Company networks** | The scripts and the browser tests connect directly and do not use a proxy server that is set on the computer. If your workplace asks for one, get its permission before a live audit, or audit saved pages with `--html`. |
| **Permission** | The commands ask for `--permission-confirmed` before a live audit. They cannot check who owns a website: that is your responsibility. |
| **GET is not always harmless** | Read-only requests can still trigger actions on badly built sites. The scanner never submits forms, but audit only sites you own or may audit. Stop live requests if the site rate-limits the scan, appears disrupted or asks you to stop. The scanner stops by itself when a site answers 429 or 503 ("too many requests" or "busy"), and a `--crawl` stops when a page answers 401, 403, 429 or 503. |
| **Sharing findings** | Share findings privately with an authorised recipient unless you have permission or another lawful basis to publish them. A permission to audit a website does not give you rights in its texts and pictures. |
| **Reports as evidence** | A report is not a certified record. If an audit record may be needed as evidence, preserve the original file, timestamps and collection details where lawful. Seek advice on admissibility, certification and retention before submitting it. |
| **Masking is pattern-based** | It is not anonymisation, and pictures are not masked at all. Names, titles, descriptions, dates, timestamps and IPv4 addresses stay readable. |
| **Audited sites see the request** | Live scans show your IP address and the scanner's User-Agent (the name it sends to identify itself) to the audited site. With `--browser`, other hosts that a page uses see it too; with `--outside-links`, so do the websites it links to. |
