<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Privacy: where data goes

## The skill and its scripts
- The project's scripts have no telemetry (automatic usage reports) and do not send audit data to the author. If you choose to send material to the author for support, the author receives what you send. Your AI app and any service contacted during the audit handle the data they receive under their own terms.
- You decide what to audit, keep and share. For workplace or client audits, establish your authority to process the information, follow the data-protection obligations that apply to your role and use approved tools. Collect only what the audit needs. Delete it when it is no longer needed, subject to applicable retention obligations and platform limits.
- They keep only what an audit needs, in files you choose (see below).
- During an audit, the scripts contact only the website you audit, apart from the two options named below (the page, the same page a few more times to time its answer and test small technical points, `/robots.txt`, `/llms.txt`, the sitemaps (up to 5 that `robots.txt` names, or `/sitemap.xml` and, when it returns 404, `/sitemap_index.xml` and `/wp-sitemap.xml`; and up to 5 child sitemaps from a sitemap index), 4 host variants (http and https, with and without www), one test address for "page not found", the IndexNow key file only with `--indexnow-key` or `--indexnow-key-from-env`, and more pages of the same site only with `--crawl` or `--urls`).
- Requests are GET or HEAD; some are conditional (they ask whether the page changed) or ask for one byte. Each site you audit sees these requests and your computer's internet address. A redirect from https down to plain http is reported, never followed.
- **Browser tests (only with `--browser` or `--pictures`).** The browser installed on your computer opens pages of the audited site with a new, empty profile that is deleted afterwards: no sign-ins, no cookies from your own browsing. It loads what the pages load, so other hosts that a page uses (such as fonts, maps or visitor statistics) see a normal visit from your internet address. It sends no forms, never loads YouTube, and opens no address inside your own network. The page tests press only the Tab key.
- **Links to other websites (only with `--outside-links`).** Each website that the audited page links to gets one or two small requests from your internet address.
- **Pictures.** The pictures in the `--proof` folder show the pages as they look, with every name, face and number on them. Nothing in a picture is masked. Look at each picture before you share it.
- **The check book** is made on your computer with the network switched off.
- Your AI app receives what the audit produces (your prompts, the scan results, page extracts and anything you share for the YouTube owner checklist). That app's own privacy terms apply.
- The scanner masks e-mail addresses, phone numbers and other long numbers, some national ID formats, payment IDs and secret-looking link parameters. It does not mask names, titles, dates, timestamps or IPv4 addresses. Masking works by patterns and can miss some personal details.
- The output files can hold page addresses, HTTP status and headers, page titles, a short sample of headings, meta descriptions and social-card values. Check a file before you share or upload it.
- Files are written only where you say (`--out`, `--out-dir`). An existing file is not replaced unless you add `--overwrite`. Nothing is deleted automatically.

## YouTube owner checklist
- The YouTube checks use only what the channel owner provides: what they read in YouTube Studio or on YouTube, Studio exports, and the titles, descriptions and thumbnails they show. The owner checklist itself makes no requests to YouTube or Google. Owners may open the official links themselves.
- Share summary figures only, never viewer-level data. Your AI app receives what you share, under its own privacy terms.
