<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Organic Visibility Audit Skill by Rudrabha Mukherjee: free, open-source SEO, AEO and GEO audit tool

<img src="assets/organic-visibility-audit-skill-rudrabha-mukherjee.png" alt="Organic Visibility Audit Skill by Rudrabha Mukherjee: free, open-source audit for SEO, AEO, GEO, local, image and video" width="100%">

**Organic Visibility Audit Skill is a free, open-source audit tool for SEO (Search Engine Optimisation), AEO (Answer Engine Optimisation) and GEO (Generative Engine Optimisation).** It works inside AI assistants that read Agent Skills, the open skill format. It checks how well search engines and AI answer tools can find, read and cite a website, and explains in plain words what to fix first. It also covers local, image and video SEO, and has a YouTube owner checklist.

Version 1.5.5 · [Changelog](CHANGELOG.md) · [Install](docs/install.md) · [How it works](docs/architecture.md) · [FAQ](docs/faq.md) · [Known limitations](docs/known-limitations.md)

<p align="center">
  <a href="https://creativecommons.org/licenses/by/4.0/"><img src="https://mirrors.creativecommons.org/presskit/icons/cc.svg" alt="Creative Commons" height="96"><img src="https://mirrors.creativecommons.org/presskit/icons/by.svg" alt="Attribution (CC BY 4.0): share and adapt the documents, give credit" height="96"></a>
&nbsp;&nbsp;&nbsp;
  <a href="https://www.python.org/"><img src="https://www.python.org/static/community_logos/python-powered-w.svg" alt="Python Powered" height="80"></a>
&nbsp;&nbsp;&nbsp;
  <a href="https://www.w3.org/html/logo/"><img src="https://www.w3.org/html/logo/downloads/HTML5_Badge.svg" alt="HTML5: reports as a web page" height="100"></a>
</p>

<p align="center">
  <a href="https://opendefinition.org/licenses/cc-by/"><img src="https://opendefinition.org/assets.okfn.org/images/ok_buttons/oc_80x23_blue.png" alt="Open Content: the documents" height="31"></a>
&nbsp;&nbsp;&nbsp;
  <a href="https://api.reuse.software/info/github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee"><img src="https://api.reuse.software/badge/github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee" alt="REUSE status" height="28"></a>
&nbsp;&nbsp;&nbsp;
  <a href="https://doi.org/10.5281/zenodo.25831246"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.25831246.svg" alt="DOI 10.5281/zenodo.25831246 on Zenodo" height="28"></a>
&nbsp;&nbsp;&nbsp;
  <a href="https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/actions/workflows/tests.yml"><img src="https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/actions/workflows/tests.yml/badge.svg?branch=main" alt="Automated tests of the main branch" height="28"></a>
&nbsp;&nbsp;&nbsp;
  <a href="https://docs.astral.sh/ruff/"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="Code checked with Ruff" height="28"></a>
</p>

<p align="center"><sub>Creative Commons and Open Content: the documents and catalogues. Python: the scripts. HTML5: the web page report. REUSE: licence details. DOI: a permanent address to cite. Tests and Ruff: automatic checks. These signs are not certificates.</sub></p>

## At a glance

| | |
|---|---|
| **Price** | Free and open source. Your AI app may have its own price |
| **What it covers** | 411 website factors, 41 field checks and a YouTube owner checklist of 66 factors |
| **How it checks** | Python scripts collect evidence first and can give a status to up to 129 of the 411 factors, or 147 with a browser on your computer. Your AI assistant, live search and your own data help with the rest |
| **Sources** | 339 source records: official pages and standards |
| **What you need** | An AI assistant that reads Agent Skills. The scripts need Python 3.8 or newer, with no API key and nothing else to install |
| **What you get** | A plain report: real counts, the top three jobs and a checklist. If you ask, also the check book: one page for each answered check, with dated screenshots as proof. No score and no ranking promise |
| **Licence** | Apache-2.0 for code, CC BY 4.0 for documents |

**Use it for:** a careful check of a website you own, a list of what to fix first, and a check of whether AI crawlers can reach your pages.

**It is not for:** daily rank tracking or security testing. On a very large website, an audit reads a sample; a long scan on your own computer can read the pages that it finds in the sitemap and through links.

## Quick start

1. **Install.** Choose one of the two ways. The editions differ a little: see [Editions](#editions).

   **Way 1: download and upload (no coding needed).** Download the file for your app. Do not unzip it. Open your app's upload page and upload the file, as its help page shows.

   | Your app | 1. Download | 2. Upload it here | Help | Video (optional) |
   |---|---|---|---|---|
   | Claude | [Latest release](https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/releases/latest): the zip with `-claude-` in its name | [claude.ai/plugins](https://claude.ai/plugins) | [Claude help](https://support.claude.com/en/articles/12512180-use-skills-in-claude) | [What are skills?](https://www.youtube.com/watch?v=bjdBVZa66oU) |
   | ChatGPT (Business, Enterprise, Healthcare and Edu plans) | [Latest release](https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/releases/latest): the zip with `-chatgpt-` in its name | Sidebar: **Plugins > Skills** | [ChatGPT help](https://help.openai.com/en/articles/20001066-skills-in-chatgpt) | [Plugins & Skills](https://www.youtube.com/watch?v=5QPBVrAAdBk) |
   | Gemini | [Latest release](https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/releases/latest): the zip with `-gemini-app-` in its name | [gemini.google.com/customize/skills](https://gemini.google.com/customize/skills) | [Gemini help](https://support.google.com/gemini/answer/17094296) | |

   On a phone, upload the Gemini file at gemini.google.com in your web browser: the Gemini mobile app cannot upload skill files yet.

   Other apps and the other files: [full install steps](docs/install.md).

   **Way 2: let your AI coding tool install it** (for example Claude Code, Codex, Antigravity or Grok Build). Paste this line into it:

   ```text
   Install the Organic Visibility Audit Skill by Rudrabha Mukherjee from this repository: https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee. Follow its INSTALL-WITH-AI.md exactly, verify the files, and tell me where it was installed.
   ```

   In a chat app, this line may install the skill only inside that one chat. Use Way 1 there.
2. **Ask:**

   ```text
   Audit the organic visibility of https://example.org.
   ```

3. **Read the report.** It starts with its details (website, date and time, AI app and AI model). Then come plain words: what is wrong, why it matters, what to do first and who should do it. The full report (PDF, Word, Markdown or web page) is made only if you ask for it.

   For every check with its proof, ask for the **check book**:

   ```text
   Audit the organic visibility of https://example.org and make the check book with screenshots.
   ```

   Screenshots need Chrome, Chromium or Edge on the computer that runs the scripts. Without one, the book shows page code and test results as proof.

Audit only sites you own or are allowed to audit. The commands cannot check your permission. The start page and a few technical requests are made before the rules in `robots.txt` apply ([details](docs/known-limitations.md#network-and-data-limits)). Search engines decide rankings; the skill gives evidence-based advice.

## What the SEO, AEO and GEO audit checks

| Area | What is checked | Factors |
|---|---|---|
| Web search (SEO) | Crawling, indexing, canonicals, redirects, sitemaps, robots.txt, structured data, content, speed signals, international search, commerce, news | 411 website factors and 41 field checks in one catalogue (all areas below are part of it) |
| AI answers (AEO, GEO) | AI crawler access, AI search controls, citations, content signals, llms.txt | 36, included above |
| Local SEO | Business listing, name, address and phone, categories and hours, reviews, local ranking | 7, included above |
| Image SEO | File names, alt text, captions, formats, image sitemaps, image metadata | 12, included above |
| Video SEO | Watch pages, thumbnails, video sitemaps, captions, key moments | 18, included above |
| YouTube owner checklist | Search, recommendations, Shorts, metadata, chapters, captions, channel setup, policies | 66, checked by the channel owner in YouTube Studio and on YouTube, each with a link to YouTube's official help page ([YouTube owner checklist guide](shared/references/platforms/youtube.md)) |

The factors come only from official documentation of search engines, AI platforms, standards bodies and the owners of web formats: 339 source records, 311 official pages and 28 standards ([`sources.csv`](shared/references/sources.csv)). Other social platforms and app stores are not yet covered.

## How an audit runs

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pipeline-dark.svg">
  <img alt="The audit pipeline: scope, plan, collect with scripts, currency check on official pages, model review, optional checks, coverage proof, then the report" src="assets/pipeline-light.svg" width="100%">
</picture>

1. Plain Python scripts collect the evidence: read-only requests with hard limits. The scripts call no AI model.
2. Your AI assistant reviews only what the scripts cannot check, one category at a time.
3. A coverage check counts every factor's status and reports separately how many are cited with dated evidence. It checks the form of a citation: open the source to see if it supports the finding.
4. The report groups findings by root cause, with evidence, severity and fixes.

Details: [how it works](docs/architecture.md) and [running an audit](docs/getting-started.md).

## Editions

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/packages-dark.svg">
  <img alt="One core, five skills: the shared folder goes through the builder into five skill folders, then into seven release files" src="assets/packages-light.svg" width="100%">
</picture>

| Edition | For | Folder |
|---|---|---|
| `claude` (also a `.skill` file) | Claude Code and the Claude apps | [skills/claude](skills/claude/organic-visibility-audit-skill-by-rudrabha-mukherjee/SKILL.md) |
| `chatgpt` | Codex and ChatGPT | [skills/chatgpt](skills/chatgpt/organic-visibility-audit-skill-by-rudrabha-mukherjee/SKILL.md) |
| `gemini` | Antigravity and Gemini CLI | [skills/gemini](skills/gemini/organic-visibility-audit-skill-by-rudrabha-mukherjee/SKILL.md) |
| `gemini-app` | The Gemini app (no scripts) | [skills/gemini-app](skills/gemini-app/organic-visibility-audit-skill-by-rudrabha-mukherjee/SKILL.md) |
| `universal` (also a `single-file` `.md`) | Any other tool that reads Agent Skills | [skills/universal](skills/universal/organic-visibility-audit-skill-by-rudrabha-mukherjee/SKILL.md) |

The names of other companies only show where an edition works. Those companies do not sponsor or approve this project.

**Status:** the automated tests start on every push to a branch, and a release runs them again. Version 1.4.1 was also tested by hand on 28 December 2026: installation and a complete audit of one website in the Claude app, in Codex and in Antigravity (the last two on Windows). The other apps and editions are not yet tested end to end. The review depends on the AI model that you use, so read each report critically.

## Run the Python audit scripts yourself

Python 3.8 or newer, standard library only, nothing to install:

```bash
python shared/scripts/seo_scan.py --url https://example.org --permission-confirmed --crawl 50 --out scan.json
python shared/scripts/coverage_check.py verify --scan scan.json --out coverage.json
```

For the check book with screenshots: [your first audit with the scripts](docs/getting-started.md#3-your-first-audit-with-the-scripts).

## Trust you can check yourself

| What | In plain words | Check it |
|---|---|---|
| **Open-source code** | The code licence, Apache-2.0, is approved by the Open Source Initiative | [Licence](LICENSE), [list of approved licences](https://opensource.org/licenses) |
| **Free documents** | The documents use CC BY 4.0 from Creative Commons: share and adapt them, also commercially, if you follow its terms: give credit, link the licence and say what you changed | [Licence in plain words](https://creativecommons.org/licenses/by/4.0/) |
| **Clear licence details** | REUSE reports copyright and licence details for all files that its Specification 3.3 covers. For some files, they stand in [REUSE.toml](REUSE.toml). It does not check who owns the work | [Live check by REUSE](https://api.reuse.software/info/github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee), or run `reuse lint` ([REUSE](https://reuse.software/)) |
| **Proof of origin** | Each package file of the latest release (`.zip`, `.skill` and `.md`) has a signed build record. GitHub states that such records provide SLSA v1.0 Build Level 2 | [Check a download](#check-a-download), [GitHub's page](https://docs.github.com/en/actions/concepts/security/artifact-attestations) |
| **Locked releases** | The files and the tag of the latest release cannot be changed | The [latest release](https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/releases/latest) shows the label **Immutable** |
| **Automatic tests** | The tests start on every push to a branch and run again before each release | [Test runs](https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/actions/workflows/tests.yml) |
| **Private security reports** | A security problem can be reported privately | [SECURITY.md](SECURITY.md) |
| **Ready to cite** | It has a DOI (Digital Object Identifier) on Zenodo, and the citation details use the Citation File Format 1.2.0 | [Zenodo record](https://doi.org/10.5281/zenodo.25831246), [CITATION.cff](CITATION.cff) |

These are open licences, open standards and automatic checks. They are not a certificate from an outside auditor.

## Check a download

Each release is built from its version tag by the [release workflow](.github/workflows/release.yml) on a GitHub-hosted runner. The only official repository is `imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee` on GitHub. A copy elsewhere can show the same signs. Before you unpack or upload a release file:

1. **Checksum** (a digital fingerprint of the file). Compare the zip's SHA-256 with its line in `SHA256SUMS.txt` from the same release.
   - Windows (PowerShell): `Get-FileHash "organic-visibility-audit-skill-by-rudrabha-mukherjee-claude-v1.5.5.zip" -Algorithm SHA256`
   - macOS: `shasum -a 256 "organic-visibility-audit-skill-by-rudrabha-mukherjee-claude-v1.5.5.zip"`; Linux: `sha256sum "organic-visibility-audit-skill-by-rudrabha-mukherjee-claude-v1.5.5.zip"`
   - Use the name of the file you downloaded.
2. **Build record** (needs the [GitHub CLI](https://cli.github.com/), signed in). Use the name of the file you downloaded, and the release tag if it is not `v1.5.5`:

   ```text
   gh attestation verify "organic-visibility-audit-skill-by-rudrabha-mukherjee-claude-v1.5.5.zip" --repo imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee --signer-workflow imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/.github/workflows/release.yml --source-ref refs/tags/v1.5.5 --deny-self-hosted-runners
   ```

This proves the zip was built by this repository's release workflow from that tag. It does not prove the content is right for you.

## Frequently asked questions

**What is the difference between SEO, AEO and GEO?**
SEO is about web search results. AEO is about direct answers. GEO is about AI-generated answers. These are industry terms, not official search engine terms.

**Does it guarantee better rankings?**
No. Search engines and AI platforms decide rankings themselves. The skill finds problems and opportunities, and shows the evidence.

**Why is there no score?**
The official sources do not give a complete set of ranking weights, so a percentage would look more exact than it is.

**Can I use it commercially?**
Yes, under its licences: Apache-2.0 for code and CC BY 4.0 for documents and catalogues.

More answers: [full FAQ](docs/faq.md).

## Licence and citation

Copyright 2026 Rudrabha Mukherjee. Code: [Apache-2.0](LICENSE). Documents and catalogues: [CC BY 4.0](LICENSES/CC-BY-4.0.txt). Details: [NOTICE](NOTICE). Third-party names and marks belong to their respective owners. "Python" and the Python logos are trademarks or registered trademarks of the Python Software Foundation. The REUSE badge is by the Free Software Foundation Europe. The HTML5 logo is by [W3C](https://www.w3.org/) ([CC BY 3.0](https://creativecommons.org/licenses/by/3.0/)). The CC and BY icons are by Creative Commons, the Open Content button is from the Open Definition website, and the Ruff badge is by Astral. References identify services and compatible software. This independent project is not affiliated with, endorsed by, or sponsored by those third parties. To the extent permitted by applicable law, the project is provided as is, without warranties, as stated in the applicable licences. To cite, use GitHub's **Cite this repository** button ([CITATION.cff](CITATION.cff)) or the DOI [10.5281/zenodo.25831246](https://doi.org/10.5281/zenodo.25831246).

Questions or problems: [contact page](https://rudrabha.com/contact/). Security: [SECURITY.md](SECURITY.md). Privacy: [PRIVACY.md](shared/policies/PRIVACY.md).

Conceived, designed and owned by [Rudrabha Mukherjee](https://rudrabha.com/). ORCID: [0009-0003-8818-9839](https://orcid.org/0009-0003-8818-9839).
