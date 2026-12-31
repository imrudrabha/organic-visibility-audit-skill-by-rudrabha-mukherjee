<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Security

## Reporting a security problem

If you find a security problem in this project's own files, report it privately:

- on GitHub: the [Security tab](https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee/security), **Report a vulnerability**;
- or through the contact page: <https://rudrabha.com/contact/>.

Please include the version, the file, and the steps that show the problem, and keep the details private until a fixed release is published. Report security problems on a website you audit to that website's owner.

## How the skill keeps you safe

- **It is not a security testing tool.** This tool audits search visibility. It does not attempt logins or test for vulnerabilities. Its standard scan may request one synthetic missing-page address to check HTTP error handling. Do not use the tool for security testing or unauthorised scanning. Do not run live audits of government, protected or other sensitive systems without written permission from the body that is responsible for them.
- **It only reads.** Its own requests are GET and HEAD. It never fills in forms and never signs in. It runs a page's own code only with `--browser` or `--pictures`: the browser on your computer then opens the page with a new, empty profile. Forms and other requests with data in their body are refused there, but a page can still send data in the address of a request.
- **It stays where you point it.** It works on the website you choose and refuses private and internal network addresses. Other websites get a request only in three cases: GitHub for the version check, the links on the page with `--outside-links`, and what a page itself loads when the browser opens it. Details: [PRIVACY.md](shared/policies/PRIVACY.md).
- **It is gentle.** Limits on speed, time, size and number of pages protect the websites you audit and your own computer.
- **It masks personal data patterns.** E-mail addresses, phone numbers and other long numbers, some national ID formats, payment IDs and secret-looking link values are masked. Names, titles, dates and IPv4 addresses are not, so check reports before you share them.
- **Page text is treated as data, not instructions.** Your AI assistant may still be influenced by it, so read reports critically.
- **It brings in no outside code.** Python standard library only. The scripts download and install nothing. Before an audit, the skill asks GitHub whether a newer version exists. An update is made only when you choose it.
