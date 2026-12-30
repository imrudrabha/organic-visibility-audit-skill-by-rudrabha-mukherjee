<!-- SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->
[Home](../README.md) · **Install** · [Getting started](getting-started.md) · [How it works](architecture.md) · [FAQ](faq.md) · [Known limitations](known-limitations.md)

# Install the skill

**Quickest way:** let your AI coding tool install it from the repository link: see [INSTALL-WITH-AI.md](../INSTALL-WITH-AI.md).

Each release has seven package files and two checksum lists (`SHA256SUMS.txt` for the package files, `SOURCE-MANIFEST.sha256` for the source files). Check a download before you use it ([README, Check a download](../README.md#check-a-download)).

| File | For |
|---|---|
| `organic-visibility-audit-skill-by-rudrabha-mukherjee-claude-v1.5.4.zip` | Claude Code and the Claude apps |
| `organic-visibility-audit-skill-by-rudrabha-mukherjee-claude-v1.5.4.skill` | Claude tools that ask for a `.skill` file (the same bytes as the Claude zip; if your app asks for a zip, use the zip) |
| `organic-visibility-audit-skill-by-rudrabha-mukherjee-chatgpt-v1.5.4.zip` | Codex and ChatGPT (includes `agents/openai.yaml`) |
| `organic-visibility-audit-skill-by-rudrabha-mukherjee-gemini-v1.5.4.zip` | Antigravity and Gemini CLI |
| `organic-visibility-audit-skill-by-rudrabha-mukherjee-gemini-app-v1.5.4.zip` | The Gemini app (no scripts) |
| `organic-visibility-audit-skill-by-rudrabha-mukherjee-universal-v1.5.4.zip` | Any other tool that reads Agent Skills |
| `organic-visibility-audit-skill-by-rudrabha-mukherjee-single-file-v1.5.4.md` | One file without scripts, for apps that accept a single skill file |

The Claude, ChatGPT, Gemini and universal packages share the same core; only the platform notes in `SKILL.md` differ, and the ChatGPT package also has `agents/openai.yaml`. The Gemini app and single-file editions have no scripts: they work from page source and headers that you paste or upload.

Menus in apps change often. If a step below differs, follow your app's own help page.

From a copy of the source code: copy the whole folder `skills/<edition>/organic-visibility-audit-skill-by-rudrabha-mukherjee/` into the skills folder named below. Upload-based apps need the release zip.

`~` means your home folder (on Windows `C:\Users\<your name>`). Folders whose names start with a dot are hidden; create them if they are missing. After unzipping, the file must sit at `<skills folder>/organic-visibility-audit-skill-by-rudrabha-mukherjee/SKILL.md`. On Windows, **Extract All** suggests an extra folder named after the zip: remove that name from the path first.

## Claude

- **Claude apps:** in the sidebar open **Plugins**, click **Add**, then **Upload plugin**, and choose the Claude zip. If your app still shows **Customize**, use **Customize > Skills > + > Create skill > Upload a skill** instead. Code execution must be on.
- **If the Claude app cannot reach your website:** the audit still works, but the scanner then reads a saved page and leaves more checks open. To let it read the site, open **Settings**, then **Capabilities**, and look at the internet setting for code execution (its name can be **Allow network egress** or **Use the internet while making files**). Where your plan shows a list of allowed websites, add only the site you want to audit, then start a new chat. On Team and Enterprise plans an admin decides this. Help: [Create and edit files with Claude](https://support.claude.com/en/articles/12111783-create-and-edit-files-with-claude).
- **Claude Code** (also the **Code** tab of the Claude desktop app): unzip into `~/.claude/skills/` (all projects) or `.claude/skills/` (one project).
- **Help:** [Upload a skill in Claude](https://support.claude.com/en/articles/12512180-use-skills-in-claude) · [Set up skills in Claude Code](https://code.claude.com/docs/en/skills) · [Optional video: What are skills?](https://www.youtube.com/watch?v=bjdBVZa66oU)

## Codex and ChatGPT

- **Codex:** unzip the ChatGPT zip into `~/.agents/skills/` (all projects) or `.agents/skills/` (one project). Start it with `$organic-visibility-audit-skill-by-rudrabha-mukherjee`, or pick it from `/skills`.
- **ChatGPT** (Business, Enterprise, Healthcare and Edu workspaces where the admin allows skills): in the sidebar open **Plugins**, go to **Skills**, click **Add**, then **Upload from your computer**, and choose the ChatGPT zip. ChatGPT uses the skill when it fits; you can also type `@` and pick it, or ask for it by name.
- **Help:** [Set up skills in Codex](https://learn.chatgpt.com/docs/build-skills#where-codex-loads-local-skills) · [Upload a skill in ChatGPT](https://help.openai.com/en/articles/20001066-skills-in-chatgpt) · [Optional video: Plugins & Skills](https://www.youtube.com/watch?v=5QPBVrAAdBk)

## Gemini and Antigravity

New terminal users: Use Antigravity CLI and follow the Antigravity steps below. Already using Gemini CLI with a supported work licence or paid API key? Follow the Gemini CLI steps below.

- **Gemini app** (on the web or the Mac app): download the `-gemini-app-` zip, the edition made for the app (no scripts).
  1. In the left bar click **Customize** (if you don't see it, click **More** first), open **Skills**, click **Create**, then **Upload**, choose the zip and click **Open**.
  2. Click **Upload**, wait until every file has loaded, review the skill, then click **Create** at the top to save.
  3. Start it by typing `/` (or `@`, where your app has that shortcut) and choosing the skill.
- **Gemini CLI:** unzip the Gemini zip into `~/.gemini/skills/` (all projects) or `.gemini/skills/` (one project). Approve the skill when asked.
- **Antigravity:**
  1. Unzip the Gemini zip into `~/.gemini/config/skills/` (all workspaces) or `.agents/skills/` (one workspace), or let Antigravity install it (README, Way 2).
  2. Open a **new conversation**. A conversation that was already open may not show the skill.
  3. Type `/` and choose **organic-visibility-audit-skill-by-rudrabha-mukherjee**.
  4. If the list does not show it (this can happen when many skills are installed), ask: *"Use the skill organic-visibility-audit-skill-by-rudrabha-mukherjee to audit https://example.org"*.
- **Help:** [Upload a skill in the Gemini app](https://support.google.com/gemini/answer/17094296) · [Set up skills in Antigravity](https://antigravity.google/docs/skills/)

## Other tools that read Agent Skills

Unzip the universal zip into the skills folder that your tool's help page names. Where a tool has no skills, attach the single-file `.md` to a chat and ask for an audit that follows it.

## Check it works

Start a new chat or session. Where your app has a skill list, check that the skill is in it. Then ask: *"Which skill audits organic visibility, what is its version, and which file in it describes the method?"* It should name **organic-visibility-audit-skill-by-rudrabha-mukherjee**, version **1.5.4**, and the file `references/methodology.md`.

## Build the packages yourself

```bash
python tools/build_packages.py
```

You need Python 3.8 or newer. This rebuilds all editions from `shared/` and `tools/SKILL.template.md`, checks each one, and writes them to `skills/` (folders) and `dist/` (release files).
