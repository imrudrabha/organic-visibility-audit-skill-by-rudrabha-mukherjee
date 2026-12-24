# SPDX-FileCopyrightText: 2026 Rudrabha Mukherjee
# SPDX-License-Identifier: Apache-2.0
"""Gemini app edition: no scripts, no JSON files and no long policy texts, and SKILL.md in the zip's main folder,
the form this edition is built in for the Gemini app."""
import unittest
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


class GeminiAppEdition(unittest.TestCase):
    def setUp(self):
        zips = sorted((REPO / "dist").glob("*-gemini-app-v*.zip"))
        if not zips:
            self.skipTest("dist/ has no Gemini app zip (zips are attached to releases)")
        self.names = zipfile.ZipFile(zips[-1]).namelist()

    def test_skill_md_in_main_folder(self):
        self.assertIn("SKILL.md", self.names)

    def test_no_scripts_or_json(self):
        self.assertEqual([n for n in self.names if n.endswith((".py", ".json"))], [])

    def test_only_notice_privacy_and_licence_among_policies(self):
        self.assertEqual(sorted(n for n in self.names if n.startswith("policies/")),
                         ["policies/LICENSE-CC-BY-4.0.txt", "policies/NOTICE.md", "policies/PRIVACY.md"])

    def test_catalogue_kept(self):
        self.assertIn("references/parameters.csv", self.names)


class GeminiAppNotes(unittest.TestCase):
    def test_skill_says_there_are_no_scripts(self):
        text = (REPO / "skills" / "gemini-app" / "organic-visibility-audit-skill-by-rudrabha-mukherjee" / "SKILL.md")
        if not text.exists():
            self.skipTest("unpacked Gemini app skill not present")
        body = text.read_text(encoding="utf-8")
        self.assertIn("This edition has no scripts.", body)
        self.assertIn("labelled, never as auto-checked or cited", body)

    def test_report_template_fits_an_edition_without_scripts(self):
        tpl = (REPO / "skills" / "gemini-app" / "organic-visibility-audit-skill-by-rudrabha-mukherjee" / "references"
               / "report-template.md")
        if not tpl.exists():
            self.skipTest("unpacked Gemini app skill not present")
        body = tpl.read_text(encoding="utf-8")
        for word in ("scanner", "script-made", "auto-checked by"):
            self.assertNotIn(word, body.lower())
        self.assertIn("| Tools used | browser, web search, owner data, files provided (list) |", body)
        self.assertIn("R checked by reading the provided files", body)
        single = sorted((REPO / "dist").glob("*-single-file-v*.md"))
        if single:
            text = single[-1].read_text(encoding="utf-8")
            self.assertIn("R checked by reading the provided files", text)
            self.assertNotIn("A auto-checked by the scanner", text)

    def test_notice_names_no_missing_files(self):
        notice = REPO / "skills" / "gemini-app" / "organic-visibility-audit-skill-by-rudrabha-mukherjee" / "policies" / "NOTICE.md"
        if not notice.exists():
            self.skipTest("unpacked Gemini app skill not present")
        body = notice.read_text(encoding="utf-8")
        self.assertTrue((notice.parent / "LICENSE-CC-BY-4.0.txt").is_file())
        self.assertIn("policies/LICENSE-CC-BY-4.0.txt", body)
        self.assertIn("this Gemini app edition has none", body)
        self.assertIn("https://www.apache.org/licenses/LICENSE-2.0", body)
        self.assertIn("https://creativecommons.org/licenses/by/4.0/", body)
        self.assertNotIn("LICENSE-APACHE-2.0.txt", body)


class LocalPathsAndCredit(unittest.TestCase):
    def builder(self):
        import sys
        sys.path.insert(0, str(REPO / "tools"))
        try:
            import build_packages
        finally:
            sys.path.pop(0)
        return build_packages

    def test_check_finds_paths_an_edition_does_not_ship(self):
        b = self.builder()
        text = "See `policies/EXTRA.md`, ../policies/NO-SUCH.md and README.md; run scripts/seo_scan.py."
        errors = b.unshipped_refs({"SKILL.md": text}, {"SKILL.md"}, False)
        self.assertEqual(len(errors), 3, errors)
        # without scripts, script paths named in the instructions are declared left out, but must exist in the core
        self.assertEqual(b.unshipped_refs({"SKILL.md": "run scripts/seo_scan.py"}, {"SKILL.md"}, True), [])
        self.assertTrue(b.unshipped_refs({"SKILL.md": "run scripts/no_such.py"}, {"SKILL.md"}, True))

    def test_built_edition_carries_both_credit_lines_and_its_policies(self):
        pkg = REPO / "skills" / "gemini-app" / "organic-visibility-audit-skill-by-rudrabha-mukherjee"
        if not pkg.is_dir():
            self.skipTest("unpacked Gemini app skill not present")
        b = self.builder()
        skill = (pkg / "SKILL.md").read_text(encoding="utf-8")
        for line in b.credit_lines():
            self.assertIn(line, skill)
        self.assertIn("policies/PRIVACY.md", skill)
        self.assertNotIn("Uses scripts first", skill)
        shipped = {p.relative_to(pkg).as_posix() for p in pkg.rglob("*") if p.is_file()}
        self.assertEqual(b.unshipped_refs(b.package_texts(pkg), shipped, True), [])


class IntakeAndOpenaiPromptChecks(unittest.TestCase):
    def test_script_free_editions_have_intake_export_guide_and_no_contradictory_csv_rule(self):
        pkg = REPO / "skills" / "gemini-app" / "organic-visibility-audit-skill-by-rudrabha-mukherjee"
        if not pkg.is_dir():
            self.skipTest("unpacked Gemini app skill not present")
        texts = [(pkg / "SKILL.md").read_text(encoding="utf-8")]
        guide = (pkg / "references" / "blind-spots.md").read_text(encoding="utf-8")
        single = sorted((REPO / "dist").glob("*-single-file-v*.md"))
        if single:
            texts.append(single[-1].read_text(encoding="utf-8"))
        for body in texts:
            self.assertIn("Scope and quick intake (optional).", body)
            self.assertNotIn("Never read `references/parameters.csv` or `references/sources.csv` in full at once", body)
        self.assertIn("Optional owner export guide", guide)
        self.assertIn("Google Search Console", guide)
        self.assertIn("Bing Webmaster Tools", guide)
        self.assertIn("Google Business Profile", guide)
        self.assertIn("PageSpeed Insights / CrUX", guide)

    def test_openai_yaml_avoids_full_seo_audit_claim(self):
        p = REPO / "skills" / "chatgpt" / "organic-visibility-audit-skill-by-rudrabha-mukherjee" / "agents" / "openai.yaml"
        if not p.is_file():
            self.skipTest("unpacked chatgpt skill not present")
        body = p.read_text(encoding="utf-8")
        self.assertNotIn("full SEO audit", body)
        self.assertIn("Run an organic visibility audit of this URL", body)


if __name__ == "__main__":
    unittest.main()
