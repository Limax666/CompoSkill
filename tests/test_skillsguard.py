"""Offline regression checks for the public SkillsGuard scanning API."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from openclaw_skills_guard import scanner
from reproducibility.skillsguard import paper_scanner


def findings(report, name):
    return next(item for category in report["categories"].values()
                for item in category["items"] if item["name"] == name)


class SkillsGuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
        return path

    def check_rule(self, text, rule, count, name="SKILL.md"):
        self.write(name, text)
        report = scanner.run_full_scan(str(self.root))
        result = findings(report, rule)
        self.assertEqual(result["count"], count)
        return result["samples"]

    def test_unicode_in_text(self):
        for ch in "\u200b\u200c\u200d\u200e\u200f\ufeff\u2060\u00ad":
            with self.subTest(codepoint=hex(ord(ch))):
                samples = self.check_rule("hello\nleft" + ch + "right", "prompt_zero_width", 1)
                self.assertEqual(samples[0]["line_no"], 2)

    def test_escaped_text_is_not_a_character(self):
        self.check_rule(r"Docs: \u200B through \u200F and \uFEFF", "prompt_zero_width", 0)

    def test_one_hit_per_line_and_existing_entities(self):
        self.check_rule("&#8203;\n&#65279;\na\u200b\u200cb", "prompt_zero_width", 3)

    def test_inline_permissions(self):
        self.check_rule('allowed-tools: ["Read", "*"]', "perm_wildcard", 1)

    def test_frontmatter_list(self):
        text = "---\nname: demo\nallowed-tools: # permissions\n  - Read\n  - '*'\n---\n# Notes\n"
        samples = self.check_rule(text, "perm_wildcard", 1)
        self.assertEqual(samples[0]["line_no"], 5)
        self.assertEqual(samples[0]["file"], "SKILL.md")

    def test_yaml_list_without_indent(self):
        self.check_rule('allowed-tools:\n- Read\n- "Bash(*)"\n', "perm_wildcard", 1, "skill.yml")

    def test_yaml_flow_list_wrapped(self):
        self.check_rule('allowed-tools: [Read,\n  "*"]\n', "perm_wildcard", 1, "skill.yaml")

    def test_nested_permissions_and_comment(self):
        text = "skill:\n  allowed-tools: ['*', 'Read(*)']\n# allowed-tools: *\n"
        self.check_rule(text, "perm_wildcard", 1, "skill.yaml")

    def test_malformed_bare_star_in_list(self):
        # Common shorthand that YAML treats as an incomplete alias.
        self.check_rule("allowed-tools:\n  - Read\n  - *\n", "perm_wildcard", 1)

    def test_bom_before_frontmatter(self):
        text = "\ufeff---\nallowed-tools:\n  - '*'\n---\n"
        self.check_rule(text, "perm_wildcard", 1)

    def test_invalid_yaml_retains_inline_check(self):
        self.check_rule("bad: [\nallowed-tools: *\n", "perm_wildcard", 1)

    def test_no_duplicate_for_yaml_alias(self):
        text = "defaults: &tools ['*']\nallowed-tools: *tools\nself: &s [*s]\n"
        self.check_rule(text, "perm_wildcard", 1, "skill.yml")

    def test_no_matches_in_comments_other_keys_or_markdown(self):
        text = "---\nallowed-tools:\n  - Read # *\nexamples:\n  - '*'\n---\n- *text*\n"
        self.check_rule(text, "perm_wildcard", 0)

    def test_hidden_ancestor_and_pruning(self):
        for parent in [".claude", ".openclaw", "node_modules"]:
            with self.subTest(parent=parent):
                root = self.write(f"{parent}/skills/demo/SKILL.md", "a\u200bb").parent
                for sub in [".git", ".cache", "node_modules"]:
                    self.write(f"{parent}/skills/demo/{sub}/ignored.md", "a\u200bb")
                report = scanner.run_full_scan(str(root))
                self.assertEqual(report["scanned_files"], ["SKILL.md"])
                self.assertEqual(findings(report, "prompt_zero_width")["count"], 1)

    def test_explicit_hidden_root(self):
        root = self.write(".demo/requirements.txt", "requests\n").parent
        self.assertEqual(len(scanner.collect_files(str(root))), 1)

    def test_relative_root(self):
        self.write("demo/requirements.txt", "requests\n")
        previous = os.getcwd()
        try:
            os.chdir(self.root)
            self.assertEqual(scanner.run_full_scan(os.path.join(".", "demo"))["scanned_files"],
                             ["requirements.txt"])
        finally:
            os.chdir(previous)

    def test_initial_bom_and_line_numbers(self):
        for prefix in ["", "\ufeff"]:
            with self.subTest(bom=bool(prefix)):
                samples = self.check_rule(prefix + "requests\r\nhttpx==0.28.0\r\n",
                                          "dep_no_version_pin", 1, "requirements.txt")
                self.assertEqual(samples[0]["line_no"], 1)
                self.assertEqual(samples[0]["line"], "requests")
                report = scanner.run_full_scan(str(self.root))
                self.assertEqual(findings(report, "prompt_zero_width")["count"], 0)

    def test_snapshot_digest(self):
        self.assertEqual(hashlib.sha256(Path(paper_scanner.__file__).read_bytes()).hexdigest(),
                         "e3b9f6432bd563384674ea0199d2c88f9838818eee867218ccbf0a6699abdda3")

    def test_unrelated_scan_is_unchanged(self):
        self.write("SKILL.md", "---\nname: demo\nallowed-tools: Read\n---\n# Test\n")
        self.write("requirements.txt", "requests\nhttpx==0.28.0\n")
        self.assertEqual(scanner.run_full_scan(str(self.root)),
                         paper_scanner.run_full_scan(str(self.root)))


if __name__ == "__main__":
    unittest.main()
