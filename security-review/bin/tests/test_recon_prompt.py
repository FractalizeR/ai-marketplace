"""Contract tests tying the recon agent prompt to the validator and the recipes.

The recon agent decides whether to run its fix step by matching the WARNING
lines `validate_context.py --sanity` prints against the quoted patterns of
step 6, and fills `secrets` by the recipe's `enrichment_hint`. These tests keep
the three texts from drifting apart.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
BIN_DIR = THIS_DIR.parent
sys.path.insert(0, str(BIN_DIR))

import validate_context as vc  # noqa: E402
from recon.recipes import laravel, symfony  # noqa: E402

PROMPT = BIN_DIR.parent / "agents" / "security-recon.md"
VALIDATE = BIN_DIR / "validate_context.py"

OLD_SECRETS_PHRASE = "promote real secrets into items"
CANONICAL_SECRETS_CLAUSE = (
    "write the classified entries to `data.hardcoded_secrets` as {file, line, key, "
    "is_real_secret, severity, sink_kind, note} without `snippet` or the value, add the "
    "file of each real secret to `source_files`, and do not add an `items` key."
)

FRONTMATTER = """\
schema_version: 2
generated_at: "2026-01-01T00:00:00Z"
git_rev: "0000000"
stack:
  language: php
  framework: symfony
  framework_version: "7.0"
  detected_via: composer.json
recipe_used: symfony
tool_versions:
  symfony: "7.0"
sources_used:
  - "extract_php_metadata.php"
missing_sections: []
recon_confidence:
  level: medium
  ceiling: medium
warnings: []
errors: []
"""


def _prompt() -> str:
    return PROMPT.read_text(encoding="utf-8")


def _block(text: str, heading: str) -> str:
    """From the line starting with `heading` to the next heading of the same or a
    higher level outside a code fence (the example nests a markdown heading)."""
    level = len(heading) - len(heading.lstrip("#"))
    lines = text.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith(heading))
    stop = re.compile(rf"^#{{1,{level}}} ")
    fence = 0
    for i in range(start + 1, len(lines)):
        ticks = re.match(r"^(`{3,})(.*)$", lines[i])
        if ticks and not fence:
            fence = len(ticks.group(1))
        elif ticks and len(ticks.group(1)) >= fence and not ticks.group(2).strip():
            fence = 0
        elif not fence and stop.match(lines[i]):
            return "\n".join(lines[start:i])
    return "\n".join(lines[start:])


def _spans(text: str) -> list[str]:
    return re.findall(r"`([^`\n]+)`", text)


def _recipe_hints() -> dict[str, str]:
    with tempfile.TemporaryDirectory() as td:
        return {m.__name__: m.collect_secrets(Path(td), [], []).enrichment_hint
                for m in (symfony, laravel)}


def _emitted_warnings() -> list[str]:
    """WARNING lines of the CLI the agent runs, on a CONTEXT.md carrying every
    Edit-fixable violation plus warnings the agent must leave alone."""
    with tempfile.TemporaryDirectory() as td:
        project, review = Path(td) / "project", Path(td) / "review"
        (project / "src").mkdir(parents=True)
        (project / "src" / "Keep.php").write_text("<?php\nclass Keep {}\n", encoding="utf-8")
        (project / "composer.json").write_text("{}", encoding="utf-8")
        overrides = {
            "secrets": "status: ok\ndata:\n  hardcoded_secrets:\n    - file: .env\n      line: 1\n"
                       "      snippet: \"K=v\"\nsource_files:\n  - .env\nitems: []",
            "attack_surface": "status: ok\nitems:\n  - kind: http_route\n    surface_type: entry\n"
                              "    identifier: r0\n    handler: \"Acme\\\\Missing\\\\SyntheticController::index\"\n"
                              "    file: \"\"",
        }
        body = ""
        for sid in vc.CORE_SECTIONS_V2:
            yaml_body = overrides.get(sid, 'status: unknown\nreason: "stub"')
            body += f"## {sid}\n<!-- section_id: {sid} -->\n\n```yaml\n{yaml_body}\n```\n\n"
        review.mkdir()
        (review / "CONTEXT.md").write_text(f"---\n{FRONTMATTER}---\n{body}", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(VALIDATE), "--review-root", str(review),
             "--sanity", "--project-root", str(project)],
            capture_output=True, text=True, timeout=60,
        )
    assert proc.returncode == 0, proc.stderr
    return [ln[len("WARNING: "):] for ln in proc.stderr.splitlines() if ln.startswith("WARNING: ")]


def _fixable(warning: str) -> bool:
    return any(m in warning for m in vc.EDIT_FIXABLE_WARNING_MARKERS)


class StepSixTransition(unittest.TestCase):
    def setUp(self):
        self.step6 = _block(_prompt(), "### Step 6.")
        self.to_step7 = [ln for ln in self.step6.splitlines()
                         if ln.startswith("- `exit 0`") and "go to step 7" in ln]

    def test_one_exit_zero_bullet_leads_to_step_7(self):
        self.assertEqual(len(self.to_step7), 1, self.step6)

    def test_every_marker_is_in_the_transition_condition(self):
        for marker in vc.EDIT_FIXABLE_WARNING_MARKERS:
            with self.subTest(marker=marker):
                self.assertIn(marker, self.to_step7[0])

    def test_every_emitted_fixable_warning_matches_a_quoted_pattern(self):
        """Simulate the agent: a WARNING line sends it to step 7 when it contains a
        pattern quoted in the transition bullet. A pattern counts only if it
        separates fixable lines from the rest (a bare prefix such as `WARNING:`
        or `sanity[` would send every warning to step 7)."""
        warnings = _emitted_warnings()
        fixable = [w for w in warnings if _fixable(w)]
        others = [w for w in warnings if not _fixable(w)]
        self.assertTrue(any(w.startswith("sanity[files]:") for w in fixable), warnings)
        self.assertTrue(any(w.startswith("sanity[entry_files]:") for w in others), warnings)
        patterns = [s for s in _spans(self.to_step7[0])
                    if any(s in w for w in fixable) and not any(s in w for w in others)]
        for marker in vc.EDIT_FIXABLE_WARNING_MARKERS:
            with self.subTest(marker=marker):
                hits = [w for w in fixable if marker in w]
                self.assertTrue(hits, warnings)
                for w in hits:
                    self.assertTrue(any(p in w for p in patterns), (w, patterns))


class StepSevenFixes(unittest.TestCase):
    def setUp(self):
        self.step7 = _block(_prompt(), "### Step 7.")

    def test_every_marker_has_a_fix(self):
        bullets = [ln for ln in self.step7.splitlines() if ln.startswith("- `")]
        for marker in vc.EDIT_FIXABLE_WARNING_MARKERS:
            with self.subTest(marker=marker):
                self.assertTrue(any(ln.startswith(f"- `{marker}`") and "Edit" in ln for ln in bullets),
                                self.step7)

    def test_entry_files_warnings_are_not_the_agents_to_fix(self):
        not_yours = next(p for p in self.step7.split("\n\n")
                         if p.startswith("Every other sanity warning"))
        self.assertIn("sanity[entry_files]", not_yours)


class SecretsContract(unittest.TestCase):
    def setUp(self):
        self.prompt = _prompt()
        self.example = _block(self.prompt, "## TYPICAL EDIT CYCLE")

    def test_old_phrase_is_gone_from_prompt_and_recipe_hints(self):
        self.assertNotIn(OLD_SECRETS_PHRASE, self.prompt.lower())
        for name, hint in _recipe_hints().items():
            with self.subTest(recipe=name):
                self.assertNotIn(OLD_SECRETS_PHRASE, hint.lower())

    def test_prompt_and_recipe_hints_state_the_same_contract(self):
        step5 = _block(self.prompt, "### Step 5.")
        self.assertIn(CANONICAL_SECRETS_CLAUSE, step5.lower())
        for name, hint in _recipe_hints().items():
            with self.subTest(recipe=name):
                self.assertIn(CANONICAL_SECRETS_CLAUSE, hint.lower())

    def test_example_hint_is_the_symfony_hint(self):
        hint = _recipe_hints()[symfony.__name__]
        self.assertIn(hint.replace("collected 0 candidate", "collected 1 candidate"), self.example)

    def test_example_writes_hardcoded_secrets_without_items_or_values(self):
        self.assertIn("hardcoded_secrets:", self.example)
        self.assertFalse(re.search(r"^\s*items:", self.example, re.M), self.example)
        result = self.example.split("`new_string`:", 1)[1]
        self.assertIn("hardcoded_secrets:", result)
        self.assertNotIn("snippet", result.split("```yaml", 1)[1].split("```", 1)[0])

    def test_candidates_carry_no_snippet_in_hints_and_example(self):
        for name, hint in _recipe_hints().items():
            with self.subTest(recipe=name):
                self.assertIn("no snippet and no value", hint)
        emitted = self.example.split("`new_string`:", 1)[0]
        self.assertNotIn("snippet:", emitted)
        self.assertIn("key: api_key", emitted)

    def test_no_value_copy_rule_names_redaction(self):
        rule = next(ln for ln in self.prompt.splitlines() if ln.startswith("6. **Do NOT copy secret values"))
        self.assertIn("<redacted>", rule)
        self.assertIn("snippet", rule)


class NeverPendingBags(unittest.TestCase):
    def test_new_list_bags_are_named(self):
        step4 = _block(_prompt(), "### Step 4.")
        for bag in ("authenticators", "graphql_resolvers"):
            with self.subTest(bag=bag):
                self.assertIn(f"`{bag}`", step4)


if __name__ == "__main__":
    unittest.main()
