"""Tests for validate_context.py — schema v2.

Covers:
  - Frontmatter validation (required keys, schema_version, recon_confidence shapes).
  - Core sections v2 (shape, status, required-presence).
  - recon_bags bag validation against recipe RECON_BAGS_SCHEMA.
  - Recipe-driven sanity probes (coverage diff ladder, hallucination check).
  - recon_confidence is display-only (level above ceiling is not an error).
  - CLI: --review-root contract.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
BIN_DIR = THIS_DIR.parent
sys.path.insert(0, str(BIN_DIR))

import validate_context as vc  # noqa: E402

FIX_MIN = THIS_DIR / "fixtures" / "symfony_minimal"
RECON = BIN_DIR / "recon_inventory.py"
VALIDATE = BIN_DIR / "validate_context.py"


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------

def write_context(review_root: Path, frontmatter: str, body: str) -> Path:
    review_root.mkdir(parents=True, exist_ok=True)
    p = review_root / "CONTEXT.md"
    p.write_text(f"---\n{frontmatter.strip()}\n---\n{body}", encoding="utf-8")
    return p


VALID_FRONTMATTER_V2 = """
schema_version: 2
generated_at: "2026-05-05T12:00:00Z"
git_rev: "abc123"
stack:
  language: php
  framework: symfony
  framework_version: "7.0"
  detected_via: composer.json
recipe_used: symfony
tool_versions:
  symfony: "7.0"
  doctrine: "3.0"
  mcp_phpstorm: unavailable
sources_used:
  - "extract_php_metadata.php"
missing_sections: []
recon_confidence:
  level: medium
  ceiling: medium
warnings:
  - "console_disabled_by_flag"
errors: []
"""


def all_core_sections_pending() -> str:
    body = ""
    for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
        body += (
            f"## {sid.replace('_', ' ').title()}\n"
            f"<!-- section_id: {sid} -->\n\n"
            "```yaml\n"
            "status: pending_enrichment\n"
            f"enrichment_hint: \"S1 stub: {sid}\"\n"
            f"{'items: []' if shape == 'list' else 'source_files: []'}\n"
            "```\n\n"
        )
    return body


# ---------------------------------------------------------------------------
# Frontmatter v2.
# ---------------------------------------------------------------------------


class FrontmatterV2(unittest.TestCase):
    def test_minimal_valid_passes(self):
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_v1_schema_rejected_with_clear_message(self):
        fm = "schema_version: 1\n"
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, "")
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("schema_version must be 2" in e for e in res.errors))

    def test_missing_required_key(self):
        fm = VALID_FRONTMATTER_V2.replace("git_rev:", "_skip:")  # remove git_rev
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("git_rev" in e for e in res.errors))

    def test_recon_confidence_string_form_accepted(self):
        fm = VALID_FRONTMATTER_V2.replace(
            "recon_confidence:\n  level: medium\n  ceiling: medium",
            "recon_confidence: medium",
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_recon_confidence_invalid_string(self):
        fm = VALID_FRONTMATTER_V2.replace(
            "recon_confidence:\n  level: medium\n  ceiling: medium",
            "recon_confidence: bogus",
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())

    def test_level_above_ceiling_is_display_only(self):
        fm = VALID_FRONTMATTER_V2.replace(
            "recon_confidence:\n  level: medium\n  ceiling: medium",
            "recon_confidence:\n  level: high\n  ceiling: medium",
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_legacy_fingerprint_and_scope_keys_still_valid(self):
        fm = VALID_FRONTMATTER_V2.replace(
            "stack:\n",
            'project_fingerprint: "p1"\ncode_fingerprint: "c1"\nscope: "project"\nstack:\n', 1,
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_stack_block_requires_language_and_framework(self):
        fm = VALID_FRONTMATTER_V2.replace(
            "stack:\n  language: php\n  framework: symfony\n  framework_version: \"7.0\"\n  detected_via: composer.json",
            "stack:\n  framework_version: \"7.0\"",
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("language" in e or "framework" in e for e in res.errors))

    # --- Optional stack.addons / stack.integrations validation ---

    def test_addons_valid_list_no_error(self):
        fm = VALID_FRONTMATTER_V2.replace(
            "  detected_via: composer.json",
            "  detected_via: composer.json\n  addons:\n    - a\n    - b",
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_addons_scalar_errors(self):
        # `addons: "stripe"` — scalar not a list.
        fm = VALID_FRONTMATTER_V2.replace(
            "  detected_via: composer.json",
            '  detected_via: composer.json\n  addons: "stripe"',
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(
                any("addons" in e for e in res.errors),
                msg=f"errors: {res.errors}",
            )

    def test_addons_non_string_items_error(self):
        # `addons: [1, 2]` — integer items rejected.
        fm = VALID_FRONTMATTER_V2.replace(
            "  detected_via: composer.json",
            "  detected_via: composer.json\n  addons:\n    - 1\n    - 2",
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(
                any("addons" in e and "string" in e for e in res.errors),
                msg=f"errors: {res.errors}",
            )

    def test_addons_missing_key_no_error(self):
        # No `addons:` key — accepted (already covered by minimal_valid_passes,
        # but make it explicit and self-contained).
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")
            # Confirm no `addons` error sneaked in.
            self.assertFalse(any("addons" in e for e in res.errors))

    def test_integrations_valid_list_no_error(self):
        fm = VALID_FRONTMATTER_V2.replace(
            "  detected_via: composer.json",
            "  detected_via: composer.json\n  integrations:\n    - a\n    - b",
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_integrations_scalar_errors(self):
        fm = VALID_FRONTMATTER_V2.replace(
            "  detected_via: composer.json",
            '  detected_via: composer.json\n  integrations: "stripe"',
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(
                any("integrations" in e for e in res.errors),
                msg=f"errors: {res.errors}",
            )

    def test_integrations_non_string_items_error(self):
        fm = VALID_FRONTMATTER_V2.replace(
            "  detected_via: composer.json",
            "  detected_via: composer.json\n  integrations:\n    - 1\n    - 2",
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(
                any("integrations" in e and "string" in e for e in res.errors),
                msg=f"errors: {res.errors}",
            )

    def test_integrations_missing_key_no_error(self):
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")
            self.assertFalse(any("integrations" in e for e in res.errors))


# ---------------------------------------------------------------------------
# Section shapes.
# ---------------------------------------------------------------------------


class CoreSectionsV2(unittest.TestCase):
    def test_missing_required_section_errors(self):
        # Drop attack_surface from body.
        body = ""
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "attack_surface":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: pending_enrichment\nenrichment_hint: \"x\"\n"
                f"{'items: []' if shape == 'list' else 'source_files: []'}\n```\n\n"
            )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("attack_surface" in e for e in res.errors))

    def test_status_ok_list_requires_items(self):
        body = (
            "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
            "```yaml\nstatus: ok\n```\n\n"
        )
        # ... rest valid
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "attack_surface":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: pending_enrichment\nenrichment_hint: \"x\"\n"
                f"{'items: []' if shape == 'list' else 'source_files: []'}\n```\n\n"
            )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("requires 'items'" in e for e in res.errors))

    def test_status_pending_requires_enrichment_hint(self):
        body = (
            "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
            "```yaml\nstatus: pending_enrichment\nitems: []\n```\n\n"
        )
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "attack_surface":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: pending_enrichment\nenrichment_hint: \"x\"\n"
                f"{'items: []' if shape == 'list' else 'source_files: []'}\n```\n\n"
            )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("enrichment_hint" in e for e in res.errors))

    def test_status_unknown_requires_reason(self):
        body = (
            "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
            "```yaml\nstatus: unknown\n```\n\n"
        )
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "attack_surface":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: pending_enrichment\nenrichment_hint: \"x\"\n"
                f"{'items: []' if shape == 'list' else 'source_files: []'}\n```\n\n"
            )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("reason" in e for e in res.errors))

    def test_status_partial_list_validates(self):
        # `partial` is a valid section status (recipes emit it for incomplete
        # coverage, e.g. EasyAdmin CRUD delegating to a parent). It carries items
        # and validates like `ok`. Regression: surfaced once console enrichment
        # was enabled on real containerized projects.
        body = (
            "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
            "```yaml\nstatus: partial\nitems: []\n```\n\n"
        )
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "attack_surface":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: pending_enrichment\nenrichment_hint: \"x\"\n"
                f"{'items: []' if shape == 'list' else 'source_files: []'}\n```\n\n"
            )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_status_partial_list_requires_items(self):
        # partial is shape-validated like ok, so a list section still needs items.
        body = (
            "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
            "```yaml\nstatus: partial\n```\n\n"
        )
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "attack_surface":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: pending_enrichment\nenrichment_hint: \"x\"\n"
                f"{'items: []' if shape == 'list' else 'source_files: []'}\n```\n\n"
            )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("requires 'items'" in e for e in res.errors))

    def test_status_partial_scalar_auth_layer_agent_written_shape_validates(self):
        # An agent may not be able to resolve every data key from available
        # evidence; it then writes `partial` + `reason` + `data` with the
        # unresolved keys set to `unknown`/`false` + `source_files`, so routing
        # to workers is never lost. `auth_layer`'s schema keys are `kind`,
        # `provider`, `mfa`, `summary` (agents/security.md).
        body = (
            "## Auth Layer\n<!-- section_id: auth_layer -->\n\n"
            "```yaml\n"
            "status: partial\n"
            "reason: \"console output not understood; static fallback frozen\"\n"
            "data:\n"
            "  kind: unknown\n"
            "  provider: unknown\n"
            "  mfa: false\n"
            "  summary: \"could not classify auth provider from available evidence\"\n"
            "source_files:\n"
            "  - config/packages/security.yaml\n"
            "```\n\n"
        )
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "auth_layer":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: pending_enrichment\nenrichment_hint: \"x\"\n"
                f"{'items: []' if shape == 'list' else 'source_files: []'}\n```\n\n"
            )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")


# ---------------------------------------------------------------------------
# recon_bags bag validation.
# ---------------------------------------------------------------------------


class FrameworkSpecificBag(unittest.TestCase):
    """Validation tests for the Stage-1 3-level recon_bags shape.

    Shape: `recon_bags.{kind: stack|addon|integration}.{name}.{bag_key}: payload`.
    """

    def test_unknown_bag_key_errors(self):
        # H5: unknown keys are now errors (closed schema), not warnings.
        # Bag missing all required keys → also errors.
        body = all_core_sections_pending()
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            "```yaml\nstack:\n  symfony:\n    unknown_bag_key:\n      status: ok\n      items: []\n```\n\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(
                any("not declared in recipe schema" in e for e in res.errors),
                msg=f"errors: {res.errors}",
            )

    def test_required_bag_key_missing_errors(self):
        body = all_core_sections_pending()
        # symfony RECON_BAGS_SCHEMA["stack"]["symfony"] requires voters, forms, etc.
        # Provide only `voters` → others missing.
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            "```yaml\nstack:\n  symfony:\n    voters:\n      status: ok\n      items: []\n```\n\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(
                any("required by recipe schema but missing" in e for e in res.errors),
                msg=f"errors: {res.errors}",
            )

    def test_unknown_item_keys_warn(self):
        # When status=ok with items containing keys outside SectionSpec.item_keys,
        # validator warns (allows recipe evolution without breaking strict mode).
        body = all_core_sections_pending()
        # Build body with all required symfony bag keys present, voters items
        # contain an unknown 'extra_field' key.
        bag = "stack:\n  symfony:\n"
        for k in ("voters", "forms", "serializer_groups", "doctrine_listeners"):
            bag += f"    {k}:\n      status: pending_enrichment\n      enrichment_hint: \"x\"\n      items: []\n"
        for k in ("twig_overrides", "firewalls", "messenger_transports"):
            bag += f"    {k}:\n      status: pending_enrichment\n      enrichment_hint: \"x\"\n      source_files: []\n"
        # Override voters with status=ok + items having unknown key.
        bag = bag.replace(
            "voters:\n      status: pending_enrichment\n      enrichment_hint: \"x\"\n      items: []",
            "voters:\n      status: ok\n      items:\n        - class: X\n          file: src/X.php\n          attributes: []\n          extra_field: nope",
        )
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            f"```yaml\n{bag}```\n\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertTrue(
                any("unknown keys" in w for w in res.warnings),
                msg=f"warnings: {res.warnings}",
            )

    def test_unknown_stack_name_errors(self):
        # `recipe_used` is symfony but bag is under `stack.laravel` — laravel
        # isn't declared in symfony's RECON_BAGS_SCHEMA, so it's an error.
        body = all_core_sections_pending()
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            "```yaml\nstack:\n  laravel:\n    policies:\n      status: ok\n      items: []\n```\n\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(
                any("stack.laravel" in e and "not declared" in e for e in res.errors),
                msg=f"errors: {res.errors}",
            )

    def test_known_bag_key_validated_for_shape(self):
        # voters is list-shape; status=ok without items is invalid.
        body = all_core_sections_pending()
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            "```yaml\nstack:\n  symfony:\n    voters:\n      status: ok\n```\n\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())

    def test_trusted_config_ok_scalar_accepted(self):
        # Phase B: `trusted_config` is a required=False scalar bag. A valid
        # `ok` payload (data + source_files) must NOT produce any error about
        # itself (other required bags may be missing — assert only on the new
        # bag, so schema evolution elsewhere doesn't break this).
        body = all_core_sections_pending()
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            "```yaml\nstack:\n  symfony:\n    trusted_config:\n"
            "      status: ok\n      data:\n        trusted_proxies: \"10.0.0.0/8\"\n"
            "      source_files:\n        - config/packages/framework.yaml\n```\n\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(
                any("trusted_config" in e for e in res.errors),
                msg=f"trusted_config must validate cleanly; errors: {res.errors}",
            )

    def test_trusted_config_unknown_data_key_warns(self):
        # Proves the schema is wired for trusted_config: an undeclared data key
        # warns (closed-schema evolution guard), mirroring item-key handling.
        body = all_core_sections_pending()
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            "```yaml\nstack:\n  symfony:\n    trusted_config:\n"
            "      status: ok\n      data:\n        bogus_key: 1\n"
            "      source_files: []\n```\n\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertTrue(
                any("trusted_config" in w and "unknown" in w.lower() for w in res.warnings),
                msg=f"warnings: {res.warnings}",
            )


# ---------------------------------------------------------------------------
# Recipe-driven sanity probes — full pipeline integration.
# ---------------------------------------------------------------------------


class SanityProbesIntegration(unittest.TestCase):
    """Drive the full pipe: recon_inventory generates CONTEXT, validator + sanity reads it."""

    def test_recipe_run_produces_clean_inventory(self):
        # Post-S2: recipe collects real items for every probe-targeted section.
        # Sanity must pass without coverage errors on the minimal fixture.
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            subprocess.run(
                [sys.executable, str(RECON), str(FIX_MIN), "--recipe", "symfony",
                 "--review-root", str(review_root), "--no-console"],
                check=True, capture_output=True, timeout=60,
            )
            res = vc.sanity_check(review_root, project_root=FIX_MIN)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_full_coverage_no_warnings(self):
        # Synthesize a CONTEXT.md with status=ok matching all glob targets:
        # symfony recipe sanity probes look for *Controller.php (http_route),
        # *Handler.php (message_handler), *Repository.php (data_access),
        # *Voter*.php (recon_bags.stack.symfony.voters),
        # *Listener.php / *Subscriber.php (event_listener).
        attack_surface_decls = [
            ("http_route", "src/Controller/PostController.php"),
            ("http_route", "src/Controller/AuthController.php"),
            ("http_route", "src/Controller/UserController.php"),
            ("message_handler", "src/Messenger/SendEmailHandler.php"),
            ("event_listener", "src/EventListener/RequestListener.php"),
            ("cli_command", "src/Command/SyncCommand.php"),
        ]
        attack_surface_items = "\n".join(
            f"  - kind: {k}\n    file: {p}" for k, p in attack_surface_decls
        )
        repos = [
            "src/Repository/PostRepository.php",
            "src/Repository/UserRepository.php",
        ]
        data_access_items = "\n".join(f"  - file: {p}" for p in repos)
        body = (
            "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
            f"```yaml\nstatus: ok\nitems:\n{attack_surface_items}\n```\n\n"
            "## Data Access\n<!-- section_id: data_access -->\n\n"
            f"```yaml\nstatus: ok\nitems:\n{data_access_items}\n```\n\n"
        )
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid in ("attack_surface", "data_access"):
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: unknown\nreason: \"S1 stub\"\n```\n\n"
            )
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            "```yaml\nstack:\n  symfony:\n    voters:\n      status: ok\n      items:\n        - file: src/Security/Voter/PostVoter.php\n```\n\n"
        )
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2, body)
            res = vc.sanity_check(review_root, project_root=FIX_MIN)
            # All globs covered → no missing-coverage warnings/errors.
            errs = [e for e in res.errors if "missing" in e.lower()]
            self.assertEqual(errs, [])

    def test_low_coverage_warns_and_records_a_gap_without_failing(self):
        # Declare only 1 of 3 controllers → ~67% diff.
        body = (
            "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
            "```yaml\nstatus: ok\nitems:\n  - kind: http_route\n    file: src/Controller/PostController.php\n```\n\n"
        )
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "attack_surface":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: unknown\nreason: \"S1 stub\"\n```\n\n"
            )
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2, body)
            res = vc.sanity_check(review_root, project_root=FIX_MIN)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")
            self.assertTrue(any("filesystem matches" in w for w in res.warnings), res.warnings)
            gap = [g for g in res.gaps if g["label"] == "HTTP controllers"][0]
            self.assertEqual((gap["kind"], gap["section_path"]), ("coverage", "attack_surface"))
            self.assertEqual((gap["declared"], gap["found"]), (1, 3))
            self.assertEqual(gap["missing_pct"], 66.7)
            self.assertEqual(gap["files"], ["src/Controller/AuthController.php",
                                            "src/Controller/UserController.php"])

    def test_hallucination_warns(self):
        body = (
            "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
            "```yaml\nstatus: ok\nitems:\n"
            "  - kind: http_route\n    file: src/Controller/PostController.php\n"
            "  - kind: http_route\n    file: src/Controller/AuthController.php\n"
            "  - kind: http_route\n    file: src/Controller/UserController.php\n"
            "  - kind: http_route\n    file: src/Controller/HallucinatedController.php\n"
            "```\n\n"
        )
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "attack_surface":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: unknown\nreason: \"S1 stub\"\n```\n\n"
            )
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2, body)
            res = vc.sanity_check(review_root, project_root=FIX_MIN)
            self.assertTrue(any("not on disk" in w for w in res.warnings),
                            msg=f"warnings: {res.warnings}")


# ---------------------------------------------------------------------------
# P8: hidden directories (.cache/, .phpunit/, …) must not inflate the sanity
# coverage-diff ladder. `Path.glob("src/**/*Controller.php")` descends into
# dot-prefixed directories by default (unlike shell globbing), so without the
# hidden-dir skip a generated lookalike file the recipe never scans (because
# the extractor prunes hidden dirs) would still count as a filesystem match
# the recipe "should have" declared.
# ---------------------------------------------------------------------------


class HiddenDirSanityGlob(unittest.TestCase):
    def test_glob_files_skips_hidden_directory(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "Controller").mkdir(parents=True)
            (root / "src" / "Controller" / "PostController.php").write_text("<?php\n")
            (root / "src" / ".cache").mkdir(parents=True)
            (root / "src" / ".cache" / "FakeController.php").write_text("<?php\n")
            found = vc._glob_files(root, ["src/**/*Controller.php"])
            self.assertEqual(found, {"src/Controller/PostController.php"})

    def test_sanity_check_does_not_flag_hidden_controller_as_missing(self):
        with tempfile.TemporaryDirectory() as td:
            project_root = Path(td) / "proj"
            (project_root / "src" / "Controller").mkdir(parents=True)
            (project_root / "src" / "Controller" / "PostController.php").write_text("<?php\n")
            (project_root / "src" / ".cache").mkdir(parents=True)
            (project_root / "src" / ".cache" / "FakeController.php").write_text("<?php\n")
            body = (
                "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
                "```yaml\nstatus: ok\nitems:\n"
                "  - kind: http_route\n    file: src/Controller/PostController.php\n"
                "```\n\n"
            )
            for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
                if sid == "attack_surface":
                    continue
                body += (
                    f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                    f"```yaml\nstatus: unknown\nreason: \"S1 stub\"\n```\n\n"
                )
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2, body)
            res = vc.sanity_check(review_root, project_root=project_root)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}, warnings: {res.warnings}")
            self.assertFalse(any("coverage diff" in w for w in res.warnings), msg=res.warnings)


# ---------------------------------------------------------------------------
# Sanity probe content_filter — narrows globs by file content (regex).
# Used to disambiguate name-based collisions like *Command.php
# (Symfony Console vs DDD/CQRS Command DTOs vs Messenger messages).
# ---------------------------------------------------------------------------


class SanityProbeContentFilter(unittest.TestCase):
    def _write_php(self, root: Path, rel: str, body: str) -> None:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")

    def test_filter_by_content_keeps_matching_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_php(root, "a.php", "<?php\nuse Symfony\\Component\\Console\\Command\\Command;\n")
            self._write_php(root, "b.php", "<?php\n// no marker\n")
            kept = vc._filter_by_content(
                root, {"a.php", "b.php"},
                r"Symfony\\Component\\Console\\Command\\Command",
            )
            self.assertEqual(kept, {"a.php"})

    def test_filter_by_content_handles_unreadable_files(self):
        # Non-existent files in the input set must be silently skipped, not raise.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_php(root, "real.php", "<?php\nmarker\n")
            kept = vc._filter_by_content(
                root, {"real.php", "ghost.php"}, r"marker",
            )
            self.assertEqual(kept, {"real.php"})

    def test_filter_by_content_invalid_regex_returns_input(self):
        # Defensive: bad regex from a recipe must not crash sanity_check.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_php(root, "x.php", "<?php\n")
            kept = vc._filter_by_content(root, {"x.php"}, r"[unclosed")
            self.assertEqual(kept, {"x.php"})

    def test_probe_with_content_filter_excludes_non_matching_files(self):
        # End-to-end: build a fake project with one real Symfony Console command
        # and one CQRS Command DTO. Declare only the Console one. Probe with
        # content_filter should NOT flag the DTO as "missing".
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            self._write_php(project, "src/Command/SyncCommand.php",
                "<?php\nuse Symfony\\Component\\Console\\Command\\Command;\n"
                "use Symfony\\Component\\Console\\Attribute\\AsCommand;\n"
                "#[AsCommand(name: 'app:sync')] final class SyncCommand extends Command {}\n")
            self._write_php(project, "src/Application/Order/Command/CreateOrderCommand.php",
                "<?php\nnamespace App\\Application\\Order\\Command;\n"
                "final class CreateOrderCommand {}\n")

            from recon.types import SanityProbe

            class FakeRecipe:
                EXCLUDE_PATHS = ()

                @staticmethod
                def sanity_probes():
                    return [SanityProbe(
                        section_path="attack_surface",
                        glob_patterns=["src/**/*Command.php"],
                        label="CLI commands",
                        kind_filter="cli_command",
                        content_filter=r"Symfony\\Component\\Console\\Command\\Command|#\[\s*AsCommand\b",
                    )]

            body = (
                "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
                "```yaml\nstatus: ok\nitems:\n"
                "  - kind: cli_command\n    file: src/Command/SyncCommand.php\n```\n\n"
            )
            for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
                if sid == "attack_surface":
                    continue
                body += (
                    f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                    f"```yaml\nstatus: unknown\nreason: \"stub\"\n```\n\n"
                )
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2, body)

            res = vc.sanity_check(review_root, project_root=project,
                                  recipe_loader=lambda _name: FakeRecipe())
            # CQRS DTO filtered out by content_filter → declared 1 == found 1.
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}; warnings: {res.warnings}")

    def test_probe_without_content_filter_fails_on_same_layout(self):
        # Control: same layout, same probe but content_filter=None → DTO leaks
        # into the "found" set and the probe correctly flags missing coverage.
        # Pinned so we don't silently lose the false-positive signal.
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            self._write_php(project, "src/Command/SyncCommand.php",
                "<?php\nuse Symfony\\Component\\Console\\Command\\Command;\n"
                "#[AsCommand(name: 'app:sync')] final class SyncCommand extends Command {}\n")
            # Names must end in `Command.php` (not `Command0.php`) to match the glob.
            for verb in ("Create", "Update", "Delete", "Archive", "Approve",
                         "Reject", "Submit", "Cancel", "Renew", "Expire"):
                self._write_php(project, f"src/Application/Order/Command/{verb}OrderCommand.php",
                    f"<?php\nfinal class {verb}OrderCommand {{}}\n")

            from recon.types import SanityProbe

            class FakeRecipe:
                EXCLUDE_PATHS = ()

                @staticmethod
                def sanity_probes():
                    return [SanityProbe(
                        section_path="attack_surface",
                        glob_patterns=["src/**/*Command.php"],
                        label="CLI commands",
                        kind_filter="cli_command",
                    )]

            body = (
                "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
                "```yaml\nstatus: ok\nitems:\n"
                "  - kind: cli_command\n    file: src/Command/SyncCommand.php\n```\n\n"
            )
            for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
                if sid == "attack_surface":
                    continue
                body += (
                    f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                    f"```yaml\nstatus: unknown\nreason: \"stub\"\n```\n\n"
                )
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2, body)

            res = vc.sanity_check(review_root, project_root=project,
                                  recipe_loader=lambda _name: FakeRecipe())
            self.assertTrue(res.ok(), msg=res.errors)
            self.assertEqual([g["kind"] for g in res.gaps], ["coverage"],
                             msg="without content_filter the noisy probe should record a gap")

    def test_abstract_command_base_not_a_coverage_gap(self):
        # Regression: an abstract `*Command.php` base (extends Symfony Command)
        # matches the glob + content_filter but is never inventoried (the
        # classifier skips abstract classes), so it must not read as a coverage
        # gap. A kind_filter probe drops abstract-class files from `found`.
        # (pdf-renderer: abstract LockableCommand → false 50% CLI gap → abort.)
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            self._write_php(project, "src/Command/SyncCommand.php",
                "<?php\nuse Symfony\\Component\\Console\\Command\\Command;\n"
                "#[AsCommand(name: 'app:sync')] final class SyncCommand extends Command {}\n")
            self._write_php(project, "src/Core/Command/LockableCommand.php",
                "<?php\nuse Symfony\\Component\\Console\\Command\\Command;\n"
                "abstract class LockableCommand extends Command {}\n")

            from recon.types import SanityProbe

            class FakeRecipe:
                EXCLUDE_PATHS = ()

                @staticmethod
                def sanity_probes():
                    return [SanityProbe(
                        section_path="attack_surface",
                        glob_patterns=["src/**/*Command.php"],
                        label="CLI commands",
                        kind_filter="cli_command",
                        content_filter=r"Symfony\\Component\\Console\\Command\\Command|#\[\s*AsCommand\b",
                    )]

            body = (
                "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
                "```yaml\nstatus: ok\nitems:\n"
                "  - kind: cli_command\n    file: src/Command/SyncCommand.php\n```\n\n"
            )
            for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
                if sid == "attack_surface":
                    continue
                body += (
                    f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                    f"```yaml\nstatus: unknown\nreason: \"stub\"\n```\n\n"
                )
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2, body)

            res = vc.sanity_check(review_root, project_root=project,
                                  recipe_loader=lambda _name: FakeRecipe())
            # Only the concrete SyncCommand is declared; the abstract base is
            # excluded from `found`, so declared 1 == found 1 → no gap.
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}; warnings: {res.warnings}")

    def _context_with_bag(self, kind: str, name: str, bag_key: str, items_yaml: str) -> str:
        """Full CONTEXT.md body: every core section stubbed `unknown`, plus one
        `recon_bags.{kind}.{name}.{bag_key}` bag with `status: ok` + `items_yaml`."""
        body = ""
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: unknown\nreason: \"stub\"\n```\n\n"
            )
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            f"```yaml\n{kind}:\n  {name}:\n    {bag_key}:\n      status: ok\n      items:\n{items_yaml}```\n\n"
        )
        return body

    def test_easyadmin_crud_probe_ignores_abstract_base(self):
        # Regression: a project-local `abstract class BaseCrudController
        # extends AbstractCrudController` matches the EasyAdmin CRUD probe's
        # glob + content_filter (no kind_filter — the probe keys off
        # content_filter alone) but is never inventoried (abstract classes are
        # never a reachable CRUD surface), so it must not read as a coverage
        # gap. Reference repro: "sanity[EasyAdmin CRUD controllers]: declared 6
        # of 3 … Missing: src/Admin/Base/BaseCrudController.php" (ERROR).
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            self._write_php(project, "src/Admin/Base/BaseCrudController.php",
                "<?php\nabstract class BaseCrudController extends AbstractCrudController {}\n")
            self._write_php(project, "src/Admin/ClientCrudController.php",
                "<?php\nclass ClientCrudController extends BaseCrudController {}\n")

            from recon.types import SanityProbe

            class FakeRecipe:
                EXCLUDE_PATHS = ()

                @staticmethod
                def sanity_probes():
                    return [SanityProbe(
                        section_path="recon_bags.addon.easyadmin.crud_controllers",
                        glob_patterns=["src/**/*CrudController.php"],
                        label="EasyAdmin CRUD controllers",
                        content_filter=r"extends\s+(AbstractCrudController|BaseCrudController)",
                    )]

            items = "        - file: src/Admin/ClientCrudController.php\n"
            review_root = Path(td) / "review"
            write_context(
                review_root, VALID_FRONTMATTER_V2,
                self._context_with_bag("addon", "easyadmin", "crud_controllers", items),
            )
            res = vc.sanity_check(review_root, project_root=project,
                                  recipe_loader=lambda _name: FakeRecipe())
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}; warnings: {res.warnings}")

    def test_data_access_probe_still_flags_abstract_repository(self):
        # Control: `data_access` is deliberately excluded from the abstract-base
        # exclusion (a repository/model probe may legitimately count an abstract
        # base as declared inventory), so the SAME abstract-class layout must
        # still surface as a coverage gap for a `data_access` probe — pinning
        # that the fix is scoped by section_path, not a blanket exclusion.
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            self._write_php(project, "src/Repository/BaseRepository.php",
                "<?php\nabstract class BaseRepository {}\n")
            self._write_php(project, "src/Repository/UserRepository.php",
                "<?php\nclass UserRepository extends BaseRepository {}\n")

            from recon.types import SanityProbe

            class FakeRecipe:
                EXCLUDE_PATHS = ()

                @staticmethod
                def sanity_probes():
                    return [SanityProbe(
                        section_path="data_access",
                        glob_patterns=["src/**/*Repository.php"],
                        label="Doctrine repositories",
                    )]

            body = (
                "## Data Access\n<!-- section_id: data_access -->\n\n"
                "```yaml\nstatus: ok\nitems:\n  - file: src/Repository/UserRepository.php\n```\n\n"
            )
            for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
                if sid == "data_access":
                    continue
                body += (
                    f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                    f"```yaml\nstatus: unknown\nreason: \"stub\"\n```\n\n"
                )
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2, body)
            res = vc.sanity_check(review_root, project_root=project,
                                  recipe_loader=lambda _name: FakeRecipe())
            self.assertEqual([(g["kind"], g["files"]) for g in res.gaps],
                             [("coverage", ["src/Repository/BaseRepository.php"])],
                             msg="data_access probe must still flag the abstract base as missing")

    def _context_with_attack_surface(self, items_yaml: str) -> str:
        """Full CONTEXT.md body: an `## Attack Surface` section carrying
        `items_yaml`, plus stubbed unknown sections for every other core id."""
        body = (
            "## Attack Surface\n<!-- section_id: attack_surface -->\n\n"
            "```yaml\nstatus: ok\nitems:\n" + items_yaml + "```\n\n"
        )
        for sid, (shape, _) in vc.CORE_SECTIONS_V2.items():
            if sid == "attack_surface":
                continue
            body += (
                f"## {sid}\n<!-- section_id: {sid} -->\n\n"
                f"```yaml\nstatus: unknown\nreason: \"stub\"\n```\n\n"
            )
        return body

    def test_kind_filter_tuple_unions_sibling_kinds(self):
        # HTTP controllers are declared under two sibling kinds: http_route and
        # http_route_admin (EasyAdmin). A tuple kind_filter must union them so
        # the admin controller is not read as a coverage gap.
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            self._write_php(project, "src/Controller/HomeController.php",
                "<?php\nclass HomeController {}\n")
            self._write_php(project, "src/Admin/Controller/ClientController.php",
                "<?php\nclass ClientController extends AbstractCrudController {}\n")

            from recon.types import SanityProbe

            class FakeRecipe:
                EXCLUDE_PATHS = ()

                @staticmethod
                def sanity_probes():
                    return [SanityProbe(
                        section_path="attack_surface",
                        glob_patterns=["src/**/*Controller.php"],
                        label="HTTP controllers",
                        kind_filter=("http_route", "http_route_admin"),
                    )]

            items = (
                "  - kind: http_route\n    file: src/Controller/HomeController.php\n"
                "  - kind: http_route_admin\n    file: src/Admin/Controller/ClientController.php\n"
            )
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2,
                          self._context_with_attack_surface(items))
            res = vc.sanity_check(review_root, project_root=project,
                                  recipe_loader=lambda _name: FakeRecipe())
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_single_kind_filter_flags_sibling_kind_control(self):
        # Control: the SAME layout with a single-kind filter must still flag the
        # http_route_admin controller as missing — pins that the union fix, not
        # a looser gate, is what clears it.
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            self._write_php(project, "src/Controller/HomeController.php",
                "<?php\nclass HomeController {}\n")
            self._write_php(project, "src/Admin/Controller/ClientController.php",
                "<?php\nclass ClientController extends AbstractCrudController {}\n")

            from recon.types import SanityProbe

            class FakeRecipe:
                EXCLUDE_PATHS = ()

                @staticmethod
                def sanity_probes():
                    return [SanityProbe(
                        section_path="attack_surface",
                        glob_patterns=["src/**/*Controller.php"],
                        label="HTTP controllers",
                        kind_filter="http_route",
                    )]

            items = (
                "  - kind: http_route\n    file: src/Controller/HomeController.php\n"
                "  - kind: http_route_admin\n    file: src/Admin/Controller/ClientController.php\n"
            )
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2,
                          self._context_with_attack_surface(items))
            res = vc.sanity_check(review_root, project_root=project,
                                  recipe_loader=lambda _name: FakeRecipe())
            self.assertEqual([(g["kind"], g["files"]) for g in res.gaps],
                             [("coverage", ["src/Admin/Controller/ClientController.php"])],
                             msg="single-kind filter should flag the admin controller")

    def test_listener_content_filter_excludes_doctrine_and_messenger(self):
        # `*Listener.php` also matches Doctrine ORM listeners and Messenger
        # handlers — neither is a kernel event listener. The content_filter must
        # keep only #[AsEventListener] / EventSubscriberInterface files in `found`.
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            self._write_php(project, "src/EventListener/LoginListener.php",
                "<?php\nuse Symfony\\Component\\EventDispatcher\\Attribute\\AsEventListener;\n"
                "#[AsEventListener] class LoginListener {}\n")
            self._write_php(project, "src/EventSubscriber/AuditSubscriber.php",
                "<?php\nuse Symfony\\Component\\EventDispatcher\\EventSubscriberInterface;\n"
                "class AuditSubscriber implements EventSubscriberInterface {}\n")
            self._write_php(project, "src/ORM/Listener/StampListener.php",
                "<?php\nuse Doctrine\\Bundle\\DoctrineBundle\\Attribute\\AsDoctrineListener;\n"
                "#[AsDoctrineListener] class StampListener {}\n")
            self._write_php(project, "src/Async/ImportListener.php",
                "<?php\nuse Symfony\\Component\\Messenger\\Attribute\\AsMessageHandler;\n"
                "#[AsMessageHandler] class ImportListener {}\n")
            # Decoy: imports EventSubscriberInterface for a type hint but does
            # NOT implement it (registered elsewhere). The unanchored regex
            # would wrongly count this as found → false coverage gap; the
            # `implements`-anchored form must exclude it.
            self._write_php(project, "src/ORM/Listener/CacheWarmListener.php",
                "<?php\nuse Symfony\\Component\\EventDispatcher\\EventSubscriberInterface;\n"
                "final class CacheWarmListener { public function __construct(EventSubscriberInterface $s) {} }\n")

            from recon.types import SanityProbe

            class FakeRecipe:
                EXCLUDE_PATHS = ()

                @staticmethod
                def sanity_probes():
                    return [SanityProbe(
                        section_path="attack_surface",
                        glob_patterns=["src/**/*Listener.php", "src/**/*Subscriber.php"],
                        label="Event listeners/subscribers",
                        kind_filter="event_listener",
                        content_filter=r"#\[\s*AsEventListener\b|implements[^{]*\bEventSubscriberInterface\b",
                    )]

            items = (
                "  - kind: event_listener\n    file: src/EventListener/LoginListener.php\n"
                "  - kind: event_listener\n    file: src/EventSubscriber/AuditSubscriber.php\n"
            )
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2,
                          self._context_with_attack_surface(items))
            res = vc.sanity_check(review_root, project_root=project,
                                  recipe_loader=lambda _name: FakeRecipe())
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_coverage_false_skips_ratio_but_keeps_hallucination(self):
        # A coverage=False probe verifies declared files exist but does not gate
        # on the filesystem-coverage ratio (the section is a semantic subset the
        # glob cannot reproduce). Ten undeclared entities must NOT error; a
        # declared file that is absent must STILL warn.
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            for i in range(10):
                self._write_php(project, f"src/Entity/E{i}.php",
                                "<?php\n#[ORM\\Column] private $x;\n")
            self._write_php(project, "src/Entity/User.php",
                            "<?php\n#[ORM\\Column] private $password;\n")

            from recon.types import SanityProbe

            class FakeRecipe:
                EXCLUDE_PATHS = ()

                @staticmethod
                def sanity_probes():
                    return [SanityProbe(
                        section_path="attack_surface",
                        glob_patterns=["src/Entity/**/*.php"],
                        label="sensitive columns",
                        coverage=False,
                    )]

            # Declare the one sensitive entity + one hallucinated (absent) file.
            items = (
                "  - file: src/Entity/User.php\n"
                "  - file: src/Entity/Ghost.php\n"
            )
            review_root = Path(td) / "review"
            write_context(review_root, VALID_FRONTMATTER_V2,
                          self._context_with_attack_surface(items))
            res = vc.sanity_check(review_root, project_root=project,
                                  recipe_loader=lambda _name: FakeRecipe())
            # No coverage error despite 10 undeclared entities on disk.
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")
            # Hallucination still surfaces as a warning.
            self.assertTrue(
                any("not on disk" in w and "Ghost.php" in w for w in res.warnings),
                msg=f"expected hallucination warning, got: {res.warnings}")


# ---------------------------------------------------------------------------
# CLI.
# ---------------------------------------------------------------------------


class CliContract(unittest.TestCase):
    def test_review_root_required(self):
        proc = subprocess.run(
            [sys.executable, str(VALIDATE)], capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 2)

    def test_missing_context_md_exits_2(self):
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run(
                [sys.executable, str(VALIDATE), "--review-root", td],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("CONTEXT.md not found", proc.stderr)

    def test_valid_run_exits_0(self):
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            subprocess.run(
                [sys.executable, str(RECON), str(FIX_MIN), "--recipe", "symfony",
                 "--review-root", str(review_root), "--no-console"],
                check=True, capture_output=True, timeout=30,
            )
            proc = subprocess.run(
                [sys.executable, str(VALIDATE), "--review-root", str(review_root)],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("OK", proc.stdout)

    def test_sanity_flag_runs_probes(self):
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            subprocess.run(
                [sys.executable, str(RECON), str(FIX_MIN), "--recipe", "symfony",
                 "--review-root", str(review_root), "--no-console"],
                check=True, capture_output=True, timeout=60,
            )
            proc = subprocess.run(
                [sys.executable, str(VALIDATE), "--review-root", str(review_root),
                 "--sanity", "--project-root", str(FIX_MIN)],
                capture_output=True, text=True, timeout=15,
            )
            # Recipe-driven sanity probes complete successfully on the
            # minimal fixture (full coverage from static-only inventory).
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)


# ---------------------------------------------------------------------------
# Gap collector: --sanity never fails on coverage, it records recon_gaps.json.
# ---------------------------------------------------------------------------


def _fake_recipe(probes, source_roots=("src",)):
    class FakeRecipe:
        EXCLUDE_PATHS = ("tests/",)
        SOURCE_ROOTS = source_roots

        @staticmethod
        def sanity_probes():
            return list(probes)

    return FakeRecipe()


class _GapFixture:
    """A temp project + review root; every core section an `unknown` stub."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.project = Path(self._tmp.name) / "project"
        self.review_root = Path(self._tmp.name) / "review"

    def php(self, *rels: str, body: str = "<?php\nclass X {}\n") -> None:
        for rel in rels:
            p = self.project / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")

    def context(self, overrides: dict[str, str], bags: str = "", extra_fm: str = "") -> None:
        """Every core section is an `unknown` stub unless overridden by a yaml body."""
        body = ""
        for sid in vc.CORE_SECTIONS_V2:
            yaml_body = overrides.get(sid, 'status: unknown\nreason: "stub"')
            body += f"## {sid}\n<!-- section_id: {sid} -->\n\n```yaml\n{yaml_body}\n```\n\n"
        if bags:
            body += f"## Recon Bags\n<!-- section_id: recon_bags -->\n\n```yaml\n{bags}\n```\n\n"
        write_context(self.review_root, VALID_FRONTMATTER_V2 + extra_fm, body)

    def sanity(self, probes=(), source_roots=("src",)):
        return vc.sanity_check(self.review_root, project_root=self.project,
                               recipe_loader=lambda _n: _fake_recipe(probes, source_roots))

    @staticmethod
    def probe(path, glob, label, **kw):
        from recon.types import SanityProbe
        return SanityProbe(section_path=path, glob_patterns=[glob], label=label, **kw)

    def by_kind(self, res, kind):
        return [g for g in res.gaps if g["kind"] == kind]


class GapCollector(_GapFixture, unittest.TestCase):
    def test_generic_recipe_gap_files_come_from_outside_src_and_app(self):
        from recon.recipes import generic_php
        self.php("lib/Service.php", "public/index.php", "vendor/x/Y.php",
                 "tests/ZTest.php", ".cache/Hidden.php")
        self.context({"attack_surface": 'status: partial\nreason: "extractor_failed: class: boom"\nitems: []'})
        res = vc.sanity_check(self.review_root, project_root=self.project,
                              recipe_loader=lambda _n: generic_php)
        (item,) = [g for g in res.gaps if g["section_path"] == "attack_surface"]
        self.assertEqual(item["files"], ["lib/Service.php", "public/index.php"])

    # --- extractor_failed ---

    def test_extractor_failed_with_probe_lists_the_glob_per_probe(self):
        self.php("src/A/OneController.php", "src/A/TwoController.php", "src/A/SyncCommand.php")
        self.context({"attack_surface": 'status: partial\nreason: "extractor_failed: class: boom"\nitems: []'})
        res = self.sanity([
            self.probe("attack_surface", "src/**/*Controller.php", "HTTP controllers"),
            self.probe("attack_surface", "src/**/*Command.php", "CLI commands"),
        ])
        self.assertTrue(res.ok(), res.errors)
        items = self.by_kind(res, "extractor_failed")
        self.assertEqual([(g["label"], g["files"]) for g in items], [
            ("CLI commands", ["src/A/SyncCommand.php"]),
            ("HTTP controllers", ["src/A/OneController.php", "src/A/TwoController.php"]),
        ])
        self.assertEqual(items[0]["reason"], "extractor_failed: class: boom")
        self.assertEqual(items[0]["status"], "partial")
        self.assertIn("sanity[extractor]: attack_surface not collected — extractor_failed: class: boom",
                      res.warnings)
        # No parallel coverage item for the same section.
        self.assertEqual(self.by_kind(res, "coverage"), [])

    def test_extractor_failed_subtracts_what_the_section_did_declare(self):
        self.php("src/A/OneController.php", "src/A/TwoController.php")
        self.context({"attack_surface": (
            'status: partial\nreason: "extractor_failed: class: boom"\n'
            'items:\n  - kind: http_route\n    file: src/A/OneController.php')})
        res = self.sanity([self.probe("attack_surface", "src/**/*Controller.php", "HTTP controllers",
                                      kind_filter="http_route")])
        self.assertEqual(self.by_kind(res, "extractor_failed")[0]["files"], ["src/A/TwoController.php"])

    def test_extractor_failed_without_probe_falls_back_to_source_roots(self):
        self.php("src/Form/AType.php", "src/Deep/Er/B.php", "app/Other.php", "tests/T.php",
                 "src/.cache/Hidden.php")
        self.context({}, bags=(
            "stack:\n  symfony:\n    forms:\n      status: partial\n"
            '      reason: "extractor_failed: forms: boom"\n      items: []'))
        res = self.sanity()
        (item,) = res.gaps
        self.assertEqual((item["kind"], item["section_path"], item["label"]),
                         ("extractor_failed", "recon_bags.stack.symfony.forms", "forms"))
        self.assertEqual(item["files"], ["src/Deep/Er/B.php", "src/Form/AType.php"])

    # --- uninterpreted ---

    def test_config_uninterpreted_uses_existing_evidence_files(self):
        self.php("src/Any.php")
        (self.project / "config").mkdir()
        (self.project / "config" / "security.yaml").write_text("security: ~\n")
        self.context({}, bags=(
            "stack:\n  symfony:\n    firewalls:\n      status: partial\n"
            '      reason: "config_uninterpreted: security: no_console"\n'
            "      data:\n        evidence_files:\n          - config/security.yaml\n"
            "          - config/gone.yaml\n      source_files:\n        - config/security.yaml"))
        res = self.sanity()
        (item,) = res.gaps
        self.assertEqual(item["kind"], "uninterpreted")
        self.assertEqual(item["files"], ["config/security.yaml"])
        self.assertEqual(item["reason"], "config_uninterpreted: security: no_console")
        self.assertTrue(any(w.startswith("sanity[config]: recon_bags.stack.symfony.firewalls")
                            for w in res.warnings))

    def test_config_uninterpreted_without_evidence_falls_back_to_source_roots(self):
        self.php("src/Any.php")
        self.context({}, bags=(
            "stack:\n  symfony:\n    trusted_config:\n      status: partial\n"
            '      reason: "config_uninterpreted: framework: console_failed"\n'
            "      data:\n        evidence_files: []\n      source_files: []"))
        (item,) = self.sanity().gaps
        self.assertEqual(item["files"], ["src/Any.php"])

    def test_pending_list_section_uses_its_source_files(self):
        self.php("src/Any.php", "src/Own.php")
        self.context({"serialization": (
            "status: pending_enrichment\nitems: []\nsource_files:\n  - src/Own.php")})
        (item,) = self.sanity().gaps
        self.assertEqual((item["kind"], item["section_path"], item["files"]),
                         ("uninterpreted", "serialization", ["src/Own.php"]))
        self.assertEqual(item["reason"], "pending_enrichment")

    def test_pending_list_section_without_source_files_uses_probe_then_source_roots(self):
        self.php("src/Repo/UserRepository.php", "src/Other.php")
        self.context({
            "data_access": "status: pending_enrichment\nitems: []",
            "serialization": "status: pending_enrichment\nitems: []",
        })
        res = self.sanity([self.probe("data_access", "src/**/*Repository.php", "Repos")])
        got = {g["section_path"]: g["files"] for g in res.gaps}
        self.assertEqual(got, {
            "data_access": ["src/Repo/UserRepository.php"],
            "serialization": ["src/Other.php", "src/Repo/UserRepository.php"],
        })

    def test_scalar_pending_section_is_not_a_gap(self):
        self.php("src/Any.php")
        self.context({"secrets": "status: pending_enrichment\ndata:\n  candidates: []\nsource_files:\n  - .env"})
        self.assertEqual(self.sanity().gaps, [])

    # --- coverage ---

    def _controllers_context(self, status: str, declared: int) -> None:
        items = "".join(f"\n  - kind: http_route\n    file: src/C{i:02d}Controller.php"
                        for i in range(declared))
        self.context({"attack_surface": f"status: {status}\nitems:{items}" if declared
                      else f"status: {status}\nitems: []"})

    def test_ok_section_threshold_is_five_percent(self):
        self.php(*(f"src/C{i:02d}Controller.php" for i in range(20)))
        probe = self.probe("attack_surface", "src/*Controller.php", "HTTP controllers")
        self._controllers_context("ok", 19)  # exactly 5 % missing
        res = self.sanity([probe])
        self.assertEqual((res.gaps, res.warnings), ([], []))
        self._controllers_context("ok", 18)  # 10 %
        res = self.sanity([probe])
        (item,) = res.gaps
        self.assertEqual((item["kind"], item["declared"], item["found"], item["missing_pct"]),
                         ("coverage", 18, 20, 10.0))
        self.assertEqual(item["files"], ["src/C18Controller.php", "src/C19Controller.php"])
        self.assertTrue(res.ok())

    def test_declared_counts_only_declared_files_among_the_filesystem_matches(self):
        self.php("src/A1Controller.php", "src/A2Controller.php", "src/A3Controller.php",
                 "src/A4Controller.php", "src/A5Controller.php", "lib/Other.php")
        items = "".join(f"\n  - kind: http_route\n    file: {f}" for f in (
            "src/A1Controller.php", "src/A2Controller.php", "src/A3Controller.php",
            "src/A4Controller.php", "lib/Other.php"))
        self.context({"attack_surface": f"status: partial\nitems:{items}"})
        probe = self.probe("attack_surface", "src/*Controller.php", "HTTP controllers")
        res = self.sanity([probe])
        (item,) = res.gaps
        self.assertEqual((item["declared"], item["found"], item["missing_pct"]), (4, 5, 20.0))
        self.assertIn("declared 4 of 5 filesystem matches (20% missing)", res.warnings[0])

    def test_partial_and_unknown_sections_report_any_missing(self):
        self.php(*(f"src/C{i:02d}Controller.php" for i in range(20)))
        probe = self.probe("attack_surface", "src/*Controller.php", "HTTP controllers")
        for status, declared in (("partial", 19), ("unknown", 0)):
            with self.subTest(status=status):
                self._controllers_context(status, declared)
                (item,) = self.sanity([probe]).gaps
                self.assertEqual((item["kind"], item["status"], len(item["files"])),
                                 ("coverage", status, 20 - declared))

    def test_none_status_and_coverage_false_probes_are_skipped(self):
        self.php("src/AController.php")
        self._controllers_context("none", 0)
        self.assertEqual(self.sanity([self.probe(
            "attack_surface", "src/*Controller.php", "HTTP controllers")]).gaps, [])
        self._controllers_context("ok", 0)
        self.assertEqual(self.sanity([self.probe(
            "attack_surface", "src/*Controller.php", "HTTP controllers", coverage=False)]).gaps, [])

    def test_user_exclude_removes_files_from_every_kind(self):
        self.php("src/Legacy/OldController.php", "src/Legacy/Sub/DeepController.php",
                 "src/Keep/NewController.php", "src/Gen/GeneratedX.php", "src/Keep/K.php")
        self.context({"attack_surface": 'status: ok\nitems: []',
                      "serialization": "status: pending_enrichment\nitems: []"},
                     extra_fm="\nexclude_paths_user:\n  - src/Legacy\n  - src/Gen*")
        res = self.sanity([self.probe("attack_surface", "src/**/*Controller.php", "HTTP controllers")])
        got = {g["kind"]: g["files"] for g in res.gaps}
        self.assertEqual(got["coverage"], ["src/Keep/NewController.php"])
        self.assertEqual(got["uninterpreted"], ["src/Keep/K.php", "src/Keep/NewController.php"])

    def test_items_are_sorted_by_kind_section_label(self):
        self.php("src/AController.php", "src/BCommand.php")
        self.context({
            "attack_surface": "status: ok\nitems: []",
            "serialization": "status: pending_enrichment\nitems: []",
        }, bags=(
            "stack:\n  symfony:\n    forms:\n      status: partial\n"
            '      reason: "extractor_failed: forms: x"\n      items: []'))
        res = self.sanity([
            self.probe("attack_surface", "src/*Controller.php", "Z probe"),
            self.probe("attack_surface", "src/*Command.php", "A probe"),
        ])
        self.assertEqual([(g["kind"], g["section_path"], g["label"]) for g in res.gaps], [
            ("coverage", "attack_surface", "A probe"),
            ("coverage", "attack_surface", "Z probe"),
            ("extractor_failed", "recon_bags.stack.symfony.forms", "forms"),
            ("uninterpreted", "serialization", "serialization"),
        ])

    def test_no_project_root_still_reports_the_sections_without_files(self):
        self.context({"attack_surface": 'status: partial\nreason: "extractor_failed: class: x"\nitems: []'})
        res = vc.sanity_check(self.review_root, project_root=None,
                              recipe_loader=lambda _n: _fake_recipe([]))
        self.assertTrue(res.ok())
        self.assertEqual([(g["kind"], g["files"]) for g in res.gaps], [("extractor_failed", [])])

    def test_bad_project_root_is_an_error(self):
        self.context({})
        res = vc.sanity_check(self.review_root, project_root=self.project / "nope",
                              recipe_loader=lambda _n: _fake_recipe([]))
        self.assertFalse(res.ok())

    # --- shape of the recipes' SOURCE_ROOTS ---

    def test_every_main_recipe_declares_source_roots(self):
        from recon.recipes import generic_php, laravel, symfony
        self.assertEqual(symfony.SOURCE_ROOTS, ("src", "app"))
        self.assertEqual(laravel.SOURCE_ROOTS, ("app",))
        self.assertEqual(generic_php.SOURCE_ROOTS, (".",))


# ---------------------------------------------------------------------------
# Routing sanity: declared files, entry items without a file, secrets shape.
# ---------------------------------------------------------------------------


class DeclaredFilesSanity(_GapFixture, unittest.TestCase):
    def files_warnings(self, res):
        return [w for w in res.warnings if w.startswith("sanity[files]:")]

    def test_missing_item_file_and_source_file_warn_without_a_gap(self):
        self.php("src/Keep.php")
        self.context({
            "serialization": "status: ok\nitems:\n  - kind: normalizer\n    file: src/Gone.php\n"
                             "  - kind: normalizer\n    file: src/Keep.php",
            "secrets": "status: ok\ndata:\n  hardcoded_secrets: []\nsource_files:\n  - .env.local",
        })
        res = self.sanity()
        self.assertTrue(res.ok(), res.errors)
        self.assertEqual(self.files_warnings(res), [
            "sanity[files]: 2 declared file(s) not on disk: .env.local (secrets), src/Gone.php (serialization)",
        ])
        self.assertEqual(res.gaps, [])

    def test_pending_source_files_are_checked_and_items_are_not(self):
        self.php("src/Keep.php")
        self.context({
            "auth_layer": "status: pending_enrichment\nenrichment_hint: x\nsource_files:\n  - config/gone.yaml",
            "serialization": "status: pending_enrichment\nitems:\n  - file: src/Gone.php",
            "data_access": "status: none\nitems:\n  - file: src/AlsoGone.php",
        })
        (line,) = self.files_warnings(self.sanity())
        self.assertIn("1 declared file(s) not on disk: config/gone.yaml (auth_layer)", line)

    def test_probe_section_is_not_reported_twice(self):
        self.php("src/AController.php")
        self.context({"attack_surface": (
            "status: ok\nitems:\n"
            "  - kind: http_route\n    file: src/AController.php\n"
            "  - kind: http_route\n    file: src/GoneController.php\n"
            "  - kind: cli_command\n    file: src/GoneCommand.php")})
        res = self.sanity([self.probe("attack_surface", "src/*Controller.php", "HTTP controllers",
                                      kind_filter="http_route")])
        self.assertIn("sanity[HTTP controllers]: 1 declared file(s) not on disk: src/GoneController.php",
                      res.warnings)
        # The kind outside the probe's filter is still checked, once.
        self.assertEqual(self.files_warnings(res), [
            "sanity[files]: 1 declared file(s) not on disk: src/GoneCommand.php (attack_surface)",
        ])

    def test_vendor_and_hidden_files_count_as_present(self):
        self.php("vendor/acme/health/src/HealthController.php", "src/.gen/Gen.php")
        self.context({"attack_surface": (
            "status: ok\nitems:\n"
            "  - kind: http_route\n    handler: \"Acme\\\\Health\\\\HealthController::check\"\n"
            "    file: vendor/acme/health/src/HealthController.php\n    package: acme/health\n"
            "  - kind: http_route\n    file: src/.gen/Gen.php")})
        res = self.sanity()
        self.assertEqual(self.files_warnings(res), [])
        self.assertEqual(res.gaps, [])

    def test_declared_directory_is_on_disk(self):
        self.php("resources/js/Pages/Home.vue", "src/Keep.php")
        self.context({"frontend_assets": (
            "status: ok\nitems:\n  - kind: inertia_pages\n    file: resources/js/Pages\n"
            "  - kind: inertia_pages\n    file: resources/js/Gone")})
        self.assertEqual(self.files_warnings(self.sanity()), [
            "sanity[files]: 1 declared file(s) not on disk: resources/js/Gone (frontend_assets)",
        ])

    def test_probe_declared_directory_is_on_disk(self):
        self.php("resources/js/Pages/Home.vue")
        self.context({"frontend_assets": (
            "status: ok\nitems:\n  - kind: inertia_pages\n    file: resources/js/Pages")})
        res = self.sanity([self.probe("frontend_assets", "resources/js/Pages", "Inertia pages",
                                      coverage=False)])
        self.assertFalse([w for w in res.warnings if "not on disk" in w], res.warnings)

    def test_escaping_and_absolute_paths_are_not_on_disk(self):
        self.php("src/Keep.php")
        (self.project.parent / "outside.php").write_text("<?php\n")
        self.context({"serialization": (
            "status: ok\nitems:\n  - file: ../outside.php\n"
            f"  - file: {self.project / 'src' / 'Keep.php'}")})
        (line,) = self.files_warnings(self.sanity())
        self.assertTrue(line.startswith("sanity[files]: 2 declared file(s) not on disk:"), line)

    def test_preview_is_capped_at_five(self):
        self.php("src/Keep.php")
        items = "".join(f"\n  - file: src/Gone{i}.php" for i in range(7))
        self.context({"serialization": f"status: ok\nitems:{items}"})
        (line,) = self.files_warnings(self.sanity())
        self.assertTrue(line.startswith("sanity[files]: 7 declared file(s) not on disk:"), line)
        self.assertTrue(line.endswith("(+2 more)"), line)


class EntryFilesSanity(_GapFixture, unittest.TestCase):
    def routes(self, *handlers: str, file: str = "") -> str:
        body = "".join(
            f"\n  - kind: http_route\n    surface_type: entry\n    identifier: r{i}\n"
            f"    handler: {json.dumps(h)}\n    file: \"{file}\""
            for i, h in enumerate(handlers))
        return f"status: ok\nitems:{body}"

    def entry_warnings(self, res):
        return [w for w in res.warnings if w.startswith("sanity[entry_files]:")]

    def test_unresolved_fqn_is_a_warning_and_a_gap_without_files(self):
        self.php("src/Keep.php")
        self.context({"attack_surface": self.routes(
            "Acme\\Health\\HealthController::check", "\\Acme\\Health\\HealthController::ping")})
        res = self.sanity()
        self.assertTrue(res.ok(), res.errors)
        self.assertEqual(self.entry_warnings(res), [
            "sanity[entry_files]: 2 entry item(s) without a source file (class not resolved): "
            "Acme\\Health\\HealthController",
        ])
        (gap,) = self.by_kind(res, "unresolved_entry")
        self.assertEqual(
            {k: gap[k] for k in ("section_path", "label", "files", "status")},
            {"section_path": "attack_surface", "label": "entry handlers", "files": [], "status": "ok"})
        self.assertIn("Acme\\Health\\HealthController", gap["reason"])

    def test_reason_previews_at_most_ten_handlers(self):
        self.php("src/Keep.php")
        self.context({"attack_surface": self.routes(*(f"Acme\\C{i:02d}Controller" for i in range(12)))})
        (gap,) = self.by_kind(self.sanity(), "unresolved_entry")
        self.assertTrue(gap["reason"].startswith("12 entry item(s)"), gap["reason"])
        self.assertIn("Acme\\C09Controller (+2 more)", gap["reason"])
        self.assertNotIn("C10", gap["reason"])

    def test_file_less_app_class_with_an_existing_conventional_file_is_routed(self):
        self.php("src/Controller/HomeController.php")
        self.context({"attack_surface": self.routes("App\\Controller\\HomeController::index")})
        res = self.sanity()
        self.assertEqual((self.entry_warnings(res), res.gaps), ([], []))

    def test_app_class_without_a_file_is_unresolved_and_a_user_excluded_one_is_not(self):
        self.php("src/Controller/Legacy/OldController.php")
        self.context({"attack_surface": self.routes(
            "App\\Controller\\Legacy\\OldController::run", "App\\Controller\\GoneController")},
            extra_fm="\nexclude_paths_user:\n  - src/Controller/Legacy")
        res = self.sanity()
        (gap,) = self.by_kind(res, "unresolved_entry")
        self.assertTrue(gap["reason"].startswith("1 entry item(s)"), gap["reason"])
        self.assertNotIn("Legacy", gap["reason"] + " ".join(res.warnings))

    def test_class_autoloaded_from_a_user_excluded_path_is_not_unresolved(self):
        self.php("vendor/acme/legacy/src/LegacyController.php", "src/Keep.php")
        (self.project / "composer.json").write_text(json.dumps(
            {"autoload": {"psr-4": {"App\\": "src/"}}}), encoding="utf-8")
        (self.project / "vendor/composer").mkdir(parents=True)
        (self.project / "vendor/composer/installed.json").write_text(json.dumps({"packages": [{
            "name": "acme/legacy", "install-path": "../acme/legacy",
            "autoload": {"psr-4": {"Acme\\Legacy\\": "src/"}}}]}), encoding="utf-8")
        handlers = ("Acme\\Legacy\\LegacyController::run", "Acme\\Other\\GoneController::run")
        for exclude, expected in (("vendor/acme/legacy", ["Acme\\Other\\GoneController"]),
                                  ("", ["Acme\\Legacy\\LegacyController", "Acme\\Other\\GoneController"])):
            with self.subTest(exclude=exclude):
                fm = f"\nexclude_paths_user:\n  - {exclude}" if exclude else ""
                self.context({"attack_surface": self.routes(*handlers)}, extra_fm=fm)
                (gap,) = self.by_kind(self.sanity(), "unresolved_entry")
                self.assertEqual(gap["reason"], f"{len(expected)} entry item(s) whose class was not "
                                                f"resolved to a source file: {', '.join(expected)}")

    def test_service_id_is_a_warning_only(self):
        self.php("src/Keep.php")
        self.context({"attack_surface": self.routes(
            "web_profiler.controller.profiler::panelAction", "web_profiler.controller.profiler::toolbarAction",
            "error_controller")})
        res = self.sanity()
        self.assertEqual(self.entry_warnings(res), [
            "sanity[entry_files]: 3 entry item(s) handled by service ids, no file resolved: "
            "error_controller, web_profiler.controller.profiler",
        ])
        self.assertEqual(res.gaps, [])

    def test_empty_handler_and_file_backed_items_are_ignored(self):
        self.php("src/Keep.php")
        body = self.routes("") + (
            "\n  - kind: http_route\n    handler: \"Acme\\\\X::y\"\n    file: vendor/acme/x/X.php"
            "\n  - kind: cli_command\n    identifier: app:sync")
        self.context({"attack_surface": body})
        res = self.sanity()
        self.assertEqual((self.entry_warnings(res), self.by_kind(res, "unresolved_entry")), ([], []))

    def test_callable_array_handler_is_normalized(self):
        self.php("src/Keep.php")
        self.context({"attack_surface": (
            "status: ok\nitems:\n  - kind: http_route\n"
            "    handler: [\"Acme\\\\Monitor\\\\HealthController\", check]\n    file: \"\"")})
        (gap,) = self.by_kind(self.sanity(), "unresolved_entry")
        self.assertIn("Acme\\Monitor\\HealthController", gap["reason"])

    def test_sections_without_collected_items_are_skipped(self):
        self.php("src/Keep.php")
        self.context({"attack_surface": self.routes("Acme\\X").replace("status: ok", "status: none")})
        self.assertEqual(self.entry_warnings(self.sanity()), [])

    def test_authenticators_bag_is_checked(self):
        self.php("src/Security/ApiAuthenticator.php")
        self.context({}, bags=(
            "stack:\n  symfony:\n    authenticators:\n      status: ok\n      items:\n"
            "        - class: \"Acme\\\\Auth\\\\TokenAuthenticator\"\n          file: \"\"\n"
            "          origin: security_config\n"
            "        - class: \"App\\\\Security\\\\ApiAuthenticator\"\n          file: \"\"\n"
            "          origin: security_config\n"
            "        - class: app.custom_authenticator\n          file: \"\"\n"
            "          origin: security_config"))
        res = self.sanity()
        (gap,) = self.by_kind(res, "unresolved_entry")
        self.assertEqual(gap["section_path"], "recon_bags.stack.symfony.authenticators")
        self.assertIn("1 entry item(s)", gap["reason"])
        self.assertIn("Acme\\Auth\\TokenAuthenticator", gap["reason"])
        self.assertIn("sanity[entry_files]: 1 entry item(s) handled by service ids, no file resolved: "
                      "app.custom_authenticator", res.warnings)

    def test_one_gap_per_section_one_warning_overall(self):
        self.php("src/Keep.php")
        self.context({"attack_surface": self.routes("Acme\\A")}, bags=(
            "stack:\n  symfony:\n    authenticators:\n      status: partial\n      reason: x\n"
            "      items:\n        - class: \"Acme\\\\B\"\n          file: \"\""))
        res = self.sanity()
        self.assertEqual([g["section_path"] for g in self.by_kind(res, "unresolved_entry")],
                         ["attack_surface", "recon_bags.stack.symfony.authenticators"])
        self.assertEqual(self.entry_warnings(res), [
            "sanity[entry_files]: 2 entry item(s) without a source file (class not resolved): Acme\\A, Acme\\B",
        ])

    def test_gaps_file_with_the_new_kind_is_deterministic(self):
        self.php("src/Keep.php")
        self.context({"attack_surface": self.routes("Acme\\B", "Acme\\A")})
        out_a = self.project.parent / "a.json"
        out_b = self.project.parent / "b.json"
        vc.write_gaps(out_a, self.sanity().gaps)
        vc.write_gaps(out_b, self.sanity().gaps)
        self.assertEqual(out_a.read_bytes(), out_b.read_bytes())
        (item,) = json.loads(out_a.read_text())["items"]
        self.assertEqual((item["kind"], item["files"]), ("unresolved_entry", []))


class LegacyAppFqnPath(unittest.TestCase):
    def test_conventional_paths(self):
        cases = [
            ("App\\Controller\\HomeController", "symfony", "src/Controller/HomeController.php"),
            ("App\\Http\\Controllers\\HomeController", "laravel", "app/Http/Controllers/HomeController.php"),
            ("\\App\\Controller\\HomeController", "symfony", "src/Controller/HomeController.php"),
            ("App\\Controller\\HomeController::index", "symfony", "src/Controller/HomeController.php"),
            ("App\\Controller\\HomeController", "unknown", None),
            ("App\\Controller\\HomeController", "none", None),
            ("Acme\\Controller\\HomeController", "symfony", None),
            ("App", "symfony", None),
            ("App\\\\X", "symfony", None),
            ("web_profiler.controller.profiler::panelAction", "symfony", None),
            ("", "symfony", None),
        ]
        for fqn, stack, want in cases:
            with self.subTest(fqn=fqn, stack=stack):
                self.assertEqual(vc.legacy_app_fqn_path(fqn, stack), want)


class SecretsShapeWarnings(_GapFixture, unittest.TestCase):
    def validate(self, overrides):
        self.context(overrides)
        res = vc.validate_context_file(self.review_root / "CONTEXT.md")
        self.assertTrue(res.ok(), res.errors)
        return res.warnings

    def test_scalar_section_with_items_warns(self):
        warnings = self.validate({
            "secrets": "status: ok\ndata:\n  hardcoded_secrets: []\nsource_files:\n  - .env\n"
                       "items:\n  - file: .env\n    line: 3",
            "auth_layer": "status: ok\ndata:\n  firewalls: []\nsource_files: []\nitems: []",
        })
        self.assertIn("Section 'secrets': scalar section carries 'items' — "
                      "move them into data.hardcoded_secrets", warnings)
        self.assertIn("Section 'auth_layer': scalar section carries 'items' — move them into data",
                      warnings)

    def test_snippet_in_classified_secrets_warns_once_per_section(self):
        line = ("Section 'secrets': hardcoded secret entry carries 'snippet' — "
                "remove it (values must not be copied)")
        for body in (
            "status: ok\ndata:\n  hardcoded_secrets:\n    - file: .env\n      line: 3\n"
            "      snippet: \"APP_SECRET=synthetic\"\n    - file: .env\n      line: 4\n"
            "      snippet: \"X=y\"\nsource_files:\n  - .env",
            "status: ok\ndata:\n  dotenv_committed: true\nsource_files:\n  - .env\n"
            "items:\n  - file: .env\n    snippet: \"APP_SECRET=synthetic\"",
        ):
            with self.subTest(body=body):
                self.assertEqual(self.validate({"secrets": body}).count(line), 1)

    def test_snippet_in_candidates_warns(self):
        line = ("Section 'secrets': hardcoded secret entry carries 'snippet' — "
                "remove it (values must not be copied)")
        warnings = self.validate({"secrets": (
            "status: pending_enrichment\nenrichment_hint: classify\ndata:\n  candidates:\n"
            "    - file: .env\n      line: 3\n      snippet: \"APP_SECRET=synthetic\"\nsource_files:\n  - .env")})
        self.assertEqual(warnings.count(line), 1)

    def test_candidates_without_snippet_do_not_warn(self):
        warnings = self.validate({"secrets": (
            "status: pending_enrichment\nenrichment_hint: classify\ndata:\n  candidates:\n"
            "    - file: config/app.php\n      line: 3\n      key: password\n"
            "      regex_match: key_value_pair\nsource_files:\n  - .env")})
        self.assertEqual(warnings, [])

    def test_new_contract_secrets_do_not_warn(self):
        warnings = self.validate({"secrets": (
            "status: ok\ndata:\n  hardcoded_secrets:\n    - file: .env\n      line: 3\n"
            "      key: APP_SECRET\n      is_real_secret: true\n      severity: critical\nsource_files:\n  - .env")})
        self.assertEqual(warnings, [])


class EditFixableWarningMarkers(_GapFixture, unittest.TestCase):
    """The recon prompt keys its fix step on these markers: every marker must
    match a warning the validator really emits, through the CLI the agent runs."""

    def test_every_marker_matches_an_emitted_warning(self):
        self.php("src/Keep.php")
        (self.project / "composer.json").write_text("{}")
        self.context({
            "secrets": "status: ok\ndata:\n  hardcoded_secrets:\n    - file: .env\n      line: 1\n"
                       "      snippet: \"K=v\"\nsource_files:\n  - .env\nitems: []",
        })
        proc = subprocess.run(
            [sys.executable, str(VALIDATE), "--review-root", str(self.review_root),
             "--sanity", "--project-root", str(self.project)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        warnings = [ln[len("WARNING: "):] for ln in proc.stderr.splitlines() if ln.startswith("WARNING: ")]
        for marker in vc.EDIT_FIXABLE_WARNING_MARKERS:
            with self.subTest(marker=marker):
                self.assertTrue(any(marker in w for w in warnings), warnings)
        fixable = [w for w in warnings if w.startswith(("sanity[files]:", "Section 'secrets':"))]
        self.assertEqual(len(fixable), 3, warnings)
        for w in fixable:
            self.assertTrue(any(m in w for m in vc.EDIT_FIXABLE_WARNING_MARKERS), w)


class GapsFileCli(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.review_root = self.tmp / "review"

    def run_cli(self, *args: str):
        return subprocess.run(
            [sys.executable, str(VALIDATE), "--review-root", str(self.review_root), *args],
            capture_output=True, text=True, timeout=60,
        )

    def recon(self):
        subprocess.run(
            [sys.executable, str(RECON), str(FIX_MIN), "--recipe", "symfony",
             "--review-root", str(self.review_root), "--no-console"],
            check=True, capture_output=True, timeout=60,
        )

    def test_empty_gaps_file_is_written(self):
        self.recon()
        out = self.tmp / "out" / "recon_gaps.json"
        proc = self.run_cli("--sanity", "--project-root", str(FIX_MIN), "--gaps-out", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(out.read_text())
        self.assertEqual(doc["schema_version"], 1)
        self.assertIsInstance(doc["items"], list)

    def test_large_gap_exits_zero_and_lands_in_the_file(self):
        project = self.tmp / "project"
        for i in range(10):
            (project / "src").mkdir(parents=True, exist_ok=True)
            (project / "src" / f"C{i}Controller.php").write_text("<?php\nclass X {}\n")
        (project / "composer.json").write_text("{}")
        body = ""
        for sid in vc.CORE_SECTIONS_V2:
            y = ("status: ok\nitems:\n  - kind: http_route\n    file: src/C0Controller.php"
                 if sid == "attack_surface" else 'status: unknown\nreason: "stub"')
            body += f"## {sid}\n<!-- section_id: {sid} -->\n\n```yaml\n{y}\n```\n\n"
        write_context(self.review_root, VALID_FRONTMATTER_V2, body)
        out = self.tmp / "gaps.json"
        proc = self.run_cli("--sanity", "--project-root", str(project), "--gaps-out", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("90% missing", proc.stderr)
        items = json.loads(out.read_text())["items"]
        (item,) = [i for i in items if i["label"] == "HTTP controllers"]
        self.assertEqual((item["kind"], item["declared"], item["found"], item["missing_pct"]),
                         ("coverage", 1, 10, 90.0))
        self.assertEqual(len(item["files"]), 9)

    def test_output_is_deterministic(self):
        self.recon()
        a, b = self.tmp / "a.json", self.tmp / "b.json"
        for out in (a, b):
            self.run_cli("--sanity", "--project-root", str(FIX_MIN), "--gaps-out", str(out))
        self.assertEqual(a.read_bytes(), b.read_bytes())

    def test_broken_frontmatter_exits_1_and_still_writes_an_empty_file(self):
        write_context(self.review_root, "schema_version: 1", "")
        out = self.tmp / "gaps.json"
        proc = self.run_cli("--sanity", "--gaps-out", str(out))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(out.read_text()), {"schema_version": 1, "items": []})

    def test_stale_gaps_file_is_overwritten(self):
        self.recon()
        out = self.tmp / "gaps.json"
        out.write_text('{"schema_version": 1, "items": [{"stale": true}]}')
        self.run_cli("--sanity", "--project-root", str(FIX_MIN), "--gaps-out", str(out))
        self.assertNotIn("stale", out.read_text())

    def test_gaps_out_requires_sanity(self):
        self.recon()
        proc = self.run_cli("--gaps-out", str(self.tmp / "g.json"))
        self.assertEqual(proc.returncode, 2)

    def test_exclude_paths_user_must_be_a_list_of_strings(self):
        with tempfile.TemporaryDirectory() as td:
            fm = VALID_FRONTMATTER_V2 + "\nexclude_paths_user: legacy"
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(any("exclude_paths_user" in e for e in res.errors), res.errors)


# ---------------------------------------------------------------------------
# Edit-friendly parsing — extra blank lines tolerated.
# ---------------------------------------------------------------------------


class EditFriendly(unittest.TestCase):
    def test_extra_blank_lines_between_sections(self):
        # Generate normal body and pad blanks between every section.
        body = all_core_sections_pending()
        padded = body.replace("\n\n## ", "\n\n\n\n## ")
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, padded)
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")


class SchemaRevisionTests(unittest.TestCase):
    """3.4.0 minor versioning via `schema_revision` (optional, int 1..99)."""

    def test_schema_revision_optional_assumes_1(self):
        """schema_revision absent → frontmatter still valid (3.3.0 contract)."""
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_schema_revision_int_valid(self):
        fm = VALID_FRONTMATTER_V2 + "\nschema_revision: 2"
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_schema_revision_invalid_type(self):
        fm = VALID_FRONTMATTER_V2 + '\nschema_revision: "two"'
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("schema_revision must be int" in e for e in res.errors))

    def test_schema_revision_out_of_range_errors(self):
        fm = VALID_FRONTMATTER_V2 + "\nschema_revision: 0"
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("out of range" in e for e in res.errors))

    def test_schema_revision_bool_rejected(self):
        """bool is a Python int subclass — explicit rejection."""
        fm = VALID_FRONTMATTER_V2 + "\nschema_revision: true"
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())


class CapabilityFlagsTests(unittest.TestCase):
    """Optional `capabilities` dict in frontmatter — keys free, values enum."""

    def test_capabilities_optional_valid_enum(self):
        fm = VALID_FRONTMATTER_V2 + textwrap.dedent("""
            capabilities:
              routes_authz_matrix: emitted
              sensitive_columns: not_supported_by_recipe
              runtime: not_applicable
        """).rstrip()
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_capabilities_invalid_enum(self):
        fm = VALID_FRONTMATTER_V2 + textwrap.dedent("""
            capabilities:
              routes_authz_matrix: yes
        """).rstrip()
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("capabilities.routes_authz_matrix" in e for e in res.errors))

    def test_capabilities_must_be_mapping(self):
        fm = VALID_FRONTMATTER_V2 + '\ncapabilities: "emitted"'
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("capabilities must be a mapping" in e for e in res.errors))


class ClosedSchemaUnknownKeysTests(unittest.TestCase):
    """Closed-schema invariant: unknown recon_bags bag keys → error.

    Wave 2.5 removed the 3.4.0 transitional allowlist (FUTURE_FRAMEWORK_KEYS_3_4)
    after symfony + laravel recipes declared `routes_authz_matrix`,
    `sensitive_columns`, `runtime`. The closed-schema rule is now uniformly
    applied; only outright typos (`voterz`) still hard-error.
    """

    def test_unknown_non_future_key_still_errors(self):
        body = all_core_sections_pending()
        body += (
            "## Recon Bags\n<!-- section_id: recon_bags -->\n\n"
            "```yaml\nstack:\n  symfony:\n    voterz:\n      status: ok\n      items: []\n```\n\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, body)
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(
                any("voterz is not declared in recipe schema" in e for e in res.errors),
                msg=f"errors: {res.errors}",
            )


_ENV_BLOCK = """
environment:
  containerized: true
  container_signals:
    - docker-compose.yml
  host_php_present: true
  host_php_version: "8.4.1"
  console_mode: disabled
  console_gap: true
  console_gap_reason: "env_runner_unknown: containerized project"
"""


class EnvironmentBlockV2(unittest.TestCase):
    """The optional `environment` frontmatter block (4.x)."""

    def test_absent_block_is_valid(self):
        # Backward compat: pre-4.x CONTEXT.md (VALID_FRONTMATTER_V2 has no
        # environment block) must still validate.
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_valid_block_passes(self):
        fm = VALID_FRONTMATTER_V2 + _ENV_BLOCK
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_host_mode_with_null_optionals_valid(self):
        block = (
            "\nenvironment:\n"
            "  containerized: false\n"
            "  host_php_present: true\n"
            "  host_php_version: null\n"
            "  console_mode: host\n"
            "  console_gap: false\n"
            "  console_gap_reason: null\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), VALID_FRONTMATTER_V2 + block, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertTrue(res.ok(), msg=f"errors: {res.errors}")

    def test_bad_console_mode_rejected(self):
        fm = VALID_FRONTMATTER_V2 + _ENV_BLOCK.replace("console_mode: disabled", "console_mode: bogus")
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("console_mode" in e for e in res.errors), msg=res.errors)

    def test_non_bool_console_gap_rejected(self):
        fm = VALID_FRONTMATTER_V2 + _ENV_BLOCK.replace("console_gap: true", 'console_gap: "yes"')
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("console_gap" in e for e in res.errors), msg=res.errors)

    def test_container_signals_must_be_list_of_strings(self):
        fm = VALID_FRONTMATTER_V2 + _ENV_BLOCK.replace(
            "  container_signals:\n    - docker-compose.yml\n",
            "  container_signals: docker-compose.yml\n",
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_context(Path(td), fm, all_core_sections_pending())
            res = vc.validate_context_file(p)
            self.assertFalse(res.ok())
            self.assertTrue(any("container_signals" in e for e in res.errors), msg=res.errors)


if __name__ == "__main__":
    unittest.main()
