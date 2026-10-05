"""Tests for plan_waves.py (schema v2)."""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Optional
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import plan_waves as pw  # noqa: E402


PLUGIN_ROOT = Path(pw.__file__).resolve().parent.parent  # vr/code-review/


def _main_quiet(argv: list[str]) -> int:
    """Run `plan_waves.main` with stdout suppressed.

    `main` always prints the generated plan as JSON to stdout (plan_waves.py
    end of `main`). Swallowing it keeps the unittest run output clean — these
    CLI tests assert on the return code / `--save-plan` file, not on stdout.
    """
    with contextlib.redirect_stdout(io.StringIO()):
        return pw.main(argv)


# ---------------------------------------------------------------------------
# Fixture builders.
# ---------------------------------------------------------------------------


BASE_FRONTMATTER_TEMPLATE = """---
schema_version: 2
generated_at: "2026-04-13T12:00:00Z"
git_rev: "abc"
project_fingerprint: "pf"
code_fingerprint: "cf"
scope: project
stack:
  language: php
  framework: {framework}
  framework_version: null
  detected_via: test
recipe_used: {recipe}
tool_versions:
  mcp_phpstorm: available
sources_used:
  - test
missing_sections: []
recon_confidence:
  level: high
  ceiling: high
---
"""


def _section(sid: str, yaml_body: str) -> str:
    return f"## {sid}\n<!-- section_id: {sid} -->\n```yaml\n{yaml_body}\n```\n\n"


# Default (empty-ok) bodies for every required core section.
_DEFAULT_SECTION_BODIES: dict[str, str] = {
    # list-shape
    "attack_surface":   "status: ok\nitems: []",
    "data_access":      "status: ok\nitems: []",
    "authz_usage":      "status: ok\nitems: []",
    "output_renderers": "status: ok\nitems: []",
    "serialization":    "status: ok\nitems: []",
    "file_operations":  "status: ok\nitems: []",
    "http_clients":     "status: ok\nitems: []",
    "fintech_markers":  "status: ok\nitems: []",
    "frontend_assets":  "status: ok\nitems: []",
    # scalar (need source_files)
    "auth_layer":       "status: ok\ndata:\n  kind: session\nsource_files:\n  - config/security.yaml",
    "secrets":          "status: ok\ndata:\n  hardcoded_count: 0\nsource_files:\n  - .env",
}


def _all_sections(**overrides: str) -> str:
    parts: list[str] = []
    for sid, default in _DEFAULT_SECTION_BODIES.items():
        body = overrides.get(sid, default)
        parts.append(_section(sid, body))
    if "recon_bags" in overrides:
        parts.append(_section("recon_bags", overrides["recon_bags"]))
    return "".join(parts)


def _build_context(
    *,
    framework: str = "symfony",
    recipe: str = "symfony",
    exclude_paths_user: tuple[str, ...] = (),
    **section_overrides: str,
) -> Path:
    fm = BASE_FRONTMATTER_TEMPLATE.format(framework=framework, recipe=recipe)
    if exclude_paths_user:
        listed = "".join(f"  - {x}\n" for x in exclude_paths_user)
        fm = fm.replace("recon_confidence:", f"exclude_paths_user:\n{listed}recon_confidence:")
    body = _all_sections(**section_overrides)
    f = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
    f.write(fm + body)
    f.close()
    return Path(f.name)


def _build_generic_php(**overrides: str) -> Path:
    return _build_context(framework="none", recipe="generic_php", **overrides)


def _ctx(
    stack: str,
    *,
    addons: tuple[str, ...] = (),
    integrations: tuple[str, ...] = (),
) -> "pw.ResolutionContext":
    """Compact helper for ResolutionContext in resolve_checklists tests."""
    return pw.ResolutionContext(
        stack=stack,
        addons=addons,
        integrations=integrations,
    )


# ---------------------------------------------------------------------------
# Frontmatter / stack tests.
# ---------------------------------------------------------------------------


class StackFromFrontmatterTests(unittest.TestCase):
    def test_symfony_stack(self):
        p = _build_context(framework="symfony")
        try:
            ctx = pw.parse_context(p)
            self.assertEqual(ctx.stack, "symfony")
        finally:
            p.unlink()

    def test_generic_php_stack_none(self):
        p = _build_generic_php()
        try:
            ctx = pw.parse_context(p)
            self.assertEqual(ctx.stack, "none")
        finally:
            p.unlink()

    def test_unknown_when_missing(self):
        # Frontmatter without `stack` block.
        fm = (
            "---\n"
            "schema_version: 2\n"
            'generated_at: "2026-04-13T12:00:00Z"\n'
            'git_rev: "abc"\n'
            'project_fingerprint: "pf"\n'
            'code_fingerprint: "cf"\n'
            "scope: project\n"
            "tool_versions:\n  mcp_phpstorm: available\n"
            "sources_used: [test]\n"
            "missing_sections: []\n"
            'recon_confidence: high\n'
            "---\n"
        )
        body = _all_sections()
        f = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
        f.write(fm + body)
        f.close()
        p = Path(f.name)
        try:
            ctx = pw.parse_context(p)
            self.assertEqual(ctx.stack, "unknown")
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# ParsedContext.resolution_context (frontmatter → ResolutionContext).
# ---------------------------------------------------------------------------


def _build_context_with_stack_block(stack_yaml: str) -> Path:
    """Write a temp CONTEXT.md whose frontmatter `stack:` is custom `stack_yaml`.

    `stack_yaml` is the body inside the `stack:` mapping (already indented), or
    the literal `null` to mean "no stack block".
    """
    if stack_yaml == "__NO_STACK__":
        fm = (
            "---\n"
            "schema_version: 2\n"
            'generated_at: "2026-04-13T12:00:00Z"\n'
            'git_rev: "abc"\n'
            'project_fingerprint: "pf"\n'
            'code_fingerprint: "cf"\n'
            "scope: project\n"
            "recipe_used: generic_php\n"
            "tool_versions:\n  mcp_phpstorm: available\n"
            "sources_used:\n  - test\n"
            "missing_sections: []\n"
            "recon_confidence:\n  level: high\n  ceiling: high\n"
            "---\n"
        )
    else:
        fm = (
            "---\n"
            "schema_version: 2\n"
            'generated_at: "2026-04-13T12:00:00Z"\n'
            'git_rev: "abc"\n'
            'project_fingerprint: "pf"\n'
            'code_fingerprint: "cf"\n'
            "scope: project\n"
            "stack:\n"
            f"{stack_yaml}"
            "recipe_used: symfony\n"
            "tool_versions:\n  mcp_phpstorm: available\n"
            "sources_used:\n  - test\n"
            "missing_sections: []\n"
            "recon_confidence:\n  level: high\n  ceiling: high\n"
            "---\n"
        )
    body = _all_sections()
    f = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
    f.write(fm + body)
    f.close()
    return Path(f.name)


class ResolutionContextFromParsedTests(unittest.TestCase):
    def test_full_context_extraction(self):
        stack_yaml = (
            "  language: php\n"
            "  framework: symfony\n"
            "  framework_version: null\n"
            "  detected_via: test\n"
            "  addons:\n"
            "    - api-platform\n"
            "    - easyadmin\n"
            "  integrations:\n"
            "    - auth0\n"
            "    - stripe\n"
        )
        p = _build_context_with_stack_block(stack_yaml)
        try:
            ctx = pw.parse_context(p)
            rc = ctx.resolution_context
            self.assertEqual(
                rc,
                pw.ResolutionContext(
                    stack="symfony",
                    addons=("api-platform", "easyadmin"),
                    integrations=("auth0", "stripe"),
                ),
            )
        finally:
            p.unlink()

    def test_missing_addons_defaults_to_empty(self):
        stack_yaml = (
            "  language: php\n"
            "  framework: symfony\n"
            "  framework_version: null\n"
            "  detected_via: test\n"
        )
        p = _build_context_with_stack_block(stack_yaml)
        try:
            ctx = pw.parse_context(p)
            rc = ctx.resolution_context
            self.assertEqual(rc.addons, ())
            self.assertEqual(rc.integrations, ())
            self.assertEqual(rc.stack, "symfony")
        finally:
            p.unlink()

    def test_addons_sorted_and_deduped(self):
        stack_yaml = (
            "  language: php\n"
            "  framework: symfony\n"
            "  framework_version: null\n"
            "  detected_via: test\n"
            "  addons:\n"
            "    - easyadmin\n"
            "    - api-platform\n"
            "    - easyadmin\n"
        )
        p = _build_context_with_stack_block(stack_yaml)
        try:
            ctx = pw.parse_context(p)
            rc = ctx.resolution_context
            self.assertEqual(rc.addons, ("api-platform", "easyadmin"))
        finally:
            p.unlink()

    def test_non_string_items_dropped(self):
        # YAML allows mixed-type lists. ResolutionContext drops non-strings.
        stack_yaml = (
            "  language: php\n"
            "  framework: symfony\n"
            "  framework_version: null\n"
            "  detected_via: test\n"
            "  addons:\n"
            "    - valid\n"
            "    - 5\n"
            "    - null\n"
        )
        p = _build_context_with_stack_block(stack_yaml)
        try:
            ctx = pw.parse_context(p)
            rc = ctx.resolution_context
            self.assertEqual(rc.addons, ("valid",))
        finally:
            p.unlink()

    def test_missing_stack_block(self):
        p = _build_context_with_stack_block("__NO_STACK__")
        try:
            ctx = pw.parse_context(p)
            rc = ctx.resolution_context
            self.assertEqual(
                rc,
                pw.ResolutionContext(
                    stack="unknown",
                    addons=(),
                    integrations=(),
                ),
            )
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# Dot-notation resolution.
# ---------------------------------------------------------------------------


class DotNotationTests(unittest.TestCase):
    def test_top_level_section(self):
        p = _build_context(
            attack_surface=textwrap.dedent("""\
                status: ok
                items:
                  - kind: http_route
                    file: src/Controller/A.php
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            payload = ctx.payload_at("attack_surface")
            self.assertIsNotNone(payload)
            self.assertEqual(payload["status"], "ok")
            self.assertEqual(len(payload["items"]), 1)
        finally:
            p.unlink()

    def test_recon_bags_dot_path(self):
        fs = textwrap.dedent("""\
            stack:
              symfony:
                voters:
                  status: ok
                  items:
                    - class: App\\Security\\UserVoter
                      file: src/Security/UserVoter.php
                      line: 12
        """).strip()
        p = _build_context(recon_bags=fs)
        try:
            ctx = pw.parse_context(p)
            payload = ctx.payload_at("recon_bags.stack.symfony.voters")
            self.assertIsNotNone(payload)
            self.assertEqual(payload["status"], "ok")
            items = ctx.section_items("recon_bags.stack.symfony.voters")
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["file"], "src/Security/UserVoter.php")
        finally:
            p.unlink()

    def test_dot_path_missing_returns_none(self):
        p = _build_context()  # no recon_bags
        try:
            ctx = pw.parse_context(p)
            self.assertIsNone(ctx.payload_at("recon_bags.stack.symfony.voters"))
            self.assertEqual(ctx.section_items("recon_bags.stack.symfony.voters"), [])
            self.assertEqual(ctx.section_status("recon_bags.stack.symfony.voters"), "missing")
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# Wave triggers.
# ---------------------------------------------------------------------------


def _attack_surface(*kinds_and_files: tuple[str, str]) -> str:
    items_yaml = "\n".join(
        f"  - kind: {k}\n    file: {f}\n    identifier: {f}"
        for k, f in kinds_and_files
    )
    return f"status: ok\nitems:\n{items_yaml}"


class WaveTriggerTests(unittest.TestCase):
    def test_symfony_full_triggers_all_waves(self):
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(
                ("http_route", "src/Controller/A.php"),
                ("message_handler", "src/Handler/M.php"),
                ("event_listener", "src/Listener/L.php"),
                ("cli_command", "src/Command/C.php"),
            ),
            output_renderers=textwrap.dedent("""\
                status: ok
                items:
                  - kind: template
                    file: templates/home.html.twig
            """).strip(),
            file_operations=textwrap.dedent("""\
                status: ok
                items:
                  - kind: file_op
                    file: src/Controller/UploadController.php
            """).strip(),
            fintech_markers=textwrap.dedent("""\
                status: ok
                items:
                  - kind: fintech
                    file: composer.json
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            self.assertEqual(ctx.stack, "symfony")
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            waves = {s["wave_id"] for s in plan}
            for wid in ("W1", "W2", "W3", "W4", "W5", "W6"):
                self.assertIn(wid, waves, f"{wid} should trigger on full Symfony fixture")
            self.assertNotIn("WINF", waves)
        finally:
            p.unlink()

    def test_w1_triggers_for_generic_php(self):
        """W1 trigger is `always` — symfony_only flag removed."""
        p = _build_generic_php(
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            waves = {s["wave_id"] for s in plan}
            self.assertIn("W1", waves)
            self.assertIn("W2", waves)
            self.assertIn("W4", waves)
        finally:
            p.unlink()

    def test_w3_skipped_when_no_output_no_frontend(self):
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
            output_renderers="status: ok\nitems: []",
            frontend_assets="status: ok\nitems: []",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            self.assertNotIn("W3", {s["wave_id"] for s in plan})
        finally:
            p.unlink()

    def test_w3_triggered_by_frontend_only(self):
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
            output_renderers="status: ok\nitems: []",
            frontend_assets=textwrap.dedent("""\
                status: ok
                items:
                  - kind: importmap
                    file: importmap.php
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            self.assertIn("W3", {s["wave_id"] for s in plan})
        finally:
            p.unlink()

    def test_w5_skipped_when_no_fileops_no_httpclient(self):
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
            file_operations="status: ok\nitems: []",
            http_clients="status: ok\nitems: []",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            self.assertNotIn("W5", {s["wave_id"] for s in plan})
        finally:
            p.unlink()

    def test_w6_skipped_when_no_fintech(self):
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
            fintech_markers="status: ok\nitems: []",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            self.assertNotIn("W6", {s["wave_id"] for s in plan})
        finally:
            p.unlink()

    def test_business_logic_checklist_present_in_w2_without_fintech(self):
        """business-logic.md must reach the plan on a non-fintech project.

        Regression guard for the W6-as-carrier mistake: W6 (`trigger=
        "has_fintech"`) is not planned at all when `fintech_markers` is
        empty, so a theme carried only by W6 would never run on the
        majority of targets. business-logic.md is carried by W2
        (`trigger="always"`) instead. Verified empirically to fail red when
        "business-logic" is moved from W2's `themes` tuple onto W6's: the
        `assertIn("core/business-logic.md", checklist_suffixes)` below then
        raises AssertionError because W2's checklist chain no longer
        contains it (and W6 itself is skipped on this fixture, per
        `assertNotIn("W6", wave_ids)` above).
        """
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
            fintech_markers="status: ok\nitems: []",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            wave_ids = {s["wave_id"] for s in plan}
            self.assertIn("W2", wave_ids)
            self.assertNotIn("W6", wave_ids, "fintech-only wave must not plan on a non-fintech project")
            w2 = [s for s in plan if s["wave_id"] == "W2"]
            self.assertTrue(w2)
            checklist_suffixes = {
                c.split("checklists/", 1)[-1] for s in w2 for c in s["checklists"]
            }
            self.assertIn(
                "core/business-logic.md",
                checklist_suffixes,
                "business-logic.md must ride W2 (always-on), not W6 (fintech-gated)",
            )
        finally:
            p.unlink()

    def test_exploratory_added_with_flag(self):
        p = _build_context()
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, exploratory=True)
            self.assertIn("WINF", {s["wave_id"] for s in plan})
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# Kind filter.
# ---------------------------------------------------------------------------


class RelevantKindFilterTests(unittest.TestCase):
    def test_attack_surface_filtered_by_relevant_kinds_for_w3(self):
        """W3 keeps http_route / http_route_admin entries; cli_command is dropped."""
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(
                ("http_route", "src/Controller/Web.php"),
                ("cli_command", "src/Command/Cron.php"),
            ),
            output_renderers=textwrap.dedent("""\
                status: ok
                items:
                  - kind: template
                    file: templates/home.html.twig
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w3 = [s for s in plan if s["wave_id"] == "W3"]
            self.assertTrue(w3)
            target = set()
            for s in w3:
                target |= set(s["target_files"])
            # http_route entry kept, cli_command entry filtered out, template kept (no kind filter on output_renderers).
            self.assertIn("src/Controller/Web.php", target)
            self.assertIn("templates/home.html.twig", target)
            self.assertNotIn("src/Command/Cron.php", target)
        finally:
            p.unlink()

    def test_kind_filter_does_not_affect_data_access_repository(self):
        """W2 relevant_kinds doesn't include 'repository', but data_access items
        should still be loaded — kind filter applies to attack_surface only."""
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
            data_access=textwrap.dedent("""\
                status: ok
                items:
                  - kind: repository
                    class: App\\Repository\\UserRepository
                    file: src/Repository/UserRepository.php
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w2 = [s for s in plan if s["wave_id"] == "W2"]
            self.assertTrue(w2)
            target = set()
            for s in w2:
                target |= set(s["target_files"])
            self.assertIn("src/Repository/UserRepository.php", target)
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# Model selection.
# ---------------------------------------------------------------------------


class ModelSelectionTests(unittest.TestCase):
    def _full_ctx(self) -> Path:
        return _build_context(
            framework="symfony",
            attack_surface=_attack_surface(
                ("http_route", "src/Controller/A.php"),
                ("message_handler", "src/Handler/M.php"),
                ("event_listener", "src/Listener/L.php"),
                ("cli_command", "src/Command/C.php"),
            ),
            output_renderers=textwrap.dedent("""\
                status: ok
                items:
                  - kind: template
                    file: templates/home.html.twig
            """).strip(),
            file_operations=textwrap.dedent("""\
                status: ok
                items:
                  - kind: file_op
                    file: src/Service/Foo.php
            """).strip(),
            fintech_markers=textwrap.dedent("""\
                status: ok
                items:
                  - kind: fintech
                    file: composer.json
            """).strip(),
        )

    def test_default_balanced(self):
        p = self._full_ctx()
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            by_wave = {s["wave_id"]: s["model"] for s in plan}
            self.assertEqual(by_wave.get("W1"), "opus")
            self.assertEqual(by_wave.get("W2"), "opus")
            self.assertEqual(by_wave.get("W3"), "sonnet")
            self.assertEqual(by_wave.get("W4"), "sonnet")
            self.assertEqual(by_wave.get("W5"), "sonnet")
            self.assertEqual(by_wave.get("W6"), "opus")
        finally:
            p.unlink()

    def test_all_opus_legacy(self):
        p = self._full_ctx()
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, all_opus=True, exploratory=True)
            by_wave = {s["wave_id"]: s["model"] for s in plan}
            self.assertEqual(by_wave.get("W1"), "opus")
            self.assertEqual(by_wave.get("W2"), "opus")
            # W3 default_model=sonnet — --all-opus does NOT promote sonnet-only waves.
            self.assertEqual(by_wave.get("W3"), "sonnet")
            self.assertEqual(by_wave.get("W4"), "opus")
            self.assertEqual(by_wave.get("W5"), "opus")
            self.assertEqual(by_wave.get("W6"), "opus")
            self.assertEqual(by_wave.get("WINF"), "opus")
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# Autosplit.
# ---------------------------------------------------------------------------


class AutosplitTests(unittest.TestCase):
    def test_opus_split_at_50(self):
        items = "\n".join(
            f"  - kind: http_route\n    file: src/Controller/C{i}.php\n    identifier: r{i}"
            for i in range(120)
        )
        p = _build_context(
            framework="symfony",
            attack_surface=f"status: ok\nitems:\n{items}",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w2_chunks = [s for s in plan if s["wave_id"] == "W2"]
            self.assertGreater(len(w2_chunks), 1)
            for s in w2_chunks:
                self.assertLessEqual(len(s["target_files"]), 50)
            total = sum(len(s["target_files"]) for s in w2_chunks)
            self.assertEqual(total, 120)
        finally:
            p.unlink()

    def test_sonnet_split_at_30(self):
        items = "\n".join(
            f"  - kind: template\n    file: templates/page{i}.html.twig"
            for i in range(100)
        )
        p = _build_context(
            framework="symfony",
            output_renderers=f"status: ok\nitems:\n{items}",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w3_chunks = [s for s in plan if s["wave_id"] == "W3"]
            self.assertGreater(len(w3_chunks), 1)
            for s in w3_chunks:
                self.assertLessEqual(len(s["target_files"]), 30)
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# Scope glob.
# ---------------------------------------------------------------------------


class ScopeGlobTests(unittest.TestCase):
    def test_scope_glob_filters_files(self):
        items = "\n".join([
            "  - kind: repository\n    file: src/Repository/UserRepo.php",
            "  - kind: repository\n    file: src/Repository/ProductRepo.php",
            "  - kind: repository\n    file: src/Service/Other.php",
        ])
        p = _build_context(
            framework="symfony",
            data_access=f"status: ok\nitems:\n{items}",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, scope_glob="src/Repository/*")
            w2 = [s for s in plan if s["wave_id"] == "W2"]
            self.assertEqual(len(w2), 1)
            for f in w2[0]["target_files"]:
                self.assertTrue(f.startswith("src/Repository/"))
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# Scalar source_files routing: recon-known trust-boundary config files
# (auth_layer→security.yaml, secrets→.env) must be routed unconditionally into
# the wave that reads their section — else they are enumerated by recon but
# never handed to any worker.
# ---------------------------------------------------------------------------


class ProjectScalarRoutingTests(unittest.TestCase):
    def test_scalar_status_unknown_contributes_nothing(self):
        p = _build_context(
            framework="symfony",
            attack_surface="status: ok\nitems: []",
            auth_layer="status: unknown\nreason: detector failed",
        )
        try:
            ctx = pw.parse_context(p)
            self.assertEqual(ctx.scalar_source_files("auth_layer"), [])
        finally:
            p.unlink()

    def test_auth_layer_scalar_routed_to_w1(self):
        """security.yaml is auth_layer's source_file; W1 reads auth_layer, so
        it must be routed into W1.target_files."""
        p = _build_context(
            framework="symfony",
            attack_surface="status: ok\nitems: []",
            data_access="status: ok\nitems: []",
            authz_usage="status: ok\nitems: []",
            auth_layer=textwrap.dedent("""\
                status: ok
                data:
                  kind: session
                source_files:
                  - config/packages/security.yaml
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)  # project mode
            collected = set()
            for s in plan:
                if s["wave_id"] == "W1":
                    collected |= set(s["target_files"])
            self.assertIn("config/packages/security.yaml", collected)
        finally:
            p.unlink()

    def test_secrets_scalar_routed_to_w4(self):
        """.env is secrets' source_file; W4 reads secrets — routed into W4."""
        p = _build_context(
            framework="symfony",
            attack_surface="status: ok\nitems: []",
            serialization="status: ok\nitems: []",
            secrets=textwrap.dedent("""\
                status: ok
                data:
                  hardcoded_count: 0
                source_files:
                  - .env
                  - .env.local
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)  # project mode
            collected = set()
            for s in plan:
                if s["wave_id"] == "W4":
                    collected |= set(s["target_files"])
            self.assertIn(".env", collected)
            self.assertIn(".env.local", collected)
        finally:
            p.unlink()

    def test_status_unknown_scalar_not_routed_in_project_mode(self):
        """A scalar section with status != ok has no source_files, so nothing
        is routed even in project mode."""
        p = _build_context(
            framework="symfony",
            attack_surface="status: ok\nitems: []",
            data_access="status: ok\nitems: []",
            authz_usage="status: ok\nitems: []",
            auth_layer=textwrap.dedent("""\
                status: unknown
                reason: detector failed
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)  # project mode
            for s in plan:
                if s["wave_id"] == "W1":
                    self.assertNotIn("config/security.yaml", s["target_files"])
        finally:
            p.unlink()

    def test_trusted_config_bag_routed_to_w1(self):
        """Phase B: recon_bags.stack.symfony.trusted_config (framework.yaml) is
        wired to W1 via the `request_trust` concept — its source_files must
        reach W1.target_files."""
        fs = textwrap.dedent("""\
            stack:
              symfony:
                trusted_config:
                  status: ok
                  data:
                    trusted_proxies: "%env(TRUSTED_PROXIES)%"
                  source_files:
                    - config/packages/framework.yaml
        """).strip()
        p = _build_context(
            framework="symfony",
            attack_surface="status: ok\nitems: []",
            data_access="status: ok\nitems: []",
            authz_usage="status: ok\nitems: []",
            recon_bags=fs,
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)  # project mode
            collected = set()
            for s in plan:
                if s["wave_id"] == "W1":
                    collected |= set(s["target_files"])
            self.assertIn("config/packages/framework.yaml", collected)
        finally:
            p.unlink()

    def test_vendor_scalar_source_filtered_in_project_mode(self):
        """Project-mode scalar routing shares the vendor filter — a vendored
        config source_file is dropped by default (parity with channel 2)."""
        p = _build_context(
            framework="symfony",
            attack_surface="status: ok\nitems: []",
            data_access="status: ok\nitems: []",
            authz_usage="status: ok\nitems: []",
            auth_layer=textwrap.dedent("""\
                status: ok
                data:
                  kind: session
                source_files:
                  - vendor/acme/pkg/security.yaml
                  - config/packages/security.yaml
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)  # project mode
            collected = set()
            for s in plan:
                if s["wave_id"] == "W1":
                    collected |= set(s["target_files"])
            self.assertIn("config/packages/security.yaml", collected)
            self.assertNotIn("vendor/acme/pkg/security.yaml", collected)
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# Vendor / tests filters.
# ---------------------------------------------------------------------------


class VendorTestsFilterTests(unittest.TestCase):
    def test_vendor_excluded_by_default(self):
        items = (
            "  - kind: repository\n    file: src/Repository/UserRepo.php\n"
            "  - kind: repository\n    file: vendor/foo/bar/src/Bar.php\n"
            "  - kind: repository\n    file: node_modules/some/lib.php"
        )
        p = _build_context(
            framework="symfony",
            data_access=f"status: ok\nitems:\n{items}",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            collected = set()
            for s in plan:
                collected |= set(s["target_files"])
            self.assertIn("src/Repository/UserRepo.php", collected)
            self.assertNotIn("vendor/foo/bar/src/Bar.php", collected)
            self.assertNotIn("node_modules/some/lib.php", collected)
        finally:
            p.unlink()

    def test_tests_excluded_by_default(self):
        items = (
            "  - kind: repository\n    file: src/Repository/UserRepo.php\n"
            "  - kind: repository\n    file: tests/Repository/FakeRepo.php"
        )
        p = _build_context(
            framework="symfony",
            data_access=f"status: ok\nitems:\n{items}",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            collected = set()
            for s in plan:
                collected |= set(s["target_files"])
            self.assertIn("src/Repository/UserRepo.php", collected)
            self.assertNotIn("tests/Repository/FakeRepo.php", collected)
        finally:
            p.unlink()

    def test_include_vendor_opt_in(self):
        items = (
            "  - kind: repository\n    file: src/Repo/R.php\n"
            "  - kind: repository\n    file: vendor/v/b/B.php"
        )
        p = _build_context(
            framework="symfony",
            data_access=f"status: ok\nitems:\n{items}",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, include_vendor=True)
            collected = set()
            for s in plan:
                collected |= set(s["target_files"])
            self.assertIn("vendor/v/b/B.php", collected)
        finally:
            p.unlink()

    def test_include_tests_opt_in(self):
        items = (
            "  - kind: repository\n    file: src/Repo/R.php\n"
            "  - kind: repository\n    file: tests/T.php"
        )
        p = _build_context(
            framework="symfony",
            data_access=f"status: ok\nitems:\n{items}",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, include_tests=True)
            collected = set()
            for s in plan:
                collected |= set(s["target_files"])
            self.assertIn("tests/T.php", collected)
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# resolve_checklists.
# ---------------------------------------------------------------------------


class ResolveChecklistsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.root = Path(self.tmp)
        # Mock layout.
        (self.root / "checklists" / "core").mkdir(parents=True)
        (self.root / "checklists" / "stacks" / "symfony").mkdir(parents=True)
        (self.root / "checklists" / "core" / "auth.md").write_text("auth core")
        (self.root / "checklists" / "core" / "disclosure.md").write_text("disclosure core")
        (self.root / "checklists" / "stacks" / "symfony" / "auth.md").write_text("auth symfony")
        # Note: NO stacks/symfony/disclosure.md → graceful skip.

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_core_only_when_stack_none(self):
        out = pw.resolve_checklists(("auth", "disclosure"), _ctx("none"), self.root)
        # Only core/* — stacks/none/ is skipped by stack guard.
        self.assertEqual(len(out), 2)
        for s in out:
            self.assertTrue(s.endswith("/core/auth.md") or s.endswith("/core/disclosure.md"))

    def test_core_only_when_stack_unknown(self):
        out = pw.resolve_checklists(("auth",), _ctx("unknown"), self.root)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].endswith("/core/auth.md"))

    def test_core_plus_stack_when_stack_present(self):
        out = pw.resolve_checklists(("auth", "disclosure"), _ctx("symfony"), self.root)
        # Order: per-theme chain (core → stack), themes preserve their order.
        # auth: core/auth, stacks/symfony/auth.
        # disclosure: core/disclosure (no stacks/symfony/disclosure → skip).
        self.assertEqual(len(out), 3)
        self.assertTrue(out[0].endswith("/core/auth.md"))
        self.assertTrue(out[1].endswith("/stacks/symfony/auth.md"))
        self.assertTrue(out[2].endswith("/core/disclosure.md"))

    def test_graceful_skip_missing_files(self):
        out = pw.resolve_checklists(("nonexistent",), _ctx("symfony"), self.root)
        self.assertEqual(out, [])

    def test_plugin_root_none_returns_empty(self):
        self.assertEqual(pw.resolve_checklists(("auth",), _ctx("symfony"), None), [])

    def test_returns_absolute_paths(self):
        out = pw.resolve_checklists(("auth",), _ctx("symfony"), self.root)
        for p in out:
            self.assertTrue(Path(p).is_absolute())

    # --- 4-layer chain coverage (addons / integrations) ---

    def test_addons_in_caller_order_per_theme(self):
        # Two addon checklists for `auth`. Pass them deliberately unsorted to
        # prove ResolutionContext.__post_init__ normalization (alphabetical).
        ad_root = self.root / "checklists" / "stacks" / "symfony" / "addons"
        (ad_root / "api-platform").mkdir(parents=True)
        (ad_root / "easyadmin").mkdir(parents=True)
        (ad_root / "api-platform" / "auth.md").write_text("auth api-platform")
        (ad_root / "easyadmin" / "auth.md").write_text("auth easyadmin")
        # Pass in reverse order; resolver should still emit alphabetical.
        out = pw.resolve_checklists(
            ("auth",),
            _ctx("symfony", addons=("easyadmin", "api-platform")),
            self.root,
        )
        # Expected: core, stack, addons/api-platform, addons/easyadmin (alpha).
        self.assertEqual(len(out), 4)
        self.assertTrue(out[0].endswith("/core/auth.md"))
        self.assertTrue(out[1].endswith("/stacks/symfony/auth.md"))
        self.assertTrue(out[2].endswith("/stacks/symfony/addons/api-platform/auth.md"))
        self.assertTrue(out[3].endswith("/stacks/symfony/addons/easyadmin/auth.md"))

    def test_integrations_apply_when_stack_none(self):
        # Integrations are independent of the stack layer.
        ig_dir = self.root / "checklists" / "integrations" / "stripe"
        ig_dir.mkdir(parents=True)
        (ig_dir / "auth.md").write_text("auth stripe")
        out = pw.resolve_checklists(
            ("auth",),
            _ctx("none", integrations=("stripe",)),
            self.root,
        )
        # No stack layer (none/unknown disables it), but integrations apply.
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0].endswith("/core/auth.md"))
        self.assertTrue(out[1].endswith("/integrations/stripe/auth.md"))

    def test_addons_skipped_when_stack_unknown(self):
        # Addons live under stacks/{stack}/addons — without an active stack they
        # cannot resolve.
        ad_dir = self.root / "checklists" / "stacks" / "symfony" / "addons" / "easyadmin"
        ad_dir.mkdir(parents=True)
        (ad_dir / "auth.md").write_text("auth easyadmin")
        out = pw.resolve_checklists(
            ("auth",),
            _ctx("unknown", addons=("easyadmin",)),
            self.root,
        )
        for s in out:
            self.assertNotIn("/addons/easyadmin/", s)

    def test_per_theme_interleaving(self):
        # Add a stack-level disclosure file so we have core + stack at two themes.
        (self.root / "checklists" / "stacks" / "symfony" / "disclosure.md").write_text(
            "disclosure symfony"
        )
        out = pw.resolve_checklists(
            ("auth", "disclosure"),
            _ctx("symfony"),
            self.root,
        )
        # Expected interleave: core/auth, stacks/symfony/auth,
        # core/disclosure, stacks/symfony/disclosure.
        self.assertEqual(len(out), 4)
        self.assertTrue(out[0].endswith("/core/auth.md"))
        self.assertTrue(out[1].endswith("/stacks/symfony/auth.md"))
        self.assertTrue(out[2].endswith("/core/disclosure.md"))
        self.assertTrue(out[3].endswith("/stacks/symfony/disclosure.md"))

    def test_full_4_layer_chain_for_single_theme(self):
        # Populate all 4 layers for theme "auth".
        cl = self.root / "checklists"
        addon_dir = cl / "stacks" / "symfony" / "addons" / "easyadmin"
        addon_dir.mkdir(parents=True)
        (addon_dir / "auth.md").write_text("auth easyadmin")
        ig_dir = cl / "integrations" / "auth0"
        ig_dir.mkdir(parents=True)
        (ig_dir / "auth.md").write_text("auth auth0")
        # core/auth.md and stacks/symfony/auth.md already created in setUp.
        out = pw.resolve_checklists(
            ("auth",),
            _ctx(
                "symfony",
                addons=("easyadmin",),
                integrations=("auth0",),
            ),
            self.root,
        )
        # Expected order: core → stacks → addons → integrations.
        self.assertEqual(len(out), 4)
        self.assertTrue(out[0].endswith("/core/auth.md"))
        self.assertTrue(out[1].endswith("/stacks/symfony/auth.md"))
        self.assertTrue(out[2].endswith("/stacks/symfony/addons/easyadmin/auth.md"))
        self.assertTrue(out[3].endswith("/integrations/auth0/auth.md"))


class ResolveChecklistsRealLayoutTests(unittest.TestCase):
    """Sanity check against the real plugin layout shipped with this code."""

    def test_w1_checklists_resolve_for_symfony(self):
        out = pw.resolve_checklists(("auth", "disclosure"), _ctx("symfony"), PLUGIN_ROOT)
        # We expect at least core/auth, core/disclosure, stacks/symfony/auth, stacks/symfony/disclosure.
        suffixes = sorted(p.split("checklists/", 1)[-1] for p in out)
        self.assertIn("core/auth.md", suffixes)
        self.assertIn("core/disclosure.md", suffixes)
        self.assertIn("stacks/symfony/auth.md", suffixes)
        self.assertIn("stacks/symfony/disclosure.md", suffixes)

    def test_generic_php_loads_only_core(self):
        out = pw.resolve_checklists(("auth", "disclosure"), _ctx("none"), PLUGIN_ROOT)
        suffixes = [p.split("checklists/", 1)[-1] for p in out]
        # Should be only core/* — no stacks/none/ subtree exists.
        for s in suffixes:
            self.assertTrue(s.startswith("core/"), f"unexpected non-core path: {s}")

    def test_w1_checklists_resolve_for_laravel(self):
        out = pw.resolve_checklists(("auth", "disclosure"), _ctx("laravel"), PLUGIN_ROOT)
        suffixes = sorted(p.split("checklists/", 1)[-1] for p in out)
        self.assertIn("core/auth.md", suffixes)
        self.assertIn("core/disclosure.md", suffixes)
        self.assertIn("stacks/laravel/auth.md", suffixes)
        self.assertIn("stacks/laravel/disclosure.md", suffixes)

    def test_laravel_full_theme_set_resolves(self):
        """All themes used by WAVES should have laravel-specific checklists where Symfony does."""
        themes = ("auth", "disclosure", "injection", "data-access",
                  "output-render", "serialization", "crypto")
        out = pw.resolve_checklists(themes, _ctx("laravel"), PLUGIN_ROOT)
        suffixes = {p.split("checklists/", 1)[-1] for p in out}
        for t in themes:
            self.assertIn(f"stacks/laravel/{t}.md", suffixes, f"missing {t} laravel checklist")


# ---------------------------------------------------------------------------
# build_plan integration on real plugin layout.
# ---------------------------------------------------------------------------


class BuildPlanChecklistsTests(unittest.TestCase):
    def test_w1_checklists_included_for_symfony(self):
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w1 = next(s for s in plan if s["wave_id"] == "W1")
            cls = w1["checklists"]
            for c in cls:
                self.assertTrue(Path(c).is_absolute())
            suffixes = [c.split("checklists/", 1)[-1] for c in cls]
            self.assertIn("core/auth.md", suffixes)
            self.assertIn("stacks/symfony/auth.md", suffixes)
        finally:
            p.unlink()

    def test_generic_php_w1_only_core_checklists(self):
        p = _build_generic_php(
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w1 = next(s for s in plan if s["wave_id"] == "W1")
            cls = w1["checklists"]
            suffixes = [c.split("checklists/", 1)[-1] for c in cls]
            for s in suffixes:
                self.assertTrue(s.startswith("core/"),
                                f"generic_php W1 picked up non-core checklist: {s}")
            self.assertIn("core/auth.md", suffixes)
        finally:
            p.unlink()


# ---------------------------------------------------------------------------
# Security headers theme (3.5.0 — added to W3).
# ---------------------------------------------------------------------------


class SecurityHeadersThemeTests(unittest.TestCase):
    """Stage 3: `security-headers` is a third theme of W3.

    Verifies the wave declaration carries it, the real-layout resolver picks
    up `core/security-headers.md`, and the built plan attaches the checklist
    when W3 triggers (has_output_or_frontend).
    """

    def test_w3_themes_include_security_headers(self):
        w3 = next(w for w in pw.WAVES if w.wave_id == "W3")
        self.assertIn("security-headers", w3.themes)

    def test_resolve_checklists_includes_core_security_headers(self):
        out = pw.resolve_checklists(
            ("security-headers",), _ctx("symfony"), PLUGIN_ROOT,
        )
        suffixes = [p.split("checklists/", 1)[-1] for p in out]
        self.assertIn("core/security-headers.md", suffixes)

    def test_w3_plan_includes_security_headers_checklist(self):
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(("http_route", "src/Controller/Web.php")),
            output_renderers=textwrap.dedent("""\
                status: ok
                items:
                  - kind: template
                    file: templates/home.html.twig
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w3 = next(s for s in plan if s["wave_id"] == "W3")
            suffixes = [c.split("checklists/", 1)[-1] for c in w3["checklists"]]
            self.assertIn("core/security-headers.md", suffixes)
            # Other W3 themes still resolve.
            self.assertIn("core/output-render.md", suffixes)
            self.assertIn("core/frontend-js.md", suffixes)
        finally:
            p.unlink()

    def test_clickjacking_family_registered(self):
        from dedupe.models import (
            SINK_KIND_TO_FAMILY,
            KNOWN_SINK_KINDS,
            KNOWN_ROOT_CAUSE_FAMILIES,
        )
        self.assertIn("clickjacking_unprotected", KNOWN_SINK_KINDS)
        self.assertIn("clickjacking", KNOWN_ROOT_CAUSE_FAMILIES)
        self.assertEqual(SINK_KIND_TO_FAMILY["clickjacking_unprotected"], "clickjacking")


# ---------------------------------------------------------------------------
# WINF (exploratory).
# ---------------------------------------------------------------------------


class WinfChunkSizeTests(unittest.TestCase):
    def test_winf_uses_winf_split(self):
        items = "\n".join(
            f"  - kind: http_route\n    file: src/Controller/C{i}.php\n    identifier: r{i}"
            for i in range(197)
        )
        p = _build_context(
            framework="symfony",
            attack_surface=f"status: ok\nitems:\n{items}",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, exploratory=True)
            winf = [s for s in plan if s["wave_id"] == "WINF"]
            self.assertGreater(len(winf), 0)
            # 197 http_route items + 2 default scalar source_files
            # (auth_layer→config/security.yaml, secrets→.env) now routed into
            # project-mode target_files. ceil(199 / 65) = 4 parts max.
            self.assertLessEqual(len(winf), 4,
                                 f"WINF should have ≤4 parts for 199 files, got {len(winf)}")
            total = sum(len(s["target_files"]) for s in winf)
            self.assertEqual(total, 199)
        finally:
            p.unlink()

    def test_split_files_respects_override(self):
        files = [f"f{i}.php" for i in range(100)]
        chunks = pw.split_files(files, "sonnet", limit_override=65)
        self.assertEqual(len(chunks), 2)
        for c in chunks:
            self.assertLessEqual(len(c), 65)


class WinfAnchorPointsTests(unittest.TestCase):
    def test_winf_includes_focused_entry_points(self):
        ep = "\n".join(
            f"  - kind: http_route\n    file: src/Controller/C{i}.php\n    identifier: route_{i}"
            for i in range(5)
        )
        p = _build_context(
            framework="symfony",
            attack_surface=f"status: ok\nitems:\n{ep}",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, exploratory=True)
            focused = set()
            for s in plan:
                if s["wave_id"] != "WINF":
                    focused.update(s["entry_points_in_scope"])
            winf_slices = [s for s in plan if s["wave_id"] == "WINF"]
            self.assertGreater(len(winf_slices), 0)
            winf_eps = set(winf_slices[0]["entry_points_in_scope"])
            self.assertTrue(focused.issubset(winf_eps),
                            f"WINF missing focused entry points: {focused - winf_eps}")
        finally:
            p.unlink()


class SchemaVersionGuardTests(unittest.TestCase):
    def test_v1_context_rejected(self):
        fm = (
            "---\n"
            "schema_version: 1\n"
            'generated_at: "2026-04-13T12:00:00Z"\n'
            'git_rev: "abc"\n'
            "---\n"
        )
        f = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
        f.write(fm + "\n")
        f.close()
        p = Path(f.name)
        try:
            with self.assertRaisesRegex(ValueError, "schema_version"):
                pw.parse_context(p)
        finally:
            p.unlink()


class ItemFileFqnTests(unittest.TestCase):
    def test_leading_backslash_fqn_handled_symfony(self):
        """`\\App\\Controller\\X` → `src/Controller/X.php` (leading slash stripped) under Symfony."""
        item = {"controller": "\\App\\Controller\\Foo"}
        self.assertEqual(pw._item_file(item, stack="symfony"), "src/Controller/Foo.php")

    def test_method_suffix_stripped_symfony(self):
        item = {"controller": "App\\Controller\\Foo::index"}
        self.assertEqual(pw._item_file(item, stack="symfony"), "src/Controller/Foo.php")

    def test_file_field_wins_over_fqn(self):
        item = {"controller": "App\\X", "file": "explicit/path.php"}
        # Stack-independent — `file` takes precedence regardless of stack.
        self.assertEqual(pw._item_file(item, stack="symfony"), "explicit/path.php")
        self.assertEqual(pw._item_file(item, stack="laravel"), "explicit/path.php")

    def test_app_namespace_resolves_to_app_for_laravel(self):
        """`App\\Http\\Controllers\\X` → `app/Http/Controllers/X.php` under Laravel."""
        item = {"controller": "App\\Http\\Controllers\\Foo"}
        self.assertEqual(pw._item_file(item, stack="laravel"), "app/Http/Controllers/Foo.php")

    def test_app_namespace_resolves_to_src_for_symfony(self):
        item = {"controller": "App\\Controller\\Foo"}
        self.assertEqual(pw._item_file(item, stack="symfony"), "src/Controller/Foo.php")

    def test_unknown_stack_returns_none_for_app_fqn(self):
        """Unknown stack has no canonical App\\ root; fallback bails."""
        item = {"class": "App\\Foo"}
        self.assertIsNone(pw._item_file(item, stack="unknown"))

    def test_default_stack_argument_is_unknown(self):
        """Calling without stack defaults to 'unknown' → conservative None for App\\."""
        item = {"class": "App\\Foo"}
        self.assertIsNone(pw._item_file(item))

    def test_non_app_namespace_has_no_file(self):
        """A vendor / other-namespace FQN has no derivable path: slash-converting
        it fabricated non-existent target_files."""
        item = {"class": "Acme\\Domain\\Order"}
        self.assertIsNone(pw._item_file(item, stack="symfony"))
        self.assertIsNone(pw._item_file(item, stack="laravel"))

    def test_service_id_has_no_file(self):
        self.assertIsNone(pw._item_file({"handler": "acme.controller.preview"}, stack="symfony"))
        self.assertIsNone(pw._item_file({"controller": "error_controller::preview"}, stack="symfony"))

    def test_first_handler_key_decides(self):
        """Same key order as sanity: a non-App first handler is not skipped in
        favour of an App one further down."""
        item = {"controller": "Acme\\Ctl::run", "class": "App\\Controller\\Foo"}
        self.assertIsNone(pw._item_file(item, stack="symfony"))

    def test_list_handler_resolves_like_sanity(self):
        item = {"controller": ["App\\Controller\\Foo", "index"]}
        self.assertEqual(pw._item_file(item, stack="symfony"), "src/Controller/Foo.php")

    def test_app_fallback_respects_user_exclude(self):
        item = {"controller": "App\\Controller\\Legacy\\OldController::index"}
        self.assertIsNone(pw._item_file(item, stack="symfony", user_exclude=("src/Controller/Legacy",)))
        self.assertIsNone(pw._item_file(item, stack="symfony", user_exclude=("src/*/Legacy",)))
        self.assertEqual(
            pw._item_file(item, stack="symfony", user_exclude=("src/Controller/Other",)),
            "src/Controller/Legacy/OldController.php",
        )

    def test_user_exclude_does_not_touch_an_explicit_file(self):
        item = {"file": "src/Controller/Legacy/OldController.php"}
        self.assertEqual(
            pw._item_file(item, stack="symfony", user_exclude=("src/Controller/Legacy",)),
            "src/Controller/Legacy/OldController.php",
        )


class VendorPathRemoveprefixTests(unittest.TestCase):
    def test_dotdot_not_treated_as_vendor(self):
        # `lstrip("./")` would yield `vendor/foo` (false positive).
        # `removeprefix("./")` leaves `../vendor/foo` intact, so the prefix
        # check naturally fails → not vendor.
        self.assertFalse(pw._is_vendor_path("../vendor/foo.php"))

    def test_dot_slash_vendor_is_vendor(self):
        self.assertTrue(pw._is_vendor_path("./vendor/foo.php"))

    def test_plain_vendor_is_vendor(self):
        self.assertTrue(pw._is_vendor_path("vendor/foo.php"))


class WinfBehaviourTests(unittest.TestCase):
    def test_winf_relevant_kinds_is_none(self):
        """Exploratory wave must NOT filter by kind — forward-compat with
        future recipes that emit new entry kinds."""
        self.assertIsNone(pw.EXPLORATORY_WAVE.relevant_kinds)
        self.assertIsNone(pw.EXPLORATORY_WAVE.entry_point_kinds)

    def test_winf_themes_is_union_of_all_waves(self):
        focused_themes: set[str] = set()
        for w in pw.WAVES:
            focused_themes.update(w.themes)
        self.assertEqual(set(pw.EXPLORATORY_WAVE.themes), focused_themes)

    def test_winf_loads_all_themes_checklists(self):
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(("http_route", "src/Controller/A.php")),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, exploratory=True)
            winf = next(s for s in plan if s["wave_id"] == "WINF")
            cls = winf["checklists"]
            self.assertGreater(len(cls), 0,
                               "WINF must load checklists union of all themes")
            # Should include core/auth.md, core/injection.md (etc).
            suffixes = [c.split("checklists/", 1)[-1] for c in cls]
            self.assertIn("core/auth.md", suffixes)
            self.assertIn("core/injection.md", suffixes)
        finally:
            p.unlink()

    def test_winf_emitted_in_project_mode_even_with_no_files(self):
        """Project mode WINF: target_files may be empty but slice still emits
        (worker uses CONTEXT.md sections as exploratory anchor).

        Override the default scalar sections to drop their source_files so the
        fixture is genuinely fileless — otherwise the project-mode scalar
        routing (Phase A) legitimately fills target_files with
        config/security.yaml + .env and this edge case would not be exercised.
        """
        p = _build_context(
            framework="symfony",
            auth_layer="status: ok\ndata:\n  kind: session",
            secrets="status: ok\ndata:\n  hardcoded_count: 0",
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, exploratory=True)
            winf = [s for s in plan if s["wave_id"] == "WINF"]
            self.assertEqual(len(winf), 1)
            self.assertEqual(winf[0]["target_files"], [])
        finally:
            p.unlink()


class TargetFilesPreciseCountTests(unittest.TestCase):
    """DoD #7 — Symfony-like fixture: target_files counts per wave are
    deterministic and predictable from item counts."""

    def test_w1_collects_attack_surface_and_data_access(self):
        p = _build_context(
            framework="symfony",
            attack_surface=_attack_surface(
                ("http_route", "src/Controller/Web.php"),
                ("http_route_admin", "src/Controller/Admin/UserCrud.php"),
                ("cli_command", "src/Command/Cron.php"),
                ("event_listener", "src/Listener/L.php"),  # not in W1 kinds
            ),
            data_access=textwrap.dedent("""\
                status: ok
                items:
                  - kind: repository
                    file: src/Repository/UserRepo.php
                  - kind: repository
                    file: src/Repository/PostRepo.php
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w1 = [s for s in plan if s["wave_id"] == "W1"]
            self.assertEqual(len(w1), 1, "single chunk for ≤50 files")
            target = set(w1[0]["target_files"])
            # http_route, http_route_admin, cli_command, message_handler are W1
            # entry kinds; event_listener IS NOT. config/security.yaml and .env
            # are the default auth_layer / secrets scalar source_files.
            self.assertEqual(
                target,
                {
                    "src/Controller/Web.php",
                    "src/Controller/Admin/UserCrud.php",
                    "src/Command/Cron.php",
                    "src/Repository/UserRepo.php",
                    "src/Repository/PostRepo.php",
                    "config/security.yaml",
                    ".env",
                },
            )
        finally:
            p.unlink()


class ConceptResolverTests(unittest.TestCase):
    """Concept enum + CONCEPT_RESOLVERS extension point."""

    def test_concepts_used_by_waves_are_in_enum(self):
        """Every concept declared in WAVES.relevant_concepts must be in ALL_CONCEPTS.
        Catches typos like `relevant_concepts=("auth_guarda",)` that would silently
        resolve to []."""
        for wave in pw.WAVES:
            for concept in wave.relevant_concepts:
                with self.subTest(wave=wave.wave_id, concept=concept):
                    self.assertIn(
                        concept, pw.ALL_CONCEPTS,
                        f"{wave.wave_id} declares unknown concept {concept!r}",
                    )

    def test_concepts_in_resolvers_are_in_enum(self):
        """Catches typos in CONCEPT_RESOLVERS keys."""
        for (_stack, concept) in pw.CONCEPT_RESOLVERS:
            with self.subTest(concept=concept):
                self.assertIn(concept, pw.ALL_CONCEPTS)

    def test_symfony_auth_guards_resolves_to_voters_and_firewalls(self):
        paths = pw.resolve_concept_paths("symfony", "auth_guards")
        self.assertIn("recon_bags.stack.symfony.voters", paths)
        self.assertIn("recon_bags.stack.symfony.firewalls", paths)

    def test_unknown_stack_returns_empty(self):
        self.assertEqual(pw.resolve_concept_paths("django", "auth_guards"), [])

    def test_unknown_concept_returns_empty(self):
        self.assertEqual(pw.resolve_concept_paths("symfony", "no_such_concept"), [])

    def test_resolved_section_paths_w1_symfony_includes_voters(self):
        w1 = next(w for w in pw.WAVES if w.wave_id == "W1")
        paths = pw.resolved_section_paths(w1, "symfony")
        self.assertIn("authz_usage", paths)
        self.assertIn("recon_bags.stack.symfony.voters", paths)
        self.assertIn("recon_bags.stack.symfony.firewalls", paths)

    def test_resolved_section_paths_drops_duplicates(self):
        """If a path appears in both core and a concept resolver — emitted once."""
        w1 = next(w for w in pw.WAVES if w.wave_id == "W1")
        paths = pw.resolved_section_paths(w1, "symfony")
        self.assertEqual(len(paths), len(set(paths)))

    def test_resolved_section_paths_for_unknown_stack_keeps_core(self):
        """Unknown stack → resolver returns []; core paths still included."""
        w1 = next(w for w in pw.WAVES if w.wave_id == "W1")
        paths = pw.resolved_section_paths(w1, "unknown")
        self.assertIn("authz_usage", paths)
        self.assertNotIn("recon_bags.stack.symfony.voters", paths)

    def test_w1_laravel_includes_middleware_groups(self):
        """Regression: Laravel middleware/auth changes must reach W1 (auth)."""
        w1 = next(w for w in pw.WAVES if w.wave_id == "W1")
        paths = pw.resolved_section_paths(w1, "laravel")
        self.assertIn("recon_bags.stack.laravel.policies", paths)
        self.assertIn("recon_bags.stack.laravel.middleware_groups", paths)

    def test_graphql_layer_concept_present_in_w1_and_w2(self):
        """W1 (auth) and W2 (injection) must consume graphql_layer for Symfony AND Laravel."""
        w1 = next(w for w in pw.WAVES if w.wave_id == "W1")
        w2 = next(w for w in pw.WAVES if w.wave_id == "W2")
        self.assertIn("graphql_layer", w1.relevant_concepts)
        self.assertIn("graphql_layer", w2.relevant_concepts)
        # Resolver must surface the path under each stack.
        for stack in ("symfony", "laravel"):
            for wave in (w1, w2):
                with self.subTest(stack=stack, wave=wave.wave_id):
                    paths = pw.resolved_section_paths(wave, stack)
                    self.assertIn(f"recon_bags.stack.{stack}.graphql_layer", paths)

    def test_admin_surface_concept_resolves_for_symfony(self):
        """v3.2: admin_surface concept maps to easyadmin_crud_controllers + admin_authz_coverage."""
        paths = pw.resolve_concept_paths("symfony", "admin_surface")
        self.assertIn("recon_bags.addon.easyadmin.crud_controllers", paths)
        self.assertIn("recon_bags.stack.symfony.admin_authz_coverage", paths)

    def test_admin_surface_consumed_by_w1_and_w2(self):
        """admin_surface must reach W1 (auth/disclosure recall on identity / sensitive
        fields) and W2 (data-access mass-assignment recall)."""
        w1 = next(w for w in pw.WAVES if w.wave_id == "W1")
        w2 = next(w for w in pw.WAVES if w.wave_id == "W2")
        self.assertIn("admin_surface", w1.relevant_concepts)
        self.assertIn("admin_surface", w2.relevant_concepts)
        for wave in (w1, w2):
            with self.subTest(wave=wave.wave_id):
                paths = pw.resolved_section_paths(wave, "symfony")
                self.assertIn("recon_bags.addon.easyadmin.crud_controllers", paths)
                self.assertIn("recon_bags.stack.symfony.admin_authz_coverage", paths)

    def test_admin_surface_unknown_stack_returns_empty(self):
        """Stacks without admin enumeration (laravel/django/generic) get no paths."""
        for stack in ("laravel", "django", "generic_php", "unknown"):
            with self.subTest(stack=stack):
                self.assertEqual(pw.resolve_concept_paths(stack, "admin_surface"), [])

    # --- 3.4.0 additions: route_authz_matrix / sensitive_data_model /
    #     long_running_runtime concepts. ---

    def test_w1_resolves_new_concepts_for_symfony(self):
        """W1 should resolve route_authz_matrix + sensitive_data_model for symfony.
        long_running_runtime is laravel-only — symfony resolver returns []."""
        self.assertEqual(
            pw.resolve_concept_paths("symfony", "route_authz_matrix"),
            ["recon_bags.stack.symfony.routes_authz_matrix"],
        )
        self.assertEqual(
            pw.resolve_concept_paths("symfony", "sensitive_data_model"),
            ["recon_bags.stack.symfony.sensitive_columns"],
        )
        self.assertEqual(
            pw.resolve_concept_paths("symfony", "long_running_runtime"),
            [],
        )

    def test_w1_resolves_new_concepts_for_laravel(self):
        """All three new concepts resolve for laravel (long_running_runtime included)."""
        self.assertEqual(
            pw.resolve_concept_paths("laravel", "route_authz_matrix"),
            ["recon_bags.stack.laravel.routes_authz_matrix"],
        )
        self.assertEqual(
            pw.resolve_concept_paths("laravel", "sensitive_data_model"),
            ["recon_bags.stack.laravel.sensitive_columns"],
        )
        self.assertEqual(
            pw.resolve_concept_paths("laravel", "long_running_runtime"),
            ["recon_bags.stack.laravel.runtime"],
        )

    def test_new_concepts_present_in_w1_w2_w4(self):
        """W1 declares all three; W2 declares route_authz_matrix; W4 declares
        sensitive_data_model."""
        w1 = next(w for w in pw.WAVES if w.wave_id == "W1")
        w2 = next(w for w in pw.WAVES if w.wave_id == "W2")
        w4 = next(w for w in pw.WAVES if w.wave_id == "W4")
        for c in ("route_authz_matrix", "sensitive_data_model", "long_running_runtime"):
            with self.subTest(wave="W1", concept=c):
                self.assertIn(c, w1.relevant_concepts)
        self.assertIn("route_authz_matrix", w2.relevant_concepts)
        self.assertIn("sensitive_data_model", w4.relevant_concepts)

    def test_winf_includes_new_concepts(self):
        """WINF (exploratory) — union of focused waves' concepts → all three."""
        for c in ("route_authz_matrix", "sensitive_data_model", "long_running_runtime"):
            with self.subTest(concept=c):
                self.assertIn(c, pw.EXPLORATORY_WAVE.relevant_concepts)

    def test_3_3_0_context_compat_no_new_sections(self):
        """A 3.3.0-style CONTEXT.md (no routes_authz_matrix / sensitive_columns
        / runtime sections) still parses + plan builds.

        Resolver always emits the per-stack path for new concepts, but the
        worker tolerates `payload_at(...)` returning None — that's the
        backward-compat contract documented in plan §1.7."""
        p = _build_context()
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w1 = next(s for s in plan if s["wave_id"] == "W1")
            # Static resolver still emits the section path even when the
            # CONTEXT.md doesn't carry that section; that's how downstream
            # workers know to look.
            self.assertIn(
                "recon_bags.stack.symfony.routes_authz_matrix",
                w1["relevant_section_paths"],
            )
            self.assertIn(
                "recon_bags.stack.symfony.sensitive_columns",
                w1["relevant_section_paths"],
            )
            # Sanity: `payload_at` returns None for absent sections — proves
            # the back-compat contract.
            self.assertIsNone(
                ctx.payload_at("recon_bags.stack.symfony.routes_authz_matrix")
            )
        finally:
            p.unlink()


class SymfonyRegressionAfterRewireTests(unittest.TestCase):
    """B4.1 regression: Symfony plan output must contain the same
    recon_bags paths the WAVES tuple used to hardcode."""

    def test_w1_symfony_emits_voters_and_firewalls(self):
        p = _build_context()
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w1 = next(s for s in plan if s["wave_id"] == "W1")
            self.assertIn("recon_bags.stack.symfony.voters", w1["relevant_section_paths"])
            self.assertIn("recon_bags.stack.symfony.firewalls", w1["relevant_section_paths"])
        finally:
            p.unlink()

    def test_w2_symfony_emits_forms(self):
        p = _build_context()
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w2 = next(s for s in plan if s["wave_id"] == "W2")
            self.assertIn("recon_bags.stack.symfony.forms", w2["relevant_section_paths"])
        finally:
            p.unlink()

    def test_w3_symfony_emits_twig_overrides(self):
        # W3 only triggers if has_output_or_frontend.
        p = _build_context(
            output_renderers=textwrap.dedent("""
                status: ok
                items:
                  - kind: template_render
                    file: src/Controller/Foo.php
            """).strip(),
        )
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w3 = next(s for s in plan if s["wave_id"] == "W3")
            self.assertIn("recon_bags.stack.symfony.twig_overrides", w3["relevant_section_paths"])
        finally:
            p.unlink()

    def test_w4_symfony_emits_messenger_transports(self):
        p = _build_context()
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            w4 = next(s for s in plan if s["wave_id"] == "W4")
            self.assertIn(
                "recon_bags.stack.symfony.messenger_transports",
                w4["relevant_section_paths"],
            )
        finally:
            p.unlink()

    def test_generic_php_no_recon_bags_paths(self):
        """Generic PHP — no recon_bags.* paths in any slice."""
        p = _build_generic_php()
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT)
            for slice_ in plan:
                for path in slice_["relevant_section_paths"]:
                    self.assertFalse(
                        path.startswith("recon_bags."),
                        msg=f"unexpected framework path {path!r} in {slice_['slice_id']}",
                    )
        finally:
            p.unlink()


def _gaps_item(label: str, files: list[str], kind: str = "uninterpreted") -> dict:
    return {
        "kind": kind, "section_path": f"recon_bags.stack.symfony.{label}",
        "label": label, "status": "partial", "reason": "x", "files": files,
    }


class GapWaveTests(unittest.TestCase):
    """WGAP follow-up wave built from recon_gaps.json items."""

    def _plan(self, gaps, *, ctx_kwargs=None, **kw):
        p = _build_context(framework="symfony", **(ctx_kwargs or {}))
        try:
            return pw.build_plan(
                pw.parse_context(p), plugin_root=PLUGIN_ROOT, recon_gaps=gaps, **kw,
            )
        finally:
            p.unlink()

    def _gap_slices(self, plan):
        return [s for s in plan if s["wave_id"] == "WGAP"]

    def test_emitted_under_quick_without_exploratory(self):
        plan = self._plan([_gaps_item("voters", ["src/Security/V.php"])])
        gap = self._gap_slices(plan)
        self.assertEqual([s["slice_id"] for s in gap], ["WGAP_PART1"])
        self.assertEqual(gap[0]["target_files"], ["src/Security/V.php"])
        self.assertEqual(gap[0]["mode"], "project")
        self.assertNotIn("WINF", {s["wave_id"] for s in plan})

    def test_model_is_opus_even_when_balanced(self):
        gap = self._gap_slices(self._plan([_gaps_item("a", ["src/A.php"])]))
        self.assertEqual(gap[0]["model"], "opus")
        self.assertEqual(pw.GAP_WAVE.balanced_model, "opus")

    def test_themes_checklists_sections_are_union_like_winf(self):
        plan = self._plan(
            [_gaps_item("a", ["src/A.php"])], exploratory=True,
        )
        gap = self._gap_slices(plan)[0]
        winf = next(s for s in plan if s["wave_id"] == "WINF")
        self.assertEqual(gap["themes"], winf["themes"])
        self.assertEqual(gap["checklists"], winf["checklists"])
        self.assertEqual(gap["relevant_section_paths"], winf["relevant_section_paths"])

    def test_files_of_other_slices_excluded(self):
        plan = self._plan(
            [_gaps_item("a", ["src/Controller/A.php", "src/Extra/B.php"])],
            ctx_kwargs={"attack_surface": _attack_surface(("http_route", "src/Controller/A.php"))},
        )
        gap = self._gap_slices(plan)
        self.assertEqual(gap[0]["target_files"], ["src/Extra/B.php"])

    def test_wave_absent_when_all_files_already_planned(self):
        plan = self._plan(
            [_gaps_item("a", ["src/Controller/A.php"])],
            ctx_kwargs={"attack_surface": _attack_surface(("http_route", "src/Controller/A.php"))},
        )
        self.assertEqual(self._gap_slices(plan), [])

    def test_vendor_and_tests_filtered(self):
        gap = self._gap_slices(self._plan([_gaps_item(
            "a", ["vendor/x/Y.php", "tests/T.php", "src/Ok.php"],
        )]))
        self.assertEqual(gap[0]["target_files"], ["src/Ok.php"])

    def test_include_flags_keep_vendor_and_tests(self):
        gap = self._gap_slices(self._plan(
            [_gaps_item("a", ["vendor/x/Y.php", "tests/T.php"])],
            include_vendor=True, include_tests=True,
        ))
        self.assertEqual(gap[0]["target_files"], ["tests/T.php", "vendor/x/Y.php"])

    def test_scope_glob_applied(self):
        gap = self._gap_slices(self._plan(
            [_gaps_item("a", ["src/Admin/A.php", "src/Other/B.php"])],
            scope_glob="src/Admin/*",
        ))
        self.assertEqual(gap[0]["target_files"], ["src/Admin/A.php"])

    def test_scope_glob_excluding_everything_gives_no_wave(self):
        plan = self._plan([_gaps_item("a", ["src/A.php"])], scope_glob="nomatch/*")
        self.assertEqual(self._gap_slices(plan), [])

    def test_order_is_items_order_then_path(self):
        gap = self._gap_slices(self._plan([
            _gaps_item("z", ["src/Z2.php", "src/Z1.php"]),
            _gaps_item("a", ["src/A.php", "src/Z1.php"]),
        ]))
        self.assertEqual(
            gap[0]["target_files"], ["src/Z1.php", "src/Z2.php", "src/A.php"],
        )

    def test_cap_and_split(self):
        files = [f"src/F{i:03d}.php" for i in range(200)]
        gap = self._gap_slices(self._plan([_gaps_item("a", files)]))
        got = [f for s in gap for f in s["target_files"]]
        self.assertEqual(got, files[:pw.GAP_MAX_FILES])
        self.assertEqual(pw.GAP_MAX_FILES, 150)
        self.assertEqual([s["slice_id"] for s in gap], ["WGAP_PART1", "WGAP_PART2", "WGAP_PART3"])
        self.assertTrue(all(len(s["target_files"]) <= pw.OPUS_SPLIT for s in gap))

    def test_cap_keeps_earlier_items(self):
        first = [f"src/A{i:03d}.php" for i in range(150)]
        gap = self._gap_slices(self._plan([
            _gaps_item("a", first), _gaps_item("b", ["src/B.php"]),
        ]))
        got = [f for s in gap for f in s["target_files"]]
        self.assertEqual(got, first)

    def test_no_gaps_no_wave(self):
        self.assertEqual(self._gap_slices(self._plan(None)), [])
        self.assertEqual(self._gap_slices(self._plan([])), [])
        self.assertEqual(self._gap_slices(self._plan([_gaps_item("a", [])])), [])

    def test_wgap_model_parity_with_dedupe_findings(self):
        import dedupe_findings
        self.assertEqual(dedupe_findings._waves_balanced_models()["WGAP"], pw.GAP_WAVE.balanced_model)
        src = Path(dedupe_findings.__file__).read_text(encoding="utf-8")
        self.assertRegex(src, r'\["WGAP"\]\s*=\s*"opus"')


class GapWaveCliTests(unittest.TestCase):
    def _run(self, gaps_text, *, explicit=False):
        ctx_path = _build_context(framework="symfony")
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                cp = d / "CONTEXT.md"
                cp.write_text(ctx_path.read_text())
                argv = [str(cp), "--save-plan", str(d / "plan.json")]
                if gaps_text is not None:
                    gp = (d / "elsewhere.json") if explicit else (d / "recon_gaps.json")
                    gp.write_text(gaps_text)
                    if explicit:
                        argv += ["--recon-gaps", str(gp)]
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = _main_quiet(argv)
                self.assertEqual(rc, 0)
                plan = json.loads((d / "plan.json").read_text())
                return [s for s in plan if s["wave_id"] == "WGAP"], err.getvalue()
        finally:
            ctx_path.unlink()

    def _doc(self, version=1, items=None):
        return json.dumps({"schema_version": version, "items": items if items is not None else [_gaps_item("a", ["src/A.php"])]})

    def test_default_path_next_to_context(self):
        gap, _ = self._run(self._doc())
        self.assertEqual(len(gap), 1)

    def test_explicit_path(self):
        gap, _ = self._run(self._doc(), explicit=True)
        self.assertEqual(len(gap), 1)

    def test_missing_file_no_wave(self):
        gap, err = self._run(None)
        self.assertEqual(gap, [])
        self.assertEqual(err, "")

    def test_empty_items_no_wave(self):
        gap, _ = self._run(self._doc(items=[]))
        self.assertEqual(gap, [])

    def test_unknown_schema_version_ignored_with_warning(self):
        gap, err = self._run(self._doc(version=2))
        self.assertEqual(gap, [])
        self.assertIn("schema_version", err)

    def test_corrupt_file_ignored_with_warning(self):
        gap, err = self._run("{not json")
        self.assertEqual(gap, [])
        self.assertIn("Warning", err)


class SavePlanCliTests(unittest.TestCase):
    """`--save-plan` writes the generated plan as JSON atomically."""

    def test_main_save_plan_writes_json(self):
        ctx_path = _build_context()
        try:
            with tempfile.TemporaryDirectory() as td:
                target = Path(td) / "waves_plan.json"
                rc = _main_quiet([
                    str(ctx_path),
                    "--plugin-root", str(PLUGIN_ROOT),
                    "--save-plan", str(target),
                ])
                self.assertEqual(rc, 0)
                self.assertTrue(target.is_file(), f"expected {target} to exist")
                import json as _json
                payload = _json.loads(target.read_text(encoding="utf-8"))
                self.assertIsInstance(payload, list)
                # At least W1 + W2 always trigger.
                wave_ids = {s["wave_id"] for s in payload}
                self.assertIn("W1", wave_ids)
                self.assertIn("W2", wave_ids)
                # Each slice carries `checklists` list of absolute paths.
                w1 = next(s for s in payload if s["wave_id"] == "W1")
                self.assertIn("checklists", w1)
                self.assertIsInstance(w1["checklists"], list)
        finally:
            ctx_path.unlink()

    def test_main_save_plan_no_temp_file_left_behind(self):
        """Atomic rename leaves no `.tmp` artefact."""
        ctx_path = _build_context()
        try:
            with tempfile.TemporaryDirectory() as td:
                target = Path(td) / "waves_plan.json"
                rc = _main_quiet([
                    str(ctx_path),
                    "--plugin-root", str(PLUGIN_ROOT),
                    "--save-plan", str(target),
                ])
                self.assertEqual(rc, 0)
                tmp = target.with_suffix(target.suffix + ".tmp")
                self.assertFalse(tmp.exists(), f"unexpected leftover {tmp}")
        finally:
            ctx_path.unlink()

    def test_main_without_save_plan_writes_nothing(self):
        ctx_path = _build_context()
        try:
            with tempfile.TemporaryDirectory() as td:
                rc = _main_quiet([
                    str(ctx_path),
                    "--plugin-root", str(PLUGIN_ROOT),
                ])
                self.assertEqual(rc, 0)
                self.assertEqual(list(Path(td).iterdir()), [])
        finally:
            ctx_path.unlink()


class SaveRunInfoCliTests(unittest.TestCase):
    """`--save-run-info` writes the run snapshot; without it nothing extra is written."""

    def test_writes_snapshot_with_tier_waves_and_orchestrator(self):
        ctx_path = _build_context()
        try:
            with tempfile.TemporaryDirectory() as td:
                target = Path(td) / "run_info.json"
                rc = _main_quiet([
                    str(ctx_path),
                    "--plugin-root", str(PLUGIN_ROOT),
                    "--save-run-info", str(target),
                    "--orchestrator-model", "model-x",
                ])
                self.assertEqual(rc, 0)
                payload = json.loads(target.read_text(encoding="utf-8"))
                self.assertEqual(payload["harness"], "claude")
                self.assertEqual(payload["models"]["orchestrator"], "model-x")
                self.assertIn("W1", payload["tier_waves"]["high"])
        finally:
            ctx_path.unlink()

    def test_without_flag_writes_no_snapshot(self):
        ctx_path = _build_context()
        try:
            with tempfile.TemporaryDirectory() as td:
                target = Path(td) / "waves_plan.json"
                rc = _main_quiet([
                    str(ctx_path),
                    "--plugin-root", str(PLUGIN_ROOT),
                    "--save-plan", str(target),
                ])
                self.assertEqual(rc, 0)
                self.assertEqual([p.name for p in Path(td).iterdir()], ["waves_plan.json"])
        finally:
            ctx_path.unlink()


class PartialSectionRouting(unittest.TestCase):
    """`partial` sections must route into waves exactly like `ok` ones.

    Regression: `partial` became a valid section status (so console-enriched
    recon passes validation), but if section_items/scalar_source_files still
    gated on status=="ok" the admin_surface / route_authz waves would silently
    drop the EasyAdmin CRUD controllers and admin routes those sections carry —
    under-covering exactly the surface `partial` means "look harder at".
    """

    def _ctx(self, sections):
        return pw.ParsedContext(frontmatter={}, sections=sections)

    def test_partial_list_section_items_are_routed(self):
        ctx = self._ctx({"recon_bags": {"addon": {"easyadmin": {"crud_controllers": {
            "status": "partial",
            "items": [{"class": "App\\Admin\\FooController",
                       "file": "src/Admin/FooController.php"}],
        }}}}})
        items = ctx.section_items("recon_bags.addon.easyadmin.crud_controllers")
        self.assertEqual([i["file"] for i in items], ["src/Admin/FooController.php"])

    def test_partial_scalar_source_files_are_routed(self):
        ctx = self._ctx({"recon_bags": {"stack": {"symfony": {"admin_authz_coverage": {
            "status": "partial",
            "data": {"routes_without_voter": 1},
            "source_files": ["src/Admin/BarController.php"],
        }}}}})
        sf = ctx.scalar_source_files("recon_bags.stack.symfony.admin_authz_coverage")
        self.assertEqual(sf, ["src/Admin/BarController.php"])

    def test_pending_enrichment_scalar_source_files_are_routed(self):
        ctx = self._ctx({"auth_layer": {
            "status": "pending_enrichment",
            "data": {"evidence_files": ["config/packages/security.yaml"]},
            "source_files": ["config/packages/security.yaml"],
        }})
        self.assertEqual(ctx.scalar_source_files("auth_layer"), ["config/packages/security.yaml"])

    def test_pending_auth_layer_puts_the_security_config_into_w1(self):
        p = _build_context(
            framework="symfony",
            attack_surface="status: ok\nitems: []",
            auth_layer=textwrap.dedent("""\
                status: pending_enrichment
                data:
                  evidence_files:
                    - config/packages/security.yaml
                source_files:
                  - config/packages/security.yaml
            """).strip(),
        )
        try:
            plan = pw.build_plan(pw.parse_context(p), plugin_root=PLUGIN_ROOT)
            w1 = [s for s in plan if s["wave_id"] == "W1"]
            self.assertTrue(w1, "W1 expected (pending auth_layer names the security config)")
            collected = {f for s in w1 for f in s["target_files"]}
            self.assertIn("config/packages/security.yaml", collected)
        finally:
            p.unlink()

    def test_unknown_section_still_not_routed(self):
        # Control: unknown/none/pending remain unrouted (only ok|partial route).
        ctx = self._ctx({"recon_bags": {"addon": {"easyadmin": {"crud_controllers": {
            "status": "unknown", "reason": "x",
            "items": [{"file": "src/Admin/FooController.php"}],
        }}}}})
        self.assertEqual(
            ctx.section_items("recon_bags.addon.easyadmin.crud_controllers"), [])


# ---------------------------------------------------------------------------
# Routing by declared section shape, vendor labels, new bags (5.3.0).
# ---------------------------------------------------------------------------


_ALL_WAVES_TRIGGERS = {
    "output_renderers": "status: ok\nitems:\n  - kind: template\n    file: templates/home.html.twig",
    "file_operations": "status: ok\nitems:\n  - kind: file_op\n    file: src/Service/Upload.php",
    "fintech_markers": "status: ok\nitems:\n  - kind: fintech\n    file: src/Payment/Ledger.php",
}


def _files_by_wave(plan: list[dict]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for s in plan:
        out.setdefault(s["wave_id"], set()).update(s["target_files"])
    return out


def _plan_files(exploratory: bool = True, include_vendor: bool = False, **kwargs) -> dict[str, set[str]]:
    p = _build_context(**kwargs)
    try:
        plan = pw.build_plan(pw.parse_context(p), plugin_root=PLUGIN_ROOT,
                             exploratory=exploratory, include_vendor=include_vendor)
    finally:
        p.unlink()
    return _files_by_wave(plan)


def _bag(stack: str, key: str, body: str) -> str:
    """recon_bags yaml with one bag; `body` is the payload at 6-space indent."""
    indented = textwrap.indent(textwrap.dedent(body).strip(), "      ")
    return f"stack:\n  {stack}:\n    {key}:\n{indented}"


class SectionShapeTests(unittest.TestCase):
    def _ctx(self, recipe: Optional[str] = "symfony") -> "pw.ParsedContext":
        fm = {"recipe_used": recipe} if recipe is not None else {}
        return pw.ParsedContext(frontmatter=fm, sections={})

    def test_core_sections(self):
        ctx = self._ctx()
        self.assertEqual(ctx.section_shape("attack_surface"), "list")
        self.assertEqual(ctx.section_shape("secrets"), "scalar")
        self.assertEqual(ctx.section_shape("auth_layer"), "scalar")

    def test_core_sections_without_recipe(self):
        self.assertEqual(self._ctx(None).section_shape("secrets"), "scalar")

    def test_bags_of_the_current_recipe(self):
        ctx = self._ctx("symfony")
        self.assertEqual(ctx.section_shape("recon_bags.stack.symfony.authenticators"), "list")
        self.assertEqual(ctx.section_shape("recon_bags.stack.symfony.firewalls"), "scalar")
        self.assertEqual(ctx.section_shape("recon_bags.addon.easyadmin.crud_controllers"), "list")
        lv = self._ctx("laravel")
        self.assertEqual(lv.section_shape("recon_bags.stack.laravel.graphql_resolvers"), "list")
        self.assertEqual(lv.section_shape("recon_bags.stack.laravel.middleware_groups"), "scalar")

    def test_unknown_paths(self):
        ctx = self._ctx("symfony")
        for path in (
            "recon_bags.stack.symfony.no_such_bag",
            "recon_bags.stack.laravel.policies",   # another recipe's bag
            "framework_specific.voters",            # pre-rename layout
            "recon_bags.stack.symfony",
            "no_such_core_section",
        ):
            with self.subTest(path=path):
                self.assertIsNone(ctx.section_shape(path))

    def test_unusable_recipe_used_is_silent(self):
        for recipe in ("no_such_recipe", "../symfony", "recipes.symfony", "generic_php", None):
            with self.subTest(recipe=recipe):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    shape = self._ctx(recipe).section_shape("recon_bags.stack.symfony.voters")
                self.assertIsNone(shape)
                self.assertEqual(err.getvalue(), "")

    def test_existing_recipe_failing_import_warns_once(self):
        ctx = self._ctx("symfony")
        err = io.StringIO()
        with mock.patch.dict(sys.modules, {"recon.recipes.symfony": None}), \
                contextlib.redirect_stderr(err):
            shapes = [ctx.section_shape("recon_bags.stack.symfony.firewalls") for _ in range(3)]
            self.assertEqual(ctx.scalar_source_files("recon_bags.stack.symfony.firewalls"), [])
        self.assertEqual(shapes, [None, None, None])
        lines = [ln for ln in err.getvalue().splitlines() if ln]
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("Warning: recipe schema 'symfony' failed to import (", lines[0])
        self.assertIn("section shapes fall back to the legacy rule", lines[0])

    def test_failing_import_falls_back_to_legacy_rule(self):
        ctx = pw.ParsedContext(frontmatter={"recipe_used": "symfony"}, sections={"recon_bags": {
            "stack": {"symfony": {"firewalls": {
                "status": "ok", "items": [], "source_files": ["config/packages/security.yaml"],
            }}}}})
        with mock.patch.dict(sys.modules, {"recon.recipes.symfony": None}), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ctx.scalar_source_files("recon_bags.stack.symfony.firewalls"), [])


class ShapeDrivenSourceFilesTests(unittest.TestCase):
    """`source_files` route by the schema's shape, not by the presence of `items`."""

    _SECRETS = {
        "hybrid": textwrap.dedent("""\
            status: ok
            data:
              hardcoded_count: 1
            items:
              - file: config/app.php
                line: 3
            source_files:
              - .env
              - .env.dist
        """).strip(),
        "old_items_only": textwrap.dedent("""\
            status: ok
            items:
              - file: .env
                line: 4
              - file: .env.dist
                line: 2
        """).strip(),
        "new_data_only": textwrap.dedent("""\
            status: ok
            data:
              hardcoded_secrets:
                - file: .env
                  line: 4
                  key: APP_SECRET
                  is_real_secret: true
                  severity: high
            source_files:
              - .env
              - .env.dist
        """).strip(),
    }

    def test_secrets_files_reach_w1_w4_winf_in_every_shape(self):
        for variant, body in self._SECRETS.items():
            with self.subTest(variant=variant):
                files = _plan_files(secrets=body)
                for wave in ("W1", "W4", "WINF"):
                    self.assertIn(".env", files[wave], f"{variant}: .env missing in {wave}")
                    self.assertIn(".env.dist", files[wave], f"{variant}: .env.dist missing in {wave}")

    def test_secrets_in_w1_section_paths(self):
        w1 = next(w for w in pw.WAVES if w.wave_id == "W1")
        self.assertIn("secrets", w1.relevant_section_paths)

    def test_list_section_source_files_not_routed(self):
        matrix = _bag("symfony", "routes_authz_matrix", """\
            status: ok
            items:
              - route: home
                file: src/Controller/HomeController.php
            source_files:
              - config/packages/security.yaml
        """)
        files = _plan_files(recon_bags=matrix)
        self.assertIn("src/Controller/HomeController.php", files["W2"])
        for wave, fs in files.items():
            with self.subTest(wave=wave):
                self.assertNotIn("config/packages/security.yaml", fs)

    def test_list_bag_without_items_key_does_not_route_source_files(self):
        auth = _bag("symfony", "authenticators", """\
            status: partial
            reason: "config_uninterpreted: security: no_console"
            source_files:
              - config/packages/security.yaml
        """)
        p = _build_context(recon_bags=auth)
        try:
            ctx = pw.parse_context(p)
            self.assertEqual(ctx.scalar_source_files("recon_bags.stack.symfony.authenticators"), [])
        finally:
            p.unlink()

    def test_unknown_shape_keeps_the_legacy_rule(self):
        sections = {"framework_specific": {"voters": {
            "status": "ok", "source_files": ["config/packages/security.yaml"],
        }}, "recon_bags": {"stack": {"symfony": {"firewalls": {
            "status": "ok", "items": [], "source_files": ["config/packages/security.yaml"],
        }}}}}
        legacy = pw.ParsedContext(frontmatter={}, sections=sections)
        self.assertEqual(legacy.scalar_source_files("framework_specific.voters"),
                         ["config/packages/security.yaml"])
        self.assertEqual(legacy.scalar_source_files("recon_bags.stack.symfony.firewalls"), [])
        # The same payload under a loadable recipe is scalar: its files route.
        typed = pw.ParsedContext(frontmatter={"recipe_used": "symfony"}, sections=sections)
        self.assertEqual(typed.scalar_source_files("recon_bags.stack.symfony.firewalls"),
                         ["config/packages/security.yaml"])


class AppFallbackExcludeTests(unittest.TestCase):
    _SURFACE = textwrap.dedent("""\
        status: ok
        items:
          - kind: http_route
            identifier: legacy_page
            handler: App\\Controller\\Legacy\\OldController::index
            file: ""
          - kind: http_route
            identifier: home
            handler: App\\Controller\\HomeController::index
            file: ""
    """).strip()

    def test_excluded_fallback_path_not_routed_but_route_stays_visible(self):
        p = _build_context(attack_surface=self._SURFACE, exclude_paths_user=("src/Controller/Legacy",))
        try:
            plan = pw.build_plan(pw.parse_context(p), plugin_root=PLUGIN_ROOT, exploratory=True)
        finally:
            p.unlink()
        all_files = {f for s in plan for f in s["target_files"]}
        self.assertNotIn("src/Controller/Legacy/OldController.php", all_files)
        self.assertIn("src/Controller/HomeController.php", all_files)
        w1 = next(s for s in plan if s["wave_id"] == "W1")
        self.assertIn("legacy_page", w1["entry_points_in_scope"])
        self.assertIn("home", w1["entry_points_in_scope"])

    def test_without_exclude_the_old_fallback_still_routes(self):
        files = _plan_files(attack_surface=self._SURFACE)
        self.assertIn("src/Controller/Legacy/OldController.php", files["W1"])
        self.assertIn("src/Controller/HomeController.php", files["W1"])

    def test_non_app_and_service_id_handlers_route_no_file(self):
        surface = textwrap.dedent("""\
            status: ok
            items:
              - kind: http_route
                identifier: vendor_page
                handler: Acme\\Bundle\\Controller\\PageController::show
                file: ""
              - kind: http_route
                identifier: _preview_error
                handler: error_controller::preview
                file: ""
        """).strip()
        p = _build_context(attack_surface=surface)
        try:
            plan = pw.build_plan(pw.parse_context(p), plugin_root=PLUGIN_ROOT, exploratory=True)
        finally:
            p.unlink()
        all_files = {f for s in plan for f in s["target_files"]}
        self.assertFalse({f for f in all_files if f.startswith(("Acme/", "error_controller"))}, all_files)
        w1 = next(s for s in plan if s["wave_id"] == "W1")
        self.assertIn("vendor_page", w1["entry_points_in_scope"])
        self.assertIn("_preview_error", w1["entry_points_in_scope"])


class SanityPlannerParityTests(unittest.TestCase):
    """For every file-less entry item sanity and the planner agree: the planner
    routes it exactly when sanity does not report it, unless the user excluded
    its file — then neither routes nor reports it."""

    def test_entry_items_agree(self):
        handlers = {
            "app_routed": ("App\\Controller\\HomeController::index", "routed"),
            "app_excluded": ("App\\Controller\\Legacy\\OldController::index", "excluded"),
            "app_not_on_disk": ("App\\Controller\\GoneController::index", "reported"),
            "vendor_fqn": ("Acme\\Bundle\\Controller\\PageController::show", "reported"),
            "service_id": ("acme.controller.preview", "reported"),
        }
        items = "".join(
            f"  - kind: http_route\n    identifier: {name}\n    handler: {h}\n    file: \"\"\n"
            for name, (h, _) in handlers.items()
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("src/Controller/HomeController.php", "src/Controller/Legacy/OldController.php"):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("<?php\n", encoding="utf-8")
            ctx_path = _build_context(attack_surface=f"status: ok\nitems:\n{items}".rstrip(),
                                      exclude_paths_user=("src/Controller/Legacy",))
            try:
                text = ctx_path.read_text(encoding="utf-8")
                ctx = pw.parse_context(ctx_path, project_root=root)
            finally:
                ctx_path.unlink()
            res = pw.vc.ValidationResult()
            pw.vc._check_entry_files(root, pw.vc._section_payloads(text), ctx.stack, ctx.user_exclude, res)
            routed = {f for s in pw.build_plan(ctx, plugin_root=PLUGIN_ROOT) for f in s["target_files"]}
        reported_text = " ".join(res.warnings) + " ".join(g["reason"] for g in res.gaps)
        for name, (handler, expected) in handlers.items():
            with self.subTest(item=name):
                cls = handler.split("::", 1)[0]
                legacy = pw.vc.legacy_app_fqn_path(cls, "symfony")
                state = {
                    (True, False): "reported",
                    (False, True): "routed",
                    (False, False): "excluded",
                }.get((cls in reported_text, legacy is not None and legacy in routed), "both")
                self.assertEqual(state, expected)

    def test_entry_sections_are_routed_by_a_focused_wave(self):
        for path in pw.vc.ENTRY_SECTION_PATHS:
            parts = path.split(".")
            stacks = [parts[2]] if parts[0] == "recon_bags" else ["symfony", "laravel"]
            for stack in stacks:
                with self.subTest(path=path, stack=stack):
                    self.assertTrue(
                        any(path in pw.resolved_section_paths(w, stack) for w in pw.WAVES),
                        f"{path} is an entry section sanity trusts the planner to route",
                    )


class FallbackPathExistenceTests(unittest.TestCase):
    """A file-less `App\\` handler's conventional path is routed only when it
    exists under a known project root; without a root it stays unchecked."""

    _SURFACE = (
        "status: ok\nitems:\n"
        "  - kind: http_route\n    identifier: home\n"
        "    handler: App\\Controller\\HomeController::index\n    file: \"\"\n"
        "  - kind: http_route\n    identifier: ghost\n"
        "    handler: App\\Ghost\\GhostController::index\n    file: \"\""
    )
    _HOME = "src/Controller/HomeController.php"
    _GHOST = "src/Ghost/GhostController.php"

    def _project(self, td: str) -> Path:
        root = Path(td) / "project"
        (root / self._HOME).parent.mkdir(parents=True)
        (root / self._HOME).write_text("<?php\n", encoding="utf-8")
        (root / "composer.json").write_text("{}", encoding="utf-8")
        return root

    def _routed(self, ctx_path: Path, project_root: Optional[Path]) -> set[str]:
        ctx = pw.parse_context(ctx_path, project_root=project_root)
        return {f for s in pw.build_plan(ctx, plugin_root=PLUGIN_ROOT) for f in s["target_files"]}

    def _cli_routed(self, argv: list[str]) -> tuple[int, set[str]]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = pw.main([*argv, "--plugin-root", str(PLUGIN_ROOT)])
        if rc != 0:
            return rc, set()
        return rc, {f for s in json.loads(out.getvalue()) for f in s["target_files"]}

    def test_absent_path_is_dropped_only_with_a_project_root(self):
        ctx_path = _build_context(attack_surface=self._SURFACE)
        try:
            with tempfile.TemporaryDirectory() as td:
                root = self._project(td)
                with_root = self._routed(ctx_path, root)
                self.assertIn(self._HOME, with_root)
                self.assertNotIn(self._GHOST, with_root)
            self.assertLessEqual({self._HOME, self._GHOST}, self._routed(ctx_path, None))
        finally:
            ctx_path.unlink()

    def test_cli_project_root_flag_and_inference(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._project(td)
            outside = _build_context(attack_surface=self._SURFACE)
            try:
                rc, routed = self._cli_routed([str(outside), "--project-root", str(root)])
                self.assertEqual((rc, self._GHOST in routed, self._HOME in routed), (0, False, True))
                rc, routed = self._cli_routed([str(outside)])
                self.assertEqual((rc, self._GHOST in routed), (0, True))
                rc, _ = self._cli_routed([str(outside), "--project-root", str(root / "missing")])
                self.assertEqual(rc, 2)
                review = root / "security-review-x"
                review.mkdir()
                inside = review / "CONTEXT.md"
                inside.write_text(outside.read_text(encoding="utf-8"), encoding="utf-8")
                rc, routed = self._cli_routed([str(inside)])
                self.assertEqual((rc, self._GHOST in routed, self._HOME in routed), (0, False, True))
            finally:
                outside.unlink()


class VendorPackageRoutingTests(unittest.TestCase):
    def _surface(self, package: Optional[str]) -> str:
        pkg = f"\n    package: {package}" if package is not None else ""
        return (
            "status: ok\nitems:\n"
            "  - kind: http_route\n    identifier: health\n"
            "    handler: Acme\\HealthBundle\\Controller\\HealthController::check\n"
            f"    file: vendor/acme/health-bundle/src/Controller/HealthController.php{pkg}"
        )

    _FILE = "vendor/acme/health-bundle/src/Controller/HealthController.php"

    def test_labelled_third_party_package_is_routed(self):
        files = _plan_files(attack_surface=self._surface("acme/health-bundle"))
        self.assertIn(self._FILE, files["W1"])
        self.assertIn(self._FILE, files["WINF"])

    def test_framework_core_and_unlabelled_vendor_files_are_dropped(self):
        for package in ("symfony/framework-bundle", None, '""'):
            with self.subTest(package=package):
                files = _plan_files(attack_surface=self._surface(package))
                self.assertFalse(any(self._FILE in fs for fs in files.values()))

    def test_include_vendor_keeps_everything(self):
        for package in ("symfony/framework-bundle", None):
            with self.subTest(package=package):
                files = _plan_files(attack_surface=self._surface(package), include_vendor=True)
                self.assertIn(self._FILE, files["W1"])

    def test_vendor_entry_allowed(self):
        allowed = pw._vendor_entry_allowed
        self.assertTrue(allowed({"package": "acme/security-bundle"}))
        for package in ("symfony/security-http", "laravel/framework", "illuminate/routing", "", None, 3):
            with self.subTest(package=package):
                self.assertFalse(allowed({"package": package}))
        self.assertFalse(allowed({}))

    def test_label_does_not_exempt_tests_or_scope(self):
        surface = (
            "status: ok\nitems:\n"
            "  - kind: http_route\n    identifier: t\n"
            "    file: tests/Fixtures/AuthController.php\n    package: acme/x"
        )
        files = _plan_files(attack_surface=surface)
        self.assertFalse(any("tests/Fixtures/AuthController.php" in fs for fs in files.values()))


class ErrorHandlerRoutingTests(unittest.TestCase):
    def test_error_handler_reaches_w1_w3_winf_only(self):
        surface = textwrap.dedent("""\
            status: ok
            items:
              - kind: error_handler
                surface_type: entry
                identifier: framework.error_controller
                handler: Acme\\ErrorBundle\\Controller\\ErrorController::show
                file: vendor/acme/error-bundle/src/Controller/ErrorController.php
                package: acme/error-bundle
                source: console:debug_config
                methods: []
                guards: []
                line: 0
        """).strip()
        p = _build_context(attack_surface=surface, **_ALL_WAVES_TRIGGERS)
        try:
            plan = pw.build_plan(pw.parse_context(p), plugin_root=PLUGIN_ROOT, exploratory=True)
        finally:
            p.unlink()
        files = _files_by_wave(plan)
        self.assertEqual(set(files), {"W1", "W2", "W3", "W4", "W5", "W6", "WINF", "WBACK", "WSWEEP"})
        target = "vendor/acme/error-bundle/src/Controller/ErrorController.php"
        for wave in ("W1", "W3", "WINF", "WSWEEP"):
            self.assertIn(target, files[wave], wave)
        for wave in ("W2", "W4", "W5", "W6"):
            self.assertNotIn(target, files[wave], wave)
        eps = {s["wave_id"]: s["entry_points_in_scope"] for s in plan}
        self.assertIn("framework.error_controller", eps["W1"])
        self.assertIn("framework.error_controller", eps["W3"])
        self.assertNotIn("framework.error_controller", eps["W2"])


class NewBagRoutingTests(unittest.TestCase):
    def _waves_with(self, target: str, **kwargs) -> set[str]:
        files = _plan_files(**_ALL_WAVES_TRIGGERS, **kwargs)
        return {w for w, fs in files.items() if target in fs}

    def test_graphql_resolvers_reach_w1_w2_winf(self):
        for stack in ("symfony", "laravel"):
            with self.subTest(stack=stack):
                root = "src" if stack == "symfony" else "app"
                bag = _bag(stack, "graphql_resolvers", f"""\
                    status: ok
                    items:
                      - file: {root}/GraphQL/Query/OrderQuery.php
                        rule: webonyx_signature
                """)
                waves = self._waves_with(f"{root}/GraphQL/Query/OrderQuery.php",
                                         framework=stack, recipe=stack, recon_bags=bag)
                self.assertEqual(waves, {"W1", "W2", "WINF", "WSWEEP"})

    def test_many_resolvers_autosplit_on_opus(self):
        items = "\n".join(
            f"  - file: src/GraphQL/Resolver/R{i:03d}.php\n    rule: webonyx_signature"
            for i in range(120)
        )
        bag = _bag("symfony", "graphql_resolvers", f"status: ok\nitems:\n{items}")
        p = _build_context(recon_bags=bag)
        try:
            plan = pw.build_plan(pw.parse_context(p), plugin_root=PLUGIN_ROOT)
        finally:
            p.unlink()
        w1 = [s for s in plan if s["wave_id"] == "W1"]
        # 120 resolvers + the default auth_layer / secrets source files.
        self.assertEqual(len(w1), 3)
        self.assertTrue(all(s["model"] == "opus" and len(s["target_files"]) <= pw.OPUS_SPLIT for s in w1))
        routed = {f for s in w1 for f in s["target_files"]}
        self.assertEqual(sum(f.startswith("src/GraphQL/Resolver/") for f in routed), 120)

    def test_authenticators_reach_w1_and_winf_only(self):
        bag = _bag("symfony", "authenticators", """\
            status: ok
            items:
              - class: App\\Security\\ApiTokenAuthenticator
                file: src/Security/ApiTokenAuthenticator.php
                line: 12
                firewalls: [api]
                origin: both
              - class: Acme\\SecurityBundle\\Authenticator\\HeaderAuthenticator
                file: vendor/acme/security-bundle/src/Authenticator/HeaderAuthenticator.php
                line: 9
                firewalls: [api]
                origin: security_config
                package: acme/security-bundle
        """)
        for target in ("src/Security/ApiTokenAuthenticator.php",
                       "vendor/acme/security-bundle/src/Authenticator/HeaderAuthenticator.php"):
            with self.subTest(target=target):
                self.assertEqual(self._waves_with(target, recon_bags=bag), {"W1", "WINF", "WSWEEP"})

    def test_previously_unrouted_bags(self):
        cases = (
            ("symfony", "serializer_groups", "src/Dto/OrderView.php", {"W4", "WINF", "WBACK", "WSWEEP"}),
            ("symfony", "doctrine_listeners", "src/EventListener/AuditListener.php", {"W4", "WINF", "WSWEEP"}),
            ("laravel", "service_providers", "app/Providers/AuthServiceProvider.php", {"W1", "WINF", "WSWEEP"}),
        )
        for stack, key, target, expected in cases:
            with self.subTest(bag=key):
                bag = _bag(stack, key, f"status: ok\nitems:\n  - file: {target}")
                self.assertEqual(
                    self._waves_with(target, framework=stack, recipe=stack, recon_bags=bag), expected,
                )


# ---------------------------------------------------------------------------
# WBACK / WSWEEP (exploratory second perspective and second pass).
# ---------------------------------------------------------------------------

_SINK_SECTIONS = {
    "data_access": "status: ok\nitems:\n  - kind: raw_sql\n    file: src/Repo/OrderRepo.php",
    "output_renderers": "status: ok\nitems:\n  - kind: template\n    file: templates/home.html.twig",
    "serialization": "status: ok\nitems:\n  - kind: unserialize\n    file: src/Cache/Store.php",
    "file_operations": "status: ok\nitems:\n  - kind: file_op\n    file: src/Service/Upload.php",
    "http_clients": "status: ok\nitems:\n  - kind: http_client\n    file: src/Client/Fetch.php",
}
_NO_SINKS = {name: "status: none" for name in _SINK_SECTIONS}


def _plan_for(sections: dict[str, str], **kwargs) -> list[dict]:
    p = _build_context(**sections)
    try:
        return pw.build_plan(pw.parse_context(p), plugin_root=PLUGIN_ROOT, **kwargs)
    finally:
        p.unlink()


def _wave_ids(plan: list[dict]) -> list[str]:
    out: list[str] = []
    for s in plan:
        if s["wave_id"] not in out:
            out.append(s["wave_id"])
    return out


class BackwardAndSweepWaveTests(unittest.TestCase):
    def test_not_in_waves_table(self):
        ids = {w.wave_id for w in pw.WAVES}
        self.assertFalse(ids & {"WBACK", "WSWEEP"})

    def test_absent_without_exploratory(self):
        plan = _plan_for(_SINK_SECTIONS)
        self.assertFalse({"WBACK", "WSWEEP"} & {s["wave_id"] for s in plan})

    def test_both_present_with_exploratory_on_opus(self):
        for all_opus in (False, True):
            with self.subTest(all_opus=all_opus):
                plan = _plan_for(_SINK_SECTIONS, exploratory=True, all_opus=all_opus)
                for wave in ("WBACK", "WSWEEP"):
                    sl = [s for s in plan if s["wave_id"] == wave]
                    self.assertTrue(sl, wave)
                    self.assertEqual({s["model"] for s in sl}, {"opus"})

    def test_flags_disable_each_separately(self):
        base = {s["wave_id"] for s in _plan_for(_SINK_SECTIONS, exploratory=True)}
        self.assertLessEqual({"WINF", "WBACK", "WSWEEP"}, base)
        no_back = {s["wave_id"] for s in _plan_for(_SINK_SECTIONS, exploratory=True, backward=False)}
        self.assertEqual(base - no_back, {"WBACK"})
        no_sweep = {s["wave_id"] for s in _plan_for(_SINK_SECTIONS, exploratory=True, sweep=False)}
        self.assertEqual(base - no_sweep, {"WSWEEP"})
        neither = {s["wave_id"] for s in _plan_for(_SINK_SECTIONS, exploratory=True,
                                                   backward=False, sweep=False)}
        self.assertEqual(base - neither, {"WBACK", "WSWEEP"})

    def test_cli_flags(self):
        p = _build_context(**_SINK_SECTIONS)
        try:
            def waves(*extra: str) -> set[str]:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = pw.main([str(p), f"--plugin-root={PLUGIN_ROOT}", "--exploratory", *extra])
                self.assertEqual(rc, 0)
                return {s["wave_id"] for s in json.loads(buf.getvalue())}
            self.assertLessEqual({"WBACK", "WSWEEP"}, waves())
            self.assertNotIn("WBACK", waves("--no-backward"))
            self.assertIn("WSWEEP", waves("--no-backward"))
            self.assertNotIn("WSWEEP", waves("--no-sweep"))
            self.assertIn("WBACK", waves("--no-sweep"))
        finally:
            p.unlink()

    def test_wback_takes_only_sink_sections(self):
        sections = dict(_SINK_SECTIONS)
        sections["attack_surface"] = (
            "status: ok\nitems:\n  - kind: http_route\n    file: src/Controller/Home.php\n    identifier: r"
        )
        sections["fintech_markers"] = "status: ok\nitems:\n  - kind: fintech\n    file: src/Payment/Ledger.php"
        plan = _plan_for(sections, exploratory=True)
        back = _files_by_wave(plan)["WBACK"]
        self.assertEqual(back, {
            "src/Repo/OrderRepo.php", "templates/home.html.twig", "src/Cache/Store.php",
            "src/Service/Upload.php", "src/Client/Fetch.php",
        })
        self.assertIn("src/Controller/Home.php", _files_by_wave(plan)["WINF"])

    def test_wback_follows_concept_bags(self):
        bag = _bag("symfony", "serializer_groups", "status: ok\nitems:\n  - file: src/Dto/OrderView.php")
        plan = _plan_for({**_NO_SINKS, "recon_bags": bag}, exploratory=True)
        self.assertEqual(_files_by_wave(plan)["WBACK"], {"src/Dto/OrderView.php"})

    def test_no_sink_files_no_wback(self):
        plan = _plan_for(_NO_SINKS, exploratory=True)
        ids = {s["wave_id"] for s in plan}
        self.assertNotIn("WBACK", ids)
        self.assertIn("WSWEEP", ids)

    def test_wback_themes_union_and_entry_points(self):
        sections = {**_SINK_SECTIONS, "attack_surface": (
            "status: ok\nitems:\n  - kind: http_route\n    file: src/Controller/Home.php\n    identifier: r1"
        )}
        plan = _plan_for(sections, exploratory=True)
        back = next(s for s in plan if s["wave_id"] == "WBACK")
        winf = next(s for s in plan if s["wave_id"] == "WINF")
        self.assertEqual({t for w in pw.WAVES for t in w.themes}, set(back["themes"]))
        self.assertEqual(back["themes"], winf["themes"])
        self.assertEqual(back["entry_points_in_scope"], winf["entry_points_in_scope"])
        self.assertIn("r1", back["entry_points_in_scope"])

    def test_wback_splits_on_opus_limit(self):
        items = "\n".join(
            f"  - kind: raw_sql\n    file: src/Repo/R{i:03d}.php" for i in range(120)
        )
        plan = _plan_for({**_NO_SINKS, "data_access": f"status: ok\nitems:\n{items}"}, exploratory=True)
        back = [s for s in plan if s["wave_id"] == "WBACK"]
        self.assertEqual([s["slice_id"] for s in back], ["WBACK_PART1", "WBACK_PART2", "WBACK_PART3"])
        self.assertTrue(all(len(s["target_files"]) <= pw.OPUS_SPLIT for s in back))
        self.assertEqual(sum(len(s["target_files"]) for s in back), 120)

    def test_wsweep_mirrors_winf_parts(self):
        items = "\n".join(
            f"  - kind: http_route\n    file: src/Controller/C{i}.php\n    identifier: r{i}"
            for i in range(197)
        )
        plan = _plan_for({"attack_surface": f"status: ok\nitems:\n{items}"}, exploratory=True)
        winf = [s for s in plan if s["wave_id"] == "WINF"]
        sweep = [s for s in plan if s["wave_id"] == "WSWEEP"]
        self.assertGreater(len(winf), 1)
        self.assertEqual([s["target_files"] for s in sweep], [s["target_files"] for s in winf])
        self.assertEqual([s["slice_id"] for s in sweep],
                         [f"WSWEEP_PART{i}" for i in range(1, len(winf) + 1)])
        self.assertEqual({s["model"] for s in sweep}, {"opus"})
        self.assertEqual({s["model"] for s in winf}, {"sonnet"})
        self.assertEqual(sweep[0]["entry_points_in_scope"], winf[0]["entry_points_in_scope"])

    def test_wsweep_empty_winf_gives_one_empty_slice(self):
        p = _build_context()
        try:
            ctx = pw.parse_context(p)
            with mock.patch.object(pw, "_wave_target_files", return_value=[]):
                plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, exploratory=True)
        finally:
            p.unlink()
        winf = [s for s in plan if s["wave_id"] == "WINF"]
        sweep = [s for s in plan if s["wave_id"] == "WSWEEP"]
        self.assertEqual([s["target_files"] for s in winf], [[]])
        self.assertEqual([s["target_files"] for s in sweep], [[]])

    def test_no_wsweep_when_scope_glob_leaves_winf_empty(self):
        p = _build_context()
        try:
            ctx = pw.parse_context(p)
            plan = pw.build_plan(ctx, plugin_root=PLUGIN_ROOT, exploratory=True,
                                 scope_glob="nothing/matches/**")
        finally:
            p.unlink()
        self.assertFalse([s for s in plan if s["wave_id"] == "WSWEEP"])
        self.assertFalse([s for s in plan if s["wave_id"] == "WBACK"])

    def test_pass_field_on_every_slice(self):
        plan = _plan_for({**_ALL_WAVES_TRIGGERS, **_SINK_SECTIONS}, exploratory=True,
                         recon_gaps=[_gaps_item("a", ["src/Gap.php"])])
        self.assertTrue({"WGAP", "WBACK", "WSWEEP", "WINF"} <= {s["wave_id"] for s in plan})
        for s in plan:
            self.assertEqual(s["pass"], 2 if s["wave_id"] == "WSWEEP" else 1, s["slice_id"])

    def test_slice_order(self):
        plan = _plan_for({**_ALL_WAVES_TRIGGERS, **_SINK_SECTIONS}, exploratory=True,
                         recon_gaps=[_gaps_item("a", ["src/Gap.php"])])
        order = _wave_ids(plan)
        self.assertEqual(order[-4:], ["WINF", "WGAP", "WBACK", "WSWEEP"])
        # slices of a wave are contiguous
        self.assertEqual(len(order), len({s["wave_id"] for s in plan}))

    def test_scope_glob_narrows_both(self):
        plan = _plan_for(_SINK_SECTIONS, exploratory=True, scope_glob="src/Repo/*")
        self.assertEqual(_files_by_wave(plan)["WBACK"], {"src/Repo/OrderRepo.php"})
        self.assertEqual(_files_by_wave(plan)["WSWEEP"], _files_by_wave(plan)["WINF"])
        self.assertLessEqual(_files_by_wave(plan)["WSWEEP"], {"src/Repo/OrderRepo.php"})

    def test_wgap_ignores_wback_files(self):
        plan = _plan_for(_SINK_SECTIONS, exploratory=True,
                         recon_gaps=[_gaps_item("a", ["src/Repo/OrderRepo.php", "src/Gap.php"])])
        gap = _files_by_wave(plan).get("WGAP", set())
        self.assertEqual(gap, {"src/Gap.php"})


class BagRoutingStructureTests(unittest.TestCase):
    """Every recipe bag is routed by a focused wave or explicitly refused."""

    @staticmethod
    def _schema_paths() -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for recipe in pw.available_recipes():
            schema = getattr(importlib.import_module(f"recon.recipes.{recipe}"), "RECON_BAGS_SCHEMA", None)
            paths = out.setdefault(recipe, set())
            for kind, names in (schema or {}).items():
                for name, bags in names.items():
                    paths.update(f"recon_bags.{kind}.{name}.{key}" for key in bags)
        return out

    def test_every_schema_bag_is_routed_or_listed_as_unrouted(self):
        for recipe, paths in self._schema_paths().items():
            routed = {p for w in pw.WAVES for p in pw.resolved_section_paths(w, recipe)}
            for path in sorted(paths):
                with self.subTest(recipe=recipe, bag=path):
                    self.assertTrue(
                        path in routed or path in pw.UNROUTED_BAGS,
                        f"{path}: add it to CONCEPT_RESOLVERS or UNROUTED_BAGS",
                    )

    def test_every_resolver_path_exists_in_its_recipe_schema(self):
        schemas = self._schema_paths()
        for (stack, concept), paths in pw.CONCEPT_RESOLVERS.items():
            self.assertIn(stack, schemas, f"CONCEPT_RESOLVERS names unknown recipe {stack!r}")
            for path in paths:
                with self.subTest(stack=stack, concept=concept, path=path):
                    self.assertIn(path, schemas[stack])

    def test_every_resolver_concept_is_consumed_by_a_focused_wave(self):
        used = {c for w in pw.WAVES for c in w.relevant_concepts}
        for (stack, concept) in pw.CONCEPT_RESOLVERS:
            with self.subTest(stack=stack, concept=concept):
                self.assertIn(concept, used)

    def test_unrouted_bags_exist_and_are_not_routed(self):
        schemas = self._schema_paths()
        for path, reason in pw.UNROUTED_BAGS.items():
            with self.subTest(bag=path):
                self.assertTrue(reason)
                owners = [r for r, ps in schemas.items() if path in ps]
                self.assertTrue(owners, f"{path} is in no recipe schema — stale entry")
                for recipe in owners:
                    routed = {p for w in pw.WAVES for p in pw.resolved_section_paths(w, recipe)}
                    self.assertNotIn(path, routed, f"{path} is routed — drop it from UNROUTED_BAGS")


if __name__ == "__main__":
    unittest.main()
