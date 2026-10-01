"""Unit + smoke tests for bin/recon/recipes/laravel.py."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN_BIN = Path(__file__).resolve().parent.parent
PLUGIN_ROOT = PLUGIN_BIN.parent
sys.path.insert(0, str(PLUGIN_BIN))

from recon.recipes import laravel  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "laravel_minimal"
GRAPHQL_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "laravel_graphql"


def _php_available() -> bool:
    return shutil.which("php") is not None


# ---------------------------------------------------------------------------
# detect()
# ---------------------------------------------------------------------------


class DetectTests(unittest.TestCase):
    def test_detect_on_fixture_high_confidence(self):
        match = laravel.detect(FIXTURES)
        self.assertIsNotNone(match)
        self.assertEqual(match.name, "laravel")
        self.assertGreaterEqual(match.confidence, 0.7)
        self.assertEqual(match.version, "^10.0")

    def test_detect_returns_none_on_empty_dir(self):
        empty = Path(tempfile.mkdtemp())
        self.assertIsNone(laravel.detect(empty))

    def test_detect_partial_signals(self):
        """Just composer.json + laravel/framework — confidence above 0 but below 0.7."""
        root = Path(tempfile.mkdtemp())
        (root / "composer.json").write_text(
            json.dumps({"require": {"laravel/framework": "^10.0"}}),
            encoding="utf-8",
        )
        match = laravel.detect(root)
        self.assertIsNotNone(match)
        self.assertEqual(match.confidence, 0.4)

    def test_detect_full_signals(self):
        root = Path(tempfile.mkdtemp())
        (root / "composer.json").write_text(
            json.dumps({"require": {"laravel/framework": "^10.0"}}),
            encoding="utf-8",
        )
        (root / "artisan").write_text("<?php", encoding="utf-8")
        (root / "config").mkdir()
        (root / "config" / "app.php").write_text("<?php return [];", encoding="utf-8")
        (root / "app").mkdir()
        (root / "app" / "Models").mkdir()
        match = laravel.detect(root)
        self.assertEqual(match.confidence, 1.0)


# ---------------------------------------------------------------------------
# Helpers (route parser, alias parser, kind filters)
# ---------------------------------------------------------------------------


class RouteParserTests(unittest.TestCase):
    def test_parse_use_aliases_simple(self):
        text = "<?php\nuse App\\Http\\Controllers\\Foo;\nuse App\\Models\\Bar as Baz;\n"
        out = laravel._parse_use_aliases(text)
        self.assertEqual(out["Foo"], "App\\Http\\Controllers\\Foo")
        self.assertEqual(out["Baz"], "App\\Models\\Bar")

    def test_parse_use_aliases_group(self):
        text = "<?php\nuse App\\Http\\Controllers\\{Foo, Bar as B};\n"
        out = laravel._parse_use_aliases(text)
        self.assertEqual(out["Foo"], "App\\Http\\Controllers\\Foo")
        self.assertEqual(out["B"], "App\\Http\\Controllers\\Bar")

    def test_parse_routes_array_target(self):
        web = FIXTURES / "routes" / "web.php"
        items = laravel._parse_routes_file(web, FIXTURES)
        # 5 Route::* calls (get/, get/posts/{id}, post/posts/{id}, get/legacy, get/closure)
        self.assertEqual(len(items), 5)
        # Find the get / route
        idx = next(i for i in items if i["uri"] == "/")
        self.assertEqual(idx["controller"], "App\\Http\\Controllers\\HomeController")
        self.assertEqual(idx["method"], "index")
        self.assertEqual(idx["target_kind"], "controller")

    def test_parse_routes_resource_bare_class(self):
        api = FIXTURES / "routes" / "api.php"
        items = laravel._parse_routes_file(api, FIXTURES)
        resource = next(i for i in items if i["verb"] == "resource")
        self.assertEqual(resource["controller"], "App\\Http\\Controllers\\PostController")
        self.assertIsNone(resource["method"])  # resource → many actions
        self.assertEqual(resource["target_kind"], "controller")
        self.assertEqual(resource["uri"], "posts")

    def test_parse_routes_invokable_controller(self):
        api = FIXTURES / "routes" / "api.php"
        items = laravel._parse_routes_file(api, FIXTURES)
        invoke = next(i for i in items if i["uri"] == "/report")
        self.assertEqual(invoke["controller"], "App\\Http\\Controllers\\InvokeReportController")
        self.assertEqual(invoke["method"], "__invoke")
        self.assertEqual(invoke["target_kind"], "controller")

    def test_parse_routes_match_with_methods_array(self):
        api = FIXTURES / "routes" / "api.php"
        items = laravel._parse_routes_file(api, FIXTURES)
        match = next(i for i in items if i["verb"] == "match")
        # URI must NOT be "get" or "post" (those are inside the methods array).
        self.assertEqual(match["uri"], "/sync")
        self.assertEqual(match["controller"], "App\\Http\\Controllers\\UserController")
        self.assertEqual(match["method"], "sync")

    def test_parse_routes_legacy_string_target(self):
        web = FIXTURES / "routes" / "web.php"
        items = laravel._parse_routes_file(web, FIXTURES)
        legacy = next(i for i in items if i["uri"] == "/legacy")
        self.assertEqual(legacy["controller"], "App\\Http\\Controllers\\HomeController")
        self.assertEqual(legacy["method"], "legacy")
        self.assertEqual(legacy["target_kind"], "controller")

    def test_parse_routes_closure_target(self):
        web = FIXTURES / "routes" / "web.php"
        items = laravel._parse_routes_file(web, FIXTURES)
        closure = next(i for i in items if i["uri"] == "/closure")
        self.assertIsNone(closure["controller"])
        self.assertIsNone(closure["method"])
        self.assertEqual(closure["target_kind"], "closure")

    def test_resolve_controller_file_psr4(self):
        rel = laravel._resolve_controller_file(
            "App\\Http\\Controllers\\HomeController", FIXTURES,
        )
        self.assertEqual(rel, "app/Http/Controllers/HomeController.php")

    def test_resolve_controller_file_returns_none_for_unknown(self):
        rel = laravel._resolve_controller_file(
            "App\\Http\\Controllers\\NonexistentController", FIXTURES,
        )
        self.assertIsNone(rel)

    def test_resolve_controller_file_blocks_symlink_escape(self):
        """Hostile repo: app/Http/Controllers/Leak.php → /etc/passwd. Must return None."""
        import os
        with tempfile.TemporaryDirectory() as td:
            project = Path(td)
            (project / "app" / "Http" / "Controllers").mkdir(parents=True)
            outside = Path(td).parent / "outside_target.php"
            outside.write_text("<?php // outside the project\n", encoding="utf-8")
            try:
                symlink = project / "app" / "Http" / "Controllers" / "Leak.php"
                os.symlink(outside, symlink)
                rel = laravel._resolve_controller_file(
                    "App\\Http\\Controllers\\Leak", project,
                )
                self.assertIsNone(rel, "symlink escape must be blocked")
            finally:
                outside.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# build_inventory smoke (requires php)
# ---------------------------------------------------------------------------


@unittest.skipUnless(_php_available(), "php CLI required for extractor invocation")
class BuildInventorySmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = laravel.build_inventory(FIXTURES, plugin_root=PLUGIN_ROOT)

    def test_status_ok(self):
        self.assertEqual(self.result.status, "ok")

    def test_attack_surface_has_routes(self):
        items = self.result.core["attack_surface"].items
        kinds = {i["kind"] for i in items}
        self.assertIn("http_route", kinds)
        # 5 from web.php + 5 from api.php (get, patch, resource, invokable, match) = 10
        http_routes = [i for i in items if i["kind"] == "http_route"]
        self.assertEqual(len(http_routes), 10)

    def test_attack_surface_has_command(self):
        items = self.result.core["attack_surface"].items
        commands = [i for i in items if i["kind"] == "cli_command"]
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0]["class"], "App\\Console\\Commands\\CleanupCommand")

    def test_attack_surface_has_job_as_message_handler(self):
        items = self.result.core["attack_surface"].items
        jobs = [i for i in items if i["kind"] == "message_handler"]
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0]["class"], "App\\Jobs\\SendNewsletterJob")

    def test_attack_surface_has_listener(self):
        items = self.result.core["attack_surface"].items
        listeners = [i for i in items if i["kind"] == "event_listener"]
        self.assertEqual(len(listeners), 1)

    def test_data_access_has_models(self):
        items = self.result.core["data_access"].items
        files = {i["file"] for i in items}
        self.assertIn("app/Models/User.php", files)
        self.assertIn("app/Models/Post.php", files)

    def test_data_access_includes_repositories(self):
        items = self.result.core["data_access"].items
        repos = [i for i in items if i.get("kind") == "repository"]
        files = {i["file"] for i in repos}
        self.assertIn("app/Repositories/PostRepository.php", files)

    def test_authz_usage_collects_gate_and_authorize_calls(self):
        items = self.result.core["authz_usage"].items
        kinds = {i["kind"] for i in items}
        # PostController uses `$this->authorize(...)` plus a Gate facade call.
        self.assertIn("controller_authorize", kinds)

    def test_serialization_collects_unserialize_and_crypt_decrypt(self):
        items = self.result.core["serialization"].items
        files = {i["file"] for i in items}
        self.assertIn("app/Http/Controllers/PaymentController.php", files)
        kinds = {i["kind"] for i in items if i["file"].endswith("PaymentController.php")}
        self.assertTrue({"unserialize", "Crypt::decrypt"} & kinds,
                        f"expected serialization markers in PaymentController, got {kinds!r}")

    def test_file_operations_collects_file_get_contents_and_storage(self):
        items = self.result.core["file_operations"].items
        files = {i["file"] for i in items}
        self.assertIn("app/Http/Controllers/PaymentController.php", files)

    def test_http_clients_collects_http_facade(self):
        items = self.result.core["http_clients"].items
        files = {i["file"] for i in items}
        self.assertIn("app/Http/Controllers/PaymentController.php", files)

    def test_secrets_collects_stripe_live_key(self):
        payload = self.result.core["secrets"]
        self.assertEqual(payload.status, "pending_enrichment")
        candidates = payload.data["candidates"]
        self.assertTrue(any(c["regex_match"] == "stripe_live_key" for c in candidates),
                        f"sk_live_ secret not flagged: {candidates!r}")
        self.assertFalse(any("FAKE_FIXTURE_KEY" in c["snippet"] for c in candidates), candidates)

    def test_secrets_hint_targets_hardcoded_secrets_not_items(self):
        hint = self.result.core["secrets"].enrichment_hint
        self.assertNotIn("Promote real secrets into items", hint)
        self.assertIn("data.hardcoded_secrets", hint)
        self.assertIn("without `snippet`", hint)
        self.assertIn("source_files", hint)

    def test_fintech_markers_collects_composer_dep_and_bcmath(self):
        items = self.result.core["fintech_markers"].items
        kinds = {i["kind"] for i in items}
        self.assertIn("composer_dep", kinds)
        labels = {i.get("label") for i in items if i["kind"] == "composer_dep"}
        self.assertIn("stripe", labels)
        self.assertIn("grep_marker", kinds)

    def test_auth_layer_parsed(self):
        payload = self.result.core["auth_layer"]
        self.assertEqual(payload.status, "ok")
        self.assertEqual(payload.data["kind"], "laravel.auth")
        self.assertEqual(payload.data["default_guard"], "web")
        self.assertIn("session", payload.data["drivers"])
        self.assertIn("sanctum", payload.data["drivers"])

    def test_output_renderers_lists_blade_templates(self):
        items = self.result.core["output_renderers"].items
        files = {i["file"] for i in items}
        self.assertIn("resources/views/welcome.blade.php", files)
        self.assertIn("resources/views/posts/show.blade.php", files)

    def test_recon_bags_policies(self):
        items = self.result.recon_bags["stack"]["laravel"]["policies"].items
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["class"], "App\\Policies\\PostPolicy")
        self.assertEqual(items[0]["model"], "Post")

    def test_recon_bags_form_requests(self):
        items = self.result.recon_bags["stack"]["laravel"]["form_requests"].items
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["class"], "App\\Http\\Requests\\UpdatePostRequest")

    def test_recon_bags_service_providers(self):
        items = self.result.recon_bags["stack"]["laravel"]["service_providers"].items
        classes = {i["class"] for i in items}
        self.assertIn("App\\Providers\\AppServiceProvider", classes)
        self.assertIn("App\\Providers\\RouteServiceProvider", classes)

    def test_recon_bags_middleware_groups(self):
        payload = self.result.recon_bags["stack"]["laravel"]["middleware_groups"]
        self.assertEqual(payload.status, "ok")
        self.assertIn("web", payload.data["groups"])
        self.assertIn("api", payload.data["groups"])
        self.assertGreaterEqual(payload.data["global"], 1)
        self.assertIn("auth", payload.data["route"])
        self.assertIn("guest", payload.data["route"])

    def test_no_graphql_layer_when_no_lib(self):
        """Fixture has no GraphQL deps — graphql_layer must be absent."""
        self.assertNotIn("graphql_layer", self.result.recon_bags["stack"]["laravel"])

    def test_graphql_resolvers_always_emitted(self):
        payload = self.result.recon_bags["stack"]["laravel"]["graphql_resolvers"]
        self.assertEqual(payload.status, "none")
        self.assertEqual(payload.items, [])

    def test_frontend_assets_is_list_shape(self):
        """Schema v2 requires frontend_assets to be a list-section (validate_context.py:275)."""
        payload = self.result.core["frontend_assets"]
        self.assertEqual(payload.status, "ok")
        self.assertIsInstance(payload.items, list)
        self.assertIsNone(payload.data)  # NOT scalar

    def test_frontend_assets_detects_vite(self):
        """Recipe should emit a vite item when vite.config.js is present."""
        with tempfile.TemporaryDirectory() as td:
            project = Path(td)
            (project / "composer.json").write_text(
                json.dumps({"require": {"laravel/framework": "^10.0"}}),
                encoding="utf-8",
            )
            (project / "artisan").write_text("<?php", encoding="utf-8")
            (project / "config").mkdir()
            (project / "config" / "app.php").write_text("<?php return [];", encoding="utf-8")
            (project / "app" / "Models").mkdir(parents=True)
            (project / "vite.config.js").write_text("export default {}", encoding="utf-8")
            result = laravel.build_inventory(project, plugin_root=PLUGIN_ROOT)
            items = result.core["frontend_assets"].items
            bundlers = {i.get("bundler") for i in items if i.get("kind") == "bundler"}
            self.assertIn("vite", bundlers)


# ---------------------------------------------------------------------------
# exclude= propagation through build_inventory (3.1.1)
# ---------------------------------------------------------------------------


@unittest.skipUnless(_php_available(), "php CLI required for extractor invocation")
class ExcludePropagationTests(unittest.TestCase):
    """Synthetic legacy/ subtree with a Console command — without exclude it
    surfaces in attack_surface (control case); with exclude=("legacy",) it
    must not. Catches regressions where laravel.py forgets to forward
    exclude= through `_extract_classes` or `_build_attack_surface`.

    Note: laravel recipe expects commands under `app/Console/Commands/` (path
    convention), so we synthesize the legacy command under
    `app/Console/Commands/Legacy/CleanupLegacyCommand.php` and exclude
    `app/Console/Commands/Legacy` — exclude is path-prefix based, so any
    nesting works as long as the prefix matches.
    """

    LEGACY_COMMAND = (
        "<?php\n"
        "namespace App\\Console\\Commands\\Legacy;\n\n"
        "use Illuminate\\Console\\Command;\n\n"
        "final class CleanupLegacyCommand extends Command\n"
        "{\n"
        "    protected $signature = 'legacy:cleanup';\n"
        "}\n"
    )

    def _scratch_with_legacy_command(self, td: Path) -> Path:
        scratch = td / "proj"
        shutil.copytree(FIXTURES, scratch)
        legacy_dir = scratch / "app" / "Console" / "Commands" / "Legacy"
        legacy_dir.mkdir(parents=True)
        (legacy_dir / "CleanupLegacyCommand.php").write_text(self.LEGACY_COMMAND)
        return scratch

    def test_legacy_command_present_without_exclude(self):
        # Control case — must surface, otherwise the exclude assertion below
        # would pass for the wrong reason.
        with tempfile.TemporaryDirectory() as td:
            scratch = self._scratch_with_legacy_command(Path(td))
            result = laravel.build_inventory(scratch, plugin_root=PLUGIN_ROOT)
        items = result.core["attack_surface"].items
        legacy_cmds = [
            i for i in items
            if i.get("kind") == "cli_command"
            and i.get("file", "").startswith("app/Console/Commands/Legacy/")
        ]
        self.assertEqual(
            len(legacy_cmds), 1,
            msg=f"control case failed: legacy command must surface; saw {items!r}",
        )

    def test_legacy_command_dropped_with_exclude(self):
        with tempfile.TemporaryDirectory() as td:
            scratch = self._scratch_with_legacy_command(Path(td))
            result = laravel.build_inventory(
                scratch,
                plugin_root=PLUGIN_ROOT,
                exclude=("app/Console/Commands/Legacy",),
            )
        items = result.core["attack_surface"].items
        for it in items:
            self.assertFalse(
                it.get("file", "").startswith("app/Console/Commands/Legacy/"),
                msg=f"exclude=('app/Console/Commands/Legacy',) leaked: {it!r}",
            )

    def test_legacy_model_dropped_in_data_access(self):
        # Different code path — _build_data_access scans app/Models/ via
        # classes_app (which goes through _extract_classes → exclude). A
        # legacy model placed under app/Models/Legacy/ must drop with exclude.
        with tempfile.TemporaryDirectory() as td:
            scratch = self._scratch_with_legacy_command(Path(td))
            legacy_models = scratch / "app" / "Models" / "Legacy"
            legacy_models.mkdir(parents=True)
            (legacy_models / "ArchivedUser.php").write_text(
                "<?php\n"
                "namespace App\\Models\\Legacy;\n\n"
                "use Illuminate\\Database\\Eloquent\\Model;\n\n"
                "class ArchivedUser extends Model {}\n"
            )
            result = laravel.build_inventory(
                scratch,
                plugin_root=PLUGIN_ROOT,
                exclude=("app/Models/Legacy",),
            )
        items = result.core["data_access"].items
        for it in items:
            self.assertFalse(
                it.get("file", "").startswith("app/Models/Legacy/"),
                msg=f"exclude=('app/Models/Legacy',) leaked into data_access: {it!r}",
            )


# ---------------------------------------------------------------------------
# Schema spec invariants
# ---------------------------------------------------------------------------


class ClassesExtendingTests(unittest.TestCase):
    """`_classes_extending` — FQN-match + transitive inheritance via parent_chain.
    Pure unit test, no PHP needed."""

    def test_direct_extends_matched(self):
        classes = [
            {"fqn": "App\\X", "extends": "Symfony\\Foo", "parent_chain": [], "is_abstract": False},
        ]
        out = laravel._classes_extending(classes, ("Symfony\\Foo",))
        self.assertEqual(len(out), 1)

    def test_transitive_extends_via_parent_chain(self):
        # `MyController extends ApiController extends Symfony\\Foo`.
        classes = [
            {
                "fqn": "App\\My",
                "extends": "App\\Api",
                "parent_chain": ["App\\Api", "Symfony\\Foo"],
                "is_abstract": False,
            },
        ]
        out = laravel._classes_extending(classes, ("Symfony\\Foo",))
        self.assertEqual(len(out), 1)

    def test_abstract_classes_filtered(self):
        classes = [
            {
                "fqn": "App\\Base",
                "extends": "Symfony\\Foo",
                "parent_chain": [],
                "is_abstract": True,
            },
        ]
        self.assertEqual(laravel._classes_extending(classes, ("Symfony\\Foo",)), [])

    def test_no_match_when_unrelated_parent(self):
        classes = [
            {"fqn": "App\\X", "extends": "App\\Other", "parent_chain": [],
             "is_abstract": False},
        ]
        self.assertEqual(laravel._classes_extending(classes, ("Symfony\\Foo",)), [])

    def test_suffix_fallback_with_forward_slash_parents(self):
        # _build_attack_surface passes forward-slash form to _classes_extending
        # while extractor emits backslash. Suffix-fallback bridges the two.
        classes = [
            {"fqn": "App\\Foo", "extends": "Illuminate\\Console\\Command",
             "parent_chain": [], "is_abstract": False},
        ]
        out = laravel._classes_extending(classes, ("Illuminate/Console/Command",))
        self.assertEqual(len(out), 1)


class CollectorRegressionTests(unittest.TestCase):
    """Regression tests for issues found in 3.3.0 triple review."""

    def test_grep_section_skips_comment_lines(self):
        # `// Crypt::decrypt($x)` and `* @example unserialize($data)` must NOT
        # surface as serialization markers — they're docs, not call sites.
        with tempfile.TemporaryDirectory() as td:
            project = Path(td)
            (project / "composer.json").write_text(
                json.dumps({"require": {"laravel/framework": "^10.0"}}),
                encoding="utf-8",
            )
            (project / "artisan").write_text("<?php", encoding="utf-8")
            (project / "config").mkdir()
            (project / "config" / "app.php").write_text("<?php return [];", encoding="utf-8")
            (project / "app").mkdir()
            (project / "app" / "Models").mkdir()
            (project / "app" / "Demo.php").write_text(
                "<?php\n"
                "namespace App;\n"
                "class Demo {\n"
                "    /**\n"
                "     * @example unserialize($payload)\n"
                "     */\n"
                "    public function noop() {\n"
                "        // Crypt::decrypt('demo');\n"
                "        return 1;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            result = laravel.build_inventory(project, plugin_root=PLUGIN_ROOT)
            for it in result.core["serialization"].items:
                self.assertFalse(it["file"].endswith("Demo.php"),
                                 f"comment-line serialization match leaked: {it!r}")

    def test_authz_var_can_pattern(self):
        items = laravel.collect_authz_usage([])
        self.assertEqual(items, [])  # smoke
        # Synthetic file with `$user->can('edit', $post)`.
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "Ctl.php"
            f.write_text(
                "<?php\n"
                "class Ctl {\n"
                "    public function show($user, $post) {\n"
                "        return $user->can('view', $post);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            items = laravel.collect_authz_usage([("app/Ctl.php", f)])
        kinds = {it["kind"] for it in items}
        self.assertIn("var_can", kinds)

    def test_authz_middleware_array_pattern(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "routes.php"
            f.write_text(
                "<?php\n"
                "Route::get('/x', 'Foo@bar')->middleware(['can:edit', 'auth']);\n",
                encoding="utf-8",
            )
            items = laravel.collect_authz_usage([("routes/web.php", f)])
        kinds = {it["kind"] for it in items}
        self.assertIn("middleware_can", kinds)

    def test_fintech_composer_substring_matches_laravel_cashier(self):
        with tempfile.TemporaryDirectory() as td:
            project = Path(td)
            (project / "composer.json").write_text(
                json.dumps({"require": {
                    "laravel/framework": "^10.0",
                    "laravel/cashier": "^15.0",
                    "paypal/paypal-checkout-sdk": "^1.0",
                }}),
                encoding="utf-8",
            )
            items = laravel.collect_fintech_markers(project, [])
            labels = {(it.get("dep"), it.get("label")) for it in items
                      if it.get("kind") == "composer_dep"}
            self.assertIn(("laravel/cashier", "cashier"), labels)
            self.assertIn(("paypal/paypal-checkout-sdk", "paypal"), labels)

    def test_fintech_grep_skips_use_namespace_lines(self):
        # `use PayPal\Api\ApiContext;` must NOT count as a fintech call site —
        # only actual method invocations are useful for audit.
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "Svc.php"
            f.write_text(
                "<?php\n"
                "namespace App\\Services;\n"
                "use PayPal\\Api\\ApiContext;\n"
                "use Stripe\\StripeClient;\n"
                "class Svc {\n"
                "    public function pay() {\n"
                "        $client = new StripeClient('key');\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            items = laravel.collect_fintech_markers(
                Path(td), [("app/Svc.php", f)],
            )
        # `use ...` and `namespace ...` lines must be skipped.
        for it in items:
            if it["kind"] == "grep_marker":
                snippet = it.get("snippet", "")
                self.assertFalse(snippet.startswith("use "),
                                 f"use-line leaked into grep markers: {it!r}")
                self.assertFalse(snippet.startswith("namespace "),
                                 f"namespace-line leaked: {it!r}")

    def test_http_client_regex_does_not_match_bare_new_client(self):
        # `new Stripe\Client(...)` and `new App\Services\Client(...)` must NOT
        # surface as http_client. Only Guzzle namespace counts.
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "Svc.php"
            f.write_text(
                "<?php\n"
                "$a = new Client();\n"
                "$b = new \\App\\Services\\Client();\n"
                "$c = new \\GuzzleHttp\\Client();\n",
                encoding="utf-8",
            )
            items = laravel.collect_grep_section(
                [("app/Svc.php", f)], laravel._HTTP_CLIENT_RE, "http_client",
            )
        # Only the GuzzleHttp\Client line should match.
        lines = {it["line"] for it in items}
        self.assertEqual(lines, {4})

    def test_classes_implementing_filters_abstract(self):
        classes = [
            {"fqn": "App\\BaseJob", "implements": ["Illuminate\\Contracts\\Queue\\ShouldQueue"],
             "is_abstract": True},
            {"fqn": "App\\ConcreteJob", "implements": ["Illuminate\\Contracts\\Queue\\ShouldQueue"],
             "is_abstract": False},
        ]
        out = laravel._classes_implementing(classes, (
            "Illuminate/Contracts/Queue/ShouldQueue",
        ))
        fqns = {c["fqn"] for c in out}
        self.assertEqual(fqns, {"App\\ConcreteJob"})


class FrameworkSpecificSchemaTests(unittest.TestCase):
    def test_schema_keys(self):
        keys = set(laravel.RECON_BAGS_SCHEMA["stack"]["laravel"].keys())
        self.assertEqual(
            keys,
            {"policies", "service_providers", "middleware_groups",
             "form_requests", "graphql_layer", "graphql_resolvers",
             # 3.4.0 — Wave 2-E:
             "routes_authz_matrix", "sensitive_columns", "runtime"},
        )

    def test_graphql_layer_optional(self):
        spec = laravel.RECON_BAGS_SCHEMA["stack"]["laravel"]["graphql_layer"]
        self.assertEqual(spec.shape, "scalar")
        self.assertFalse(spec.required)


# ---------------------------------------------------------------------------
# Secret snippet masking
# ---------------------------------------------------------------------------


# Synthetic values; each must never appear verbatim in CONTEXT.md.
RAW_SECRETS = {
    "stripe": "sk_live_SYNTHETIC0000aaaa1111bbbb",
    "aws": "AKIASYNTHETIC00000AB",
    "kv": "Zq8vT3kLm9PxR2sWsynthetic",
    "dsn_userinfo": "acme:Synth3ticPass",
}


class SecretSnippetMaskingTests(unittest.TestCase):
    def test_mask_formats(self):
        mask = laravel._mask_secret_snippet
        self.assertEqual(mask("const K = 'sk_live_abcdefgh1234';"), "const K = 'sk_live_<redacted:12>';")
        self.assertEqual(mask("'secret' => 'abcdef123456',"), "'secret' => '<redacted:12>',")
        self.assertEqual(mask("'url' => 'redis://u:p4ss@h:6379',"), "'url' => 'redis://<redacted:6>@h:6379',")
        self.assertEqual(mask("'password' => env('DB_PASSWORD'),"), "'password' => env('DB_PASSWORD'),")
        self.assertEqual(mask("'key' => 'changeme',"), "'key' => 'changeme',")

    @unittest.skipUnless(_php_available(), "php CLI required for extractor invocation")
    def test_context_md_carries_no_raw_secret_value(self):
        import recon_inventory
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            project.mkdir()
            (project / "composer.json").write_text(
                json.dumps({"require": {"laravel/framework": "^10.0"}}), encoding="utf-8")
            (project / "app" / "Services").mkdir(parents=True)
            (project / "app" / "Services" / "Billing.php").write_text(
                "<?php\n\nnamespace App\\Services;\n\nfinal class Billing\n{\n"
                f"    private const STRIPE = '{RAW_SECRETS['stripe']}';\n"
                f"    private array $opts = ['api_key' => '{RAW_SECRETS['kv']}'];\n"
                "}\n", encoding="utf-8")
            (project / "config").mkdir()
            (project / "config" / "services.php").write_text(
                "<?php\n\nreturn [\n"
                f"    'ses' => ['key' => '{RAW_SECRETS['aws']}'],\n"
                f"    'cache' => ['url' => 'redis://{RAW_SECRETS['dsn_userinfo']}@AKIA0000SYNTHETIC000/0'],\n"
                "];\n", encoding="utf-8")
            review_root = Path(td) / "review"
            rc = recon_inventory.cmd_inventory(project, "laravel", review_root, True)
            self.assertEqual(rc, 0)
            context = (review_root / "CONTEXT.md").read_text(encoding="utf-8")
            result = laravel.build_inventory(project, plugin_root=PLUGIN_ROOT)
        candidates = result.core["secrets"].data["candidates"]
        self.assertGreaterEqual(len(candidates), 3, candidates)
        for name, raw in RAW_SECRETS.items():
            with self.subTest(secret=name):
                self.assertNotIn(raw, context)
                self.assertFalse(any(raw in c["snippet"] for c in candidates), candidates)
        self.assertIn("sk_live_<redacted:", context)
        self.assertIn("AKIA<redacted:", context)


# ---------------------------------------------------------------------------
# GraphQL resolvers bag
# ---------------------------------------------------------------------------


GRAPHQL_FIXTURE_RESOLVERS = {
    "app/GQL/Base/GqlResolver.php": "webonyx_signature",
    "app/GQL/Mutation/UpdateProfileMutation.php": "webonyx_signature",
    "app/GQL/Query/OrderListQuery.php": "webonyx_signature",
    "app/GQL/Query/UserQuery.php": "webonyx_signature",
    "app/GQL/Type/UserType.php": "webonyx_signature",
}

# Synthetic: references ResolveInfo only in a docblock, so no resolver rule fires.
SYMBOL_ONLY_PHP = (
    "<?php\n\nnamespace App\\GQL\\Support;\n\n"
    "use GraphQL\\Type\\Definition\\ResolveInfo;\n\n"
    "final class FieldSelection\n{\n"
    "    /** @param ResolveInfo $info */\n"
    "    public static function names($info): array\n    {\n        return [];\n    }\n}\n"
)


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@unittest.skipUnless(_php_available(), "php CLI required for extractor invocation")
class GraphqlResolversTests(unittest.TestCase):
    """Resolvers on an own base class in Query/Mutation dirs (webonyx style),
    outside any library convention, still reach `graphql_resolvers`."""

    @classmethod
    def setUpClass(cls):
        cls.result = laravel.build_inventory(GRAPHQL_FIXTURE, plugin_root=PLUGIN_ROOT)
        cls.bags = cls.result.recon_bags["stack"]["laravel"]

    def test_fixture_detected_as_laravel(self):
        match = laravel.detect(GRAPHQL_FIXTURE)
        self.assertIsNotNone(match)
        self.assertGreaterEqual(match.confidence, 0.7)

    def test_resolvers_found_by_content_including_abstract_base(self):
        payload = self.bags["graphql_resolvers"]
        self.assertEqual(payload.status, "ok")
        self.assertEqual({i["file"]: i["rule"] for i in payload.items}, GRAPHQL_FIXTURE_RESOLVERS)
        self.assertEqual([i["file"] for i in payload.items], sorted(GRAPHQL_FIXTURE_RESOLVERS))
        for item in payload.items:
            self.assertEqual(set(item), {"file", "rule"})

    def test_graphql_layer_source_files_without_schema_files(self):
        payload = self.bags["graphql_layer"]
        self.assertEqual(payload.data["library_name"], "webonyx")
        self.assertEqual(payload.source_files, ["composer.json"])

    def test_user_exclude_drops_resolver_dir(self):
        result = laravel.build_inventory(
            GRAPHQL_FIXTURE, plugin_root=PLUGIN_ROOT, exclude=("app/GQL/Mutation",))
        files = {i["file"] for i in result.recon_bags["stack"]["laravel"]["graphql_resolvers"].items}
        self.assertNotIn("app/GQL/Mutation/UpdateProfileMutation.php", files)
        self.assertIn("app/GQL/Query/UserQuery.php", files)

    def test_lighthouse_schema_file_and_convention_dir_resolver(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "composer.json", json.dumps({"require": {
                "laravel/framework": "^10.0", "nuwave/lighthouse": "^6.0"}}))
            _write(root, "graphql/schema.graphql", "type Query { me: User @guard }\n")
            _write(root, "app/GraphQL/Queries/Me.php",
                   "<?php\n\nnamespace App\\GraphQL\\Queries;\n\n"
                   "final class Me\n{\n    public function __invoke($_, array $args)\n"
                   "    {\n        return null;\n    }\n}\n")
            result = laravel.build_inventory(root, plugin_root=PLUGIN_ROOT)
        bags = result.recon_bags["stack"]["laravel"]
        self.assertEqual(bags["graphql_layer"].source_files,
                         ["composer.json", "graphql/schema.graphql"])
        self.assertEqual(bags["graphql_resolvers"].status, "ok")
        self.assertEqual(bags["graphql_resolvers"].items,
                         [{"file": "app/GraphQL/Queries/Me.php", "rule": "convention_dir"}])

    def test_symbol_files_without_resolvers_are_partial(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "composer.json", json.dumps({"require": {"laravel/framework": "^10.0"}}))
            _write(root, "app/GQL/Support/FieldSelection.php", SYMBOL_ONLY_PHP)
            result = laravel.build_inventory(root, plugin_root=PLUGIN_ROOT)
        payload = result.recon_bags["stack"]["laravel"]["graphql_resolvers"]
        self.assertEqual(payload.status, "partial")
        self.assertEqual(payload.items, [])
        self.assertNotIn("graphql_layer", result.recon_bags["stack"]["laravel"])


@unittest.skipUnless(_php_available(), "php CLI required for extractor invocation")
class GraphqlResolversSanityTests(unittest.TestCase):
    """The probe universe is every SOURCE_ROOTS file referencing a GraphQL
    resolver symbol: the fixture is coverage-clean, and a symbol file no rule
    matched becomes a coverage gap."""

    def _sanity(self, project: Path):
        import recon_inventory
        from validate_context import sanity_check
        review_root = project.parent / "review"
        rc = recon_inventory.cmd_inventory(project, "laravel", review_root, True)
        self.assertEqual(rc, 0)
        return sanity_check(review_root, project_root=project)

    def _probe_output(self, res):
        warnings = [w for w in res.warnings if w.startswith("sanity[GraphQL resolvers]")]
        gaps = [g for g in res.gaps if g["label"] == "GraphQL resolvers"]
        return warnings, gaps

    def test_fixture_is_coverage_clean(self):
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            shutil.copytree(GRAPHQL_FIXTURE, project)
            res = self._sanity(project)
        self.assertTrue(res.ok(), res.errors)
        self.assertEqual(self._probe_output(res), ([], []))
        self.assertEqual(res.gaps, [])

    def test_symbol_file_matching_no_rule_is_a_coverage_gap(self):
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            shutil.copytree(GRAPHQL_FIXTURE, project)
            _write(project, "app/GQL/Support/FieldSelection.php", SYMBOL_ONLY_PHP)
            res = self._sanity(project)
        warnings, gaps = self._probe_output(res)
        self.assertEqual(len(warnings), 1, res.warnings)
        self.assertEqual(len(gaps), 1, res.gaps)
        self.assertEqual(gaps[0]["kind"], "coverage")
        self.assertEqual(gaps[0]["section_path"], "recon_bags.stack.laravel.graphql_resolvers")
        self.assertEqual(gaps[0]["files"], ["app/GQL/Support/FieldSelection.php"])


# ---------------------------------------------------------------------------
# Extractor failure
# ---------------------------------------------------------------------------


CLASS_DEPENDENT = (
    ("core", "attack_surface"),
    ("core", "data_access"),
    ("bag", "policies"),
    ("bag", "service_providers"),
    ("bag", "form_requests"),
    ("bag", "routes_authz_matrix"),
)


def _section(result, where, name):
    return result.core[name] if where == "core" else result.recon_bags["stack"]["laravel"][name]


@unittest.skipUnless(_php_available(), "php not on PATH")
class ExtractorFailurePartialStatus(unittest.TestCase):
    """A failed class extraction makes every section built from it `partial`
    with an `extractor_failed: class: <cause>` reason, never a quiet `ok` with
    an empty list."""

    CAUSE = "extract_php_metadata --kind=class timed out after 1s"

    def _failing(self, cause=None):
        from unittest import mock
        from recon import sandbox
        real = sandbox.run_extractor

        def fake(plugin_root, project_root, kind, target, *args, **kwargs):
            if kind == "class":
                return None, cause or self.CAUSE
            return real(plugin_root, project_root, kind, target, *args, **kwargs)

        return mock.patch.object(sandbox, "run_extractor", side_effect=fake)

    def test_class_dependent_sections_become_partial(self):
        with self._failing():
            result = laravel.build_inventory(FIXTURES, plugin_root=PLUGIN_ROOT)
        self.assertEqual(result.status, "partial")
        for where, name in CLASS_DEPENDENT:
            with self.subTest(section=name):
                payload = _section(result, where, name)
                self.assertEqual(payload.status, "partial")
                self.assertEqual(payload.reason, f"extractor_failed: class: {self.CAUSE}")
        attack = result.core["attack_surface"]
        self.assertTrue(any(it["kind"] == "http_route" for it in attack.items))
        self.assertFalse(any(it["kind"] != "http_route" for it in attack.items))
        self.assertEqual(result.core["data_access"].items, [])

    def test_skipped_after_an_earlier_timeout_is_a_failure_too(self):
        from recon import sandbox
        with self._failing(sandbox.EXTRACTOR_SKIPPED_AFTER_TIMEOUT):
            result = laravel.build_inventory(FIXTURES, plugin_root=PLUGIN_ROOT)
        self.assertEqual(result.core["attack_surface"].status, "partial")
        self.assertTrue(result.core["attack_surface"].reason.startswith("extractor_failed: class:"))

    def test_extractor_runs_once_and_its_warning_is_not_duplicated(self):
        with self._failing():
            result = laravel.build_inventory(FIXTURES, plugin_root=PLUGIN_ROOT)
        self.assertEqual(result.warnings.count(self.CAUSE), 1)

    def test_extractor_called_once_per_inventory(self):
        from unittest import mock
        from recon import sandbox
        real = sandbox.run_extractor
        with mock.patch.object(sandbox, "run_extractor", side_effect=real) as spy:
            laravel.build_inventory(FIXTURES, plugin_root=PLUGIN_ROOT)
        self.assertEqual([c.args[2] for c in spy.call_args_list].count("class"), 1)

    def test_project_without_app_dir_is_not_a_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "routes").mkdir()
            (root / "routes" / "web.php").write_text("<?php\nRoute::get('/', fn () => 1);\n")
            result = laravel.build_inventory(root, plugin_root=PLUGIN_ROOT)
        self.assertEqual(result.status, "ok")
        for where, name in CLASS_DEPENDENT:
            with self.subTest(section=name):
                self.assertNotEqual(_section(result, where, name).status, "partial")

    def test_sanity_warns_with_the_extractor_cause_and_confidence_drops(self):
        import recon_inventory
        from validate_context import sanity_check
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            with self._failing():
                rc = recon_inventory.cmd_inventory(FIXTURES, "laravel", review_root, True)
            self.assertEqual(rc, 0)
            res = sanity_check(review_root, project_root=FIXTURES)
            context = (review_root / "CONTEXT.md").read_text(encoding="utf-8")
        self.assertTrue(res.ok(), res.errors)
        self.assertIn(
            f"sanity[extractor]: attack_surface not collected — extractor_failed: class: {self.CAUSE}",
            res.warnings,
        )
        self.assertIn("attack_surface", [g["section_path"] for g in res.gaps
                                         if g["kind"] == "extractor_failed"])
        self.assertIn("level: low", context)


# ---------------------------------------------------------------------------
# Sanity probes
# ---------------------------------------------------------------------------


class SanityProbesTests(unittest.TestCase):
    def test_sanity_probes_returns_list(self):
        probes = laravel.sanity_probes()
        self.assertIsInstance(probes, list)
        self.assertGreater(len(probes), 0)
        # Probe sections must be paths the recipe actually emits.
        emitted_paths = {
            "attack_surface", "data_access",
            "recon_bags.stack.laravel.policies",
            "recon_bags.stack.laravel.service_providers",
            "recon_bags.stack.laravel.form_requests",
            # 3.4.0 — Wave 2-E:
            "recon_bags.stack.laravel.routes_authz_matrix",
            "recon_bags.stack.laravel.sensitive_columns",
            "recon_bags.stack.laravel.graphql_resolvers",
        }
        for probe in probes:
            self.assertIn(probe.section_path, emitted_paths)

    def test_graphql_resolvers_probe_universe_is_symbol_files_under_source_roots(self):
        from recon.graphql_detect import GRAPHQL_SYMBOL_RE
        probe = next(p for p in laravel.sanity_probes()
                     if p.section_path == "recon_bags.stack.laravel.graphql_resolvers")
        self.assertEqual(probe.label, "GraphQL resolvers")
        self.assertEqual(probe.content_filter, GRAPHQL_SYMBOL_RE)
        self.assertEqual(probe.glob_patterns, [f"{r}/**/*.php" for r in laravel.SOURCE_ROOTS])
        self.assertTrue(probe.coverage)


if __name__ == "__main__":
    unittest.main()
