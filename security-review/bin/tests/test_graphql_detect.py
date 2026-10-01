"""Tests for bin/recon/graphql_detect.py — recipe-agnostic GraphQL detection."""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_BIN = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_BIN))

from recon import graphql_detect  # noqa: E402
from recon.graphql_detect import (  # noqa: E402
    GRAPHQL_SYMBOL_RE,
    ResolverScan,
    detect_graphql,
    discover_resolvers,
    resolvers_payload,
)

FIX_RESOLVERS = Path(__file__).resolve().parent / "fixtures" / "graphql_resolvers"


def _make_project(composer_data: dict, *, files: dict[str, str] | None = None) -> Path:
    root = Path(tempfile.mkdtemp())
    (root / "composer.json").write_text(json.dumps(composer_data), encoding="utf-8")
    if files:
        for rel, content in files.items():
            full = root / rel
            full.parent.mkdir(parents=True, exist_ok=True)
            full.write_text(content, encoding="utf-8")
    return root


class GraphQLDetectionTests(unittest.TestCase):
    def test_returns_none_when_no_composer(self):
        empty = Path(tempfile.mkdtemp())
        self.assertIsNone(detect_graphql(empty))

    def test_returns_none_when_no_graphql_lib(self):
        root = _make_project({"require": {"laravel/framework": "^10.0"}})
        self.assertIsNone(detect_graphql(root))

    def test_detects_lighthouse(self):
        root = _make_project(
            {"require": {"nuwave/lighthouse": "^6.0"}},
            files={
                "graphql/schema.graphql": "type Query { ping: String }",
                "app/GraphQL/Queries/Ping.php": "<?php",
            },
        )
        result = detect_graphql(root)
        self.assertIsNotNone(result)
        self.assertEqual(result["library_name"], "lighthouse")
        self.assertIn("graphql/schema.graphql", result["schema_files"])
        self.assertIn("app/GraphQL/Queries", result["resolvers_dir"])

    def test_detects_rebing_laravel(self):
        root = _make_project(
            {"require": {"rebing/graphql-laravel": "^9.0"}},
            files={"app/GraphQL/Type/UserType.php": "<?php"},
        )
        result = detect_graphql(root)
        self.assertEqual(result["library_name"], "rebing-laravel")
        self.assertIn("app/GraphQL/Type", result["resolvers_dir"])
        self.assertEqual(result["schema_files"], [])

    def test_detects_api_platform(self):
        root = _make_project(
            {"require": {"api-platform/core": "^3.0"}},
            files={"src/GraphQl/Resolver/PingResolver.php": "<?php"},
        )
        result = detect_graphql(root)
        self.assertEqual(result["library_name"], "api-platform")
        self.assertIn("src/GraphQl/Resolver", result["resolvers_dir"])

    def test_detects_api_platform_v4_symfony_package(self):
        """api-platform v4 split into `api-platform/symfony` — same library_name."""
        root = _make_project(
            {"require": {"api-platform/symfony": "^4.0"}},
            files={"src/GraphQl/Resolver/PingResolver.php": "<?php"},
        )
        result = detect_graphql(root)
        self.assertEqual(result["library_name"], "api-platform")
        self.assertIn("src/GraphQl/Resolver", result["resolvers_dir"])

    def test_detects_webonyx_as_fallback(self):
        root = _make_project(
            {"require": {"webonyx/graphql-php": "^15.0"}},
        )
        result = detect_graphql(root)
        self.assertEqual(result["library_name"], "webonyx")
        # webonyx — no conventions; resolvers_dir/schema_files empty by design.
        self.assertEqual(result["schema_files"], [])
        self.assertEqual(result["resolvers_dir"], [])

    def test_lighthouse_wins_over_webonyx(self):
        """Lighthouse depends on webonyx transitively. Detection prefers the
        higher-level signal."""
        root = _make_project({"require": {
            "nuwave/lighthouse": "^6.0",
            "webonyx/graphql-php": "^15.0",
        }})
        result = detect_graphql(root)
        self.assertEqual(result["library_name"], "lighthouse")

    def test_rebing_wins_over_webonyx(self):
        root = _make_project({"require": {
            "rebing/graphql-laravel": "^9.0",
            "webonyx/graphql-php": "^15.0",
        }})
        result = detect_graphql(root)
        self.assertEqual(result["library_name"], "rebing-laravel")

    def test_api_platform_wins_over_webonyx(self):
        root = _make_project({"require": {
            "api-platform/core": "^3.0",
            "webonyx/graphql-php": "^15.0",
        }})
        result = detect_graphql(root)
        self.assertEqual(result["library_name"], "api-platform")

    def test_resolvers_dir_only_lists_existing(self):
        """When a convention dir is absent on disk, it's omitted from output."""
        root = _make_project(
            {"require": {"nuwave/lighthouse": "^6.0"}},
            files={"app/GraphQL/Queries/Ping.php": "<?php"},
            # graphql/schema.graphql absent — must not appear
            # app/GraphQL/Mutations absent — must not appear
        )
        result = detect_graphql(root)
        self.assertEqual(result["schema_files"], [])
        self.assertEqual(result["resolvers_dir"], ["app/GraphQL/Queries"])

    def test_invalid_composer_json_returns_none(self):
        root = Path(tempfile.mkdtemp())
        (root / "composer.json").write_text("{invalid json", encoding="utf-8")
        self.assertIsNone(detect_graphql(root))

    def test_detects_in_require_dev(self):
        """A library in require-dev still counts."""
        root = _make_project(
            {"require-dev": {"webonyx/graphql-php": "^15.0"}},
        )
        result = detect_graphql(root)
        self.assertEqual(result["library_name"], "webonyx")

    def test_detects_overblog(self):
        root = _make_project({"require": {"overblog/graphql-bundle": "^1.0"}})
        result = detect_graphql(root)
        self.assertEqual(result["library_name"], "overblog")
        self.assertEqual(result["schema_files"], [])
        self.assertEqual(result["resolvers_dir"], [])

    def test_overblog_wins_over_webonyx(self):
        root = _make_project({"require": {
            "overblog/graphql-bundle": "^1.0",
            "webonyx/graphql-php": "^15.0",
        }})
        self.assertEqual(detect_graphql(root)["library_name"], "overblog")

    def test_oversized_composer_json_returns_none(self):
        """DoS guard: composer.json above 5 MB is skipped without parse."""
        from recon import graphql_detect
        root = Path(tempfile.mkdtemp())
        # Generate a >5MB composer.json with a giant filler key.
        filler = "x" * (graphql_detect._COMPOSER_MAX_BYTES + 1024)
        (root / "composer.json").write_text(
            '{"require":{"webonyx/graphql-php":"^15.0"},"_filler":"' + filler + '"}',
            encoding="utf-8",
        )
        self.assertIsNone(detect_graphql(root))


def _scan_fixture(*, roots=("src", "app"), exclude=(), library=None) -> ResolverScan:
    return discover_resolvers(FIX_RESOLVERS, roots, exclude=exclude, library=library)


def _rules(scan: ResolverScan) -> dict[str, str]:
    return {item["file"]: item["rule"] for item in scan.items}


class ResolverRuleTests(unittest.TestCase):
    """One positive and one negative fixture file per rule."""

    @classmethod
    def setUpClass(cls):
        cls.scan = _scan_fixture()
        cls.rules = _rules(cls.scan)

    def test_webonyx_signature_positive(self):
        for rel in (
            "src/Webonyx/UserQueryType.php",         # multi-line parameter list
            "src/Webonyx/InlineFqnResolver.php",     # inline FQN, nullable, nested default parens
            "src/Webonyx/FieldMapType.php",          # 'resolve' => key, no typed parameter
            "src/Webonyx/AliasedInfoResolver.php",   # `use ... ResolveInfo as Info`
            "src/Webonyx/GroupUseResolver.php",      # `use ...\Definition\{ObjectType, ResolveInfo}`
            "app/Gql/RootQuery.php",                 # second source root
        ):
            with self.subTest(rel=rel):
                self.assertEqual(self.rules.get(rel), "webonyx_signature")

    def test_webonyx_negative(self):
        # References the symbol but declares no resolver signature.
        self.assertNotIn("src/Webonyx/ResolveInfoMentionOnly.php", self.rules)
        # A project-local `ResolveInfo` type is not webonyx's.
        self.assertNotIn("src/Plain/LocalResolveInfoConsumer.php", self.rules)

    def test_api_platform_resolver(self):
        self.assertEqual(
            self.rules.get("src/ApiPlatform/BookItemResolver.php"), "api_platform_resolver",
        )
        # Same short interface name from a project namespace.
        self.assertNotIn("src/ApiPlatform/OwnMutationResolver.php", self.rules)
        # API Platform resolver namespace without a resolver interface.
        self.assertNotIn("src/ApiPlatform/ResolverFactoryAware.php", self.rules)

    def test_overblog_resolver(self):
        for rel in (
            "src/Overblog/UserResolver.php",        # resolver interface
            "src/Overblog/AttributeProvider.php",   # #[GQL\Provider] / #[GQL\Query]
            "src/Overblog/DocblockMutation.php",    # @GQL\Mutation annotation
        ):
            with self.subTest(rel=rel):
                self.assertEqual(self.rules.get(rel), "overblog_resolver")
        # A type whose *name argument* says "Query" is not a resolver marker.
        self.assertNotIn("src/Overblog/TypeOnly.php", self.rules)

    def test_convention_dir_only_with_library_conventions(self):
        rel = "src/GraphQl/Resolver/PlainConventionResolver.php"
        self.assertNotIn(rel, self.rules)
        with_lib = _rules(_scan_fixture(library="api-platform"))
        self.assertEqual(with_lib.get(rel), "convention_dir")
        # A library without conventions adds nothing.
        self.assertNotIn(rel, _rules(_scan_fixture(library="webonyx")))

    def test_first_matching_rule_wins(self):
        root = Path(tempfile.mkdtemp())
        target = root / "src/GraphQl/Resolver/BothResolver.php"
        target.parent.mkdir(parents=True)
        target.write_text(
            "<?php\nuse GraphQL\\Type\\Definition\\ResolveInfo;\n"
            "use ApiPlatform\\GraphQl\\Resolver\\QueryItemResolverInterface;\n"
            "final class BothResolver implements QueryItemResolverInterface {\n"
            "    public function __invoke($item, array $context, ResolveInfo $info) {}\n}\n",
            encoding="utf-8",
        )
        scan = discover_resolvers(root, ("src",), exclude=(), library="api-platform")
        self.assertEqual(
            scan.items, [{"file": "src/GraphQl/Resolver/BothResolver.php", "rule": "webonyx_signature"}],
        )

    def test_items_carry_only_file_and_rule(self):
        for item in self.scan.items:
            self.assertEqual(set(item), {"file", "rule"})

    def test_symbol_without_signature_only_in_symbol_files(self):
        symbol_only = {
            "src/Webonyx/ResolveInfoMentionOnly.php",
            "src/ApiPlatform/ResolverFactoryAware.php",
            "src/Overblog/TypeOnly.php",
        }
        self.assertTrue(symbol_only <= set(self.scan.symbol_files))
        self.assertFalse(symbol_only & set(self.rules))
        # Local look-alikes are outside the universe too.
        self.assertNotIn("src/Plain/LocalResolveInfoConsumer.php", self.scan.symbol_files)
        self.assertNotIn("src/ApiPlatform/OwnMutationResolver.php", self.scan.symbol_files)

    def test_group_use_import_is_a_symbol_file(self):
        self.assertIn("src/Webonyx/GroupUseResolver.php", self.scan.symbol_files)

    def test_symbol_files_match_symbol_regex(self):
        rx = re.compile(GRAPHQL_SYMBOL_RE)
        for rel in self.scan.symbol_files:
            with self.subTest(rel=rel):
                self.assertTrue(rx.search((FIX_RESOLVERS / rel).read_text(encoding="utf-8")))

    def test_deterministic_order(self):
        files = [item["file"] for item in self.scan.items]
        self.assertEqual(files, sorted(files))
        self.assertEqual(self.scan.symbol_files, sorted(self.scan.symbol_files))
        self.assertEqual(_scan_fixture(), self.scan)


class NamespaceAliasTests(unittest.TestCase):
    """`use GraphQL\\Type\\Definition as Gql;` + `Gql\\ResolveInfo $info` (synthetic code)."""

    @staticmethod
    def _php(use_line: str, param_type: str) -> str:
        return (
            "<?php\nnamespace Acme\\Shop;\n" + use_line + "\n"
            "final class ProductResolver {\n"
            "    public function resolve($root, array $args, " + param_type + " $info) {}\n}\n"
        )

    def _scan(self, files: dict[str, str]) -> ResolverScan:
        root = _make_project({}, files=files)
        self.addCleanup(shutil.rmtree, root, True)
        return discover_resolvers(root, ("src", "app"), exclude=(), library=None)

    def test_namespace_alias_outside_convention_dirs(self):
        scan = self._scan({"src/Shop/ProductResolver.php": self._php(
            "use GraphQL\\Type\\Definition as Gql;", "Gql\\ResolveInfo")})
        self.assertEqual(_rules(scan), {"src/Shop/ProductResolver.php": "webonyx_signature"})
        self.assertEqual(scan.symbol_files, ["src/Shop/ProductResolver.php"])

    def test_namespace_alias_inside_convention_dir(self):
        rel = "app/GraphQL/Queries/ProductResolver.php"
        root = _make_project({}, files={rel: self._php(
            "use GraphQL\\Type\\Definition as Gql;", "Gql\\ResolveInfo")})
        self.addCleanup(shutil.rmtree, root, True)
        scan = discover_resolvers(root, ("app",), exclude=(), library="lighthouse")
        self.assertEqual(_rules(scan), {rel: "webonyx_signature"})

    def test_parent_namespace_aliases(self):
        for use_line, param in (
            ("use GraphQL\\Type as T;", "T\\Definition\\ResolveInfo"),
            ("use GraphQL as G;", "G\\Type\\Definition\\ResolveInfo"),
        ):
            with self.subTest(use_line=use_line):
                scan = self._scan({"src/Shop/ProductResolver.php": self._php(use_line, param)})
                self.assertEqual(_rules(scan), {"src/Shop/ProductResolver.php": "webonyx_signature"})
                self.assertTrue(re.search(GRAPHQL_SYMBOL_RE, self._php(use_line, param)))

    def test_unrelated_definition_alias_is_not_a_resolver(self):
        text = self._php("use Acme\\Schema\\Definition as Gql;", "Gql\\ResolveInfo")
        scan = self._scan({"src/Shop/ProductResolver.php": text})
        self.assertEqual(scan.items, [])
        self.assertEqual(scan.symbol_files, [])
        self.assertIsNone(re.search(GRAPHQL_SYMBOL_RE, text))

    def test_alias_import_without_resolve_info_use_is_symbol_only(self):
        text = "<?php\nuse GraphQL\\Type\\Definition as Gql;\nfinal class X { public Gql\\ObjectType $t; }\n"
        scan = self._scan({"src/Shop/X.php": text})
        self.assertEqual(scan.items, [])
        self.assertEqual(scan.symbol_files, ["src/Shop/X.php"])


class ResolverScanScopeTests(unittest.TestCase):
    def test_default_exclusions_and_hidden_dirs(self):
        scan = _scan_fixture()
        found = set(_rules(scan)) | set(scan.symbol_files)
        self.assertNotIn("src/Tests/Fake/TestOnlyResolver.php", found)
        self.assertNotIn("src/.generated/HiddenResolver.php", found)
        self.assertIn("src/Legacy/LegacyResolver.php", found)

    def test_user_exclude(self):
        for exclude in (("src/Legacy",), ("src/Legacy/",), ("/src/Legacy/",)):
            with self.subTest(exclude=exclude):
                scan = _scan_fixture(exclude=exclude)
                self.assertNotIn("src/Legacy/LegacyResolver.php", _rules(scan))
                self.assertNotIn("src/Legacy/LegacyResolver.php", scan.symbol_files)

    def test_only_given_source_roots(self):
        scan = _scan_fixture(roots=("app",))
        self.assertEqual(_rules(scan), {"app/Gql/RootQuery.php": "webonyx_signature"})
        self.assertEqual(_scan_fixture(roots=("lib",)), ResolverScan(items=[], symbol_files=[], capped=False))

    def test_scan_does_not_need_library_in_composer(self):
        root = Path(tempfile.mkdtemp())
        shutil.copytree(FIX_RESOLVERS / "src" / "Webonyx", root / "src" / "Webonyx")
        (root / "composer.json").write_text('{"require": {"acme/app-kernel": "^1.0"}}', encoding="utf-8")
        self.assertIsNone(detect_graphql(root))
        scan = discover_resolvers(root, ("src",), exclude=(), library=None)
        self.assertIn("src/Webonyx/UserQueryType.php", _rules(scan))

    def test_oversized_file_skipped(self):
        root = Path(tempfile.mkdtemp())
        target = root / "src/Big.php"
        target.parent.mkdir(parents=True)
        target.write_text(
            "<?php\nuse GraphQL\\Type\\Definition\\ResolveInfo;\n"
            "function resolve($r, $a, $c, ResolveInfo $i) {}\n" + "// pad\n" * 64,
            encoding="utf-8",
        )
        with mock.patch.object(graphql_detect, "DEFAULT_MAX_FILE_SIZE", 64):
            scan = discover_resolvers(root, ("src",), exclude=(), library=None)
        self.assertEqual(scan, ResolverScan(items=[], symbol_files=[], capped=False))

    def test_symlink_escaping_project_skipped(self):
        outside = Path(tempfile.mkdtemp())
        shutil.copy(FIX_RESOLVERS / "src/Webonyx/UserQueryType.php", outside / "Escaped.php")
        root = Path(tempfile.mkdtemp())
        (root / "src").mkdir()
        (root / "src" / "Escaped.php").symlink_to(outside / "Escaped.php")
        scan = discover_resolvers(root, ("src",), exclude=(), library=None)
        self.assertEqual(scan.items, [])


class ResolverCapTests(unittest.TestCase):
    def test_cap_limits_items_but_not_symbol_files(self):
        with mock.patch.object(graphql_detect, "GRAPHQL_RESOLVERS_CAP", 3):
            scan = _scan_fixture()
            payload = resolvers_payload(scan, "webonyx")
        self.assertTrue(scan.capped)
        self.assertEqual(len(scan.items), 3)
        full = _scan_fixture()
        self.assertEqual(scan.items, full.items[:3])
        self.assertEqual(scan.symbol_files, full.symbol_files)
        self.assertEqual(payload.status, "partial")
        self.assertIn("capped at 3", payload.reason)
        self.assertEqual(payload.items, scan.items)

    def test_exactly_at_cap_is_not_capped(self):
        count = len(_scan_fixture().items)
        with mock.patch.object(graphql_detect, "GRAPHQL_RESOLVERS_CAP", count):
            scan = _scan_fixture()
        self.assertFalse(scan.capped)
        self.assertEqual(resolvers_payload(scan, None).status, "ok")


class ResolversPayloadTests(unittest.TestCase):
    def test_ok_with_items(self):
        scan = _scan_fixture()
        payload = resolvers_payload(scan, "webonyx")
        self.assertEqual(payload.status, "ok")
        self.assertEqual(payload.items, scan.items)
        self.assertIsNone(payload.data)

    def test_partial_when_symbols_without_signatures(self):
        scan = ResolverScan(items=[], symbol_files=["src/A.php", "src/B.php"], capped=False)
        payload = resolvers_payload(scan, None)
        self.assertEqual(payload.status, "partial")
        self.assertEqual(payload.items, [])
        self.assertIn("2 file(s)", payload.reason)

    def test_partial_when_library_without_resolvers(self):
        payload = resolvers_payload(ResolverScan(items=[], symbol_files=[], capped=False), "lighthouse")
        self.assertEqual(payload.status, "partial")
        self.assertEqual(payload.items, [])
        self.assertIn("lighthouse", payload.reason)

    def test_none_without_library_or_symbols(self):
        payload = resolvers_payload(ResolverScan(items=[], symbol_files=[], capped=False), None)
        self.assertEqual(payload.status, "none")
        self.assertEqual(payload.items, [])
        self.assertTrue(payload.reason)

    def test_payload_does_not_alias_scan_items(self):
        scan = _scan_fixture()
        payload = resolvers_payload(scan, None)
        payload.items[0]["file"] = "mutated"
        self.assertNotEqual(scan.items[0]["file"], "mutated")


if __name__ == "__main__":
    unittest.main()
