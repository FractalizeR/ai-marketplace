"""Schema declarations for recon_bags keys added after the initial set.

Verifies that `routes_authz_matrix`, `sensitive_columns`, `authenticators` and
`graphql_resolvers` are registered in `RECON_BAGS_SCHEMA` with the contracted
item_keys. These checks are
deliberately structural (no PHP runtime needed) so the schema invariant is
guarded even when the extractor isn't on PATH.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
BIN_DIR = THIS_DIR.parent.parent
sys.path.insert(0, str(BIN_DIR))

from recon.recipes import symfony as recipe_symfony  # noqa: E402


class RoutesAuthzMatrixSchema(unittest.TestCase):
    def test_section_registered(self) -> None:
        spec = recipe_symfony.RECON_BAGS_SCHEMA["stack"]["symfony"].get("routes_authz_matrix")
        self.assertIsNotNone(spec, "routes_authz_matrix must be in RECON_BAGS_SCHEMA")
        self.assertEqual(spec.shape, "list")
        self.assertFalse(spec.required, "routes_authz_matrix must be optional (3.4.0 transitional)")

    def test_item_keys_match_contract(self) -> None:
        spec = recipe_symfony.RECON_BAGS_SCHEMA["stack"]["symfony"]["routes_authz_matrix"]
        expected = frozenset({
            "route_name", "file", "line", "methods", "path",
            "effective_middleware", "matched_access_control", "firewall",
            "csrf_protection", "authz_evidence", "access_control_interpreted",
        })
        self.assertEqual(spec.item_keys, expected)


class SensitiveColumnsSchema(unittest.TestCase):
    def test_section_registered(self) -> None:
        spec = recipe_symfony.RECON_BAGS_SCHEMA["stack"]["symfony"].get("sensitive_columns")
        self.assertIsNotNone(spec, "sensitive_columns must be in RECON_BAGS_SCHEMA")
        self.assertEqual(spec.shape, "list")
        self.assertFalse(spec.required, "sensitive_columns must be optional (3.4.0 transitional)")

    def test_item_keys_match_contract(self) -> None:
        spec = recipe_symfony.RECON_BAGS_SCHEMA["stack"]["symfony"]["sensitive_columns"]
        expected = frozenset({
            "entity_class", "file", "field_name", "column_type",
            "name_pattern_matched", "encryption_status", "encryption_evidence",
        })
        self.assertEqual(spec.item_keys, expected)


class AuthenticatorsSchema(unittest.TestCase):
    def test_item_keys_match_contract(self) -> None:
        spec = recipe_symfony.RECON_BAGS_SCHEMA["stack"]["symfony"].get("authenticators")
        self.assertIsNotNone(spec, "authenticators must be in RECON_BAGS_SCHEMA")
        self.assertEqual(spec.shape, "list")
        self.assertFalse(spec.required, "pre-5.3 CONTEXT.md has no authenticators bag")
        self.assertEqual(spec.item_keys, frozenset({
            "class", "file", "line", "firewalls", "origin", "package",
        }))


class GraphqlResolversSchema(unittest.TestCase):
    def test_item_keys_match_contract(self) -> None:
        spec = recipe_symfony.RECON_BAGS_SCHEMA["stack"]["symfony"].get("graphql_resolvers")
        self.assertIsNotNone(spec, "graphql_resolvers must be in RECON_BAGS_SCHEMA")
        self.assertEqual(spec.shape, "list")
        self.assertFalse(spec.required, "pre-5.3 CONTEXT.md has no graphql_resolvers bag")
        self.assertEqual(spec.item_keys, frozenset({"file", "rule"}))


class SkeletonCarriesNewBags(unittest.TestCase):
    def test_empty_skeleton_lists_both_new_bags(self) -> None:
        result = recipe_symfony._empty_skeleton("no extractor")
        bag = result.recon_bags["stack"]["symfony"]
        for key in ("authenticators", "graphql_resolvers"):
            self.assertIn(key, bag)
            self.assertEqual(bag[key].status, "unknown")
            self.assertIsNone(bag[key].source_files, f"{key} is a list section")


class SanityProbesIncludeNewSections(unittest.TestCase):
    def test_routes_authz_probe_present(self) -> None:
        probes = recipe_symfony.sanity_probes()
        labels = {p.label for p in probes}
        self.assertIn("symfony.routes_authz_matrix", labels)
        probe = next(p for p in probes if p.label == "symfony.routes_authz_matrix")
        self.assertEqual(probe.section_path,
                         "recon_bags.stack.symfony.routes_authz_matrix")
        # content_filter narrows to actual #[Route] usage.
        self.assertIsNotNone(probe.content_filter)

    def test_sensitive_columns_probe_present(self) -> None:
        probes = recipe_symfony.sanity_probes()
        labels = {p.label for p in probes}
        self.assertIn("symfony.sensitive_columns", labels)
        probe = next(p for p in probes if p.label == "symfony.sensitive_columns")
        self.assertEqual(probe.section_path,
                         "recon_bags.stack.symfony.sensitive_columns")
        # sensitive_columns is a semantic subset (only sensitively-NAMED columns),
        # not a filename universe, so it is hallucination-only: coverage disabled,
        # no coverage-ratio content_filter. A filename/whole-file glob cannot
        # reproduce the collector's column-name-scoped predicate.
        self.assertFalse(probe.coverage)
        self.assertIsNone(probe.content_filter)

    def test_authenticators_probe_pinned_to_full_fqns(self) -> None:
        import re
        probe = next(p for p in recipe_symfony.sanity_probes() if p.label == "Authenticators")
        self.assertEqual(probe.section_path, "recon_bags.stack.symfony.authenticators")
        rx = re.compile(probe.content_filter)
        for fqn in recipe_symfony.AUTHENTICATOR_SYMBOLS:
            self.assertRegex(f"use {fqn};", rx)
            self.assertRegex(f"class X extends \\{fqn} {{", rx)
        # A short name, a foreign namespace or a longer symbol is not the universe.
        self.assertNotRegex("use Acme\\Auth\\AuthenticatorInterface;", rx)
        self.assertNotRegex("class X implements AuthenticatorInterface {", rx)
        self.assertNotRegex(
            "use Acme\\Symfony\\Component\\Security\\Http\\Authenticator\\AbstractAuthenticator;", rx,
        )
        self.assertNotRegex(
            "use Symfony\\Component\\Security\\Http\\Authenticator\\Passport\\Passport;", rx,
        )

    def test_graphql_resolvers_probe_reuses_symbol_regex(self) -> None:
        from recon.graphql_detect import GRAPHQL_SYMBOL_RE
        probe = next(p for p in recipe_symfony.sanity_probes() if p.label == "GraphQL resolvers")
        self.assertEqual(probe.section_path, "recon_bags.stack.symfony.graphql_resolvers")
        self.assertEqual(probe.content_filter, GRAPHQL_SYMBOL_RE)
        self.assertTrue(probe.coverage)

    def test_http_controllers_probe_unions_admin_kind(self) -> None:
        # HTTP-controllers probe must accept both http_route and
        # http_route_admin so EasyAdmin controllers are not false coverage gaps.
        probes = recipe_symfony.sanity_probes()
        probe = next(p for p in probes if p.label == "HTTP controllers")
        self.assertEqual(set(probe.kind_filter), {"http_route", "http_route_admin"})

    def test_event_listener_probe_has_marker_content_filter(self) -> None:
        # Event-listener probe must narrow found to kernel-event markers so
        # Doctrine/Messenger "*Listener.php" files are not false coverage gaps.
        probes = recipe_symfony.sanity_probes()
        probe = next(p for p in probes if p.label == "Event listeners/subscribers")
        self.assertIsNotNone(probe.content_filter)
        self.assertIn("AsEventListener", probe.content_filter)
        self.assertIn("EventSubscriberInterface", probe.content_filter)


if __name__ == "__main__":
    unittest.main()
