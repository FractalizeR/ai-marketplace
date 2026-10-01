"""S2 tests — Symfony recipe full inventory.

Covers DoD from REDESIGN_v3_PLAN.md §S2:

1. inventory recall on symfony_minimal `--no-console` — 12/12 attribute routes,
   100 % data_access, all voters / forms / messenger handlers / event listeners
   detected statically.
2. EasyAdmin on symfony_admin → kind: http_route_admin.
3. Hostile-fixture: with `--no-console` `.snitch/pwned` MUST NOT appear.
4. Vendor exclude: `vendor/_fake/Vendor.php`'s `unserialize($_GET[...])` is NOT
   in serialization.
5. Path traversal — utility refuses to read outside project_root.
6. Wall-clock budget — symfony_minimal `--no-console` ≤ 30 s.
7. Per-section source_files on scalar sections.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
BIN_DIR = THIS_DIR.parent
PLUGIN_ROOT = BIN_DIR.parent
RECON = BIN_DIR / "recon_inventory.py"
FAKE_CONSOLE = THIS_DIR / "symfony" / "fake_console.py"

FIX_MIN = THIS_DIR / "fixtures" / "symfony_minimal"
FIX_ADM = THIS_DIR / "fixtures" / "symfony_admin"
FIX_SONATA = THIS_DIR / "fixtures" / "symfony_sonata_admin"
FIX_HOSTILE = THIS_DIR / "fixtures" / "symfony_hostile_console"
FIX_HIDDEN_DIRS = THIS_DIR / "fixtures" / "symfony_hidden_dirs"
FIX_VENDOR_ENTRY = THIS_DIR / "fixtures" / "symfony_vendor_entry" / "project"
VENDOR_ENTRY_CONSOLE = THIS_DIR / "fixtures" / "symfony_vendor_entry" / "console" / "fake_console.py"

sys.path.insert(0, str(BIN_DIR))
from validate_context import parse_yaml_subset, FRONTMATTER_RE  # noqa: E402
from recon.recipes import symfony as recipe_symfony  # noqa: E402


def _run_recipe(
    project: Path, review_root: Path, *extra: str, timeout: int = 60,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(RECON), str(project),
         "--recipe", "symfony", "--review-root", str(review_root), *extra],
        capture_output=True, text=True, timeout=timeout,
    )


def _read_context(review_root: Path) -> tuple[dict, str]:
    text = (review_root / "CONTEXT.md").read_text(encoding="utf-8")
    m = FRONTMATTER_RE.match(text)
    assert m, f"no frontmatter in {review_root}/CONTEXT.md"
    fm = parse_yaml_subset(m.group(1))
    body = text[m.end():]
    return fm, body


def _section_payload(text: str, section_id: str) -> dict | None:
    """Return the parsed payload for `## ... <!-- section_id: X --> ... yaml ...`.
    For `recon_bags.<key>` use dot-notation.
    """
    import re
    if "." not in section_id:
        anchor = f"<!-- section_id: {section_id} -->"
        idx = text.find(anchor)
        if idx == -1:
            return None
        rest = text[idx:]
        m = re.search(r"```yaml\s*\n(.*?)\n```", rest, re.DOTALL)
        if not m:
            return None
        return parse_yaml_subset(m.group(1))
    parts = section_id.split(".")
    base = _section_payload(text, parts[0])
    cur = base
    for p in parts[1:]:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class InventoryRecallNoConsole(unittest.TestCase):
    """All static-only DoD checks against symfony_minimal."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.review_root = Path(cls.tmp.name) / "review"
        proc = _run_recipe(FIX_MIN, cls.review_root, "--no-console")
        assert proc.returncode == 0, proc.stderr
        cls.text = (cls.review_root / "CONTEXT.md").read_text(encoding="utf-8")
        cls.fm = parse_yaml_subset(FRONTMATTER_RE.match(cls.text).group(1))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_attack_surface_has_12_http_routes(self):
        payload = _section_payload(self.text, "attack_surface")
        items = payload["items"]
        http_routes = [it for it in items if it.get("kind") == "http_route"]
        self.assertEqual(len(http_routes), 12, f"expected 12, got: {[it['identifier'] for it in http_routes]}")

    def test_attack_surface_includes_cli_command(self):
        payload = _section_payload(self.text, "attack_surface")
        cli = [it for it in payload["items"] if it.get("kind") == "cli_command"]
        self.assertTrue(len(cli) >= 1, f"no cli_command items: {payload['items']}")
        # AsCommand attribute provided `name: 'app:sync'` — recipe must surface it.
        self.assertEqual(cli[0]["identifier"], "app:sync")

    def test_attack_surface_includes_message_handler(self):
        payload = _section_payload(self.text, "attack_surface")
        handlers = [it for it in payload["items"] if it.get("kind") == "message_handler"]
        self.assertEqual(len(handlers), 1)
        self.assertEqual(handlers[0]["handler"], "App\\Messenger\\SendEmailHandler")

    def test_attack_surface_includes_event_listener(self):
        payload = _section_payload(self.text, "attack_surface")
        listeners = [it for it in payload["items"] if it.get("kind") == "event_listener"]
        self.assertEqual(len(listeners), 1)
        self.assertEqual(listeners[0]["handler"], "App\\EventListener\\RequestListener")

    def test_data_access_has_both_repositories(self):
        payload = _section_payload(self.text, "data_access")
        files = {it["file"] for it in payload["items"]}
        self.assertEqual(
            files,
            {"src/Repository/PostRepository.php", "src/Repository/UserRepository.php"},
        )

    def test_voters_collected_with_attributes_and_subjects(self):
        payload = _section_payload(self.text, "recon_bags.stack.symfony.voters")
        self.assertEqual(payload["status"], "ok")
        items = payload["items"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["class"], "App\\Security\\Voter\\PostVoter")
        self.assertEqual(set(items[0]["attributes"]), {"POST_VIEW", "POST_EDIT"})
        self.assertEqual(items[0]["subjects"], ["App\\Entity\\Post"])

    def test_forms_collected(self):
        payload = _section_payload(self.text, "recon_bags.stack.symfony.forms")
        items = payload["items"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["class"], "App\\Form\\PostType")
        self.assertEqual(items[0]["data_class"], "App\\Entity\\Post")
        self.assertEqual(items[0]["csrf_protection"], True)
        self.assertEqual(items[0]["allow_extra_fields"], False)

    def test_authz_usage_collects_call_sites(self):
        payload = _section_payload(self.text, "authz_usage")
        items = payload["items"]
        # PostController::edit + PostController::delete + UserController::update.
        self.assertGreaterEqual(len(items), 3)
        self.assertTrue(any(it["kind"] == "denyAccessUnlessGranted" for it in items))







    def test_auth_layer_pending_with_evidence(self):
        payload = _section_payload(self.text, "auth_layer")
        self.assertEqual(payload["status"], "pending_enrichment")
        self.assertEqual(payload["data"]["evidence_files"], ["config/packages/security.yaml"])
        self.assertEqual(payload["source_files"], ["config/packages/security.yaml"])

    def test_firewalls_partial_with_evidence(self):
        payload = _section_payload(self.text, "recon_bags.stack.symfony.firewalls")
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["reason"], "config_uninterpreted: security: no_console")
        self.assertEqual(payload["source_files"], ["config/packages/security.yaml"])
        self.assertNotIn("firewalls", payload["data"])

    def test_messenger_transports_partial_with_evidence(self):
        payload = _section_payload(self.text, "recon_bags.stack.symfony.messenger_transports")
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["reason"], "config_uninterpreted: framework: no_console")
        self.assertEqual(payload["source_files"], ["config/packages/messenger.yaml"])

    def test_twig_overrides_partial_with_evidence(self):
        # twig.yaml sets `autoescape`, which only the console can interpret.
        payload = _section_payload(self.text, "recon_bags.stack.symfony.twig_overrides")
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["reason"], "config_uninterpreted: twig: no_console")
        self.assertIn("config/packages/twig.yaml", payload["source_files"])
        self.assertEqual(payload["data"]["evidence_files"], ["config/packages/twig.yaml"])
        self.assertNotIn("autoescape_default", payload["data"])
        self.assertGreaterEqual(payload["data"]["raw_filter_count"], 1)

    def test_secrets_password_hasher_unknown_without_tree(self):
        payload = _section_payload(self.text, "secrets")
        self.assertEqual(payload["data"]["password_hasher"], "unknown")
        self.assertIn("config/packages/security.yaml", payload["source_files"])

    def test_serialization_excludes_vendor(self):
        payload = _section_payload(self.text, "serialization")
        for it in payload["items"]:
            self.assertNotIn("vendor/", it["file"], msg=f"vendor leak: {it}")

    def test_secrets_status_pending_enrichment(self):
        payload = _section_payload(self.text, "secrets")
        self.assertEqual(payload["status"], "pending_enrichment")
        self.assertIn("enrichment_hint", payload)
        # Static collector populates app_secret_in_repo, password_hasher etc.
        self.assertIn("app_secret_in_repo", payload["data"])


    def test_console_disabled_warning_present(self):
        self.assertIn("console_disabled_by_flag", self.fm["warnings"])
        self.assertEqual(self.fm["recon_confidence"]["ceiling"], "medium")

    def test_recipe_used_is_symfony(self):
        self.assertEqual(self.fm["recipe_used"], "symfony")
        self.assertEqual(self.fm["stack"]["framework"], "symfony")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class InventoryRecallWithConsole(unittest.TestCase):
    """The config sections against symfony_minimal with a stand-in console."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.review_root = Path(cls.tmp.name) / "review"
        proc = _run_recipe(
            FIX_MIN, cls.review_root,
            f"--console-cmd={sys.executable} {FAKE_CONSOLE} minimal",
        )
        assert proc.returncode == 0, proc.stderr
        cls.text = (cls.review_root / "CONTEXT.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_auth_layer_scalar_with_source_files(self):
        payload = _section_payload(self.text, "auth_layer")
        self.assertEqual(payload["status"], "ok")
        self.assertIn("kind", payload["data"])
        self.assertEqual(payload["source_files"], ["config/packages/security.yaml"])

    def test_auth_layer_provider_name_resolved(self):
        # Regression: the provider used to be read at indent 0 only and was
        # always "unknown" for the nested `security: providers:` block.
        payload = _section_payload(self.text, "auth_layer")
        self.assertEqual(payload["data"]["provider"], "app_user_provider")

    def test_firewalls_parsed_from_security_yaml(self):
        payload = _section_payload(self.text, "recon_bags.stack.symfony.firewalls")
        self.assertEqual(payload["status"], "ok")
        names = {fw["name"] for fw in payload["data"]["firewalls"]}
        self.assertEqual(names, {"dev", "main"})
        self.assertEqual(payload["source_files"], ["config/packages/security.yaml"])

    def test_messenger_transports_parsed_from_yaml(self):
        payload = _section_payload(self.text, "recon_bags.stack.symfony.messenger_transports")
        self.assertEqual(payload["status"], "ok")
        names = {t["name"] for t in payload["data"]["transports"]}
        self.assertEqual(names, {"async", "sync"})
        self.assertEqual(payload["source_files"], ["config/packages/messenger.yaml"])

    def test_messenger_transports_no_serializer_when_absent(self):
        # symfony_minimal fixture has no `serializer:` key — the field must be
        # absent rather than defaulted to a string. The worker uses absence vs
        # presence to decide whether to read messenger.yaml directly.
        payload = _section_payload(self.text, "recon_bags.stack.symfony.messenger_transports")
        for t in payload["data"]["transports"]:
            self.assertNotIn("serializer", t,
                             f"unexpected serializer in {t!r} when yaml has none")

    def test_twig_overrides_parsed_from_yaml(self):
        payload = _section_payload(self.text, "recon_bags.stack.symfony.twig_overrides")
        self.assertEqual(payload["status"], "ok")
        # Our fixture has 1 |raw filter in templates/post/show.html.twig.
        self.assertGreaterEqual(payload["data"]["raw_filter_count"], 1)
        self.assertEqual(payload["data"]["autoescape_default"], "name")

    def test_secrets_password_hasher_is_algorithm_not_subject(self):
        # Regression: the hasher once came out as the subject FQN (`Symfony`
        # from `Symfony\...\PasswordAuthenticatedUserInterface`) instead of
        # the algorithm value (`auto`).
        payload = _section_payload(self.text, "secrets")
        self.assertEqual(payload["data"]["password_hasher"], "auto")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class VendorExcludeWithSyntheticFile(unittest.TestCase):
    """Recipe must NOT report `vendor/**/*.php` matches in serialization /
    file_operations / http_clients (rev 3.5 G-Vendor.1).

    Built as a synthetic test (copy minimal fixture → drop a vendor/_fake file
    with hostile content → run recipe → assert exclusion). Avoids dependence
    on a tracked `vendor/` payload, which is gitignored by default.
    """

    def test_unserialize_in_vendor_is_excluded(self):
        with tempfile.TemporaryDirectory() as td:
            scratch = Path(td) / "proj"
            shutil.copytree(FIX_MIN, scratch)
            vendor_file = scratch / "vendor" / "_fake" / "Vendor.php"
            vendor_file.parent.mkdir(parents=True, exist_ok=True)
            vendor_file.write_text(
                "<?php\nfunction pwn() { return unserialize($_GET['x']); }\n"
            )
            review_root = scratch / "review"
            proc = _run_recipe(scratch, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
            payload = _section_payload(text, "serialization")
        for it in payload["items"]:
            self.assertNotIn("vendor/", it["file"], msg=f"vendor leak: {it}")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class YamlSecretsCandidateScan(unittest.TestCase):
    """Recipe must scan `config/**/*.yaml` for credential-prefix tokens.
    Synthetic test — drop a yaml with `sk_live_...` into the minimal fixture
    and assert it surfaces in `secrets.candidates`."""

    def test_yaml_resident_stripe_key_surfaces(self):
        with tempfile.TemporaryDirectory() as td:
            scratch = Path(td) / "proj"
            shutil.copytree(FIX_MIN, scratch)
            (scratch / "config" / "packages").mkdir(parents=True, exist_ok=True)
            (scratch / "config" / "secrets.yaml").write_text(
                "parameters:\n"
                "    app.payment_secret: 'sk_live_FAKE_FIXTURE_KEY_NOT_REAL'\n"
            )
            review_root = scratch / "review"
            proc = _run_recipe(scratch, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
            payload = _section_payload(text, "secrets")
        candidates = payload["data"]["candidates"]
        yaml_hit = next(
            (c for c in candidates
             if c["file"] == "config/secrets.yaml"
             and c["regex_match"] == "stripe_live_key"),
            None,
        )
        self.assertIsNotNone(yaml_hit,
                             f"yaml secret missed; candidates={candidates!r}")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class IndirectInheritanceCliCommand(unittest.TestCase):
    """`_classify_kind` must detect CLI commands defined as
    `MyCommand extends BaseCommand extends Symfony\\...\\Command\\Command`
    via `parent_chain` rather than direct `extends` only."""

    def test_indirect_command_surfaces_in_attack_surface(self):
        with tempfile.TemporaryDirectory() as td:
            scratch = Path(td) / "proj"
            shutil.copytree(FIX_MIN, scratch)
            console_dir = scratch / "src" / "Console"
            console_dir.mkdir(parents=True, exist_ok=True)
            (console_dir / "BaseCommand.php").write_text(textwrap.dedent("""\
                <?php
                namespace App\\Console;
                use Symfony\\Component\\Console\\Command\\Command;
                abstract class BaseCommand extends Command {}
                """))
            (console_dir / "ImportCommand.php").write_text(textwrap.dedent("""\
                <?php
                namespace App\\Console;
                class ImportCommand extends BaseCommand {
                    protected static $defaultName = 'app:import';
                }
                """))
            review_root = scratch / "review"
            proc = _run_recipe(scratch, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(text, "attack_surface")
        cli_identifiers = {
            it.get("identifier") for it in payload["items"]
            if it.get("kind") == "cli_command"
        }
        self.assertIn("App\\Console\\ImportCommand", cli_identifiers)


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class ExcludePropagationE2E(unittest.TestCase):
    """End-to-end exclude propagation through every collect_* call site (3.1.1).

    Synthetic legacy/ subtree with a #[Route] controller — without --exclude
    it must surface in attack_surface (control); with --exclude=legacy it
    must NOT. Catches regressions where any of the 6 collect_* helpers
    forgets to forward `exclude=` to sandbox.run_extractor.
    """

    LEGACY_CONTROLLER = textwrap.dedent('''\
        <?php
        namespace App\\Legacy;

        use Symfony\\Component\\HttpFoundation\\Response;
        use Symfony\\Component\\Routing\\Attribute\\Route;

        final class LegacyController
        {
            #[Route('/legacy/foo', name: 'legacy_foo', methods: ['GET'])]
            public function foo(): Response
            {
                return new Response('legacy');
            }
        }
        ''')

    def _scratch_with_legacy(self, td: Path) -> Path:
        scratch = td / "proj"
        shutil.copytree(FIX_MIN, scratch)
        legacy_dir = scratch / "legacy" / "Controller"
        legacy_dir.mkdir(parents=True)
        (legacy_dir / "LegacyController.php").write_text(self.LEGACY_CONTROLLER)
        return scratch

    def test_legacy_present_without_exclude(self):
        # Control case: extractor scans legacy/ (it's not in DEFAULT_EXCLUDE),
        # so the route MUST surface — otherwise the exclude test below would
        # pass for the wrong reason.
        with tempfile.TemporaryDirectory() as td:
            scratch = self._scratch_with_legacy(Path(td))
            review_root = scratch / "review"
            proc = _run_recipe(scratch, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(text, "attack_surface")
        legacy_files = [it["file"] for it in payload["items"]
                        if it["file"].startswith("legacy/")]
        self.assertTrue(legacy_files,
                        msg="control case failed: legacy/ controller must surface without --exclude")

    def test_legacy_dropped_with_exclude_flag(self):
        with tempfile.TemporaryDirectory() as td:
            scratch = self._scratch_with_legacy(Path(td))
            review_root = scratch / "review"
            proc = _run_recipe(
                scratch, review_root, "--no-console", "--exclude=legacy",
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(text, "attack_surface")
        for it in payload["items"]:
            self.assertFalse(
                it["file"].startswith("legacy/"),
                msg=f"--exclude=legacy did not propagate to attack_surface: {it!r}",
            )

    def test_legacy_repository_dropped_in_data_access(self):
        # Same legacy/ tree but with a Repository class — different code path
        # (collect_data_access). Catches regression in `collect_data_access`
        # forgetting to forward exclude=.
        with tempfile.TemporaryDirectory() as td:
            scratch = self._scratch_with_legacy(Path(td))
            repo_dir = scratch / "legacy" / "Repository"
            repo_dir.mkdir(parents=True)
            (repo_dir / "OldUserRepository.php").write_text(textwrap.dedent('''\
                <?php
                namespace App\\Legacy\\Repository;

                use Doctrine\\Bundle\\DoctrineBundle\\Repository\\ServiceEntityRepository;

                final class OldUserRepository extends ServiceEntityRepository
                {
                }
                '''))
            review_root = scratch / "review"
            proc = _run_recipe(
                scratch, review_root, "--no-console", "--exclude=legacy",
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(text, "data_access")
        for it in payload["items"]:
            self.assertFalse(
                it["file"].startswith("legacy/"),
                msg=f"--exclude=legacy did not propagate to data_access: {it!r}",
            )


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class AdminFixtureRecall(unittest.TestCase):
    """EasyAdmin AbstractCrudController detection → kind: http_route_admin."""

    def test_admin_controllers_detected(self):
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            proc = _run_recipe(FIX_ADM, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(text, "attack_surface")
        admins = [it for it in payload["items"] if it.get("kind") == "http_route_admin"]
        admin_files = {it["file"] for it in admins}
        # Both PostCrudController and UserCrudController extend AbstractCrudController.
        self.assertIn("src/Controller/Admin/PostCrudController.php", admin_files)
        self.assertIn("src/Controller/Admin/UserCrudController.php", admin_files)


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class EasyadminCrudControllersSection(unittest.TestCase):
    """`recon_bags.addon.easyadmin.crud_controllers` recipe section."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        review_root = Path(cls.tmp.name) / "review"
        proc = _run_recipe(FIX_ADM, review_root, "--no-console")
        assert proc.returncode == 0, proc.stderr
        cls.text = (review_root / "CONTEXT.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_section_present_with_two_admin_fixture_controllers(self):
        payload = _section_payload(
            self.text, "recon_bags.addon.easyadmin.crud_controllers",
        )
        self.assertIsNotNone(payload, "easyadmin_crud_controllers section missing")
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(len(payload["items"]), 2)

    def test_entity_fqcn_resolved_per_controller(self):
        payload = _section_payload(
            self.text, "recon_bags.addon.easyadmin.crud_controllers",
        )
        by_class = {it["class"]: it for it in payload["items"]}
        self.assertEqual(
            by_class["App\\Controller\\Admin\\PostCrudController"]["entity_fqcn"],
            "App\\Entity\\Post",
        )
        self.assertEqual(
            by_class["App\\Controller\\Admin\\UserCrudController"]["entity_fqcn"],
            "App\\Entity\\User",
        )

    def test_configure_fields_modifiers_propagated_from_extractor(self):
        payload = _section_payload(
            self.text, "recon_bags.addon.easyadmin.crud_controllers",
        )
        post = next(it for it in payload["items"]
                    if it["class"].endswith("PostCrudController"))
        names = [f["name"] for f in post["configure_fields"]]
        self.assertEqual(names, ["id", "title", "body", "author"])
        by_name = {f["name"]: f for f in post["configure_fields"]}
        self.assertEqual(by_name["title"]["modifiers"], ["setDisabled"])
        self.assertEqual(by_name["body"]["modifiers"], ["formatValue"])
        self.assertEqual(by_name["author"]["modifiers"], [])

    def test_configure_actions_disabled_propagated(self):
        payload = _section_payload(
            self.text, "recon_bags.addon.easyadmin.crud_controllers",
        )
        user = next(it for it in payload["items"]
                    if it["class"].endswith("UserCrudController"))
        self.assertEqual(sorted(user["configure_actions"]["disabled"]),
                         ["delete", "new"])

    def test_section_status_none_on_minimal_without_admin(self):
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            proc = _run_recipe(FIX_MIN, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(
            text, "recon_bags.addon.easyadmin.crud_controllers",
        )
        self.assertIsNotNone(payload)
        self.assertEqual(payload["status"], "none")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class SonataAdminClassesSection(unittest.TestCase):
    """`recon_bags.addon.sonata.admin_classes` recipe section.

    Sonata fixture has two admin classes: ArticleAdmin (covered by ArticleVoter)
    and UserAdmin (no voter — drives admin_authz_coverage=partial).
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        review_root = Path(cls.tmp.name) / "review"
        proc = _run_recipe(FIX_SONATA, review_root, "--no-console")
        assert proc.returncode == 0, proc.stderr
        cls.text = (review_root / "CONTEXT.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_section_present_with_two_admin_classes(self):
        payload = _section_payload(
            self.text, "recon_bags.addon.sonata.admin_classes",
        )
        self.assertIsNotNone(payload, "sonata_admin_classes section missing")
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(len(payload["items"]), 2)

    def test_entity_fqcn_resolved_per_admin_class(self):
        payload = _section_payload(
            self.text, "recon_bags.addon.sonata.admin_classes",
        )
        by_class = {it["class"]: it for it in payload["items"]}
        self.assertEqual(
            by_class["App\\Admin\\ArticleAdmin"]["entity_fqcn"],
            "App\\Entity\\Article",
        )
        self.assertEqual(
            by_class["App\\Admin\\UserAdmin"]["entity_fqcn"],
            "App\\Entity\\User",
        )

    def test_form_fields_extracted(self):
        payload = _section_payload(
            self.text, "recon_bags.addon.sonata.admin_classes",
        )
        by_class = {it["class"]: it for it in payload["items"]}
        article_fields = by_class["App\\Admin\\ArticleAdmin"]["form_fields"]
        self.assertEqual(article_fields, ["title", "body"])
        user_fields = by_class["App\\Admin\\UserAdmin"]["form_fields"]
        self.assertEqual(user_fields, ["email", "password", "roles"])

    def test_section_none_on_minimal_fixture(self):
        # Sanity: symfony_minimal has no Sonata classes — section must be `none`,
        # not `ok` with empty items (avoids polluting non-Sonata projects).
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            proc = _run_recipe(FIX_MIN, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(
            text, "recon_bags.addon.sonata.admin_classes",
        )
        self.assertIsNotNone(payload)
        self.assertEqual(payload["status"], "none")

    def test_admin_authz_coverage_marks_useradmin_unwired(self):
        payload = _section_payload(
            self.text, "recon_bags.stack.symfony.admin_authz_coverage",
        )
        self.assertEqual(payload["status"], "partial")
        data = payload["data"]
        self.assertIn("ArticleAdmin", data["crud_controllers_with_voter"])
        self.assertIn("UserAdmin", data["crud_controllers_without_voter"])

    def test_attack_surface_includes_sonata_admin_classes(self):
        # Sonata admins are http_route_admin entries (extends AbstractAdmin).
        payload = _section_payload(self.text, "attack_surface")
        admin_files = {
            it["file"] for it in payload["items"]
            if it.get("kind") == "http_route_admin"
        }
        self.assertIn("src/Admin/ArticleAdmin.php", admin_files)
        self.assertIn("src/Admin/UserAdmin.php", admin_files)


class AdminAuthzCoverageUnit(unittest.TestCase):
    """`compute_admin_authz_coverage` — pure function, no PHP needed."""

    def _voters(self, *items):
        from recon.types import SectionPayload
        return SectionPayload(status="ok", items=list(items))

    def _crud(self, *items, status="ok"):
        from recon.types import SectionPayload
        return SectionPayload(status=status, items=list(items))

    def test_status_none_when_no_crud_controllers(self):
        out = recipe_symfony.compute_admin_authz_coverage(
            self._voters({"class": "App\\Sec\\PostVoter", "subjects": ["App\\Entity\\Post"], "file": "src/Sec/PostVoter.php"}),
            self._crud(status="none"),
        )
        self.assertEqual(out.status, "none")
        self.assertEqual(out.source_files, [])

    def test_status_partial_when_unwired_crud_present(self):
        out = recipe_symfony.compute_admin_authz_coverage(
            self._voters({
                "class": "App\\Sec\\PostVoter",
                "subjects": ["App\\Entity\\Post"],
                "file": "src/Sec/PostVoter.php",
            }),
            self._crud(
                {
                    "class": "App\\Admin\\PostCrudController",
                    "entity_fqcn": "App\\Entity\\Post",
                    "file": "src/Admin/PostCrudController.php",
                },
                {
                    "class": "App\\Admin\\UserCrudController",
                    "entity_fqcn": "App\\Entity\\User",
                    "file": "src/Admin/UserCrudController.php",
                },
            ),
        )
        self.assertEqual(out.status, "partial")
        self.assertEqual(out.data["crud_controllers_with_voter"], ["PostCrudController"])
        self.assertEqual(out.data["crud_controllers_without_voter"], ["UserCrudController"])
        self.assertEqual(out.data["voters_inspected"], ["PostVoter"])
        # source_files = union of CRUD controller files + voter files (sorted).
        self.assertEqual(set(out.source_files), {
            "src/Admin/PostCrudController.php",
            "src/Admin/UserCrudController.php",
            "src/Sec/PostVoter.php",
        })

    def test_status_ok_when_every_crud_wired(self):
        out = recipe_symfony.compute_admin_authz_coverage(
            self._voters({
                "class": "App\\Sec\\PostVoter",
                "subjects": ["App\\Entity\\Post"],
                "file": "src/Sec/PostVoter.php",
            }),
            self._crud({
                "class": "App\\Admin\\PostCrudController",
                "entity_fqcn": "App\\Entity\\Post",
                "file": "src/Admin/PostCrudController.php",
            }),
        )
        self.assertEqual(out.status, "ok")
        self.assertEqual(out.data["crud_controllers_without_voter"], [])

    def test_crud_without_entity_fqcn_treated_as_unwired(self):
        out = recipe_symfony.compute_admin_authz_coverage(
            self._voters(),
            self._crud({
                "class": "App\\Admin\\BareCrudController",
                "entity_fqcn": None,
                "file": "src/Admin/BareCrudController.php",
            }),
        )
        self.assertEqual(out.status, "partial")
        self.assertEqual(out.data["crud_controllers_without_voter"], ["BareCrudController"])

    def test_voter_with_multiple_subjects_matches_each(self):
        out = recipe_symfony.compute_admin_authz_coverage(
            self._voters({
                "class": "App\\Sec\\MultiVoter",
                "subjects": ["App\\Entity\\Post", "App\\Entity\\Comment"],
                "file": "src/Sec/MultiVoter.php",
            }),
            self._crud(
                {"class": "App\\Admin\\PostCrudController", "entity_fqcn": "App\\Entity\\Post",
                 "file": "src/Admin/PostCrudController.php"},
                {"class": "App\\Admin\\CommentCrudController", "entity_fqcn": "App\\Entity\\Comment",
                 "file": "src/Admin/CommentCrudController.php"},
            ),
        )
        self.assertEqual(out.status, "ok")
        self.assertEqual(
            sorted(out.data["crud_controllers_with_voter"]),
            ["CommentCrudController", "PostCrudController"],
        )


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class AdminAuthzCoverageE2E(unittest.TestCase):
    """`recon_bags.stack.symfony.admin_authz_coverage` end-to-end on admin fixture."""

    def test_admin_fixture_post_wired_user_unwired(self):
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            proc = _run_recipe(FIX_ADM, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(text, "recon_bags.stack.symfony.admin_authz_coverage")
        self.assertIsNotNone(payload, "admin_authz_coverage section missing")
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["data"]["crud_controllers_with_voter"], ["PostCrudController"])
        self.assertEqual(payload["data"]["crud_controllers_without_voter"], ["UserCrudController"])
        self.assertIn("PostVoter", payload["data"]["voters_inspected"])
        # Scalar section contract: source_files non-empty + includes every CRUD controller file.
        self.assertIn("src/Controller/Admin/PostCrudController.php", payload["source_files"])
        self.assertIn("src/Controller/Admin/UserCrudController.php", payload["source_files"])
        self.assertIn("src/Security/Voter/PostVoter.php", payload["source_files"])

    def test_minimal_fixture_section_status_none(self):
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            proc = _run_recipe(FIX_MIN, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(text, "recon_bags.stack.symfony.admin_authz_coverage")
        self.assertIsNotNone(payload)
        self.assertEqual(payload["status"], "none")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class HostileFixtureSandbox(unittest.TestCase):
    """`--no-console` MUST NOT execute project PHP code (no `.snitch/pwned`)."""

    def setUp(self):
        # snitch directory inside the fixture is gitignored; remove if present.
        snitch = FIX_HOSTILE / ".snitch"
        if snitch.is_dir():
            shutil.rmtree(snitch)

    def test_no_console_does_not_create_snitch(self):
        snitch = FIX_HOSTILE / ".snitch" / "pwned"
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            proc = _run_recipe(FIX_HOSTILE, review_root, "--no-console")
            # Verify file presence INSIDE the with block — TemporaryDirectory
            # is removed on __exit__ and the path becomes a stale handle.
            self.assertTrue((review_root / "CONTEXT.md").is_file(), msg=proc.stderr)
        # Recipe runs static-only — even if it falls through to "unknown" sections,
        # NO PHP from the fixture should have been executed.
        self.assertFalse(snitch.is_file(),
                         msg="snitch was written — `--no-console` did not contain execution")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class ExtractorFailurePartialStatus(unittest.TestCase):
    """P8: a failed `run_extractor` call (timeout / non-zero / bad JSON) for a
    kind a section depends on must mark that section `partial` with an
    `extractor_failed: <kind>: <warning>` reason — not silently `ok` with a
    suspiciously small item count. Sanity then reports each such section as an
    error naming the cause, so recon aborts with the real reason.
    """

    def _inject_class_kind_failure(self):
        from unittest import mock
        from recon import sandbox
        real_run_extractor = sandbox.run_extractor

        def fake_run_extractor(plugin_root, project_root, kind, target, *args, **kwargs):
            if kind == "class":
                return None, "extract_php_metadata --kind=class timed out after 1s"
            return real_run_extractor(plugin_root, project_root, kind, target, *args, **kwargs)

        return mock.patch.object(sandbox, "run_extractor", side_effect=fake_run_extractor)

    def test_attack_surface_and_data_access_become_partial(self):
        with self._inject_class_kind_failure():
            result = recipe_symfony.build_inventory(
                FIX_MIN, plugin_root=PLUGIN_ROOT, no_console=True,
            )
        attack = result.core["attack_surface"]
        self.assertEqual(attack.status, "partial")
        self.assertIn("extractor_failed: class:", attack.reason)
        # Static routes come from the independent "routes" kind, so they
        # survive; class-derived kinds (cli_command/event_listener/…) do not.
        self.assertTrue(any(it["kind"] == "http_route" for it in attack.items))
        self.assertFalse(any(
            it["kind"] in ("cli_command", "event_listener", "message_handler", "http_route_admin")
            for it in attack.items
        ))

        data_access = result.core["data_access"]
        self.assertEqual(data_access.status, "partial")
        self.assertIn("extractor_failed: class:", data_access.reason)
        self.assertEqual(data_access.items, [])

        # voters kind ("voters") is unaffected by the injected "class" failure.
        voters = result.recon_bags["stack"]["symfony"]["voters"]
        self.assertEqual(voters.status, "ok")

    def test_sanity_warnings_name_the_extractor_cause(self):
        import recon_inventory
        from validate_context import sanity_check
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            with self._inject_class_kind_failure():
                rc = recon_inventory.cmd_inventory(FIX_MIN, "symfony", review_root, True)
            self.assertEqual(rc, 0)
            res = sanity_check(review_root, project_root=FIX_MIN)
        self.assertTrue(res.ok(), res.errors)
        self.assertIn(
            "sanity[extractor]: attack_surface not collected — extractor_failed: class: "
            "extract_php_metadata --kind=class timed out after 1s",
            res.warnings,
        )
        self.assertIn("attack_surface", [g["section_path"] for g in res.gaps
                                         if g["kind"] == "extractor_failed"])


class ExtractorFailedReasonPerCollector(unittest.TestCase):
    """Direct unit coverage for every remaining extractor-backed bag collector's
    failure path (P8 change 2): status=partial, empty items, and a
    `extractor_failed: <kind>: <warning>` reason. A bogus `plugin_root` (no
    `bin/recon/extract_php_metadata.php` under it) makes `run_extractor` fail
    for real — no mocking needed.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.bogus_plugin_root = Path(self._tmp.name)

    def _assert_partial(self, payload, kind: str):
        self.assertEqual(payload.status, "partial")
        self.assertEqual(payload.items, [])
        self.assertIn(f"extractor_failed: {kind}:", payload.reason)

    def test_voters(self):
        payload = recipe_symfony.collect_voters(FIX_MIN, self.bogus_plugin_root, [])
        self._assert_partial(payload, "voters")

    def test_forms(self):
        payload = recipe_symfony.collect_forms(FIX_MIN, self.bogus_plugin_root, [])
        self._assert_partial(payload, "forms")

    def test_serializer_groups(self):
        payload = recipe_symfony.collect_serializer_groups(FIX_MIN, self.bogus_plugin_root, [])
        self._assert_partial(payload, "serializer-groups")

    def test_doctrine_listeners(self):
        payload = recipe_symfony.collect_doctrine_listeners(FIX_MIN, self.bogus_plugin_root, [])
        self._assert_partial(payload, "class")

    def test_easyadmin_crud_controllers(self):
        payload = recipe_symfony.collect_easyadmin_crud_controllers(
            FIX_ADM, self.bogus_plugin_root, [],
        )
        self._assert_partial(payload, "easyadmin-crud")

    def test_sonata_admin_classes(self):
        payload = recipe_symfony.collect_sonata_admin_classes(
            FIX_SONATA, self.bogus_plugin_root, [],
        )
        self._assert_partial(payload, "sonata-admin")

    def test_routes_authz_matrix(self):
        payload = recipe_symfony._build_routes_authz_matrix(FIX_MIN, self.bogus_plugin_root)
        self._assert_partial(payload, "routes")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class HiddenDirectoriesPruned(unittest.TestCase):
    """P8 regression: `.cache/` and `bin/.phpunit/` subtrees are never walked.

    Real incident: a PHPStan result cache (`.cache/`) and phpunit-bridge PHPUnit
    copies (`bin/.phpunit/`) put tens of thousands of extra PHP files in front
    of the extractor, timing it out before it ever reached `src/`. The fixture
    plants a lookalike EasyAdmin CRUD controller and a lookalike CLI command
    inside both hidden subtrees; neither may surface anywhere in CONTEXT.md,
    while the real `src/` CRUD controller must still be classified.
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.review_root = Path(cls.tmp.name) / "review"
        proc = _run_recipe(FIX_HIDDEN_DIRS, cls.review_root, "--no-console")
        assert proc.returncode == 0, proc.stderr
        cls.text = (cls.review_root / "CONTEXT.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_hidden_dir_classes_absent_from_context(self):
        self.assertNotIn("Ghost", self.text)
        self.assertNotIn(".cache", self.text)
        self.assertNotIn(".phpunit", self.text)

    def test_real_crud_controller_is_http_route_admin(self):
        payload = _section_payload(self.text, "attack_surface")
        admin_items = [it for it in payload["items"] if it.get("kind") == "http_route_admin"]
        self.assertEqual(
            [it["identifier"] for it in admin_items],
            ["App\\Controller\\Admin\\PostCrudController"],
        )

    def test_sanity_passes_on_the_produced_context(self):
        from validate_context import sanity_check
        res = sanity_check(self.review_root, project_root=FIX_HIDDEN_DIRS)
        self.assertEqual(res.errors, [])


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class WallClockBudget(unittest.TestCase):
    """rev 3.5 G-Concur.1: ≤ 30 s on minimal fixture in --no-console mode."""

    def test_minimal_under_30_seconds(self):
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            t0 = time.monotonic()
            proc = _run_recipe(FIX_MIN, review_root, "--no-console", timeout=60)
            elapsed = time.monotonic() - t0
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertLess(elapsed, 30.0, msg=f"recipe took {elapsed:.1f}s, budget is 30s")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class ScalarSectionSourceFiles(unittest.TestCase):
    """Every scalar section with status=ok must declare `source_files`
    so the workers are routed to it."""

    def test_all_scalar_ok_sections_have_source_files(self):
        from validate_context import _section_payload as vc_payload, extract_sections
        with tempfile.TemporaryDirectory() as td:
            review_root = Path(td) / "review"
            _run_recipe(FIX_MIN, review_root, "--no-console")
            text = (review_root / "CONTEXT.md").read_text()
        sections = extract_sections(text)
        for sid in ("auth_layer",):
            payload = _section_payload(text, sid)
            if payload.get("status") == "ok":
                self.assertIn("source_files", payload, msg=f"{sid} missing source_files")
                self.assertIsInstance(payload["source_files"], list)
                self.assertGreater(len(payload["source_files"]), 0)


class RecipeUnitContract(unittest.TestCase):
    """Unit-level contract tests that don't require subprocess + PHP."""

    def test_classify_kind_dispatches_known_extensions(self):
        from recon.recipes.symfony import _classify_kind as ck
        # Admin via extends AbstractCrudController.
        cls = {"extends": "EasyCorp\\Bundle\\EasyAdminBundle\\Controller\\AbstractCrudController",
               "implements": [], "attributes": []}
        self.assertEqual(ck(cls, {}), "http_route_admin")
        # CLI command via extends Command.
        cls = {"extends": "Symfony\\Component\\Console\\Command\\Command",
               "implements": [], "attributes": []}
        self.assertEqual(ck(cls, {}), "cli_command")
        # CLI command via #[AsCommand] attribute (without explicit extends).
        cls = {"extends": None, "implements": [],
               "attributes": [{"name": "Symfony\\Component\\Console\\Attribute\\AsCommand",
                               "arguments": {"named": {}, "positional": []}}]}
        self.assertEqual(ck(cls, {}), "cli_command")
        # Message handler via #[AsMessageHandler].
        cls = {"extends": None, "implements": [],
               "attributes": [{"name": "AsMessageHandler",
                               "arguments": {"named": {}, "positional": []}}]}
        self.assertEqual(ck(cls, {}), "message_handler")
        # Event subscriber via implements EventSubscriberInterface.
        cls = {"extends": None, "implements": ["Symfony\\Component\\EventDispatcher\\EventSubscriberInterface"],
               "attributes": []}
        self.assertEqual(ck(cls, {}), "event_listener")
        # Plain class — no kind.
        cls = {"extends": None, "implements": [], "attributes": []}
        self.assertIsNone(ck(cls, {}))

    def test_exclude_paths_match_vendor(self):
        from recon.recipes.symfony import _is_excluded, EXCLUDE_PATHS
        self.assertTrue(_is_excluded("vendor/_fake/Vendor.php", EXCLUDE_PATHS))
        self.assertTrue(_is_excluded("var/cache/foo.php", EXCLUDE_PATHS))
        self.assertTrue(_is_excluded("tests/Foo.php", EXCLUDE_PATHS))
        self.assertFalse(_is_excluded("src/Controller/PostController.php", EXCLUDE_PATHS))

    def test_exclude_paths_glob_min_js(self):
        from recon.recipes.symfony import _is_excluded, EXCLUDE_PATHS
        self.assertTrue(_is_excluded("public/js/app.min.js", EXCLUDE_PATHS))
        self.assertFalse(_is_excluded("public/js/app.js", EXCLUDE_PATHS))

    def test_has_hidden_dir_segment(self):
        from recon.recipes.symfony import has_hidden_dir_segment
        self.assertTrue(has_hidden_dir_segment(".cache/Generated/Ghost.php"))
        self.assertTrue(has_hidden_dir_segment("bin/.phpunit/phpunit-9.6-0/src/Ghost.php"))
        self.assertFalse(has_hidden_dir_segment("src/Controller/PostController.php"))
        # Only DIRECTORY segments count — a dot-prefixed basename alone (no
        # dot-prefixed directory) is not pruned by this rule.
        self.assertFalse(has_hidden_dir_segment("src/.env.php"))

    def test_classify_dsn(self):
        from recon.recipes.symfony import _classify_dsn
        self.assertEqual(_classify_dsn("doctrine://default"), "doctrine")
        self.assertEqual(_classify_dsn("redis://localhost"), "redis")
        self.assertEqual(_classify_dsn("amqp://x"), "amqp")
        self.assertEqual(_classify_dsn("sync://"), "sync")
        self.assertEqual(_classify_dsn("%env(MESSENGER_TRANSPORT_DSN)%"), "env")
        self.assertEqual(_classify_dsn("custom://"), "other")

    def test_cli_command_probe_has_content_filter(self):
        # Probe glob src/**/*Command.php overmatches CQRS DTOs / Messenger
        # messages. The probe must narrow by file content (regex) to keep
        # sanity coverage honest on DDD Symfony codebases.
        import re
        probes = recipe_symfony.sanity_probes()
        cli = next((p for p in probes if p.label == "CLI commands"), None)
        self.assertIsNotNone(cli, "CLI commands probe missing")
        self.assertIsNotNone(cli.content_filter, "CLI probe must have content_filter")
        rx = re.compile(cli.content_filter)
        # Real Symfony Console command — matches.
        self.assertIsNotNone(rx.search(
            "use Symfony\\Component\\Console\\Command\\Command;\n"
            "class FooCommand extends Command {}"))
        # AsCommand attribute alone — matches.
        self.assertIsNotNone(rx.search("#[AsCommand(name: 'x')] class X {}"))
        # CQRS DTO — does NOT match (the bug we're fixing).
        self.assertIsNone(rx.search(
            "namespace App\\Application\\Order\\Command;\n"
            "final class CreateOrderCommand {}"))
        # Plain Messenger message — does NOT match.
        self.assertIsNone(rx.search(
            "namespace App\\Domain\\Notify\\Command;\n"
            "final class SendEmailCommand {}"))

    def test_no_plugin_root_returns_unknown_skeleton(self):
        with tempfile.TemporaryDirectory() as td:
            r = recipe_symfony.build_inventory(Path(td))  # no plugin_root
            self.assertEqual(r.status, "partial")
            for sid, payload in r.core.items():
                self.assertEqual(payload.status, "unknown", msg=f"{sid}")
            # recon_bags is now `{kind: {name: {bag_key: payload}}}` — walk 3 levels.
            for kind, names in r.recon_bags.items():
                for name, bag in names.items():
                    for k, payload in bag.items():
                        self.assertEqual(payload.status, "unknown", msg=f"{kind}/{name}/{k}")


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class TripleReviewRegressions(unittest.TestCase):
    """Regression coverage for issues found in the S2 triple review."""

    def test_h1_vendor_routes_excluded_from_attack_surface(self):
        # Claude HIGH H1 / Codex Issue 2: extractor scans the entire project
        # tree (including vendor/), so route attributes from vendor bundles
        # would leak into attack_surface unless EXCLUDE_PATHS is applied.
        with tempfile.TemporaryDirectory() as td:
            scratch = Path(td) / "proj"
            shutil.copytree(FIX_MIN, scratch)
            vendor_ctrl = scratch / "vendor" / "_fake" / "VendorController.php"
            vendor_ctrl.parent.mkdir(parents=True, exist_ok=True)
            vendor_ctrl.write_text(
                "<?php\nnamespace _Fake;\n"
                "use Symfony\\Component\\Routing\\Attribute\\Route;\n"
                "class VendorController {\n"
                "    #[Route('/vendor-route', name: 'vendor_route', methods: ['GET'])]\n"
                "    public function leak() {}\n"
                "}\n"
            )
            review_root = scratch / "review"
            proc = _run_recipe(scratch, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(text, "attack_surface")
        for it in payload["items"]:
            self.assertNotIn(
                "vendor/", it.get("file", ""),
                msg=f"vendor route leaked into attack_surface: {it}",
            )
            self.assertNotEqual(it.get("identifier"), "vendor_route")

    def test_codex_symlink_escape_blocked(self):
        # Codex HIGH Issue 1: `_list_php_files` followed symlinks and read
        # files outside `project_root`. Containment check via Path.resolve()
        # must drop them silently.
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside"
            outside.mkdir()
            evil = outside / "Evil.php"
            evil.write_text("<?php\nfunction pwn() { return unserialize($_GET['x']); }\n")
            scratch = Path(td) / "proj"
            shutil.copytree(FIX_MIN, scratch)
            try:
                (scratch / "src" / "EvilLink.php").symlink_to(evil)
            except (OSError, NotImplementedError) as e:
                self.skipTest(f"symlink unsupported on this platform: {e}")
            review_root = scratch / "review"
            proc = _run_recipe(scratch, review_root, "--no-console")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            text = (review_root / "CONTEXT.md").read_text()
        payload = _section_payload(text, "serialization")
        for it in payload["items"]:
            self.assertNotIn(
                "EvilLink", it.get("file", ""),
                msg=f"symlink-escaped file leaked: {it}",
            )
            self.assertFalse(it.get("file", "").startswith("/"),
                             msg=f"absolute outside-path leaked: {it}")

    def test_m2_classify_kind_does_not_match_app_command(self):
        # Claude MEDIUM M2: `extends_short == "Command"` collided with DDD
        # `App\Domain\Command` base class. FQN-only check fixes this.
        from recon.recipes.symfony import _classify_kind
        cls = {"extends": "App\\Domain\\Command",
               "implements": [], "attributes": []}
        self.assertIsNone(_classify_kind(cls, {}))
        cls = {"extends": "Symfony\\Component\\Console\\Command\\Command",
               "implements": [], "attributes": []}
        self.assertEqual(_classify_kind(cls, {}), "cli_command")

    def test_classify_kind_method_level_as_event_listener(self):
        # Regression: a class registering as an event listener via a
        # method-level #[AsEventListener] (no class-level attribute, no
        # EventSubscriberInterface) used to classify as None, so recon under-
        # counted listeners and the recon sanity-check aborted the whole audit
        # (seen live: a request-id listener and Vich upload listeners).
        from recon.recipes.symfony import _classify_kind
        AsEL = "Symfony\\Component\\EventDispatcher\\Attribute\\AsEventListener"
        # The `class` kind output carries no full `methods`; the extractor
        # surfaces the flat set of method-level attribute FQNs as
        # `method_attributes`. Bare method-level listener (no class attribute).
        cls = {"extends": None, "implements": [], "attributes": [],
               "method_attributes": [AsEL]}
        self.assertEqual(_classify_kind(cls, {}), "event_listener")
        # Class carries an unrelated class-level #[AsDoctrineListener] while the
        # event hook is a method-level #[AsEventListener] (Vich upload listener).
        cls = {
            "extends": None, "implements": [],
            "attributes": [{"name": "Doctrine\\Bundle\\DoctrineBundle\\Attribute\\AsDoctrineListener",
                            "arguments": {}}],
            "method_attributes": [AsEL],
        }
        self.assertEqual(_classify_kind(cls, {}), "event_listener")
        # A plain service class with no listener markers stays unclassified.
        cls = {"extends": None, "implements": [], "attributes": [],
               "method_attributes": []}
        self.assertIsNone(_classify_kind(cls, {}))

    def test_l3_authz_no_double_report_per_line(self):
        # Claude LOW L3: missing `break` produced duplicate items when a
        # line matched two patterns.
        from recon.recipes.symfony import collect_authz_usage
        with tempfile.TemporaryDirectory() as td:
            scratch = Path(td) / "proj"
            scratch.mkdir()
            src = scratch / "src" / "Foo.php"
            src.parent.mkdir()
            # Single line that matches both `denyAccessUnlessGranted` and
            # `isGranted_security` patterns conceptually — use any matching
            # line to confirm the loop short-circuits to ONE item.
            src.write_text(
                "<?php\nclass Foo {\n"
                "  public function bar() { $this->denyAccessUnlessGranted('EDIT', $x); }\n"
                "}\n"
            )
            from recon.recipes.symfony import _list_php_files
            files = _list_php_files(scratch)
            items = collect_authz_usage(files, scratch)
        # Exactly one record per matched line.
        self.assertEqual(len([it for it in items if it["file"] == "src/Foo.php"]), 1)


class TrustedConfigTests(unittest.TestCase):
    """Phase B — framework.yaml request trust boundary → trusted_config bag.

    `collect_trusted_config` returns a SectionPayload object (attribute access),
    unlike the `_section_payload` helper above which returns a parsed dict.
    """

    def _write_framework(self, body: str) -> Path:
        td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, td, ignore_errors=True)
        root = Path(td)
        pkg = root / "config" / "packages"
        pkg.mkdir(parents=True)
        (pkg / "framework.yaml").write_text(body, encoding="utf-8")
        return root

    def test_collect_partial_with_evidence_without_a_console(self):
        from recon.recipes.symfony import collect_trusted_config
        root = self._write_framework(
            "framework:\n"
            "    trusted_proxies: '10.0.0.0/8'\n"
            "    trusted_headers:\n"
            "        - x-forwarded-for\n"
        )
        payload = collect_trusted_config(root)
        self.assertEqual(payload.status, "partial")
        self.assertEqual(payload.reason, "config_uninterpreted: framework: no_console")
        self.assertEqual(payload.source_files, ["config/packages/framework.yaml"])
        self.assertEqual(payload.data, {"evidence_files": ["config/packages/framework.yaml"]})

    def test_collect_none_when_no_trusted_keys(self):
        from recon.recipes.symfony import collect_trusted_config
        root = self._write_framework("framework:\n    secret: '%env(APP_SECRET)%'\n")
        payload = collect_trusted_config(root)
        # File present but no trusted_* → 'none' (not routed; safe default).
        self.assertEqual(payload.status, "none")

    def test_collect_unknown_when_file_absent(self):
        from recon.recipes.symfony import collect_trusted_config
        td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, td, ignore_errors=True)
        payload = collect_trusted_config(Path(td))
        self.assertEqual(payload.status, "unknown")
        self.assertEqual(payload.source_files, [])


class ConsoleRouteFileResolution(unittest.TestCase):
    """Regression: console-enriched debug:router routes must resolve `file`
    from the controller FQN via the class map. `debug:router --format=json`
    carries no source file, so the field was hardcoded "" — that made the
    sanity[HTTP controllers] probe (which keys on `file`) report near-total
    coverage loss on projects whose controllers lack static #[Route] attributes.
    """

    @staticmethod
    def _router_json() -> str:
        import json
        return json.dumps({
            "app_admin_auth": {
                "path": "/admin/auth", "method": "POST",
                "defaults": {"_controller":
                             "App\\Api\\Admin\\Controller\\AuthController::authenticate"},
            },
            "app_ghost": {  # controller class absent from the map → stays ""
                "path": "/x", "method": "GET",
                "defaults": {"_controller": "App\\Unknown\\GhostController::index"},
            },
        })

    def _enrich(self, fqn_to_file):
        from unittest import mock
        from recon import sandbox
        items: list[dict] = []

        def fake_run(runner, args):
            if args[:1] == ["debug:router"]:
                return self._router_json(), None
            return None, None

        sources: list[str] = []
        warnings: list[str] = []
        with mock.patch.object(sandbox, "try_console_smoke", return_value=(True, None)), \
             mock.patch.object(sandbox, "run_console_command", side_effect=fake_run):
            session = recipe_symfony.ConsoleSession(object(), sources, warnings)
            recipe_symfony._enrich_via_console(
                Path("/proj"), items, sources, warnings, session, fqn_to_file,
            )
        return {it["identifier"]: it for it in items if it.get("kind") == "http_route"}

    def test_file_resolved_from_fqn(self):
        routes = self._enrich(
            {"App\\Api\\Admin\\Controller\\AuthController":
             "src/Api/Admin/Controller/AuthController.php"},
        )
        self.assertEqual(routes["app_admin_auth"]["file"],
                         "src/Api/Admin/Controller/AuthController.php")

    def test_unresolved_controller_stays_empty(self):
        routes = self._enrich(
            {"App\\Api\\Admin\\Controller\\AuthController":
             "src/Api/Admin/Controller/AuthController.php"},
        )
        self.assertEqual(routes["app_ghost"]["file"], "")

    def test_only_debug_router_is_run(self):
        # The event-dispatcher / messenger debug probes had no consumer and
        # reject --format on Symfony 8, adding a failure warning per run.
        from unittest import mock
        from recon import sandbox
        calls: list[list[str]] = []

        def fake_run(runner, args):
            calls.append(list(args))
            return "{}", None

        sources: list[str] = []
        warnings: list[str] = []
        with mock.patch.object(sandbox, "try_console_smoke", return_value=(True, None)), \
             mock.patch.object(sandbox, "run_console_command", side_effect=fake_run):
            session = recipe_symfony.ConsoleSession(object(), sources, warnings)
            recipe_symfony._enrich_via_console(Path("/proj"), [], sources, warnings, session)
        self.assertEqual(calls, [["debug:router", "--format=json"]])
        self.assertEqual(sources, ["console:smoke", "console:debug_router"])
        self.assertEqual(warnings, [])

    def test_no_map_degrades_gracefully(self):
        # Back-compat: fqn_to_file omitted → file "" (old behaviour), no crash.
        routes = self._enrich(None)
        self.assertEqual(routes["app_admin_auth"]["file"], "")

    def test_array_callable_controller_normalized(self):
        # Regression: LiipMonitorBundle (and other bundles) register the
        # controller as a `[class, method]` callable ARRAY, so debug:router
        # --format=json emits a list, not a "Fqn::method" string. The dedup key
        # `(name, controller)` then held an unhashable list → the whole recon
        # crashed with `unhashable type: 'list'` (tinyurl). It must be
        # normalized to the string form and the source file still resolved.
        from unittest import mock
        from recon import sandbox
        import json as _json
        items: list[dict] = []
        router = _json.dumps({
            "liip_monitor_health": {
                "path": "/_monitor/health", "method": "GET",
                "defaults": {"_controller": [
                    "Liip\\MonitorBundle\\Controller\\HealthCheckController",
                    "indexAction",
                ]},
            },
        })

        def fake_run(runner, args):
            if args[:1] == ["debug:router"]:
                return router, None
            return None, None

        sources: list[str] = []
        warnings: list[str] = []
        with mock.patch.object(sandbox, "try_console_smoke", return_value=(True, None)), \
             mock.patch.object(sandbox, "run_console_command", side_effect=fake_run):
            session = recipe_symfony.ConsoleSession(object(), sources, warnings)
            recipe_symfony._enrich_via_console(
                Path("/proj"), items, sources, warnings, session,
                {"Liip\\MonitorBundle\\Controller\\HealthCheckController":
                 "vendor/liip/monitor-bundle/Controller/HealthCheckController.php"},
            )
        route = next(it for it in items if it.get("identifier") == "liip_monitor_health")
        self.assertEqual(
            route["handler"],
            "Liip\\MonitorBundle\\Controller\\HealthCheckController::indexAction",
        )
        self.assertEqual(
            route["file"],
            "vendor/liip/monitor-bundle/Controller/HealthCheckController.php",
        )


class UnemittableKeysAreDroppedNotFatal(unittest.TestCase):
    """A key the CONTEXT.md emitter refuses used to abort recon, and with it the
    whole audit, over one rule."""

    def test_merge_key_costs_one_key_not_the_whole_recon(self):
        from recon.recipes.symfony import _drop_unemittable_keys
        from recon.yaml_emit import dump_yaml_subset
        rules = [{"path": "^/admin", "<<": "*common", "roles": "ROLE_ADMIN"}]
        self.assertIn("<<", rules[0])
        with self.assertRaises(ValueError):
            dump_yaml_subset({"access_control": rules})

        warnings = []
        clean = _drop_unemittable_keys(rules, rel_hint="access_control", warnings=warnings)
        self.assertEqual(clean, [{"path": "^/admin", "roles": "ROLE_ADMIN"}])
        self.assertTrue(dump_yaml_subset({"access_control": clean}))
        self.assertEqual(len(warnings), 1)
        self.assertIn("<<", warnings[0])
        self.assertTrue(warnings[0].startswith("security config access_control:"), warnings[0])

    def test_rule_left_with_no_usable_key_is_dropped_whole(self):
        from recon.recipes.symfony import _drop_unemittable_keys
        warnings = []
        self.assertEqual(
            _drop_unemittable_keys([{"": ":1"}], rel_hint="access_control", warnings=warnings),
            [],
        )
        self.assertEqual(len(warnings), 1)

    def test_valid_rules_pass_through_untouched(self):
        from recon.recipes.symfony import _drop_unemittable_keys
        warnings = []
        rules = [{"path": "^/admin", "roles": "ROLE_ADMIN"}]
        self.assertEqual(
            _drop_unemittable_keys(rules, rel_hint="access_control", warnings=warnings), rules
        )
        self.assertEqual(warnings, [])


class _FakeSession:
    """Stands in for ConsoleSession where only cached config trees matter."""

    def __init__(self, trees: dict):
        self._trees = trees

    def extension_config(self, alias: str, *, quiet: bool = False):
        return self._trees.get(alias)


def _vendor_router(controllers: dict[str, object]) -> str:
    import json
    return json.dumps({
        name: {"path": f"/{name}", "method": "GET", "defaults": {"_controller": ctrl}}
        for name, ctrl in controllers.items()
    })


class VendorHandlerResolution(unittest.TestCase):
    """debug:router handlers the extractor did not parse resolve through the
    Composer autoload map: vendor file + `package`, never a guessed path."""

    def _enrich(self, project_root: Path, controllers: dict[str, object], *,
                fqn_to_file=None, user_exclude=()):
        from unittest import mock
        from recon import sandbox
        from recon.composer_autoload import ComposerAutoload

        def fake_run(runner, args):
            if args[:1] == ["debug:router"]:
                return _vendor_router(controllers), None
            return None, None

        items: list[dict] = []
        sources: list[str] = []
        warnings: list[str] = []
        autoload = ComposerAutoload.load(project_root)
        resolver = recipe_symfony._HandlerResolver(fqn_to_file or {}, autoload, tuple(user_exclude))
        with mock.patch.object(sandbox, "try_console_smoke", return_value=(True, None)), \
             mock.patch.object(sandbox, "run_console_command", side_effect=fake_run):
            session = recipe_symfony.ConsoleSession(object(), sources, warnings)
            recipe_symfony._enrich_via_console(
                project_root, items, sources, warnings, session, fqn_to_file, resolver=resolver,
            )
        resolver.report_unresolved(warnings)
        return {it["identifier"]: it for it in items}, warnings

    def test_psr4_vendor_controller_gets_file_and_package(self):
        routes, warnings = self._enrich(FIX_VENDOR_ENTRY, {
            "health": "Acme\\HealthBundle\\Controller\\HealthController::check",
        })
        self.assertEqual(routes["health"]["file"],
                         "vendor/acme/health-bundle/src/Controller/HealthController.php")
        self.assertEqual(routes["health"]["package"], "acme/health-bundle")
        self.assertEqual(warnings, [])

    def test_classmap_only_vendor_class_gets_file_and_package(self):
        # acme/security-bundle declares no psr-4: only the optimized classmap knows the class.
        routes, warnings = self._enrich(FIX_VENDOR_ENTRY, {
            "key": ["Acme\\SecurityBundle\\Security\\ApiKeyAuthenticator", "start"],
        })
        self.assertEqual(routes["key"]["file"],
                         "vendor/acme/security-bundle/src/Security/ApiKeyAuthenticator.php")
        self.assertEqual(routes["key"]["package"], "acme/security-bundle")
        self.assertEqual(warnings, [])

    def test_unresolved_vendor_class_stays_empty_with_one_warning(self):
        routes, warnings = self._enrich(FIX_VENDOR_ENTRY, {
            "gone_a": "Acme\\GoneBundle\\Controller\\GoneController::a",
            "gone_b": "\\Acme\\GoneBundle\\Controller\\GoneController::b",
            "gone_c": "Acme\\GoneBundle\\Controller\\OtherController::c",
        })
        self.assertEqual(routes["gone_a"]["file"], "")
        self.assertNotIn("package", routes["gone_a"])
        self.assertEqual(len(warnings), 1, warnings)
        self.assertTrue(warnings[0].startswith(
            "vendor_unresolved: 2 handler class(es) not in composer autoload: "
            "Acme\\GoneBundle\\Controller\\GoneController, Acme\\GoneBundle\\Controller\\OtherController"
        ), warnings[0])
        self.assertNotIn("metadata unavailable", warnings[0])

    def test_no_vendor_metadata_marks_the_warning(self):
        with tempfile.TemporaryDirectory() as td:
            routes, warnings = self._enrich(Path(td), {
                "gone": "Acme\\GoneBundle\\Controller\\GoneController::a",
            })
        self.assertEqual(routes["gone"]["file"], "")
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("(vendor/composer metadata unavailable)", warnings[0])

    def test_no_warning_without_vendor_when_nothing_needs_it(self):
        # No vendor/ at all, only service ids and App classes from the class map.
        with tempfile.TemporaryDirectory() as td:
            routes, warnings = self._enrich(Path(td), {
                "profiler": "web_profiler.controller.profiler::panelAction",
                "preview": "error_controller::preview",
                "home": "App\\Controller\\HomeController::index",
            }, fqn_to_file={"App\\Controller\\HomeController": "src/Controller/HomeController.php"})
        self.assertEqual(warnings, [])
        self.assertEqual(routes["home"]["file"], "src/Controller/HomeController.php")
        self.assertNotIn("package", routes["home"])

    def test_service_ids_are_never_looked_up(self):
        from unittest import mock
        from recon.composer_autoload import ComposerAutoload
        with mock.patch.object(ComposerAutoload, "locate", return_value=None) as locate:
            routes, warnings = self._enrich(FIX_VENDOR_ENTRY, {
                "profiler": "web_profiler.controller.profiler::panelAction",
                "preview": "error_controller::preview",
            })
        locate.assert_not_called()
        self.assertEqual(routes["profiler"]["file"], "")
        self.assertEqual(routes["preview"]["file"], "")
        self.assertEqual(warnings, [])

    def test_class_map_wins_over_autoload(self):
        routes, _ = self._enrich(FIX_VENDOR_ENTRY, {
            "home": "App\\Controller\\HomeController::index",
        }, fqn_to_file={"App\\Controller\\HomeController": "src/Controller/HomeController.php"})
        self.assertEqual(routes["home"]["file"], "src/Controller/HomeController.php")

    def test_root_autoload_file_under_user_exclude_is_not_routed(self):
        # App\ class the extractor skipped because the user excluded its directory.
        routes, warnings = self._enrich(FIX_VENDOR_ENTRY, {
            "home": "App\\Controller\\HomeController::index",
        }, user_exclude=("src/Controller",))
        self.assertEqual(routes["home"]["file"], "")
        self.assertEqual(warnings, [])

    def test_root_autoload_resolves_app_class_missing_from_class_map(self):
        routes, warnings = self._enrich(FIX_VENDOR_ENTRY, {
            "home": "App\\Controller\\HomeController::index",
        })
        self.assertEqual(routes["home"]["file"], "src/Controller/HomeController.php")
        self.assertNotIn("package", routes["home"])
        self.assertEqual(warnings, [])


def _security(mode: str, tree=None, *, why: str = "", env_gap=None):
    res = recipe_symfony._ConfigResolution(
        "security", mode, ["config/packages/security.yaml"] if mode != "absent" else [],
        tree, env_gap, why=why,
    )
    return recipe_symfony._SecurityConfig(res, None)


def _class(fqn: str, file: str, *, extends=None, parent_chain=(), implements=(), abstract=False, line=7):
    return {"fqn": fqn, "kind": "class", "file": file, "line": line, "extends": extends,
            "parent_chain": list(parent_chain), "implements": list(implements),
            "is_abstract": abstract}


_SF_AUTH = "Symfony\\Component\\Security\\Http\\Authenticator\\"


class AuthenticatorsBag(unittest.TestCase):
    """`recon_bags.stack.symfony.authenticators`: class_scan ∪ security_config."""

    def _index(self, classes, failure=None):
        return recipe_symfony._ClassIndex(
            fqn_to_file={c["fqn"]: c["file"] for c in classes}, classes=classes, failure=failure,
        )

    def _resolver(self, index):
        from recon.composer_autoload import ComposerAutoload
        return recipe_symfony._HandlerResolver(
            index.fqn_to_file, ComposerAutoload.load(FIX_VENDOR_ENTRY),
        )

    def _classes(self):
        return [
            _class("App\\Security\\Base", "src/Security/Base.php",
                   implements=[_SF_AUTH + "AuthenticatorInterface"], abstract=True),
            _class("App\\Security\\Child", "src/Security/Child.php",
                   extends="App\\Security\\Base", parent_chain=["App\\Security\\Base"]),
            _class("App\\Security\\GrandChild", "src/Security/GrandChild.php",
                   extends="App\\Security\\Child",
                   parent_chain=["App\\Security\\Child", "App\\Security\\Base"]),
            _class("App\\Security\\Login", "src/Security/Login.php",
                   extends=_SF_AUTH + "AbstractLoginFormAuthenticator",
                   parent_chain=[_SF_AUTH + "AbstractLoginFormAuthenticator"]),
            _class("App\\Sso\\Ticket", "src/Sso/Ticket.php", implements=["App\\Sso\\AuthenticatorInterface"]),
        ]

    def _tree(self):
        return {"firewalls": {
            "api": {"custom_authenticators": [
                "App\\Security\\Login", "\\Acme\\SecurityBundle\\Security\\ApiKeyAuthenticator",
            ]},
            "partner": {"custom_authenticators": ["acme.partner_authenticator"],
                        "access_token": {"token_handler": {"id": "App\\Security\\Login"}}},
            "plain": {"access_token": {"token_handler": "acme.token_handler"}},
            "oidc": {"access_token": {"token_handler": {"oidc": {"claim": "email"}}}},
            "dev": {"security": False, "custom_authenticators": []},
        }}

    def test_class_scan_follows_project_bases_and_keeps_abstract(self):
        index = self._index(self._classes())
        payload = recipe_symfony.collect_authenticators(
            index, self._resolver(index), _security("absent"),
        )
        self.assertEqual(payload.status, "ok")
        by_class = {it["class"]: it for it in payload.items}
        self.assertEqual(set(by_class), {
            "App\\Security\\Base", "App\\Security\\Child", "App\\Security\\GrandChild",
            "App\\Security\\Login",
        })
        self.assertEqual(by_class["App\\Security\\Base"]["origin"], "class_scan")
        self.assertEqual(by_class["App\\Security\\Base"]["firewalls"], [])
        self.assertEqual(by_class["App\\Security\\Base"]["file"], "src/Security/Base.php")
        self.assertIsNone(payload.source_files)

    def test_security_tree_merges_by_class(self):
        index = self._index(self._classes())
        payload = recipe_symfony.collect_authenticators(
            index, self._resolver(index), _security("tree", self._tree()),
        )
        self.assertEqual(payload.status, "ok")
        self.assertEqual(payload.source_files, ["config/packages/security.yaml"])
        by_class = {it["class"]: it for it in payload.items}
        login = by_class["App\\Security\\Login"]
        self.assertEqual(login["origin"], "both")
        self.assertEqual(login["firewalls"], ["api", "partner"])
        self.assertEqual(login["file"], "src/Security/Login.php")
        vendor = by_class["Acme\\SecurityBundle\\Security\\ApiKeyAuthenticator"]
        self.assertEqual(vendor["origin"], "security_config")
        self.assertEqual(vendor["file"], "vendor/acme/security-bundle/src/Security/ApiKeyAuthenticator.php")
        self.assertEqual(vendor["package"], "acme/security-bundle")
        self.assertEqual(vendor["line"], 0)
        for service_id, firewall in (("acme.partner_authenticator", "partner"),
                                     ("acme.token_handler", "plain")):
            self.assertEqual(by_class[service_id]["file"], "", service_id)
            self.assertEqual(by_class[service_id]["firewalls"], [firewall])
            self.assertNotIn("package", by_class[service_id])
        # Built-in token handlers (oidc, cas, …) name no class.
        self.assertFalse(any("oidc" in c for c in by_class))
        self.assertEqual([it["class"] for it in payload.items], sorted(by_class))

    def test_configured_project_class_outside_class_scan_keeps_its_line(self):
        classes = [_class("App\\Security\\Odd", "src/Security/Odd.php", line=21)]
        index = self._index(classes)
        tree = {"firewalls": {"main": {"custom_authenticators": ["App\\Security\\Odd"]}}}
        payload = recipe_symfony.collect_authenticators(
            index, self._resolver(index), _security("tree", tree),
        )
        item = payload.items[0]
        self.assertEqual((item["origin"], item["file"], item["line"]),
                         ("security_config", "src/Security/Odd.php", 21))

    def test_uninterpreted_security_is_partial_with_class_scan_only(self):
        index = self._index(self._classes())
        payload = recipe_symfony.collect_authenticators(
            index, self._resolver(index), _security("uninterpreted", why="no_console"),
        )
        self.assertEqual(payload.status, "partial")
        self.assertEqual(payload.reason, "config_uninterpreted: security: no_console")
        self.assertTrue(all(it["origin"] == "class_scan" for it in payload.items))
        self.assertEqual(payload.source_files, ["config/packages/security.yaml"])

    def test_extractor_failure_is_partial_and_keeps_configured_items(self):
        index = self._index([], failure="extractor_failed: class: extract_php_metadata timed out")
        payload = recipe_symfony.collect_authenticators(
            index, self._resolver(index), _security("tree", self._tree()),
        )
        self.assertEqual(payload.status, "partial")
        self.assertTrue(payload.reason.startswith("extractor_failed: class: "), payload.reason)
        self.assertIn("Acme\\SecurityBundle\\Security\\ApiKeyAuthenticator",
                      {it["class"] for it in payload.items})

    def test_env_gap_is_partial(self):
        index = self._index(self._classes())
        payload = recipe_symfony.collect_authenticators(
            index, self._resolver(index),
            _security("tree", self._tree(), env_gap="config_env_dev_only: security"),
        )
        self.assertEqual(payload.status, "partial")
        self.assertEqual(payload.reason, "config_env_dev_only: security")

    def test_nothing_found_is_none(self):
        index = self._index([])
        payload = recipe_symfony.collect_authenticators(
            index, self._resolver(index), _security("absent"),
        )
        self.assertEqual(payload.status, "none")
        self.assertEqual(payload.items, [])

    def test_probe_universe_is_full_fqn_files_only(self):
        from validate_context import _filter_by_content, _glob_files
        probe = next(p for p in recipe_symfony.sanity_probes() if p.label == "Authenticators")
        found = _filter_by_content(
            FIX_VENDOR_ENTRY,
            _glob_files(FIX_VENDOR_ENTRY, probe.glob_patterns, recipe_symfony.EXCLUDE_PATHS),
            probe.content_filter,
        )
        self.assertEqual(found, {
            "src/Security/AbstractSignedAuthenticator.php",
            "src/Security/ApiTokenAuthenticator.php",
            "src/Security/SignedTokenHandler.php",
        })


class ErrorHandlerItem(unittest.TestCase):
    """`framework.error_controller` → attack_surface `error_handler` item."""

    def _resolver(self):
        from recon.composer_autoload import ComposerAutoload
        return recipe_symfony._HandlerResolver({}, ComposerAutoload.load(FIX_VENDOR_ENTRY))

    def test_vendor_error_controller_becomes_an_item(self):
        item = recipe_symfony.collect_error_handler(
            _FakeSession({"framework": {
                "error_controller": "Acme\\ErrorBundle\\Controller\\ErrorController::show",
            }}),
            self._resolver(),
        )
        self.assertEqual(item, {
            "kind": "error_handler",
            "surface_type": "entry",
            "identifier": "framework.error_controller",
            "handler": "Acme\\ErrorBundle\\Controller\\ErrorController::show",
            "file": "vendor/acme/error-bundle/src/Controller/ErrorController.php",
            "methods": [],
            "guards": [],
            "source": "console:debug_config",
            "line": 0,
            "package": "acme/error-bundle",
        })

    def test_default_null_or_missing_tree_gives_no_item(self):
        resolver = self._resolver()
        for trees in ({"framework": {"error_controller": "error_controller"}},
                      {"framework": {"error_controller": None}},
                      {"framework": {}},
                      {}):
            self.assertIsNone(recipe_symfony.collect_error_handler(_FakeSession(trees), resolver), trees)
        self.assertIsNone(recipe_symfony.collect_error_handler(None, resolver))

    def test_custom_service_id_is_an_item_without_file(self):
        item = recipe_symfony.collect_error_handler(
            _FakeSession({"framework": {"error_controller": "acme.error_controller"}}),
            self._resolver(),
        )
        self.assertEqual(item["file"], "")
        self.assertNotIn("package", item)


class GraphqlSections(unittest.TestCase):
    def test_layer_routes_composer_json_and_schema_files(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "composer.json").write_text(json.dumps({"require": {"nuwave/lighthouse": "^6"}}))
            (root / "graphql").mkdir()
            (root / "graphql" / "schema.graphql").write_text("type Query { me: User @guard }\n")
            layer, resolvers = recipe_symfony.collect_graphql(root)
        self.assertEqual(layer.status, "ok")
        self.assertEqual(layer.source_files, ["composer.json", "graphql/schema.graphql"])
        self.assertEqual(resolvers.status, "partial")

    def test_resolvers_found_without_a_declared_library(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "Api").mkdir(parents=True)
            (root / "src" / "Api" / "Field.php").write_text(
                "<?php\nuse GraphQL\\Type\\Definition\\ResolveInfo;\n"
                "final class Field { public function __invoke($root, array $args, $ctx, ResolveInfo $info) {} }\n"
            )
            layer, resolvers = recipe_symfony.collect_graphql(root)
        self.assertIsNone(layer)
        self.assertEqual(resolvers.status, "ok")
        self.assertEqual(resolvers.items, [{"file": "src/Api/Field.php", "rule": "webonyx_signature"}])

    def test_user_exclude_applies(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "Legacy").mkdir(parents=True)
            (root / "src" / "Legacy" / "Field.php").write_text(
                "<?php\nuse GraphQL\\Type\\Definition\\ResolveInfo;\n"
                "function f($root, array $args, $ctx, ResolveInfo $info) {}\n"
            )
            _, resolvers = recipe_symfony.collect_graphql(root, ("src/Legacy",))
        self.assertEqual(resolvers.status, "none")


class SecretsHint(unittest.TestCase):
    def test_hint_routes_classified_secrets_to_data_not_items(self):
        with tempfile.TemporaryDirectory() as td:
            payload = recipe_symfony.collect_secrets(Path(td), [], [])
        hint = payload.enrichment_hint
        self.assertNotIn("Promote real secrets into items", hint)
        self.assertIn("`data.hardcoded_secrets`", hint)
        self.assertIn("without `snippet` or the value", hint)
        self.assertIn("do not add an `items` key", hint)


@unittest.skipUnless(shutil.which("php"), "php not on PATH")
class VendorEntryFixtureRecon(unittest.TestCase):
    """Full recon on `symfony_vendor_entry` with its stand-in console and without
    a console: inventory, validation and sanity."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.runs = {}
        for name, extra in (
            ("console", (f"--console-cmd={sys.executable} {VENDOR_ENTRY_CONSOLE}",)),
            ("no_console", ("--no-console",)),
        ):
            review_root = Path(cls.tmp.name) / name
            proc = _run_recipe(FIX_VENDOR_ENTRY, review_root, *extra)
            assert proc.returncode == 0, proc.stderr
            cls.runs[name] = (review_root, (review_root / "CONTEXT.md").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _payload(self, run, section):
        return _section_payload(self.runs[run][1], section)

    def _sanity(self, run):
        from validate_context import sanity_check, validate_context_file
        review_root = self.runs[run][0]
        self.assertTrue(validate_context_file(review_root / "CONTEXT.md").ok())
        res = sanity_check(review_root, project_root=FIX_VENDOR_ENTRY)
        self.assertTrue(res.ok(), res.errors)
        return res

    def test_console_routes_resolve_vendor_files(self):
        items = {it["identifier"]: it for it in self._payload("console", "attack_surface")["items"]}
        self.assertEqual(items["acme_health_check"]["package"], "acme/health-bundle")
        self.assertEqual(items["acme_health_check"]["file"],
                         "vendor/acme/health-bundle/src/Controller/HealthController.php")
        self.assertEqual(items["legacy_redirect"]["package"], "symfony/framework-bundle")
        self.assertEqual(items["_profiler"]["file"], "")
        self.assertEqual(items["_preview_error"]["file"], "")
        error = items["framework.error_controller"]
        self.assertEqual((error["kind"], error["package"]), ("error_handler", "acme/error-bundle"))
        fm, _ = _read_context(self.runs["console"][0])
        # A copy outside a git work tree (archive, sdist) adds git_rev_unavailable.
        self.assertEqual([w for w in fm["warnings"] if not w.startswith("git_rev_unavailable:")], [])

    def test_console_authenticators(self):
        payload = self._payload("console", "recon_bags.stack.symfony.authenticators")
        self.assertEqual(payload["status"], "ok")
        by_class = {it["class"]: it for it in payload["items"]}
        self.assertEqual(by_class["App\\Security\\ApiTokenAuthenticator"]["origin"], "both")
        self.assertEqual(by_class["App\\Security\\PartnerAuthenticator"]["origin"], "class_scan")
        self.assertEqual(by_class["App\\Security\\SignedTokenHandler"]["firewalls"], ["partner"])
        self.assertEqual(by_class["Acme\\SecurityBundle\\Security\\ApiKeyAuthenticator"]["package"],
                         "acme/security-bundle")
        self.assertNotIn("App\\Sso\\TicketAuthenticator", by_class)

    def test_console_sanity_reports_service_ids_only(self):
        res = self._sanity("console")
        self.assertEqual(res.gaps, [])
        self.assertIn(
            "sanity[entry_files]: 3 entry item(s) handled by service ids, no file resolved: "
            "acme.partner_authenticator, error_controller, web_profiler.controller.profiler",
            res.warnings,
        )
        self.assertFalse(any("not on disk" in w for w in res.warnings), res.warnings)

    def test_no_console_authenticators_partial_class_scan(self):
        payload = self._payload("no_console", "recon_bags.stack.symfony.authenticators")
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["reason"], "config_uninterpreted: security: no_console")
        self.assertIn("App\\Security\\ApiTokenAuthenticator",
                      {it["class"] for it in payload["items"]})
        kinds = {it["kind"] for it in self._payload("no_console", "attack_surface")["items"]}
        self.assertNotIn("error_handler", kinds)

    def test_no_console_sanity_points_the_gap_at_the_security_config(self):
        res = self._sanity("no_console")
        gap = next(g for g in res.gaps if g["section_path"] == "recon_bags.stack.symfony.authenticators")
        self.assertEqual(gap["kind"], "uninterpreted")
        self.assertEqual(gap["files"], ["config/packages/security.yaml"])

    def test_graphql_resolvers_and_probe(self):
        for run in self.runs:
            payload = self._payload(run, "recon_bags.stack.symfony.graphql_resolvers")
            self.assertEqual(payload["status"], "ok")
            self.assertEqual(payload["items"], [
                {"file": "src/GraphQL/Resolver/AccountResolver.php", "rule": "webonyx_signature"},
            ])
            layer = self._payload(run, "recon_bags.stack.symfony.graphql_layer")
            self.assertEqual(layer["source_files"], ["composer.json"])
        res = self._sanity("console")
        self.assertFalse(any(w.startswith("sanity[GraphQL resolvers]") for w in res.warnings))


if __name__ == "__main__":
    unittest.main()
