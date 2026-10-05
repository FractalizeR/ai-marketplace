"""End-to-end routing: recon → validate/sanity → plan.

Runs the real recon utility on the synthetic `symfony_vendor_entry` fixture
(with its stand-in console and with `--no-console`) and on `laravel_graphql`,
writes `recon_gaps.json` through the validator CLI, and plans with
`plan_waves.build_plan`. The assertions are about which project files reach
which wave — the seam where a recon fact silently fails to reach any worker.
"""

from __future__ import annotations

import contextlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

THIS_DIR = Path(__file__).resolve().parent
BIN_DIR = THIS_DIR.parent
RECON = BIN_DIR / "recon_inventory.py"
VALIDATE = BIN_DIR / "validate_context.py"

FIX_SYMFONY = THIS_DIR / "fixtures" / "symfony_vendor_entry" / "project"
SYMFONY_CONSOLE = THIS_DIR / "fixtures" / "symfony_vendor_entry" / "console" / "fake_console.py"
FIX_LARAVEL = THIS_DIR / "fixtures" / "laravel_graphql"

sys.path.insert(0, str(BIN_DIR))
import plan_waves  # noqa: E402
import recon_inventory  # noqa: E402
from recon import graphql_detect  # noqa: E402
from validate_context import validate_context_file  # noqa: E402

VENDOR_CONTROLLER = "vendor/acme/health-bundle/src/Controller/HealthController.php"
VENDOR_AUTHENTICATOR = "vendor/acme/security-bundle/src/Security/ApiKeyAuthenticator.php"
VENDOR_ERROR_HANDLER = "vendor/acme/error-bundle/src/Controller/ErrorController.php"
FRAMEWORK_CORE_CONTROLLER = "vendor/symfony/framework-bundle/Controller/RedirectController.php"
APP_AUTHENTICATOR = "src/Security/ApiTokenAuthenticator.php"
SYMFONY_RESOLVER = "src/GraphQL/Resolver/AccountResolver.php"
LARAVEL_RESOLVERS = (
    "app/GQL/Base/GqlResolver.php",
    "app/GQL/Mutation/UpdateProfileMutation.php",
    "app/GQL/Query/OrderListQuery.php",
    "app/GQL/Query/UserQuery.php",
    "app/GQL/Type/UserType.php",
)

_SECRETS_BLOCK_RE = re.compile(
    r"(<!-- section_id: secrets -->\n<!-- enrichment_marker: secrets__)pending(__\w+ -->\n\n```yaml\n)"
    r".*?(\n```\n)",
    re.S,
)

# The shape the recon agent writes under the current prompt: classified
# entries in data.hardcoded_secrets, no value, no `items`.
SECRETS_NEW_CONTRACT = """status: ok
data:
  app_secret_in_repo: true
  hardcoded_secret_count: 1
  hardcoded_secrets:
    - file: .env
      line: 2
      key: APP_SECRET
      is_real_secret: false
      severity: info
      note: synthetic placeholder
  password_hasher: unknown
  dotenv_committed: true
source_files:
  - .env
  - config/packages/security.yaml"""

# The shape the pre-5.3 prompt example produced: an empty `items` list on the
# scalar section, which made the planner treat it as a list and drop `.env`.
SECRETS_OLD_CONTRACT = """status: ok
data:
  app_secret_in_repo: true
  hardcoded_secret_count: 0
  password_hasher: unknown
  dotenv_committed: true
items: []
source_files:
  - .env
  - config/packages/security.yaml"""


def _run(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, timeout=timeout)


def _sanity_and_plan(review_root: Path, project_root: Path) -> tuple:
    proc = _run(
        str(VALIDATE), "--review-root", str(review_root), "--sanity",
        "--project-root", str(project_root),
        "--gaps-out", str(review_root / "recon_gaps.json"),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"sanity failed: {proc.stdout}{proc.stderr}")
    gaps = plan_waves.read_recon_gaps(review_root / "recon_gaps.json")
    ctx = plan_waves.parse_context(review_root / "CONTEXT.md", project_root=project_root)
    plan = plan_waves.build_plan(ctx, exploratory=True, recon_gaps=gaps)
    return proc.stdout + proc.stderr, gaps, ctx, plan


def _targets(plan: list[dict], wave_id: str) -> set[str]:
    return {f for s in plan if s["wave_id"] == wave_id for f in s["target_files"]}


def _all_targets(plan: list[dict]) -> set[str]:
    return {f for s in plan for f in s["target_files"]}


def _enrich_secrets(review_root: Path, dest: Path, block: str) -> Path:
    """Copy CONTEXT.md to `dest` with the `secrets` block replaced as the
    recon agent's Edit would leave it."""
    text = (review_root / "CONTEXT.md").read_text(encoding="utf-8")
    new, n = _SECRETS_BLOCK_RE.subn(lambda m: m.group(1) + "done" + m.group(2) + block + m.group(3), text)
    if n != 1:
        raise RuntimeError("secrets block not found in CONTEXT.md")
    dest.mkdir(parents=True)
    path = dest / "CONTEXT.md"
    path.write_text(new, encoding="utf-8")
    return path


class _RoutingAssertions:
    project_root: Path
    plan: list[dict]

    def test_every_target_file_exists_under_project_root(self):
        for s in self.plan:
            for f in s["target_files"]:
                self.assertTrue((self.project_root / f).is_file(), f"{s['slice_id']}: {f}")


class _SymfonyScenario(_RoutingAssertions):
    recon_args: tuple[str, ...] = ()

    @classmethod
    def setUpClass(cls):
        if not shutil.which("php"):
            raise unittest.SkipTest("php not on PATH (recipe needs the PHP extractor)")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.project_root = FIX_SYMFONY
        cls.review_root = Path(cls.tmp.name) / "review"
        recon = _run(str(RECON), str(FIX_SYMFONY), "--recipe", "symfony",
                     "--review-root", str(cls.review_root), *cls.recon_args)
        if recon.returncode != 0:
            raise RuntimeError(f"recon failed: {recon.stderr}")
        cls.sanity_out, cls.gaps, cls.ctx, cls.plan = _sanity_and_plan(cls.review_root, FIX_SYMFONY)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _plan_after_enrichment(self, name: str, block: str) -> list[dict]:
        path = _enrich_secrets(self.review_root, Path(self.tmp.name) / name, block)
        self.assertTrue(validate_context_file(path).ok())
        return plan_waves.build_plan(plan_waves.parse_context(path), exploratory=True,
                                     recon_gaps=self.gaps)

    def test_dotenv_reaches_w1_and_w4(self):
        for label, plan in (
            ("recon output", self.plan),
            ("new secrets contract", self._plan_after_enrichment("new", SECRETS_NEW_CONTRACT)),
            ("old secrets contract", self._plan_after_enrichment("old", SECRETS_OLD_CONTRACT)),
        ):
            with self.subTest(label):
                self.assertIn(".env", _targets(plan, "W1"))
                self.assertIn(".env", _targets(plan, "W4"))

    def test_app_authenticator_in_w1(self):
        self.assertIn(APP_AUTHENTICATOR, _targets(self.plan, "W1"))

    def test_graphql_resolver_in_w1_w2_and_exploratory(self):
        for wave_id in ("W1", "W2", "WINF", "WSWEEP"):
            self.assertIn(SYMFONY_RESOLVER, _targets(self.plan, wave_id), wave_id)

    def test_framework_core_and_service_id_handlers_routed_nowhere(self):
        targets = _all_targets(self.plan)
        self.assertNotIn(FRAMEWORK_CORE_CONTROLLER, targets)
        self.assertFalse([f for f in targets if "profiler" in f.lower()], targets)
        self.assertFalse([f for f in targets if Path(f).name == "error_controller.php"], targets)


class SymfonyWithConsole(_SymfonyScenario, unittest.TestCase):
    recon_args = (f"--console-cmd={sys.executable} {SYMFONY_CONSOLE}",)

    def test_sanity_is_clean(self):
        self.assertEqual(self.gaps, [])
        self.assertIn("sanity[entry_files]: 3 entry item(s) handled by service ids", self.sanity_out)
        self.assertNotIn("WGAP", {s["wave_id"] for s in self.plan})

    def test_vendor_entries_in_w1(self):
        w1 = _targets(self.plan, "W1")
        for f in (VENDOR_CONTROLLER, VENDOR_AUTHENTICATOR, VENDOR_ERROR_HANDLER):
            self.assertIn(f, w1)

    def test_error_handler_in_w3(self):
        self.assertIn(VENDOR_ERROR_HANDLER, _targets(self.plan, "W3"))


class SymfonyWithoutConsole(_SymfonyScenario, unittest.TestCase):
    recon_args = ("--no-console",)

    def test_authenticators_partial_and_no_error_handler(self):
        self.assertEqual(self.ctx.section_status("recon_bags.stack.symfony.authenticators"), "partial")
        kinds = {it.get("kind") for it in self.ctx.section_items("attack_surface")}
        self.assertNotIn("error_handler", kinds)

    def test_no_vendor_file_routed(self):
        self.assertFalse([f for f in _all_targets(self.plan) if f.startswith("vendor/")])

    def test_uninterpreted_config_stays_in_focused_waves(self):
        gap = next(g for g in self.gaps
                   if g["section_path"] == "recon_bags.stack.symfony.authenticators")
        self.assertEqual((gap["kind"], gap["files"]), ("uninterpreted", ["config/packages/security.yaml"]))
        self.assertIn("config/packages/security.yaml", _targets(self.plan, "W1"))
        self.assertNotIn("WGAP", {s["wave_id"] for s in self.plan})


class _LaravelScenario(_RoutingAssertions):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("php"):
            raise unittest.SkipTest("php not on PATH (recipe needs the PHP extractor)")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.project_root = Path(cls.tmp.name) / "project"
        shutil.copytree(FIX_LARAVEL, cls.project_root)
        review_root = Path(cls.tmp.name) / "review"
        cls.run_recon(review_root)
        cls.sanity_out, cls.gaps, cls.ctx, cls.plan = _sanity_and_plan(review_root, cls.project_root)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()


class LaravelGraphql(_LaravelScenario, unittest.TestCase):
    @classmethod
    def run_recon(cls, review_root: Path) -> None:
        recon = _run(str(RECON), str(cls.project_root), "--recipe", "laravel",
                     "--review-root", str(review_root), "--no-console")
        if recon.returncode != 0:
            raise RuntimeError(f"recon failed: {recon.stderr}")

    def test_resolvers_in_w1_w2_and_exploratory(self):
        self.assertEqual(self.gaps, [])
        for wave_id in ("W1", "W2", "WINF", "WSWEEP"):
            self.assertLessEqual(set(LARAVEL_RESOLVERS), _targets(self.plan, wave_id), wave_id)


class LaravelGraphqlBrokenDiscovery(_LaravelScenario, unittest.TestCase):
    """Resolver discovery that matches nothing must surface the symbol files as
    a coverage gap the planner sends to WGAP, not drop them."""

    @classmethod
    def run_recon(cls, review_root: Path) -> None:
        out = io.StringIO()
        with mock.patch.object(graphql_detect, "_match_rule", return_value=None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = recon_inventory.cmd_inventory(cls.project_root, "laravel", review_root, True)
        if rc != 0:
            raise RuntimeError(f"recon failed: rc={rc}: {out.getvalue()}")

    def test_coverage_gap_files_go_to_wgap(self):
        path = "recon_bags.stack.laravel.graphql_resolvers"
        self.assertEqual(self.ctx.section_status(path), "partial")
        gap = next(g for g in self.gaps if g["section_path"] == path)
        self.assertEqual(gap["kind"], "coverage")
        self.assertTrue(gap["files"])
        self.assertLessEqual(set(gap["files"]), set(LARAVEL_RESOLVERS))
        self.assertEqual(_targets(self.plan, "WGAP"), set(gap["files"]))
        self.assertFalse(set(gap["files"]) & _targets(self.plan, "W1"))


if __name__ == "__main__":
    unittest.main()
