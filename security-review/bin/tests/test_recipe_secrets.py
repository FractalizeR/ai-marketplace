"""`secrets` candidates carry no value, and only git-tracked `.env*` files are routed.

Every credential below is synthetic.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BIN_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BIN_DIR))

import recon_inventory  # noqa: E402
from recon.recipes import _secrets, laravel, symfony  # noqa: E402

# Secret bodies (vendor prefixes left out); no 6-character window of any may
# reach CONTEXT.md.
BODIES = {
    "escaped": "Qz\\'SynthEsc4pedPw42",
    "two_a": "QzSynthTwoAkqwz",
    "two_b": "QZSYNTHTWOBXKCDQ",
    "bearer": "QzSynthBear3rTokvbnm",
    "bearer_neighbour": "QzSynthBearNbplk",
    "concat_head": "QzSynthConcatjh",
    "concat_tail": "QzSynthConcatTail99",
    "dsn_user": "qzsynthuser",
    "dsn_pass": "QzSynth3ticPass",
    "dsn_trigger": "QZSYNTHDSNWVUTSR",
    "dotenv": "QzSynthD0tEnvValtrew",
    "app_secret": "QzSynthAppS3cr3tyuio",
}
CODE_LINES = (
    f"    private array $db = ['password' => '{BODIES['escaped']}'];",
    f"    private array $keys = ['live' => 'sk_live_{BODIES['two_a']}', "
    f"'aws' => 'AKIA{BODIES['two_b']}'];",
    f"    private array $h = ['Authorization' => 'Bearer {BODIES['bearer']}', "
    f"'token' => 'sk_test_{BODIES['bearer_neighbour']}'];",
    f"    private string $t = 'sk_live_{BODIES['concat_head']}' . '{BODIES['concat_tail']}';",
)
# (line in the class file, key, regex_match), the class starting at line 1.
CODE_EXPECTED = (
    (7, "password", "key_value_pair"),
    (8, "live", "stripe_live_key"),
    (9, "token", "stripe_test_key"),
    (10, "t", "stripe_live_key"),
)
DSN_URL = f"redis://{BODIES['dsn_user']}:{BODIES['dsn_pass']}@AKIA{BODIES['dsn_trigger']}/0"
DOTENV = f"APP_SECRET={BODIES['app_secret']}\nSTRIPE_SECRET=sk_live_{BODIES['dotenv']}\n"


def _class_php(namespace: str) -> str:
    return ("<?php\n\nnamespace " + namespace + ";\n\nfinal class Billing\n{\n"
            + "\n".join(CODE_LINES) + "\n}\n")


def _fragments() -> set[str]:
    return {body[i:i + 6] for body in BODIES.values() for i in range(len(body) - 5)}


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


def _git_project(root: Path, tracked: tuple[str, ...], untracked: tuple[str, ...]) -> None:
    _git(root, "init", "-q")
    for name in (*tracked, *untracked):
        (root / name).write_text(DOTENV, encoding="utf-8")
    (root / ".gitignore").write_text("".join(f"{n}\n" for n in untracked), encoding="utf-8")
    if tracked:
        _git(root, "add", "--", *tracked)


class KeyBeforeTests(unittest.TestCase):
    def test_key_directly_before_the_value(self):
        cases = {
            "private const STRIPE = '": "STRIPE",
            "$this->apiKey = '": "apiKey",
            "'ses' => ['key' => '": "key",
            '"stripe_key": "': "stripe_key",
            '{"stripe_key": "': "stripe_key",
            "    app.payment_key: '": "app.payment_key",
            "    - 'token' => \"": "token",
            "STRIPE_SECRET=": "STRIPE_SECRET",
        }
        for prefix, key in cases.items():
            with self.subTest(prefix=prefix):
                self.assertEqual(_secrets.key_before(prefix), key)

    def test_no_key_unless_the_separator_directly_precedes_the_value(self):
        for prefix in (
            "token: abc=def ",
            "Send it in the request body as ",
            "QzPlain: words then ",
            "['Authorization' => 'Bearer ",
            "url: redis://user:pass@",
            "'url' => 'redis://user:pass@",
            "define('STRIPE_KEY', '",
            "$client->setApiKey('",
            "'token' => \"x\".'",
            "foo(",
            "",
        ):
            with self.subTest(prefix=prefix):
                self.assertIsNone(_secrets.key_before(prefix))

    def test_a_value_fragment_is_never_the_key(self):
        for prefix in ("x: abc=", "password: QzSynthColon:",
                       "$k = $prod ? 'QzSynthTernary00' : '",
                       "x: 'QzSynthEqLiteral' = '"):
            with self.subTest(prefix=prefix):
                self.assertIsNone(_secrets.key_before(prefix))

    def test_whole_lines(self):
        cases = {
            "token: abc=def sk_live_QzSynthTokLinePlk": None,
            "    Use the live key sk_live_QzSynthHeredocQw when calling the API.": None,
            "$a = ['password' => 'QzSynth\\'Esc4pe00', 'token' => 'sk_live_QzSynthAfterEsc'];": "token",
            "'password' => 'QzSy\\'Esc4pe00'": "password",
        }
        for line, key in cases.items():
            with self.subTest(line=line):
                self.assertEqual(_secrets.line_candidate(line, _secrets.PHP_PATTERNS)[0], key)


@unittest.skipUnless(shutil.which("git"), "git not on PATH")
class DotenvRoutingTests(unittest.TestCase):
    def _source_files(self, tracked, untracked):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _git_project(root, tracked, untracked)
            return {
                "laravel": laravel.collect_secrets(root, [], []).source_files,
                "symfony": symfony.collect_secrets(root, [], []),
            }

    def test_only_tracked_dotenv_files_are_routed(self):
        got = self._source_files(tracked=(".env",), untracked=(".env.local",))
        self.assertEqual(got["laravel"], [".env"])
        self.assertEqual(got["symfony"].source_files[:1], [".env"])
        self.assertNotIn(".env.local", got["symfony"].source_files)
        self.assertTrue(got["symfony"].data["dotenv_committed"])
        self.assertTrue(got["symfony"].data["app_secret_in_repo"])

    def test_a_gitignored_dotenv_is_not_routed(self):
        got = self._source_files(tracked=(".env.example",), untracked=(".env",))
        self.assertEqual(got["laravel"], [".env.example"])
        self.assertNotIn(".env", got["symfony"].source_files)
        self.assertFalse(got["symfony"].data["dotenv_committed"])
        self.assertFalse(got["symfony"].data["app_secret_in_repo"])

    def test_outside_a_git_work_tree_existing_files_are_routed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in (".env", ".env.example"):
                (root / name).write_text(DOTENV, encoding="utf-8")
            self.assertIsNone(_secrets.git_tracked_dotenv_files(root))
            self.assertEqual(laravel.collect_secrets(root, [], []).source_files,
                             [".env", ".env.example"])
            self.assertEqual(symfony.collect_secrets(root, [], []).source_files[:1], [".env"])


@unittest.skipUnless(shutil.which("git"), "git not on PATH")
class DotenvRoutingFailsClosedTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def _failing_git(self) -> dict:
        bindir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, bindir)
        stub = bindir / "git"
        stub.write_text("#!/bin/sh\necho 'fatal: detected dubious ownership' >&2\nexit 128\n", encoding="utf-8")
        stub.chmod(0o755)
        return {"PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}"}

    def test_git_failure_inside_a_checkout_routes_no_dotenv(self):
        _git_project(self.root, tracked=(), untracked=(".env",))
        warnings: list[str] = []
        with mock.patch.dict(os.environ, self._failing_git()):
            laravel_files = laravel.collect_secrets(self.root, [], warnings).source_files
            symfony_payload = symfony.collect_secrets(self.root, [], [])
        self.assertEqual(laravel_files, [])
        self.assertNotIn(".env", symfony_payload.source_files)
        self.assertFalse(symfony_payload.data["app_secret_in_repo"])
        self.assertEqual(len(warnings), 1)
        self.assertTrue(warnings[0].startswith("dotenv_tracking_unknown: fatal: detected dubious ownership"))

    def test_git_failure_in_a_monorepo_subdirectory_routes_no_dotenv(self):
        _git(self.root, "init", "-q")
        sub = self.root / "services" / "app"
        sub.mkdir(parents=True)
        (sub / ".env").write_text(DOTENV, encoding="utf-8")
        with mock.patch.dict(os.environ, self._failing_git()):
            self.assertEqual(laravel.collect_secrets(sub, [], []).source_files, [])

    def test_inherited_git_dir_does_not_answer_for_the_project(self):
        other = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, other)
        _git_project(other, tracked=(".env",), untracked=())
        _git_project(self.root, tracked=(), untracked=(".env",))
        with mock.patch.dict(os.environ, {"GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(self.root)}):
            self.assertEqual(laravel.collect_secrets(self.root, [], []).source_files, [])

    def test_tracked_dotenv_symlink_is_skipped(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        (outside / "credentials").write_text("FAKE=1\n", encoding="utf-8")
        _git_project(self.root, tracked=(".env",), untracked=())
        (self.root / ".env.local").symlink_to(outside / "credentials")
        _git(self.root, "add", "--", ".env.local")
        warnings: list[str] = []
        self.assertEqual(laravel.collect_secrets(self.root, [], warnings).source_files, [".env"])
        self.assertEqual(warnings, ["dotenv_symlink_skipped: .env.local"])

    def test_non_utf8_tracked_name_does_not_crash(self):
        _git_project(self.root, tracked=(".env",), untracked=())
        blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=self.root, input=b"X=1\n",
                              capture_output=True, check=True).stdout.strip()
        subprocess.run([b"git", b"update-index", b"--add", b"--cacheinfo", b"100644," + blob + b",.env.\xff"],
                       cwd=self.root, check=True, capture_output=True)
        warnings: list[str] = []
        self.assertEqual(laravel.collect_secrets(self.root, [], warnings).source_files, [".env"])
        self.assertEqual(warnings, ["dotenv_name_undecodable: 1 tracked .env* name(s) skipped"])


@unittest.skipUnless(shutil.which("php") and shutil.which("git"), "php and git required")
class ContextMdCarriesNoSecretTests(unittest.TestCase):
    """Full recon: no value or fragment of a synthetic secret in CONTEXT.md."""

    def _recon(self, recipe: str, composer: dict, files: dict[str, str]) -> tuple[str, dict]:
        with tempfile.TemporaryDirectory() as td:
            project = Path(td) / "project"
            project.mkdir()
            (project / "composer.json").write_text(json.dumps(composer), encoding="utf-8")
            for rel, text in files.items():
                (project / rel).parent.mkdir(parents=True, exist_ok=True)
                (project / rel).write_text(text, encoding="utf-8")
            _git_project(project, tracked=(".env",), untracked=(".env.local",))
            review_root = Path(td) / "review"
            self.assertEqual(recon_inventory.cmd_inventory(project, recipe, review_root, True), 0)
            context = (review_root / "CONTEXT.md").read_text(encoding="utf-8")
            module = laravel if recipe == "laravel" else symfony
            secrets = module.build_inventory(project, plugin_root=BIN_DIR.parent).core["secrets"]
        return context, secrets

    def _assert_clean(self, context: str, secrets, class_file: str, config_hit: tuple) -> None:
        leaked = sorted(f for f in _fragments() if f in context)
        self.assertEqual(leaked, [])
        candidates = secrets.data["candidates"]
        for c in candidates:
            self.assertEqual(set(c), {"file", "line", "key", "regex_match"}, c)
        got = {(c["file"], c["line"], c["key"], c["regex_match"]) for c in candidates}
        for line, key, label in CODE_EXPECTED:
            self.assertIn((class_file, line, key, label), got)
        self.assertIn(config_hit, got)
        self.assertIn(".env", secrets.source_files)
        self.assertNotIn(".env.local", secrets.source_files)

    def test_laravel(self):
        context, secrets = self._recon(
            "laravel",
            {"require": {"laravel/framework": "^10.0"}},
            {
                "app/Services/Billing.php": _class_php("App\\Services"),
                "config/services.php": f"<?php\n\nreturn [\n    'cache' => ['url' => '{DSN_URL}'],\n];\n",
            },
        )
        self._assert_clean(context, secrets, "app/Services/Billing.php",
                           ("config/services.php", 4, None, "aws_access_key"))

    def test_laravel_marker_snippets_carry_no_secret(self):
        marker_key = "sk_live_FAKEmarkerKey0123"
        literal = "FAKEcandidateLiteral42"
        context, _ = self._recon(
            "laravel",
            {"require": {"laravel/framework": "^10.0", "stripe/stripe-php": "^10.0"}},
            {
                "app/Services/Pay.php": (
                    "<?php\n\nnamespace App\\Services;\n\nfinal class Pay\n{\n"
                    f"    public function a() {{ return new \\Stripe\\StripeClient('{marker_key}'); }}\n"
                    f"    public function b() {{ return new \\Stripe\\StripeClient(['api_key' => '{literal}']); }}\n"
                    "}\n"
                ),
                "app/Providers/AuthServiceProvider.php": (
                    "<?php\n\nnamespace App\\Providers;\n\nfinal class AuthServiceProvider\n{\n"
                    "    public function boot() { Gate::define('admin', fn ($u) => "
                    f"hash_equals('{BODIES['app_secret']}', $u->token)); }}\n}}\n"
                ),
            },
        )
        for value in (marker_key, literal, BODIES["app_secret"]):
            self.assertNotIn(value, context)
        self.assertIn("StripeClient('<redacted>')", context)
        self.assertIn("'api_key' => '<redacted>'", context)
        self.assertIn("hash_equals('<redacted>', $u->token)", context)

    def test_long_secret_is_redacted_before_the_snippet_is_cut(self):
        long_secret = "FAKE" + "0123456789" * 16
        context, _ = self._recon(
            "laravel",
            {"require": {"laravel/framework": "^10.0"}},
            {
                ".env.prod": f"WEBHOOK_SECRET={long_secret}\n",
                "app/Providers/AuthServiceProvider.php": (
                    "<?php\n\nnamespace App\\Providers;\n\nfinal class AuthServiceProvider\n{\n"
                    "    public function boot() { Gate::define('admin', fn ($u) => "
                    f"hash_equals('{long_secret}', $u->token)); }}\n}}\n"
                ),
            },
        )
        self.assertNotIn(long_secret[:20], context)
        self.assertIn("hash_equals('<redacted>', $u->token)", context)

    def test_symfony(self):
        context, secrets = self._recon(
            "symfony",
            {"require": {"symfony/framework-bundle": "^7.0"}},
            {
                "src/Service/Billing.php": _class_php("App\\Service"),
                "config/packages/acme.yaml": f"acme:\n    cache: {{ dsn: '{DSN_URL}' }}\n",
            },
        )
        self._assert_clean(context, secrets, "src/Service/Billing.php",
                           ("config/packages/acme.yaml", 2, None, "aws_access_key"))
        self.assertTrue(secrets.data["app_secret_in_repo"])



class ContextStructureIsNeverRedactedTests(unittest.TestCase):
    def test_only_text_fields_are_redacted(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env").write_text("APP_SECRET=FAKEStruct9Login\n", encoding="utf-8")
            known = recon_inventory.secret_values.known_secret_values(root)
        item = {
            "file": "src/Controller/FAKEStruct9Login.php",
            "handler": "App\\Controller\\FAKEStruct9Login::login",
            "class": "App\\Controller\\FAKEStruct9Login", "route_name": "FAKEStruct9Login",
            "identifier": "src/Controller/FAKEStruct9Login.php:12", "path": "/FAKEStruct9Login",
            "snippet": "hash_equals('FAKEStruct9Login', $t)",
        }
        payload = recon_inventory.SectionPayload(
            status="ok", items=[item], source_files=["src/Controller/FAKEStruct9Login.php"],
            reason="copied FAKEStruct9Login", warnings=["saw FAKEStruct9Login"])
        got = recon_inventory._redact_payload(payload, known)
        for key in ("file", "handler", "class", "route_name", "identifier", "path"):
            self.assertEqual(got.items[0][key], item[key])
        self.assertEqual(got.source_files, payload.source_files)
        self.assertEqual(got.items[0]["snippet"], "hash_equals('<redacted>', $t)")
        self.assertEqual((got.reason, got.warnings), ("copied <redacted>", ["saw <redacted>"]))


if __name__ == "__main__":
    unittest.main()
