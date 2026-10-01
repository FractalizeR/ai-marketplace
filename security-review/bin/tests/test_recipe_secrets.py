"""`secrets` candidates carry no value, and only git-tracked `.env*` files are routed.

Every credential below is synthetic.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
