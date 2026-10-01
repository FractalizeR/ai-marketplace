"""Known secret values: harvest from the project, exact redaction in text.

Every credential below is synthetic (`FAKE…`).
"""

from __future__ import annotations

import contextlib
import io
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

BIN_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BIN_DIR))

import secret_values  # noqa: E402

PEM_LINES = (
    "MIIEFAKEpemBodyLineOne0123456789abcdef",
    "MIIEFAKEpemBodyLineTwo0123456789abcdef",
)
DOTENV = "\n".join((
    "# Synthetic fixture",
    "APP_ENV=dev",
    "APP_SECRET=FAKEappSecret0123",
    'DB_PASSWORD="FAKEpre\\"FAKEsuf"',
    "export JWT_PASSPHRASE='FAKEpassphrase99'",
    "APP_KEY=base64:FAKEbase64PayloadAAAA=",
    'DATABASE_URL="mysql://app:%23FAKEp%40ss@db.internal:3306/appdb?serverVersion=8"',
    "MAILER_DSN=slack://xoxb-FAKE0123456789abc@default",
    "MESSENGER_TRANSPORT_DSN=doctrine://default?auto_setup=0",
    "REDIS_URL=redis://cache:6379",
    'PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----',
    PEM_LINES[0],
    PEM_LINES[1],
    '-----END RSA PRIVATE KEY-----"',
    "STRIPE_LIVE=sk_live_FAKE0123456789",
    "SHORT_PASSWORD=postgres",
    "ROOT_PASSWORD=password",
    "WORD_SECRET=secretsecret",
    "JWT_SECRET_KEY=%kernel.project_dir%/config/jwt/private.pem",
    "",
))
SECRETS = (
    "FAKEappSecret0123", 'FAKEpre"FAKEsuf', 'FAKEpre\\"FAKEsuf', "FAKEpassphrase99",
    "base64:FAKEbase64PayloadAAAA=", "FAKEbase64PayloadAAAA=", "%23FAKEp%40ss", "#FAKEp@ss",
    "xoxb-FAKE0123456789abc", PEM_LINES[0], PEM_LINES[1], "sk_live_FAKE0123456789",
)
CLEAN_TEXT = "\n".join((
    "# Vulnerability 1: SQL injection in `AuthController::login` — src/Controller/AuthController.php:42",
    "* **enclosing_symbol**: AuthController::login",
    "* **Data path**: request -> templates/reset_password/request.html.twig:12",
    "* `password_parameter: _password` and `csrf_token_id: authenticate` in security.yaml",
    "* sink_kind: sql_injection; root_cause_family: injection; sink_hash 9a123456",
    "* The password hasher uses the postgres database at db.internal:3306/appdb.",
    "* APP_ENV=dev, MESSENGER_TRANSPORT_DSN=doctrine://default?auto_setup=0, REDIS_URL=redis://cache:6379",
    "* A secret, a token and a password are ordinary words.",
    "* JWT_SECRET_KEY points at %kernel.project_dir%/config/jwt/private.pem",
))


class _Project(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def write(self, rel: str, text: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def known(self, **kw):
        return secret_values.known_secret_values(self.root, **kw)


class DotenvHarvestTests(_Project):
    def setUp(self):
        super().setUp()
        self.write(".env", DOTENV)

    def test_every_value_and_its_encoded_form_is_redacted(self):
        known = self.known()
        text = "\n".join(
            f"* copied {v} and its JSON form {secret_values.json.dumps(v)[1:-1]}"
            f" and URL form {secret_values.quote(v, safe='')}" for v in SECRETS
        )
        out, n = known.redact(text)
        self.assertGreater(n, 0)
        for v in SECRETS:
            with self.subTest(value=v):
                self.assertNotIn(v, out)
                if "%" not in v:
                    self.assertNotIn(secret_values.quote(v, safe=""), out)

    def test_dotenv_lines_copied_verbatim_are_redacted(self):
        out, _ = self.known().redact(DOTENV)
        for v in SECRETS:
            with self.subTest(value=v):
                self.assertNotIn(v, out)
        self.assertIn("SHORT_PASSWORD=<redacted>", out)
        self.assertIn("mysql://app:<redacted>@db.internal:3306/appdb", out)
        self.assertIn("slack://<redacted>@default", out)

    def test_a_bare_value_in_prose_is_redacted(self):
        out, n = self.known().redact("The worker saw FAKEappSecret0123 in a log line.")
        self.assertEqual(out, "The worker saw <redacted> in a log line.")
        self.assertEqual(n, 1)

    def test_a_text_without_secrets_is_unchanged(self):
        out, n = self.known().redact(CLEAN_TEXT)
        self.assertEqual(out, CLEAN_TEXT)
        self.assertEqual(n, 0)

    def test_redaction_is_idempotent(self):
        known = self.known()
        once, _ = known.redact(DOTENV)
        twice, n = known.redact(once)
        self.assertEqual(once, twice)
        self.assertEqual(n, 0)

    def test_hash_inputs_converge(self):
        known = self.known()
        self.assertEqual(known.redact("APP_SECRET=FAKEappSecret0123")[0], "APP_SECRET=<redacted>")
        self.assertEqual(known.redact("APP_SECRET=<redacted>")[0], "APP_SECRET=<redacted>")

    def test_repr_and_len_carry_no_value(self):
        known = self.known()
        self.assertGreater(len(known), 0)
        for v in SECRETS:
            self.assertNotIn(v, repr(known))
            self.assertNotIn(v, str(known))

    def test_dotenv_local_php_is_read(self):
        self.write(".env.local.php", "<?php\n\nreturn array (\n  'APP_SECRET' => 'FAKEdumpedSecret42',\n);\n")
        out, _ = self.known().redact("value FAKEdumpedSecret42 here")
        self.assertEqual(out, "value <redacted> here")


class ParserRobustnessTests(_Project):
    def test_broken_files_never_raise_or_print_a_value(self):
        self.write(".env", 'DB_PASSWORD="FAKEunterminated99\nAPI_TOKEN=FAKEafterBroken77\n')
        (self.root / ".env.bin").write_bytes(b"APP_SECRET=FAKE\xff\xfebinary99\n")
        self.write("review/CONTEXT.md", "---\nbroken: [\n---\n## Secrets\n```yaml\n: :\n```\n")
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            known = self.known(context_md=self.root / "review" / "CONTEXT.md",
                               candidates=[{"file": "../outside", "line": 1}, {"file": 3}])
            text, _ = known.redact("FAKEunterminated99 FAKEafterBroken77")
        self.assertEqual(text, "<redacted> <redacted>")
        self.assertEqual(err.getvalue() + out.getvalue(), "")
        self.assertNotIn("FAKE", repr(known))

    def test_parse_dotenv_shapes(self):
        got = secret_values.parse_dotenv(
            "# comment\nexport A='x y'\nB=\"l1\nl2\"\nC=plain # trailing\nD=\nE=\"esc\\\"q\"\n"
        )
        self.assertEqual(got, [
            ("A", "x y", "x y"), ("B", "l1\nl2", "l1\nl2"), ("C", "plain", "plain"),
            ("D", "", ""), ("E", 'esc"q', 'esc\\"q'),
        ])

    def test_symlink_outside_the_project_is_not_read(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        (outside / "creds").write_text("APP_SECRET=FAKEoutsideSecret1\n", encoding="utf-8")
        (self.root / ".env.local").symlink_to(outside / "creds")
        out, _ = self.known().redact("FAKEoutsideSecret1")
        self.assertEqual(out, "FAKEoutsideSecret1")


class OrdinaryWordsTests(_Project):
    def test_vocabulary_values_and_short_words_survive(self):
        self.write(".env", "DB_PASSWORD=password\nAPP_SECRET=secretsecret\nDB_PASS=postgres\nPIN_PASSWORD=12345\n")
        known = self.known()
        text = "the password and secret words, a postgres db at line 12345"
        self.assertEqual(known.redact(text), (text, 0))
        self.assertEqual(known.redact("DB_PASS=postgres")[0], "DB_PASS=<redacted>")
        self.assertEqual(known.redact("'PIN_PASSWORD' => '12345'")[0], "'PIN_PASSWORD' => '<redacted>'")
        self.assertEqual(known.redact("value secretsecret")[0], "value <redacted>")

    def test_short_mixed_value_needs_word_boundaries(self):
        self.write(".env", "DB_PASSWORD=aB12x\n")
        known = self.known()
        self.assertEqual(known.redact("pw aB12x.")[0], "pw <redacted>.")
        self.assertEqual(known.redact("id xaB12xy")[0], "id xaB12xy")

    def test_existing_project_path_is_not_a_secret(self):
        self.write("config/Jwt/Private.pem", "x")
        self.write(".env", "JWT_SECRET_KEY=config/Jwt/Private.pem\n")
        text = "loads config/Jwt/Private.pem"
        self.assertEqual(self.known().redact(text), (text, 0))


class CandidateHarvestTests(_Project):
    def test_php_literal_after_the_key(self):
        self.write("src/Billing.php", "<?php\n$db = ['password' => 'FAKElit\\'Esc4ped00'];\n")
        known = self.known(candidates=[
            {"file": "src/Billing.php", "line": 2, "key": "password", "regex_match": "key_value_pair"},
        ])
        out, _ = known.redact("copied 'password' => 'FAKElit\\'Esc4ped00' and bare FAKElit'Esc4ped00")
        self.assertNotIn("Esc4ped00", out)

    def test_detector_span_without_a_key(self):
        self.write("src/Pay.php", "<?php\nnew StripeClient('sk_live_FAKEspanOnly99');\n")
        known = self.known(candidates=[
            {"file": "src/Pay.php", "line": 2, "key": None, "regex_match": "stripe_live_key"},
        ])
        self.assertEqual(known.redact("x sk_live_FAKEspanOnly99")[0], "x <redacted>")

    def test_yaml_and_hardcoded_secrets_from_context_md(self):
        self.write("config/packages/acme.yaml", "acme:\n    api_key: 'FAKEyaml''Quoted77'\n")
        context = self.write("review/CONTEXT.md", "\n".join((
            "---", "schema_version: 2", "---", "", "## Secrets", "<!-- section_id: secrets -->", "",
            "```yaml", "status: ok", "data:", "  hardcoded_secrets:",
            "    - file: config/packages/acme.yaml", "      line: 2", "      key: api_key",
            "      is_real_secret: true", "source_files:", "  - config/packages/acme.yaml", "```", "",
        )))
        out, _ = self.known(context_md=context).redact("value FAKEyaml'Quoted77 and FAKEyaml''Quoted77")
        self.assertEqual(out, "value <redacted> and <redacted>")

    def test_candidate_outside_the_project_is_ignored(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        (outside / "x.php").write_text("'password' => 'FAKEoutsideLit42'\n", encoding="utf-8")
        known = self.known(candidates=[{"file": str(outside / "x.php"), "line": 1, "key": "password"}])
        self.assertEqual(known.redact("FAKEoutsideLit42")[0], "FAKEoutsideLit42")


class CredentialPatternTests(unittest.TestCase):
    def test_patterns_apply_without_a_project(self):
        known = secret_values.known_secret_values(None)
        text = (
            "key sk_live_FAKE0123456789 and AKIAFAKEFAKEFAKEFAKE and ghp_FAKE0123456789abcdefghij\n"
            "-----BEGIN PRIVATE KEY-----\nMIIEFAKEbody\n-----END PRIVATE KEY-----\n"
            'PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\\nMIIEFAKEesc\\n-----END RSA PRIVATE KEY-----"'
        )
        out, n = known.redact(text)
        for frag in ("sk_live_FAKE", "AKIAFAKE", "ghp_FAKE", "MIIEFAKEbody", "MIIEFAKEesc"):
            self.assertNotIn(frag, out)
        self.assertEqual(n, 5)

    def test_public_certificate_is_kept(self):
        text = "-----BEGIN CERTIFICATE-----\nMIIEpublic\n-----END CERTIFICATE-----"
        self.assertEqual(secret_values.known_secret_values(None).redact(text), (text, 0))



class ReviewRoundTests(_Project):
    """Shapes the first version missed or over-redacted."""

    def test_reference_and_path_rules_judge_the_whole_value(self):
        self.write(".env", "\n".join((
            "API_TOKEN=FAKEKp%Zq%9!wxy",
            "PG_URL=postgres://u:FAKEp%C3%A9ssW0rd1@h.internal/appdb",
            "OTHER_PASSWORD=summer/FAKE2024",
            "MIXED_SECRET=FAKEs3cr3t${X}",
            "",
        )))
        known = self.known()
        for value in ("FAKEKp%Zq%9!wxy", "FAKEp%C3%A9ssW0rd1", "FAKEpéssW0rd1", "summer/FAKE2024",
                      "FAKEs3cr3t${X}"):
            with self.subTest(value=value):
                self.assertEqual(known.redact(f"x {value} y")[0], "x <redacted> y")
        self.assertEqual(known.redact("postgres://u:FAKEp%C3%A9ssW0rd1@h.internal/appdb")[0],
                         "postgres://u:<redacted>@h.internal/appdb")

    def test_secret_word_before_a_qualifier_suffix(self):
        self.write(".env", "\n".join((
            "DB_PASSWORD_PROD=FAKEqualProd01", "STRIPE_SECRET_TEST=FAKEqualTest02",
            "SECRET_KEY_BASE=FAKEqualBase03", "APP_SECRET_OLD=FAKEqualOld04", "",
        )))
        out, n = self.known().redact("FAKEqualProd01 FAKEqualTest02 FAKEqualBase03 FAKEqualOld04")
        self.assertEqual((out, n), (" ".join(["<redacted>"] * 4), 4))

    def test_vendor_prefix_inside_an_identifier_is_kept(self):
        known = secret_values.known_secret_values(None)
        text = ("$task_live_reporting_enabled, $risk_test_coverage_report, kiosk_test_mode_value, "
                "AKIAEXAMPLEEXAMPLE1234")
        self.assertEqual(known.redact(text), (text, 0))
        self.assertEqual(known.redact("key sk_live_FAKE0123456789")[0], "key <redacted>")

    def test_userinfo_password_in_every_encoding(self):
        self.write(".env", "DATABASE_URL=mysql://app:FAKEp!ss99@db/app\n")
        known = self.known()
        for form in ("FAKEp!ss99", "FAKEp%21ss99"):
            with self.subTest(form=form):
                self.assertEqual(known.redact(f"pw {form} end")[0], "pw <redacted> end")

    def test_username_that_is_the_credential(self):
        self.write(".env", "\n".join((
            "MAILGUN_URL=mailgun+api://key-FAKE0123456789abcd:mg.example.org@default",
            "NOTIFY_URL=slack://FAKEtokenOnlyUser42@default",
            "DATABASE_URL=mysql://appuser:FAKEdbPass77@db/app",
            "",
        )))
        out, _ = self.known().redact(
            "key-FAKE0123456789abcd and FAKEtokenOnlyUser42; appuser connects to db")
        self.assertEqual(out, "<redacted> and <redacted>; appuser connects to db")

    def test_php_double_quoted_escapes_are_decoded(self):
        self.write("src/Cfg.php", '<?php\n$cfg = [\'password\' => "FAKE\\x41sec\\u{42}ret\\10199"];\n')
        known = self.known(candidates=[
            {"file": "src/Cfg.php", "line": 2, "key": "password", "regex_match": "key_value_pair"},
        ])
        self.assertEqual(known.redact("The password is FAKEAsecBretA99.")[0], "The password is <redacted>.")

    def test_pem_body_with_escaped_slashes(self):
        known = secret_values.known_secret_values(None)
        text = "-----BEGIN PRIVATE KEY-----\\nMIIEFAKE\\/Body99\\/more\\n-----END PRIVATE KEY----- tail"
        self.assertEqual(known.redact(text)[0], "<redacted> tail")
        truncated = "-----BEGIN PRIVATE KEY-----\\nMIIEFAKE\\/Body99\\/more"
        self.assertEqual(known.redact(truncated)[0], "<redacted>")

    def test_identifier_shaped_value_stays_pair_only(self):
        self.write(".env", "MAILER_PASSWORD=task_manager\nDB_PASSWORD=reset_password\n")
        known = self.known()
        text = "src/Service/task_manager/Runner.php and templates/reset_password/request.html.twig"
        self.assertEqual(known.redact(text), (text, 0))
        self.assertEqual(known.redact("MAILER_PASSWORD=task_manager")[0], "MAILER_PASSWORD=<redacted>")

    def test_pairs_and_userinfo_compile_to_one_pattern_each(self):
        def word(i):
            return "q" + chr(97 + i // 26) + chr(97 + i % 26) + "zv"
        self.write(".env", "".join(f"PIN{i}_PASSWORD={i:06d}\nU{i}_URL=redis://:{word(i)}@h\n"
                                   for i in range(1, 50)))
        known = self.known()
        _, pairs, userinfo = known._patterns()
        self.assertIsInstance(pairs, re.Pattern)
        self.assertIsInstance(userinfo, re.Pattern)
        self.assertEqual(known.redact(f"PIN7_PASSWORD=000007 redis://:{word(7)}@h 000007")[0],
                         "PIN7_PASSWORD=<redacted> redis://:<redacted>@h 000007")


if __name__ == "__main__":
    unittest.main()
