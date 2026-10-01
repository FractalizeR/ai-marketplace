"""One secret vocabulary for recon and dedupe. Every value below is synthetic."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BIN_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BIN_DIR))

import secret_vocab  # noqa: E402
from recon.recipes import _secrets  # noqa: E402
from recon.recipes import _symfony_introspection as intro  # noqa: E402


class IsSecretKeyTests(unittest.TestCase):
    def test_keys_ending_in_a_secret_word(self):
        for key in (
            "APP_SECRET", "secret", "DB_PASSWORD", "database.password", "dbpassword",
            "clientSecret", "MAIL_PASS", "DB_PWD", "JWT_PASSPHRASE", "SALT", "PASSWORD_SALT",
            "API_TOKEN", "auth_token", "AWS_CREDENTIALS", "MAILER_DSN", "dsn",
            "APP_KEY", "api_key", "apiKey", "api-key", "privateKey", "secret_key",
            "ENCRYPTION_KEY", "SIGNING_KEY", "HMAC_KEY", "STRIPE_KEY", "COMPOSER_AUTH",
        ):
            with self.subTest(key=key):
                self.assertTrue(secret_vocab.is_secret_key(key))

    def test_lookalikes_are_not_secret_keys(self):
        for key in (
            "password_parameter", "csrf_token_id", "user_token_id", "token_ttl",
            "password_hasher", "DB_PASSWORD_FILE", "JWT_SECRET_KEY_PATH", "DATABASE_URL",
            "AWS_ACCESS_KEY_ID", "PUBLIC_KEY", "JWT_PUBLIC_KEY", "CACHE_KEY", "PRIMARY_KEY",
            "key", "auth", "PWD", "token_provider", "AuthController", "PasswordResetController",
            "bypass", "author", "tokenizer", "passport", "",
        ):
            with self.subTest(key=key):
                self.assertFalse(secret_vocab.is_secret_key(key))


class IsPlaceholderTests(unittest.TestCase):
    def test_placeholders(self):
        for value in (
            "", "  ", "changeme", "!ChangeMe!", "<redacted>", "your_api_key", "<token>",
            "%env(APP_SECRET)%", "%kernel.project_dir%/config/jwt/private.pem", "${DB_PASS}",
            "$DB_PASS", "@app.service_id", "true", "null", "xxxxxxxx", "********",
            "config/jwt/private.pem", "password", "secret",
        ):
            with self.subTest(value=value):
                self.assertTrue(secret_vocab.is_placeholder(value))

    def test_real_looking_values_are_not_placeholders(self):
        for value in (
            "FAKEappsecret123", "%23FAKEp%40ss", "$FAKEdollarPass9", "/FAKEslashPass9",
            "FAKE.dotted.value9", "base64:FAKEpayload==", "root",
        ):
            with self.subTest(value=value):
                self.assertFalse(secret_vocab.is_placeholder(value))


class SharedVocabularyTests(unittest.TestCase):
    def test_recon_uses_the_shared_patterns(self):
        self.assertIs(_secrets.CREDENTIAL_PATTERNS, secret_vocab.CREDENTIAL_PATTERNS)

    def test_new_vendor_prefixes(self):
        for text, label in (
            ("rk_live_FAKE0123456789", "stripe_restricted_key"),
            ("ghp_FAKE0123456789abcdefghij", "github_token"),
            ("github_pat_FAKE0123456789abcdefghij", "github_token"),
            ("-----BEGIN RSA PRIVATE KEY-----", "private_key_pem"),
        ):
            with self.subTest(label=label):
                hit = _secrets.line_candidate(text, _secrets.PHP_PATTERNS)
                self.assertEqual(hit[1], label)

    def test_introspection_uses_the_vocabulary_but_keeps_firewall_factory_keys(self):
        self.assertEqual(intro.redact_secret_value("APP_KEY", "base64:FAKEpayload"), "<redacted>")
        self.assertEqual(intro.redact_secret_value("jwt.passphrase", "FAKEpassphrase"), "<redacted>")
        self.assertEqual(intro.redact_secret_value("access_token", "tok-xyz"), "tok-xyz")
        self.assertEqual(intro.redact_secret_value("access_token.token_handler", "App\\H"), "App\\H")

    def test_stderr_regex_stays_conservative(self):
        for text in ("Invalid token: expired", "Unknown key: foo_bar", "auth: required"):
            with self.subTest(text=text):
                self.assertEqual(intro.redact_stderr_secrets(text), text)
        self.assertNotIn("FAKEboot", intro.redact_stderr_secrets("boot: APP_KEY=FAKEbootKey99"))


if __name__ == "__main__":
    unittest.main()
