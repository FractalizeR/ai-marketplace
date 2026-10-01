"""What counts as a secret: one vocabulary for recon and dedupe.

`is_secret_key(name)` -- a key names a secret when its LAST word (split on
`_ - . space` and camelCase, case-insensitive) is one of `SECRET_WORDS`, or the
last word ends in one of `COMPOUND_SUFFIXES` (`dbpassword`, `clientSecret`), or:

  - `key` -- only `<prefix>_key` with a prefix in `KEY_PREFIXES` (`api_key`,
    `APP_KEY`, `privateKey`), or any UPPER_SNAKE `*_KEY` (`STRIPE_KEY`) whose
    prefix word is not in `KEY_LOOKALIKE_PREFIXES` (`PUBLIC_KEY`, `CACHE_KEY`);
  - `auth` -- only `*_auth` (`COMPOSER_AUTH`), never bare `auth`.

Because only the last word counts, look-alikes stay out: `password_parameter`,
`csrf_token_id`, `*_token_id`, `token_ttl`, `password_hasher`, `*_path`,
`*_file`, `*_url`, `*_key_id`. The bare key `PWD` is the shell's working
directory, not a password. A URL under a non-secret key (`DATABASE_URL`) is
handled by the value side: its userinfo is a secret wherever it appears.

`is_placeholder(value)` -- values that hold nothing to hide (empty, booleans,
`changeme`, `<redacted>`, a vocabulary word even with punctuation (`_password`),
`your_*`, `%env(X)%`, `%param%`, `${X}`, `@service`, lowercase relative paths).

`CREDENTIAL_PATTERNS` -- high-precision vendor-prefix detectors, safe to run on
any text; `PEM_PRIVATE_KEY_RE` -- a private-key block, multi-line or with `\\n`
escapes, with or without its END line.
"""

from __future__ import annotations

import re

SECRET_WORDS: frozenset[str] = frozenset({
    "secret", "secrets", "password", "passwords", "passwd", "pwd", "pass",
    "passphrase", "token", "tokens", "salt", "credential", "credentials", "dsn",
})
COMPOUND_SUFFIXES: tuple[str, ...] = (
    "password", "passwd", "secret", "passphrase", "apikey", "privatekey",
    "secretkey", "accesskey",
)
KEY_PREFIXES: frozenset[str] = frozenset({
    "api", "app", "private", "secret", "access", "signing", "encryption", "hmac",
    "master", "client", "license", "jwt", "auth", "webhook",
})
KEY_LOOKALIKE_PREFIXES: frozenset[str] = frozenset({
    "public", "primary", "foreign", "cache", "route", "sort", "partition", "lock",
    "idempotency", "storage", "translation", "lookup", "index", "unique", "map",
    "config", "session", "redis", "queue", "header", "hash", "group", "dedup",
    "dedupe", "item", "entity", "object", "array", "form", "field", "column",
})
# Exact full keys (lowercased) that end in a secret word but are not one.
KEY_LOOKALIKES: frozenset[str] = frozenset({"pwd"})

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SPLIT_RE = re.compile(r"[_.\-\s]+")
_UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")


def key_words(name: str) -> list[str]:
    return [w.lower() for w in _SPLIT_RE.split(_CAMEL_RE.sub("_", name.strip())) if w]


def is_secret_key(name: str) -> bool:
    if not isinstance(name, str) or not name.strip():
        return False
    stripped = name.strip().strip("'\"")
    if stripped.lower() in KEY_LOOKALIKES:
        return False
    words = key_words(stripped)
    if not words:
        return False
    last = words[-1]
    if last in SECRET_WORDS:
        return True
    if last == "key":
        if len(words) < 2:
            return False
        prev = words[-2]
        if prev in KEY_PREFIXES:
            return True
        return bool(_UPPER_SNAKE_RE.match(stripped)) and prev not in KEY_LOOKALIKE_PREFIXES
    if last == "auth":
        return len(words) >= 2
    return any(last.endswith(s) and last != s for s in COMPOUND_SUFFIXES)


PLACEHOLDER_WORDS: frozenset[str] = frozenset({
    "changeme", "change_me", "change-me", "!changeme!", "changethis", "changeit",
    "redacted", "placeholder", "example", "null", "none", "nil", "true", "false",
    "yes", "no", "on", "off", "empty", "todo", "dummy", "default", "~",
})
_FILLER_CHARS = frozenset("x*.-_#")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_REFERENCE_RES = (
    re.compile(r"^%env\([^)]*\)%$"),
    re.compile(r"%[A-Za-z_][\w.]*%"),
    re.compile(r"^\$\{?[A-Z_][A-Z0-9_]*\}?$"),
    re.compile(r"\$\{[A-Za-z_]\w*(?::?[-=?][^}]*)?\}"),
    re.compile(r"^\{\{.*\}\}$"),
    re.compile(r"^@(?:[a-z_][a-z0-9_.]*|[A-Z]\w*(?:\\\w+)+)$"),
    re.compile(r"^(?:get)?env\("),
)
_LOWER_PATH_RE = re.compile(r"^(?:\.{0,2}/|~/)?(?:[a-z0-9_.-]+/)+[a-z0-9_.-]+/?$")


def is_placeholder(value: str) -> bool:
    v = value.strip() if isinstance(value, str) else ""
    if not v:
        return True
    low = v.lower()
    if low in PLACEHOLDER_WORDS or low in SECRET_WORDS or "<redacted" in low:
        return True
    core = _NON_ALNUM_RE.sub("", low)
    if core in PLACEHOLDER_WORDS or core in SECRET_WORDS:
        return True
    if set(low) <= _FILLER_CHARS:
        return True
    if low.startswith(("your_", "your-", "<your")) or (v.startswith("<") and v.endswith(">")):
        return True
    if any(r.search(v) for r in _REFERENCE_RES):
        return True
    return bool(_LOWER_PATH_RE.match(v))


# `regex_match` names the detector that fired (recon candidates).
CREDENTIAL_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"sk_live_[A-Za-z0-9_-]{8,}"), "stripe_live_key"),
    (re.compile(r"sk_test_[A-Za-z0-9_-]{8,}"), "stripe_test_key"),
    (re.compile(r"rk_live_[A-Za-z0-9_-]{8,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[A-Za-z0-9_-]{20,}"), "google_api_key"),
    (re.compile(r"AKIA[A-Z0-9]{16}"), "aws_access_key"),
    (re.compile(r"\bxox[bpoa]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), "github_token"),
    (re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"), "private_key_pem"),
]

# Lazy body up to the matching END line; without one, the base64 run that
# follows (a worker often truncates the block).
PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----"
    r"(?:(?:\\[nr]|[A-Za-z0-9+/=\s:,.-])*?-----END (?P=label)-----"
    r"|(?:\\[nr]|[A-Za-z0-9+/=\r\n])*)"
)
