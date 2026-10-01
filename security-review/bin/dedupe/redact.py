"""Secret-value redaction for everything dedupe renders or exports.

Workers sometimes copy secret values (a tracked `.env`, a hardcoded key) into
wave files despite the prompt rule. REPORT.md, `REPORT/*.md` and
`findings.json` feed tracker tickets, so dedupe scrubs them deterministically:

  pass 1 (`Redactor.from_records`) harvests secret values from every parsed
          record of the run -- `KEY=value`, `KEY: value`, `'key' => 'value'`,
          `"key": "value"` pairs whose key names a secret, plus DSN userinfo
          passwords;
  pass 2 (`Redactor.redact`) rewrites the value part of every such pair it
          sees and replaces every occurrence of each harvested value with
          `<redacted>`, longest first -- including bare occurrences with no
          key next to them.

Records are never mutated: `sink_hash` is a property over the original
`sink_snippet`, so dedupe keys, the verdict journal and `--verdicts-in`
matching are unaffected. Wave files are not rewritten.

Nothing in this module may print, log or embed a harvested value in an
exception or repr.
"""

from __future__ import annotations

import re
from dataclasses import fields, is_dataclass
from typing import Iterable

REDACTED = "<redacted>"

# A key names a secret when one of its words (split on `_ - .` and camelCase,
# case-insensitive) is one of these, or two adjacent words form api+key /
# private+key. Whole words only: `AUTHOR`, `tokenizer`, `passport` don't match.
_SECRET_WORDS = frozenset({
    "secret", "secrets", "password", "passwords", "passwd", "pwd", "pass",
    "token", "tokens", "apikey", "apikeys", "privatekey", "credential",
    "credentials", "auth", "dsn",
})
_SECRET_BIGRAMS = frozenset({("api", "key"), ("api", "keys"), ("private", "key")})

_MIN_LEN = 6

_PLACEHOLDERS = frozenset({
    "changeme", "change_me", "change-me", "!changeme!", "changethis", "changeit",
    "redacted", "placeholder", "example", "secret", "password", "null", "none",
    "true", "false", "empty", "todo", "dummy",
})

_PAIR_RE = re.compile(
    r"""(?<![\w.\\-])(?P<kq>['"]?)(?P<key>[A-Za-z_][\w.-]*)(?P=kq)"""
    r"""(?P<sep>\s*=>\s*|\s*=\s*|\s*:\s*)"""
    r"""(?P<val>"[^"\n]*"|'[^'\n]*'|[^\s'"`&,;)\]}]+)""",
)
_DSN_RE = re.compile(
    r"""(?P<head>\b[A-Za-z][\w+.-]*://[^\s:/@'"`<>]*:)(?P<pw>[^\s@/'"`<>]+)(?=@)"""
)
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_LINE_LEAD_RE = re.compile(r"^\s*(?:[-*]\s+)?$")
_SERVICE_REF_RE = re.compile(r"^@[\w.\\-]+$")
_DOTTED_ID_RE = re.compile(r"^[a-z_][a-z0-9_]*(?:\.[a-z0-9_]+)+$")
_FQCN_RE = re.compile(r"^\\?[A-Z]\w*(?:\\+[A-Za-z_]\w*)+(?:::class)?$")
_VALIDATION_RULES_RE = re.compile(r"^[a-z_]+(?::[^|]*)?(?:\|[a-z_]+(?::[^|]*)?)+$")
_TRAILING_PUNCT = ".:"


def _key_is_secret(key: str) -> bool:
    words = [w.lower() for w in re.split(r"[_.\-]+", _CAMEL_RE.sub("_", key)) if w]
    if any(w in _SECRET_WORDS for w in words):
        return True
    return any(pair in _SECRET_BIGRAMS for pair in zip(words, words[1:]))


def _is_skipped(value: str) -> bool:
    """Placeholders, references and too-short values: never secrets to hide."""
    v = value.strip()
    if len(v) < _MIN_LEN:
        return True
    low = v.lower()
    if REDACTED in low or low in _PLACEHOLDERS:
        return True
    if set(low) <= {"x", "*", ".", "-", "_"}:
        return True
    if low.startswith(("your_", "your-")) or (low.startswith("<") and low.endswith(">")):
        return True
    if v.startswith(("$", "%", "env(", "getenv(", "/", "./", "../", "~/", "file://")):
        return True
    if "${" in v or "%env(" in v:
        return True
    if (_SERVICE_REF_RE.match(v) or _DOTTED_ID_RE.match(v) or _FQCN_RE.match(v)
            or _VALIDATION_RULES_RE.match(v)):
        return True
    # A call expression (`bin2hex(...)`, `Str::random(...)`) is code, not a value.
    if re.match(r"^[\w\\:>-]+\(", v):
        return True
    return False


def _globally_replaceable(value: str) -> bool:
    """A pair's value is replaced everywhere only when it can't be an ordinary
    word: replacing `session` or `postgres` across the report would destroy
    prose. Such values are still redacted inside the pair itself."""
    return len(value) >= 16 or not value.isalpha()


def _unquote(raw: str) -> tuple[str, bool]:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        return raw[1:-1], True
    return raw.rstrip(_TRAILING_PUNCT), False


def _iter_pair_values(text: str):
    """Yield `(start, end, value)` for each secret-key pair's value span."""
    pos = 0
    while True:
        m = _PAIR_RE.search(text, pos)
        if m is None:
            break
        # Resume right after the key, not after the value: a rejected pair's
        # value may itself hold a secret pair (`url: "x?token=..."`).
        pos = m.end("key")
        if not _key_is_secret(m.group("key")):
            continue
        raw = m.group("val")
        value, quoted = _unquote(raw)
        sep = m.group("sep")
        if "=>" in sep and not quoted:
            continue
        if ":" in sep and not quoted:
            # Unquoted `key: value` only as a YAML line (`key: v`, `- key: v`)
            # or a whole inline code span (`` `key: v` ``); elsewhere, or with
            # more words after it, it is prose (`Auth: requires login`).
            line_start = text.rfind("\n", 0, m.start()) + 1
            line_end = text.find("\n", m.end())
            rest = text[m.end(): len(text) if line_end < 0 else line_end].strip()
            if text[m.start() - 1: m.start()] == "`":
                if not rest.startswith("`"):
                    continue
            elif not _LINE_LEAD_RE.match(text[line_start:m.start()]) or (rest and not rest.startswith("#")):
                continue
        if "=" in sep and "=>" not in sep and sep != "=" and not quoted:
            continue  # `$token = generate()`: code, not an assignment of a literal
        if _is_skipped(value):
            continue
        start = m.start("val") + (1 if quoted else 0)
        pos = m.end()
        yield start, start + len(value), value
    for m in _DSN_RE.finditer(text):
        pw = m.group("pw")
        if _is_skipped(pw):
            continue
        yield m.start("pw"), m.end("pw"), pw


def _record_texts(record) -> Iterable[str]:
    if not is_dataclass(record):
        return
    for f in fields(record):
        value = getattr(record, f.name)
        if isinstance(value, str):
            yield value
        elif isinstance(value, list):
            yield from (v for v in value if isinstance(v, str))


class Redactor:
    """Holds the run's harvested secret values; `repr` shows only counts."""

    def __init__(self, global_values: Iterable[str] = (), found: int = 0) -> None:
        self._values = sorted(set(global_values), key=lambda v: (-len(v), v))
        self._found = found

    @classmethod
    def from_records(cls, records: Iterable) -> "Redactor":
        """Pass 1 over every str / list-of-str field of every record
        (`Finding`, `NeedsValidation`, `HardeningNote`)."""
        found: set[str] = set()
        for record in records:
            for text in _record_texts(record):
                for _, _, value in _iter_pair_values(text):
                    found.add(value)
        return cls((v for v in found if _globally_replaceable(v)), found=len(found))

    @property
    def count(self) -> int:
        """Distinct secret values found in worker output."""
        return self._found

    def __repr__(self) -> str:
        return f"Redactor(values={self._found})"

    def redact(self, text: str) -> str:
        if not text:
            return text
        spans = sorted({(s, e) for s, e, _ in _iter_pair_values(text)}, key=lambda se: (se[0], -se[1]))
        if spans:
            out, pos = [], 0
            for s, e in spans:
                if s < pos:
                    continue
                out.append(text[pos:s])
                out.append(REDACTED)
                pos = e
            out.append(text[pos:])
            text = "".join(out)
        for value in self._values:
            if value in text:
                text = text.replace(value, REDACTED)
        return text

    def redact_json(self, obj, exempt_keys: frozenset[str] = frozenset()):
        """Redact every string inside a json-shaped value; keys in
        `exempt_keys` (identity fields consumers join on) keep their value."""
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, list):
            return [self.redact_json(v, exempt_keys) for v in obj]
        if isinstance(obj, dict):
            return {
                k: (v if k in exempt_keys else self.redact_json(v, exempt_keys))
                for k, v in obj.items()
            }
        return obj
