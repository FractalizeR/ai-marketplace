"""Secret values harvested from the audited project, and their exact redaction.

Known values, not guessed ones: `known_secret_values` reads them from the
project (every top-level `.env*` file through a dotenv parser, and the lines
recon flagged as hardcoded-secret candidates) and `KnownSecrets.redact`
replaces exact occurrences. Free text is never parsed for `key=value` pairs;
on text only the high-precision `secret_vocab.CREDENTIAL_PATTERNS` and
private-key blocks are matched. Text holding no harvested value and no
credential pattern comes back unchanged.

Replacement rules per harvested form (each value also yields its URL-encoded,
URL-decoded, JSON-escaped and quote-escaped forms):

  - 8+ characters: replaced anywhere;
  - 4-7 characters: replaced only between non-word characters;
  - shorter, only letters / only digits and shorter than 12, or two to three
    lowercase words joined by `_`/`-` (`task_manager`): replaced only right
    after the key it was harvested under (`<KEY>=<value>`,
    `'<key>' => '<value>'`) or inside URL userinfo, never on its own
    (`postgres`, `12345`, `reset_password` are ordinary words, numbers and
    identifiers in a report).

A URL value yields only its userinfo password, and its username when the
password is empty or the username is itself a credential (vendor prefix, or
16+ characters mixing letters and digits), plus query parameters with a
secret name; host, port and database name stay. Values live only in memory: no
exception, warning, repr or log line carries one.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import parse_qsl, quote, unquote

import validate_context
from secret_vocab import (
    CREDENTIAL_PATTERNS,
    PEM_PRIVATE_KEY_RE,
    is_placeholder,
    is_secret_key,
)

REDACTED = "<redacted>"

_MAX_FILE_BYTES = 1_000_000
_GLOBAL_MIN = 8
_BOUNDED_MIN = 4
_PLAIN_WORD_MAX = 12
_KEY_LIKE_MIN = 16
_LINE_PIECE_MIN = 16
_WORD = r"A-Za-z0-9_"

_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
# Two or three lowercase words joined by `_`/`-` read as identifiers
# (`task_manager`, `reset_password`): replacing one everywhere would rewrite
# paths and symbols. Four words and more is a passphrase.
_WORD_COMPOUND_RE = re.compile(r"^[a-z]+(?:[_-][a-z]+){1,2}$")
_WORD_COMPOUND_MAX = 24
_LINE_SPLIT_RE = re.compile(r"\r?\n|\\[nr]")
_PEM_MARKER_RE = re.compile(r"^-----(?:BEGIN|END) [A-Z0-9 ]+-----$")
_TEXT_PATTERNS = [p for p, label in CREDENTIAL_PATTERNS if label != "private_key_pem"]
_DOTENV_PAIR_RE = re.compile(r"(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.]*)[ \t]*=[ \t]*")
_PHP_ARRAY_KEY_RE = re.compile(r"""(['"])([A-Za-z_][\w.-]*)\1\s*=>\s*""")
_UNQUOTED_VALUE_EXTS = frozenset({".yaml", ".yml", ".neon", ".ini", ".env", ".conf", ".properties"})
_DOUBLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0"}


class KnownSecrets:
    """The run's harvested values; `repr` and `len` show counts only."""

    __slots__ = ("_global", "_bounded", "_pairs", "_userinfo", "_project_root", "_compiled")

    def __init__(self, project_root: Optional[Path] = None) -> None:
        self._global: set[str] = set()
        self._bounded: set[str] = set()
        self._pairs: set[tuple[str, str]] = set()
        self._userinfo: set[str] = set()
        self._project_root = project_root
        self._compiled = None

    def __repr__(self) -> str:
        return f"KnownSecrets(values={len(self)})"

    def __len__(self) -> int:
        return len(self._global) + len(self._bounded) + len(self._pairs) + len(self._userinfo)

    # -- harvesting ---------------------------------------------------------

    def add(self, value: str, *, key: Optional[str] = None) -> None:
        """One value as found in the project, under `key` when it has one."""
        if not isinstance(value, str):
            return
        value = value.strip()
        if _URL_RE.match(value):
            self._add_url(value)
            return
        if self._skipped(value, key):
            return
        self._add_plain(value, key)
        if value.startswith("base64:") and len(value) > len("base64:"):
            self._add_plain(value[len("base64:"):], key)
        if "\n" in value or "\\n" in value:
            for line in _LINE_SPLIT_RE.split(value):
                piece = line.strip()
                if len(piece) >= _LINE_PIECE_MIN and not _PEM_MARKER_RE.match(piece):
                    self._add_plain(piece, None)

    def _skipped(self, value: str, key: Optional[str]) -> bool:
        if is_placeholder(value):
            return True
        if key is not None and value.lower() == key.strip().strip("'\"").lower():
            return True
        if self._project_root is not None and "\n" not in value and len(value) < 256:
            try:
                return (self._project_root / value).exists()
            except (OSError, ValueError):
                return False
        return False

    def _add_url(self, url: str) -> None:
        rest = url[url.index("://") + 3:]
        authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
        if "@" in authority:
            userinfo = authority.rsplit("@", 1)[0]
            user, _, password = userinfo.partition(":")
            for part, wanted in ((password, True), (user, not password or _looks_like_credential(user))):
                if not wanted or not part:
                    continue
                for base in {part, unquote(part)}:
                    if is_placeholder(base):
                        continue
                    for form in _forms(base):
                        self._add_forms(form, None, userinfo=True)
        query = rest.split("?", 1)[1] if "?" in rest else ""
        for name, val in parse_qsl(query.split("#", 1)[0], keep_blank_values=False):
            if is_secret_key(name) and not is_placeholder(val):
                self._add_plain(val, name)

    def _add_plain(self, value: str, key: Optional[str]) -> None:
        for form in _forms(value):
            self._add_forms(form, key, userinfo=False)

    def _add_forms(self, form: str, key: Optional[str], *, userinfo: bool) -> None:
        if not form or is_placeholder(form):
            return
        self._compiled = None
        plain_word = (
            ((form.isalpha() or form.isdigit()) and len(form) < _PLAIN_WORD_MAX)
            or (_WORD_COMPOUND_RE.match(form) is not None and len(form) < _WORD_COMPOUND_MAX)
        )
        if len(form) < _BOUNDED_MIN or plain_word:
            if userinfo:
                self._userinfo.add(form)
            elif key:
                self._pairs.add((key.strip().strip("'\""), form))
            return
        (self._global if len(form) >= _GLOBAL_MIN else self._bounded).add(form)

    # -- redaction ----------------------------------------------------------

    def _patterns(self):
        if self._compiled is None:
            def longest_first(values):
                return [re.escape(v) for v in sorted(values, key=lambda v: (-len(v), v))]

            parts = longest_first(self._global)
            if self._bounded:
                parts.append(rf"(?<![{_WORD}])(?:{'|'.join(longest_first(self._bounded))})(?![{_WORD}])")
            known = re.compile("|".join(parts)) if parts else None
            # One group per pair: the matched group is the value to replace.
            pair_alts = [
                rf"(?i:{re.escape(k)})['\"]?\s*(?:=>|=|:)\s*['\"]?({re.escape(v)})"
                for k, v in sorted(self._pairs, key=lambda kv: (-len(kv[1]), kv))
            ]
            pairs = (re.compile(rf"(?<![{_WORD}])(?:{'|'.join(pair_alts)})(?![{_WORD}])")
                     if pair_alts else None)
            userinfo = (re.compile(rf"(?P<head>://(?:[^\s/@:]*:)?)"
                                   rf"(?:{'|'.join(longest_first(self._userinfo))})(?=[:@])")
                        if self._userinfo else None)
            self._compiled = (known, pairs, userinfo)
        return self._compiled

    def redact(self, text: str) -> tuple[str, int]:
        """`text` with every known value and credential pattern replaced by
        `<redacted>`, and the number of replacements."""
        if not text or not isinstance(text, str):
            return text, 0
        known, pairs, userinfo = self._patterns()
        total = 0
        if known is not None:
            text, n = known.subn(REDACTED, text)
            total += n
        if pairs is not None:
            def keep_key(m: re.Match) -> str:
                g = m.lastindex
                return m.string[m.start():m.start(g)] + REDACTED + m.string[m.end(g):m.end()]
            text, n = pairs.subn(keep_key, text)
            total += n
        if userinfo is not None:
            text, n = userinfo.subn(lambda m: m.group("head") + REDACTED, text)
            total += n
        text, n = PEM_PRIVATE_KEY_RE.subn(REDACTED, text)
        total += n
        for pat in _TEXT_PATTERNS:
            text, n = pat.subn(REDACTED, text)
            total += n
        return text, total

    def redact_list(self, values: list[str]) -> tuple[list[str], int]:
        out, total = [], 0
        for v in values:
            r, n = self.redact(v)
            out.append(r)
            total += n
        return out, total


def _looks_like_credential(user: str) -> bool:
    """A URL username that is the credential itself (`key-…` API keys,
    tokens): a vendor prefix, or 16+ characters mixing letters and digits."""
    u = unquote(user)
    if any(p.search(u) for p, _ in CREDENTIAL_PATTERNS):
        return True
    return (len(u) >= _KEY_LIKE_MIN and any(c.isalpha() for c in u)
            and any(c.isdigit() for c in u) and "@" not in u)


def _forms(value: str) -> set[str]:
    """`value` as a report may spell it: verbatim, URL-encoded or -decoded,
    JSON-escaped (also YAML double-quoted output), quote-escaped."""
    forms = {value, quote(value, safe=""), unquote(value)}
    forms.add(json.dumps(value, ensure_ascii=False)[1:-1])
    forms.add(value.replace("\\", "\\\\").replace("'", "\\'"))
    forms.add(value.replace("\\", "\\\\").replace('"', '\\"'))
    forms.add(value.replace("'", "''"))
    forms.add(value.replace("/", "\\/"))
    return forms


# ---------------------------------------------------------------------------
# Readers. Every one swallows its own errors without echoing file content.
# ---------------------------------------------------------------------------


def _read_project_file(project_root: Path, rel_or_path) -> Optional[str]:
    root = project_root.resolve()
    try:
        path = (project_root / rel_or_path).resolve()
        path.relative_to(root)
        if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
            return None
        return path.read_bytes().decode("utf-8", "replace")
    except (OSError, ValueError, RuntimeError):
        return None


def parse_dotenv(text: str) -> list[tuple[str, str, str]]:
    """`(key, value, raw)` per assignment: `export`, single quotes (literal),
    double quotes (backslash escapes), multi-line quoted values, `#` comments.
    An unterminated quote yields the rest of its line and parsing goes on."""
    out: list[tuple[str, str, str]] = []
    i, n = 0, len(text)
    while i < n:
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        eol = text.find("\n", i)
        eol = n if eol < 0 else eol
        if text[i] == "#":
            i = eol
            continue
        m = _DOTENV_PAIR_RE.match(text, i)
        if m is None:
            i = eol
            continue
        key = m.group(1)
        i = m.end()
        if i < n and text[i] in "'\"":
            quote_char = text[i]
            j, buf = i + 1, []
            while j < n and text[j] != quote_char:
                if quote_char == '"' and text[j] == "\\" and j + 1 < n:
                    buf.append(_DOUBLE_ESCAPES.get(text[j + 1], text[j + 1]))
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                raw = text[i + 1:eol].rstrip("\r")
                out.append((key, raw, raw))
                i = eol
                continue
            out.append((key, "".join(buf), text[i + 1:j]))
            nl = text.find("\n", j)
            i = n if nl < 0 else nl
            continue
        raw = re.split(r"[ \t]+#", text[i:eol], maxsplit=1)[0].strip()
        out.append((key, raw, raw))
        i = eol
    return out


_PHP_DOUBLE_ESCAPE_RE = re.compile(
    r"\\(?:x([0-9A-Fa-f]{1,2})|u\{([0-9A-Fa-f]+)\}|([0-7]{1,3})|(.))", re.S)
_DATA_DOUBLE_ESCAPE_RE = re.compile(
    r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|(.))", re.S)
_NAMED_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "v": "\v", "f": "\f", "e": "\x1b",
                  "0": "\0", "b": "\b", "a": "\a"}
_PHP_NAMED_ESCAPES = frozenset("nrtvfe")


def _chr(code: str) -> str:
    try:
        return chr(int(code, 16))
    except (ValueError, OverflowError):
        return ""


def _unescape_double(raw: str, *, php: bool) -> str:
    """A double-quoted literal's value: PHP rules (`\\xHH`, `\\u{...}`, octal;
    an unknown escape keeps its backslash) or YAML/JSON rules (`\\uHHHH`)."""
    if php:
        def sub(m: re.Match) -> str:
            if m.group(1):
                return _chr(m.group(1))
            if m.group(2):
                return _chr(m.group(2))
            if m.group(3):
                return chr(int(m.group(3), 8) & 0xFF)
            c = m.group(4)
            if c in "\\$\"":
                return c
            return _NAMED_ESCAPES[c] if c in _PHP_NAMED_ESCAPES else "\\" + c
        return _PHP_DOUBLE_ESCAPE_RE.sub(sub, raw)

    def sub_data(m: re.Match) -> str:
        code = m.group(1) or m.group(2) or m.group(3)
        if code:
            return _chr(code)
        c = m.group(4)
        return _NAMED_ESCAPES.get(c, c)
    return _DATA_DOUBLE_ESCAPE_RE.sub(sub_data, raw)


def _quoted_literal(line: str, start: int, ext: str) -> Optional[tuple[str, str]]:
    """`(decoded, raw)` of the one-line literal starting at `line[start]`."""
    if start >= len(line):
        return None
    q = line[start]
    yaml = ext in (".yaml", ".yml")
    if q not in "'\"":
        if ext not in _UNQUOTED_VALUE_EXTS:
            return None
        raw = re.split(r"[ \t]+#", line[start:], maxsplit=1)[0].strip().rstrip(",;")
        return (raw, raw) if raw else None
    j = start + 1
    while j < len(line):
        c = line[j]
        if c == q:
            if yaml and q == "'" and line[j + 1:j + 2] == "'":
                j += 2
                continue
            break
        j += 2 if c == "\\" and not (yaml and q == "'") else 1
    else:
        return None
    raw = line[start + 1:j]
    if q == "'":
        decoded = raw.replace("''", "'") if yaml else re.sub(r"\\([\\'])", r"\1", raw)
    else:
        decoded = _unescape_double(raw, php=ext == ".php")
    return decoded, raw


def _literals_after_key(line: str, key: str, ext: str) -> list[tuple[str, str]]:
    pat = re.compile(rf"""(?<![\w$])(['"]?){re.escape(key)}\1\]?\s*(?:=>|=|:)\s*""")
    out = []
    for m in pat.finditer(line):
        lit = _quoted_literal(line, m.end(), ext)
        if lit is not None:
            out.append(lit)
    return out


def _harvest_dotenv(project_root: Path, known: KnownSecrets) -> None:
    try:
        entries = sorted(p for p in project_root.iterdir()
                         if p.name == ".env" or p.name.startswith(".env."))
    except OSError:
        return
    for path in entries:
        text = _read_project_file(project_root, path.name)
        if text is None:
            continue
        if path.suffix == ".php":
            # `composer dump-env` output: `return ['APP_SECRET' => '...'];`
            for line in text.splitlines():
                for m in _PHP_ARRAY_KEY_RE.finditer(line):
                    lit = _quoted_literal(line, m.end(), ".php")
                    if lit is not None:
                        _add_assignment(known, m.group(2), *lit)
            continue
        for key, value, raw in parse_dotenv(text):
            _add_assignment(known, key, value, raw)


def _add_assignment(known: KnownSecrets, key: str, value: str, raw: str) -> None:
    for v in {value, raw}:
        if is_secret_key(key):
            known.add(v, key=key)
        elif _URL_RE.match(v.strip()):
            known.add(v, key=None)
        else:
            for pat, _ in CREDENTIAL_PATTERNS:
                if pat.search(v):
                    known.add(v, key=key)
                    break


def _candidate_entries(context_md: Optional[Path]) -> list[dict]:
    if context_md is None:
        return []
    try:
        text = Path(context_md).read_text(encoding="utf-8", errors="replace")
        payload = validate_context._payload_at_path(text, "secrets")
    except Exception:  # noqa: BLE001 -- a parser message may quote the offending line
        return []
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return []
    out = []
    for name in ("candidates", "hardcoded_secrets"):
        entries = data.get(name)
        if isinstance(entries, list):
            out.extend(e for e in entries if isinstance(e, dict))
    return out


def _harvest_candidates(project_root: Path, entries: Iterable[dict], known: KnownSecrets) -> None:
    lines_by_file: dict[str, Optional[list[str]]] = {}
    for entry in entries:
        rel, lineno = entry.get("file"), entry.get("line")
        if not isinstance(rel, str) or not rel or not isinstance(lineno, int) or lineno < 1:
            continue
        if rel not in lines_by_file:
            text = _read_project_file(project_root, rel)
            lines_by_file[rel] = None if text is None else text.splitlines()
        lines = lines_by_file[rel]
        if lines is None or lineno > len(lines):
            continue
        line = lines[lineno - 1]
        for pat, label in CREDENTIAL_PATTERNS:
            if label == "private_key_pem":
                continue
            for m in pat.finditer(line):
                known.add(m.group(0))
        key = entry.get("key")
        if isinstance(key, str) and key and (is_secret_key(key) or entry.get("regex_match") == "key_value_pair"):
            for decoded, raw in _literals_after_key(line, key, Path(rel).suffix.lower()):
                known.add(decoded, key=key)
                known.add(raw, key=key)


def known_secret_values(
    project_root: Optional[Path],
    *,
    context_md: Optional[Path] = None,
    candidates: Optional[Iterable[dict]] = None,
) -> KnownSecrets:
    """Harvest the project's secret values. Without `project_root` the result
    is empty and redaction falls back to the credential patterns alone.

    `context_md` -- a CONTEXT.md whose `secrets` section lists candidates;
    `candidates` -- the same entries already in memory (recon, before write).
    """
    if project_root is None:
        return KnownSecrets()
    project_root = Path(project_root)
    known = KnownSecrets(project_root)
    if not project_root.is_dir():
        return known
    _harvest_dotenv(project_root, known)
    entries = list(candidates or ()) + _candidate_entries(context_md)
    _harvest_candidates(project_root, entries, known)
    return known
