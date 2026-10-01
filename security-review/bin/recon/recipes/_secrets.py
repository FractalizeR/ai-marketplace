"""Hardcoded-secret candidates and `.env` routing for the `secrets` section.

Shared by the Symfony and Laravel recipes. A candidate is `{file, line, key,
regex_match}` and nothing else: no snippet, no value, no fragment of either.
CONTEXT.md is read by every worker and kept on disk, so a credential must not
reach it in any form; the recon agent classifies a candidate by Reading the
line itself.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Callable, Iterable, Optional

from secret_vocab import CREDENTIAL_PATTERNS

CANDIDATES_CAP = 50

# PHP array form; the value honours backslash escapes, so `'a\'b'` is one literal.
KEY_VALUE_PATTERN: tuple[re.Pattern[str], str] = (
    re.compile(
        r"['\"](?P<key>api_?key|secret|password|token)['\"]\s*=>\s*"
        r"(?:'(?:\\.|[^'\\]){8,}'|\"(?:\\.|[^\"\\]){8,}\")"
    ),
    "key_value_pair",
)
PHP_PATTERNS = CREDENTIAL_PATTERNS + [KEY_VALUE_PATTERN]

_KEY_RE = re.compile(r"[A-Za-z_][\w]*(?:[.\-][\w]+)*")
_MAX_KEY_LEN = 64


def _prefix_units(prefix: str) -> tuple[list[tuple[str, str]], Optional[str]]:
    """Tokens of `prefix` outside string literals: ("id"|"str"|"sep"|"other", text),
    plus the content of a literal left open at the end (the one holding the
    match), else None. A URL authority outside quotes (`redis://user:pass@host`)
    is one "other" token, so its userinfo never reads as `key:`.
    """
    units: list[tuple[str, str]] = []
    i, n = 0, len(prefix)
    while i < n:
        c = prefix[i]
        if c in "'\"":
            j = i + 1
            while j < n and prefix[j] != c:
                j += 2 if prefix[j] == "\\" else 1
            if j >= n:
                return units, prefix[i + 1:]
            units.append(("str", prefix[i + 1:j]))
            i = j + 1
            continue
        if c.isspace():
            i += 1
            continue
        if prefix.startswith("://", i):
            i += 3
            while i < n and not prefix[i].isspace() and prefix[i] not in "'\",;)]}":
                i += 1
            units.append(("other", "://"))
            continue
        m = _KEY_RE.match(prefix, i)
        if m:
            units.append(("id", m.group()))
            i = m.end()
            continue
        if prefix.startswith("=>", i):
            units.append(("sep", "=>"))
            i += 2
            continue
        if c == "=":
            run = re.match(r"=+", prefix[i:]).group()
            prev = prefix[i - 1] if i else ""
            units.append(("sep" if len(run) == 1 and prev not in "!<>" else "other", run))
            i += len(run)
            continue
        if c == ":":
            nxt = prefix[i + 1] if i + 1 < n else ""
            if nxt == ":":
                units.append(("other", "::"))
                i += 2
                continue
            units.append(("sep" if (not nxt or nxt.isspace() or nxt in "'\"") else "other", ":"))
            i += 1
            continue
        units.append(("other", c))
        i += 1
    return units, None


def _valid_key(text: str) -> bool:
    return len(text) <= _MAX_KEY_LEN and bool(_KEY_RE.fullmatch(text))


# A quoted key can start only here (YAML/JSON key, PHP array key); after
# anything else (`? 'literal' :`) a quoted string is a value.
_QUOTED_KEY_AFTER = {("other", "{"), ("other", ","), ("other", "-"), ("other", "["), ("other", "(")}


def key_before(prefix: str) -> Optional[str]:
    """Name of the value that starts right after `prefix`, or None.

    Only `KEY <sep> <value>` counts, `<sep>` being `=>`, `=` or `:` and nothing
    but spaces and an opening quote between it and the value. KEY must itself
    stand in key position: not after another separator or a string literal,
    where it would be part of a value (`x: abc=sk_…`).
    """
    units, open_literal = _prefix_units(prefix)
    if open_literal is not None and open_literal.strip():
        return None
    if len(units) < 2 or units[-1][0] != "sep":
        return None
    kind, text = units[-2]
    if kind not in ("id", "str") or not _valid_key(text):
        return None
    before = units[-3] if len(units) >= 3 else None
    if kind == "str":
        if units[-1][1] == "=" or (before is not None and before not in _QUOTED_KEY_AFTER):
            return None
        return text
    if before is not None and before[0] in ("sep", "str"):
        return None
    return text


def line_candidate(
    line: str, patterns: list[tuple[re.Pattern[str], str]],
) -> Optional[tuple[Optional[str], str]]:
    """(key, regex_match) of the first detector that fires on `line`, else None."""
    for pat, label in patterns:
        m = pat.search(line)
        if m is None:
            continue
        key = m.group("key") if "key" in pat.groupindex else key_before(line[:m.start()])
        return key, label
    return None


def scan_candidates(
    files: Iterable[tuple[str, Path]],
    patterns: list[tuple[re.Pattern[str], str]],
    candidates: list[dict],
    read_text: Callable[[Path], Optional[str]],
    *,
    skip_line: Optional[Callable[[str], bool]] = None,
) -> bool:
    """Append one candidate per matching line; True once the cap is hit."""
    for rel, abs_path in files:
        if len(candidates) >= CANDIDATES_CAP:
            return True
        text = read_text(abs_path)
        if text is None:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(candidates) >= CANDIDATES_CAP:
                return True
            if skip_line is not None and skip_line(line):
                continue
            hit = line_candidate(line, patterns)
            if hit is not None:
                candidates.append({"file": rel, "line": lineno, "key": hit[0], "regex_match": hit[1]})
    return False


def capped_warning() -> str:
    return (
        f"secrets_candidates_capped: stopped at {CANDIDATES_CAP} hits "
        "(real audit needs full grep — bounded for LLM enrichment)"
    )


class _GitUnavailable(Exception):
    pass


def _inside_git_checkout(project_root: Path) -> bool:
    """A `.git` (directory, or file for a worktree/submodule) at the root or
    any ancestor: a monorepo subdirectory audit has none at its own root."""
    return any((d / ".git").exists() for d in (project_root, *project_root.parents))


def _git_env() -> dict[str, str]:
    """The caller's environment without `GIT_*`: an inherited `GIT_DIR` or
    `GIT_WORK_TREE` would answer for another repository's index."""
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _git_ls_dotenv(project_root: Path) -> list[bytes]:
    try:
        proc = subprocess.run(
            # fsmonitor would run a command from the audited repository's config.
            ["git", "-c", "core.fsmonitor=false", "ls-files", "-z", "--", ".env", ".env.*"],
            cwd=project_root, capture_output=True, timeout=5, env=_git_env(),
        )
    except FileNotFoundError as exc:
        raise _GitUnavailable("git not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise _GitUnavailable("git ls-files timed out") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise _GitUnavailable(type(exc).__name__) from exc
    if proc.returncode != 0:
        tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise _GitUnavailable((tail[-1] if tail else f"rc={proc.returncode}")[:200])
    return [p for p in proc.stdout.split(b"\0") if p and b"/" not in p]


def _decoded_names(raw: list[bytes], warnings: list[str]) -> set[str]:
    names = set()
    undecodable = 0
    for item in raw:
        try:
            names.add(item.decode("utf-8"))
        except UnicodeDecodeError:
            undecodable += 1
    if undecodable:
        warnings.append(f"dotenv_name_undecodable: {undecodable} tracked .env* name(s) skipped")
    return names


def _routable(project_root: Path, names: Iterable[str], warnings: list[str]) -> list[str]:
    out = []
    for name in names:
        path = project_root / name
        if path.is_symlink():
            warnings.append(f"dotenv_symlink_skipped: {name}")
            continue
        if path.is_file():
            out.append(name)
    return sorted(out)


def git_tracked_dotenv_files(
    project_root: Path, warnings: Optional[list[str]] = None,
) -> Optional[list[str]]:
    """Top-level `.env` / `.env.*` regular files git tracks under `project_root`,
    sorted; None when git cannot answer (no git, not a work tree)."""
    sink = warnings if warnings is not None else []
    try:
        raw = _git_ls_dotenv(project_root)
    except _GitUnavailable:
        return None
    return _routable(project_root, _decoded_names(raw, sink), sink)


def dotenv_source_files(
    project_root: Path,
    untracked_fallback: tuple[str, ...],
    warnings: Optional[list[str]] = None,
) -> list[str]:
    """`.env*` files to route: the git-tracked ones. Inside a git checkout
    where git fails (dubious ownership, no git binary, timeout) none, with a
    `dotenv_tracking_unknown` warning: a gitignored `.env` must not reach a
    worker. Only with no checkout at all, whichever of `untracked_fallback`
    exist. A symlinked `.env*` is never routed."""
    sink = warnings if warnings is not None else []
    try:
        raw = _git_ls_dotenv(project_root)
    except _GitUnavailable as exc:
        if _inside_git_checkout(project_root):
            sink.append(f"dotenv_tracking_unknown: {exc}; no .env* file routed")
            return []
        return _routable(project_root, untracked_fallback, sink)
    return _routable(project_root, _decoded_names(raw, sink), sink)


def enrichment_hint(count: int, source_files_note: str) -> str:
    return (
        f"Static recipe collected {count} candidate hardcoded-secret matches "
        f"(cap={CANDIDATES_CAP}). Each candidate carries only `file`, `line`, `key` and the "
        "detector name `regex_match` (`key` is null when the line does not name the value "
        "directly), no snippet and no value: Read the file at `line` to "
        "classify it, and never copy the value or a fragment of it; a line can hold more "
        "than one secret, each recorded by its own key. Classify each in "
        "`candidates`: is_real_secret yes/no, severity (info/medium/critical), sink_kind. "
        "Write the classified entries to `data.hardcoded_secrets` as {file, line, key, "
        "is_real_secret, severity, sink_kind, note} without `snippet` or the value, add "
        "the file of each real secret to `source_files`, and do not add an `items` key. "
        f"{source_files_note}"
    )
