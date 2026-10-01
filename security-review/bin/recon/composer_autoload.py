"""Composer autoload map of a project (recipe-agnostic, read-only).

Answers "which file defines this class, and which composer package ships it"
from the metadata Composer already wrote, so recon can give vendor entry
points (controllers, authenticators, error controllers) a real `file` and a
`package` label instead of a guessed path.

Sources, in resolution order:
    1. `<vendor-dir>/composer/autoload_classmap.php` — parsed as text, never
       executed. An optimized dump (`dump-autoload -o`) lists nearly every class.
    2. Package `autoload.psr-4` from `<vendor-dir>/composer/installed.json`,
       longest prefix first; a candidate path that does not exist falls through
       to the next prefix / directory.
    3. Package `autoload.psr-0`.
    4. Root `composer.json` `autoload` / `autoload-dev` psr-4 (package None).

`installed.json` is read in both layouts: Composer 2 (`{"packages": [...]}`,
`install-path` relative to `<vendor-dir>/composer/`) and Composer 1 (a bare
list without `install-path`, root = `<vendor-dir>/<name>`). `install-path: null`
(metapackage) has no files and is skipped. Install roots are the only source of
`package`: classmap and psr-0 hits get it from the longest install root holding
the file; a vendor file under no root gets None. Composer 1 `target-dir` is not
supported.

`locate` returns a file only when it exists and, after resolving symlinks, lies
inside the project root; it never guesses. `load` never raises: unreadable or
oversized sources are skipped and the reason is kept in `unavailable_reasons`.
The module writes no warnings — the caller decides what to report.

stdlib only.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

COMPOSER_JSON_MAX_BYTES = 5 * 1024 * 1024
INSTALLED_JSON_MAX_BYTES = 20 * 1024 * 1024
CLASSMAP_MAX_BYTES = 64 * 1024 * 1024

_DEFAULT_VENDOR_DIR = "vendor"

# One `'<FQN>' => $vendorDir . '<path>',` row of autoload_classmap.php. Keys and
# paths are PHP single-quoted strings, so backslashes arrive doubled.
_CLASSMAP_ROW_RE = re.compile(
    r"'((?:[^'\\]|\\.)+)'\s*=>\s*\$(vendorDir|baseDir)\s*\.\s*'((?:[^'\\]|\\.)*)'"
)
_PHP_SQ_ESCAPE_RE = re.compile(r"\\([\\'])")

_FQN_RE = re.compile(
    r"^[A-Za-z_\x80-￿][A-Za-z0-9_\x80-￿]*"
    r"(?:\\[A-Za-z_\x80-￿][A-Za-z0-9_\x80-￿]*)*$"
)


@dataclass(frozen=True)
class ClassLocation:
    file: str                 # project_root-relative POSIX, exists, inside project_root
    package: Optional[str]    # composer name; None for the root package or a vendor file under no install root


@dataclass(frozen=True)
class _PrefixRule:
    prefix: str
    base: str                 # project-relative POSIX directory the prefix maps to
    package: Optional[str]


class ComposerAutoload:
    def __init__(
        self,
        project_root: Path,
        *,
        install_roots: dict[str, str],
        classmap: dict[str, str],
        psr4: list[_PrefixRule],
        psr0: list[_PrefixRule],
        root_psr4: list[_PrefixRule],
        available: bool,
        unavailable_reasons: tuple[str, ...],
    ) -> None:
        self._project_root = project_root
        self._install_roots = install_roots
        self._classmap = classmap
        self._psr4 = psr4
        self._psr0 = psr0
        self._root_psr4 = root_psr4
        self._available = available
        self._unavailable_reasons = unavailable_reasons

    @classmethod
    def load(cls, project_root: Path) -> "ComposerAutoload":
        reasons: list[str] = []

        root_composer = _read_json(
            project_root / "composer.json", COMPOSER_JSON_MAX_BYTES, "composer.json", reasons,
        )
        if not isinstance(root_composer, dict):
            root_composer = {}
        vendor_rel = _vendor_dir(root_composer)
        composer_dir_rel = _join(vendor_rel, "composer")

        installed_rel = _join(composer_dir_rel, "installed.json")
        installed = _read_json(
            project_root / installed_rel, INSTALLED_JSON_MAX_BYTES, installed_rel, reasons,
        )
        packages = _installed_packages(installed)
        if installed is not None and packages is None:
            reasons.append(f"{installed_rel}: unexpected structure")

        install_roots: dict[str, str] = {}
        psr4: list[_PrefixRule] = []
        psr0: list[_PrefixRule] = []
        for pkg in packages or []:
            name = pkg.get("name")
            if not isinstance(name, str) or not name:
                continue
            if "install-path" in pkg:
                install_path = pkg["install-path"]
                if not isinstance(install_path, str):
                    continue
                root = _join(composer_dir_rel, install_path)
            else:
                root = _join(vendor_rel, name)
            install_roots[root] = name
            autoload = pkg.get("autoload")
            if isinstance(autoload, dict):
                psr4.extend(_prefix_rules(autoload.get("psr-4"), root, name))
                psr0.extend(_prefix_rules(autoload.get("psr-0"), root, name))

        classmap_rel = _join(composer_dir_rel, "autoload_classmap.php")
        classmap_text = _read_text(
            project_root / classmap_rel, CLASSMAP_MAX_BYTES, classmap_rel, reasons,
        )
        classmap = _parse_classmap(classmap_text, vendor_rel) if classmap_text is not None else {}

        root_psr4: list[_PrefixRule] = []
        for section in ("autoload", "autoload-dev"):
            block = root_composer.get(section)
            if isinstance(block, dict):
                root_psr4.extend(_prefix_rules(block.get("psr-4"), ".", None))

        return cls(
            project_root,
            install_roots=install_roots,
            classmap=classmap,
            psr4=_longest_first(psr4),
            psr0=_longest_first(psr0),
            root_psr4=_longest_first(root_psr4),
            available=packages is not None or classmap_text is not None,
            unavailable_reasons=tuple(reasons),
        )

    @property
    def available(self) -> bool:
        return self._available

    @property
    def unavailable_reasons(self) -> tuple[str, ...]:
        """Why a source was skipped: `<path>: <reason>`; a merely absent file is `<path>: missing`."""
        return self._unavailable_reasons

    def locate(self, fqn: str) -> Optional[ClassLocation]:
        cls_name = _normalize_fqn(fqn)
        if cls_name is None:
            return None

        mapped = self._classmap.get(cls_name)
        if mapped is not None and self._contained_file(mapped):
            return ClassLocation(mapped, self.package_of(mapped))

        for rule in self._psr4:
            if not cls_name.startswith(rule.prefix):
                continue
            rel = _join(rule.base, cls_name[len(rule.prefix):].replace("\\", "/") + ".php")
            if self._contained_file(rel):
                return ClassLocation(rel, rule.package)

        for rule in self._psr0:
            if not cls_name.startswith(rule.prefix):
                continue
            rel = _join(rule.base, _psr0_relative(cls_name))
            if self._contained_file(rel):
                return ClassLocation(rel, self.package_of(rel))

        for rule in self._root_psr4:
            if not cls_name.startswith(rule.prefix):
                continue
            rel = _join(rule.base, cls_name[len(rule.prefix):].replace("\\", "/") + ".php")
            if self._contained_file(rel):
                return ClassLocation(rel, None)

        return None

    def package_of(self, file: str) -> Optional[str]:
        rel = posixpath.normpath(file.replace("\\", "/"))
        best: Optional[str] = None
        best_len = -1
        for root, name in self._install_roots.items():
            if (rel == root or rel.startswith(root + "/")) and len(root) > best_len:
                best, best_len = name, len(root)
        return best

    def _contained_file(self, rel: str) -> bool:
        if rel.startswith("/") or rel == ".." or rel.startswith("../"):
            return False
        try:
            candidate = (self._project_root / rel).resolve()
            candidate.relative_to(self._project_root.resolve())
            return candidate.is_file()
        except (OSError, ValueError, RuntimeError):
            return False


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------


def _join(*parts: str) -> str:
    return posixpath.normpath(posixpath.join(*parts))


def _normalize_fqn(fqn: object) -> Optional[str]:
    if not isinstance(fqn, str):
        return None
    name = fqn.strip().split("::", 1)[0].lstrip("\\")
    return name if _FQN_RE.match(name) else None


def _vendor_dir(root_composer: dict) -> str:
    config = root_composer.get("config")
    raw = config.get("vendor-dir") if isinstance(config, dict) else None
    if not isinstance(raw, str) or not raw.strip():
        return _DEFAULT_VENDOR_DIR
    # An absolute vendor-dir outside the project yields paths `_contained_file` rejects.
    return posixpath.normpath(raw.strip().replace("\\", "/"))


def _read_text(path: Path, max_bytes: int, label: str, reasons: list[str]) -> Optional[str]:
    try:
        if not path.is_file():
            reasons.append(f"{label}: missing")
            return None
        size = path.stat().st_size
        if size > max_bytes:
            reasons.append(f"{label}: exceeds {max_bytes} bytes ({size})")
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        reasons.append(f"{label}: unreadable ({type(e).__name__})")
        return None


def _read_json(path: Path, max_bytes: int, label: str, reasons: list[str]) -> object:
    text = _read_text(path, max_bytes, label, reasons)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError as e:
        reasons.append(f"{label}: invalid JSON ({e})")
        return None


def _installed_packages(installed: object) -> Optional[list[dict]]:
    if isinstance(installed, dict):
        installed = installed.get("packages")
    if not isinstance(installed, list):
        return None
    return [p for p in installed if isinstance(p, dict)]


def _prefix_rules(mapping: object, base_root: str, package: Optional[str]) -> list[_PrefixRule]:
    if not isinstance(mapping, dict):
        return []
    rules: list[_PrefixRule] = []
    for prefix, dirs in mapping.items():
        if not isinstance(prefix, str):
            continue
        if isinstance(dirs, str):
            dirs = [dirs]
        if not isinstance(dirs, list):
            continue
        for d in dirs:
            if isinstance(d, str):
                rules.append(_PrefixRule(prefix.lstrip("\\"), _join(base_root, d or "."), package))
    return rules


def _longest_first(rules: list[_PrefixRule]) -> list[_PrefixRule]:
    # Stable sort: equal-length prefixes keep installed.json / declaration order.
    return sorted(rules, key=lambda r: -len(r.prefix))


def _psr0_relative(cls_name: str) -> str:
    namespace, _, short = cls_name.rpartition("\\")
    head = namespace.replace("\\", "/") + "/" if namespace else ""
    return head + short.replace("_", "/") + ".php"


def _parse_classmap(text: str, vendor_rel: str) -> dict[str, str]:
    classmap: dict[str, str] = {}
    for m in _CLASSMAP_ROW_RE.finditer(text):
        fqn = _PHP_SQ_ESCAPE_RE.sub(r"\1", m.group(1))
        tail = _PHP_SQ_ESCAPE_RE.sub(r"\1", m.group(3)).lstrip("/")
        base = vendor_rel if m.group(2) == "vendorDir" else "."
        classmap.setdefault(fqn.lstrip("\\"), _join(base, tail))
    return classmap
