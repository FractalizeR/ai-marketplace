"""Bundle the portable engine + authored runtime configs into the Codex dist tree.

Workers must read ``bin/`` + ``checklists/`` with no out-of-worktree hop, so the build
copies the engine once into ``<plugin>/core/`` (= ``${FR_SECURITY_CORE_ROOT}``) and drops
the authored runtime configs (``adapter.json`` / ``INSTALL.md``) beside it.

Deterministic and idempotent: a filtered, sorted walk copies byte-identical
content across runs (``shutil.copy2`` carries source mtimes, so a ``diff -r`` of
two builds is empty). Test fixtures (``tests/``) and bytecode caches
(``__pycache__``) are excluded at any depth — the former is dead weight at
runtime, the latter is non-deterministic.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import codex_manifest
from gates import (check_codex_dispatch_template, check_codex_fallback_invocation,
                   check_codex_worker_placeholders)

# Filtered out of the runtime engine at any depth.
_EXCLUDE_DIRS = frozenset({"tests", "__pycache__"})
# Individual junk files that would otherwise cause cross-machine non-determinism.
_EXCLUDE_NAMES = frozenset({".DS_Store"})
_EXCLUDE_SUFFIXES = frozenset({".pyc", ".pyo"})
# A dedicated sentinel written into every emitted bundle; a directory carrying it
# is a prior bundle (safe to replace under --out). It must be a name that CANNOT
# occur in the authored source tree.
BUNDLE_MARKER = ".fr-codex-bundle"
# Codex authored configs copied verbatim into the plugin dir; plugin.json and
# marketplace.json land at special paths (see copy_codex_static_configs / the
# marketplace placement), so they are NOT in this flat list.
CODEX_PLUGIN_CONFIGS = ("adapter.json", "INSTALL.md")

_ADAPTER_REQUIRED = frozenset({
    "entrypoint_kind", "fanout", "worker_invocation", "core_root",
    "interactive_gates",
    "checkpoint_binding", "permission_config", "manifest_template",
    "marketplace_target",
})


def _iter_bundled_files(src_root: Path):
    """Yield (abs_path, rel_path) for every runtime file under ``src_root``,
    sorted, excluding test fixtures / bytecode caches / junk files at any depth.

    Note: ``rglob`` + ``is_file()`` follows symlinks; the engine tree carries none
    today, so a symlinked file would be copied as a plain file (harmless), and a
    symlinked dir cycle would be surfaced by ``rglob`` rather than silently looped."""
    for path in sorted(src_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(src_root)
        if any(part in _EXCLUDE_DIRS for part in rel.parts):
            continue
        if path.name in _EXCLUDE_NAMES or path.suffix in _EXCLUDE_SUFFIXES:
            continue
        yield path, rel


# The checklists' methodology paragraph, reworded for the Codex worker's defensive
# framing; Claude keeps the original. Longest variant first: the shorter one is
# its substring.
_CODEX_CHECKLIST_REWRITES = (
    ("sink + a concrete exploit path", "sink, and the control that is missing or broken"),
    ("sink + concrete exploit path", "sink, and the control that is missing or broken"),
)


def rewrite_checklist_for_codex(text: str) -> str:
    for old, new in _CODEX_CHECKLIST_REWRITES:
        text = text.replace(old, new)
    return text


def codex_checklists(plugin_root: Path) -> dict[Path, str]:
    """``{rel path under checklists/: rewritten text}`` for every bundled ``.md``."""
    src = plugin_root / "checklists"
    return {rel: rewrite_checklist_for_codex(path.read_bytes().decode("utf-8"))
            for path, rel in _iter_bundled_files(src) if path.suffix == ".md"}


def bundle_core(out_root: Path, *, plugin_root: Path) -> list[Path]:
    """Copy ``bin/`` (minus tests/__pycache__) + ``checklists/`` into
    ``<out_root>/core/``, checklists rewritten by ``rewrite_checklist_for_codex``.
    Returns the sorted list of written destination paths."""
    core = out_root / "core"
    written: list[Path] = []
    for sub in ("bin", "checklists"):
        src = plugin_root / sub
        if not src.is_dir():
            raise FileNotFoundError(f"cannot bundle: missing {src}")
        for path, rel in _iter_bundled_files(src):
            dest = core / sub / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            if sub == "checklists" and path.suffix == ".md":
                text = rewrite_checklist_for_codex(path.read_bytes().decode("utf-8"))
                dest.write_bytes(text.encode("utf-8"))
                shutil.copystat(path, dest)
            else:
                shutil.copy2(path, dest)
            written.append(dest)
    return sorted(written)


def _load_json(path: Path):
    """Parse JSON at ``path``; return the value, or an error string on failure."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"{path.name} unreadable/invalid: {exc}"


# --- Codex bundle (3B-pkg) ---------------------------------------------------
def copy_codex_static_configs(plugin_out: Path, *, harness_root: Path) -> list[Path]:
    """Copy the authored Codex configs into the plugin dir: ``adapter.json`` +
    ``INSTALL.md`` beside the plugin, and ``plugin.json`` into ``.codex-plugin/``.
    Returns the sorted list of written paths."""
    plugin_out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name in CODEX_PLUGIN_CONFIGS:
        src = harness_root / name
        if not src.is_file():
            raise FileNotFoundError(f"missing authored config: {src}")
        dest = plugin_out / name
        shutil.copy2(src, dest)
        written.append(dest)
    manifest_src = harness_root / "plugin.json"
    if not manifest_src.is_file():
        raise FileNotFoundError(f"missing authored config: {manifest_src}")
    manifest_dest = plugin_out / ".codex-plugin" / "plugin.json"
    manifest_dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(manifest_src, manifest_dest)
    written.append(manifest_dest)
    return sorted(written)


BUILD_INFO_NAME = "build_info.json"


def write_build_info(plugin_out: Path, *, engine_manifest: Path, bundle_manifest: Path) -> Path:
    """Stamp ``core/build_info.json``: the run snapshot reads it to tell a Codex
    run from a Claude one and to record the engine version, which the bundle's
    own ``plugin.json`` (a separate semver) does not carry."""
    versions = []
    for manifest in (engine_manifest, bundle_manifest):
        data = _load_json(manifest)
        if not isinstance(data, dict) or not isinstance(data.get("version"), str):
            raise ValueError(f"cannot stamp build info: no version in {manifest}")
        versions.append(data["version"])
    dest = plugin_out / "core" / BUILD_INFO_NAME
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = {"harness": "codex", "plugin_version": versions[0], "bundle_version": versions[1]}
    dest.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return dest


def place_codex_marketplace(bundle_root: Path, *, harness_root: Path) -> Path:
    """Copy the authored ``marketplace.json`` to
    ``<bundle_root>/.agents/plugins/marketplace.json`` (the marketplace ROOT the
    operator registers with ``codex plugin marketplace add``)."""
    src = harness_root / "marketplace.json"
    if not src.is_file():
        raise FileNotFoundError(f"missing authored config: {src}")
    dest = bundle_root / ".agents" / "plugins" / "marketplace.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    return dest


# The plugin name doubles as a filesystem path component (plugins/<name>/), so it
# must be a safe token — the real validate_plugin.py only checks non-emptiness, so
# this is a build-side invariant on top of the faithful mirror (guards the
# `name: "../../evil"` path-traversal class before any disk write).
_FS_SAFE_NAME = re.compile(r"[A-Za-z0-9_-]+")


def safe_plugin_name(harness_root: Path) -> str | None:
    """The authored plugin name if it is a filesystem-safe token, else None
    (never raises — a malformed plugin.json is surfaced as a gate problem)."""
    pj = _load_json(harness_root / "plugin.json")
    if not isinstance(pj, dict):
        return None
    name = pj.get("name")
    if isinstance(name, str) and _FS_SAFE_NAME.fullmatch(name):
        return name
    return None


def validate_codex_configs(harness_root: Path) -> list[str]:
    """Return violations (empty = ok) for the authored Codex configs.

    Self-contained: derives the plugin name from plugin.json and validates the
    marketplace entry against it (gate-reconciled). Runs in BOTH ``--mode=check``
    (vets the in-git files) and before ``--mode=write`` (fail-closed). The
    plugin-manifest half is additionally pinned against the REAL ``validate_plugin.py``
    by a durable skip-if-unavailable test; the marketplace half has no runnable oracle
    (that validator never reads a marketplace file), so it is anchored by the mirror +
    a golden test."""
    problems: list[str] = []
    pj = _load_json(harness_root / "plugin.json")
    name: str | None = None
    if isinstance(pj, str):
        problems.append(pj)
    else:
        problems += codex_manifest.validate_plugin_manifest(pj)
        raw = pj.get("name") if isinstance(pj, dict) else None
        if isinstance(raw, str) and _FS_SAFE_NAME.fullmatch(raw):
            name = raw
        else:
            problems.append("plugin.json `name` must be a filesystem-safe "
                            "[A-Za-z0-9_-]+ token (it is the plugins/<name>/ dir)")
    mp = _load_json(harness_root / "marketplace.json")
    if isinstance(mp, str):
        problems.append(mp)
    elif name is not None:
        problems += codex_manifest.validate_marketplace(mp, plugin_name=name)
    else:
        problems.append("cannot validate marketplace: plugin.json name unresolved")
    problems += _validate_codex_adapter(harness_root / "adapter.json")
    return problems


def _validate_codex_adapter(path: Path) -> list[str]:
    """Codex variant of ``_validate_adapter``: the same required keys, but
    ``entrypoint_kind`` must be ``"skill"`` (not ``"command"``) and the
    ``worker_invocation`` is checked with ``check_codex_dispatch_template``."""
    data = _load_json(path)
    if isinstance(data, str):
        return [data]
    if not isinstance(data, dict):
        return [f"{path.name} is not a JSON object"]
    problems: list[str] = []
    missing = _ADAPTER_REQUIRED - data.keys()
    if missing:
        problems.append(f"{path.name} missing keys: {sorted(missing)}")
    if data.get("entrypoint_kind") != "skill":
        problems.append(f"{path.name} entrypoint_kind must be 'skill'")
    if data.get("fanout") != "external_process":
        problems.append(f"{path.name} fanout must be 'external_process'")
    problems += [f"{path.name} worker_invocation: {v}"
                 for v in check_codex_dispatch_template(str(data.get("worker_invocation", "")))]
    problems += [f"{path.name} {v}"
                 for v in check_codex_worker_placeholders(str(data.get("worker_invocation", "")))]
    fallback = data.get("fallback_invocation")
    if fallback is not None:
        if not isinstance(fallback, str) or not fallback.strip():
            problems.append(f"{path.name} fallback_invocation must be a non-empty string")
        else:
            problems += [f"{path.name} fallback_invocation: {v}"
                         for v in check_codex_fallback_invocation(fallback)]
    return problems
