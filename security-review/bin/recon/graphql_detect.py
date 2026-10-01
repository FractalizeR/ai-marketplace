"""PHP GraphQL detection layer (recipe-agnostic).

Surfaced by recipes (Symfony, Laravel) as `recon_bags.stack.<stack>.graphql_layer`
when a known PHP GraphQL library is present in `composer.json`, and as the
`recon_bags.stack.<stack>.graphql_resolvers` list (`discover_resolvers` +
`resolvers_payload`) found by file content.

Supported libraries (composer package → `library_name` value):
    nuwave/lighthouse             → "lighthouse"      (Laravel, schema-first)
    rebing/graphql-laravel        → "rebing-laravel"  (Laravel, code-first)
    api-platform/core             → "api-platform"    (Symfony, GraphQL bundle, v3)
    api-platform/symfony          → "api-platform"    (Symfony, GraphQL bundle, v4)
    overblog/graphql-bundle       → "overblog"        (Symfony, no conventions)
    webonyx/graphql-php           → "webonyx"         (low-level, no conventions)

Resolution order: stack-specific frameworks first (lighthouse / rebing /
api-platform / overblog), webonyx as a final fallback when no framework wraps it.
This keeps the layer informative — a Lighthouse project also has webonyx
transitively, but the lighthouse signal is more actionable for security review.

`detect_graphql` returned shape (dict, scalar-section payload):
    {
        "library_name": str,             # one of the values above
        "schema_files": list[str],       # POSIX project-relative paths
        "resolvers_dir": list[str],      # POSIX project-relative directory paths
    }

`schema_files` and `resolvers_dir` are populated by convention; an empty list
means the library does not enforce a path convention or the convention dirs
do not exist in this project. Worker is expected to do manual review for
empty-list cases.

stdlib only.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from recon.recipes._shared import EXCLUDE_PATHS, has_hidden_dir_segment, is_excluded
from recon.sandbox import DEFAULT_MAX_FILE_SIZE
from recon.types import SectionPayload

# Library name → composer package name. Order = detection priority.
# Both `api-platform/core` (v3) and `api-platform/symfony` (v4) map to the
# same library_name — the GraphQL bundle behaviour is identical from the
# recon perspective.
_LIBRARY_PACKAGES: tuple[tuple[str, str], ...] = (
    ("lighthouse", "nuwave/lighthouse"),
    ("rebing-laravel", "rebing/graphql-laravel"),
    ("api-platform", "api-platform/core"),
    ("api-platform", "api-platform/symfony"),
    ("overblog", "overblog/graphql-bundle"),
    ("webonyx", "webonyx/graphql-php"),
)


# Convention file/dir candidates per library (project-relative POSIX).
# Recipes consume these and emit only the ones that actually exist on disk.
_CONVENTIONS: dict[str, dict[str, tuple[str, ...]]] = {
    "lighthouse": {
        "schema_files": (
            "graphql/schema.graphql",
            "graphql/main.graphql",
        ),
        "resolvers_dir": (
            "app/GraphQL/Queries",
            "app/GraphQL/Mutations",
            "app/GraphQL/Types",
            "app/GraphQL/Subscriptions",
            "app/GraphQL/Directives",
        ),
    },
    "rebing-laravel": {
        "schema_files": (),
        "resolvers_dir": (
            "app/GraphQL/Type",
            "app/GraphQL/Query",
            "app/GraphQL/Mutation",
            "app/GraphQL/Types",
            "app/GraphQL/Queries",
            "app/GraphQL/Mutations",
        ),
    },
    "api-platform": {
        "schema_files": (),
        "resolvers_dir": (
            "src/GraphQl/Resolver",
            "src/GraphQl/Type",
            "src/Resolver",
        ),
    },
    "overblog": {
        # Types and resolvers live wherever the bundle mapping points; the
        # content rules below find resolvers by their interfaces/attributes.
        "schema_files": (),
        "resolvers_dir": (),
    },
    "webonyx": {
        # No conventional layout: low-level library used by frameworks above
        # and ad-hoc projects. Worker must manually identify schema files.
        "schema_files": (),
        "resolvers_dir": (),
    },
}


_COMPOSER_MAX_BYTES = 5 * 1024 * 1024  # 5 MB — well above any sane composer.json


def detect_graphql(project_root: Path) -> Optional[dict]:
    """Detect a PHP GraphQL library; return scalar-section payload or None.

    Returned dict can be passed straight into a SectionPayload.data field
    (with status="ok" and source_files=["composer.json"] in the recipe).
    """
    composer = project_root / "composer.json"
    if not composer.is_file():
        return None
    try:
        if composer.stat().st_size > _COMPOSER_MAX_BYTES:
            return None
        data = json.loads(composer.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(data, dict):
        return None

    deps: set[str] = set()
    for section in ("require", "require-dev"):
        block = data.get(section)
        if isinstance(block, dict):
            deps.update(block.keys())

    library_name: Optional[str] = None
    for name, package in _LIBRARY_PACKAGES:
        if package in deps:
            library_name = name
            break
    if library_name is None:
        return None

    convs = _CONVENTIONS[library_name]

    schema_files: list[str] = []
    for rel in convs["schema_files"]:
        if (project_root / rel).is_file():
            schema_files.append(rel)

    resolvers_dir: list[str] = []
    for rel in convs["resolvers_dir"]:
        if (project_root / rel).is_dir():
            resolvers_dir.append(rel)

    return {
        "library_name": library_name,
        "schema_files": schema_files,
        "resolvers_dir": resolvers_dir,
    }


# ---------------------------------------------------------------------------
# Resolver discovery by file content (`graphql_resolvers` bag).
# ---------------------------------------------------------------------------

GRAPHQL_RESOLVERS_CAP = 2000

# `GraphQL\Type\Definition\ResolveInfo`, also inside a group use
# (`use GraphQL\Type\Definition\{ObjectType, ResolveInfo};`).
_RESOLVE_INFO_REF = (
    r"GraphQL\\(?:\{[^}]*)?Type\\(?:\{[^}]*)?Definition\\(?:\{[^}]*)?ResolveInfo"
)

# `use GraphQL\Type\Definition as Gql;` (also `GraphQL\Type`, `GraphQL`): a
# namespace alias that reaches `ResolveInfo` as `Gql\ResolveInfo`.
_NS_ALIAS_REF = r"\buse\s+\\?GraphQL(?:\\Type(?:\\Definition)?)?\s+as\s+[A-Za-z_]\w*\s*;"

# Any reference to a resolver-facing GraphQL symbol. Recipes reuse it as the
# sanity probe's `content_filter`, so it must stay a plain `re` pattern string.
GRAPHQL_SYMBOL_RE: str = (
    _RESOLVE_INFO_REF
    + "|" + _NS_ALIAS_REF
    + r"|Overblog\\GraphQLBundle"
    + r"|ApiPlatform\\GraphQl\\Resolver"
)

_SYMBOL_RX = re.compile(GRAPHQL_SYMBOL_RE)

_RESOLVE_INFO_FQN_RX = re.compile(_RESOLVE_INFO_REF + r"\b")
_RESOLVE_INFO_ALIAS_RX = re.compile(
    r"\buse\s+\\?GraphQL\\Type\\Definition\\ResolveInfo\s+as\s+([A-Za-z_]\w*)\s*;"
)
_NS_ALIAS_RX = re.compile(
    r"\buse\s+\\?GraphQL((?:\\Type(?:\\Definition)?)?)\s+as\s+([A-Za-z_]\w*)\s*;"
)
_NS_TAIL = {"": r"\Type\Definition", r"\Type": r"\Definition", r"\Type\Definition": ""}
_RESOLVE_KEY_RX = re.compile(r"""['"]resolve(?:Field)?['"]\s*=>""")
# A typed parameter inside a `function`/`fn` parameter list (one level of
# nested parentheses for defaults such as `array $x = array()`).
_PARAM_LIST_RX = re.compile(r"\b(?:function|fn)\b[^(;{]*\(((?:[^()]|\([^()]*\))*)\)")

_API_PLATFORM_NS_RX = re.compile(r"ApiPlatform\\GraphQl\\Resolver\\")
_API_PLATFORM_IMPLEMENTS_RX = re.compile(
    r"\bimplements\b[^{;]*\b(?:QueryItemResolverInterface|QueryCollectionResolverInterface"
    r"|MutationResolverInterface)\b"
)

_OVERBLOG_INTERFACE_RX = re.compile(
    r"Overblog\\GraphQLBundle\\Definition\\Resolver\\"
    r"(?:QueryInterface|MutationInterface|ResolverInterface)\b"
)
_OVERBLOG_ANNOTATION_NS_RX = re.compile(r"Overblog\\GraphQLBundle\\Annotation\b")
# `#[GQL\Query]`, `#[\Overblog\...\Annotation\Provider]`, `@GQL\Mutation(...)`;
# only the attribute/annotation name position counts, so `#[GQL\Type(name: "Query")]`
# does not match.
_OVERBLOG_MARKER_RX = re.compile(
    r"(?:#\[\s*|@)\\?(?:[A-Za-z_]\w*\\)*(?:Query|Mutation|Provider)\b(?!\s*::)"
)


@dataclass(frozen=True)
class ResolverScan:
    items: list[dict]         # [{"file": str, "rule": str}], sorted by file, ≤ GRAPHQL_RESOLVERS_CAP
    symbol_files: list[str]   # every scanned file matching GRAPHQL_SYMBOL_RE, sorted
    capped: bool


def _typed_param_rx(names: tuple[str, ...]) -> re.Pattern[str]:
    return re.compile(
        r"(?<![\w$])(?:" + "|".join(re.escape(n) for n in names) + r")\s+&?\s*(?:\.\.\.)?\s*\$\w+"
    )


_RESOLVE_INFO_PARAM_RX = _typed_param_rx(("ResolveInfo",))


def _namespace_alias_refs(text: str) -> tuple[str, ...]:
    """Alias-qualified `ResolveInfo` names, e.g. `Gql\\ResolveInfo`."""
    return tuple(
        alias + _NS_TAIL[ns] + "\\ResolveInfo" for ns, alias in _NS_ALIAS_RX.findall(text)
    )


def _has_webonyx_signature(text: str) -> bool:
    ns_refs = _namespace_alias_refs(text)
    if not _RESOLVE_INFO_FQN_RX.search(text) and not any(
        re.search(r"(?<![\w\\])" + re.escape(r) + r"\b", text) for r in ns_refs
    ):
        return False
    if _RESOLVE_KEY_RX.search(text):
        return True
    aliases = (*_RESOLVE_INFO_ALIAS_RX.findall(text), *ns_refs)
    typed = _typed_param_rx(("ResolveInfo", *aliases)) if aliases else _RESOLVE_INFO_PARAM_RX
    return any(typed.search(params) for params in _PARAM_LIST_RX.findall(text))


def _match_rule(text: str, rel: str, convention_dirs: tuple[str, ...]) -> Optional[str]:
    if _has_webonyx_signature(text):
        return "webonyx_signature"
    if _API_PLATFORM_NS_RX.search(text) and _API_PLATFORM_IMPLEMENTS_RX.search(text):
        return "api_platform_resolver"
    if _OVERBLOG_INTERFACE_RX.search(text) or (
        _OVERBLOG_ANNOTATION_NS_RX.search(text) and _OVERBLOG_MARKER_RX.search(text)
    ):
        return "overblog_resolver"
    if any(rel.startswith(d.rstrip("/") + "/") for d in convention_dirs):
        return "convention_dir"
    return None


def _walk_php_files(
    project_root: Path, source_roots: tuple[str, ...], exclude: tuple[str, ...],
) -> list[tuple[str, Path]]:
    project_resolved = project_root.resolve()
    seen: dict[str, Path] = {}
    for root_name in source_roots:
        root = project_root / root_name
        if not root.is_dir():
            continue
        for f in root.rglob("*.php"):
            if not f.is_file():
                continue
            try:
                resolved = f.resolve()
                rel = resolved.relative_to(project_resolved).as_posix()
            except (OSError, ValueError, RuntimeError):
                continue
            # The hidden-dir rule judges the walked path: `src -> .build/src` is still source.
            if is_excluded(rel, exclude) or has_hidden_dir_segment(
                f.relative_to(project_root).as_posix()
            ):
                continue
            seen.setdefault(rel, resolved)
    return sorted(seen.items())


def discover_resolvers(
    project_root: Path,
    source_roots: tuple[str, ...],
    *,
    exclude: tuple[str, ...],
    library: Optional[str],
) -> ResolverScan:
    """Find GraphQL resolver files under `source_roots` by content.

    Rules, first match wins (`rule` of the item): `webonyx_signature` (references
    `GraphQL\\Type\\Definition\\ResolveInfo` and declares a parameter of that type
    or a `'resolve'`/`'resolveField' =>` key), `api_platform_resolver`,
    `overblog_resolver`, `convention_dir` (any file under an existing
    `resolvers_dir` convention of `library`, e.g. Lighthouse resolvers without
    ResolveInfo). The scan does not depend on `library` otherwise, so a
    transitive webonyx is found too.

    `exclude` is the caller's extra exclusions (user `--exclude`), applied on
    top of the shared `EXCLUDE_PATHS` baseline; hidden directories are always
    skipped and files above the extractor's size cap are not read. Items stop at
    `GRAPHQL_RESOLVERS_CAP`; `symbol_files` always covers the whole scan.
    """
    extra = tuple(e.strip().strip("/") for e in exclude if isinstance(e, str) and e.strip().strip("/"))
    convention_dirs = _CONVENTIONS.get(library or "", {}).get("resolvers_dir", ())
    cap = GRAPHQL_RESOLVERS_CAP
    items: list[dict] = []
    symbol_files: list[str] = []
    capped = False
    for rel, path in _walk_php_files(project_root, source_roots, (*EXCLUDE_PATHS, *extra)):
        try:
            if path.stat().st_size > DEFAULT_MAX_FILE_SIZE:
                continue
            text = path.read_bytes().decode("utf-8", errors="ignore")
        except OSError:
            continue
        if _SYMBOL_RX.search(text):
            symbol_files.append(rel)
        rule = _match_rule(text, rel, convention_dirs)
        if rule is None:
            continue
        if len(items) >= cap:
            capped = True
            continue
        items.append({"file": rel, "rule": rule})
    return ResolverScan(items=items, symbol_files=symbol_files, capped=capped)


def resolvers_payload(scan: ResolverScan, library: Optional[str]) -> SectionPayload:
    """`graphql_resolvers` list section: `ok` with items; `partial` when capped,
    when GraphQL symbols are referenced but no file matched a resolver rule, or
    when a library is present without resolvers; `none` otherwise."""
    items = [dict(i) for i in scan.items]
    if scan.capped:
        return SectionPayload(
            status="partial", items=items,
            reason=f"capped at {GRAPHQL_RESOLVERS_CAP} resolver files",
        )
    if items:
        return SectionPayload(status="ok", items=items)
    if scan.symbol_files:
        return SectionPayload(
            status="partial", items=[],
            reason=(
                f"{len(scan.symbol_files)} file(s) reference GraphQL resolver symbols "
                "but none matched a resolver rule"
            ),
        )
    if library:
        return SectionPayload(
            status="partial", items=[],
            reason=f"GraphQL library '{library}' detected but no resolver files found",
        )
    return SectionPayload(
        status="none", items=[], reason="no GraphQL library or resolver symbols found",
    )
