"""Rendering of deduplicated findings into markdown reports.

Supports two output modes:
  - Single-file (legacy): all findings inline.
  - Split: index file + per-family detail files + manual_review.md.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from .models import (
    FLAG_ATTACHED_WITHOUT_HASH,
    FLAG_CROSS_SINK_MERGE,
    FLAG_HARDENING_WITH_PRECONDITION,
    FLAG_MERGED_DESPITE_HASH_MISMATCH,
    FLAG_PARSE_FAILED,
    SEVERITY_RANK,
    HardeningNote,
    MergedFinding,
    NeedsValidation,
    checklist_tail,
    hardening_precondition_keys,
    normalize_discovered_via,
)
from .reflow import reflow_markdown
from .run_attribution import RunContext, render_lines as render_slice_lines


# ---------------------------------------------------------------------------
# Plugin root resolution.
#
# `_default_plugin_root()` mirrors `plan_waves._default_plugin_root()`:
# parent of `bin/`. Used for normalizing absolute checklist paths in the
# `## Checklist coverage` block to plugin-root-relative form.
# ---------------------------------------------------------------------------


def _default_plugin_root() -> Path:
    # renderer.py lives in bin/dedupe/, so bin/ is parent.parent and plugin
    # root is parent.parent.parent.
    return Path(__file__).resolve().parent.parent.parent


# ---------------------------------------------------------------------------
# Field manipulation in raw body.
# ---------------------------------------------------------------------------


def _replace_field(body: str, field_name: str, new_value: str) -> str:
    """Replace `* **FieldName**: ...` with a new single-line value.

    Uses a callable replacement, never a template string: `new_value` can be
    worker-authored free text, and a template string treats its backslashes
    as escape/backreference syntax -- a literal `\\1` would be expanded, and
    an unrecognized escape (e.g. `\\C` from a Windows path) raises `re.error`.
    """
    pattern = re.compile(
        rf"^(\*\s+\*\*{re.escape(field_name)}\*\*\s*:).*$",
        re.MULTILINE,
    )
    return pattern.sub(lambda m: f"{m.group(1)} {new_value}", body, count=1)


def _append_field(body: str, field_name: str, value: str) -> str:
    """Append a new field line at the end of the metadata block."""
    return body.rstrip() + f"\n* **{field_name}**: {value}\n"


_DISCOVERED_VIA_LINE_RE = re.compile(
    r"^\*\s+\*\*Discovered via\*\*\s*:\s*(.*)$", re.MULTILINE
)


def _normalize_discovered_via_in_body(body: str) -> str:
    """Re-normalize a `Discovered via` line replayed verbatim from `raw_body`.

    Standalone `NeedsValidation`/`HardeningNote` entries normalize the line
    they replay rather than overwrite it with the parsed `discovered_via`
    (as `render_finding` does): a record built without a parse, as library
    callers do, carries the line in `raw_body` only.
    """
    m = _DISCOVERED_VIA_LINE_RE.search(body)
    if not m:
        return body
    normalized = normalize_discovered_via(m.group(1).strip())
    return _replace_field(body, "Discovered via", normalized)


# ---------------------------------------------------------------------------
# Title helpers.
# ---------------------------------------------------------------------------


def _title_category(mf: MergedFinding) -> str:
    """Compact category label for the finding title.

    Multi-merge can produce 4-6 long category strings; the title just needs
    a primary label + overflow count. Full list lives in the body.
    """
    cats = list(mf.categories) or ([mf.primary.category] if mf.primary.category else [])
    if not cats:
        return ""
    if len(cats) == 1:
        return cats[0]
    return f"{cats[0]} (+{len(cats) - 1} more)"


# ---------------------------------------------------------------------------
# Individual finding rendering.
# ---------------------------------------------------------------------------


def _resolution_note_text(resolution) -> str:
    """Shared wording for a cross-run rejection mark, WITHOUT the leading
    `> ` blockquote marker -- `_render_resolution_note` prefixes that marker
    for the blockquote form; `_attached_resolution_note` embeds this text
    as-is in a `* **field**: value` line instead. Duck-typed on
    `state.Resolution` (`.refute_file`/`.refute_line`/`.source`), the same
    pattern already used for `cost`, to avoid a renderer -> state
    import. `run_seq` is intentionally never read here -- it must not reach
    REPORT.md (see `dedupe.state` module docstring)."""
    refute_file = getattr(resolution, "refute_file", "")
    refute_line = getattr(resolution, "refute_line", 0)
    source = getattr(resolution, "source", "")
    text = "Previously rejected"
    if source:
        text += f" (source: `{source}`)"
    if refute_file:
        text += f"; evidence at `{refute_file}:{refute_line}`"
    return text


def _render_resolution_note(resolution) -> str:
    """Cross-run resolution mark (Stage 2 / P2.5) -- annotates, never
    suppresses: the finding still renders in full above this line."""
    return f"> {_resolution_note_text(resolution)}"


def render_finding(idx: int, mf: MergedFinding, *, resolutions: dict | None = None) -> str:
    """Render finding by replaying the primary's raw_body.

    `resolutions` (Stage 2 / P2.5) is an optional `sink_hash -> Resolution`
    map of REMEMBERED, still-valid rejections from prior runs (already
    filtered by `state.active_rejections` -- this function does not
    re-validate evidence). It never removes the finding from the report; it
    only appends a note."""
    f = mf.primary
    flag_suffix = f" {' '.join(mf.flags)}" if mf.flags else ""
    title = (
        f"# Vulnerability {idx}: [{_title_category(mf)}]: "
        f"`{f.sink_file}:{f.sink_line}`{flag_suffix}"
    )

    body = (f.raw_body or "").strip()
    body = _replace_field(body, "Severity", mf.severity)
    body = _replace_field(body, "Confidence", f"{mf.confidence}/10")
    if mf.categories:
        body = _replace_field(body, "Category", ", ".join(mf.categories))
    if "**Discovered via**" in body:
        # `raw_body` is the verbatim original text, so the replayed body
        # still carries the worker's un-normalized value unless we overwrite
        # the field with the already-normalized `f.discovered_via`.
        body = _replace_field(body, "Discovered via", f.discovered_via)
    if "**sink_hash**" not in body:
        body = _append_field(body, "sink_hash", f.sink_hash)
    else:
        body = _replace_field(body, "sink_hash", f.sink_hash)

    out = [title, "", body]

    if mf.alternative_sink_kinds:
        out.append("")
        out.append(
            f"**Alternative sink_kinds (from {FLAG_CROSS_SINK_MERGE}):** "
            f"{', '.join(mf.alternative_sink_kinds)}"
        )
    if mf.alternative_root_cause_families:
        out.append(
            f"**Alternative root_cause_families (from {FLAG_CROSS_SINK_MERGE}):** "
            f"{', '.join(mf.alternative_root_cause_families)}"
        )
    if mf.slice_ids:
        out.append("")
        out.append(f"**Discovered in slices:** {', '.join(mf.slice_ids)}")
    if mf.merged_from:
        sources = sorted({x.source_file for x in mf.merged_from if x.source_file})
        if sources:
            out.append(f"**Also detected in:** {', '.join(sources)}")
    if mf.related:
        out.append(f"**Related to:** {', '.join(mf.related)}")
    if resolutions:
        resolution = resolutions.get(f.sink_hash)
        if resolution is not None and getattr(resolution, "verdict", None) == "rejected":
            out.append("")
            out.append(_render_resolution_note(resolution))
    # Verdict-bucket annotations (Stage 2 / P2.3) -- records `attach_side_records`
    # bound to THIS finding. Rendered here (not as a separate
    # report row) so `render_finding`'s two callers -- family detail AND
    # `manual_review.md` -- both surface them for free; a finding that lands in
    # manual_review (didn't auto-promote) still carries its attached notes.
    if mf.needs_validation:
        out.append("")
        out.append("**Needs validation (attached):**")
        for nv in mf.needs_validation:
            out.append("")
            out.append(
                _render_attached_needs_validation(
                    nv, resolutions=resolutions, primary_hash=f.sink_hash
                )
            )
    if mf.hardening:
        out.append("")
        out.append("**Hardening notes (attached):**")
        for hn in mf.hardening:
            out.append("")
            out.append(
                _render_attached_hardening(
                    hn, resolutions=resolutions, primary_hash=f.sink_hash
                )
            )
    out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Verdict buckets (Stage 2 / P2.3): needs_validation / hardening rendering.
#
# Two rendering forms per bucket type:
#   - "attached" (`_render_attached_*`) -- compact, appended inside
#     `render_finding` right after the confirmed finding it was bound to
#     (`attach_side_records`, by sink_hash or by `dedupe()`'s own location
#     keys). Not a competing report row.
#   - "standalone" (`render_*_entry` + `_render_*_section`) -- the full
#     record, for a bucket entry `attach_side_records` could bind to no
#     confirmed finding. A `nohash00` record (empty `sink_snippet`) can still
#     be bound by location, so it is NOT standalone by construction; what is
#     always standalone is a record whose own location the parser could not
#     read. These render
#     ONLY in the index REPORT.md (`render_index_report`/`render_report`, at
#     the END, after the findings), never split per family: `_group_by_family`
#     reads `root_cause_family` off `MergedFinding.primary`, which a bare
#     NeedsValidation/HardeningNote never becomes.
#
# Neither type carries severity/confidence (Stage 2 decision) -- no ranking,
# no table. `condition_keys`/other prompt-violation content is not
# re-validated here.
#
# The two forms build their body differently, deliberately:
#   - standalone (`render_*_entry`) replays `raw_body` verbatim, like
#     `render_finding` does for a `Finding` -- only `sink_hash` is
#     corrected/appended (plus the `precondition` explanation of a flagged
#     hardening note), so a worker-authored `other:*` sink_kind stays
#     visible as authored even after `_normalize_known_other_kinds`
#     canonicalizes the parsed field (same asymmetry as `render_finding`
#     never rewriting `sink_kind`/`root_cause_family` inside `raw_body`).
#   - attached (`_render_attached_*`) is assembled from the PARSED fields as
#     `* **field**: value` lines (the same shape `render_finding` uses for a
#     Finding's own fields), not a `raw_body` replay and not a blockquote.
#     Two reasons: (1) reflow.py's long-line wrapper only special-cases the
#     `* **field**: value` / bullet / numbered-list shapes -- a `>`-prefixed
#     line falls through to its generic wrap branch and loses the `>` on
#     continuation lines (a real defect, caught rendering this feature's own
#     fixtures); (2) `flags` (e.g. `[NV_INCOMPLETE]`) must stay visible on
#     an attached record too, same as it does on the standalone form's
#     title -- silently dropping a prompt-violation flag once a record
#     attaches would be its own version of trap #1/#2 (losing information
#     silently on the attach path).
# ---------------------------------------------------------------------------


def _attachment_note(flags: list[str]) -> list[str]:
    """Spell out a by-location binding where the record is rendered.

    The bare flag tells a reader nothing, and an annotation sitting under a
    confirmed finding otherwise reads as "the workers agreed on this sink".
    """
    if FLAG_ATTACHED_WITHOUT_HASH not in flags:
        return []
    return [
        "* **attachment**: bound by location, not by quoted text — confirm it "
        "is the same sink before treating it as a note on this finding"
    ]


def _precondition_note(hn: HardeningNote) -> list[str]:
    """Spell out why a hardening note is flagged, where it is rendered."""
    if FLAG_HARDENING_WITH_PRECONDITION not in hn.flags:
        return []
    keys = ", ".join(hardening_precondition_keys(hn.condition_keys))
    return [
        f"* **precondition**: carries {keys} — a precondition means someone is "
        "affected once it holds; re-check as confirmed (with the key), "
        "or drop the key if it names no precondition"
    ]


def _attached_resolution_note(
    record_hash: str, primary_hash: str, resolutions: dict | None
) -> list[str]:
    """A `* **field**: value` line marking a tier-2/3 attached record
    (`FLAG_ATTACHED_WITHOUT_HASH`, bound by location) that carries its OWN
    active rejection under a different `sink_hash` than the parent finding.

    A tier-1 attach shares `primary_hash` (exact `sink_hash` match is the
    first binding tier `attach_side_records` tries), so the parent's own
    `resolutions` note already renders two blocks above via `render_finding`
    -- marking it again here would duplicate the identical note. Only a
    record whose hash actually differs needs its own mark, and only that
    hash was ever looked up in `resolutions`, so this is the one case the
    parent's lookup cannot cover.

    Field-line shape (not `_render_resolution_note`'s blockquote): this
    block is entirely `* **field**: value` lines by construction (see the
    module note above), and reflow.py wraps that shape correctly regardless
    of length, so there is no continuation-line risk to avoid here.
    """
    if not resolutions or record_hash == primary_hash:
        return []
    resolution = resolutions.get(record_hash)
    if resolution is None or getattr(resolution, "verdict", None) != "rejected":
        return []
    return [f"* **previously_rejected**: {_resolution_note_text(resolution)}"]


def _render_attached_needs_validation(
    nv: NeedsValidation, *, resolutions: dict | None = None, primary_hash: str = ""
) -> str:
    """Compact annotation form for a needs_validation record bound to a
    confirmed finding. See the module note above for why this is a field-line
    block, not a `raw_body` replay or a blockquote."""
    lines = [
        f"* **claimed_root_cause**: {nv.claimed_root_cause}"
        if nv.claimed_root_cause
        else "* **claimed_root_cause**: (none given)"
    ]
    if nv.trace:
        lines.append(f"* **trace**: {nv.trace}")
    if nv.blockers:
        lines.append(f"* **blockers**: {'; '.join(nv.blockers)}")
    if nv.validation_plan_local:
        lines.append(f"* **validation_plan_local**: {nv.validation_plan_local}")
    if nv.validation_plan_deployment:
        lines.append(f"* **validation_plan_deployment**: {nv.validation_plan_deployment}")
    if nv.condition_keys:
        lines.append(f"* **condition_keys**: {', '.join(nv.condition_keys)}")
    if nv.flags:
        lines.append(f"* **flags**: {' '.join(nv.flags)}")
    lines.extend(_attachment_note(nv.flags))
    lines.extend(_attached_resolution_note(nv.sink_hash, primary_hash, resolutions))
    src = nv.source_file + (f" ({nv.slice_id})" if nv.slice_id else "")
    lines.append(f"* **sink_hash**: `{nv.sink_hash}`")
    lines.append(f"* **source**: {src}")
    return "\n".join(lines)


def _render_attached_hardening(
    hn: HardeningNote, *, resolutions: dict | None = None, primary_hash: str = ""
) -> str:
    """Compact annotation form for a hardening record bound to a confirmed
    finding. See the module note above for why this is a field-line block,
    not a `raw_body` replay or a blockquote."""
    lines = [f"* **text**: {hn.text}" if hn.text else "* **text**: (none given)"]
    if hn.condition_keys:
        lines.append(f"* **condition_keys**: {', '.join(hn.condition_keys)}")
    if hn.flags:
        lines.append(f"* **flags**: {' '.join(hn.flags)}")
    lines.extend(_attachment_note(hn.flags))
    lines.extend(_precondition_note(hn))
    lines.extend(_attached_resolution_note(hn.sink_hash, primary_hash, resolutions))
    src = hn.source_file + (f" ({hn.slice_id})" if hn.slice_id else "")
    lines.append(f"* **sink_hash**: `{hn.sink_hash}`")
    lines.append(f"* **source**: {src}")
    return "\n".join(lines)


def render_needs_validation_entry(
    idx: int, nv: NeedsValidation, *, resolutions: dict | None = None
) -> str:
    """Render one standalone `## Needs validation` lead by replaying its
    `raw_body` (same convention as `render_finding` for a `Finding`). Includes
    `nohash00` records (empty `sink_snippet`): the sentinel keeps them out of
    hash matching, and when location matching does not bind them either they
    land here rather than being silently dropped.

    `resolutions` (same remembered, already-`active_rejections`-filtered map
    `render_finding` takes) marks a standalone lead whose `sink_hash` was
    previously rejected via `--verdicts-in` -- memory marks, it does
    not suppress: the entry still renders in full above the note."""
    flag_suffix = f" {' '.join(nv.flags)}" if nv.flags else ""
    loc = f"{nv.sink_file}:{nv.sink_line}" if nv.sink_file else "(no location)"
    title = f"### Needs validation {idx}: `{loc}`{flag_suffix}"
    body = (nv.raw_body or "").strip()
    body = _normalize_discovered_via_in_body(body)
    if "**sink_hash**" not in body:
        body = _append_field(body, "sink_hash", nv.sink_hash)
    else:
        body = _replace_field(body, "sink_hash", nv.sink_hash)
    out = [title, "", body]
    if resolutions:
        resolution = resolutions.get(nv.sink_hash)
        if resolution is not None and getattr(resolution, "verdict", None) == "rejected":
            out.append("")
            out.append(_render_resolution_note(resolution))
    out.append("")
    return "\n".join(out)


def render_hardening_entry(
    idx: int, hn: HardeningNote, *, resolutions: dict | None = None
) -> str:
    """Render one standalone `## Hardening notes` entry. See
    `render_needs_validation_entry` for the `nohash00` handling and
    `resolutions` mark rationale -- same construction applies here."""
    flag_suffix = f" {' '.join(hn.flags)}" if hn.flags else ""
    loc = f"{hn.sink_file}:{hn.sink_line}" if hn.sink_file else "(no location)"
    title = f"### Hardening {idx}: `{loc}`{flag_suffix}"
    body = (hn.raw_body or "").strip()
    body = _normalize_discovered_via_in_body(body)
    if "**sink_hash**" not in body:
        body = _append_field(body, "sink_hash", hn.sink_hash)
    else:
        body = _replace_field(body, "sink_hash", hn.sink_hash)
    precondition = _precondition_note(hn)
    if precondition:
        body = body.rstrip() + "\n" + "\n".join(precondition)
    out = [title, "", body]
    if resolutions:
        resolution = resolutions.get(hn.sink_hash)
        if resolution is not None and getattr(resolution, "verdict", None) == "rejected":
            out.append("")
            out.append(_render_resolution_note(resolution))
    out.append("")
    return "\n".join(out)


def _render_needs_validation_section(
    unmatched: list[NeedsValidation], *, resolutions: dict | None = None
) -> list[str]:
    """`## Needs validation` -- unmatched leads only. Index REPORT.md only
    (never per-family, see module note above). Sorted by
    (source_file, sink_file, sink_line) so ordering is stable across runs
    regardless of the wave-glob/parse order the caller collected them in --
    required for the run-2-vs-run-3 byte-identity idempotency contract.
    """
    if not unmatched:
        return []
    lines = [
        "## Needs validation",
        "",
        "Leads where the trace was followed but a piece of the path itself -- "
        "its source or its sink -- lives outside the repository (another "
        "service, external config). No severity, so no ranking table -- read "
        "each one.",
        "",
    ]
    ordered = sorted(unmatched, key=lambda nv: (nv.source_file, nv.sink_file, nv.sink_line))
    for idx, nv in enumerate(ordered, start=1):
        lines.append(render_needs_validation_entry(idx, nv, resolutions=resolutions))
    return lines


def _render_hardening_section(
    unmatched: list[HardeningNote], *, resolutions: dict | None = None
) -> list[str]:
    """`## Hardening notes` -- unmatched notes only. Same placement and
    ordering rules as `_render_needs_validation_section`."""
    if not unmatched:
        return []
    lines = [
        "## Hardening notes",
        "",
        "Observations with no affected principal or resource -- "
        "defense-in-depth suggestions, not vulnerabilities.",
        "",
    ]
    ordered = sorted(unmatched, key=lambda hn: (hn.source_file, hn.sink_file, hn.sink_line))
    for idx, hn in enumerate(ordered, start=1):
        lines.append(render_hardening_entry(idx, hn, resolutions=resolutions))
    return lines


# ---------------------------------------------------------------------------
# Summary.
# ---------------------------------------------------------------------------


def _normalize_checklist_path(p: str, plugin_root: Path) -> str:
    """Return checklist path relative to plugin_root, falling back to original.

    waves_plan emits absolute paths (resolve_checklists). For readability in
    REPORT.md we strip the plugin-root prefix. If a path is not under THIS
    install's plugin_root -- e.g. waves_plan.json was saved by a DIFFERENT
    install (a composite audit, a rebuilt codex bundle) rather than
    a custom test path -- we fall back to `checklist_tail`: a "checklists/"-
    rooted tail reads the same regardless of which install produced it, and
    keeps this install's own absolute layout out of the shared report. Only
    when even that marker is absent do we return the path unchanged.
    """
    try:
        rel = Path(p).resolve().relative_to(plugin_root.resolve())
        return rel.as_posix()
    except (ValueError, OSError):
        tail = checklist_tail(p)
        return tail if tail is not None else p


def _checklist_stack(rel_path: str) -> str | None:
    """Infer stack folder from a normalized relative checklist path.

    `checklists/stacks/<stack>/<theme>.md` → <stack>;
    `checklists/core/<theme>.md` or anything else → None.
    """
    parts = rel_path.split("/")
    if (
        len(parts) >= 4
        and parts[0] == "checklists"
        and parts[1] == "stacks"
        and parts[2]
    ):
        return parts[2]
    return None


def _list_all_on_disk_checklists(plugin_root: Path) -> list[str]:
    """Return all `*.md` files under `plugin_root/checklists/` excluding meta
    helpers (prefix `_`) — paths are plugin-root-relative POSIX.
    """
    root = plugin_root / "checklists"
    if not root.is_dir():
        return []
    out: list[str] = []
    for p in sorted(root.rglob("*.md")):
        if p.name.startswith("_"):
            continue
        try:
            rel = p.relative_to(plugin_root).as_posix()
        except ValueError:
            continue
        out.append(rel)
    return out


def _checklists_cited(discovered_via: str) -> set[str]:
    """Checklist tails a `Discovered via` value cites, each once.

    Format the worker emits: `checklist:<file>` (see agents/security.md).
    Workers may write either an absolute path or a plugin-root-relative one;
    both are normalized via `checklist_tail` (same primitive as
    `_normalize_checklist_path` and `parser.normalize_discovered_via`) so
    coverage attribution lines up regardless of which form the worker used,
    or which install produced it. Older waves list several sources separated
    by commas/whitespace; each one is cited.
    """
    cited: set[str] = set()
    for token in re.split(r"[,\s]+", (discovered_via or "").strip()):
        if not token.startswith("checklist:"):
            continue
        path = token.split(":", 1)[1].strip()
        if not path:
            continue
        tail = checklist_tail(path)
        cited.add(tail if tail is not None else path.removeprefix("./"))
    return cited


def _count_per_checklist(records: Iterable) -> dict[str, int]:
    """Count records citing each checklist; duck-typed over `discovered_via`
    (Finding, NeedsValidation, HardeningNote)."""
    counts: dict[str, int] = {}
    for record in records:
        for tail in _checklists_cited(record.discovered_via):
            counts[tail] = counts.get(tail, 0) + 1
    return counts


def _render_checklist_coverage(
    waves_plan: list[dict] | None,
    merged: list[MergedFinding],
    plugin_root: Path,
    *,
    manual: Iterable[MergedFinding] = (),
    needs_validation: Iterable[NeedsValidation] = (),
    hardening: Iterable[HardeningNote] = (),
) -> list[str]:
    """Build the `## Checklist coverage` block.

    Three states per checklist:
      - active + records: in waves_plan AND ≥1 record of any verdict cites it.
      - active + nothing: in waves_plan AND no record cites it (`← was empty`).
      - inactive: on disk under checklists/ but absent from waves_plan; tagged
        with the stack folder it belongs to (so the operator immediately sees
        why it wasn't activated for the current run's stack).

    The unit is a worker record: `confirmed` counts the primary of each
    `merged`/`manual` group; `needs_validation`/`hardening` count every
    record passed in, attached or standalone — the caller passes each once.

    waves_plan=None → returns [] (back-compat).
    """
    if waves_plan is None:
        return []

    # Collect activated checklists from the plan, normalized + ordered by first
    # appearance.
    activated: list[str] = []
    seen_active: set[str] = set()
    waves_per_checklist: dict[str, list[str]] = {}
    for slc in waves_plan:
        wave_id = slc.get("wave_id") or slc.get("slice_id") or ""
        for raw in slc.get("checklists") or []:
            if not isinstance(raw, str) or not raw:
                continue
            rel = _normalize_checklist_path(raw, plugin_root)
            if rel not in seen_active:
                seen_active.add(rel)
                activated.append(rel)
            if isinstance(wave_id, str) and wave_id:
                waves_per_checklist.setdefault(rel, [])
                if wave_id not in waves_per_checklist[rel]:
                    waves_per_checklist[rel].append(wave_id)

    confirmed_counts = _count_per_checklist(mf.primary for mf in [*merged, *manual])
    nv_counts = _count_per_checklist(needs_validation)
    hardening_counts = _count_per_checklist(hardening)

    # On-disk inventory minus activated → "not activated" set.
    on_disk = _list_all_on_disk_checklists(plugin_root)
    inactive = [rel for rel in on_disk if rel not in seen_active]

    if not activated and not inactive:
        return []

    lines = ["## Checklist coverage", ""]

    for rel in activated:
        waves = waves_per_checklist.get(rel) or []
        wave_label = f" ({', '.join(waves)})" if waves else ""
        c = confirmed_counts.get(rel, 0)
        n = nv_counts.get(rel, 0)
        h = hardening_counts.get(rel, 0)
        empty = " ← was empty" if c + n + h == 0 else ""
        lines.append(
            f"- `{rel}`{wave_label}: activated, {c} confirmed, "
            f"{n} needs_validation, {h} hardening{empty}"
        )

    for rel in inactive:
        stack = _checklist_stack(rel)
        suffix = f" (stack: {stack})" if stack else ""
        lines.append(f"- `{rel}`: not activated{suffix}")

    lines.append("")
    return lines


def _render_coverage_gaps(coverage_gaps: list[str] | None) -> list[str]:
    """Render a `## Coverage Gaps` section for the executive summary.

    Surfaces coverage reductions from two sources: recon-level (e.g. console
    enrichment skipped because the project is containerized and no
    `--console-cmd` was supplied) AND wave-dispatch execution gaps (a worker
    that produced no findings file — crash / timeout / missing write). The
    preamble is phrased generally to cover both. Empty / None → no section
    (clean runs stay noise-free).
    """
    if not coverage_gaps:
        return []
    lines = [
        "## Coverage Gaps",
        "",
        "> ⚠️ Parts of the audit coverage or execution did not complete "
        "(recon surface not fully enumerated and/or one or more analysis waves "
        "produced no findings file). Findings below may be incomplete in the "
        "affected areas.",
        "",
    ]
    for gap in coverage_gaps:
        lines.append(f"- {gap}")
    lines.append("")
    return lines


FILE_REVIEW_PATH_PREVIEW = 50


def _render_file_review(file_review) -> list[str]:
    """`## File review coverage`: what workers say they did not read.

    The per-slice table is the primary measure; the "no worker read it" line is
    secondary because a later pass that re-reads a file hides the miss of the
    pass before it. Self-reported by workers, so it only informs: no effect on
    INCOMPLETE or on any verdict. None / no slices -> no section.
    """
    if file_review is None or not file_review.slices:
        return []
    lines = [
        "## File review coverage",
        "",
        "Workers list the files they read in full. The list is self-reported and "
        "changes no verdict.",
        "",
        "| Slice | Target files | Not read by the slice | Ledger |",
        "|---|---|---|---|",
    ]
    for s in file_review.slices:
        missed = str(len(s.unreviewed)) if s.ledger == "present" else "n/a"
        lines.append(f"| {s.slice_id} | {s.target_count} | {missed} | {s.ledger} |")
    lines.append("")
    never = file_review.never_reviewed
    lines.append(
        f"Read by no worker: {len(never)} of {file_review.in_scope_count} in-scope file(s); "
        f"unknown (the owning slice has no usable ledger): {len(file_review.unknown)}."
    )
    if never:
        lines.append("")
        for path in never[:FILE_REVIEW_PATH_PREVIEW]:
            lines.append(f"- `{path}`")
        extra = len(never) - FILE_REVIEW_PATH_PREVIEW
        if extra > 0:
            lines.append(f"- ... and {extra} more (full list: `findings.json`, `file_review.never_reviewed`)")
    lines.append("")
    return lines


def render_summary(
    merged: list[MergedFinding],
    manual: list[MergedFinding],
    *,
    details_dirname: str | None = None,
    cost=None,
    waves_plan: list[dict] | None = None,
    plugin_root: Path | None = None,
    coverage_gaps: list[str] | None = None,
    incomplete: bool = False,
    unmatched_needs_validation: list[NeedsValidation] | None = None,
    unmatched_hardening: list[HardeningNote] | None = None,
    run_info=None,
    redacted_values: int = 0,
    file_review=None,
) -> str:
    total_counted = len(merged) + len(manual)
    by_sev: dict[str, int] = {}
    for m in merged:
        by_sev[m.severity] = by_sev.get(m.severity, 0) + 1
    parse_failed_count = sum(1 for m in manual if FLAG_PARSE_FAILED in m.flags)
    custom_sink_count = len(manual) - parse_failed_count
    lines = [
        "# SECURITY_REVIEW_RESULTS",
        "",
    ]
    if incomplete:
        # Prominent marker directly under the H1 — NOT a buried Coverage-Gaps
        # bullet (Claude M2 / DeepSeek #15). One or more analysis waves produced
        # no findings file, so the audit is not exhaustive.
        lines.append(
            "> 🚨 **INCOMPLETE AUDIT** — one or more analysis waves did not "
            "produce findings (see `## Coverage Gaps`). Treat the results below "
            "as a partial review, not a clean bill of health."
        )
        lines.append("")
    lines.extend(_render_run_block(run_info))
    lines.extend([
        "## Executive Summary",
        "",
        f"- Total findings: {total_counted}",
        f"- After dedup: {len(merged)}",
        f"- Manual review required: {len(manual)}"
        + (
            f" (custom sink: {custom_sink_count}, parse failed: {parse_failed_count})"
            if parse_failed_count
            else ""
        ),
    ])
    for sev in ("Critical", "High", "Medium"):
        lines.append(f"- {sev}: {by_sev.get(sev, 0)}")

    # Verdict-bucket stat (Stage 2 / P2.3): counts records attached to a
    # confirmed finding (both `merged` and `manual` -- a bucket record can
    # attach to a manual_review finding too) plus standalone (unmatched)
    # records. Shown only when the total is non-zero -- back-compat: callers
    # that don't pass `unmatched_needs_validation`/`unmatched_hardening`
    # (pre-Stage-2 call sites, e.g. existing tests) get an unchanged,
    # noise-free summary.
    nv_attached = sum(len(m.needs_validation) for m in merged) + sum(
        len(m.needs_validation) for m in manual
    )
    hardening_attached = sum(len(m.hardening) for m in merged) + sum(
        len(m.hardening) for m in manual
    )
    nv_standalone = len(unmatched_needs_validation or [])
    hardening_standalone = len(unmatched_hardening or [])
    if nv_attached or nv_standalone or hardening_attached or hardening_standalone:
        lines.append(
            f"- Needs validation: {nv_attached + nv_standalone} "
            f"({nv_attached} attached to findings, {nv_standalone} standalone)"
        )
        lines.append(
            f"- Hardening notes: {hardening_attached + hardening_standalone} "
            f"({hardening_attached} attached to findings, {hardening_standalone} standalone)"
        )
    all_hardening = [h for m in list(merged) + list(manual) for h in m.hardening]
    all_hardening += unmatched_hardening or []
    hardening_with_precondition = sum(
        1 for hn in all_hardening if FLAG_HARDENING_WITH_PRECONDITION in hn.flags
    )
    if hardening_with_precondition:
        lines.append(
            f"- Hardening notes carrying a precondition key: {hardening_with_precondition} "
            f"{FLAG_HARDENING_WITH_PRECONDITION} — re-check each as confirmed (with the key), or drop the key if it names no precondition"
        )

    if redacted_values:
        lines.append(
            f"- Secret values redacted from worker output: {redacted_values} "
            "(shown as `<redacted>`; the wave files still hold them)"
        )

    # Dedup-quality stat: aggregate counts of heuristic flags across both
    # merged and manual collections. Surfaced only when at least one is
    # non-zero — keeps clean runs noise-free.
    all_findings = list(merged) + list(manual)
    hash_mismatch_merges = sum(
        1 for f in all_findings if FLAG_MERGED_DESPITE_HASH_MISMATCH in f.flags
    )
    cross_sink_merges = sum(
        1 for f in all_findings if FLAG_CROSS_SINK_MERGE in f.flags
    )
    parse_failures = sum(
        1 for f in all_findings if FLAG_PARSE_FAILED in f.flags
    )
    if hash_mismatch_merges or cross_sink_merges or parse_failures:
        lines.append(
            f"- Dedup quality: {hash_mismatch_merges} hash-mismatch merges, "
            f"{cross_sink_merges} cross-sink merges, "
            f"{parse_failures} parse failures"
        )
    lines.append("")
    if manual:
        manual_ref = (
            f"`{details_dirname}/manual_review.md`" if details_dirname else "manual_review section below"
        )
        lines.append(
            f"> ⚠️ **Action required:** {len(manual)} finding(s) need manual inspection — "
            f"see {manual_ref}. These did not auto-promote (custom sink_kind or parse "
            f"failures) but may still encode real vulnerabilities."
        )
        lines.append("")
    lines.extend(_render_coverage_gaps(coverage_gaps))
    lines.extend(_render_file_review(file_review))
    all_needs_validation = [nv for m in list(merged) + list(manual) for nv in m.needs_validation]
    all_needs_validation += unmatched_needs_validation or []
    coverage_lines = _render_checklist_coverage(
        waves_plan, merged, plugin_root or _default_plugin_root(),
        manual=manual, needs_validation=all_needs_validation, hardening=all_hardening,
    )
    lines.extend(coverage_lines)
    # The estimate is priced on Anthropic tiers; a Codex run's cost is unrelated.
    ctx = RunContext.coerce(run_info)
    if ctx is None or ctx.info is None or ctx.info.harness != "codex":
        from .cost import render_cost_block
        lines.extend(render_cost_block(cost))
    return "\n".join(lines)


def _render_run_block(run_ctx) -> list[str]:
    """`## Run` — what produced this report, read from the run snapshot
    (`run_info.RunInfo`) and, for a Codex run, the dispatch journal. None → no
    block (library callers); an empty snapshot (missing or unreadable file) → a
    "not recorded" line, so an old review root re-deduped says so. Tier waves
    are the planned ones; the `Executed` lines are what the journal recorded."""
    run_ctx = RunContext.coerce(run_ctx)
    if run_ctx is None or run_ctx.info is None:
        return []
    run_info, slices = run_ctx.info, run_ctx.slices
    lines = ["## Run", ""]
    if not run_info.is_recorded():
        lines += ["- Run metadata: not recorded (run_info.json from wave planning is missing or unreadable)", ""]
        return lines
    build = f"harness: {run_info.harness}"
    if run_info.bundle_version:
        build += f", bundle {run_info.bundle_version}"
    lines.append(f"- Plugin: fr-security-review {run_info.plugin_version} ({build})")
    source = {"frsr": " (via frsr)", "self-reported": " (self-reported)"}.get(
        run_info.orchestrator_source, "")
    lines.append(f"- Orchestrator: {run_info.orchestrator}{source}")
    alias = " (Claude Code alias)" if run_info.harness == "claude" else ""
    for tier, model in (("High", run_info.high), ("Fast", run_info.fast)):
        waves = run_info.tier_waves.get(tier.lower()) or []
        suffix = f" — {', '.join(waves)}" if waves else ""
        lines.append(f"- {tier} tier: {model}{alias}{suffix}")
    if slices is not None and slices.slices:
        lines.extend(render_slice_lines(slices))
    if run_info.harness == "codex":
        passed = slices.efforts_passed() if slices is not None else []
        if passed:
            lines.append(f"- Reasoning effort: {', '.join(passed)} (passed per process)")
        else:
            effort = run_info.reasoning_effort
            cfg = f"; config model {run_info.config_model}" if run_info.config_model else ""
            lines.append(f"- Reasoning effort: {effort} (Codex config.toml{cfg})")
    lines.append("")
    return lines


# ---------------------------------------------------------------------------
# Single-file (legacy) report.
# ---------------------------------------------------------------------------


def render_report(
    merged: list[MergedFinding],
    manual: list[MergedFinding],
    *,
    cost=None,
    waves_plan: list[dict] | None = None,
    plugin_root: Path | None = None,
    coverage_gaps: list[str] | None = None,
    incomplete: bool = False,
    unmatched_needs_validation: list[NeedsValidation] | None = None,
    unmatched_hardening: list[HardeningNote] | None = None,
    resolutions: dict | None = None,
    run_info=None,
    redacted_values: int = 0,
    file_review=None,
) -> str:
    """Legacy single-file report (all findings inline).

    Standalone `## Needs validation` / `## Hardening notes` sections render
    at the END, after all findings (main + manual) -- so a run with many
    unmatched bucket records doesn't push the findings themselves below the
    fold, same placement rationale as `render_index_report`.
    """
    out = [render_summary(
        merged, manual,
        cost=cost,
        waves_plan=waves_plan,
        plugin_root=plugin_root,
        coverage_gaps=coverage_gaps,
        incomplete=incomplete,
        unmatched_needs_validation=unmatched_needs_validation,
        unmatched_hardening=unmatched_hardening,
        run_info=run_info,
        redacted_values=redacted_values,
        file_review=file_review,
    )]
    out.append("## Findings")
    out.append("")
    for idx, mf in enumerate(merged, start=1):
        out.append(render_finding(idx, mf, resolutions=resolutions))
    if manual:
        out.append("## Manual review required")
        out.append("")
        out.append(
            "Findings that could not be automatically deduped (custom "
            "sink kinds, unknown enclosing symbols, or parse failures). "
            "Inspect each — these may include real vulnerabilities."
        )
        out.append("")
        for idx, mf in enumerate(manual, start=1):
            out.append(render_finding(idx, mf, resolutions=resolutions))
    out.extend(_render_needs_validation_section(unmatched_needs_validation or [], resolutions=resolutions))
    out.extend(_render_hardening_section(unmatched_hardening or [], resolutions=resolutions))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Split-report rendering (index + per-family details).
# ---------------------------------------------------------------------------


def _family_slug(family: str) -> str:
    """Map root_cause_family to a filesystem-safe slug for detail files."""
    if not family:
        return "uncategorized"
    slug = re.sub(r"[^a-z0-9_]+", "_", family.lower()).strip("_")
    return slug or "uncategorized"


def _group_by_family(findings: list[MergedFinding]) -> dict[str, list[MergedFinding]]:
    groups: dict[str, list[MergedFinding]] = {}
    for mf in findings:
        family = mf.primary.root_cause_family or "uncategorized"
        if family.startswith("other:"):
            family = family.split(":", 1)[1].strip() or "uncategorized"
        groups.setdefault(family, []).append(mf)
    return groups


def render_index_report(
    merged: list[MergedFinding],
    manual: list[MergedFinding],
    details_dirname: str,
    *,
    cost=None,
    waves_plan: list[dict] | None = None,
    plugin_root: Path | None = None,
    coverage_gaps: list[str] | None = None,
    incomplete: bool = False,
    unmatched_needs_validation: list[NeedsValidation] | None = None,
    unmatched_hardening: list[HardeningNote] | None = None,
    resolutions: dict | None = None,
    run_info=None,
    redacted_values: int = 0,
    file_review=None,
) -> str:
    """Executive summary + index table linking to per-family detail files.

    `## Needs validation` / `## Hardening notes` (standalone records) render
    at the END of this file, AFTER the findings-by-category table and the
    manual-review link -- and ONLY here, never in a per-family detail file
    (deliberately not inside the Executive Summary block that
    `render_summary` builds: a run with many unmatched bucket records would
    otherwise push the findings table below the fold). Records attached to
    a specific finding render inline via `render_finding` instead, in
    whichever file that finding lands in (family detail or
    `manual_review.md`).

    `resolutions` is forwarded only to those two standalone sections here --
    the per-family/manual-review findings themselves get it separately, via
    `render_family_detail`/`render_manual_review_file` in `write_split_report`.
    """
    out = [
        render_summary(
            merged,
            manual,
            details_dirname=details_dirname,
            cost=cost,
            waves_plan=waves_plan,
            plugin_root=plugin_root,
            coverage_gaps=coverage_gaps,
            incomplete=incomplete,
            unmatched_needs_validation=unmatched_needs_validation,
            unmatched_hardening=unmatched_hardening,
            run_info=run_info,
            redacted_values=redacted_values,
            file_review=file_review,
        )
    ]
    out.append("## Findings by category")
    out.append("")

    if not merged and not manual:
        out.append("_No findings._")
        out.append("")
    else:
        groups = _group_by_family(merged)
        if groups:
            out.append("| Severity | File:Line | Category | sink_kind | Details |")
            out.append("|---|---|---|---|---|")
            for mf in sorted(
                merged,
                key=lambda m: (-SEVERITY_RANK[m.severity], m.primary.sink_file, m.primary.sink_line),
            ):
                family = mf.primary.root_cause_family or "uncategorized"
                if family.startswith("other:"):
                    family = family.split(":", 1)[1].strip() or "uncategorized"
                family_slug = _family_slug(family)
                category = (", ".join(mf.categories) or mf.primary.category or "—").replace("|", "\\|")
                file_loc = f"`{mf.primary.sink_file}:{mf.primary.sink_line}`"
                kind_text = mf.primary.sink_kind or "—"
                if mf.alternative_sink_kinds:
                    kind_text += f" (+{len(mf.alternative_sink_kinds)} alt)"
                detail_link = f"[{family}]({details_dirname}/{family_slug}.md)"
                out.append(f"| {mf.severity} | {file_loc} | {category} | `{kind_text}` | {detail_link} |")
            out.append("")

        if manual:
            parse_failed = sum(1 for m in manual if FLAG_PARSE_FAILED in m.flags)
            breakdown = ""
            if parse_failed:
                breakdown = f" (custom sink: {len(manual) - parse_failed}, parse failed: {parse_failed})"
            out.append(f"### Manual review: {len(manual)} finding(s){breakdown}")
            out.append("")
            out.append(f"See [`{details_dirname}/manual_review.md`]({details_dirname}/manual_review.md).")
            out.append("")

    out.extend(_render_needs_validation_section(unmatched_needs_validation or [], resolutions=resolutions))
    out.extend(_render_hardening_section(unmatched_hardening or [], resolutions=resolutions))
    return "\n".join(out)


def render_family_detail(
    family: str, findings: list[MergedFinding], *, resolutions: dict | None = None
) -> str:
    """Per-family detail file with full finding bodies."""
    out = [f"# SECURITY_REVIEW_RESULTS — {family}", ""]
    out.append(f"Findings grouped by `root_cause_family={family}`.")
    out.append(f"Total: {len(findings)}. Ordered by severity desc.")
    out.append("")
    sorted_findings = sorted(
        findings,
        key=lambda m: (-SEVERITY_RANK[m.severity], m.primary.sink_file, m.primary.sink_line),
    )
    for idx, mf in enumerate(sorted_findings, start=1):
        out.append(render_finding(idx, mf, resolutions=resolutions))
    return "\n".join(out)


def render_manual_review_file(manual: list[MergedFinding], *, resolutions: dict | None = None) -> str:
    out = ["# SECURITY_REVIEW_RESULTS — Manual review", ""]
    out.append(
        "Findings that require manual inspection. Two categories:"
    )
    out.append("")
    out.append(
        "1. **Custom sink kinds / unknown symbols** — could not be automatically "
        "deduped AND did not meet auto-promote criteria (severity≥High + "
        "confidence≥8 + known symbol). Each may still be a real vulnerability."
    )
    out.append(
        f"2. **Parse failures** (flag `{FLAG_PARSE_FAILED}`) — worker output lacked "
        "`sink_file`, so the dedup pipeline could not assign a stable key. "
        "Read each one — the vulnerability description may be valid even if "
        "the navigation metadata is broken."
    )
    out.append("")
    for idx, mf in enumerate(manual, start=1):
        out.append(render_finding(idx, mf, resolutions=resolutions))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# File output.
# ---------------------------------------------------------------------------


def _write_reflowed(path: Path, text: str) -> None:
    path.write_text(reflow_markdown(text), encoding="utf-8")


def write_split_report(
    merged: list[MergedFinding],
    manual: list[MergedFinding],
    output_path: Path,
    details_dir: Path,
    *,
    cost=None,
    waves_plan: list[dict] | None = None,
    plugin_root: Path | None = None,
    coverage_gaps: list[str] | None = None,
    incomplete: bool = False,
    unmatched_needs_validation: list[NeedsValidation] | None = None,
    unmatched_hardening: list[HardeningNote] | None = None,
    resolutions: dict | None = None,
    run_info=None,
    redacted_values: int = 0,
    file_review=None,
) -> list[Path]:
    """Write index + per-family detail files. Returns list of written paths."""
    details_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    relname = details_dir.name
    _write_reflowed(
        output_path,
        render_index_report(
            merged, manual, relname,
            cost=cost,
            waves_plan=waves_plan,
            plugin_root=plugin_root,
            coverage_gaps=coverage_gaps,
            incomplete=incomplete,
            unmatched_needs_validation=unmatched_needs_validation,
            unmatched_hardening=unmatched_hardening,
            run_info=run_info,
            resolutions=resolutions,
            redacted_values=redacted_values,
            file_review=file_review,
        ),
    )
    written.append(output_path)

    groups = _group_by_family(merged)
    for family, group in sorted(groups.items()):
        slug = _family_slug(family)
        detail_path = details_dir / f"{slug}.md"
        _write_reflowed(detail_path, render_family_detail(family, group, resolutions=resolutions))
        written.append(detail_path)

    if manual:
        mr_path = details_dir / "manual_review.md"
        _write_reflowed(mr_path, render_manual_review_file(manual, resolutions=resolutions))
        written.append(mr_path)

    return written
