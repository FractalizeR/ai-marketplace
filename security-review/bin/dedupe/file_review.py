"""File review coverage: which in-scope files did workers say they read?

Workers end a wave file with a `reviewed_files` block listing the files they
read in full (`parser.extract_reviewed_files`). This module compares those
ledgers with the files the wave plan assigned. The ledger is a self-report: a
missing path is the signal, a listed one is not proof. Nothing here changes a
verdict, `sink_hash`, primary selection or the INCOMPLETE marker.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path

_PARTIAL_RE = re.compile(r"\s+\([^)]*\)$")
_LINE_SUFFIX_RE = re.compile(r":\d+(?:-\d+)?$")

LEDGER_PRESENT = "present"
LEDGER_NO_BLOCK = "no_block"
LEDGER_NO_FILE = "no_file"


@dataclass
class SliceReview:
    slice_id: str
    ledger: str
    target_count: int
    # Own targets absent from this slice's own ledger; empty unless the ledger is present.
    unreviewed: list[str] = field(default_factory=list)


@dataclass
class FileReview:
    slices: list[SliceReview] = field(default_factory=list)
    # In scope, in no ledger, and every owning slice has a ledger.
    never_reviewed: list[str] = field(default_factory=list)
    # In scope, in no ledger, and some owning slice has none.
    unknown: list[str] = field(default_factory=list)
    in_scope_count: int = 0
    # Notes for the caller to print (dropped ledger entries); not exported.
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "slices": [
                {
                    "slice_id": s.slice_id,
                    "ledger": s.ledger,
                    "target_count": s.target_count,
                    "unreviewed": list(s.unreviewed),
                }
                for s in self.slices
            ],
            "never_reviewed": list(self.never_reviewed),
            "unknown": list(self.unknown),
        }


def normalize_entries(
    raw: list[str], project_root: Path, *, label: str = "", targets: set[str] | None = None
) -> tuple[list[str], list[str]]:
    """Ledger lines -> unique project-relative posix paths, plus warnings.

    Strips a leading `- `, backticks, `./` and a trailing `:<line>` /
    `:<line>-<line>`; `\\` becomes `/`; an absolute path under `project_root`
    becomes relative; any other absolute path (or one climbing out with `..`)
    is dropped with a warning. An entry annotated `(partial)` (any trailing
    parenthesised note) is dropped: a partly read file is not read in full.
    With `targets` given, an entry that is neither one of them nor an existing
    file under `project_root` is dropped too. Each kind of drop yields one
    aggregated warning line.
    """
    roots = {Path(project_root).absolute(), Path(project_root).resolve()}
    seen: set[str] = set()
    out: list[str] = []
    dropped: list[str] = []
    unusable: list[str] = []
    for line in raw:
        entry = line.strip()
        if entry.startswith("- "):
            entry = entry[2:]
        entry = entry.strip().strip("`").strip()
        if not entry:
            continue
        if _PARTIAL_RE.search(entry):
            unusable.append(entry)
            continue
        entry = entry.replace("\\", "/")
        entry = _LINE_SUFFIX_RE.sub("", entry)
        if posixpath.isabs(entry):
            rel = None
            for root in roots:
                try:
                    rel = Path(entry).relative_to(root).as_posix()
                    break
                except ValueError:
                    continue
            if rel is None:
                dropped.append(entry)
                continue
            entry = rel
        entry = posixpath.normpath(entry)
        if entry in (".", "") or entry == ".." or entry.startswith("../"):
            dropped.append(line.strip())
            continue
        if targets is not None and entry not in targets and not any(
            (root / entry).is_file() for root in roots
        ):
            unusable.append(line.strip())
            continue
        if entry not in seen:
            seen.add(entry)
            out.append(entry)
    warnings: list[str] = []
    prefix = f"{label}: " if label else ""

    def _line(items: list[str], what: str) -> str:
        shown = ", ".join(f"`{d}`" for d in items[:3])
        more = f", +{len(items) - 3} more" if len(items) > 3 else ""
        return (
            f"{prefix}{len(items)} reviewed_files entr{'y' if len(items) == 1 else 'ies'} "
            f"{what} dropped ({shown}{more})"
        )

    if dropped:
        warnings.append(_line(dropped, "outside the project root"))
    if unusable:
        warnings.append(_line(unusable, "partially read or naming no in-scope or existing file"))
    return out, warnings


def compute(
    waves_plan: list[dict],
    ledgers: dict[str, list[str] | None],
    present_slice_ids: set[str],
    project_root: Path,
) -> FileReview:
    """Compare the plan's `target_files` with the workers' ledgers.

    `ledgers` maps a wave file's slice id to its raw entries (`None`: the file
    has no closed block); `present_slice_ids` are the slice ids with a wave
    file. Wave files outside the plan still count as readers. A slice whose
    wave file exists but has no block is `no_block`; no wave file, `no_file`.
    """
    warnings: list[str] = []
    all_targets = {
        t
        for entry in waves_plan
        if isinstance(entry.get("target_files"), list)
        for t in entry["target_files"]
        if isinstance(t, str)
    }
    ledger_sets: dict[str, set[str]] = {}
    for slice_id in sorted(ledgers):
        raw = ledgers[slice_id]
        if raw is None:
            continue
        entries, notes = normalize_entries(raw, project_root, label=slice_id, targets=all_targets)
        ledger_sets[slice_id] = set(entries)
        warnings.extend(notes)
    read_anywhere: set[str] = set().union(*ledger_sets.values()) if ledger_sets else set()

    slices: list[SliceReview] = []
    owners: dict[str, list[str]] = {}
    for entry in waves_plan:
        slice_id = entry.get("slice_id")
        if not isinstance(slice_id, str):
            continue
        raw_targets = entry.get("target_files")
        targets = sorted({t for t in raw_targets if isinstance(t, str)}) if isinstance(raw_targets, list) else []
        if slice_id in ledger_sets:
            ledger = LEDGER_PRESENT
        elif slice_id in present_slice_ids:
            ledger = LEDGER_NO_BLOCK
        else:
            ledger = LEDGER_NO_FILE
        unreviewed = (
            [t for t in targets if t not in ledger_sets[slice_id]] if ledger == LEDGER_PRESENT else []
        )
        slices.append(SliceReview(slice_id, ledger, len(targets), unreviewed))
        for t in targets:
            owners.setdefault(t, []).append(ledger)

    never: list[str] = []
    unknown: list[str] = []
    for path in sorted(owners):
        if path in read_anywhere:
            continue
        if all(state == LEDGER_PRESENT for state in owners[path]):
            never.append(path)
        else:
            unknown.append(path)
    return FileReview(
        slices=slices, never_reviewed=never, unknown=unknown,
        in_scope_count=len(owners), warnings=warnings,
    )
