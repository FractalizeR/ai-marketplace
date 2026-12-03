"""Run attribution — which models actually executed the waves of a Codex run.

`dispatch_log.json` (written by `shared/dispatch.py`, a file contract, no
import) records every worker process: requested model, whether the command
template passed a model at all, the effort passed, and the fallback attempt.
This module loads it and summarises it for the `## Run` block and the
`run.slices` key of findings.json. The run snapshot (`RunInfo`) is not touched:
the two travel together as a `RunContext`.

The journal is read only for a Codex run; dedupe decides that, this module has
no notion of harness.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

DISPATCH_LOG_NAME = "dispatch_log.json"
RECOVERED = "recovered"

_CATEGORIES = ("requested", "fallback", "unknown_model", "recovered", "failed")


@dataclass(frozen=True)
class RunSlicesSummary:
    """Per-slice execution facts, keyed by slice id (the findings.json shape)."""

    slices: dict

    def as_dict(self) -> dict:
        return {k: self.slices[k] for k in sorted(self.slices)}

    def tiers(self) -> list[str]:
        return sorted({s["tier"] for s in self.slices.values()})

    def category(self, slice_id: str) -> str:
        s = self.slices[slice_id]
        if s["outcome"] == RECOVERED:
            return "recovered"
        if s["outcome"] != "ok":
            return "failed"
        if not s["model_known"]:
            return "unknown_model"
        return "fallback" if s["fallback_used"] else "requested"

    def tier_breakdown(self, tier: str) -> dict:
        """{category: [slice ids]} for one tier, plus `requested_model`."""
        out: dict = {c: [] for c in _CATEGORIES}
        requested = None
        for sid in sorted(self.slices):
            s = self.slices[sid]
            if s["tier"] != tier:
                continue
            requested = requested or s["requested_model"]
            out[self.category(sid)].append(sid)
        out["requested_model"] = requested
        return out

    def fallback_models(self, ids: list[str]) -> list[str]:
        models: list[str] = []
        for sid in ids:
            for a in self.slices[sid]["attempts"]:
                if a.get("kind") == "fallback" and a.get("model") and a["model"] not in models:
                    models.append(a["model"])
        return models

    def efforts_passed(self) -> list[str]:
        seen: set[str] = set()
        for s in self.slices.values():
            for a in s["attempts"]:
                if isinstance(a.get("effort"), str) and a["effort"]:
                    seen.add(a["effort"])
        return sorted(seen)


@dataclass(frozen=True)
class RunContext:
    """What dedupe passes where it used to pass the bare run snapshot."""

    info: object | None = None  # run_info.RunInfo
    slices: RunSlicesSummary | None = None

    @staticmethod
    def coerce(value) -> "RunContext | None":
        """A bare RunInfo (library callers) becomes a context without slices."""
        if value is None or isinstance(value, RunContext):
            return value
        return RunContext(info=value)


def _valid_entry(entry) -> bool:
    if not isinstance(entry, dict):
        return False
    if not isinstance(entry.get("tier"), str) or not isinstance(entry.get("attempts"), list):
        return False
    return all(isinstance(a, dict) for a in entry["attempts"])


def load_dispatch_log(review_root: Path) -> dict | None:
    """`<review_root>/dispatch_log.json` as parsed; None when absent, and None
    with a stderr warning when unreadable or misshaped."""
    path = Path(review_root) / DISPATCH_LOG_NAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        print(f"WARNING: {DISPATCH_LOG_NAME} unreadable ({exc}); model attribution skipped",
              file=sys.stderr)
        return None
    slices = data.get("slices") if isinstance(data, dict) else None
    ok = (
        isinstance(data, dict)
        and data.get("schema_version") == 1
        and isinstance(slices, dict)
        and all(isinstance(k, str) and _valid_entry(v) for k, v in slices.items())
    )
    if not ok:
        print(f"WARNING: {DISPATCH_LOG_NAME} has an unexpected shape; model attribution skipped",
              file=sys.stderr)
        return None
    return data


def summarize(log: dict, parsed_slice_ids: set[str] | frozenset = frozenset()) -> RunSlicesSummary:
    """A journal outcome other than ok whose wave file exists and parses
    (`parsed_slice_ids`, the same check as `read_dispatch_gaps`) is `recovered`."""
    out: dict = {}
    for sid, e in log["slices"].items():
        attempts = [dict(a) for a in e["attempts"]]
        outcome = e.get("outcome")
        if outcome != "ok" and sid in parsed_slice_ids:
            outcome = RECOVERED
        out[sid] = {
            "tier": e["tier"],
            "requested_model": e.get("requested_model"),
            "model_known": bool(e.get("model_known")),
            "outcome": outcome,
            "fallback_used": any(a.get("kind") == "fallback" for a in attempts),
            "custom_template": bool(e.get("custom_template")),
            "attempts": attempts,
        }
    return RunSlicesSummary(slices=out)


def render_lines(summary: RunSlicesSummary) -> list[str]:
    """`## Run` bullets, one per tier."""
    lines = []
    for tier in summary.tiers():
        b = summary.tier_breakdown(tier)
        parts = []
        if b["requested"]:
            parts.append(f"{len(b['requested'])} on requested model {b['requested_model']}")
        if b["fallback"]:
            models = ", ".join(summary.fallback_models(b["fallback"])) or "unknown"
            parts.append(f"{len(b['fallback'])} saved by fallback model {models} "
                         f"({', '.join(b['fallback'])})")
        if b["unknown_model"]:
            parts.append(f"{len(b['unknown_model'])} via a custom command template, model unknown "
                         f"({', '.join(b['unknown_model'])})")
        if b["recovered"]:
            parts.append(f"{len(b['recovered'])} recovered after the dispatcher "
                         f"({', '.join(b['recovered'])})")
        if b["failed"]:
            parts.append(f"{len(b['failed'])} failed ({', '.join(b['failed'])})")
        lines.append(f"- Executed, {tier} tier: " + "; ".join(parts))
    return lines
