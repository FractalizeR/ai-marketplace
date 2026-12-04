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

    def final_attempt(self, slice_id: str) -> dict | None:
        """The attempt that decided the slice: the last `ok` one, else the last."""
        attempts = self.slices[slice_id]["attempts"]
        for a in reversed(attempts):
            if a.get("outcome") == "ok":
                return a
        return attempts[-1] if attempts else None

    def attempt_model(self, slice_id: str, attempt: dict | None) -> str | None:
        """The model an attempt ran on. A primary attempt without `{model}` in
        the template ran on whatever the template says, so it is unknown; a
        fallback attempt always names its model."""
        if not attempt:
            return None
        if attempt.get("kind") != "fallback" and not self.slices[slice_id]["model_known"]:
            return None
        return attempt.get("model") or None

    def final_model(self, slice_id: str) -> str | None:
        return self.attempt_model(slice_id, self.final_attempt(slice_id))

    def category(self, slice_id: str) -> str:
        s = self.slices[slice_id]
        if s["outcome"] == RECOVERED:
            return "recovered"
        if s["outcome"] != "ok":
            return "failed"
        final = self.final_attempt(slice_id)
        if final and final.get("kind") == "fallback":
            return "fallback"
        if not s["model_known"]:
            return "unknown_model"
        return "requested"

    def tier_breakdown(self, tier: str) -> dict:
        """{category: [slice ids]} for one tier, plus `requested_model` and
        `requested_models` ({actual model: [slice ids]} of the `requested` ones)."""
        out: dict = {c: [] for c in _CATEGORIES}
        requested = None
        by_model: dict = {}
        for sid in sorted(self.slices):
            s = self.slices[sid]
            if s["tier"] != tier:
                continue
            requested = requested or s["requested_model"]
            cat = self.category(sid)
            out[cat].append(sid)
            if cat == "requested":
                model = self.final_model(sid) or s["requested_model"] or "unknown"
                by_model.setdefault(model, []).append(sid)
        out["requested_model"] = requested
        out["requested_models"] = by_model
        return out

    def fallback_models(self, ids: list[str]) -> list[str]:
        models: list[str] = []
        for sid in ids:
            m = self.final_model(sid)
            if m and m not in models:
                models.append(m)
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


def _opt_str(v) -> bool:
    return v is None or isinstance(v, str)


def _valid_attempt(a) -> bool:
    if not isinstance(a, dict):
        return False
    rc = a.get("returncode")
    return (
        a.get("kind") in ("primary", "fallback")
        and isinstance(a.get("outcome"), str)
        and _opt_str(a.get("model"))
        and _opt_str(a.get("effort"))
        and (rc is None or (isinstance(rc, int) and not isinstance(rc, bool)))
    )


def _valid_entry(entry) -> bool:
    if not isinstance(entry, dict):
        return False
    if not isinstance(entry.get("tier"), str) or not isinstance(entry.get("attempts"), list):
        return False
    if not (_opt_str(entry.get("requested_model")) and _opt_str(entry.get("outcome"))
            and _opt_str(entry.get("fallback_model_configured"))):
        return False
    return all(_valid_attempt(a) for a in entry["attempts"])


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
            "custom_adapter": bool(e.get("custom_adapter")),
            "attempts": attempts,
        }
        if "fallback_model_configured" in e:
            out[sid]["fallback_model_configured"] = e["fallback_model_configured"] or None
    return RunSlicesSummary(slices=out)


def render_lines(summary: RunSlicesSummary) -> list[str]:
    """`## Run` bullets, one per tier."""
    lines = []
    for tier in summary.tiers():
        b = summary.tier_breakdown(tier)
        parts = []
        for model, ids in b["requested_models"].items():
            same = all(summary.slices[i]["requested_model"] == model for i in ids)
            parts.append(f"{len(ids)} on {'requested ' if same else ''}model {model}")
        if b["fallback"]:
            models = ", ".join(summary.fallback_models(b["fallback"])) or "unknown"
            parts.append(f"{len(b['fallback'])} saved by fallback model {models} "
                         f"({', '.join(b['fallback'])})")
        if b["unknown_model"]:
            parts.append(f"{len(b['unknown_model'])} via a custom command template, model unknown "
                         f"({', '.join(b['unknown_model'])})")
        if b["recovered"]:
            last = ", ".join(f"{i}={summary.final_model(i) or 'unknown'}" for i in b["recovered"])
            parts.append(f"{len(b['recovered'])} recovered after the dispatcher "
                         f"({', '.join(b['recovered'])}), last attempt models: {last}")
        if b["failed"]:
            parts.append(f"{len(b['failed'])} failed ({', '.join(b['failed'])})")
        adapter_ids = [i for i in sorted(summary.slices)
                       if summary.slices[i]["tier"] == tier and summary.slices[i]["custom_adapter"]]
        if adapter_ids:
            parts.append(f"{len(adapter_ids)} via a non-default adapter ({', '.join(adapter_ids)})")
        lines.append(f"- Executed, {tier} tier: " + "; ".join(parts))
    fb = _fallback_configured_line(summary)
    if fb:
        lines.append(fb)
    return lines


def _fallback_configured_line(summary: RunSlicesSummary) -> str | None:
    """The tier map's fallback at dispatch time. A journal written before the key
    existed is `unknown`, not `none`; entries that disagree are listed per value."""
    groups: dict = {}
    for sid in sorted(summary.slices):
        s = summary.slices[sid]
        label = "unknown" if "fallback_model_configured" not in s else (
            s["fallback_model_configured"] or "none")
        groups.setdefault(label, []).append(sid)
    if not groups:
        return None
    if len(groups) == 1:
        return f"- Fallback model configured: {next(iter(groups))}"
    parts = ", ".join(f"{label} ({len(ids)} slices)" for label, ids in sorted(groups.items()))
    return f"- Fallback model configured: differs between slices: {parts}"
