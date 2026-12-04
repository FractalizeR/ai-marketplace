#!/usr/bin/env python3
"""AD4 dispatch — external-process wave fan-out (≤6) + single-process role dispatch.

`dispatch_waves` launches one external worker per plan slice (≤6 concurrent),
classifies each as success/gap by a freshness-based protocol, and either raises
(strict) or writes `dispatch_gaps.json`. `dispatch_role` runs ONE process for a
single-writer role (recon) and reports presence of its role artifact.

Subprocess is the single injected seam (the `runner` callable, AD-2A2) — no test
spawns a real `codex`. Harness command shapes enter as command-builder
parameters (AD-2A3). Freshness (AD-2A8): planned slices' expected wave files are
deleted before fan-out so a stale prior-run file + a crashed worker is still a gap.

CLI:
    python3 <core_root>/bin/shared/dispatch.py --plan P.json
        --project-root P --review-root R --core-root C
        [--adapter A.json] [--worker-cmd-template "<tmpl>"] [--max-parallel 6] [--allow-gaps]
        | --role=recon --role-cmd-template "<tmpl>"
    The wave worker template is `worker_invocation` from the adapter (default: the bundle's
    `adapter.json`); `--worker-cmd-template` overrides it. There is no per-worker timeout
    flag: a safety ceiling (WORKER_SAFETY_CEILING_S) only guards against a hung process.
    The tier map is read only from `<review_root>/.model_map.json` (written by
    `frsr --models/--effort/--fallback`); there is no flag to point at another one.
    A model map carrying `fallback_model` re-runs a slice refused by the provider once with
    the adapter's `fallback_invocation`. `dispatch_log.json` records every attempt.
    `--pass N` (1|2) dispatches only the slices whose `pass` field equals N (absent = 1);
    without it the whole plan runs. dispatch_gaps.json keeps entries of slices of the
    full plan outside the current pass.
    Template fields: contracts.WAVE_TEMPLATE_FIELDS.
    exit 0 all present / 1 gaps (allow-gaps) / 2 error (incl. DispatchGapError in strict).

stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

# Engine invocation convention: put `.../bin` on sys.path for `from shared...`.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared.contracts import (  # noqa: E402
    WAVE_TEMPLATE_FIELDS,
    AdapterConfigError,
    DispatchConfigError,
    DispatchGapError,
    RoleCommandBuilder,
    Roots,
    Runner,
    RunResult,
    WaveCommandBuilder,
    template_field_names,
)
from shared.model_resolver import LABEL_TO_TIER, TierMap, load_persisted  # noqa: E402

MAX_PARALLEL_HARD_CAP = 6

# Hang guard only (3 h); a normal slice finishes far sooner.
WORKER_SAFETY_CEILING_S = 10800

# After killing a timed-out process group, how long to wait for its pipes to drain.
_POST_KILL_DRAIN_S = 5

DEFAULT_ADAPTER_PATH = Path(__file__).resolve().parents[3] / "adapter.json"

# Public provider text for a safety-filter refusal.
PROVIDER_REFUSAL_MARKERS = ("flagged for possible cybersecurity risk",)
_WAVE_BODY_MARKER = "<!-- wave_format:"

DISPATCH_LOG_NAME = "dispatch_log.json"

# role -> the single artifact whose fresh presence proves the role ran.
ROLE_ARTIFACT = {"recon": "CONTEXT.md"}


# ---------------------------------------------------------------------------
# Data carriers.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WaveResult:
    slice_id: str
    returncode: int | None
    output_present: bool
    gap_reason: str | None  # None | "timeout" | "refused" | "crash" | "missing_write"
    captured: str | None
    plan_index: int


@dataclass(frozen=True)
class DispatchReport:
    results: list  # list[WaveResult], sorted by plan_index
    gaps: list  # list[WaveResult]
    all_present: bool


@dataclass(frozen=True)
class RoleResult:
    role: str
    returncode: int | None
    output_present: bool
    captured: str | None


# ---------------------------------------------------------------------------
# Path helpers (single source of truth for locations).
# ---------------------------------------------------------------------------


def wave_output_path(roots: Roots, slice_id: str) -> Path:
    return roots.review_root / "waves" / f"{slice_id}.md"


def capture_path(roots: Roots, slice_id: str) -> Path | None:
    """Single source of the {capture} location; None if no capture_dir."""
    if roots.capture_dir is None:
        return None
    return roots.capture_dir / f"{slice_id}.capture.txt"


def slice_config_path(roots: Roots, slice_id: str) -> Path:
    """Single source of the per-slice {slice_config} location (L5)."""
    return roots.review_root / "waves" / f"{slice_id}.slice.json"


def _role_artifact_path(roots: Roots, role: str) -> Path:
    return roots.review_root / ROLE_ARTIFACT[role]


# ---------------------------------------------------------------------------
# Default runner (thin stdlib wrapper; tests inject a fake).
# ---------------------------------------------------------------------------


def _kill_group(proc) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        # The group could not be signalled (e.g. EPERM): at least stop the child.
        try:
            proc.kill()
        except OSError:
            pass


def default_runner(argv, timeout):  # pragma: no cover - thin stdlib wrapper
    """Run a child process in its own session; on timeout kill the whole process
    group (returncode None).

    A spawn failure (missing/unspawnable binary → OSError) becomes a non-zero
    `RunResult`, NOT a raised exception, so `dispatch_waves` classifies that slice
    as a `crash` gap instead of aborting the whole batch (AD-2A6/E13, review H1).

    `stdin=DEVNULL` is mandatory: a fanned-out worker is non-interactive, and
    `codex exec` (0.142+) reads *additional* prompt input from stdin — inheriting a
    non-EOF orchestrator stdin makes every worker block forever (verified live, 3C).

    A grandchild that left the group and still holds the pipes must not hang the
    reader: after the kill the drain is bounded, then the pipes are closed.
    """
    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    except OSError as exc:
        return RunResult(returncode=127, stdout="", stderr=str(exc), timed_out=False)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _kill_group(proc)
        partial_out = exc.stdout if isinstance(exc.stdout, str) else ""
        partial_err = exc.stderr if isinstance(exc.stderr, str) else ""
        try:
            out, err = proc.communicate(timeout=_POST_KILL_DRAIN_S)
            partial_out, partial_err = out or partial_out, err or partial_err
        except subprocess.TimeoutExpired:
            for pipe in (proc.stdout, proc.stderr):
                try:
                    if pipe is not None:
                        pipe.close()
                except OSError:
                    pass
            partial_out = partial_err = ""
        try:
            proc.wait(timeout=_POST_KILL_DRAIN_S)
        except subprocess.TimeoutExpired:
            pass
        return RunResult(returncode=None, stdout=partial_out, stderr=partial_err,
                         timed_out=True)
    return RunResult(
        returncode=proc.returncode,
        stdout=out or "",
        stderr=err or "",
        timed_out=False,
    )


# ---------------------------------------------------------------------------
# Atomic write helper.
# ---------------------------------------------------------------------------


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Per-slice config.
# ---------------------------------------------------------------------------


def write_per_slice_config(slice: Mapping, roots: Roots) -> Path:
    """Write <review_root>/waves/<slice_id>.slice.json carrying the full slice
    content the CLI fields can't (checklists/target_files/themes/...). Restores
    the parent §4 {slice_config} placeholder. Atomic."""
    slice_id = slice["slice_id"]
    path = slice_config_path(roots, slice_id)
    payload = {
        k: slice.get(k)
        for k in (
            "slice_id",
            "wave_id",
            "themes",
            "checklists",
            "relevant_section_paths",
            "entry_points_in_scope",
            "target_files",
            "model",
            "mode",
        )
        if k in slice
    }
    _atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return path


# ---------------------------------------------------------------------------
# Gaps file.
# ---------------------------------------------------------------------------


def _gap_entry(g) -> dict:
    return {"slice_id": g.slice_id, "reason": g.gap_reason, "returncode": g.returncode}


def write_dispatch_gaps(gaps: list, path: Path) -> None:
    """Write JSON list [{slice_id, reason, returncode}] in plan_index order. Atomic."""
    ordered = sorted(gaps, key=lambda g: g.plan_index)
    _write_gap_entries([_gap_entry(g) for g in ordered], path)


def _write_gap_entries(entries: list, path: Path) -> None:
    _atomic_write_text(Path(path), json.dumps(entries, indent=2) + "\n")


def merge_dispatch_gaps(old: list, current_gaps: list, plan_ids: set, pass_ids: set) -> list:
    """Gap entries (dicts) after a pass: old entries of slices in the full plan but
    outside this pass, then this pass's gaps. Entries of slices absent from the plan
    are dropped. Empty result means the file must be removed."""
    carried_ids = set(plan_ids) - set(pass_ids)
    kept = [
        e for e in old
        if isinstance(e, dict) and e.get("slice_id") in carried_ids
    ]
    ordered = sorted(current_gaps, key=lambda g: g.plan_index)
    return kept + [_gap_entry(g) for g in ordered]


def _read_old_gaps(path: Path) -> list:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else []


# ---------------------------------------------------------------------------
# Execution journal.
# ---------------------------------------------------------------------------


def build_dispatch_log_entry(slice: Mapping, tier: str, tier_map: TierMap,
                             template: str | None, attempts: list,
                             custom_template: bool = False,
                             custom_adapter: bool = False) -> dict:
    """One `dispatch_log.json` slice entry. `model_known` is whether the template
    passes `{model}` at all (an override without it runs whatever the CLI default is)."""
    return {
        "tier": tier,
        "requested_model": getattr(tier_map, tier),
        "model_known": bool(template) and "{model}" in template,
        "custom_template": bool(custom_template),
        "custom_adapter": bool(custom_adapter),
        "fallback_model_configured": tier_map.fallback_model or None,
        "pass": slice.get("pass", 1),
        "attempts": list(attempts),
        "outcome": attempts[-1]["outcome"] if attempts else None,
    }


def merge_dispatch_log(path: Path, plan_ids: set, entries: dict) -> None:
    """Replace the entries of the slices run now, keep the other passes' entries of
    the full plan, drop slices the plan no longer has. Empty result removes the file."""
    try:
        old = json.loads(Path(path).read_text(encoding="utf-8")).get("slices", {})
    except (OSError, ValueError, AttributeError):
        old = {}
    if not isinstance(old, dict):
        old = {}
    merged = {k: v for k, v in old.items() if k in plan_ids and k not in entries}
    merged.update(entries)
    if merged:
        _atomic_write_text(
            Path(path),
            json.dumps({"schema_version": 1, "slices": merged}, indent=2, sort_keys=True) + "\n",
        )
    elif Path(path).exists():
        Path(path).unlink()


# ---------------------------------------------------------------------------
# Classification.
# ---------------------------------------------------------------------------


_EPILOGUE_NUMBER_RE = re.compile(r"^[0-9,\s]+$")


def _is_epilogue(line: str) -> bool:
    return (line == "tokens used" or line.startswith("Warning: no last agent message")
            or bool(_EPILOGUE_NUMBER_RE.match(line)))


def _final_report_line(result: RunResult) -> str:
    """codex's final report line: the last line of stderr (of stdout only when stderr
    is empty) after dropping blank lines and the epilogue codex prints once the error
    is out (`tokens used`, the token count, `Warning: no last agent message; ...`).
    Nothing further up is looked at: it may be echoed tool output."""
    text = result.stderr if (result.stderr or "").strip() else result.stdout
    for raw in reversed((text or "").splitlines()):
        line = raw.strip()
        if line and not _is_epilogue(line):
            return line
    return ""


def classify_refusal(result: RunResult, capture: Path | None) -> str | None:
    """Provider-refusal detection for an attempt that left no fresh wave file.

    "refused": non-zero exit, a refusal marker in the final report line
    (`_final_report_line`, which must start with `ERROR:`), and a capture that is
    empty or carries no wave body (a wave body means the slice is recoverable by the
    safety net). "unconfirmed": a marker somewhere, but not all of those conditions
    (e.g. project text quoted by a tool before an unrelated final error, or exit 0).
    None: no marker."""
    streams = (result.stderr or "", result.stdout or "")
    anywhere = any(m in t for t in streams for m in PROVIDER_REFUSAL_MARKERS)
    if not anywhere:
        return None
    final = _final_report_line(result)
    in_tail = final.startswith("ERROR:") and any(m in final for m in PROVIDER_REFUSAL_MARKERS)
    failed = result.returncode is not None and result.returncode != 0
    body = False
    if capture is not None:
        try:
            body = _WAVE_BODY_MARKER in capture.read_text(encoding="utf-8", errors="replace")
        except OSError:
            body = False
    if in_tail and failed and not result.timed_out and not body:
        return "refused"
    return "unconfirmed"


def _classify_reason(result: RunResult, output_present: bool, refused: bool = False) -> str | None:
    """AD-2A6 two-step. Caller already handled fresh-present-wins; this is only
    reached when the wave file is NOT fresh-present. Order:
    timeout > refused > crash > missing_write."""
    if output_present:
        return None
    if result.timed_out:
        return "timeout"
    if refused:
        return "refused"
    if result.returncode is None or result.returncode != 0:
        return "crash"
    return "missing_write"


# ---------------------------------------------------------------------------
# Wave fan-out.
# ---------------------------------------------------------------------------


def dispatch_waves(
    plan: list,
    tier_map: TierMap,
    *,
    roots: Roots,
    command_builder: WaveCommandBuilder,
    runner: Runner,
    max_parallel: int = 6,
    strict: bool = True,
    timeout=None,
    gaps_path: Path | None = None,
    plan_ids: set | None = None,
    fallback_builder: WaveCommandBuilder | None = None,
    fallback_model: str | None = None,
    template: str | None = None,
    fallback_template: str | None = None,
    custom_template: bool = False,
    custom_adapter: bool = False,
    log_path: Path | None = None,
) -> DispatchReport:
    """Fan out one worker per slice (≤6 concurrent) and classify gaps.

    `plan` is what runs now (one pass); `plan_ids` are the slice ids of the full plan
    (default: the ids in `plan`), used to carry over gap entries of other passes.

    A slice refused by the provider is re-run once with `fallback_builder` and
    `fallback_model` (same pool thread). `template` / `fallback_template` are the
    command templates behind the builders: they feed the journal and decide whether
    dispatch itself writes the result stdout to the capture file (a template without
    `{capture}` cannot write it). With `template=None` the builder owns the capture."""
    waves_dir = roots.review_root / "waves"
    waves_dir.mkdir(parents=True, exist_ok=True)
    if roots.capture_dir is not None:
        roots.capture_dir.mkdir(parents=True, exist_ok=True)

    # Build every argv before touching the pass's files, so a bad label or template
    # fails without deleting any wave/capture file.
    tasks: list = []
    for idx, slice in enumerate(plan):
        slice_id = slice["slice_id"]
        label = slice["model"]
        tier = LABEL_TO_TIER.get(label)
        if tier is None:
            raise DispatchConfigError(slice_id, label, list(LABEL_TO_TIER.keys()))
        model_id = getattr(tier_map, tier)
        cap = capture_path(roots, slice_id)
        argv = list(command_builder(slice, model_id, roots, cap))
        fb_argv = None
        if fallback_builder is not None and fallback_model:
            fb_argv = list(fallback_builder(slice, fallback_model, roots, cap))
        tasks.append((idx, slice, tier, argv, fb_argv))

    # AD-2A8 freshness: establish a clean slate for the PLANNED slices.
    for slice in plan:
        write_per_slice_config(slice, roots)
        wp = wave_output_path(roots, slice["slice_id"])
        if wp.exists():
            wp.unlink()
        # A fixed-name capture left by an earlier run would be "recovered" later.
        cp = capture_path(roots, slice["slice_id"])
        if cp is not None and cp.exists():
            cp.unlink()

    workers = max(1, min(max_parallel, MAX_PARALLEL_HARD_CAP))
    primary_effort = tier_map.effort if template and "{effort_args}" in template else None

    def _invoke(argv, tmpl, cap):
        # Defensive: a non-conforming runner that RAISES (e.g. a live runner that
        # forgot to trap a spawn error) must not abort the whole batch — turn it
        # into a crash RunResult so this slice becomes a gap (review H1).
        try:
            result = runner(argv, timeout)
        except Exception as exc:  # noqa: BLE001 - isolate one slice's failure
            result = RunResult(returncode=127, stdout="", stderr=str(exc), timed_out=False)
        if tmpl is not None and "{capture}" not in tmpl and cap is not None:
            try:
                cap.parent.mkdir(parents=True, exist_ok=True)
                cap.write_text(result.stdout or "", encoding="utf-8")
            except OSError:
                pass
        return result

    def _judge(result, slice_id):
        """-> (output_present, reason, marker_unconfirmed)"""
        present = wave_output_path(roots, slice_id).exists()
        if present:
            return True, None, False
        verdict = classify_refusal(result, capture_path(roots, slice_id))
        reason = _classify_reason(result, False, refused=(verdict == "refused"))
        return False, reason, verdict == "unconfirmed"

    def _attempt_record(kind, model, effort, result, present, reason, unconfirmed):
        rec = {
            "kind": kind,
            "model": model,
            "effort": effort,
            "returncode": result.returncode,
            "outcome": "ok" if present else reason,
        }
        if unconfirmed:
            rec["refusal_marker_unconfirmed"] = True
        return rec

    def _run_one(task):
        idx, slice, tier, argv, fb_argv = task
        slice_id = slice["slice_id"]
        cap = capture_path(roots, slice_id)
        result = _invoke(argv, template, cap)
        present, reason, unconfirmed = _judge(result, slice_id)
        attempts = [_attempt_record("primary", getattr(tier_map, tier), primary_effort,
                                    result, present, reason, unconfirmed)]
        if reason == "refused" and fb_argv is not None:
            if cap is not None and cap.exists():
                cap.unlink()
            result = _invoke(fb_argv, fallback_template, cap)
            present, reason, unconfirmed = _judge(result, slice_id)
            attempts.append(_attempt_record("fallback", fallback_model, None,
                                            result, present, reason, unconfirmed))
        return idx, slice, tier, result, present, reason, attempts

    outcomes: dict = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for out in pool.map(_run_one, tasks):
            outcomes[out[0]] = out

    results: list[WaveResult] = []
    gaps: list[WaveResult] = []
    log_entries: dict = {}
    for idx, slice, tier, _argv, _fb in tasks:
        _, _, _, result, output_present, gap_reason, attempts = outcomes[idx]
        slice_id = slice["slice_id"]
        wr = WaveResult(
            slice_id=slice_id,
            returncode=result.returncode,
            output_present=output_present,
            gap_reason=gap_reason,
            captured=(result.stdout or None),
            plan_index=idx,
        )
        results.append(wr)
        if gap_reason is not None:
            gaps.append(wr)
        log_entries[slice_id] = build_dispatch_log_entry(
            slice, tier, tier_map, template, attempts, custom_template,
            custom_adapter)

    results.sort(key=lambda r: r.plan_index)
    gaps.sort(key=lambda r: r.plan_index)
    report = DispatchReport(results=results, gaps=gaps, all_present=(not gaps))

    pass_ids = {s["slice_id"] for s in plan}
    full_ids = (set(plan_ids) if plan_ids is not None else pass_ids) | pass_ids
    try:
        merge_dispatch_log(log_path or (roots.review_root / DISPATCH_LOG_NAME),
                           full_ids, log_entries)
    except OSError as exc:
        print(f"warning: could not write {DISPATCH_LOG_NAME}: {exc}", file=sys.stderr)

    # Reconcile the on-disk gaps file with THIS run regardless of `strict`, so a
    # later clean run can't leave a stale dispatch_gaps.json that makes dedupe
    # mark a healthy report INCOMPLETE (review M1). strict+gaps raises (and leaves
    # any pre-existing file for forensics); a clean run removes a stale file.
    target = gaps_path or (roots.review_root / "dispatch_gaps.json")
    if gaps and strict:
        raise DispatchGapError(gaps)
    merged = merge_dispatch_gaps(_read_old_gaps(target), gaps, full_ids, pass_ids)
    if merged:
        _write_gap_entries(merged, target)
    elif target.exists():
        target.unlink()
    return report


# ---------------------------------------------------------------------------
# Role dispatch (single process).
# ---------------------------------------------------------------------------


def dispatch_role(
    role: str,
    *,
    command_builder: RoleCommandBuilder,
    runner: Runner,
    roots: Roots,
    timeout=None,
) -> RoleResult:
    """Run ONE external process for a single-writer role; presence = role artifact."""
    if role not in ROLE_ARTIFACT:
        raise DispatchConfigError(role, role, list(ROLE_ARTIFACT.keys()))
    artifact_path = _role_artifact_path(roots, role)
    # Built before the stale artifact is removed, so a bad template deletes nothing.
    argv = list(command_builder(role, roots))

    # Freshness for roles: remove a stale artifact before the run.
    if artifact_path.exists():
        artifact_path.unlink()
    # The recon command writes its `codex exec -o` capture here; codex exits 1 at
    # once when the directory is missing, which a fresh review root never has.
    if roots.capture_dir is not None:
        roots.capture_dir.mkdir(parents=True, exist_ok=True)

    result = runner(argv, timeout)
    output_present = artifact_path.exists()

    return RoleResult(
        role=role,
        returncode=result.returncode,
        output_present=output_present,
        captured=(result.stdout or None),
    )


# ---------------------------------------------------------------------------
# CLI command-builder factories.
# ---------------------------------------------------------------------------


def _template_tokens(template: str, label: str) -> list:
    """shlex tokens of a command template; AdapterConfigError on bad quoting or no command."""
    try:
        tokens = shlex.split(template)
    except ValueError as exc:
        raise AdapterConfigError(f"{label}: cannot split into arguments: {exc}") from exc
    if not tokens or not tokens[0].strip():
        raise AdapterConfigError(f"{label}: empty command")
    return tokens


def _format_template(template: str, fields: dict) -> list:
    """Split the template into argv first, then format each token, so a value never
    re-tokenises (a path with a space or a quote stays one argument). A list-valued
    field standing alone as a token expands to zero or more arguments."""
    argv: list = []
    for token in _template_tokens(template, "command template"):
        try:
            names = template_field_names(token)
        except ValueError as exc:
            raise AdapterConfigError(f"command template token {token!r}: {exc}") from exc
        if len(names) == 1 and token == "{%s}" % next(iter(names)):
            value = fields.get(next(iter(names)))
            if isinstance(value, (list, tuple)):
                argv.extend(str(v) for v in value)
                continue
        safe = {k: (" ".join(map(str, v)) if isinstance(v, (list, tuple))
                    else "" if v is None else str(v)) for k, v in fields.items()}
        try:
            argv.append(token.format(**safe))
        except (KeyError, IndexError, ValueError) as exc:
            raise AdapterConfigError(f"command template token {token!r}: {exc!r}") from exc
    if not argv or not argv[0].strip():
        raise AdapterConfigError("command template yields an empty command")
    return argv


def make_wave_command_builder(template: str, effort: str | None = None) -> WaveCommandBuilder:
    """`effort` becomes `{effort_args}` (`-c model_reasoning_effort=<x>`; empty when None)."""
    effort_args = ["-c", f"model_reasoning_effort={effort}"] if effort else []

    def builder(slice: Mapping, model_id: str, roots: Roots, cap: Path | None):
        fields = {
            "model": model_id,
            "project_root": roots.project_root,
            "review_root": roots.review_root,
            "core_root": roots.core_root,
            "slice_id": slice["slice_id"],
            "capture": cap if cap is not None else "",
            "slice_config": slice_config_path(roots, slice["slice_id"]),
            "mode": slice.get("mode") or "project",
            "effort_args": effort_args,
        }
        return _format_template(template, fields)

    return builder


def validate_wave_template(template: str, label: str) -> None:
    """AdapterConfigError unless the template splits into a command and every
    placeholder is in WAVE_TEMPLATE_FIELDS."""
    _template_tokens(template, label)
    try:
        names = template_field_names(template)
    except ValueError as exc:
        raise AdapterConfigError(f"{label}: malformed template: {exc}") from exc
    unknown = sorted(names - WAVE_TEMPLATE_FIELDS)
    if unknown:
        raise AdapterConfigError(
            f"{label}: unknown placeholder(s) {unknown}; allowed: {sorted(WAVE_TEMPLATE_FIELDS)}")


def load_adapter(path: Path) -> dict:
    """Read adapter.json and validate the wave templates it carries."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise AdapterConfigError(f"cannot read adapter {path}: {exc}") from exc
    except ValueError as exc:
        raise AdapterConfigError(f"adapter {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise AdapterConfigError(f"adapter {path} is not a JSON object")
    for key in ("worker_invocation", "fallback_invocation"):
        if key in data:
            if not isinstance(data[key], str) or not data[key].strip():
                raise AdapterConfigError(f"adapter {path}: {key} must be a non-empty string")
            validate_wave_template(data[key], f"adapter {key}")
    return data


def make_role_command_builder(template: str) -> RoleCommandBuilder:
    def builder(role: str, roots: Roots):
        fields = {
            "model": "",
            "project_root": roots.project_root,
            "review_root": roots.review_root,
            "core_root": roots.core_root,
            "slice_id": role,
            "capture": "",
            "slice_config": "",
            "role": role,
        }
        return _format_template(template, fields)

    return builder


# ---------------------------------------------------------------------------
# CLI.
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None, *, runner: Runner | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Dispatch security review waves / roles", allow_abbrev=False)
    parser.add_argument("--plan", type=Path, default=None, help="plan JSON (list of slices)")
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--review-root", type=Path, required=True)
    parser.add_argument("--core-root", type=Path, required=True)
    parser.add_argument("--capture-dir", type=Path, default=None)
    parser.add_argument("--adapter", type=Path, default=None,
                        help=f"adapter.json with worker_invocation (default: {DEFAULT_ADAPTER_PATH})")
    parser.add_argument("--worker-cmd-template", default=None,
                        help="override the adapter's worker_invocation")
    parser.add_argument("--role-cmd-template", default=None)
    parser.add_argument("--role", default=None, choices=sorted(ROLE_ARTIFACT.keys()))
    parser.add_argument("--max-parallel", type=int, default=6)
    parser.add_argument("--allow-gaps", action="store_true")
    parser.add_argument("--pass", dest="pass_no", type=int, choices=(1, 2), default=None,
                        help="dispatch only slices of this pass (absent field = 1)")
    args = parser.parse_args(argv)

    run = runner if runner is not None else default_runner
    # Absolute roots: the fallback's write permission rule is an absolute-path pattern.
    def _abs(p):
        return Path(os.path.abspath(p)) if p is not None else None

    review_root = _abs(args.review_root)
    roots = Roots(
        project_root=_abs(args.project_root),
        review_root=review_root,
        core_root=_abs(args.core_root),
        capture_dir=_abs(args.capture_dir) or (review_root / "captures"),
    )

    if args.role is not None:
        if not args.role_cmd_template:
            print("Error: --role requires --role-cmd-template", file=sys.stderr)
            return 2
        builder = make_role_command_builder(args.role_cmd_template)
        try:
            result = dispatch_role(
                args.role, command_builder=builder, runner=run, roots=roots,
                timeout=WORKER_SAFETY_CEILING_S,
            )
        except AdapterConfigError as exc:
            print(f"Error: --role-cmd-template: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({
            "role": result.role,
            "returncode": result.returncode,
            "output_present": result.output_present,
        }, indent=2))
        return 0 if result.output_present else 1

    # Wave dispatch.
    if not args.plan:
        print("Error: wave dispatch needs --plan", file=sys.stderr)
        return 2
    try:
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        if not isinstance(plan, list):
            print("Error: plan root is not a list", file=sys.stderr)
            return 2
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error: could not load inputs: {exc}", file=sys.stderr)
        return 2
    tier_map = load_persisted(review_root)
    if tier_map is None:
        print(f"Error: {review_root / '.model_map.json'} is not a usable tier map; "
              f"run frsr --models high=<id>,fast=<id> to write one",
              file=sys.stderr)
        return 2

    if args.pass_no is None and any(
        isinstance(s, Mapping) and s.get("pass", 1) == 2 for s in plan
    ):
        print("Error: plan has pass-2 slices; dispatch --pass 1, run the safety net, "
              "then --pass 2", file=sys.stderr)
        return 2

    full_ids = {s["slice_id"] for s in plan}
    if args.pass_no is not None:
        plan = [s for s in plan if s.get("pass", 1) == args.pass_no]

    custom_adapter = False

    # Templates are resolved and validated before dispatch_waves deletes any file.
    template = args.worker_cmd_template
    fallback_template = None
    try:
        adapter = None
        if template is None or tier_map.fallback_model:
            adapter_path = args.adapter or DEFAULT_ADAPTER_PATH
            adapter = load_adapter(adapter_path)
            custom_adapter = adapter_path.resolve() != DEFAULT_ADAPTER_PATH.resolve()
        if template is None:
            template = adapter.get("worker_invocation")
            if not template:
                raise AdapterConfigError("adapter has no worker_invocation; "
                                         "pass --worker-cmd-template")
        else:
            validate_wave_template(template, "--worker-cmd-template")
        if tier_map.fallback_model:
            fallback_template = adapter.get("fallback_invocation")
            if not fallback_template:
                raise AdapterConfigError("model map sets fallback_model but the adapter has "
                                         "no fallback_invocation")
    except AdapterConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    builder = make_wave_command_builder(template, tier_map.effort)
    fallback_builder = (make_wave_command_builder(fallback_template)
                        if fallback_template else None)
    try:
        report = dispatch_waves(
            plan,
            tier_map,
            roots=roots,
            command_builder=builder,
            runner=run,
            max_parallel=args.max_parallel,
            strict=not args.allow_gaps,
            timeout=WORKER_SAFETY_CEILING_S,
            plan_ids=full_ids,
            fallback_builder=fallback_builder,
            fallback_model=tier_map.fallback_model,
            template=template,
            fallback_template=fallback_template,
            custom_template=args.worker_cmd_template is not None,
            custom_adapter=custom_adapter,
        )
    except (DispatchConfigError, AdapterConfigError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except DispatchGapError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps({
        "all_present": report.all_present,
        "results": len(report.results),
        "gaps": [g.slice_id for g in report.gaps],
    }, indent=2))
    return 0 if report.all_present else 1


if __name__ == "__main__":
    sys.exit(main())
