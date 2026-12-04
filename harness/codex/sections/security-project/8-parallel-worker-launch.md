<!-- source-sha256: a7922f402d31f1d1771ab692f814e95303fdbaf2c1f4ec657e299e4817ea544e -->
### 8. Parallel worker launch

Codex has no named agents and no in-process subagent fan-out — each wave runs as its own external worker process that **reads and follows** the bundled worker agent file (`agents/security.md` under the shared core). The shared dispatcher (`shared/dispatch.py`, `dispatch_waves`) launches one worker per plan slice, **≤6 concurrent** (`ThreadPoolExecutor`, hard-capped), and enforces the wave-file contract: each worker writes its findings to `<REVIEW_ROOT>/waves/<slice_id>.md`.

The plan runs in **two passes**, by the slices' `pass` field (step 7). Pass 2 is the `WSWEEP_PART<n>` slices: their workers read the finding headers of the pass-1 wave files on disk, so pass 2 starts only after pass 1 is fully settled. Each pass is **one** dispatcher call with `--pass <n>` — the dispatcher picks that pass's slices from the plan (a slice without `pass` is pass 1) and batches them internally (`max_parallel=6`), so you do not split batches by hand. A call without `--pass` is refused (exit 2) for a plan that has `pass: 2` slices.

**Pass 1:**

```bash
python3 ${FR_SECURITY_CORE_ROOT}/bin/shared/dispatch.py \
  --plan "<REVIEW_ROOT>/waves_plan.json" \
  --pass 1 \
  --project-root "<PROJECT_ROOT>" \
  --review-root "<REVIEW_ROOT>" \
  --core-root "${FR_SECURITY_CORE_ROOT}" \
  --max-parallel 6 \
  --capture-dir "<REVIEW_ROOT>/captures" \
  --allow-gaps
```

**Barrier.** Exit 0 (every pass-1 wave file present) or exit 1 (gaps recorded, JSON result printed) → do step 9 for every pass-1 slice — read the result, recover wave files from captures — and only then launch pass 2. Exit 1 here is not fatal: a pass-1 gap does not block pass 2, the second pass just sees fewer headers. Exit 2 (configuration error, e.g. an unreadable plan or a missing or unusable `<REVIEW_ROOT>/.model_map.json`) → stop and show the error.

**Pass 2** — only when the plan has `pass: 2` slices (`--quick` / `--no-sweep` leave none); afterwards do step 9 for its slices:

```bash
python3 ${FR_SECURITY_CORE_ROOT}/bin/shared/dispatch.py \
  --plan "<REVIEW_ROOT>/waves_plan.json" \
  --pass 2 \
  --project-root "<PROJECT_ROOT>" \
  --review-root "<REVIEW_ROOT>" \
  --core-root "${FR_SECURITY_CORE_ROOT}" \
  --max-parallel 6 \
  --capture-dir "<REVIEW_ROOT>/captures" \
  --allow-gaps
```

**Do not build the worker command.** The dispatcher takes the worker command from the bundle's `adapter.json` (`worker_invocation`: `codex exec` with the tier model, the reasoning effort from the tier map, `-C {project_root}`, `--add-dir {review_root}` for the wave-file write outside `project_root`, `-o {capture}` for the safety net, and the read-follow prompt). Never pass a `--worker-cmd-template` override, never pass `--timeout`, and never rewrite, shorten or "soften" the worker command or its prompt — not to work around a refusal, a timeout or anything else. The slice inputs reach the worker through the per-slice config file the dispatcher writes from the plan.

**The model map, reasoning effort and fallback model are the operator's decision** (`frsr --models/--effort/--fallback`, saved in `<REVIEW_ROOT>/.model_map.json`, which the dispatcher reads by itself). Never copy, edit or pass another map or adapter, and never drop the fallback from a copy.

**Provider refusals are the dispatcher's business.** When a worker's output tail shows the provider refusing the task, the dispatcher classifies the slice as `refused` and, if a fallback worker is configured in the adapter (the adapter always carries `fallback_invocation`; the fallback is enabled by `fallback_model` in the tier map, set with `frsr --fallback`), re-runs that slice with it on its own. Do nothing yourself: no retries, no rephrased prompt, no manual re-launch. What the dispatcher could not save shows up as a gap (step 9).

`--allow-gaps` is **required** on both calls, not optional: in strict mode a single crashed or timed-out worker raises `DispatchGapError` (exit 2) *before* the JSON result or `dispatch_gaps.json` is written, and a blind re-run of that pass would then delete the pass's already-written wave files (freshness protocol) and redo all its workers. With `--allow-gaps` the gap is recorded instead (exit 1), the JSON result is printed, and step 9 reconciles it.

**Model tiering carries over as `-m {model}` per external process, not as a distinct agent per tier** (Codex has none). The dispatcher reads each slice's `"model"` field from the plan (`opus`/`sonnet`), maps it through the resolved `{high, fast}` tier map (`LABEL_TO_TIER = {opus→high, sonnet→fast}`) in `<REVIEW_ROOT>/.model_map.json`, and substitutes the concrete model id into `{model}`. Trust-boundary waves (W1/W2/W6 → opus → high), the recon-gap follow-up (WGAP → opus → high), the backward and second-pass waves (WBACK/WSWEEP → opus → high) and mechanical data-flow waves (W3/W4/W5/W∞ → sonnet → fast) thus run on the right tier per process. `--all-opus` is honored upstream by `plan_waves.py`, which already wrote `opus` into the W4/W5/W∞ slices' `"model"` (W3 stays `sonnet`; WBACK and WSWEEP are `opus` either way).

`project_root` and `core_root` are forwarded **absolute** (per the Step 0.4 invariant) so each worker resolves `target_files` / `entry_points_in_scope` / paths inside `CONTEXT.md` correctly when `project_root != cwd` (composite repos). Each slice's full inputs (`relevant_section_paths`, `checklists`, `entry_points_in_scope`, `target_files`) reach the worker through its per-slice config file, which the dispatcher writes from the plan and exposes as `{slice_config}`.

**Freshness (AD-2A8), per pass:** before fan-out the dispatcher deletes the `waves/<slice_id>.md` **and** the capture file of every slice of the current pass — and only of that pass, so `--pass 2` keeps the pass-1 wave files the second pass reads. A stale prior file plus a crashed worker is still detected as a gap (handled in step 9), and the safety net never recovers an earlier run's capture. The dispatcher also writes `dispatch_log.json` (per-slice attempts, fallback use); no step of this skill reads it, but dedupe does: it feeds `## Run` and `run.slices` in the report. `dispatch_gaps.json` after a pass holds that pass's gaps plus the entries of the current plan's other passes; entries of slices the plan no longer has are dropped, and the file is removed when nothing is left.
