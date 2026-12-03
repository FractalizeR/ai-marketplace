<!-- source-sha256: 1bec0fd2a53cbc44d4e0b055fccef05d498ba87ed7aab5e3142aa223a7841e3a -->
### 9. Safety net + progress per worker

The unifying contract is unchanged: each worker writes `<REVIEW_ROOT>/waves/<slice_id>.md`, and that file is the only thing dedupe reads. On Codex the safety net works off the **dispatcher's captured stdout** (under `--capture-dir`, materialized from each worker's `-o {capture}` last message), not an in-process response message.

One safety net for both passes of step 8: after each dispatcher call the dispatcher has classified every slice of that pass; **you** handle recovery from its captures:

1. If `waves/<slice_id>.md` is present (a fresh write this run) → success, regardless of exit code or timeout.
2. If the file is missing but the worker's captured stdout (under `--capture-dir`) contains the markdown findings body (starting with the `<!-- wave_format: 2 -->` marker as the first non-empty line, as specified in `agents/security.md`) → **you (the orchestrator) recover it**: read that capture and Write the findings to `<REVIEW_ROOT>/waves/<slice_id>.md` yourself, copying the body as it is, including the trailing `<!-- reviewed_files:begin -->` … `<!-- reviewed_files:end -->` block when present (step 11 reads it) — exactly as the Claude harness recovers from a worker's response message (the worker→file contract is the only thing dedupe reads). The dispatcher does not recover anything itself — on Codex the recovery is this orchestrator step. Every capture under `--capture-dir` is from this run: the dispatcher deletes each slice's capture together with its wave file before launching it. Its entry may stay in `dispatch_gaps.json`: dedupe does not rewrite that file, it just does not report an entry whose wave file exists and parses.
3. If the file is still missing and nothing is recoverable → the slice is a **coverage gap**, already recorded by step 8's `--allow-gaps` run in `<REVIEW_ROOT>/dispatch_gaps.json` (classified two-step: a fresh wave file is success regardless of exit/timeout, else `timeout > refused > crash > missing_write`). Do not re-run the dispatcher for that pass — it would delete the pass's fresh wave files. The report is **not blocked**: dedupe reads `dispatch_gaps.json` and folds each gap into REPORT.md's `## Coverage Gaps` with a prominent **INCOMPLETE** marker, and step 11's `## File review coverage` shows the slice as `no_file`. A gap whose wave file you recovered in item 2 needs no bookkeeping — do not edit `dispatch_gaps.json` by hand: the `--pass 2` call carries a recovered pass-1 entry over unchanged, and dedupe skips every entry whose wave file exists and parses.

Read the dispatcher's JSON result (`{all_present, results, gaps:[slice_id...]}`) and `dispatch_gaps.json` to print a one-line status per slice:
- `✓ <slice_id>: saved findings` — wave file present
- `⚠ <slice_id>: worker wrote no file, recovered from captured stdout` — safety net fired
- `✗ <slice_id>: coverage gap (<timeout|refused|crash|missing_write>)` — unrecoverable, recorded in dispatch_gaps.json

A slice the dispatcher saved with its configured fallback worker is an ordinary success (wave file present, item 1) — print it as `✓`; `dispatch_log.json` records the fallback if you want to mention it. `refused` means the provider declined the slice and no fallback saved it (none configured, or it failed too). We do not retry workers. Continue with the remaining slices.

Finish items 1–3 for every pass-1 slice before launching pass 2 (step 8's barrier): a pass-1 finding recovered only after pass 2 started is invisible to the `WSWEEP_` workers.

`dispatch_gaps.json` is maintained per pass: after each call it holds that pass's gaps plus the entries of the current plan's other passes, so a clean pass clears only its own entries; entries of slices that are not in the current plan are dropped, and the file is removed when nothing is left (step 3 also removes a previous run's file).
