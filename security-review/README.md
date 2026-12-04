# fr-security-review

Framework-aware static-first security audit for Claude Code: recipe-driven recon, focused worker waves, deterministic deduplication.

Supported stacks: Symfony, Laravel, generic PHP. The GraphQL layer (lighthouse, rebing-laravel, api-platform, webonyx) is detected automatically in Symfony and Laravel.

Primarily a Claude Code plugin, but the same engine also runs on **Codex CLI** (derived from the Claude prose, with external-process fan-out) — see [`harness/codex/INSTALL.md`](../harness/codex/INSTALL.md).

## Quick start

After installing the plugin from the marketplace, run the whole-project audit:

```
/fr-security-review:security-project
```

Artifacts are written to `security-review-<label>/` in the current working directory. The folder is automatically added to a local `.gitignore` (`<review_root>/.gitignore` with the content `*`). The plugin does not modify the project-level `.gitignore`; if review artifacts are already tracked by git, it warns and prints the command to stop tracking them instead of touching git state itself.

For a Symfony project, a working project environment (a `bin/console` that actually boots) is a precondition of full-quality recon — the orchestrator resolves the runner and confirms it boots before recon starts, and stops with fix-it flags if it can't. `--no-console` is the conscious opt-out (framework config is then not interpreted); see [Security model](#security-model).

## Pipeline

1. **Recon.** A recipe (Symfony / Laravel / generic PHP) collects a structured inventory of the project without an LLM: routes, middleware, controllers, data models, voters, form classes, listeners, messenger handlers, etc. The result is `<review_root>/CONTEXT.md` (schema v2 with frontmatter and closed shape specs).
   A sanity check then compares the inventory against the filesystem. It does not stop the run: whatever recon could not collect or interpret (files a section missed, a failed extractor, config it could not read) is printed as a warning and recorded in `<review_root>/recon_gaps.json`.
2. **Plan waves.** `plan_waves.py` slices the inventory into thematic waves (auth+disclosure, injection+data-access, output-render, serialization+crypto, ssrf+fileops, fintech, exploratory, backward from sinks) and assigns each one its own set of checklists and target files. Gap files from `recon_gaps.json` that no thematic wave already carries go to a separate follow-up wave, **WGAP**, so a recon gap costs an extra pass instead of the run; uninterpreted config usually stays in the thematic wave that routes it (the security config in W1).
3. **Workers.** Parallel workers, 6 per batch, balanced-profile models: opus for analysis of trust boundaries, recon gaps and the backward and second-pass waves (W1/W2/W6/WGAP/WBACK/WSWEEP), sonnet for mechanical data-flow (W3/W4/W5/W∞). Workers run in two passes: the second-pass wave WSWEEP reads what pass 1 found and looks for what it missed, comparing the guards of sibling operations on the same resource. Each worker lists the files it read in full.
4. **Dedupe.** `dedupe_findings.py` stitches per-wave findings into a split report: `REPORT.md` (executive summary + index) + `REPORT/<root_cause_family>.md` (details) + `findings.json` (schema-versioned, machine-readable — every finding across all three worker verdicts). Workers report three verdicts, not just exploitable vulnerabilities: `confirmed` (the classic severity/confidence-gated finding), `needs_validation` (a traced path whose source or sink lives outside the repo; an unknown control outside the repo is `confirmed` with a condition key), and `hardening` (a traced observation with no affected principal or resource) — the latter two render as `## Needs validation` / `## Hardening notes` in `REPORT.md`. A `## Run` block at the top records what produced the report — plugin version, harness, orchestrator and per-tier models (with the waves planned on each), from the `run_info.json` snapshot taken at wave planning; `findings.json` carries the same data under `run`. For a Codex run the block also carries `Executed` lines per tier, built from `dispatch_log.json` (written by the dispatcher; dedupe reads it only when the snapshot's harness is `codex`, and a misshaped file is warned about and skipped): slices on the requested model, slices run through a custom worker command template that passes no `{model}` (model unknown), and slices the dispatcher marked failed whose wave file nevertheless exists and parses (shown as recovered, not failed); a journal of a 5.5.x run also shows slices saved by the since-removed provider-refusal fallback. `findings.json` adds `run.slices` — `{slice_id: {tier, requested_model, model_known, outcome, fallback_used, custom_template, custom_adapter, attempts}}`, with the reasoning effort of each process under `attempts[*].effort` (`fallback_used` is `false` from 5.6.0 on; it is `true` only in a 5.5.x journal, whose fallback attempt has `effort: null`) — next to the snapshot's own keys. `run.reasoning_effort` still comes from the `config.toml` snapshot taken at wave planning; the `Reasoning effort` line reads `(passed per process)` and lists the efforts of `run.slices[*].attempts[*].effort` when the journal shows an effort was passed, so the two can differ. A `## Coverage Gaps` section lists what recon could not cover (a skipped console, crashed waves, each `recon_gaps.json` entry with the files that were and were not routed to a wave). A `## File review coverage` section shows, per slice, which of its target files the worker did not read in full (`file_review` in `findings.json`).

### False-positive filtering

The audit reports recall-first and has no false-positive pass of its own. To filter false positives, run the `fr-audit-triage` Claude Code plugin (`/fr-audit-triage:triage-findings`) on `<review_root>/findings.json` — it re-verifies each finding against the code, and its verdicts can be folded back into the report with `dedupe_findings.py --verdicts-in=<path>`, which remembers them across re-runs.

### ⚠️ Token consumption

`/fr-security-review:security-project` launches several parallel Opus/Sonnet workers on each run (W1–W6 + W∞ + WBACK + WSWEEP + WGAP when recon left gap files no other wave carries). Cost depends on the model and project size.

**Flags for CI / cost saving:**
- `--quick` — disables W∞, WBACK and WSWEEP (cross-layer chain analysis). WGAP stays on.
- `--no-backward` / `--no-sweep` — drop only the backward wave or the second pass (both opus), keeping W∞.
- `--scope=<glob>` — restricts target files to a subset (for example `src/Api/**`).

For your own project, `bin/dedupe/cost.py estimate <review_root>` after the first run shows the actual tokens.

## Security model

**What the plugin reads and executes:**

- **Read-only.** The recipe and checklists only read the project source code; they never modify files outside `<review_root>/`.
- **Console smoke by default (environment-aware), boot-tested up front.** The recon utility may run `bin/console debug:router` / `debug:config` (Symfony) to enrich sections (routes, the processed security/framework/messenger/twig config) — **the project's bootstrap code is executed**. Before recon starts, the orchestrator probes the execution environment and boot-tests the resolved runner: if the project looks **containerized** (docker compose / Makefile / ddev / Sail) — where running on the host would use the wrong PHP version / unreachable services — it **asks you how to run the console** (or to skip) rather than executing on the host, then confirms the chosen runner actually boots. Pass `--console-cmd="docker compose exec -T php php bin/console"` to run it inside the container. A console that's required but doesn't boot stops the run with the reason and the exact fix-it flags (`--console-cmd=...` / `--no-console`) — non-interactively (CI) this is a hard stop, not a silent degrade, so pass one of these flags explicitly in CI. Choosing (or passing) `--no-console` records a `console_gap` (ceiling=medium), surfaced in REPORT.md.
- **PHP metadata extractor.** `bin/recon/extract_php_metadata.php` parses PHP files via `token_get_all` without require/include — it does not execute project code. Subprocess sandbox: `timeout=180s` (override via `FR_SECURITY_EXTRACTOR_TIMEOUT`), `memory_limit=512M`, path traversal protection via `Path.resolve() + is_relative_to(project_root)`. Any directory whose basename starts with `.` (`.cache/`, `.phpunit/`, …) is never walked, independently of `--exclude`.
- **Worker tools.** Workers use Read, Grep, Glob; no Write to project files, no git commands except safe read-only ones, no code execution.

**When isolation is needed:**

- Auditing an untrusted/hostile repository (composer post-install hooks, service constructors with side effects).
- CI/CD without runtime credentials.
- Sandbox mode inside corporate infrastructure.

**Containerized projects (not a hostile-repo concern, but an accuracy one):**

If the project runs inside a container, the host PHP is the wrong runtime (different version, no DB/Redis). Run the console inside the container so enrichment is faithful:

```
/fr-security-review:security-project --console-cmd="docker compose exec -T php php bin/console"
```

If you don't pass it and the project looks containerized, recon asks interactively (showing the detected runner / Makefile target for confirmation). Choosing "skip" records a `console_gap` instead of running on the host; if the chosen (or auto-selected) runner doesn't actually boot, the run stops before recon with the reason and the flags to fix it.

**Isolation options (for untrusted repos):**

### Option 1 — `--no-console` flag

Fully disables console smoke:

```
/fr-security-review:security-project --no-console
```

`recon_confidence.ceiling` is forcibly lowered to `medium`. Recon interprets framework config only through the booted console, so without it the config sections (security firewalls / `access_control`, trusted proxies, messenger, twig) come back `partial` with a `config_uninterpreted: <alias>: no_console` reason. Their files are still routed to the thematic waves (the security config to W1), whose workers read the config directly — but the route → firewall / `access_control` mapping is not precomputed.

The same happens with a console that boots on **Symfony < 6.3**: `debug:config --format=json` needs 6.3, so recon records `config_uninterpreted: <alias>: console_unsupported` plus a `console_unsupported:` warning naming the console's version, while routes still come from the console and the ceiling stays `high`. The other reasons are `console_failed` (the config query failed), `tree_mismatch` (the console's `security` tree misses what the files declare) and `env_mismatch` (the console's environment differs from production).

`--no-console` does not protect against a vulnerability in the PHP metadata extractor itself (even though it does not require the code), or against extended read-only utilities. If the repo is truly hostile, add a sandbox.

### Option 2 — sandbox via firejail (Linux)

The idea: run Claude Code in a sandbox without network access, with read-write access only to the project directory. Specific firejail flags depend on the version and distribution — a starting point:

```bash
firejail --private="/path/to/project" --net=none claude code
```

Adapt options to your environment (see `firejail --help` and `man firejail`). For strict scenarios, Docker is more predictable.

### Option 3 — sandbox via Docker

Minimal Dockerfile:

```dockerfile
FROM node:20-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    git python3 php-cli && rm -rf /var/lib/apt/lists/*
RUN npm install -g @anthropic-ai/claude-code
WORKDIR /workspace
```

Run with a mounted review-root to persist artifacts and `--review-root` for an explicit path:

```bash
docker run --rm -it \
  -v "$(pwd):/workspace:ro" \
  -v "$(pwd)/security-review-docker:/review:rw" \
  -e ANTHROPIC_API_KEY \
  claude-sandbox \
  claude /fr-security-review:security-project --review-root=/review --no-console
```

`--review-root` is required to override the label-based path; inside the container the cwd is read-only, while review-root is read-write on the host.

## Composite repositories (monorepos with a PHP subproject)

If your repository's `composer.json` / framework configs sit in a subdirectory (typical monorepo layout: a top-level `CLAUDE.md` plus a PHP project in `api/`, `backend/`, `services/php-api/`, …), pass `--project-root=<path>` so recon, exclusions, and worker file resolution all target the correct root:

```bash
# Monorepo root contains CLAUDE.md; PHP code is in api/:
claude /fr-security-review:security-project --project-root=api
```

What `--project-root` affects:

- **Recon** scans the project at `<PROJECT_ROOT>` (composer.json detection, framework detection, file globs).
- **CLAUDE.md** is read from both `<cwd>/CLAUDE.md` and `<PROJECT_ROOT>/CLAUDE.md` (whichever exist). Paths in `## Code review exclusions` sections are interpreted as `PROJECT_ROOT`-relative — write `legacy/`, not `api/legacy/`, in either file.
- **Workers** receive `project_root` and resolve `target_files` against it (without the flag, they would read relative to cwd and miss files in monorepos).

`--review-root=<out-dir>` is **independent** — it specifies where the review writes its output (`CONTEXT.md`, `waves/`, `REPORT.md`, `findings.json`). It does NOT specify what to scan. The orchestrator rejects `--review-root=src` (and other source-tree-looking names) with a clear error, since pointing it at your source tree would clobber `src/.gitignore`.

## Project-specific exclusions

In addition to the built-in safe defaults (`vendor/`, `var/cache/`, `var/log/`, `node_modules/`, `storage/framework/cache/`, `storage/logs/`, `bootstrap/cache/`, `public/build/`, `.git/`, `.claude/`), which the PHP extractor skips *before* parsing, you can exclude additional directories:

- **`CLAUDE.md`** — the recommended way for recurring project-level conditions. Before running recon, the orchestrator reads CLAUDE.md from both `<cwd>` and `<PROJECT_ROOT>` (for composite repos these are different files) and automatically extracts path prefixes from the `## Code review exclusions` section (or its equivalent). It is not parsed by regex — Claude reads it naturally. **All paths are `PROJECT_ROOT`-relative**; entries that don't resolve inside `PROJECT_ROOT` are skipped with a warning. Recommended format:

  ```markdown
  ## Code review exclusions
  Do not analyze in security review:
  - legacy/                — legacy code, will be removed in Q4
  - src/ThirdParty/        — vendored code, not our contract
  - generated/             — autogenerated, no review needed
  ```

- **`--exclude=<csv>`** — command flag for one-off exclusions:

  ```
  /fr-security-review:security-project --exclude=legacy,src/ThirdParty
  ```

Both sources are merged with the built-in `DEFAULT_EXCLUDE` (they do not replace it). Before running recon, the orchestrator prints the resulting list — the user sees what will not be analyzed. Applied project-level excludes are recorded in the final `<review_root>/CONTEXT.md` as the frontmatter list `exclude_paths_user` (used by the sanity check to keep excluded files out of `recon_gaps.json`) and as a `frontmatter.warnings` line for audit.

**When to add an exclude:** auto-generated code, vendored mirrors, legacy code before removal, directories with test fixtures that knowingly contain "vulnerabilities" for testing. Do not add directories you want to analyze — this lowers the recall of the security review.

**Per-file size cap.** Files larger than 2 MiB (for example, `vimeo/psalm/dictionaries/CallMap_*.php`) are skipped by the extractor with a warning in stderr. This is an OOM safeguard, even if the file falls inside the analyzed subtree.

## Self-introspection and parallel runs

Without `--label`, the command performs self-introspection and pick a label from the dictionary: `claude | codex | gemini | deepseek | qwen | other-<short>`. Review-root becomes `security-review-<label>/` — parallel runs of different models on the same project do not conflict.

**Known limitation:** open-weight fine-tunes (Qwen/DeepSeek) may incorrectly identify themselves as Claude. For CI/Docker, pass `--label` explicitly.

## Version and compatibility

Current major version is 5.x. Full changelog — in [CHANGELOG.md](CHANGELOG.md).

- `schema_version: 2` for `<review_root>/CONTEXT.md`.
- `schema_version: 1` for `<review_root>/findings.json`, the public inter-plugin contract. Wave files carry their own `<!-- wave_format: 2 -->` marker; older wave files without it still parse under the legacy rules.
- Multi-stack monorepos — out of scope. One primary stack per project.

## Principles

- **Never commit review artifacts.** The local `<review_root>/.gitignore` already ignores all content. You can commit explicitly via `git add -f`.
- **The recon utility (`recon_inventory.py`) is the single writer to CONTEXT.md.** The recon agent only enriches sections in place; no workers, slash commands, or MCP should overwrite it.
- **Worker failure ≠ abort of the whole review.** Continue with the remaining waves.

## License

Elastic License 2.0. Full text — in the repository root ([LICENSE](../LICENSE)).

In short: free use (including in commercial and proprietary projects) is permitted. Prohibited: providing the plugin to third parties as a hosted/managed service, circumventing license mechanisms, removing copyright/attribution.
