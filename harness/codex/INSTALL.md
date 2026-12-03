# Installing `fr-security-review` on Codex CLI

Verified against **codex-cli 0.135.0**. This bundle is *derived* from the
Claude-authoritative command/agent prose — do not hand-edit files under
`dist/codex/`; re-run the build instead (see the repo's `build/`).

Distribution is **self-hosted** (a local/team marketplace you host yourself); there
is no OpenAI store submission.

> For the architecture, model tiering, and troubleshooting, see the [multi-environment guide](../../docs/multi-environment.md).

## Quick path

From the repo root, `make install-codex` runs steps 1–2 (and, on re-runs, bumps the
cachebuster per §6) in one idempotent command, then prints the `FR_SECURITY_CORE_ROOT` export:

```bash
make install-codex
```

Steps 3–5 (export `FR_SECURITY_CORE_ROOT`, set model tiers, run) still happen in the session where
you run the audit. The manual walkthrough below explains each step.

## 1. Build the bundle

From the repo root:

```bash
python3 build/build.py --harness=codex --mode=write --out=dist/codex
```

This emits a self-contained **marketplace root**:

```
dist/codex/                                   # = the dir you register with codex
  .fr-codex-bundle                            # generated-bundle sentinel (do not commit)
  .agents/plugins/marketplace.json            # marketplace: fractalizer-marketplace
  plugins/fr-security-review/
    .codex-plugin/plugin.json                 # plugin manifest
    skills/security-project/SKILL.md          # orchestrator skill
    core/                                     # = $FR_SECURITY_CORE_ROOT
      bin/  checklists/
      agents/security.md  agents/security-recon.md
    adapter.json                              # worker command templates; read by dispatch.py at run time
    INSTALL.md                                # this file
```

## 2. Register the marketplace and install the plugin

`dist/codex/` is the marketplace **root** (it carries `.agents/plugins/marketplace.json`,
and each entry's `source.path` is relative to this root). Register it, then install:

```bash
codex plugin marketplace add /abs/path/to/dist/codex
codex plugin add fr-security-review@fractalizer-marketplace
```

If you re-run `codex plugin marketplace add` for a root you already registered,
first check what is registered and reconcile rather than assuming a clean re-add:

```bash
codex plugin marketplace list
```

After installing, start a **new Codex thread** so the plugin's skills and tools are
picked up.

## 3. Export `FR_SECURITY_CORE_ROOT`

The derived prose references the portable engine as `${FR_SECURITY_CORE_ROOT}`. Codex does not
substitute this — it is a plain shell variable the orchestrator's bash steps expand,
and it propagates to every `codex exec` worker the dispatcher launches. Export it to
the absolute path of the installed plugin's `core/` directory:

```bash
export FR_SECURITY_CORE_ROOT=/abs/path/to/dist/codex/plugins/fr-security-review/core
echo "$FR_SECURITY_CORE_ROOT"   # verify — if empty, every ${FR_SECURITY_CORE_ROOT}/bin/... path breaks
```

The worker read-follow files live at `$FR_SECURITY_CORE_ROOT/agents/{security,security-recon}.md`.

## 4. Set model tiers

The wave dispatcher tiers workers into `{high, fast}` (recon, trust-boundary and
recon-gap waves on `high`, mechanical data-flow waves on `fast`). Nothing picks the
models for you — name both tiers explicitly:

```bash
codex debug models                               # list the ids your account exposes
python3 "$FR_SECURITY_CORE_ROOT/bin/shared/model_resolver.py" \
  --models high=<id>,fast=<id> \
  --review-root security-review-codex
```

Both tiers are required. This writes `<review_root>/.model_map.json`, which later
runs reuse; pass `--models` again to change it. With neither `--models` nor a saved
map the resolver exits 2, and the audit stops before recon.

Two optional fields live in the same map. `--effort <level>` (a lowercase token such
as `high`; `config` clears it) is passed to every worker and to recon as
`-c model_reasoning_effort=<level>`; without it the effort comes from `config.toml`.
`--fallback <model-id>` (`none` clears it) turns on the provider-refusal fallback.
An absent flag keeps the saved value, `--models` changes only the tiers, and the two
flags alone update just their own field of an existing map.

The worker command is not written by the skill: `dispatch.py` takes `worker_invocation`
from the bundle's `adapter.json` and fills in the tier model and effort. The fallback is
**opt-in**. When a worker's provider refuses a slice (reason `refused`) and a fallback
model is set, the dispatcher re-runs that slice once with `fallback_invocation` through
the Claude CLI, so it needs `claude` installed and signed in, and **the code of that
slice leaves the primary provider for a second one**. The fallback worker runs with
`--safe-mode --restricted --strict-mcp-config` (no CLAUDE.md, hooks, installed
plugins, MCP servers or user/project settings) and only the `Read`, `Grep`, `Glob` and
`Write` tools: no shell, code execution, web access or subagents. It reads within
`project_root`, `review_root`, `core_root`, the directory the orchestrator was started
in and the Claude CLI's own temp directory; in `dontAsk` permission mode it may write
only under `review_root`, and any other write is denied. Unlike a Codex worker it has **no OS sandbox
and no offline guarantee**: the isolation is the CLI's own tool and permission checks,
and the Claude CLI keeps its usual network access to its provider. Every attempt is
recorded in `<review_root>/dispatch_log.json`.

## 5. Run an audit

Start a Codex session (or `codex exec`) and invoke the orchestrator skill
`security-project`. The skill runs recon → wave planning →
external-process fan-out (one `codex exec -m <tier>` per slice, ≤6 concurrent) →
dedupe, writing artifacts (`REPORT.md`, `findings.json`, `waves/`, …) under the review
root you choose. Recon and each worker run
as independent `codex exec` processes that **read and follow** the bundled
`$FR_SECURITY_CORE_ROOT/agents/<role>.md` file — Codex has no named agents, so role prose is
delivered as a file, not a `--agent` handle.

The `frsr` launcher (`make install-launchers`) does steps 3–5 from any directory.
Its own options come first; orchestrator flags go after `--`:

```bash
frsr project --models high=<id>,fast=<id> --go -- --no-console --quick
```

Before running, `frsr` prints both tiers, the reasoning effort in effect (from
`--effort` or the saved map, else `config.toml`) and the fallback model if one is set,
and warns when the high tier differs from
`model` there. It also records the high tier as the orchestrator model in the run
snapshot (`## Run` in REPORT.md); an orchestrator started by hand runs on the
session's model, which is recorded only if it states its exact id, else `unknown`.

The audit reports findings recall-first and has no false-positive pass of its own:
to filter false positives, run the `fr-audit-triage` Claude Code plugin
(`/fr-audit-triage:triage-findings`) on `<review_root>/findings.json`.

## 6. Updating during local development

The build is byte-deterministic, so rebuilding `dist/codex/` does **not** by itself
make an already-installed Codex plugin pick up changes. To iterate, bump the plugin
manifest's Codex cachebuster suffix **in place inside the already-registered bundle**
and reinstall from the same marketplace name. `dist/codex/` is gitignored, so dirtying
its `plugin.json` never touches the committed authored source (`harness/codex/plugin.json`
stays a clean semver — the next `--mode=write` regenerates the dist copy):

```bash
# bump the cachebuster on the SAME path you registered in step 2
python3 ~/.codex/skills/.system/plugin-creator/scripts/update_plugin_cachebuster.py \
  /abs/path/to/dist/codex/plugins/fr-security-review
codex plugin add fr-security-review@fractalizer-marketplace
```

Do **not** bump the cachebuster on a separate copy: `codex plugin add
<plugin>@<marketplace>` reinstalls from whatever path the marketplace name was bound
to at `codex plugin marketplace add` time (step 2), so a bump on any other path is a
no-op. Then start a new thread to test the updated plugin.

### Comparing two builds against each other

An installed plugin is **global**: every `codex exec` on the machine sees its skills,
whichever bundle `FR_SECURITY_CORE_ROOT` points at. So pointing the variable at an older
bundle does **not** give you that older build — the workers still read the installed
skill's instructions.

This was measured, not assumed. In a paired run of two builds over one project, workers
on the *old* side picked up a wave-file instruction that exists only in the *new*
`SKILL.md` and applied it to 15 of 19 wave files. In that instance the effect was
cosmetic (the exported `findings.json` was byte-identical with and without it), but the
channel is open and nothing warns you it is.

To compare two builds honestly, remove the installed plugin before the first side:

```bash
codex plugin remove fr-security-review
```

Run that side, install the other build, run the second side. Keep every other input
identical — same target revision, same `{high, fast}` models, same `--console-cmd` and
`--exclude` on both sides.

## Permissions & offline posture

Codex has no permission-config file. The security posture rests on the
`codex exec` sandbox the dispatcher uses:

- **`-s workspace-write`** — workers may write only their worktree plus the explicit
  `--add-dir <review_root>` (the review root lies **outside** `project_root` in a
  composite repo, so `workspace-write` would otherwise deny the wave-file write).
- **Approval defaults to `never`** headless — no interactive prompt to hang on.
- **No network** — `codex exec` under `workspace-write` has no `webfetch`/`websearch`
  surface and network access is disabled by default; the methodology is static and
  offline. Verify
  this default in your Codex config before a hostile-repo audit.
- **Read scope of `$FR_SECURITY_CORE_ROOT`** — each worker must *read* `${FR_SECURITY_CORE_ROOT}/agents/*.md`,
  `${FR_SECURITY_CORE_ROOT}/bin/*.py`, and the checklists, which live **outside** `project_root`
  and `review_root`. If your Codex `workspace-write` sandbox restricts reads to the
  workspace + `--add-dir` roots (rather than allowing full-disk read), add
  `--add-dir "${FR_SECURITY_CORE_ROOT}"` to each dispatch template so workers can open the engine.
  On a default 0.135.0 install reads are unrestricted, but confirm this before the
  first fan-out (it is the first thing the live smoke checks).

**Residual:** run the audit only against code you trust, in a trusted environment;
recon may execute the project's own console (`bin/console`) for enrichment. For a
hostile-repo audit pass `--no-console` and consider a sandbox.

The run boot-tests the resolved console up front and **stops** if a console is
required but doesn't boot, unless `--console-cmd=<tpl>`, `FR_SECURITY_CONSOLE_CMD`,
or `--no-console` is set.
