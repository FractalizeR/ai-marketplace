# Multi-environment guide

`fr-security-review` is primarily a Claude Code plugin, but the **same audit
engine** also runs on **Codex CLI**. This guide is the big picture — what it is,
how it is built, how to install and run it on Codex, and the operational gotchas.
For the exact install steps see
[`harness/codex/INSTALL.md`](../harness/codex/INSTALL.md); this document does not
duplicate them.

- **Users** — start at [Overview](#overview) → [Install and run](#install-and-run)
  → [Operating notes](#operating-notes--gotchas).
- **Contributors** — [Concepts](#concepts) and [How it is built](#how-it-is-built).

---

## Overview

One engine, two harnesses:

| | Claude Code | Codex CLI |
|---|---|---|
| Entry point | a slash command | a **skill** |
| Distribution | marketplace (GitHub) | self-hosted marketplace bundle |
| Worker fan-out | native `Task(model=…)` | `codex exec -m <tier>` processes |
| Source of truth | **authoritative prose** | derived from Claude |

The Claude command/agent prose under `security-review/{commands,agents}/` is the
**single source of truth**. The Codex artifacts are *derived* from it
by an in-repo build (`build/`), so there is no parallel implementation to drift.
The build only reads the Claude artifacts; the derived harness is checked by
structural gates (see [How it is built](#how-it-is-built)).

The portable engine — the recon/plan/dedupe Python under `security-review/bin/`,
the PHP metadata sandbox, and the `checklists/` — is **identical everywhere**. On
Codex it is copied into the bundle's `core/` directory, which
operators reference through the `FR_SECURITY_CORE_ROOT` environment variable.

---

## Concepts

### External-process fan-out

On Claude, waves fan out as native `Task` subagents. Codex has no
named-agent mechanism, so each wave is dispatched as an **independent OS
process** — one `codex exec` per slice, ≤6 concurrent. This is the one architectural difference
that matters operationally; everything downstream is identical.

The unifying glue is the **worker→file contract**: every worker, on every
harness, writes its findings to `<review_root>/waves/<slice_id>.md`. `recon`,
`plan_waves`, and `dedupe_findings` are pure Python and byte-for-byte the same
everywhere. The dispatcher lives at
[`security-review/bin/shared/dispatch.py`](../security-review/bin/shared/dispatch.py).

### Model tiering

Waves are tiered into `{high, fast}` — trust-boundary waves run on `high`,
mechanical data-flow waves on `fast`. On Claude these map to `opus`/`sonnet`
statically. On Codex the operator names both concrete model IDs once:

```bash
frsr project --models high=<id>,fast=<id>     # list the ids with: codex debug models
```

On a `--go` run (a dry run writes nothing),
[`security-review/bin/shared/model_resolver.py`](../security-review/bin/shared/model_resolver.py)
saves them to `<review_root>/.model_map.json`, and later runs against the same
review root reuse the saved map. Write the pair comma-separated (spaces around `,` and `=` are tolerated);
a map written by a pre-5.0 build (it carries a `provenance` key) is ignored. With neither `--models` nor a saved map the run
stops with that hint — there is no automatic model discovery or guessing, and the
ids are not validated (a wrong id shows up as crashed waves).

The same map can carry two optional fields: `--effort <level>` (`config` clears) is
passed to recon and every worker as `-c model_reasoning_effort=<level>` instead of
inheriting `config.toml`, and `--fallback <model-id>` (`none` clears) enables the
provider-refusal fallback. The fan-out worker command is not authored in the skill:
`dispatch.py` reads `worker_invocation` (and the optional `fallback_invocation`) from
the bundle's `adapter.json` at run time. A slice the provider refuses is recorded as gap
reason `refused`; with a fallback set it is re-run once through the Claude CLI, which
sends that slice's code to a second provider and runs without the Codex OS sandbox
(read/write tools only, no code execution). `dispatch_log.json` records each attempt.

### Offline / permission posture

The auditor is **static and offline** — it never needs the network. Codex has no
permission file; the posture rests on the `codex exec` sandbox: workers run
`-s workspace-write` (write only their worktree + `--add-dir <review_root>`),
approval defaults to `never` headless, and `workspace-write` disables network by
default.

**Residual risk:** run audits only against code you trust — recon may execute the
project's own console (`bin/console`) for enrichment. Pass `--no-console` for a
hostile repo and consider a sandbox.

The run boot-tests the resolved console up front and **stops** if a console is
required but doesn't boot, unless `--console-cmd=<tpl>`, `FR_SECURITY_CONSOLE_CMD`,
or `--no-console` is set.

---

## Install and run

Two paths: `make` convenience wrappers (recommended), or the manual steps in the
Codex INSTALL guide. **Claude** needs neither — it installs from the
GitHub marketplace (`claude /plugin install fr-security-review@fractalizer-marketplace`).

The Codex bundle is built into `dist/` (gitignored), so **each machine
builds its own** — clone the repo, then:

```bash
make install-codex        # build dist/codex + register a self-hosted marketplace + install the plugin
make install-launchers    # put the `frsr` launcher on PATH (default ~/.local/bin)
make check                # full local validation gate
make help                 # list every target
```

All install targets are **idempotent** — re-run to update. Codex re-runs bump the
plugin cachebuster (a local marketplace can't be `marketplace upgrade`d).

### The `frsr` launcher

`make install-launchers` bakes this repo's path into `scripts/frsr` and installs
it, so you can run an audit from **any directory**:

```bash
frsr project --models high=<id>,fast=<id>          # prints the prepared command; add --go to run
frsr project --models high=<id>,fast=<id> -- --quick --no-console   # orchestrator flags go after --
```

It exports `FR_SECURITY_CORE_ROOT`, saves the model tiers, effort and fallback (only with `--go`), and invokes Codex. Once a `--go` run has saved the tiers for a review root, later runs may drop `--models`. Options:
`--review-root`, `--project-root`, `--models high=…,fast=…`, `--effort <level>`,
`--fallback <model-id>`, `--console-cmd <tpl>`,
`--go`, `--dry-run`, `-h/--help` (writes nothing), and `-- <extra>` passthrough to
the orchestrator. An unknown option before `--` is an error, not a passthrough.

**Why Codex only prints by default:** the headless full-autonomy path runs the
orchestrator *unsandboxed* (`--dangerously-bypass-approvals-and-sandbox`) so it
can spawn worker processes — the workers it launches stay sandboxed and offline, except the fallback workers (when `--fallback` is set), which run through the Claude CLI without the Codex sandbox and send that slice's code to a second provider.
`frsr` will not invoke that flag implicitly; pass `--go` to execute.

### Manual path

If you'd rather not use `make`/`frsr`, the [Codex INSTALL guide](../harness/codex/INSTALL.md)
walks every step (build → register → export `FR_SECURITY_CORE_ROOT` → set
model tiers → run → permissions).

---

## Operating notes / gotchas

- **Prefer `frsr` over a global `FR_SECURITY_CORE_ROOT`.** `frsr` sets the right
  value per session; if you run manually, export it in the session where you run
  the audit.
- **Codex caches installed plugins by version.** After a rebuild, Codex won't pick
  up changes without a cachebuster bump + reinstall — `make install-codex` does
  this automatically. `FR_SECURITY_CORE_ROOT` should point at the built
  `dist/codex/plugins/fr-security-review/core` (stable across cachebuster bumps).
- **`--review-root` is output-only.** `frsr` and the orchestrator reject a value
  that looks like a source tree (a past incident clobbered a `src/.gitignore`);
  `frsr` does so before it writes the model map. Point it at a fresh
  `security-review-*` directory.
- **Verify the offline posture before a hostile-repo audit.** Confirm your
  `workspace-write` sandbox disables network (`curl` inside a worker should fail
  to resolve).

---

## How it is built

For contributors. The build derives the Codex artifacts from the
Claude-authoritative prose and gates them; it is dev-only tooling under `build/`
and is **not shipped inside the plugin**.

- **Sections, not tokens.** `build/sections.py` splits each Claude artifact at
  headings outside the frontmatter, fenced blocks and `Task` directives (the
  pieces must concatenate back to the source). `build/derive.py` renders each
  section.
- **A section is replaced iff a template exists** at
  `harness/codex/sections/<artifact>/<anchor>.md` (`<anchor>` is the heading
  slug, e.g. `8-parallel-worker-launch`). Every other section keeps its prose:
  the command's frontmatter becomes a Codex skill block (`name` + `description`),
  an agent's is stripped, and `${CLAUDE_PLUGIN_ROOT}` → `${FR_SECURITY_CORE_ROOT}`,
  `$ARGUMENTS` / prose `AskUserQuestion` / `mcp__…` → neutral phrases, the
  `security-project.md` file ref loses its `.md`.
- **Gates.** `build/build.py --mode=check` renders in memory and runs
  `build/gates.py`: no Claude-token leaks (a `Task` directive or a labeled
  `AskUserQuestion:` block outside a templated section leaks on purpose),
  frontmatter shape, dispatch-template invariants, authored-config validation,
  determinism. Most templated sections hold neither token, so the leak gate alone
  would not notice a deleted template: every template listed in
  `derive.REQUIRED_TEMPLATES` must exist, and a template directory that names no
  artifact fails too. It runs in `make check` and in the `.githooks/pre-commit`
  hook.
- **Stale templates.** A template's first line is
  `<!-- source-sha256: <hex> -->`, the hash of the Claude section it was written
  against (never emitted). Editing that Claude section fails the check with
  `… is stale`. Update the template to match the new Claude prose, then record
  the new hash:

  ```bash
  python3 build/build.py --mode=refresh-hashes
  ```

  A template whose anchor matches no section (a renamed heading) also fails the
  check; rename the template file to the new anchor, review it, and refresh the
  hash.
- **Bundling.** `build/build.py --harness=codex --mode=write --out=dist/codex` copies
  the engine into `core/`, renders the derived skills/agents, drops the authored
  static configs (`adapter.json` — read by `dispatch.py` at run time —
  `.codex-plugin/plugin.json` + marketplace), and
  swaps the bundle in atomically.

See [`build/ADR-0001-artifacts-are-prompts.md`](../build/ADR-0001-artifacts-are-prompts.md)
for why *prose*, not only tokens, is the rewrite surface and why each templated
section is rewritten.

### One naming subtlety

There are two things spelled `CORE_ROOT`, and they are different:

- the **leak-gate label** `CORE_ROOT` (internal to `build/gates.py`; names
  Claude's `${CLAUDE_PLUGIN_ROOT}` surviving into Codex output);
- the **exported shell variable** `FR_SECURITY_CORE_ROOT` — what an operator
  exports on Codex to point at the bundled engine.

The lowercase `{core_root}` / `--core-root` / `core_root=` dispatch API is a third,
separate thing (the dispatcher's `str.format` placeholder and CLI flag). Keep them
distinct when editing the build.

---

## Troubleshooting

- **A worker hangs forever (Codex).** Fixed: `codex exec` reads extra prompt input
  from stdin, so a fanned-out worker inheriting a non-EOF stdin would block. The
  dispatcher now feeds workers `stdin=DEVNULL`. If you see this, rebuild the bundle
  so `core/bin/shared/dispatch.py` carries the fix.
- **Recon fails with a literal `<HIGH_TIER>` / `-m <HIGH_TIER>`.** The recon
  role template uses `<…>` slots the orchestrator must substitute *before* calling
  `dispatch.py` (which only expands `{…}` placeholders). Inline every `<…>` slot.
- **A dispatched `--flag` is eaten as the harness CLI's own option.** Recon inputs
  are passed as flag-free `key=value` (e.g. `console_mode=off`) precisely to avoid
  this; the agent maps them to `recon_inventory.py` flags. Keep dispatched inputs
  flag-free.
- **A slice is a `refused` gap.** The provider declined the slice. Set a fallback
  (`frsr … --fallback <model-id>`, needs the `claude` CLI; the slice's code then goes to
  a second provider) or accept the gap; do not edit the worker command or prompt.
- **"model tiers are not set".** Pass `frsr … --models high=<id>,fast=<id> --go`
  (or run `model_resolver.py --models … --review-root <dir>`) once; it persists to
  `.model_map.json`. To switch models later, pass `--models` again.
- **`FR_SECURITY_CORE_ROOT` is empty / paths break.** You did not export it. Use `frsr`, or export it in the session where you run the audit.
