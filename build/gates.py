"""Structural gates for derived Codex artifacts.

The derived prose has no byte oracle, so these gates are the safety net:

  * no-leak — none of the Claude-specific tokens survive (``${CLAUDE_PLUGIN_ROOT}``,
    a ``Task`` / ``Agent`` directive in either syntax, ``AskUserQuestion``, ``mcp__…``,
    ``$ARGUMENTS``). The derivation deliberately leaves a ``Task`` directive and a
    labeled ``AskUserQuestion:`` block untouched outside a templated section, so
    this scan is what fails a build whose templates do not cover them.
  * frontmatter — a skill carries non-empty ``name`` + ``description`` and no Claude
    command keys (``allowed-tools`` / ``argument-hint``); a worker agent carries none.
  * xref — no orchestrator *file* ref (``security-project.md``) survives; the
    standalone skill cannot resolve it.
  * defensive wording — no ``CODEX_FORBIDDEN_WORDING`` phrase in a rendered
    artifact or a bundled (rewritten) checklist.

Semantic correctness of the authored templates is out of scope here (it is the live
gate); a cheap template↔dispatcher structural assertion lives in
``check_codex_dispatch_template``.
"""

from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path

# The engine's contracts module is stdlib-only; the adapter placeholder set lives there.
_SHARED_DIR = str(Path(__file__).resolve().parent.parent / "security-review" / "bin" / "shared")
if _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)
from contracts import WAVE_TEMPLATE_FIELDS, template_field_names  # noqa: E402

# (label, pattern) of Claude-specific tokens that must never survive into a Codex
# artifact. Kept independent of the substitution in derive.py on purpose.
_LEAK_PATTERNS = (
    ("CORE_ROOT", re.compile(r"\$\{CLAUDE_PLUGIN_ROOT\}")),
    ("task_block", re.compile(r"\b(?:Task|Agent)\s*\(\s*subagent_type\s*=|\bTask\s+subagent_type=")),
    ("auq", re.compile(r"AskUserQuestion")),
    ("mcp_ref", re.compile(r"mcp__[A-Za-z0-9_]+__[A-Za-z0-9_*]+")),
    ("args_injection", re.compile(r"\$ARGUMENTS")),
)
_FRONTMATTER_RE = re.compile(r"\A---\n(.*?)\n---\n", re.DOTALL)
_FM_FORBIDDEN_KEY = re.compile(r"(?m)^(allowed-tools|argument-hint):")
# Codex worker prose is a bundled read-follow file, so agent-role refs
# (agents/*.md, security-recon.md) MUST survive; only the
# ORCHESTRATOR ref is unresolvable in a skill body (C1/E-C9).
_CODEX_ORCH_XREF_RE = re.compile(r"(?<![\w-])security-project\.md\b")
# [^\S\n] = inline whitespace only, so an empty `name:\n` value does not let \s*
# swallow the newline and capture the NEXT line's content as the value.
_SKILL_NAME_RE = re.compile(r"(?m)^name:[^\S\n]*(.*)$")
_SKILL_DESC_RE = re.compile(r"(?m)^description:[^\S\n]*(.*)$")

# Templated sections whose template MUST wire an external-process dispatch itself.
# The fan-out section (8) does not: dispatch.py builds the worker command from the
# bundle adapter, see ``check_codex_fanout_section``.
DISPATCH_ANCHORS = frozenset({
    "4-recon-phase",
})
FANOUT_ANCHOR = "8-parallel-worker-launch"


def _leak_violations(text: str) -> list[str]:
    out: list[str] = []
    for label, pat in _LEAK_PATTERNS:
        m = pat.search(text)
        if m:
            out.append(f"leak[{label}]: {m.group(0)!r}")
    return out


def _nonempty_value(match) -> bool:
    """A frontmatter scalar is non-empty after unwrapping optional quotes."""
    if match is None:
        return False
    val = match.group(1).strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
        val = val[1:-1]
    return bool(val.strip())


def check_codex_output(text: str, *, is_skill: bool) -> list[str]:
    """Structural gate for one derived Codex artifact (empty = clean).

    Codex has no byte oracle, so the frontmatter rule is the ONLY thing that would
    catch a synthesized-but-empty ``description`` (which 3A would pass yet 3B's
    ``validate_plugin.py`` would reject). ``is_skill`` distinguishes an orchestrator
    skill (must carry name+description frontmatter) from a worker agent (frontmatter
    stripped → must NOT begin with a Claude ``---`` block, E-C3)."""
    violations = _leak_violations(text) + check_codex_defensive_wording(text)
    fm = _FRONTMATTER_RE.match(text)
    if is_skill:
        if not fm:
            violations.append("skill artifact missing leading frontmatter block")
        else:
            body = fm.group(1)
            if not _nonempty_value(_SKILL_NAME_RE.search(body)):
                violations.append("skill frontmatter missing non-empty `name`")
            if not _nonempty_value(_SKILL_DESC_RE.search(body)):
                violations.append("skill frontmatter missing non-empty `description`")
            key = _FM_FORBIDDEN_KEY.search(body)
            if key:
                violations.append(f"frontmatter carries Claude key: {key.group(1)!r}")
    elif fm:
        violations.append("worker agent must not begin with a frontmatter block "
                          "(Codex agent prose is stripped of Claude frontmatter)")
    xref = _CODEX_ORCH_XREF_RE.search(text)
    if xref:
        violations.append(f"unresolved orchestrator file ref: {xref.group(0)!r}")
    return violations


# Codex prose (rendered artifacts and bundled checklists) frames the audit as a
# defensive review; these phrases come back only when a Claude section is
# rendered untemplated or a checklist paragraph escapes the bundle rewrite.
CODEX_FORBIDDEN_WORDING = re.compile(
    r"concrete exploit|concrete payload|exploitation scenario|exploit path", re.IGNORECASE)


def check_codex_defensive_wording(text: str) -> list[str]:
    return [f"offensive wording {m.group(0)!r}" for m in CODEX_FORBIDDEN_WORDING.finditer(text)]


# Codex has no named agents: a worker gets its role prose by reading a bundled
# `agents/<role>.md` file and following it. The dispatch template must wire the
# full `codex exec` invocation with tiering, the composite-repo write dir, and a
# read-follow reference to that file.
_CODEX_AGENT_READFOLLOW_RE = re.compile(r"agents/security(?:-recon)?\.md")


def check_codex_dispatch_template(text: str) -> list[str]:
    """Structural template↔dispatcher assertion for a Codex worker/recon
    template (no ``--agent``; workers read+follow a bundled agent file)."""
    out: list[str] = []
    if "codex exec" not in text:
        out.append("dispatch template does not invoke `codex exec`")
    if "-m " not in text:
        out.append("dispatch template does not wire model tiering (`-m`)")
    # --add-dir is the composite-repo write invariant: review_root lies outside
    # project_root, and a workspace-write worker would otherwise fail to write its
    # wave file silently (M1-DS/E-C5 — a forgot-a-flag class).
    if "--add-dir" not in text:
        out.append("dispatch template does not grant the review_root write dir (`--add-dir`)")
    # -o <file> captures the worker's last message — the partial safety net every
    # role/worker template relies on for stdout-based recovery (E13).
    if "-o " not in text:
        out.append("dispatch template does not capture output for the safety net (`-o <file>`)")
    if not _CODEX_AGENT_READFOLLOW_RE.search(text):
        out.append("dispatch template has no read-follow ref to a bundled `agents/<role>.md`")
    # E-C10: a fan-out template is str.format-substituted by dispatch.py, so the
    # read-follow path must use the {core_root} placeholder — ${FR_SECURITY_CORE_ROOT}/agents/…
    # would raise `str.format` KeyError('FR_SECURITY_CORE_ROOT') before any process launches.
    if re.search(r"\$\{FR_SECURITY_CORE_ROOT\}/agents/", text):
        out.append("read-follow path uses ${FR_SECURITY_CORE_ROOT}/agents (str.format KeyError) — "
                   "use the {core_root} dispatch placeholder")
    return out


_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")


def _fenced_blocks(text: str) -> list[str]:
    """Bodies of every fenced block, whatever its info string or indentation (a
    `~~~` fence too). An unterminated fence runs to the end of the text."""
    blocks: list[str] = []
    opener = None
    body: list[str] = []
    for line in text.splitlines():
        m = _FENCE_LINE_RE.match(line)
        if opener is None:
            if m:
                opener = m.group(1)
                body = []
            continue
        if (m and m.group(1)[0] == opener[0] and len(m.group(1)) >= len(opener)
                and not m.group(2).strip()):
            blocks.append("\n".join(body))
            opener = None
            continue
        body.append(line)
    if opener is not None:
        blocks.append("\n".join(body))
    return blocks


_DISPATCH_PASS_RE = re.compile(r"dispatch\.py\b[^`]*?--pass\b", re.DOTALL)
_FANOUT_FORBIDDEN = ("--worker-cmd-template", "--timeout", "codex exec",
                    "--model-map", "--adapter", "model_resolver")


def check_codex_fanout_section(text: str) -> list[str]:
    """Step 8 must call ``dispatch.py --pass <n>`` and leave the worker command and
    timeout to dispatch.py (adapter.json). No fenced block (any language, any
    indentation: a model may run any of them) may carry a template, map or adapter override,
    a timeout or a raw ``codex exec``; prose may name them in a ban."""
    fences = _fenced_blocks(text)
    out: list[str] = []
    if not any(_DISPATCH_PASS_RE.search(f) for f in fences):
        out.append("fan-out section has no fenced block calling `dispatch.py` with `--pass`")
    for fence in fences:
        for token in _FANOUT_FORBIDDEN:
            if token in fence:
                out.append(f"fan-out fenced block carries `{token}` (the worker command and "
                           "timeout come from the bundle adapter, the tier map from the review root)")
    return out


def _unknown_placeholders(template: str, label: str) -> list[str]:
    try:
        names = template_field_names(template)
    except ValueError as exc:
        return [f"{label} is not a valid format template: {exc}"]
    unknown = sorted(names - WAVE_TEMPLATE_FIELDS)
    return [f"{label} uses unknown placeholders: {unknown}"] if unknown else []


def check_codex_worker_placeholders(template: str) -> list[str]:
    """Placeholders of ``worker_invocation`` must be known to dispatch.py."""
    return _unknown_placeholders(template, "worker_invocation")


# The fallback Claude CLI has no OS sandbox, so its isolation is these flags.
FALLBACK_REQUIRED_FLAGS = ("--safe-mode", "--restricted", "--strict-mcp-config",
                           "--no-session-persistence")
FALLBACK_TOOLS = frozenset({"Read", "Grep", "Glob", "Write"})
# `--tools` only sets what exists; without `dontAsk` + a path-scoped allow rule a Write
# anywhere in the working directories (core_root included) is approved.
FALLBACK_ALLOWED_TOOLS = frozenset({"Read", "Grep", "Glob", "Edit(/{review_root}/**)"})
FALLBACK_PERMISSION_MODE = "dontAsk"
FALLBACK_ADD_DIRS = frozenset({"{project_root}", "{review_root}", "{core_root}"})
_FALLBACK_FORBIDDEN_FLAGS = ("--settings", "--setting-sources", "--mcp-config", "--plugin-dir",
                             "--plugin-url", "--agents", "--agent", "--permission-prompt-tool")
_FALLBACK_FORBIDDEN_TOOLS = ("Bash", "Edit", "MultiEdit", "NotebookEdit", "PowerShell",
                             "WebFetch", "WebSearch", "Agent", "Task", "Skill")
_TOOL_LIST_FLAGS = ("--tools", "--allowedTools", "--allowed-tools")


def _flag_values(tokens: list[str], flags: tuple) -> list[list[str]]:
    """Values of each occurrence of a (variadic) flag: the following tokens up to the
    next option, split on commas. `--flag=value` counts too."""
    out: list[list[str]] = []
    for i, tok in enumerate(tokens):
        name, eq, inline = tok.partition("=")
        if name not in flags:
            continue
        raw = [inline] if eq else []
        if not eq:
            for nxt in tokens[i + 1:]:
                if nxt.startswith("-"):
                    break
                raw.append(nxt)
        out.append([v.strip() for r in raw for v in r.split(",") if v.strip()])
    return out


def check_codex_fallback_invocation(template: str) -> list[str]:
    """Structural assertion for the optional second-provider fallback command, on its
    shell tokens (a flag spelled inside the prompt does not count): safe/restricted
    mode, exactly the Read/Grep/Glob/Write tools, writes approved only under
    ``{review_root}`` in ``dontAsk`` mode, the same read-follow prompt, and no
    Codex-only effort args."""
    out = _unknown_placeholders(template, "fallback_invocation")
    try:
        tokens = shlex.split(template)
    except ValueError as exc:
        return out + [f"fallback_invocation cannot be split into arguments: {exc}"]
    if not _CODEX_AGENT_READFOLLOW_RE.search(template):
        out.append("fallback template has no read-follow ref to `agents/security.md`")
    for field in ("model", "review_root", "project_root", "slice_id", "slice_config"):
        if "{" + field + "}" not in template:
            out.append(f"fallback template does not use `{{{field}}}`")
    if "{effort_args}" in template:
        out.append("fallback template must not use `{effort_args}` (Codex-only flags)")
    for flag in FALLBACK_REQUIRED_FLAGS:
        if flag not in tokens:
            out.append(f"fallback template lacks `{flag}`")
    for tok in tokens:
        name = tok.partition("=")[0]
        if name.startswith(("--dangerously", "--allow-dangerously")):
            out.append(f"fallback template must not pass `{name}`")
        if name in _FALLBACK_FORBIDDEN_FLAGS:
            out.append(f"fallback template must not pass `{name}`")
    for flag in _TOOL_LIST_FLAGS:
        for values in _flag_values(tokens, (flag,)):
            for v in values:
                scoped_write = flag != "--tools" and v in FALLBACK_ALLOWED_TOOLS
                if v == "default" or (v.split("(")[0] in _FALLBACK_FORBIDDEN_TOOLS
                                      and not scoped_write):
                    out.append(f"fallback `{flag}` must not grant `{v}`")
    tools = _flag_values(tokens, ("--tools",))
    if len(tools) != 1 or set(tools[0]) != FALLBACK_TOOLS:
        out.append(f"fallback template must pass exactly one `--tools` "
                   f"{','.join(sorted(FALLBACK_TOOLS))}")
    allowed = _flag_values(tokens, ("--allowedTools", "--allowed-tools"))
    if len(allowed) != 1 or set(allowed[0]) != FALLBACK_ALLOWED_TOOLS:
        out.append(f"fallback template must pass exactly one `--allowedTools` "
                   f"{','.join(sorted(FALLBACK_ALLOWED_TOOLS))}")
    add_dirs = {v for values in _flag_values(tokens, ("--add-dir",)) for v in values}
    if add_dirs != FALLBACK_ADD_DIRS:
        out.append(f"fallback template must pass `--add-dir` for exactly "
                   f"{', '.join(sorted(FALLBACK_ADD_DIRS))}")
    modes = _flag_values(tokens, ("--permission-mode",))
    if modes != [[FALLBACK_PERMISSION_MODE]]:
        out.append(f"fallback template must pass exactly `--permission-mode "
                   f"{FALLBACK_PERMISSION_MODE}`")
    return out
