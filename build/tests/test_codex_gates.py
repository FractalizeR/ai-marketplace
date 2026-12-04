"""Codex structural gate tests + full Codex build integration."""

import contextlib
import io
import unittest
from pathlib import Path

import _common
from _common import ARTIFACTS, PLUGIN_ROOT

from unittest import mock

import build as build_cli
from bundle import codex_checklists, rewrite_checklist_for_codex
from derive import ArtifactKind
from gates import (check_codex_defensive_wording, check_codex_output, check_codex_dispatch_template,
                   check_codex_fanout_section, check_codex_fallback_invocation,
                   check_codex_worker_placeholders)
from build import render_codex_artifact


CLEAN_SKILL = '---\nname: security-project\ndescription: "audit"\n---\nbody with ${FR_SECURITY_CORE_ROOT}\n'


class OutputGateUnitTests(unittest.TestCase):
    def test_clean_skill_passes(self):
        self.assertEqual(check_codex_output(CLEAN_SKILL, is_skill=True), [])

    def test_args_is_forbidden_for_codex(self):
        # $ARGUMENTS must not survive.
        self.assertTrue(check_codex_output(CLEAN_SKILL.replace("body", "$ARGUMENTS"),
                                           is_skill=True))

    def test_core_root_leak(self):
        self.assertTrue(check_codex_output("x ${CLAUDE_PLUGIN_ROOT} y", is_skill=False))

    def test_task_leak(self):
        self.assertTrue(check_codex_output('Task(subagent_type="x", prompt="""y""")',
                                           is_skill=False))
        self.assertTrue(check_codex_output('Task subagent_type=security prompt="z"',
                                           is_skill=False))

    def test_task_leak_spacing_and_agent_name(self):
        for text in ('Task( subagent_type="x")', 'Task (subagent_type = "x")',
                     'Agent(subagent_type="x", prompt="y")'):
            with self.subTest(text=text):
                self.assertTrue(check_codex_output(text, is_skill=False))

    def test_auq_leak(self):
        self.assertTrue(check_codex_output("ask via AskUserQuestion now", is_skill=False))

    def test_mcp_leak(self):
        self.assertTrue(check_codex_output("use mcp__phpstorm__search_symbol", is_skill=False))

    def test_skill_missing_frontmatter_flagged(self):
        self.assertTrue(check_codex_output("no frontmatter here\n", is_skill=True))

    def test_skill_empty_description_flagged(self):
        # M2-Claude: a synthesized-but-empty description passes 3A silently unless the
        # gate positively asserts non-empty — it would then fail 3B validate_plugin.
        block = '---\nname: security-project\ndescription: ""\n---\nbody\n'
        problems = check_codex_output(block, is_skill=True)
        self.assertTrue(any("description" in p for p in problems))

    def test_skill_empty_name_flagged(self):
        block = '---\nname: \ndescription: "x"\n---\nbody\n'
        problems = check_codex_output(block, is_skill=True)
        self.assertTrue(any("name" in p for p in problems))

    def test_skill_allowed_tools_key_flagged(self):
        block = '---\nname: security-project\ndescription: "x"\nallowed-tools:\n  - Read\n---\nb\n'
        self.assertTrue(check_codex_output(block, is_skill=True))

    def test_agent_with_frontmatter_flagged(self):
        # E-C3: worker agent prose must be stripped of its Claude frontmatter.
        self.assertTrue(check_codex_output("---\nname: security\n---\nbody\n", is_skill=False))

    def test_agent_without_frontmatter_passes(self):
        self.assertEqual(check_codex_output("You are a worker.\n", is_skill=False), [])

    def test_orchestrator_xref_flagged(self):
        self.assertTrue(check_codex_output("see security-project.md step 4", is_skill=False))

    def test_agent_read_follow_ref_allowed(self):
        # agents/*.md and bare role refs are REAL bundled files → not a violation.
        for ref in ("read and follow agents/security.md",
                    "follow agents/security-recon.md"):
            with self.subTest(ref=ref):
                self.assertEqual(check_codex_output(f"body {ref}\n", is_skill=False), [])


class DispatchTemplateGateTests(unittest.TestCase):
    GOOD_WORKER = ('codex exec -m {model} -C {project_root} -s workspace-write '
                   '--add-dir {review_root} --skip-git-repo-check -o {capture} '
                   '"read and follow {core_root}/agents/security.md then audit"')
    GOOD_RECON = ('codex exec -m <HIGH_TIER> -C <PROJECT_ROOT> -s workspace-write '
                  '--add-dir <REVIEW_ROOT> --skip-git-repo-check '
                  '-o <REVIEW_ROOT>/captures/recon.capture.txt '
                  '"read and follow <FR_SECURITY_CORE_ROOT>/agents/security-recon.md"')

    def test_good_worker_passes(self):
        self.assertEqual(check_codex_dispatch_template(self.GOOD_WORKER), [])

    def test_good_recon_passes(self):
        self.assertEqual(check_codex_dispatch_template(self.GOOD_RECON), [])

    def test_missing_codex_exec(self):
        self.assertTrue(check_codex_dispatch_template(
            self.GOOD_WORKER.replace("codex exec", "run")))

    def test_missing_model_flag(self):
        self.assertTrue(check_codex_dispatch_template(
            self.GOOD_WORKER.replace("-m {model}", "")))

    def test_missing_add_dir(self):
        self.assertTrue(check_codex_dispatch_template(
            self.GOOD_WORKER.replace("--add-dir {review_root} ", "")))

    def test_missing_output_capture(self):
        self.assertTrue(check_codex_dispatch_template(
            self.GOOD_WORKER.replace("-o {capture} ", "")))

    def test_missing_read_follow_ref(self):
        self.assertTrue(check_codex_dispatch_template(
            self.GOOD_WORKER.replace("{core_root}/agents/security.md", "somewhere")))

    def test_dollar_core_root_agents_flagged(self):
        # E-C10: ${FR_SECURITY_CORE_ROOT}/agents in a fan-out template = str.format KeyError.
        bad = self.GOOD_WORKER.replace("{core_root}/agents/security.md",
                                       "${FR_SECURITY_CORE_ROOT}/agents/security.md")
        self.assertTrue(check_codex_dispatch_template(bad))


GOOD_FANOUT = (
    "### 8. Parallel worker launch\n\nNever pass `--worker-cmd-template`, `--timeout`, `--model-map` or `--adapter`; "
    "do not hand-run `codex exec`.\n\n```bash\n"
    "python3 ${FR_SECURITY_CORE_ROOT}/bin/shared/dispatch.py \\\n  --plan p.json \\\n"
    "  --pass 1 \\\n  --allow-gaps\n```\n"
)


class FanoutSectionGateTests(unittest.TestCase):
    def test_clean_section_passes_with_flags_named_in_prose(self):
        self.assertEqual(check_codex_fanout_section(GOOD_FANOUT), [])

    def test_each_forbidden_token_in_bash_fence_fires(self):
        for token in ("--worker-cmd-template 'x'", "--timeout 60", "codex exec -m m p",
                      "--model-map m.json", "--adapter a.json", "model_resolver --check"):
            with self.subTest(token=token):
                bad = GOOD_FANOUT.replace("--allow-gaps", f"--allow-gaps \\\n  {token}")
                problems = check_codex_fanout_section(bad)
                self.assertTrue(any(token.split()[0] in p for p in problems), problems)

    def test_no_dispatch_call_is_a_violation(self):
        self.assertTrue(check_codex_fanout_section("### 8\n\nprose only\n"))

    def test_dispatch_without_pass_is_a_violation(self):
        self.assertTrue(check_codex_fanout_section(GOOD_FANOUT.replace("  --pass 1 \\\n", "")))

    def test_forbidden_token_in_untyped_or_indented_or_tilde_fence_fires(self):
        for fence in ("```\n{body}\n```", "   ```bash\n   {body}\n   ```",
                      "- step:\n\n    ```sh\n    {body}\n    ```", "~~~\n{body}\n~~~",
                      "````text\n{body}\n````"):
            for token in ("--worker-cmd-template 'x'", "--timeout 60", "codex exec -m m p",
                          "--model-map m.json", "--adapter a.json", "model_resolver --check"):
                with self.subTest(fence=fence, token=token):
                    bad = GOOD_FANOUT + "\n" + fence.format(body=token) + "\n"
                    problems = check_codex_fanout_section(bad)
                    self.assertTrue(any(token.split()[0] in p for p in problems), problems)

    def test_dispatch_call_in_untyped_fence_counts(self):
        untyped = GOOD_FANOUT.replace("```bash\n", "```\n")
        self.assertEqual(check_codex_fanout_section(untyped), [])

    def test_unterminated_fence_is_still_inspected(self):
        bad = GOOD_FANOUT + "\n```\ncodex exec -m m p\n"
        self.assertTrue(check_codex_fanout_section(bad))

    def test_dispatch_mentioned_only_in_prose_is_not_a_call(self):
        prose = "### 8\n\nRun dispatch.py --pass 1.\n\n```bash\necho hi\n```\n"
        self.assertTrue(check_codex_fanout_section(prose))


class AdapterTemplateGateTests(unittest.TestCase):
    GOOD_FALLBACK = (
        'claude -p "read and follow {core_root}/agents/security.md then audit: '
        'review_root={review_root} project_root={project_root} slice_id={slice_id} '
        'slice_config={slice_config}" '
        "--model {model} --safe-mode --restricted --strict-mcp-config --no-session-persistence "
        "--tools Read,Grep,Glob,Write --permission-mode dontAsk "
        "--allowedTools Read,Grep,Glob,Edit(/{review_root}/**) "
        "--add-dir {project_root} --add-dir {review_root} --add-dir {core_root}"
    )

    def test_good_fallback_passes(self):
        self.assertEqual(check_codex_fallback_invocation(self.GOOD_FALLBACK), [])

    def test_real_adapter_fallback_passes(self):
        import json
        adapter = json.loads((_common.REPO_ROOT / "harness" / "codex" / "adapter.json")
                             .read_text(encoding="utf-8"))
        self.assertEqual(check_codex_fallback_invocation(adapter["fallback_invocation"]), [])

    def test_add_dir_set_is_constrained(self):
        base = self.GOOD_FALLBACK
        for bad in (base + " --add-dir /etc",
                    base.replace(" --add-dir {core_root}", ""),
                    base.replace("--add-dir {core_root}", "--add-dir /")):
            self.assertTrue(any("--add-dir" in m for m in check_codex_fallback_invocation(bad)),
                            bad)

    def test_space_separated_tool_lists_are_parsed(self):
        g = (self.GOOD_FALLBACK
             .replace("--tools Read,Grep,Glob,Write", "--tools Read Grep Glob Write")
             .replace("--allowedTools Read,Grep,Glob,", "--allowed-tools Read Grep Glob "))
        self.assertEqual(check_codex_fallback_invocation(g), [])

    def test_fallback_violations(self):
        g = self.GOOD_FALLBACK
        tools = "--tools Read,Grep,Glob,Write"
        allowed = "--allowedTools Read,Grep,Glob,Edit(/{review_root}/**)"
        for label, bad in (
            ("no read-follow", g.replace("{core_root}/agents/security.md", "x")),
            ("no model", g.replace("{model}", "m")),
            ("no slice_id", g.replace("slice_id={slice_id}", "")),
            ("no slice_config", g.replace("slice_config={slice_config}", "")),
            ("no safe-mode", g.replace("--safe-mode ", "")),
            ("no restricted", g.replace("--restricted ", "")),
            ("no strict-mcp-config", g.replace("--strict-mcp-config ", "")),
            ("no no-session-persistence", g.replace("--no-session-persistence ", "")),
            ("effort args", g + " {effort_args}"),
            ("unknown placeholder", g + " {nope}"),
            ("unclosed quote", g + ' "x'),
            ("no --tools", g.replace(tools + " ", "")),
            ("--tools default", g.replace(tools, "--tools default")),
            ("--tools with Bash", g.replace(tools, tools + ",Bash")),
            ("--tools with Edit", g.replace(tools, tools + ",Edit")),
            ("--tools with WebFetch", g.replace(tools, tools + ",WebFetch")),
            ("--tools with WebSearch", g.replace(tools, tools + ",WebSearch")),
            ("--tools with Agent", g.replace(tools, tools + ",Agent")),
            ("--tools with Task", g.replace(tools, tools + ",Task")),
            ("--tools missing Write", g.replace(tools, "--tools Read,Grep,Glob")),
            ("second --tools", g + " --tools Bash"),
            ("allowed bare Write", g.replace(allowed, allowed + ",Write")),
            ("allowed bare Edit", g.replace(allowed, allowed + ",Edit")),
            ("allowed Bash", g.replace(allowed, allowed + ",Bash(touch *)")),
            ("allowed Edit elsewhere", g.replace("Edit(/{review_root}/**)",
                                                  "Edit(/{core_root}/**)")),
            ("no --allowedTools", g.replace(allowed + " ", "")),
            ("no permission mode", g.replace("--permission-mode dontAsk ", "")),
            ("permission mode acceptEdits", g.replace("dontAsk", "acceptEdits")),
            ("permission mode bypass", g.replace("dontAsk", "bypassPermissions")),
            ("second permission mode", g + " --permission-mode acceptEdits"),
            ("dangerously skip", g + " --dangerously-skip-permissions"),
            ("allow dangerously", g + " --allow-dangerously-skip-permissions"),
            ("settings", g + " --settings {review_root}/s.json"),
            ("mcp config", g + " --mcp-config m.json"),
        ):
            with self.subTest(label):
                self.assertTrue(check_codex_fallback_invocation(bad), label)

    def test_flags_inside_the_prompt_do_not_count(self):
        g = self.GOOD_FALLBACK
        moved = g.replace(" --safe-mode", "").replace(
            "slice_config={slice_config}", "slice_config={slice_config} --safe-mode")
        self.assertTrue(any("--safe-mode" in p for p in check_codex_fallback_invocation(moved)))
        noisy = g.replace("slice_config={slice_config}",
                          "slice_config={slice_config} never use Bash or "
                          "--dangerously-skip-permissions or --permission-mode bypassPermissions")
        self.assertEqual(check_codex_fallback_invocation(noisy), [])

    def test_worker_placeholders_subset(self):
        self.assertEqual(check_codex_worker_placeholders("a {model} {effort_args} {mode}"), [])
        self.assertTrue(check_codex_worker_placeholders("a {nope}"))
        self.assertTrue(check_codex_worker_placeholders("a {unclosed"))


class FullBuildIntegrationTests(unittest.TestCase):
    def test_all_artifacts_pass_gates(self):
        for path, kind in ARTIFACTS.items():
            with self.subTest(artifact=path.name):
                out, problems = render_codex_artifact(path)
                self.assertEqual(problems, [])
                is_skill = kind is ArtifactKind.COMMAND
                self.assertEqual(check_codex_output(out, is_skill=is_skill), [],
                                 f"gate violations in {path.name}")

    def test_render_is_deterministic(self):
        for path in ARTIFACTS:
            with self.subTest(artifact=path.name):
                self.assertEqual(render_codex_artifact(path), render_codex_artifact(path))

    def test_build_guard_rejects_dispatch_template_without_codex_exec(self):
        proj = next(p for p in ARTIFACTS if p.name == "security-project.md")
        real = build_cli.load_templates

        def gutted(name, root):
            return {a: t.__class__(t.path, t.source_sha256,
                                   "### x\n\njust prose, no dispatch primitive\n")
                    for a, t in real(name, root).items()}

        with mock.patch.object(build_cli, "load_templates", gutted):
            _out, problems = render_codex_artifact(proj)
        self.assertTrue(any("[4-recon-phase]" in p for p in problems), problems)
        self.assertTrue(any("[8-parallel-worker-launch]" in p for p in problems), problems)
        self.assertTrue(any("`dispatch.py`" in p for p in problems), problems)


class DefensiveWordingTests(unittest.TestCase):
    """Claude keeps the original prose; the Codex worker and the bundled checklists
    carry the defensive-review wording."""

    PHRASES = ("concrete exploit", "Concrete Payload", "EXPLOITATION SCENARIO", "exploit path")

    def test_gate_flags_each_phrase_case_insensitively(self):
        for phrase in self.PHRASES:
            with self.subTest(phrase=phrase):
                self.assertTrue(check_codex_defensive_wording(f"a {phrase} b"))
                self.assertTrue(check_codex_output(f"a {phrase} b", is_skill=False))
        self.assertEqual(check_codex_defensive_wording("traced data path"), [])

    def test_rewrite_covers_both_variants(self):
        for src in ("sink + a concrete exploit path)", "sink + concrete exploit path)"):
            with self.subTest(src=src):
                self.assertEqual(rewrite_checklist_for_codex(src),
                                 "sink, and the control that is missing or broken)")

    def test_rendered_worker_is_defensive(self):
        out, problems = render_codex_artifact(PLUGIN_ROOT / "agents" / "security.md")
        self.assertEqual(problems, [])
        self.assertEqual(check_codex_defensive_wording(out), [])
        self.assertIn("Trigger condition", out)
        self.assertIn("This is a defensive review.", out)

    def test_claude_worker_keeps_its_wording(self):
        text = (PLUGIN_ROOT / "agents" / "security.md").read_text(encoding="utf-8")
        self.assertIn("Exploitation scenario", text)

    def test_every_methodology_paragraph_is_rewritten(self):
        rewritten = codex_checklists(PLUGIN_ROOT)
        with_paragraph = 0
        for rel, text in rewritten.items():
            with self.subTest(checklist=str(rel)):
                self.assertEqual(check_codex_defensive_wording(text), [])
                source = (PLUGIN_ROOT / "checklists" / rel).read_text(encoding="utf-8")
                if "These are typical patterns" in source:
                    with_paragraph += 1
                    self.assertNotEqual(text, source)
                    self.assertIn("the control that is missing or broken", text)
        self.assertGreater(with_paragraph, 0)

    def test_check_fails_on_unrewritten_checklist(self):
        fake = {Path("core/x.md"): "sink + an exploit path"}
        with mock.patch.object(build_cli, "codex_checklists", lambda root: fake), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            rc = build_cli.main(["--mode=check"])
        self.assertEqual(rc, 1)
        self.assertIn("checklists/core/x.md: offensive wording", err.getvalue())

    def test_check_fails_on_offensive_template(self):
        real = build_cli.load_templates

        def offensive(name, root):
            tpls = real(name, root)
            if name == "security":
                goal = tpls["goal"]
                tpls["goal"] = goal.__class__(goal.path, goal.source_sha256,
                                              goal.body + "\nGive a concrete payload.\n")
            return tpls

        with mock.patch.object(build_cli, "load_templates", offensive), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            rc = build_cli.main(["--mode=check"])
        self.assertEqual(rc, 1)
        self.assertIn("security.md: offensive wording 'concrete payload'", err.getvalue())


if __name__ == "__main__":
    unittest.main()
