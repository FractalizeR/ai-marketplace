"""File review coverage: `reviewed_files` block parsing, `file_review.compute`,
the `## File review coverage` REPORT section and the `file_review` key of
findings.json. Fixtures are synthetic."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dedupe import file_review as fr  # noqa: E402
from dedupe.parser import extract_reviewed_files, parse_wave  # noqa: E402

_CLI = str(Path(__file__).resolve().parent.parent / "dedupe_findings.py")

MARKER = "<!-- wave_format: 2 -->\n"
BEGIN = "<!-- reviewed_files:begin -->"
END = "<!-- reviewed_files:end -->"


def _vuln(n=1, file="src/A.php", line=10) -> str:
    return (
        f"# Vulnerability {n}: [sql_injection]: `{file}:{line}`\n\n"
        "* **Severity**: High\n"
        "* **Confidence**: 9/10\n"
        "* **Category**: sql_injection\n"
        "* **sink_kind**: dql_concat\n"
        "* **root_cause_family**: injection\n"
        "* **enclosing_symbol**: A::run\n"
        "* **sink_snippet**: $em->createQuery($s);\n"
        "* **Description**: synthetic\n"
        "* **Discovered via**: checklist:test.md\n"
    )


def _nv(n=1) -> str:
    return (
        f"# Needs validation {n}: [missing_authz]: `src/B.php:5`\n\n"
        "* **sink_kind**: missing_authz\n"
        "* **root_cause_family**: authz\n"
        "* **enclosing_symbol**: B::run\n"
        "* **sink_snippet**: run();\n"
        "* **claimed_root_cause**: unclear\n"
        "* **blockers**: a fact outside the repo\n"
        "* **validation_plan_deployment**: check config\n"
    )


def _hard(n=1) -> str:
    return (
        f"# Hardening {n}: [weak_hash]: `src/C.php:7`\n\n"
        "* **sink_kind**: weak_hash\n"
        "* **root_cause_family**: crypto\n"
        "* **enclosing_symbol**: C::run\n"
        "* **sink_snippet**: md5($x);\n"
        "* **text**: note\n"
    )


def _block(*paths: str) -> str:
    return "\n".join([BEGIN, *paths, END]) + "\n"


class ExtractReviewedFilesTests(unittest.TestCase):
    def test_no_block_is_untouched(self):
        text = MARKER + _vuln()
        self.assertEqual(extract_reviewed_files(text), (text, None, []))

    def test_block_at_end(self):
        base = MARKER + _vuln()
        text, entries, warns = extract_reviewed_files(base + "\n" + _block("src/A.php", "src/B.php"))
        self.assertEqual(text, base)
        self.assertEqual(entries, ["src/A.php", "src/B.php"])
        self.assertEqual(warns, [])

    def test_block_in_the_middle(self):
        text = MARKER + _vuln(1) + "\n" + _block("src/A.php") + "\n" + _hard(2)
        cleaned, entries, _ = extract_reviewed_files(text)
        self.assertNotIn("reviewed_files", cleaned)
        self.assertEqual(entries, ["src/A.php"])
        wave = _parse_text(text)
        self.assertEqual(len(wave.findings), 1)
        self.assertEqual(len(wave.hardening), 1)
        self.assertNotIn("src/A.php", wave.findings[0].raw_body)

    def test_empty_block_is_a_present_empty_ledger(self):
        _, entries, warns = extract_reviewed_files(MARKER + _block())
        self.assertEqual(entries, [])
        self.assertEqual(warns, [])

    def test_two_blocks_are_a_union_without_warning(self):
        text = MARKER + _vuln() + _block("src/A.php") + _block("src/B.php", "src/A.php")
        _, entries, warns = extract_reviewed_files(text)
        self.assertEqual(sorted(set(entries)), ["src/A.php", "src/B.php"])
        self.assertEqual(warns, [])

    def test_unclosed_block_drops_marker_and_path_lines_only(self):
        text = MARKER + _vuln() + "\n" + BEGIN + "\nsrc/A.php\n- `src/B.php`\n"
        cleaned, entries, warns = extract_reviewed_files(text)
        self.assertEqual(cleaned, MARKER + _vuln())
        self.assertIsNone(entries)
        self.assertEqual(len(warns), 1)

    def test_unclosed_block_before_a_finding_keeps_the_finding(self):
        text = MARKER + BEGIN + "\nsrc/A.php\n" + _vuln()
        cleaned, entries, _ = extract_reviewed_files(text)
        self.assertEqual(cleaned, MARKER + _vuln())
        self.assertIsNone(entries)

    def test_block_without_trailing_newline(self):
        text = MARKER + _vuln() + BEGIN + "\nsrc/A.php\n" + END
        cleaned, entries, _ = extract_reviewed_files(text)
        self.assertEqual(entries, ["src/A.php"])
        self.assertNotIn("reviewed_files", cleaned)


class LedgerRobustnessTests(unittest.TestCase):
    """Synthetic wave files with malformed or look-alike ledger blocks."""

    def test_finding_inside_a_closed_block_survives(self):
        text = MARKER + BEGIN + "\nsrc/A.php\n" + _vuln(1) + END + "\n"
        cleaned, entries, warns = extract_reviewed_files(text)
        self.assertEqual(entries, ["src/A.php"])
        self.assertIn("# Vulnerability 1", cleaned)
        self.assertEqual(len(warns), 1)
        wave = _parse_text(text)
        self.assertEqual(len(wave.findings), 1)
        self.assertEqual(wave.reviewed_files, ["src/A.php"])

    def test_marker_without_inner_spaces_is_recognized(self):
        text = MARKER + _vuln() + "\n<!--reviewed_files:begin-->\nsrc/Z.php\n<!--  reviewed_files:end  -->\n"
        cleaned, entries, warns = extract_reviewed_files(text)
        self.assertEqual(entries, ["src/Z.php"])
        self.assertNotIn("src/Z.php", cleaned)
        self.assertEqual(warns, [])
        self.assertNotIn("src/Z.php", _parse_text(text).findings[0].raw_body)

    def test_markers_inside_fenced_snippet_are_not_a_block(self):
        for fence in ("```", "~~~"):
            with self.subTest(fence=fence):
                body = _vuln().replace(
                    "* **sink_snippet**: $em->createQuery($s);\n",
                    f"* **sink_snippet**: |\n    {fence}\n    echo 1;\n    {BEGIN}\n    src/Fake.php\n    {END}\n    {fence}\n",
                )
                text = MARKER + body + "\n" + _block("src/A.php")
                cleaned, entries, warns = extract_reviewed_files(text)
                self.assertEqual(entries, ["src/A.php"])
                self.assertIn("src/Fake.php", cleaned)
                self.assertEqual(warns, [])

    def test_fence_wrapping_only_the_block_is_accepted(self):
        for fence in ("```", "~~~~", "```text"):
            with self.subTest(fence=fence):
                close = fence.rstrip("text")
                text = MARKER + _vuln() + "\n" + fence + "\n" + _block("src/Z.php", "src/Y.php") + close + "\n"
                cleaned, entries, warns = extract_reviewed_files(text)
                self.assertEqual(entries, ["src/Z.php", "src/Y.php"])
                self.assertEqual(warns, [])
                self.assertNotIn("```", cleaned)
                self.assertNotIn("~~~", cleaned)
                self.assertNotIn("src/Z.php", _parse_text(text).findings[0].raw_body)

    def test_fence_with_markers_plus_code_stays_ignored(self):
        text = (MARKER + _vuln() + "\n```\n$x = 1;\n" + _block("src/Fake.php") + "```\n\n" + _block("src/A.php"))
        cleaned, entries, warns = extract_reviewed_files(text)
        self.assertEqual(entries, ["src/A.php"])
        self.assertIn("src/Fake.php", cleaned)
        self.assertEqual(warns, [])

    def test_unclosed_fence_does_not_hide_the_real_block(self):
        text = MARKER + _vuln().replace("$em->createQuery($s);", "```") + "\n" + _block("src/A.php")
        _, entries, _ = extract_reviewed_files(text)
        self.assertEqual(entries, ["src/A.php"])

    def test_partial_annotation_stays_a_ledger_line(self):
        text = MARKER + _vuln() + "\n" + _block("src/A.php", "src/G.php (partial)")
        cleaned, entries, _ = extract_reviewed_files(text)
        self.assertEqual(entries, ["src/A.php", "src/G.php (partial)"])
        self.assertNotIn("partial", cleaned)


def _parse_text(text: str):
    with tempfile.TemporaryDirectory() as d:
        waves = Path(d) / "waves"
        waves.mkdir()
        p = waves / "W1_PART1.md"
        p.write_text(text, encoding="utf-8")
        return parse_wave(p)


class ParseWaveWithLedgerTests(unittest.TestCase):
    def test_block_before_marker_keeps_format_two(self):
        text = _block("src/A.php") + MARKER + _vuln(1) + "\n" + _nv(2) + "\n" + _hard(3)
        wave = _parse_text(text)
        self.assertEqual(wave.reviewed_files, ["src/A.php"])
        self.assertEqual((len(wave.findings), len(wave.needs_validation), len(wave.hardening)), (1, 1, 1))

    def test_unclosed_block_leaves_findings_identical_and_ledger_absent(self):
        clean = MARKER + _vuln(1) + "\n" + _nv(2)
        dirty = clean + "\n" + BEGIN + "\nsrc/A.php\nsrc/B.php\n"
        a, b = _parse_text(clean), _parse_text(dirty)
        self.assertIsNone(b.reviewed_files)
        self.assertEqual(len(b.warnings), 1)
        self.assertEqual([f.raw_body for f in a.findings], [f.raw_body for f in b.findings])
        self.assertEqual([f.sink_hash for f in a.findings], [f.sink_hash for f in b.findings])
        self.assertEqual([n.raw_body for n in a.needs_validation], [n.raw_body for n in b.needs_validation])
        self.assertNotIn("reviewed_files", b.needs_validation[0].raw_body)
        self.assertNotIn("src/A.php", b.needs_validation[0].raw_body)

    def test_closed_block_keeps_bodies_identical(self):
        clean = MARKER + _vuln(1)
        with_block = clean + "\n" + _block("src/A.php")
        a, b = _parse_text(clean), _parse_text(with_block)
        self.assertEqual(a.findings[0].raw_body, b.findings[0].raw_body)

    def test_legacy_file_without_marker(self):
        wave = _parse_text(_vuln(1) + _block("src/A.php"))
        self.assertEqual(wave.reviewed_files, ["src/A.php"])
        self.assertEqual(len(wave.findings), 1)


class NormalizeEntriesTests(unittest.TestCase):
    def test_prefixes_backticks_and_dot_slash(self):
        out, warns = fr.normalize_entries(
            ["- src/A.php", "`src/B.php`", "./src/C.php", "- `./src/D.php`", "src/A.php", ""],
            Path("/proj"),
        )
        self.assertEqual(out, ["src/A.php", "src/B.php", "src/C.php", "src/D.php"])
        self.assertEqual(warns, [])

    def test_absolute_under_root_becomes_relative(self):
        out, warns = fr.normalize_entries(["/proj/src/A.php"], Path("/proj"))
        self.assertEqual(out, ["src/A.php"])
        self.assertEqual(warns, [])

    def test_absolute_outside_root_dropped_with_warning(self):
        out, warns = fr.normalize_entries(["/etc/passwd", "src/A.php", "../x.php"], Path("/proj"), label="W1_PART1")
        self.assertEqual(out, ["src/A.php"])
        self.assertEqual(len(warns), 1)
        self.assertIn("W1_PART1", warns[0])


class NormalizeLedgerShapesTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_line_suffix_and_backslashes_are_normalized(self):
        out, warns = fr.normalize_entries(
            ["src/F.php:12", "`src/G.php:3-9`", "src\\Sub\\H.php"], self.root,
            targets={"src/F.php", "src/G.php", "src/Sub/H.php"},
        )
        self.assertEqual(out, ["src/F.php", "src/G.php", "src/Sub/H.php"])
        self.assertEqual(warns, [])

    def test_partial_is_dropped_with_one_aggregated_warning(self):
        out, warns = fr.normalize_entries(
            ["src/A.php", "src/G.php (partial)", "src/Nope.php"], self.root,
            label="W1_PART1", targets={"src/A.php", "src/G.php"},
        )
        self.assertEqual(out, ["src/A.php"])
        self.assertEqual(len(warns), 1)
        self.assertIn("W1_PART1", warns[0])
        self.assertIn("src/G.php (partial)", warns[0])
        self.assertIn("src/Nope.php", warns[0])

    def test_existing_file_outside_targets_is_kept_silently(self):
        (self.root / "src").mkdir()
        (self.root / "src" / "X.php").write_text("<?php")
        out, warns = fr.normalize_entries(["src/X.php:4"], self.root, targets={"src/A.php"})
        self.assertEqual(out, ["src/X.php"])
        self.assertEqual(warns, [])

    def test_compute_counts_suffixed_entry_as_read_and_warns_on_junk(self):
        plan = _plan(("W1_PART1", ["src/F.php", "src/G.php"]))
        r = fr.compute(plan, {"W1_PART1": ["src/F.php:12", "src/G.php (partial)"]}, {"W1_PART1"}, self.root)
        self.assertEqual(r.slices[0].unreviewed, ["src/G.php"])
        self.assertEqual(len(r.warnings), 1)


def _plan(*slices) -> list[dict]:
    return [{"slice_id": sid, "target_files": list(files)} for sid, files in slices]


class ComputeTests(unittest.TestCase):
    root = Path("/proj")

    def test_present_slice_reports_unreviewed_own_targets(self):
        plan = _plan(("W1_PART1", ["a.php", "b.php"]))
        r = fr.compute(plan, {"W1_PART1": ["a.php"]}, {"W1_PART1"}, self.root)
        self.assertEqual(r.slices[0].ledger, "present")
        self.assertEqual(r.slices[0].unreviewed, ["b.php"])
        self.assertEqual(r.never_reviewed, ["b.php"])
        self.assertEqual(r.unknown, [])

    def test_no_file_and_no_block_make_files_unknown(self):
        plan = _plan(("W1_PART1", ["a.php"]), ("W2_PART1", ["b.php"]))
        r = fr.compute(plan, {"W2_PART1": None}, {"W2_PART1"}, self.root)
        self.assertEqual([(s.slice_id, s.ledger) for s in r.slices], [("W1_PART1", "no_file"), ("W2_PART1", "no_block")])
        self.assertEqual(r.never_reviewed, [])
        self.assertEqual(r.unknown, ["a.php", "b.php"])
        self.assertEqual(r.slices[0].unreviewed, [])

    def test_file_read_by_another_slice_is_not_never_reviewed(self):
        plan = _plan(("W1_PART1", ["a.php"]), ("W3_PART1", ["a.php"]))
        r = fr.compute(plan, {"W1_PART1": [], "W3_PART1": ["a.php"]}, {"W1_PART1", "W3_PART1"}, self.root)
        self.assertEqual(r.slices[0].unreviewed, ["a.php"])  # primary measure still shows the slice miss
        self.assertEqual(r.never_reviewed, [])

    def test_wave_file_outside_the_plan_still_counts_as_reader(self):
        plan = _plan(("W1_PART1", ["a.php"]))
        r = fr.compute(plan, {"W1_PART1": [], "WX_PART9": ["a.php"]}, {"W1_PART1", "WX_PART9"}, self.root)
        self.assertEqual(r.never_reviewed, [])
        self.assertEqual([s.slice_id for s in r.slices], ["W1_PART1"])

    def test_slice_with_empty_target_files(self):
        plan = _plan(("WINF_PART1", []))
        r = fr.compute(plan, {"WINF_PART1": []}, {"WINF_PART1"}, self.root)
        self.assertEqual(r.slices[0].target_count, 0)
        self.assertEqual((r.never_reviewed, r.unknown, r.in_scope_count), ([], [], 0))

    def test_as_dict_shape(self):
        r = fr.compute(_plan(("W1_PART1", ["a.php"])), {}, set(), self.root)
        self.assertEqual(
            r.as_dict(),
            {
                "slices": [{"slice_id": "W1_PART1", "ledger": "no_file", "target_count": 1, "unreviewed": []}],
                "never_reviewed": [],
                "unknown": ["a.php"],
            },
        )


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.waves = self.root / "waves"
        self.waves.mkdir()
        self.project = self.root / "project"
        self.project.mkdir()

    def _wave(self, slice_id: str, body: str) -> None:
        (self.waves / f"{slice_id}.md").write_text(body, encoding="utf-8")

    def _plan_file(self, plan: list[dict]) -> Path:
        path = self.root / "plan.json"
        path.write_text(json.dumps(plan), encoding="utf-8")
        return path

    def _run(self, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, _CLI, "--input-glob", str(self.waves / "*.md"),
             "--output", str(self.root / "REPORT.md"), "--project-root", str(self.project),
             "--no-state", *extra],
            capture_output=True, text=True,
        )

    def _findings(self) -> dict:
        return json.loads((self.root / "findings.json").read_text(encoding="utf-8"))

    def _report(self) -> str:
        return (self.root / "REPORT.md").read_text(encoding="utf-8")

    def test_without_plan_no_section_and_no_key(self):
        self._wave("W1_PART1", MARKER + _vuln() + _block("src/A.php"))
        proc = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("File review coverage", self._report())
        self.assertNotIn("file_review", self._findings())

    def test_split_report_with_plan(self):
        self._wave("W1_PART1", MARKER + _vuln() + "\n" + _block("src/A.php", "./src/B.php"))
        self._wave("W2_PART1", MARKER + _vuln(1, "src/D.php", 3))
        plan = _plan(("W1_PART1", ["src/A.php", "src/B.php", "src/C.php"]),
                     ("W2_PART1", ["src/D.php"]), ("W3_PART1", ["src/E.php"]))
        proc = self._run("--waves-plan", str(self._plan_file(plan)))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = self._report()
        self.assertIn("## File review coverage", report)
        self.assertLess(report.index("## File review coverage"), report.index("## Findings by category"))
        self.assertIn("| W1_PART1 | 3 | 1 | present |", report)
        self.assertIn("| W2_PART1 | 1 | n/a | no_block |", report)
        self.assertIn("| W3_PART1 | 1 | n/a | no_file |", report)
        self.assertIn("Read by no worker: 1 of 5 in-scope file(s); unknown (the owning slice has no usable ledger): 2.", report)
        self.assertIn("- `src/C.php`", report)
        review = self._findings()["file_review"]
        self.assertEqual(review["never_reviewed"], ["src/C.php"])
        self.assertEqual(review["unknown"], ["src/D.php", "src/E.php"])
        self.assertEqual(self._findings()["schema_version"], 1)

    def test_single_file_report_with_plan(self):
        self._wave("W1_PART1", MARKER + _vuln() + _block("src/A.php"))
        plan = _plan(("W1_PART1", ["src/A.php"]))
        proc = self._run("--single-file", "--waves-plan", str(self._plan_file(plan)))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("## File review coverage", self._report())
        self.assertIn("Read by no worker: 0 of 1 in-scope file(s)", self._report())
        self.assertEqual(self._findings()["file_review"]["never_reviewed"], [])

    def test_report_lists_only_first_fifty_paths(self):
        files = [f"src/F{i:03d}.php" for i in range(60)]
        self._wave("W1_PART1", MARKER + _vuln() + _block())
        proc = self._run("--waves-plan", str(self._plan_file(_plan(("W1_PART1", files)))))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = self._report()
        self.assertIn("- `src/F049.php`", report)
        self.assertNotIn("- `src/F050.php`", report)
        self.assertIn("and 10 more", report)
        self.assertEqual(len(self._findings()["file_review"]["never_reviewed"]), 60)

    def test_zero_input_pass_marks_every_slice_no_file(self):
        (self.root / "dispatch_gaps.json").write_text(
            json.dumps([{"slice_id": "W1_PART1", "reason": "crashed", "returncode": 1}]), encoding="utf-8")
        plan = _plan(("W1_PART1", ["src/A.php"]), ("W2_PART1", ["src/B.php"]))
        proc = self._run("--waves-plan", str(self._plan_file(plan)))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("INCOMPLETE", self._report())
        self.assertIn("| W1_PART1 | 1 | n/a | no_file |", self._report())
        review = self._findings()["file_review"]
        self.assertEqual([s["ledger"] for s in review["slices"]], ["no_file", "no_file"])
        self.assertEqual(review["unknown"], ["src/A.php", "src/B.php"])

    def test_warnings_print_once_per_file(self):
        self._wave("W1_PART1", MARKER + _vuln() + BEGIN + "\nsrc/A.php\n")
        # A dispatch gap makes the CLI parse the file a second time.
        (self.root / "dispatch_gaps.json").write_text(
            json.dumps([{"slice_id": "W1_PART1", "reason": "x", "returncode": 1}]), encoding="utf-8")
        proc = self._run("--waves-plan", str(self._plan_file(_plan(("W1_PART1", ["src/A.php"])))))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr.count("unclosed"), 1, proc.stderr)
        self.assertIn("W1_PART1.md", proc.stderr)
        self.assertIn("| W1_PART1 | 1 | n/a | no_block |", self._report())

    def test_absolute_path_outside_root_warns_once(self):
        self._wave("W1_PART1", MARKER + _vuln() + _block("/elsewhere/x.php", "src/A.php"))
        proc = self._run("--waves-plan", str(self._plan_file(_plan(("W1_PART1", ["src/A.php"])))))
        self.assertEqual(proc.stderr.count("outside the project root"), 1, proc.stderr)
        self.assertEqual(self._findings()["file_review"]["never_reviewed"], [])

    def test_absolute_path_under_root_counts(self):
        self._wave("W1_PART1", MARKER + _vuln() + _block(str(self.project / "src" / "A.php")))
        proc = self._run("--waves-plan", str(self._plan_file(_plan(("W1_PART1", ["src/A.php"])))))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self._findings()["file_review"]["slices"][0]["unreviewed"], [])

    def test_reruns_are_byte_identical(self):
        self._wave("W1_PART1", MARKER + _vuln() + _block("src/A.php"))
        args = ("--waves-plan", str(self._plan_file(_plan(("W1_PART1", ["src/A.php", "src/B.php"])))))
        self._run(*args)
        first = (self._report(), (self.root / "findings.json").read_bytes())
        self._run(*args)
        self.assertEqual(first, (self._report(), (self.root / "findings.json").read_bytes()))

    def test_ledger_does_not_change_verdict_sections(self):
        body = MARKER + _vuln(1) + "\n" + _nv(2) + "\n" + _hard(3)
        self._wave("W1_PART1", body)
        self._run()
        without = json.loads((self.root / "findings.json").read_text())
        self._wave("W1_PART1", body + "\n" + _block("src/A.php"))
        self._run()
        with_block = json.loads((self.root / "findings.json").read_text())
        for key in ("confirmed", "needs_validation", "hardening"):
            self.assertEqual(without[key], with_block[key])


if __name__ == "__main__":
    unittest.main()
