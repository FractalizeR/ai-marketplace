"""Tests for `dedupe/export.py` (P2.4 — `findings.json` public contract) and
its wiring into `dedupe_findings.py`'s CLI (wave_format=2 verdict buckets:
`parse_wave` per file, `attach_side_records(merged + manual, ...)`, unmatched
records reaching the renderer, `findings.json` written every run)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dedupe as df  # noqa: E402
from dedupe import pipeline  # noqa: E402
from dedupe.export import (  # noqa: E402
    FINDINGS_JSON_NAME,
    SCHEMA_VERSION,
    build_findings_export,
)

_CLI_SCRIPT = str(Path(__file__).resolve().parent.parent / "dedupe_findings.py")

WAVE_FORMAT_MARKER = "<!-- wave_format: 2 -->\n"


# ---------------------------------------------------------------------------
# Fixture builders — self-contained (no cross-import from
# test_dedupe_findings.py; kept deliberately minimal for this file's needs).
# ---------------------------------------------------------------------------


def _vuln_block(
    n: int, sink_file: str, sink_line: int, sink_kind: str, root_cause_family: str,
    enclosing_symbol: str, sink_snippet: str, *,
    severity: str = "High", confidence: int = 9, category: str = "sql_injection",
) -> str:
    return (
        f"# Vulnerability {n}: [{category}]: `{sink_file}:{sink_line}`\n\n"
        f"* **Severity**: {severity}\n"
        f"* **Confidence**: {confidence}/10\n"
        f"* **Category**: {category}\n"
        f"* **sink_kind**: {sink_kind}\n"
        f"* **root_cause_family**: {root_cause_family}\n"
        f"* **enclosing_symbol**: {enclosing_symbol}\n"
        f"* **sink_snippet**: {sink_snippet}\n"
        f"* **Description**: test desc\n"
        f"* **Data path**: X -> {sink_file}:{sink_line}\n"
        f"* **Exploitation scenario**: test payload\n"
        f"* **Impact**: test impact\n"
        f"* **Recommendation**: test fix\n"
        f"* **Discovered via**: checklist:test.md\n\n"
    )


def _nv_block(
    n: int, sink_file: str, sink_line: int, sink_kind: str, root_cause_family: str,
    enclosing_symbol: str, sink_snippet: str, *, claimed_root_cause: str = "unclear",
) -> str:
    return (
        f"# Needs validation {n}: [{sink_kind}]: `{sink_file}:{sink_line}`\n\n"
        f"* **sink_kind**: {sink_kind}\n"
        f"* **root_cause_family**: {root_cause_family}\n"
        f"* **enclosing_symbol**: {enclosing_symbol}\n"
        f"* **sink_snippet**: {sink_snippet}\n"
        f"* **claimed_root_cause**: {claimed_root_cause}\n"
        f"* **trace**: some -> trace\n"
        f"* **blockers**: a fact outside the repo\n"
        f"* **validation_plan_deployment**: check deployment config\n\n"
    )


def _hardening_block(
    n: int, sink_file: str, sink_line: int, sink_kind: str, root_cause_family: str,
    enclosing_symbol: str, sink_snippet: str, *, text: str = "hardening observation",
    condition_keys: str = "",
) -> str:
    keys_line = f"* **condition_keys**: {condition_keys}\n" if condition_keys else ""
    return (
        f"# Hardening {n}: [{sink_kind}]: `{sink_file}:{sink_line}`\n\n"
        f"* **sink_kind**: {sink_kind}\n"
        f"* **root_cause_family**: {root_cause_family}\n"
        f"* **enclosing_symbol**: {enclosing_symbol}\n"
        f"* **sink_snippet**: {sink_snippet}\n"
        f"* **text**: {text}\n"
        f"{keys_line}\n"
    )


def _write(tmpdir: Path, filename: str, *blocks: str) -> Path:
    path = tmpdir / filename
    path.write_text(WAVE_FORMAT_MARKER + "\n".join(blocks), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# export.py — unit-level contract tests.
# ---------------------------------------------------------------------------


class ExportSchemaTests(unittest.TestCase):
    def _confirmed(self, snippet, **kw):
        base = dict(
            title_line="h", sink_file="src/Repo.php", sink_line=42,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="Repo::find", sink_snippet=snippet,
            severity="High", confidence=9,
        )
        base.update(kw)
        return df.Finding(**base)

    def test_schema_version_present(self):
        payload = build_findings_export([], [], [], [])
        self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
        self.assertIsInstance(payload["schema_version"], int)

    def test_file_review_key_is_additive_and_optional(self):
        from dedupe.file_review import FileReview
        self.assertNotIn("file_review", build_findings_export([], [], [], []))
        payload = build_findings_export([], [], [], [], file_review=FileReview())
        self.assertEqual(payload["file_review"], {"slices": [], "never_reviewed": [], "unknown": []})
        self.assertEqual(payload["schema_version"], 1)

    def test_empty_input_yields_empty_lists_not_missing_keys(self):
        payload = build_findings_export([], [], [], [])
        self.assertEqual(payload["confirmed"], [])
        self.assertEqual(payload["needs_validation"], [])
        self.assertEqual(payload["hardening"], [])

    def test_no_run_varying_fields(self):
        """No key anywhere in the payload should be a run id / timestamp /
        wall-clock-derived value — the payload must be reproducible byte for
        byte from the same input objects, called twice."""
        f = self._confirmed("$q = $em->createQuery($s);")
        merged, manual = df.dedupe([f])
        p1 = build_findings_export(merged, manual, [], [])
        p2 = build_findings_export(merged, manual, [], [])
        self.assertEqual(json.dumps(p1, sort_keys=True), json.dumps(p2, sort_keys=True))
        # Defensive: scan every key at every level for the usual run-varying
        # names -- a future field addition on the wrong axis fails loudly.
        forbidden_substrings = ("timestamp", "run_id", "run_seq", "generated_at", "created_at")
        text = json.dumps(p1).lower()
        for token in forbidden_substrings:
            self.assertNotIn(token, text, f"payload contains a run-varying-looking key: {token!r}")

    def test_merged_from_is_exported_not_just_primary(self):
        """[MERGED_DESPITE_HASH_MISMATCH] absorbs a losing snippet with a
        DIFFERENT sink_hash into `merged_from` -- the plan's core requirement
        is that the LOSER's sink_hash still appears in findings.json, or the
        live-validation sink_hash-set metric silently shrinks whenever the
        primary-selection coin toss changes winner across runs."""
        f_low = self._confirmed("$q = $em->createQuery($a);", confidence=8, raw_body="short")
        f_high = self._confirmed(
            "$q = $em->createQuery($b);", confidence=10,
            raw_body="much longer body wins as primary",
        )
        merged, manual = df.dedupe([f_low, f_high])
        self.assertEqual(len(merged), 1)
        self.assertEqual(len(merged[0].merged_from), 1)
        loser_hash = merged[0].merged_from[0].sink_hash
        winner_hash = merged[0].primary.sink_hash
        self.assertNotEqual(loser_hash, winner_hash)

        payload = build_findings_export(merged, manual, [], [])
        exported_hashes = {e["sink_hash"] for e in payload["confirmed"]}
        self.assertIn(winner_hash, exported_hashes)
        self.assertIn(loser_hash, exported_hashes,
                       "merged_from finding's sink_hash must be exported too")
        self.assertEqual(len(payload["confirmed"]), 2)
        primaries = [e for e in payload["confirmed"] if e["is_primary"]]
        losers = [e for e in payload["confirmed"] if not e["is_primary"]]
        self.assertEqual(len(primaries), 1)
        self.assertEqual(len(losers), 1)
        # Both constituents share the same group key so a consumer can join.
        self.assertEqual(primaries[0]["primary_sink_hash"], winner_hash)
        self.assertEqual(losers[0]["primary_sink_hash"], winner_hash)

    def test_matched_needs_validation_carries_matched_to(self):
        snippet = "$q = $em->createQuery($s);"
        merged, manual = df.dedupe([self._confirmed(snippet)])
        nv = df.NeedsValidation(
            sink_file="src/Repo.php", sink_line=42, sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="Repo::find",
            sink_snippet=snippet,
        )
        pipeline.attach_side_records(merged, [nv], [])

        payload = build_findings_export(merged, manual, [], [])
        self.assertEqual(len(payload["needs_validation"]), 1)
        entry = payload["needs_validation"][0]
        self.assertEqual(entry["matched_to"], merged[0].primary.sink_hash)
        self.assertEqual(entry["sink_hash"], nv.sink_hash)

    def test_loosely_bound_record_carries_matched_to_and_the_flag(self):
        # `matched_to` alone no longer implies the two rows quoted the same
        # text; the flag is what a consumer filters on for the strict reading.
        merged, manual = df.dedupe([self._confirmed("$q = $em->createQuery($s);")])
        nv = df.NeedsValidation(
            sink_file="src/Repo.php", sink_line=42, sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="Repo::find",
            sink_snippet="a different quotation of the same line",
        )
        pipeline.attach_side_records(merged, [nv], [])

        payload = build_findings_export(merged, manual, [], [])
        entry = payload["needs_validation"][0]
        self.assertEqual(entry["matched_to"], merged[0].primary.sink_hash)
        self.assertNotEqual(entry["sink_hash"], entry["matched_to"])
        self.assertIn(df.FLAG_ATTACHED_WITHOUT_HASH, entry["flags"])
        self.assertEqual(
            set(entry) - {"verdict", "sink_hash", "matched_to", "sink_file", "sink_line",
                          "sink_kind", "root_cause_family", "enclosing_symbol",
                          "claimed_root_cause", "blockers", "condition_keys",
                          "discovered_via", "source_file", "slice_id", "flags"},
            set(), "findings.json entry shape must not change",
        )

    def test_bucket_entries_carry_discovered_via(self):
        # Additive under schema 1: `## Checklist coverage` and triage read the
        # attribution of every verdict, not only `confirmed`.
        snippet = "$q = $em->createQuery($s);"
        merged, manual = df.dedupe([self._confirmed(snippet)])
        nv = df.NeedsValidation(
            sink_file="src/Repo.php", sink_line=42, sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="Repo::find",
            sink_snippet=snippet, discovered_via="checklist:checklists/core/injection.md",
        )
        hn = df.HardeningNote(
            sink_file="src/Other.php", sink_line=8, sink_kind="csrf_missing",
            root_cause_family="authz", enclosing_symbol="Other::run",
            sink_snippet="doIt();", text="note", discovered_via="exploratory",
        )
        bare = df.HardeningNote(
            sink_file="src/Other.php", sink_line=9, sink_kind="csrf_missing",
            root_cause_family="authz", enclosing_symbol="Other::run",
            sink_snippet="doMore();", text="note",
        )
        pipeline.attach_side_records(merged, [nv], [])

        payload = build_findings_export(merged, manual, [], [hn, bare])
        self.assertEqual(
            payload["needs_validation"][0]["discovered_via"], "checklist:checklists/core/injection.md"
        )
        self.assertEqual(
            [e["discovered_via"] for e in payload["hardening"]], ["exploratory", ""]
        )

    def test_unmatched_records_carry_null_matched_to(self):
        nv = df.NeedsValidation(
            sink_file="src/Other.php", sink_line=7, sink_kind="weak_random",
            root_cause_family="crypto", enclosing_symbol="Rand::gen",
            sink_snippet="mt_rand();",
        )
        hn = df.HardeningNote(
            sink_file="src/Other.php", sink_line=8, sink_kind="csrf_missing",
            root_cause_family="authz", enclosing_symbol="Rand::gen",
            sink_snippet="doIt();", text="note",
        )
        payload = build_findings_export([], [], [nv], [hn])
        self.assertEqual(len(payload["needs_validation"]), 1)
        self.assertEqual(len(payload["hardening"]), 1)
        self.assertIsNone(payload["needs_validation"][0]["matched_to"])
        self.assertIsNone(payload["hardening"][0]["matched_to"])

    def test_manual_review_bucket_is_tagged(self):
        """A finding that lands in `manual` (custom sink, not auto-promoted)
        must still be exported, tagged so a consumer can tell it apart."""
        custom = self._confirmed(
            "doCustomThing();", sink_kind="other:not_mapped_anywhere",
            root_cause_family="other:not_mapped_anywhere",
            severity="Medium", confidence=5,
        )
        merged, manual = df.dedupe([custom])
        self.assertEqual(merged, [])
        self.assertEqual(len(manual), 1)

        payload = build_findings_export(merged, manual, [], [])
        self.assertEqual(len(payload["confirmed"]), 1)
        self.assertEqual(payload["confirmed"][0]["review_bucket"], "manual_review")


# ---------------------------------------------------------------------------
# CLI wiring — end to end via subprocess, matching the DoD's literal command
# expectations (parse_wave per file, union attach, findings.json every run).
# ---------------------------------------------------------------------------


class _CliFixture:
    def _run_cli(self, tmpdir: Path, extra_args: list[str] | None = None) -> subprocess.CompletedProcess:
        args = [
            sys.executable, _CLI_SCRIPT,
            "--input-glob", str(tmpdir / "*.md"),
            "--output", str(tmpdir / "REPORT.md"),
        ]
        args.extend(extra_args or [])
        return subprocess.run(args, capture_output=True, text=True, check=True, cwd=str(tmpdir))

    def _mk_waves(self, tmpdir: Path) -> None:
        # W1: a confirmed finding + a matching needs_validation -> attaches.
        _write(
            tmpdir, "W1.md",
            _vuln_block(
                1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
                "$dql = 'SELECT' . $s;",
            ),
            _nv_block(
                1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
                "$dql = 'SELECT' . $s;",
            ),
        )
        # W2: an unmatched hardening note + an unmatched needs_validation.
        _write(
            tmpdir, "W2.md",
            _hardening_block(
                1, "src/Other.php", 99, "csrf_missing", "authz", "Other::do",
                "doSomething();",
            ),
            _nv_block(
                2, "src/Unrelated.php", 5, "weak_random", "crypto", "Rand::gen",
                "mt_rand();",
            ),
        )
        # W3: a custom-sink finding that lands in manual_review, plus a
        # matching needs_validation -- proves the union `merged + manual`
        # (not just `merged`) is what gets passed to attach_side_records.
        _write(
            tmpdir, "W3.md",
            _vuln_block(
                2, "src/Custom.php", 7, "other:not_mapped_anywhere",
                "other:not_mapped_anywhere", "Custom::act", "doCustomThing();",
                severity="Medium", confidence=5,
            ),
            _nv_block(
                3, "src/Custom.php", 7, "other:not_mapped_anywhere",
                "other:not_mapped_anywhere", "Custom::act", "doCustomThing();",
            ),
        )



class CliWiringTests(_CliFixture, unittest.TestCase):
    def test_findings_json_written_and_shaped(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_waves(tmpdir)
            self._run_cli(tmpdir)

            fj_path = tmpdir / FINDINGS_JSON_NAME
            self.assertTrue(fj_path.is_file())
            payload = json.loads(fj_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], SCHEMA_VERSION)

            confirmed = payload["confirmed"]
            self.assertEqual(
                {e["review_bucket"] for e in confirmed}, {"main", "manual_review"}
            )
            nv_entries = payload["needs_validation"]
            self.assertEqual(len(nv_entries), 3)
            matched = [e for e in nv_entries if e["matched_to"] is not None]
            unmatched = [e for e in nv_entries if e["matched_to"] is None]
            self.assertEqual(len(matched), 2, "W1's and W3's NV must attach (main AND manual_review)")
            self.assertEqual(len(unmatched), 1, "W2's Unrelated.php NV has no matching sink")

            hardening_entries = payload["hardening"]
            self.assertEqual(len(hardening_entries), 1)
            self.assertIsNone(hardening_entries[0]["matched_to"])

    def test_hardening_with_precondition_flagged_in_json_and_report(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            _write(
                tmpdir, "W1.md",
                _vuln_block(
                    1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
                    "$dql = 'SELECT' . $s;",
                ),
                _hardening_block(
                    1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
                    "$dql = 'SELECT' . $s;", condition_keys="internal_network_only",
                ),
                _hardening_block(
                    2, "src/Other.php", 99, "csrf_missing", "authz", "Other::do",
                    "doSomething();", condition_keys="other:any_caller",
                ),
                _hardening_block(
                    3, "src/Third.php", 3, "csrf_missing", "authz", "Third::do",
                    "doThird();", condition_keys="needs_separate_primitive",
                ),
            )
            self._run_cli(tmpdir)

            payload = json.loads((tmpdir / FINDINGS_JSON_NAME).read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
            flagged = {
                e["sink_file"]: df.FLAG_HARDENING_WITH_PRECONDITION in e["flags"]
                for e in payload["hardening"]
            }
            self.assertEqual(
                flagged,
                {"src/Repo.php": True, "src/Other.php": True, "src/Third.php": False},
            )
            attached = [e for e in payload["hardening"] if e["matched_to"] is not None]
            self.assertEqual([e["sink_file"] for e in attached], ["src/Repo.php"])

            report = (tmpdir / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("- Hardening notes carrying a precondition key: 2 ", report)

    def test_unmatched_records_render_in_report(self):
        """Regression: before this package, the CLI parsed wave_format=2
        buckets via parse_findings_file (discarding NV/hardening) and never
        called attach_side_records, so `## Needs validation` / `## Hardening
        notes` never reached REPORT.md even though the renderer supported
        them."""
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_waves(tmpdir)
            self._run_cli(tmpdir)
            report = (tmpdir / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("## Needs validation", report)
            self.assertIn("## Hardening notes", report)

    def test_findings_json_idempotent_across_repeated_runs(self):
        """DoD #6: findings.json must be byte-identical on runs 1, 2 and 3 in
        the same review_root, and so must REPORT.md (no cross-run diff)."""
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_waves(tmpdir)
            fj_path = tmpdir / FINDINGS_JSON_NAME

            report_path = tmpdir / "REPORT.md"

            self._run_cli(tmpdir)
            bytes_1, report_1 = fj_path.read_bytes(), report_path.read_bytes()
            self._run_cli(tmpdir)
            bytes_2, report_2 = fj_path.read_bytes(), report_path.read_bytes()
            self._run_cli(tmpdir)
            bytes_3, report_3 = fj_path.read_bytes(), report_path.read_bytes()

            self.assertEqual(bytes_1, bytes_2)
            self.assertEqual(bytes_2, bytes_3)
            self.assertEqual(report_1, report_2)
            self.assertEqual(report_2, report_3)

    def test_findings_json_written_in_single_file_mode(self):
        """`--single-file` (legacy monolithic report) must still get the
        public findings.json contract -- the fixed-path write is not gated
        on the split-report code path."""
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_waves(tmpdir)
            self._run_cli(tmpdir, extra_args=["--single-file"])
            payload = json.loads((tmpdir / FINDINGS_JSON_NAME).read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
            self.assertTrue(payload["confirmed"])

    def test_findings_json_written_on_zero_input_incomplete_run(self):
        """The INCOMPLETE zero-input branch (all waves failed) must still
        emit a (empty) findings.json -- a consumer must never have to guess
        whether a missing file means "no findings" or "run crashed before
        this stage"."""
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            gaps = tmpdir / "dispatch_gaps.json"
            gaps.write_text(
                json.dumps([{"slice_id": "W1", "reason": "timeout", "returncode": None}]),
                encoding="utf-8",
            )
            result = subprocess.run(
                [
                    sys.executable, _CLI_SCRIPT,
                    "--input-glob", str(tmpdir / "*.md"),
                    "--output", str(tmpdir / "REPORT.md"),
                ],
                capture_output=True, text=True, check=True, cwd=str(tmpdir),
            )
            self.assertIn("INCOMPLETE", result.stdout)
            fj_path = tmpdir / FINDINGS_JSON_NAME
            self.assertTrue(fj_path.is_file())
            payload = json.loads(fj_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
            self.assertEqual(payload["confirmed"], [])
            self.assertEqual(payload["needs_validation"], [])
            self.assertEqual(payload["hardening"], [])


# ---------------------------------------------------------------------------
# Run snapshot (`run_info.json` from wave planning) → `## Run` + findings.json `run`.
# ---------------------------------------------------------------------------

_CODEX_SNAPSHOT = {
    "plugin_version": "9.1.0", "harness": "codex", "bundle_version": "0.9.0",
    "models": {"orchestrator": "big", "orchestrator_source": "frsr", "high": "big", "fast": "small"},
    "reasoning_effort": "high", "config_model": "big",
    "tier_waves": {"high": ["W1"], "fast": ["W3"]},
}


class RunSnapshotCliTests(_CliFixture, unittest.TestCase):
    def _snapshot(self, tmpdir: Path, data: dict) -> None:
        (tmpdir / "run_info.json").write_text(json.dumps(data), encoding="utf-8")

    def _mk_sliced_waves(self, tmpdir: Path) -> None:
        """Slice-id names (`W1_PART1.md`), which the cost estimate needs."""
        self._mk_waves(tmpdir)
        for name in ("W1", "W2", "W3"):
            (tmpdir / f"{name}.md").rename(tmpdir / f"{name}_PART1.md")

    def _outputs(self, tmpdir: Path) -> tuple[str, dict]:
        report = (tmpdir / "REPORT.md").read_text(encoding="utf-8")
        payload = json.loads((tmpdir / FINDINGS_JSON_NAME).read_text(encoding="utf-8"))
        return report, payload

    def test_split_report_and_findings_json_carry_the_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_sliced_waves(tmpdir)
            self._snapshot(tmpdir, _CODEX_SNAPSHOT)
            self._run_cli(tmpdir)
            report, payload = self._outputs(tmpdir)
            self.assertIn("- Plugin: fr-security-review 9.1.0 (harness: codex, bundle 0.9.0)", report)
            self.assertIn("- High tier: big — W1", report)
            self.assertIn("- Fast tier: small — W3", report)
            self.assertLess(report.index("## Run"), report.index("## Executive Summary"))
            self.assertNotIn("## Estimated cost", report, "Anthropic-priced estimate is wrong for Codex")
            self.assertEqual(payload["run"]["models"]["high"], "big")
            self.assertEqual(payload["run"]["harness"], "codex")

    def test_single_file_report_carries_the_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_waves(tmpdir)
            self._snapshot(tmpdir, _CODEX_SNAPSHOT)
            self._run_cli(tmpdir, ["--single-file"])
            report, payload = self._outputs(tmpdir)
            self.assertIn("- Orchestrator: big (via frsr)", report)
            self.assertEqual(payload["run"]["plugin_version"], "9.1.0")

    def test_zero_input_incomplete_report_carries_the_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._snapshot(tmpdir, _CODEX_SNAPSHOT)
            (tmpdir / "dispatch_gaps.json").write_text(
                json.dumps([{"slice_id": "W1_PART1", "reason": "crash", "returncode": 1}]),
                encoding="utf-8",
            )
            self._run_cli(tmpdir)
            report, payload = self._outputs(tmpdir)
            self.assertIn("INCOMPLETE AUDIT", report)
            self.assertIn("- High tier: big", report)
            self.assertEqual(payload["run"]["models"]["fast"], "small")

    def test_missing_snapshot_says_not_recorded_and_keeps_cost(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_sliced_waves(tmpdir)
            self._run_cli(tmpdir)
            report, payload = self._outputs(tmpdir)
            self.assertIn("- Run metadata: not recorded", report)
            self.assertIn("## Estimated cost", report)
            self.assertEqual(payload["run"]["harness"], "unknown")

    def test_misshaped_snapshot_still_writes_the_report(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_waves(tmpdir)
            self._snapshot(tmpdir, {"harness": "codex", "tier_waves": ["W1"]})
            proc = self._run_cli(tmpdir)
            self.assertIn("WARNING", proc.stderr)
            report, payload = self._outputs(tmpdir)
            self.assertIn("- Run metadata: not recorded", report)
            self.assertEqual(payload["run"]["harness"], "unknown")

    def test_claude_snapshot_marks_tiers_as_aliases(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_waves(tmpdir)
            self._snapshot(tmpdir, {
                "plugin_version": "9.1.0", "harness": "claude",
                "models": {"orchestrator": "unknown", "high": "opus", "fast": "sonnet"},
                "tier_waves": {"high": ["W1"]},
            })
            self._run_cli(tmpdir)
            report, _ = self._outputs(tmpdir)
            self.assertIn("- High tier: opus (Claude Code alias) — W1", report)
            self.assertIn("- Fast tier: sonnet (Claude Code alias)\n", report)
            self.assertNotIn("Reasoning effort", report)

    def _journal(self, tmpdir: Path, data) -> None:
        text = data if isinstance(data, str) else json.dumps(data)
        (tmpdir / "dispatch_log.json").write_text(text, encoding="utf-8")

    @staticmethod
    def _attempt(kind="primary", model="model-a", effort="high", outcome="ok"):
        return {"kind": kind, "model": model, "effort": effort, "returncode": 0, "outcome": outcome}

    def _entry(self, attempts, tier="high", known=True):
        return {"tier": tier, "requested_model": "model-a", "model_known": known,
                "custom_template": not known, "pass": 1, "attempts": attempts,
                "outcome": attempts[-1]["outcome"]}

    def test_legacy_journal_with_fallback_attempt_renders(self):
        # A 5.5.x journal (the provider-refusal fallback was removed in 5.6.0) still
        # renders, and `fallback_used` stays in findings.json.
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_sliced_waves(tmpdir)
            self._snapshot(tmpdir, _CODEX_SNAPSHOT)
            self._journal(tmpdir, {"schema_version": 1, "slices": {
                "W1_PART1": self._entry([self._attempt(outcome="refused"),
                                         self._attempt("fallback", "model-c", None)]),
                "W2_PART1": self._entry([self._attempt(outcome="crash")]),
            }})
            self._run_cli(tmpdir)
            report, payload = self._outputs(tmpdir)
            self.assertIn("saved by fallback model model-c (W1_PART1)", report)
            self.assertIn("- Reasoning effort: high (passed per process)", report)
            self.assertNotIn("Codex config.toml", report)
            self.assertIn("recovered after the dispatcher (W2_PART1)", " ".join(report.split()))
            slices = payload["run"]["slices"]
            self.assertTrue(slices["W1_PART1"]["fallback_used"])
            self.assertEqual(slices["W2_PART1"]["outcome"], "recovered")
            self.assertEqual(payload["run"]["reasoning_effort"], "high")
            self.assertEqual(payload["schema_version"], 1)

    def test_new_journal_refused_slice_is_failed_without_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_sliced_waves(tmpdir)
            self._snapshot(tmpdir, _CODEX_SNAPSHOT)
            (tmpdir / "W2_PART1.md").unlink()
            self._journal(tmpdir, {"schema_version": 1, "slices": {
                "W1_PART1": self._entry([self._attempt()]),
                "W2_PART1": self._entry([self._attempt(outcome="refused")]),
            }})
            self._run_cli(tmpdir)
            report, payload = self._outputs(tmpdir)
            self.assertIn("1 failed (W2_PART1)", report)
            self.assertNotIn("fallback", report.lower())
            slices = payload["run"]["slices"]
            self.assertEqual([a["kind"] for a in slices["W2_PART1"]["attempts"]], ["primary"])
            self.assertIs(slices["W1_PART1"]["fallback_used"], False)
            self.assertIs(slices["W2_PART1"]["fallback_used"], False)

    def test_no_journal_keeps_config_effort_line_and_no_slices(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_sliced_waves(tmpdir)
            self._snapshot(tmpdir, _CODEX_SNAPSHOT)
            self._run_cli(tmpdir)
            report, payload = self._outputs(tmpdir)
            self.assertIn("- Reasoning effort: high (Codex config.toml; config model big)", report)
            self.assertNotIn("Executed", report)
            self.assertNotIn("slices", payload["run"])

    def test_journal_ignored_for_a_claude_run(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_sliced_waves(tmpdir)
            self._snapshot(tmpdir, {
                "plugin_version": "9.1.0", "harness": "claude",
                "models": {"orchestrator": "unknown", "high": "opus", "fast": "sonnet"},
                "tier_waves": {"high": ["W1"]},
            })
            self._journal(tmpdir, {"schema_version": 1, "slices": {
                "W1_PART1": self._entry([self._attempt()])}})
            self._run_cli(tmpdir)
            report, payload = self._outputs(tmpdir)
            self.assertNotIn("Executed", report)
            self.assertNotIn("slices", payload["run"])

    def test_invalid_journal_warns_and_renders_as_before(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_sliced_waves(tmpdir)
            self._snapshot(tmpdir, _CODEX_SNAPSHOT)
            self._journal(tmpdir, "{broken")
            proc = self._run_cli(tmpdir)
            self.assertIn("dispatch_log.json", proc.stderr)
            report, payload = self._outputs(tmpdir)
            self.assertIn("(Codex config.toml", report)
            self.assertNotIn("slices", payload["run"])

    def test_rerun_with_journal_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_sliced_waves(tmpdir)
            self._snapshot(tmpdir, _CODEX_SNAPSHOT)
            self._journal(tmpdir, {"schema_version": 1, "slices": {
                "W1_PART1": self._entry([self._attempt()])}})
            self._run_cli(tmpdir)
            first = (tmpdir / FINDINGS_JSON_NAME).read_bytes(), (tmpdir / "REPORT.md").read_bytes()
            self._run_cli(tmpdir)
            second = (tmpdir / FINDINGS_JSON_NAME).read_bytes(), (tmpdir / "REPORT.md").read_bytes()
            self.assertEqual(first, second)

    def test_rerun_with_snapshot_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as td:
            tmpdir = Path(td)
            self._mk_waves(tmpdir)
            self._snapshot(tmpdir, _CODEX_SNAPSHOT)
            self._run_cli(tmpdir)
            first = (tmpdir / FINDINGS_JSON_NAME).read_bytes(), (tmpdir / "REPORT.md").read_bytes()
            self._run_cli(tmpdir)
            second = (tmpdir / FINDINGS_JSON_NAME).read_bytes(), (tmpdir / "REPORT.md").read_bytes()
            self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
