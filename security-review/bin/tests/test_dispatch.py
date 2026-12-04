"""Tests for shared/dispatch.py (Phase 2A).

Subprocess is the single injected seam — every test passes a FAKE runner that
simulates exit/write behaviour; no real `codex` binary is invoked.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared.contracts import (  # noqa: E402
    WAVE_TEMPLATE_FIELDS,
    AdapterConfigError,
    DispatchConfigError,
    DispatchGapError,
    Roots,
    RunResult,
)
from shared import dispatch as dp  # noqa: E402
from shared.model_resolver import TierMap  # noqa: E402


def put_map(review_root: Path, data: dict) -> Path:
    review_root.mkdir(parents=True, exist_ok=True)
    path = review_root / ".model_map.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def make_roots(d: Path) -> Roots:
    return Roots(
        project_root=d / "proj",
        review_root=d / "review",
        core_root=d / "core",
        capture_dir=None,
    )


def wave_cb(slice, model_id, roots, cap):
    # slice_id at argv[1], model_id at argv[2], capture at argv[3].
    return ["worker", slice["slice_id"], model_id, str(cap or "")]


def make_slice(slice_id, model="opus"):
    return {
        "slice_id": slice_id,
        "wave_id": slice_id.split("_")[0],
        "themes": ["t"],
        "checklists": ["/abs/c.md"],
        "relevant_section_paths": [],
        "entry_points_in_scope": [],
        "target_files": ["a.php"],
        "model": model,
        "mode": "project",
    }


TM = TierMap.from_dict({"high": "HIGH-ID", "fast": "FAST-ID"})


def writing_runner(roots, *, success_ids, returncode=0, timed_out=False,
                   model_record=None, timeout_record=None):
    """Fake runner: writes the wave file for slice_ids in success_ids."""

    def runner(argv, timeout):
        if timeout_record is not None:
            timeout_record.append(timeout)
        sid = argv[1]
        if model_record is not None:
            model_record[sid] = argv[2]
        if sid in success_ids:
            wp = dp.wave_output_path(roots, sid)
            wp.parent.mkdir(parents=True, exist_ok=True)
            wp.write_text(f"# findings {sid}\n", encoding="utf-8")
        return RunResult(
            returncode=None if timed_out else returncode,
            stdout=f"stdout-{sid}",
            stderr="",
            timed_out=timed_out,
        )

    return runner


class WaveDispatchTests(unittest.TestCase):
    def test_all_present_no_gaps(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1"), make_slice("W3_PART1", model="sonnet")]
            report = dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={"W1_PART1", "W3_PART1"}),
            )
            self.assertTrue(report.all_present)
            self.assertEqual(report.gaps, [])

    def test_label_to_tier_to_id(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1", model="opus"),
                    make_slice("W3_PART1", model="sonnet")]
            rec: dict = {}
            dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={"W1_PART1", "W3_PART1"},
                                      model_record=rec),
            )
            self.assertEqual(rec["W1_PART1"], "HIGH-ID")   # opus -> high
            self.assertEqual(rec["W3_PART1"], "FAST-ID")   # sonnet -> fast

    def test_unknown_label_raises(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1", model="gpt5")]
            with self.assertRaises(DispatchConfigError):
                dp.dispatch_waves(
                    plan, TM, roots=roots, command_builder=wave_cb,
                    runner=writing_runner(roots, success_ids=set()),
                )

    def test_strict_raises_on_gap(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1"), make_slice("W2_PART1")]
            with self.assertRaises(DispatchGapError) as ctx:
                dp.dispatch_waves(
                    plan, TM, roots=roots, command_builder=wave_cb,
                    runner=writing_runner(roots, success_ids={"W1_PART1"}),
                )
            self.assertEqual([g.slice_id for g in ctx.exception.gaps], ["W2_PART1"])

    def test_allow_gaps_writes_json(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1"), make_slice("W2_PART1")]
            report = dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={"W1_PART1"},
                                      returncode=1),
                strict=False,
            )
            self.assertFalse(report.all_present)
            gaps_file = roots.review_root / "dispatch_gaps.json"
            self.assertTrue(gaps_file.is_file())
            data = json.loads(gaps_file.read_text())
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["slice_id"], "W2_PART1")
            self.assertEqual(data[0]["reason"], "crash")
            self.assertEqual(set(data[0].keys()), {"slice_id", "reason", "returncode"})

    def test_gaps_json_plan_index_order(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("A"), make_slice("B"), make_slice("C")]
            dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids=set()),
                strict=False,
            )
            data = json.loads((roots.review_root / "dispatch_gaps.json").read_text())
            self.assertEqual([g["slice_id"] for g in data], ["A", "B", "C"])

    def test_three_reasons_distinct(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("CRASH"), make_slice("TIMEOUT"), make_slice("MISSING")]

            def runner(argv, timeout):
                sid = argv[1]
                if sid == "CRASH":
                    return RunResult(returncode=2, stdout="", stderr="", timed_out=False)
                if sid == "TIMEOUT":
                    return RunResult(returncode=None, stdout="", stderr="", timed_out=True)
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            report = dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb, runner=runner,
                strict=False,
            )
            reasons = {r.slice_id: r.gap_reason for r in report.results}
            self.assertEqual(reasons["CRASH"], "crash")
            self.assertEqual(reasons["TIMEOUT"], "timeout")
            self.assertEqual(reasons["MISSING"], "missing_write")

    def test_fresh_present_wins_over_nonzero_exit(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1")]
            report = dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={"W1_PART1"}, returncode=1),
                strict=False,
            )
            self.assertTrue(report.all_present)
            self.assertIsNone(report.results[0].gap_reason)

    def test_fresh_present_wins_over_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1")]
            report = dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={"W1_PART1"}, timed_out=True),
                strict=False,
            )
            self.assertTrue(report.all_present)

    def test_stale_prior_run_file_plus_crash_is_gap(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            # Pre-create a stale wave file from a "previous run".
            wp = dp.wave_output_path(roots, "W1_PART1")
            wp.parent.mkdir(parents=True, exist_ok=True)
            wp.write_text("# stale findings\n", encoding="utf-8")
            plan = [make_slice("W1_PART1")]
            report = dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids=set(), returncode=1),
                strict=False,
            )
            self.assertFalse(report.all_present)
            self.assertEqual(report.results[0].gap_reason, "crash")
            self.assertFalse(wp.exists())  # stale file was deleted, not resurrected

    def test_per_slice_config_written(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1")]
            dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={"W1_PART1"}),
            )
            cfg = roots.review_root / "waves" / "W1_PART1.slice.json"
            self.assertTrue(cfg.is_file())
            data = json.loads(cfg.read_text())
            self.assertEqual(data["slice_id"], "W1_PART1")
            self.assertIn("checklists", data)
            self.assertIn("target_files", data)

    def test_timeout_passed_to_runner(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1")]
            rec: list = []
            dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={"W1_PART1"},
                                      timeout_record=rec),
                timeout=42.0,
            )
            self.assertEqual(rec, [42.0])

    def test_max_parallel_capped_at_6(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice(f"S{i}") for i in range(40)]
            lock = threading.Lock()
            state = {"inflight": 0, "max": 0}

            def runner(argv, timeout):
                with lock:
                    state["inflight"] += 1
                    state["max"] = max(state["max"], state["inflight"])
                time.sleep(0.01)
                with lock:
                    state["inflight"] -= 1
                sid = argv[1]
                wp = dp.wave_output_path(roots, sid)
                wp.write_text("x", encoding="utf-8")
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb, runner=runner,
                max_parallel=6,
            )
            self.assertLessEqual(state["max"], 6)
            self.assertGreater(state["max"], 1)  # actually parallel

    def test_results_sorted_by_plan_index(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice(f"S{i}") for i in range(10)]
            report = dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={f"S{i}" for i in range(10)}),
            )
            self.assertEqual([r.plan_index for r in report.results], list(range(10)))


class RoleDispatchTests(unittest.TestCase):
    def test_recon_artifact_present(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            roots.review_root.mkdir(parents=True, exist_ok=True)

            def cb(role, roots_):
                return ["recon-worker", role]

            def runner(argv, timeout):
                (roots.review_root / "CONTEXT.md").write_text("ctx", encoding="utf-8")
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            res = dp.dispatch_role("recon", command_builder=cb, runner=runner, roots=roots)
            self.assertTrue(res.output_present)
            self.assertEqual(res.role, "recon")

    def test_recon_artifact_absent_is_gap(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            roots.review_root.mkdir(parents=True, exist_ok=True)

            def cb(role, roots_):
                return ["recon-worker", role]

            def runner(argv, timeout):
                return RunResult(returncode=1, stdout="", stderr="", timed_out=False)

            res = dp.dispatch_role("recon", command_builder=cb, runner=runner, roots=roots)
            self.assertFalse(res.output_present)

    def test_removed_refute_role_is_config_error(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            with self.assertRaises(DispatchConfigError):
                dp.dispatch_role("refute", command_builder=lambda r, x: ["w"],
                                 runner=lambda a, t: None, roots=roots)

    def test_role_single_process(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            roots.review_root.mkdir(parents=True, exist_ok=True)
            calls = {"n": 0}

            def cb(role, roots_):
                (roots_.review_root / "CONTEXT.md").write_text("r", encoding="utf-8")
                return ["w", role]

            def runner(argv, timeout):
                calls["n"] += 1
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            dp.dispatch_role("recon", command_builder=cb, runner=runner, roots=roots)
            self.assertEqual(calls["n"], 1)

    def test_role_creates_capture_dir_before_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            base = make_roots(Path(d))
            roots = Roots(project_root=base.project_root, review_root=base.review_root,
                          core_root=base.core_root,
                          capture_dir=base.review_root / "captures")
            seen = {}

            def runner(argv, timeout):
                seen["dir"] = roots.capture_dir.is_dir()
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            dp.dispatch_role("recon", command_builder=lambda r, x: ["w", r],
                             runner=runner, roots=roots)
            self.assertTrue(seen["dir"])

class CliTests(unittest.TestCase):
    def setUp(self):
        import io
        self._old_stdout = sys.stdout
        sys.stdout = io.StringIO()

    def tearDown(self):
        sys.stdout = self._old_stdout

    def _write_inputs(self, d: Path):
        plan = [make_slice("W1_PART1"), make_slice("W2_PART1")]
        (d / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        put_map(d / "review", TM.as_dict())
        return d / "plan.json", d / "review" / ".model_map.json"

    def test_cli_all_present_exit0(self):
        with tempfile.TemporaryDirectory() as d:
            dd = Path(d)
            plan_p, mm_p = self._write_inputs(dd)
            review = dd / "review"

            def runner(argv, timeout):
                # template -> shlex argv; slice_id is the 2nd token here.
                sid = argv[1]
                wp = review / "waves" / f"{sid}.md"
                wp.parent.mkdir(parents=True, exist_ok=True)
                wp.write_text("f", encoding="utf-8")
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            rc = dp.main([
                "--plan", str(plan_p), "--project-root", str(dd / "proj"),
                "--review-root", str(review),
                "--core-root", str(dd / "core"),
                "--worker-cmd-template", "worker {slice_id} {model}",
            ], runner=runner)
            self.assertEqual(rc, 0)

    def test_any_provenance_map_rejected(self):
        import io
        with tempfile.TemporaryDirectory() as d:
            dd = Path(d)
            plan_p, mm_p = self._write_inputs(dd)
            mm_p.write_text(json.dumps({**TM.as_dict(), "provenance": "cli"}),
                            encoding="utf-8")
            calls = []

            def runner(argv, timeout):
                calls.append(argv)
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            old_err, sys.stderr = sys.stderr, io.StringIO()
            try:
                rc = dp.main([
                    "--plan", str(plan_p), "--project-root", str(dd / "proj"),
                    "--review-root", str(dd / "review"),
                    "--core-root", str(dd / "core"),
                    "--worker-cmd-template", "worker {slice_id} {model}",
                ], runner=runner)
                err = sys.stderr.getvalue()
            finally:
                sys.stderr = old_err
            self.assertEqual(rc, 2)
            self.assertEqual(calls, [])
            self.assertIn("pre-5.0", err)
            self.assertIn("--models high=<id>,fast=<id>", err)

    def test_cli_gaps_exit1_writes_json(self):
        with tempfile.TemporaryDirectory() as d:
            dd = Path(d)
            plan_p, mm_p = self._write_inputs(dd)
            review = dd / "review"

            def runner(argv, timeout):
                return RunResult(returncode=1, stdout="", stderr="", timed_out=False)

            rc = dp.main([
                "--plan", str(plan_p), "--project-root", str(dd / "proj"),
                "--review-root", str(review),
                "--core-root", str(dd / "core"),
                "--worker-cmd-template", "worker {slice_id} {model}",
                "--allow-gaps",
            ], runner=runner)
            self.assertEqual(rc, 1)
            self.assertTrue((review / "dispatch_gaps.json").is_file())

    def test_cli_strict_gap_exit2(self):
        with tempfile.TemporaryDirectory() as d:
            dd = Path(d)
            plan_p, mm_p = self._write_inputs(dd)
            review = dd / "review"

            def runner(argv, timeout):
                return RunResult(returncode=1, stdout="", stderr="", timed_out=False)

            rc = dp.main([
                "--plan", str(plan_p), "--project-root", str(dd / "proj"),
                "--review-root", str(review),
                "--core-root", str(dd / "core"),
                "--worker-cmd-template", "worker {slice_id} {model}",
            ], runner=runner)
            self.assertEqual(rc, 2)

    def test_cli_role_recon_single_process(self):
        with tempfile.TemporaryDirectory() as d:
            dd = Path(d)
            review = dd / "review"
            review.mkdir(parents=True, exist_ok=True)
            calls = {"n": 0}

            def runner(argv, timeout):
                calls["n"] += 1
                (review / "CONTEXT.md").write_text("r", encoding="utf-8")
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            rc = dp.main([
                "--project-root", str(dd / "proj"),
                "--review-root", str(review),
                "--core-root", str(dd / "core"),
                "--role", "recon",
                "--role-cmd-template", "recon-worker {role}",
            ], runner=runner)
            self.assertEqual(rc, 0)
            self.assertEqual(calls["n"], 1)


class RegressionFixTests(unittest.TestCase):
    """Post-code-review hardening (H1 spawn-failure, M1 stale gaps file)."""

    def test_raising_runner_becomes_crash_gap_not_abort(self):
        # A runner that RAISES for one slice must not abort the whole batch; that
        # slice becomes a crash gap and the others still succeed (review H1).
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            plan = [make_slice("W1_PART1"), make_slice("W2_PART1")]

            def runner(argv, timeout):
                sid = argv[1]
                if sid == "W2_PART1":
                    raise RuntimeError("simulated non-conforming runner blow-up")
                wp = dp.wave_output_path(roots, sid)
                wp.parent.mkdir(parents=True, exist_ok=True)
                wp.write_text("# ok\n", encoding="utf-8")
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            report = dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb, runner=runner,
                strict=False,
            )
            self.assertEqual([g.slice_id for g in report.gaps], ["W2_PART1"])
            self.assertEqual(report.gaps[0].gap_reason, "crash")

    def test_default_runner_spawn_failure_returns_crash(self):
        # Missing binary → non-zero RunResult, NOT a raised OSError (review H1).
        result = dp.default_runner(["definitely-missing-bin-xyz-2a"], None)
        self.assertFalse(result.timed_out)
        self.assertNotIn(result.returncode, (0, None))

    def test_default_runner_feeds_devnull_stdin(self):
        # A fanned-out worker is non-interactive; `codex exec` reads extra prompt
        # input from stdin, so an inherited non-EOF stdin blocks it forever. The
        # runner MUST pass stdin=DEVNULL (verified live, 3C). Harness-neutral.
        import subprocess as _sp
        from unittest import mock

        captured = {}

        class FakePopen:
            returncode = 0

            def __init__(self, argv, **kwargs):
                captured.update(kwargs)

            def communicate(self, timeout=None):
                return "", ""

        with mock.patch.object(dp.subprocess, "Popen", FakePopen):
            dp.default_runner(["echo", "hi"], 5)
        self.assertEqual(captured.get("stdin"), _sp.DEVNULL)
        self.assertTrue(captured.get("start_new_session"))

    def test_clean_run_removes_stale_gaps_file(self):
        # A stale dispatch_gaps.json from a prior allow-gaps run must be cleared by
        # a subsequent clean run so dedupe can't mark a healthy report INCOMPLETE
        # (review M1).
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            roots.review_root.mkdir(parents=True, exist_ok=True)
            stale = roots.review_root / "dispatch_gaps.json"
            stale.write_text('[{"slice_id": "W9_PART1", "reason": "crash"}]\n',
                             encoding="utf-8")
            plan = [make_slice("W1_PART1")]
            report = dp.dispatch_waves(
                plan, TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={"W1_PART1"}),
                strict=False,
            )
            self.assertTrue(report.all_present)
            self.assertFalse(stale.exists())


class PassDispatchTests(unittest.TestCase):
    def setUp(self):
        import io
        self._old_stdout = sys.stdout
        sys.stdout = io.StringIO()

    def tearDown(self):
        sys.stdout = self._old_stdout

    @staticmethod
    def _slice(slice_id, pass_no=None):
        s = make_slice(slice_id)
        if pass_no is not None:
            s["pass"] = pass_no
        return s

    def _run(self, d, plan, review, *, extra=(), success=None, ran=None, capture_dir=None):
        dd = Path(d)
        (dd / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        put_map(dd / "review", TM.as_dict())

        def runner(argv, timeout):
            sid = argv[1]
            if ran is not None:
                ran.append(sid)
            if success is None or sid in success:
                wp = review / "waves" / f"{sid}.md"
                wp.parent.mkdir(parents=True, exist_ok=True)
                wp.write_text("f", encoding="utf-8")
            return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

        args = [
            "--plan", str(dd / "plan.json"), "--project-root", str(dd / "proj"), "--review-root", str(review),
            "--core-root", str(dd / "core"),
            "--worker-cmd-template", "worker {slice_id} {model}",
            "--allow-gaps",
        ]
        if capture_dir is not None:
            args += ["--capture-dir", str(capture_dir)]
        return dp.main(args + list(extra), runner=runner)

    def _gaps(self, review):
        p = review / "dispatch_gaps.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    def test_pass_filters_slices_missing_pass_is_1(self):
        plan = [self._slice("W1_PART1"), self._slice("W2_PART1", 1),
                self._slice("WSWEEP_PART1", 2)]
        with tempfile.TemporaryDirectory() as d:
            review = Path(d) / "review"
            ran = []
            self.assertEqual(self._run(d, plan, review, extra=["--pass", "1"], ran=ran), 0)
            self.assertEqual(sorted(ran), ["W1_PART1", "W2_PART1"])
            ran.clear()
            self.assertEqual(self._run(d, plan, review, extra=["--pass", "2"], ran=ran), 0)
            self.assertEqual(ran, ["WSWEEP_PART1"])

    def test_without_pass_runs_whole_plan(self):
        plan = [self._slice("W1_PART1"), self._slice("W2_PART1", 1)]
        with tempfile.TemporaryDirectory() as d:
            ran = []
            self.assertEqual(self._run(d, plan, Path(d) / "review", ran=ran), 0)
            self.assertEqual(sorted(ran), ["W1_PART1", "W2_PART1"])

    def test_without_pass_refuses_plan_with_pass2_slices(self):
        plan = [self._slice("W1_PART1"), self._slice("WSWEEP_PART1", 2)]
        with tempfile.TemporaryDirectory() as d:
            review = Path(d) / "review"
            stale = review / "waves" / "W1_PART1.md"
            stale.parent.mkdir(parents=True)
            stale.write_text("old", encoding="utf-8")
            ran = []
            self.assertEqual(self._run(d, plan, review, ran=ran), 2)
            self.assertEqual(ran, [])
            self.assertEqual(stale.read_text(encoding="utf-8"), "old")
            self.assertIsNone(self._gaps(review))

    def test_pass2_gap_keeps_pass1_gap(self):
        plan = [self._slice("W1_PART1"), self._slice("WSWEEP_PART1", 2)]
        with tempfile.TemporaryDirectory() as d:
            review = Path(d) / "review"
            self.assertEqual(self._run(d, plan, review, extra=["--pass", "1"],
                                       success=set()), 1)
            self.assertEqual(self._run(d, plan, review, extra=["--pass", "2"],
                                       success=set()), 1)
            self.assertEqual([g["slice_id"] for g in self._gaps(review)],
                             ["W1_PART1", "WSWEEP_PART1"])

    def test_clean_pass2_keeps_pass1_entry(self):
        plan = [self._slice("W1_PART1"), self._slice("WSWEEP_PART1", 2)]
        with tempfile.TemporaryDirectory() as d:
            review = Path(d) / "review"
            self._run(d, plan, review, extra=["--pass", "1"], success=set())
            self.assertEqual(self._run(d, plan, review, extra=["--pass", "2"]), 0)
            self.assertEqual([g["slice_id"] for g in self._gaps(review)], ["W1_PART1"])

    def test_clean_rerun_of_pass_clears_own_entry_and_file(self):
        plan = [self._slice("W1_PART1"), self._slice("WSWEEP_PART1", 2)]
        with tempfile.TemporaryDirectory() as d:
            review = Path(d) / "review"
            self._run(d, plan, review, extra=["--pass", "1"], success=set())
            self.assertEqual(self._run(d, plan, review, extra=["--pass", "1"]), 0)
            self.assertIsNone(self._gaps(review))

    def test_entry_for_slice_absent_from_plan_is_dropped(self):
        # Full run leaves a WSWEEP gap; rerun with --quick (no pass-2 slices).
        full = [self._slice("W1_PART1"), self._slice("WSWEEP_PART1", 2)]
        quick = [self._slice("W1_PART1")]
        with tempfile.TemporaryDirectory() as d:
            review = Path(d) / "review"
            self.assertEqual(self._run(d, full, review, extra=["--pass", "1"],
                                       success={"W1_PART1"}), 0)
            self.assertEqual(self._run(d, full, review, extra=["--pass", "2"],
                                       success={"W1_PART1"}), 1)
            self.assertEqual([g["slice_id"] for g in self._gaps(review)], ["WSWEEP_PART1"])
            self.assertEqual(self._run(d, quick, review), 0)
            self.assertIsNone(self._gaps(review))
            self._run(d, full, review, extra=["--pass", "2"], success={"W1_PART1"})
            self.assertEqual(self._run(d, quick, review, extra=["--pass", "2"]), 0)
            self.assertIsNone(self._gaps(review))

    def test_empty_filter_exit0_and_report(self):
        import io
        plan = [self._slice("W1_PART1")]
        with tempfile.TemporaryDirectory() as d:
            review = Path(d) / "review"
            ran = []
            sys.stdout = io.StringIO()
            rc = self._run(d, plan, review, extra=["--pass", "2"], ran=ran)
            out = json.loads(sys.stdout.getvalue())
            self.assertEqual(rc, 0)
            self.assertEqual(ran, [])
            self.assertEqual(out, {"all_present": True, "results": 0, "gaps": []})

    def test_empty_filter_keeps_other_pass_entry(self):
        plan = [self._slice("W1_PART1")]
        with tempfile.TemporaryDirectory() as d:
            review = Path(d) / "review"
            self._run(d, plan, review, extra=["--pass", "1"], success=set())
            self.assertEqual(self._run(d, plan, review, extra=["--pass", "2"]), 0)
            self.assertEqual([g["slice_id"] for g in self._gaps(review)], ["W1_PART1"])

    def test_stale_capture_removed_before_run(self):
        plan = [self._slice("W1_PART1"), self._slice("WSWEEP_PART1", 2)]
        with tempfile.TemporaryDirectory() as d:
            cap = Path(d) / "cap"
            cap.mkdir()
            mine = cap / "W1_PART1.capture.txt"
            other = cap / "WSWEEP_PART1.capture.txt"
            mine.write_text("old", encoding="utf-8")
            other.write_text("old", encoding="utf-8")
            seen = {}

            def runner_probe(argv, timeout):
                seen["mine"] = mine.exists()
                return RunResult(returncode=0, stdout="", stderr="", timed_out=False)

            dd = Path(d)
            (dd / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
            put_map(dd / "review", TM.as_dict())
            dp.main([
                "--plan", str(dd / "plan.json"), "--project-root", str(dd / "proj"), "--review-root", str(dd / "review"),
                "--core-root", str(dd / "core"), "--capture-dir", str(cap),
                "--worker-cmd-template", "worker {slice_id} {model}",
                "--allow-gaps", "--pass", "1",
            ], runner=runner_probe)
            self.assertFalse(seen["mine"])
            self.assertTrue(other.exists())

    def test_pass_3_is_argparse_error(self):
        with tempfile.TemporaryDirectory() as d:
            import io
            err = io.StringIO()
            old = sys.stderr
            sys.stderr = err
            try:
                with self.assertRaises(SystemExit) as cm:
                    self._run(d, [self._slice("W1_PART1")], Path(d) / "review",
                              extra=["--pass", "3"])
            finally:
                sys.stderr = old
            self.assertEqual(cm.exception.code, 2)

    def test_merge_dispatch_gaps_unit(self):
        class G:
            slice_id, gap_reason, returncode, plan_index = "B", "crash", 1, 0

        old = [{"slice_id": "A", "reason": "crash", "returncode": 1},
               {"slice_id": "B", "reason": "timeout", "returncode": None},
               {"slice_id": "Z", "reason": "crash", "returncode": 1}]
        out = dp.merge_dispatch_gaps(old, [G()], {"A", "B"}, {"B"})
        self.assertEqual([e["slice_id"] for e in out], ["A", "B"])
        self.assertEqual(out[1]["reason"], "crash")


REAL_ADAPTER = Path(__file__).resolve().parents[3] / "harness" / "codex" / "adapter.json"
MARKER = "This content was flagged for possible cybersecurity risk"


def sid_of(argv):
    return re.search(r"slice_id=(\S+)", " ".join(argv)).group(1)


def write_wave(roots, sid, body="# findings\n"):
    wp = dp.wave_output_path(roots, sid)
    wp.parent.mkdir(parents=True, exist_ok=True)
    wp.write_text(body, encoding="utf-8")


class AdapterInvocationTests(unittest.TestCase):
    def setUp(self):
        import io
        self._out, self._err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()

    def tearDown(self):
        sys.stdout, sys.stderr = self._out, self._err

    def _inputs(self, d: Path, tier_map=TM, plan=None):
        plan = plan or [make_slice("W1_PART1"), make_slice("W3_PART1", model="sonnet")]
        (d / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        put_map(d / "review", tier_map.as_dict())
        return ["--plan", str(d / "plan.json"), "--project-root", str(d / "proj"), "--review-root", str(d / "review"),
                "--core-root", str(d / "core")]

    def test_real_adapter_formats_with_mode_and_effort(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            tm = TierMap.from_dict({"high": "model-a", "fast": "model-b", "effort": "high"})
            seen = []

            def runner(argv, timeout):
                seen.append(list(argv))
                write_wave(make_roots(d), sid_of(argv))
                return RunResult(0, "", "", False)

            rc = dp.main(self._inputs(d, tm) + ["--adapter", str(REAL_ADAPTER)], runner=runner)
            self.assertEqual(rc, 0)
            self.assertEqual(len(seen), 2)
            argv = seen[0]
            self.assertEqual(argv[:3], ["codex", "exec", "-m"])
            self.assertEqual(argv[3], "model-a")
            i = argv.index("-c")
            self.assertEqual(argv[i + 1], "model_reasoning_effort=high")
            self.assertIn("mode=project", argv[-1])
            self.assertEqual(argv[argv.index("-o") + 1],
                             str(d / "review" / "captures" / "W1_PART1.capture.txt"))
            self.assertEqual(seen[1][3], "model-b")

    def test_real_adapter_without_effort_has_no_c_flag(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            seen = []

            def runner(argv, timeout):
                seen.append(list(argv))
                write_wave(make_roots(d), sid_of(argv))
                return RunResult(0, "", "", False)

            dp.main(self._inputs(d) + ["--adapter", str(REAL_ADAPTER)], runner=runner)
            self.assertNotIn("-c", seen[0])
            self.assertNotIn("", seen[0])

    def test_adapter_fields_are_all_supported_by_builder(self):
        data = json.loads(REAL_ADAPTER.read_text(encoding="utf-8"))
        for key in ("worker_invocation", "fallback_invocation"):
            dp.validate_wave_template(data[key], key)
        roots = make_roots(Path("/x"))
        b = dp.make_wave_command_builder(data["worker_invocation"], "low")
        argv = b(make_slice("W1_PART1"), "model-a", roots, Path("/x/cap"))
        self.assertIn("model_reasoning_effort=low", argv)

    def test_no_adapter_no_override_exit2_runner_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            calls = []
            rc = dp.main(self._inputs(d) + ["--adapter", str(d / "absent.json")],
                         runner=lambda a, t: calls.append(a))
            self.assertEqual(rc, 2)
            self.assertEqual(calls, [])

    def test_timeout_flag_is_gone(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            with self.assertRaises(SystemExit) as cm:
                dp.main(self._inputs(d) + ["--timeout", "480"], runner=lambda a, t: None)
            self.assertEqual(cm.exception.code, 2)

    def test_cli_passes_safety_ceiling(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            rec = []

            def runner(argv, timeout):
                rec.append(timeout)
                write_wave(make_roots(d), sid_of(argv))
                return RunResult(0, "", "", False)

            dp.main(self._inputs(d) + ["--worker-cmd-template",
                                       "worker slice_id={slice_id} {model}"], runner=runner)
            self.assertEqual(set(rec), {dp.WORKER_SAFETY_CEILING_S})

    def test_unknown_placeholder_exits2_before_deleting_files(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            roots = make_roots(d)
            write_wave(roots, "W1_PART1", "# earlier run\n")
            calls = []
            rc = dp.main(self._inputs(d) + ["--worker-cmd-template", "worker {nope}"],
                         runner=lambda a, t: calls.append(a))
            self.assertEqual(rc, 2)
            self.assertEqual(calls, [])
            self.assertTrue(dp.wave_output_path(roots, "W1_PART1").exists())

    def test_bad_adapter_template_is_adapter_config_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.json"
            p.write_text(json.dumps({"worker_invocation": "w {bogus}"}), encoding="utf-8")
            with self.assertRaises(AdapterConfigError):
                dp.load_adapter(p)
            p.write_text("not json", encoding="utf-8")
            with self.assertRaises(AdapterConfigError):
                dp.load_adapter(p)
        self.assertIn("effort_args", WAVE_TEMPLATE_FIELDS)

    def test_override_wins_and_is_journaled_custom(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)

            def runner(argv, timeout):
                write_wave(make_roots(d), sid_of(argv))
                return RunResult(0, "", "", False)

            rc = dp.main(self._inputs(d) + [
                "--adapter", str(d / "absent.json"),
                "--worker-cmd-template", "worker slice_id={slice_id}"], runner=runner)
            self.assertEqual(rc, 0)
            log = json.loads((d / "review" / "dispatch_log.json").read_text())
            e = log["slices"]["W1_PART1"]
            self.assertTrue(e["custom_template"])
            self.assertFalse(e["model_known"])
            self.assertEqual(e["attempts"][0]["effort"], None)
            self.assertEqual(e["requested_model"], "HIGH-ID")
            self.assertEqual(e["tier"], "high")
            self.assertEqual(e["outcome"], "ok")

    def test_non_default_adapter_is_journaled_custom_adapter(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            other = d / "other-adapter.json"
            other.write_text(REAL_ADAPTER.read_text(encoding="utf-8"), encoding="utf-8")

            def runner(argv, timeout):
                write_wave(make_roots(d), sid_of(argv))
                return RunResult(0, "", "", False)

            from unittest import mock
            for extra, expected in (([], False), (["--adapter", str(REAL_ADAPTER)], False),
                                    (["--adapter", str(other)], True)):
                with self.subTest(extra=extra), \
                        mock.patch.object(dp, "DEFAULT_ADAPTER_PATH", REAL_ADAPTER):
                    rc = dp.main(self._inputs(d) + extra, runner=runner)
                    self.assertEqual(rc, 0)
                    e = json.loads((d / "review" / "dispatch_log.json").read_text())["slices"]["W1_PART1"]
                    self.assertIs(e["custom_adapter"], expected)

    def test_adapter_not_loaded_is_not_custom_adapter(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            other = d / "other-adapter.json"
            other.write_text(REAL_ADAPTER.read_text(encoding="utf-8"), encoding="utf-8")

            def runner(argv, timeout):
                write_wave(make_roots(d), sid_of(argv))
                return RunResult(0, "", "", False)

            from unittest import mock
            with mock.patch.object(dp, "DEFAULT_ADAPTER_PATH", REAL_ADAPTER):
                rc = dp.main(self._inputs(d) + [
                    "--adapter", str(other),
                    "--worker-cmd-template", "worker slice_id={slice_id}"], runner=runner)
            self.assertEqual(rc, 0)
            e = json.loads((d / "review" / "dispatch_log.json").read_text())["slices"]["W1_PART1"]
            self.assertIs(e["custom_adapter"], False)

    def test_abbreviated_options_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for flag, val in (("--adapt", "x.json"), ("--worker-cmd", "w {slice_id}")):
                with self.subTest(flag=flag), self.assertRaises(SystemExit) as cm, \
                        contextlib.redirect_stderr(io.StringIO()):
                    dp.main(self._inputs(d) + [flag, val], runner=lambda a, t: None)
                self.assertEqual(cm.exception.code, 2)

    def test_journal_records_configured_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)

            def runner(argv, timeout):
                write_wave(make_roots(d), sid_of(argv))
                return RunResult(0, "", "", False)

            for fb, expected in ((None, None), ("fb-model", "fb-model")):
                with self.subTest(fb=fb):
                    tm = TierMap.from_dict({"high": "HIGH-ID", "fast": "FAST-ID",
                                            **({"fallback_model": fb} if fb else {})})
                    dp.main(self._inputs(d, tm) + ["--adapter", str(REAL_ADAPTER)], runner=runner)
                    e = json.loads((d / "review" / "dispatch_log.json").read_text())["slices"]["W1_PART1"]
                    self.assertIn("fallback_model_configured", e)
                    self.assertEqual(e["fallback_model_configured"], expected)

    def test_journal_model_known_and_effort_with_real_adapter(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            tm = TierMap.from_dict({"high": "model-a", "fast": "model-b", "effort": "xhigh"})

            def runner(argv, timeout):
                write_wave(make_roots(d), sid_of(argv))
                return RunResult(0, "", "", False)

            dp.main(self._inputs(d, tm) + ["--adapter", str(REAL_ADAPTER)], runner=runner)
            e = json.loads((d / "review" / "dispatch_log.json").read_text())["slices"]["W1_PART1"]
            self.assertTrue(e["model_known"])
            self.assertFalse(e["custom_template"])
            self.assertEqual(e["attempts"][0]["effort"], "xhigh")
            self.assertEqual(e["pass"], 1)

    def test_journal_merge_by_pass(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            path = d / "dispatch_log.json"

            def e(o):
                return {"outcome": o, "attempts": []}

            dp.merge_dispatch_log(path, {"A", "B", "C"}, {"A": e("ok"), "B": e("crash")})
            dp.merge_dispatch_log(path, {"A", "B", "C"}, {"C": e("ok")})
            slices = json.loads(path.read_text())["slices"]
            self.assertEqual(set(slices), {"A", "B", "C"})
            dp.merge_dispatch_log(path, {"A", "C"}, {"A": e("timeout")})
            slices = json.loads(path.read_text())["slices"]
            self.assertEqual(set(slices), {"A", "C"})
            self.assertEqual(slices["A"]["outcome"], "timeout")
            dp.merge_dispatch_log(path, {"A"}, {})
            dp.merge_dispatch_log(path, set(), {})
            self.assertFalse(path.exists())

    def test_journal_write_failure_is_warning_only(self):
        with tempfile.TemporaryDirectory() as d:
            roots = make_roots(Path(d))
            bad = Path(d) / "afile"
            bad.write_text("x")
            report = dp.dispatch_waves(
                [make_slice("W1_PART1")], TM, roots=roots, command_builder=wave_cb,
                runner=writing_runner(roots, success_ids={"W1_PART1"}),
                log_path=bad / "dispatch_log.json")
            self.assertTrue(report.all_present)


class DefaultRunnerProcessTests(unittest.TestCase):
    def _wait_dead(self, pid):
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.1)
        return False

    def test_timeout_kills_grandchild(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = Path(d) / "pid"
            code = (
                "import subprocess,sys,time\n"
                "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'])\n"
                f"open({str(pidfile)!r},'w').write(str(p.pid))\n"
                "time.sleep(60)\n"
            )
            t0 = time.time()
            result = dp.default_runner([sys.executable, "-c", code], 1.5)
            self.assertLess(time.time() - t0, 20)
            self.assertTrue(result.timed_out)
            self.assertIsNone(result.returncode)
            gc = int(pidfile.read_text())
            self.assertTrue(self._wait_dead(gc))

    def test_pipe_held_by_escaped_grandchild_does_not_hang(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            pidfile = Path(d) / "pid"
            code = (
                "import subprocess,sys,time\n"
                "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'],"
                "start_new_session=True)\n"
                f"open({str(pidfile)!r},'w').write(str(p.pid))\n"
                "time.sleep(60)\n"
            )
            try:
                with mock.patch.object(dp, "_POST_KILL_DRAIN_S", 0.5):
                    t0 = time.time()
                    result = dp.default_runner([sys.executable, "-c", code], 1.5)
                self.assertLess(time.time() - t0, 20)
                self.assertTrue(result.timed_out)
                self.assertEqual(result.stdout, "")
            finally:
                if pidfile.exists():
                    try:
                        os.kill(int(pidfile.read_text()), 9)
                    except OSError:
                        pass

    def test_normal_run_collects_output(self):
        result = dp.default_runner([sys.executable, "-c", "print('hi')"], 20)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "hi"))


def fb_cb(slice, model_id, roots, cap):
    return ["fallback", slice["slice_id"], model_id, str(cap or "")]


class RefusalFallbackTests(unittest.TestCase):
    def _run(self, d, plan, primary, fallback=None, tm=TM, fb_model=None, **kw):
        roots = Roots(Path(d) / "proj", Path(d) / "review", Path(d) / "core",
                      Path(d) / "review" / "captures")
        calls = []

        def runner(argv, timeout):
            calls.append(list(argv))
            fn = fallback if argv[0] == "fallback" else primary
            return fn(roots, argv)

        report = dp.dispatch_waves(
            plan, tm, roots=roots, command_builder=wave_cb, runner=runner, strict=False,
            fallback_builder=fb_cb if fb_model else None, fallback_model=fb_model, **kw)
        return roots, report, calls

    @staticmethod
    def refuse(stderr_tail="ERROR: " + MARKER, rc=1, stdout=""):
        return lambda roots, argv: RunResult(rc, stdout, "noise\n" + stderr_tail, False)

    @staticmethod
    def ok(roots, argv):
        write_wave(roots, argv[1])
        return RunResult(0, "fb-out", "", False)

    def _journal(self, roots, sid="W1_PART1"):
        return json.loads((roots.review_root / "dispatch_log.json").read_text())["slices"][sid]

    def test_refusal_with_fallback_retries_once_and_succeeds(self):
        with tempfile.TemporaryDirectory() as d:
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], self.refuse(), self.ok, fb_model="model-fb")
            self.assertTrue(report.all_present)
            self.assertEqual([c[0] for c in calls], ["worker", "fallback"])
            self.assertEqual(calls[1][2], "model-fb")
            e = self._journal(roots)
            self.assertEqual([a["kind"] for a in e["attempts"]], ["primary", "fallback"])
            self.assertEqual(e["attempts"][0]["outcome"], "refused")
            self.assertEqual(e["attempts"][1]["outcome"], "ok")
            self.assertIsNone(e["attempts"][1]["effort"])
            self.assertEqual(e["attempts"][1]["model"], "model-fb")
            self.assertFalse((roots.review_root / "dispatch_gaps.json").exists())

    def test_capture_deleted_before_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            seen = {}

            def primary(roots, argv):
                Path(argv[3]).write_text("", encoding="utf-8")
                return RunResult(1, "", "ERROR: " + MARKER, False)

            def fallback(roots, argv):
                seen["cap_exists"] = Path(argv[3]).exists()
                return self.ok(roots, argv)

            self._run(d, [make_slice("W1_PART1")], primary, fallback, fb_model="model-fb")
            self.assertFalse(seen["cap_exists"])

    def test_refusal_without_fallback_is_refused_gap(self):
        with tempfile.TemporaryDirectory() as d:
            roots, report, calls = self._run(d, [make_slice("W1_PART1")], self.refuse())
            self.assertEqual(report.gaps[0].gap_reason, "refused")
            self.assertEqual(len(calls), 1)
            gaps = json.loads((roots.review_root / "dispatch_gaps.json").read_text())
            self.assertEqual(gaps[0]["reason"], "refused")

    def test_fallback_failure_is_gap_with_both_attempts(self):
        with tempfile.TemporaryDirectory() as d:
            def failing(roots, argv):
                return RunResult(127, "", "claude: not found", False)

            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], self.refuse(), failing, fb_model="model-fb")
            self.assertEqual(report.gaps[0].gap_reason, "crash")
            self.assertEqual(report.gaps[0].returncode, 127)
            e = self._journal(roots)
            self.assertEqual([a["outcome"] for a in e["attempts"]], ["refused", "crash"])
            self.assertEqual(e["outcome"], "crash")

    def test_fallback_runs_only_once_even_if_refused_again(self):
        with tempfile.TemporaryDirectory() as d:
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], self.refuse(), self.refuse(), fb_model="model-fb")
            self.assertEqual(len(calls), 2)
            self.assertEqual(report.gaps[0].gap_reason, "refused")

    def test_marker_mid_long_stderr_is_not_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            long_err = MARKER + "\n" + ("x" * 5000)
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")],
                lambda r, a: RunResult(1, "", long_err, False), fb_model="model-fb")
            self.assertEqual(report.gaps[0].gap_reason, "crash")
            self.assertEqual(len(calls), 1)
            self.assertTrue(self._journal(roots)["attempts"][0]["refusal_marker_unconfirmed"])

    def test_rc0_with_marker_is_not_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], self.refuse(rc=0), fb_model="model-fb")
            self.assertEqual(report.gaps[0].gap_reason, "missing_write")
            self.assertEqual(len(calls), 1)
            self.assertTrue(self._journal(roots)["attempts"][0]["refusal_marker_unconfirmed"])

    def test_capture_with_wave_body_plus_marker_is_not_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            def primary(roots, argv):
                Path(argv[3]).write_text("<!-- wave_format: 1 -->\n# body\n", encoding="utf-8")
                return RunResult(1, "", "ERROR: " + MARKER, False)

            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], primary, fb_model="model-fb")
            self.assertEqual(report.gaps[0].gap_reason, "crash")
            self.assertEqual(len(calls), 1)

    def test_timeout_beats_refused(self):
        with tempfile.TemporaryDirectory() as d:
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")],
                lambda r, a: RunResult(None, "", MARKER, True), fb_model="model-fb")
            self.assertEqual(report.gaps[0].gap_reason, "timeout")
            self.assertEqual(len(calls), 1)

    def test_fresh_wave_beats_refusal_marker(self):
        with tempfile.TemporaryDirectory() as d:
            def primary(roots, argv):
                write_wave(roots, argv[1])
                return RunResult(1, "", "ERROR: " + MARKER, False)

            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], primary, fb_model="model-fb")
            self.assertTrue(report.all_present)
            self.assertEqual(len(calls), 1)

    def test_template_without_capture_gets_stdout_written(self):
        with tempfile.TemporaryDirectory() as d:
            roots, report, _ = self._run(
                d, [make_slice("W1_PART1")], self.refuse(), self.ok, fb_model="model-fb",
                template="w {model} -o {capture}", fallback_template="claude -p {model}")
            cap = dp.capture_path(roots, "W1_PART1")
            self.assertEqual(cap.read_text(encoding="utf-8"), "fb-out")

    def test_template_with_capture_is_not_overwritten_by_dispatch(self):
        with tempfile.TemporaryDirectory() as d:
            def primary(roots, argv):
                write_wave(roots, argv[1])
                Path(argv[3]).write_text("from-worker", encoding="utf-8")
                return RunResult(0, "stdout-noise", "", False)

            roots, _, _ = self._run(d, [make_slice("W1_PART1")], primary,
                                    template="w -o {capture}")
            self.assertEqual(dp.capture_path(roots, "W1_PART1").read_text(), "from-worker")

    def test_cli_fallback_with_real_adapter(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            tm = TierMap.from_dict({"high": "model-a", "fast": "model-b", "effort": "high",
                                    "fallback_model": "model-fb"})
            (d / "plan.json").write_text(json.dumps([make_slice("W1_PART1")]), encoding="utf-8")
            put_map(d / "review", tm.as_dict())
            roots = make_roots(d)
            seen = []

            def runner(argv, timeout):
                seen.append(list(argv))
                if argv[0] == "codex":
                    return RunResult(1, "", "ERROR: " + MARKER, False)
                write_wave(roots, sid_of(argv))
                return RunResult(0, "claude-out", "", False)

            import io
            old = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = dp.main(["--plan", str(d / "plan.json"), "--project-root", str(d / "proj"), "--review-root", str(d / "review"),
                              "--core-root", str(d / "core"), "--adapter", str(REAL_ADAPTER)],
                             runner=runner)
            finally:
                sys.stdout = old
            self.assertEqual(rc, 0)
            fb = seen[1]
            self.assertEqual(fb[:3], ["env", "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1", "claude"])
            self.assertEqual(fb[fb.index("--model") + 1], "model-fb")
            self.assertNotIn("Bash", fb)
            self.assertNotIn("-c", fb)
            self.assertEqual(fb[fb.index("--tools") + 1], "Read,Grep,Glob,Write")
            self.assertEqual(fb[fb.index("--permission-mode") + 1], "dontAsk")
            self.assertEqual(fb[fb.index("--allowedTools") + 1],
                             f"Read,Grep,Glob,Edit(/{d / 'review'}/**)")
            self.assertEqual(
                (d / "review" / "captures" / "W1_PART1.capture.txt").read_text(), "claude-out")

    def test_fallback_model_without_adapter_template_exit2(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            tm = TierMap.from_dict({"high": "model-a", "fast": "model-b",
                                    "fallback_model": "model-fb"})
            (d / "plan.json").write_text(json.dumps([make_slice("W1_PART1")]), encoding="utf-8")
            put_map(d / "review", tm.as_dict())
            (d / "a.json").write_text(json.dumps({"worker_invocation": "w {slice_id}"}),
                                      encoding="utf-8")
            calls = []
            import io
            old = sys.stderr
            sys.stderr = io.StringIO()
            try:
                rc = dp.main(["--plan", str(d / "plan.json"), "--project-root", str(d / "proj"), "--review-root", str(d / "review"),
                              "--core-root", str(d / "core"), "--adapter", str(d / "a.json")],
                             runner=lambda a, t: calls.append(a))
            finally:
                sys.stderr = old
            self.assertEqual(rc, 2)
            self.assertEqual(calls, [])


class RefusalFinalLineTests(unittest.TestCase):
    """The marker counts only in codex's final error report (last non-empty line)."""

    _run = RefusalFallbackTests._run
    _journal = RefusalFallbackTests._journal

    def test_marker_in_tool_echo_then_other_final_error_is_not_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            err = ("exec: grep -rn risk src/\n"
                   f"src/Synthetic/Notice.php:3: // {MARKER}\n"
                   "ERROR: stream disconnected before completion\n")
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")],
                lambda r, a: RunResult(1, "", err, False), fb_model="model-fb")
            self.assertEqual(report.gaps[0].gap_reason, "crash")
            self.assertEqual(len(calls), 1)
            self.assertTrue(self._journal(roots)["attempts"][0]["refusal_marker_unconfirmed"])

    def test_prefixed_marker_on_last_line_with_trailing_blank_lines_is_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            err = "working...\nERROR: " + MARKER + ".\n\n  \n"
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], lambda r, a: RunResult(1, "", err, False))
            self.assertEqual(report.gaps[0].gap_reason, "refused")

    def test_marker_error_followed_by_codex_epilogue_is_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            err = ("ERROR: This request has been flagged for possible cybersecurity risk.\n"
                   "Warning: no last agent message; wrote empty content to /tmp/x/cap.txt\n"
                   "tokens used\n1234\n")
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], lambda r, a: RunResult(1, "", err, False))
            self.assertEqual(report.gaps[0].gap_reason, "refused")

    def test_echoed_error_line_with_marker_before_other_final_error_is_not_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            err = (f"ERROR: {MARKER}\n"
                   "exec: cat notes.txt\n"
                   "ERROR: stream disconnected before completion\n"
                   "tokens used\n99\n")
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], lambda r, a: RunResult(1, "", err, False))
            self.assertEqual(report.gaps[0].gap_reason, "crash")

    def test_stdout_final_line_used_when_stderr_empty(self):
        with tempfile.TemporaryDirectory() as d:
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")],
                lambda r, a: RunResult(1, "progress\nERROR: " + MARKER + "\n", "", False))
            self.assertEqual(report.gaps[0].gap_reason, "refused")

    def test_marker_only_on_stdout_while_stderr_ends_elsewhere_is_not_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")],
                lambda r, a: RunResult(1, MARKER + "\n", "ERROR: quota exceeded\n", False))
            self.assertEqual(report.gaps[0].gap_reason, "crash")


class RefusalReportLineTests(unittest.TestCase):
    """Final report line: after blank and epilogue lines, starts with `ERROR:`."""

    _run = RefusalFallbackTests._run

    def _gap(self, result):
        with tempfile.TemporaryDirectory() as d:
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], lambda r, a: result)
            return report.gaps[0].gap_reason

    def test_observed_shape_two_error_lines_then_token_epilogue(self):
        err = ("exec: grep -rn risk src/\n\n"
               f"ERROR: {MARKER}. If this seems wrong, contact support.\n"
               f"ERROR: {MARKER}. If this seems wrong, contact support.\n"
               "tokens used\n123\u202f074\n")
        self.assertEqual(self._gap(RunResult(1, "", err, False)), "refused")

    def test_error_log_echo_before_final_error_is_refused(self):
        err = ("exec: cat src/Synthetic/Log.php\n"
               "error_log('x');\n"
               f"ERROR: {MARKER}\n")
        self.assertEqual(self._gap(RunResult(1, "", err, False)), "refused")

    def test_stdout_errors_found_does_not_hide_stderr_final_error(self):
        self.assertEqual(
            self._gap(RunResult(1, "Errors found:\n", f"ERROR: {MARKER}\n", False)), "refused")

    def test_early_echoed_marker_error_then_panic_with_kill_is_not_refused(self):
        err = (f"ERROR: {MARKER}\n"
               "thread 'main' panicked at src/main.rs:1\n")
        self.assertEqual(self._gap(RunResult(-9, "", err, False)), "crash")

    def test_final_line_without_error_prefix_is_unconfirmed(self):
        err = f"stream error: {MARKER}\n"
        with tempfile.TemporaryDirectory() as d:
            roots, report, calls = self._run(
                d, [make_slice("W1_PART1")], lambda r, a: RunResult(1, "", err, False))
            self.assertNotEqual(report.gaps[0].gap_reason, "refused")
            self.assertEqual(len(calls), 1)
            self.assertTrue(json.loads(
                (roots.review_root / "dispatch_log.json").read_text()
            )["slices"]["W1_PART1"]["attempts"][0]["refusal_marker_unconfirmed"])


class TemplateTokenisationTests(unittest.TestCase):
    def setUp(self):
        import io
        self._out, self._err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()

    def tearDown(self):
        sys.stdout, sys.stderr = self._out, self._err

    def _worker(self):
        return json.loads(REAL_ADAPTER.read_text(encoding="utf-8"))["worker_invocation"]

    def test_path_with_space_stays_one_argument(self):
        roots = Roots(Path("/tmp/synthetic dir/proj"), Path("/tmp/synthetic dir/review"),
                      Path("/tmp/synthetic dir/core"), Path("/tmp/synthetic dir/review/captures"))
        argv = dp.make_wave_command_builder(self._worker())(
            make_slice("W1_PART1"), "model-a", roots, dp.capture_path(roots, "W1_PART1"))
        self.assertEqual(argv[argv.index("-C") + 1], "/tmp/synthetic dir/proj")
        self.assertEqual(argv[argv.index("--add-dir") + 1], "/tmp/synthetic dir/review")
        self.assertEqual(argv[argv.index("-o") + 1],
                         "/tmp/synthetic dir/review/captures/W1_PART1.capture.txt")
        self.assertIn("project_root=/tmp/synthetic dir/proj", argv[-1])
        self.assertTrue(argv[-1].startswith("read and follow /tmp/synthetic dir/core/agents/"))

    def test_model_id_with_quotes_stays_one_argument(self):
        roots = make_roots(Path("/x"))
        model = "mo\"del'x y"
        argv = dp.make_wave_command_builder(self._worker())(
            make_slice("W1_PART1"), model, roots, Path("/x/cap"))
        self.assertEqual(argv[argv.index("-m") + 1], model)

    def test_effort_args_expand_to_two_or_zero_arguments(self):
        roots = make_roots(Path("/x"))
        with_effort = dp.make_wave_command_builder(self._worker(), "high")(
            make_slice("W1_PART1"), "model-a", roots, Path("/x/cap"))
        without = dp.make_wave_command_builder(self._worker())(
            make_slice("W1_PART1"), "model-a", roots, Path("/x/cap"))
        self.assertEqual(with_effort[:7],
                         ["codex", "exec", "-m", "model-a", "-c",
                          "model_reasoning_effort=high", "-C"])
        self.assertEqual(without[:5], ["codex", "exec", "-m", "model-a", "-C"])
        self.assertEqual(len(with_effort), len(without) + 2)

    def _cli(self, d, template_args, role=False):
        roots = Roots(d / "proj", d / "review", d / "core", d / "review" / "captures")
        write_wave(roots, "W1_PART1", "# earlier run\n")
        cap = dp.capture_path(roots, "W1_PART1")
        cap.parent.mkdir(parents=True, exist_ok=True)
        cap.write_text("earlier capture", encoding="utf-8")
        (d / "plan.json").write_text(json.dumps([make_slice("W1_PART1")]), encoding="utf-8")
        put_map(d / "review", TM.as_dict())
        calls = []
        rc = dp.main(["--plan", str(d / "plan.json"), "--project-root", str(d / "proj"), "--review-root", str(d / "review"),
                      "--core-root", str(d / "core"), "--adapter", str(REAL_ADAPTER)]
                     + template_args, runner=lambda a, t: calls.append(a))
        return rc, calls, roots, cap

    def test_unclosed_quote_override_exits2_files_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            rc, calls, roots, cap = self._cli(
                Path(d), ["--worker-cmd-template", 'worker "{slice_id} {model}'])
            self.assertEqual(rc, 2)
            self.assertEqual(calls, [])
            self.assertTrue(dp.wave_output_path(roots, "W1_PART1").exists())
            self.assertEqual(cap.read_text(encoding="utf-8"), "earlier capture")

    def test_empty_or_blank_override_exits2_files_untouched(self):
        for tmpl in ("", "   ", "''"):
            with self.subTest(tmpl=tmpl), tempfile.TemporaryDirectory() as d:
                rc, calls, roots, cap = self._cli(Path(d), ["--worker-cmd-template", tmpl])
                self.assertEqual(rc, 2)
                self.assertEqual(calls, [])
                self.assertTrue(dp.wave_output_path(roots, "W1_PART1").exists())
                self.assertTrue(cap.exists())

    def test_adapter_template_with_unclosed_quote_is_config_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.json"
            p.write_text(json.dumps({"worker_invocation": "w \"{slice_id}"}), encoding="utf-8")
            with self.assertRaises(AdapterConfigError):
                dp.load_adapter(p)

    def test_bad_role_template_exits2_and_keeps_context(self):
        for tmpl in ('recon "{review_root}', "   "):
            with self.subTest(tmpl=tmpl), tempfile.TemporaryDirectory() as d:
                d = Path(d)
                (d / "review").mkdir()
                (d / "review" / "CONTEXT.md").write_text("ctx", encoding="utf-8")
                calls = []
                rc = dp.main(["--role", "recon", "--role-cmd-template", tmpl,
                              "--project-root", str(d / "proj"),
                              "--review-root", str(d / "review"),
                              "--core-root", str(d / "core")],
                             runner=lambda a, t: calls.append(a))
                self.assertEqual(rc, 2)
                self.assertEqual(calls, [])
                self.assertTrue((d / "review" / "CONTEXT.md").exists())

    def test_relative_roots_become_absolute(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "plan.json").write_text(json.dumps([make_slice("W1_PART1")]), encoding="utf-8")
            put_map(d / "review", TM.as_dict())
            seen = []
            old = os.getcwd()
            os.chdir(d)
            try:
                dp.main(["--plan", "plan.json", "--project-root", "proj", "--review-root", "review",
                         "--core-root", "core", "--allow-gaps",
                         "--worker-cmd-template", "w {review_root} {capture}"],
                        runner=lambda a, t: seen.append(list(a)) or RunResult(1, "", "", False))
            finally:
                os.chdir(old)
            self.assertTrue(os.path.isabs(seen[0][1]))
            self.assertTrue(os.path.isabs(seen[0][2]))


class ModelMapSourceTests(unittest.TestCase):
    def _args(self, d: Path):
        (d / "plan.json").write_text(json.dumps([make_slice("W1_PART1")]), encoding="utf-8")
        return ["--plan", str(d / "plan.json"), "--project-root", str(d / "proj"),
                "--review-root", str(d / "review"), "--core-root", str(d / "core"),
                "--worker-cmd-template", "worker {slice_id} {model}"]

    def _run(self, argv):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                rc = dp.main(argv, runner=lambda a, t: RunResult(0, "", "", False))
            except SystemExit as exc:
                rc = exc.code
        return rc, err.getvalue()

    def test_model_map_flag_is_gone(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            put_map(d / "review", TM.as_dict())
            other = d / "other.json"
            other.write_text(json.dumps(TM.as_dict()), encoding="utf-8")
            rc, err = self._run(self._args(d) + ["--model-map", str(other)])
        self.assertEqual(rc, 2)
        self.assertIn("--model-map", err)

    def test_no_map_in_review_root_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            rc, err = self._run(self._args(d))
        self.assertEqual(rc, 2)
        self.assertIn("frsr --models", err)

    def test_fallback_is_read_from_the_review_root_map(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            put_map(d / "review", {**TM.as_dict(), "fallback_model": "FB-ID"})
            self.assertEqual(dp.load_persisted(d / "review").fallback_model, "FB-ID")


class KillGroupTests(unittest.TestCase):
    def test_oserror_other_than_lookup_falls_back_to_kill(self):
        from unittest import mock
        for exc in (PermissionError(1, "EPERM"), OSError(22, "EINVAL")):
            with self.subTest(exc=type(exc).__name__):
                proc = mock.Mock(pid=4242)
                with mock.patch.object(dp.os, "killpg", side_effect=exc):
                    dp._kill_group(proc)
                proc.kill.assert_called_once_with()

    def test_vanished_group_does_not_kill(self):
        from unittest import mock
        proc = mock.Mock(pid=4242)
        with mock.patch.object(dp.os, "killpg", side_effect=ProcessLookupError()):
            dp._kill_group(proc)
        proc.kill.assert_not_called()

    def test_failing_fallback_kill_is_swallowed(self):
        from unittest import mock
        proc = mock.Mock(pid=4242)
        proc.kill.side_effect = ProcessLookupError()
        with mock.patch.object(dp.os, "killpg", side_effect=PermissionError()):
            dp._kill_group(proc)
        proc.kill.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
