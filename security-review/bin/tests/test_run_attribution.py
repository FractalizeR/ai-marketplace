"""Tests for bin/dedupe/run_attribution.py (dispatch journal -> run attribution)."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BIN))

import run_info as ri  # noqa: E402
from dedupe import run_attribution as ra  # noqa: E402
from dedupe.export import build_findings_export  # noqa: E402
from dedupe.renderer import _render_run_block  # noqa: E402


def attempt(kind="primary", model="model-a", effort="high", outcome="ok", returncode=0):
    return {"kind": kind, "model": model, "effort": effort, "returncode": returncode, "outcome": outcome}


def entry(tier="high", requested="model-a", known=True, custom=False, attempts=None, outcome=None,
          adapter=False):
    attempts = attempts if attempts is not None else [attempt()]
    return {
        "tier": tier, "requested_model": requested, "model_known": known,
        "custom_template": custom, "custom_adapter": adapter, "pass": 1, "attempts": attempts,
        "outcome": outcome if outcome is not None else attempts[-1]["outcome"],
    }


def journal(**slices):
    return {"schema_version": 1, "slices": slices}


def codex_info():
    return ri.RunInfo(plugin_version="9.1.0", harness="codex", bundle_version="0.9.0",
                      orchestrator="model-a", orchestrator_source="frsr", high="model-a",
                      fast="model-b", reasoning_effort="medium", config_model="model-a",
                      tier_waves={"high": ["W1"], "fast": ["W3"]})


class LoadTests(unittest.TestCase):
    def _load(self, text=None):
        with tempfile.TemporaryDirectory() as td:
            if text is not None:
                (Path(td) / ra.DISPATCH_LOG_NAME).write_text(text, encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                return ra.load_dispatch_log(Path(td)), err.getvalue()

    def test_no_journal_is_none_and_silent(self):
        log, err = self._load()
        self.assertIsNone(log)
        self.assertEqual(err, "")

    def test_valid_journal_loads(self):
        log, err = self._load(json.dumps(journal(W1_PART1=entry())))
        self.assertIn("W1_PART1", log["slices"])
        self.assertEqual(err, "")

    def test_invalid_journals_warn_and_return_none(self):
        for text in ("{not json", "[]", json.dumps({"schema_version": 2, "slices": {}}),
                     json.dumps({"schema_version": 1, "slices": {"W1": {"tier": "high"}}}),
                     json.dumps({"schema_version": 1, "slices": {"W1": {"tier": "high", "attempts": [1]}}})):
            with self.subTest(text=text):
                log, err = self._load(text)
                self.assertIsNone(log)
                self.assertIn("WARNING", err)


class SummarizeTests(unittest.TestCase):
    def test_slice_on_requested_model(self):
        s = ra.summarize(journal(W1_PART1=entry()))
        self.assertEqual(s.category("W1_PART1"), "requested")
        self.assertEqual(s.efforts_passed(), ["high"])

    def test_legacy_fallback_slice_is_listed_with_its_model(self):
        # A 5.5.x journal: the removed fallback re-ran a refused slice.
        log = journal(
            W1_PART1=entry(attempts=[attempt(outcome="refused", returncode=1),
                                     attempt("fallback", "model-c", None, "ok")]),
            W1_PART2=entry(),
        )
        s = ra.summarize(log)
        self.assertEqual(s.category("W1_PART1"), "fallback")
        self.assertTrue(s.slices["W1_PART1"]["fallback_used"])
        self.assertFalse(s.slices["W1_PART2"]["fallback_used"])
        lines = "\n".join(ra.render_lines(s))
        self.assertIn("1 on requested model model-a", lines)
        self.assertIn("1 saved by fallback model model-c (W1_PART1)", lines)

    def test_override_without_model_placeholder_is_model_unknown(self):
        log = journal(W6_PART1=entry(known=False, custom=True, attempts=[attempt(effort=None)]))
        s = ra.summarize(log)
        self.assertEqual(s.category("W6_PART1"), "unknown_model")
        self.assertTrue(s.slices["W6_PART1"]["custom_template"])
        self.assertIn("custom command template, model unknown (W6_PART1)", "\n".join(ra.render_lines(s)))
        self.assertEqual(s.efforts_passed(), [])

    def test_custom_adapter_is_shown_in_run_lines_and_slices(self):
        log = journal(W1_PART1=entry(adapter=True), W1_PART2=entry())
        s = ra.summarize(log)
        self.assertTrue(s.slices["W1_PART1"]["custom_adapter"])
        self.assertFalse(s.slices["W1_PART2"]["custom_adapter"])
        self.assertIn("1 via a non-default adapter (W1_PART1)", "\n".join(ra.render_lines(s)))
        plain = ra.summarize(journal(W1_PART1=entry()))
        self.assertNotIn("adapter", "\n".join(ra.render_lines(plain)))
        legacy = journal(W1_PART1={k: v for k, v in entry().items() if k != "custom_adapter"})
        self.assertFalse(ra.summarize(legacy).slices["W1_PART1"]["custom_adapter"])

    def test_new_journal_has_no_fallback_and_no_configured_line(self):
        # A refused slice of a new run is one primary attempt and a gap.
        s = ra.summarize(journal(W1_PART1=entry(attempts=[attempt(outcome="refused", returncode=1)]),
                                 W1_PART2=entry()))
        self.assertEqual(s.category("W1_PART1"), "failed")
        self.assertFalse(s.slices["W1_PART1"]["fallback_used"])
        self.assertFalse(s.slices["W1_PART2"]["fallback_used"])
        lines = "\n".join(ra.render_lines(s))
        self.assertIn("1 failed (W1_PART1)", lines)
        self.assertNotIn("allback", lines)

    def test_unreleased_configured_fallback_key_is_ignored(self):
        with_key = {**entry(), "fallback_model_configured": "fb-model"}
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / ra.DISPATCH_LOG_NAME).write_text(
                json.dumps(journal(W1_PART1=with_key)), encoding="utf-8")
            log = ra.load_dispatch_log(Path(td))
        self.assertIsNotNone(log)
        s = ra.summarize(log)
        self.assertNotIn("fallback_model_configured", s.slices["W1_PART1"])
        self.assertNotIn("allback", "\n".join(ra.render_lines(s)))

    def test_failed_slice_with_parsing_wave_file_is_recovered(self):
        log = journal(W1_PART1=entry(attempts=[attempt(outcome="crash", returncode=1)]),
                      W1_PART2=entry(attempts=[attempt(outcome="crash", returncode=1)]))
        s = ra.summarize(log, {"W1_PART1"})
        self.assertEqual(s.slices["W1_PART1"]["outcome"], "recovered")
        self.assertEqual(s.category("W1_PART1"), "recovered")
        self.assertEqual(s.category("W1_PART2"), "failed")
        lines = "\n".join(ra.render_lines(s))
        self.assertIn("1 recovered after the dispatcher (W1_PART1)", lines)
        self.assertIn("1 failed (W1_PART2)", lines)

    def test_ok_slice_stays_ok_even_if_parsed(self):
        s = ra.summarize(journal(W1_PART1=entry()), {"W1_PART1"})
        self.assertEqual(s.slices["W1_PART1"]["outcome"], "ok")


class FinalAttemptTests(unittest.TestCase):
    def test_tier_summary_groups_by_actual_model(self):
        log = journal(W1_PART1=entry(requested="model-a"),
                      W1_PART2=entry(requested="model-b", attempts=[attempt(model="model-b")]))
        lines = "\n".join(ra.render_lines(ra.summarize(log)))
        self.assertIn("1 on requested model model-a", lines)
        self.assertIn("1 on requested model model-b", lines)

    def test_legacy_fallback_under_override_is_fallback_not_unknown(self):
        log = journal(W6_PART1=entry(
            known=False, custom=True,
            attempts=[attempt(outcome="refused", returncode=1),
                      attempt("fallback", "model-c", None, "ok")]))
        s = ra.summarize(log)
        self.assertEqual(s.category("W6_PART1"), "fallback")
        self.assertTrue(s.slices["W6_PART1"]["custom_template"])
        lines = "\n".join(ra.render_lines(s))
        self.assertIn("saved by fallback model model-c (W6_PART1)", lines)
        self.assertNotIn("model unknown", lines)

    def test_recovered_legacy_slice_shows_last_attempt_model(self):
        log = journal(W1_PART1=entry(attempts=[attempt(outcome="refused", returncode=1),
                                               attempt("fallback", "model-c", None, "crash", 1)]),
                      W1_PART2=entry(known=False, attempts=[attempt(outcome="crash", returncode=1)]))
        s = ra.summarize(log, {"W1_PART1", "W1_PART2"})
        lines = "\n".join(ra.render_lines(s))
        self.assertIn("W1_PART1=model-c", lines)
        self.assertIn("W1_PART2=unknown", lines)


class NestedValidationTests(unittest.TestCase):
    def test_malformed_attempt_fields_warn_and_skip(self):
        bad = [
            {"model": ["x"]}, {"effort": 5}, {"returncode": "1"}, {"returncode": True},
            {"outcome": None}, {"kind": "other"},
        ]
        for patch in bad:
            with self.subTest(patch=patch):
                a = {**attempt(), **patch}
                with tempfile.TemporaryDirectory() as td:
                    (Path(td) / ra.DISPATCH_LOG_NAME).write_text(
                        json.dumps(journal(W1=entry(attempts=[a]))), encoding="utf-8")
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err):
                        self.assertIsNone(ra.load_dispatch_log(Path(td)))
                    self.assertIn("WARNING", err.getvalue())


class RunContextTests(unittest.TestCase):
    def test_coerce_wraps_bare_run_info_and_keeps_none(self):
        info = codex_info()
        self.assertIs(ra.RunContext.coerce(info).info, info)
        self.assertIsNone(ra.RunContext.coerce(None))
        ctx = ra.RunContext(info)
        self.assertIs(ra.RunContext.coerce(ctx), ctx)

    def test_effort_line_with_and_without_journal(self):
        info = codex_info()
        plain = "\n".join(_render_run_block(ra.RunContext(info)))
        self.assertIn("- Reasoning effort: medium (Codex config.toml; config model model-a)", plain)
        self.assertNotIn("Executed", plain)
        s = ra.summarize(journal(W1_PART1=entry(attempts=[attempt(effort="high")])))
        with_log = "\n".join(_render_run_block(ra.RunContext(info, s)))
        self.assertIn("- Reasoning effort: high (passed per process)", with_log)
        self.assertNotIn("config.toml", with_log)
        self.assertIn("- Executed, high tier: 1 on requested model model-a", with_log)

    def test_effort_line_falls_back_when_no_effort_was_passed(self):
        s = ra.summarize(journal(W1_PART1=entry(attempts=[attempt(effort=None)])))
        text = "\n".join(_render_run_block(ra.RunContext(codex_info(), s)))
        self.assertIn("(Codex config.toml", text)

    def test_export_adds_slices_and_leaves_run_info_dict_unchanged(self):
        info = codex_info()
        before = info.as_dict()
        s = ra.summarize(journal(W1_PART1=entry()))
        payload = build_findings_export([], [], [], [], run_info=ra.RunContext(info, s))
        self.assertEqual(
            {k: v for k, v in payload["run"].items() if k != "slices"}, before)
        self.assertEqual(info.as_dict(), before)
        self.assertNotIn("slices", info.as_dict())
        self.assertEqual(
            set(payload["run"]["slices"]["W1_PART1"]),
            {"tier", "requested_model", "model_known", "outcome", "fallback_used",
             "custom_template", "custom_adapter", "attempts"})
        self.assertIs(payload["run"]["slices"]["W1_PART1"]["fallback_used"], False)
        self.assertEqual(payload["schema_version"], 1)

    def test_export_without_slices_has_no_slices_key(self):
        payload = build_findings_export([], [], [], [], run_info=ra.RunContext(codex_info()))
        self.assertNotIn("slices", payload["run"])
        legacy = build_findings_export([], [], [], [], run_info=codex_info())
        self.assertEqual(payload["run"], legacy["run"])


if __name__ == "__main__":
    unittest.main()
