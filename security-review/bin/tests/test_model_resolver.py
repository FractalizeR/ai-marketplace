"""Tests for shared/model_resolver.py (operator-supplied {high, fast} tier map)."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared.contracts import ResolverError  # noqa: E402
from shared import model_resolver as mr  # noqa: E402


class PersistTests(unittest.TestCase):
    def test_persist_and_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            tm = mr.TierMap(high="big", fast="small")
            path = mr.persist(tm, Path(d) / "review")
            self.assertTrue(path.is_file())
            self.assertEqual(mr.load_persisted(Path(d) / "review"), tm)

    def test_file_shape_is_exactly_high_and_fast(self):
        with tempfile.TemporaryDirectory() as d:
            path = mr.persist(mr.TierMap(high="a", fast="b"), Path(d))
            self.assertEqual(json.loads(path.read_text()), {"high": "a", "fast": "b"})

    def test_load_missing_returns_none(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(mr.load_persisted(Path(d)))

    def test_load_corrupt_returns_none(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".model_map.json").write_text("{not json")
            self.assertIsNone(mr.load_persisted(Path(d)))

    def test_load_incomplete_returns_none(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".model_map.json").write_text('{"high": "a"}')
            self.assertIsNone(mr.load_persisted(Path(d)))
            (Path(d) / ".model_map.json").write_text('{"high": "a", "fast": ""}')
            self.assertIsNone(mr.load_persisted(Path(d)))

    def test_any_provenance_key_marks_a_pre_5_0_map_and_is_ignored(self):
        # 4.x recorded "cli" for a map with one guessed tier and "persisted" after
        # any re-run, so the value says nothing about who chose the ids.
        for prov in ("cli", "proposed", "collapsed", "persisted"):
            with self.subTest(provenance=prov), tempfile.TemporaryDirectory() as d:
                (Path(d) / ".model_map.json").write_text(
                    json.dumps({"high": "a", "fast": "b", "provenance": prov}))
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertIsNone(mr.load_persisted(Path(d)))
                self.assertIn("--models", err.getvalue())
                self.assertIn("pre-5.0", err.getvalue())


class InspectTests(unittest.TestCase):
    def _status(self, text=None):
        with tempfile.TemporaryDirectory() as d:
            if text is not None:
                (Path(d) / ".model_map.json").write_text(text)
            return mr.inspect_persisted(Path(d))

    def test_statuses(self):
        self.assertEqual(self._status(), ("absent", None))
        self.assertEqual(self._status('{"high": "a", "fast": "b"}'),
                         ("usable", mr.TierMap("a", "b")))
        self.assertEqual(self._status('{"high": "a", "fast": "b", "provenance": "cli"}'),
                         ("ignored-pre-5.0", None))
        self.assertEqual(self._status('{"high": "a"}'), ("invalid", None))
        self.assertEqual(self._status('not json'), ("invalid", None))

    def test_inspection_prints_nothing(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self._status('{"high": "a", "fast": "b", "provenance": "cli"}')
        self.assertEqual(err.getvalue(), "")


class ParseCliModelsTests(unittest.TestCase):
    def test_both_tiers(self):
        self.assertEqual(mr.parse_cli_models("high=a,fast=b"), mr.TierMap("a", "b"))

    def test_order_and_spaces_tolerated(self):
        self.assertEqual(mr.parse_cli_models(" fast = b , high = a "), mr.TierMap("a", "b"))

    def test_partial_is_rejected(self):
        for spec in ("high=a", "fast=b"):
            with self.assertRaises(ResolverError) as cm:
                mr.parse_cli_models(spec)
            self.assertIn("both tiers", str(cm.exception))

    def test_unknown_key_raises(self):
        with self.assertRaises(ResolverError):
            mr.parse_cli_models("high=a,fast=b,mid=c")

    def test_duplicate_key_raises(self):
        with self.assertRaises(ResolverError):
            mr.parse_cli_models("high=a,high=b,fast=c")

    def test_empty_value_raises(self):
        with self.assertRaises(ResolverError):
            mr.parse_cli_models("high=,fast=b")

    def test_empty_spec_raises(self):
        with self.assertRaises(ResolverError):
            mr.parse_cli_models("")


class ResolveTests(unittest.TestCase):
    def test_models_flag_persists(self):
        with tempfile.TemporaryDirectory() as d:
            tm = mr.resolve(review_root=Path(d) / "r", models="high=a,fast=b")
            self.assertEqual(tm, mr.TierMap("a", "b"))
            self.assertEqual(mr.load_persisted(Path(d) / "r"), tm)

    def test_persisted_reused_without_flag(self):
        with tempfile.TemporaryDirectory() as d:
            mr.persist(mr.TierMap("a", "b"), Path(d))
            self.assertEqual(mr.resolve(review_root=Path(d), models=None), mr.TierMap("a", "b"))

    def test_models_flag_overwrites_persisted(self):
        with tempfile.TemporaryDirectory() as d:
            mr.persist(mr.TierMap("old-h", "old-f"), Path(d))
            mr.resolve(review_root=Path(d), models="high=n1,fast=n2")
            self.assertEqual(mr.load_persisted(Path(d)), mr.TierMap("n1", "n2"))

    def test_nothing_set_raises_with_hint(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ResolverError) as cm:
                mr.resolve(review_root=Path(d), models=None)
            self.assertIn("--models high=<id>,fast=<id>", str(cm.exception))
            self.assertIn("codex debug models", str(cm.exception))

    def test_partial_flag_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ResolverError):
                mr.resolve(review_root=Path(d) / "r", models="high=a")
            self.assertFalse((Path(d) / "r").exists())


class CliTests(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mr.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_models_exit0_prints_map(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out, _ = self._run(["--review-root", d, "--models", "high=a,fast=b"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {"high": "a", "fast": "b"})

    def test_missing_map_exit2_with_hint(self):
        with tempfile.TemporaryDirectory() as d:
            rc, _, err = self._run(["--review-root", d])
            self.assertEqual(rc, 2)
            self.assertIn("--models", err)

    def test_partial_models_exit2(self):
        with tempfile.TemporaryDirectory() as d:
            rc, _, err = self._run(["--review-root", d, "--models", "high=a"])
            self.assertEqual(rc, 2)
            self.assertIn("both tiers", err)

    def test_check_validates_like_parse_cli_models_and_writes_nothing(self):
        rc, out, _ = self._run(["--check", "--models", " high = a , fast = b "])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), {"high": "a", "fast": "b"})
        for spec in ("high=a,fast=b,mid=c", "high=a,high=z,fast=b", "high=a",
                     "high=,fast=b", ""):
            with self.subTest(spec=spec):
                rc, _, err = self._run(["--check", "--models", spec])
                self.assertEqual(rc, 2)
                self.assertIn("Error:", err)

    def test_check_does_not_touch_review_root(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "r"
            rc, _, _ = self._run(["--check", "--review-root", str(root),
                                  "--models", "high=a,fast=b"])
            self.assertEqual(rc, 0)
            self.assertFalse(root.exists())

    def test_describe_reports_status_and_tiers(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out, _ = self._run(["--describe", "--review-root", d])
            self.assertEqual((rc, json.loads(out)), (0, {"status": "absent"}))
            (Path(d) / ".model_map.json").write_text('{"high": "a", "fast": "b"}')
            rc, out, err = self._run(["--describe", "--review-root", d])
            self.assertEqual((rc, json.loads(out)), (0, {
                "status": "usable", "high": "a", "fast": "b", "effort": None,
                "effective_effort_source": "config"}))
            (Path(d) / ".model_map.json").write_text(
                '{"high": "a", "fast": "b", "provenance": "cli"}')
            rc, out, err = self._run(["--describe", "--review-root", d])
            self.assertEqual(json.loads(out), {"status": "ignored-pre-5.0"})
            self.assertEqual(err, "")

    def test_describe_and_check_are_exclusive_and_need_their_inputs(self):
        for argv in (["--describe"], ["--check"], ["--describe", "--check", "--models", "high=a,fast=b"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    mr.main(argv)
                self.assertEqual(cm.exception.code, 2)

    def test_removed_flags_are_argparse_errors(self):
        with tempfile.TemporaryDirectory() as d:
            for flag in ("--discovery-cmd", "--interactive", "--remodel"):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as cm:
                        mr.main(["--review-root", d, flag, "x"] if flag == "--discovery-cmd"
                                else ["--review-root", d, flag])
                self.assertEqual(cm.exception.code, 2)


class EffortTests(unittest.TestCase):
    def _write(self, d, **fields):
        (Path(d) / ".model_map.json").write_text(json.dumps({"high": "a", "fast": "b", **fields}))

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mr.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_defaults_and_roundtrip(self):
        self.assertEqual(mr.TierMap("a", "b"), mr.TierMap("a", "b", None))
        with tempfile.TemporaryDirectory() as d:
            tm = mr.TierMap("a", "b", effort="high")
            path = mr.persist(tm, Path(d))
            self.assertEqual(json.loads(path.read_text()),
                             {"high": "a", "fast": "b", "effort": "high"})
            self.assertEqual(mr.load_persisted(Path(d)), tm)

    def test_unset_fields_are_not_written(self):
        with tempfile.TemporaryDirectory() as d:
            path = mr.persist(mr.TierMap("a", "b", effort="low"), Path(d))
            self.assertEqual(json.loads(path.read_text()),
                             {"high": "a", "fast": "b", "effort": "low"})

    def test_5x_map_without_new_fields_stays_usable(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d)
            self.assertEqual(mr.inspect_persisted(Path(d)), ("usable", mr.TierMap("a", "b")))

    def test_pre_5_0_map_with_new_fields_still_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, provenance="cli", effort="high")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(mr.inspect_persisted(Path(d))[0], "ignored-pre-5.0")

    def test_invalid_saved_fields_make_the_map_invalid(self):
        for fields in ({"effort": "High"}, {"effort": 3}, {"effort": ""}):
            with self.subTest(fields=fields), tempfile.TemporaryDirectory() as d:
                self._write(d, **fields)
                self.assertEqual(mr.inspect_persisted(Path(d)), ("invalid", None))

    def test_parse_cli_effort(self):
        self.assertEqual(mr.parse_cli_effort("high"), "high")
        self.assertIsNone(mr.parse_cli_effort("config"))
        for bad in ("", "High", "x-high", "h1", "a b"):
            with self.subTest(bad=bad), self.assertRaises(ResolverError):
                mr.parse_cli_effort(bad)

    def test_set_keep_clear_effort(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            mr.resolve(review_root=root, models="high=a,fast=b", effort="high")
            self.assertEqual(mr.load_persisted(root).effort, "high")
            mr.resolve(review_root=root, models="high=c,fast=d")  # tiers only: keep
            self.assertEqual(mr.load_persisted(root), mr.TierMap("c", "d", effort="high"))
            mr.resolve(review_root=root)  # nothing: keep
            self.assertEqual(mr.load_persisted(root).effort, "high")
            mr.resolve(review_root=root, effort="low")  # update-only
            self.assertEqual(mr.load_persisted(root), mr.TierMap("c", "d", effort="low"))
            mr.resolve(review_root=root, effort=None)  # clear
            self.assertEqual(mr.load_persisted(root), mr.TierMap("c", "d"))
            self.assertNotIn("effort", json.loads((root / ".model_map.json").read_text()))

    def test_update_only_without_saved_map_is_an_error_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "r"
            for kw in ({"effort": "high"}, {"effort": None}):
                with self.subTest(kw=kw), self.assertRaises(ResolverError) as cm:
                    mr.resolve(review_root=root, **kw)
                self.assertIn("--models", str(cm.exception))
            self.assertFalse(root.exists())

    def test_update_only_with_unusable_saved_map_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, provenance="cli")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(ResolverError):
                mr.resolve(review_root=Path(d), effort="high")

    def test_update_only_message_names_the_saved_map_state(self):
        cases = {
            "pre-5.0": (dict(provenance="cli"), "pre-5.0"),
            "invalid": (dict(high=""), "incomplete"),
        }
        for name, (fields, needle) in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                self._write(d, **fields)
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(ResolverError) as cm:
                    mr.resolve(review_root=Path(d), effort="high")
                self.assertIn(needle, str(cm.exception))
                self.assertNotIn("there is none", str(cm.exception))

    def test_unsafe_model_ids_are_rejected_everywhere(self):
        bad = ["a'b", 'a"b', "a\\b", "-m", "a`b"]
        for v in bad:
            with self.subTest(v=v):
                with self.assertRaises(ResolverError):
                    mr.parse_cli_models(f"high={v},fast=ok")
                with tempfile.TemporaryDirectory() as d:
                    self._write(d, high=v)
                    self.assertEqual(mr.inspect_persisted(Path(d))[0], "invalid")

    def test_models_replaces_a_pre_5_0_map_without_inheriting_fields(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, provenance="cli", effort="high")
            with contextlib.redirect_stderr(io.StringIO()):
                tm = mr.resolve(review_root=Path(d), models="high=c,fast=d")
            self.assertEqual(tm, mr.TierMap("c", "d"))

    def test_cli_set_keep_clear(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out, _ = self._run(["--review-root", d, "--models", "high=a,fast=b",
                                    "--effort", "high"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {"high": "a", "fast": "b", "effort": "high"})
            rc, out, _ = self._run(["--review-root", d])
            self.assertEqual(json.loads(out)["effort"], "high")
            rc, out, _ = self._run(["--review-root", d, "--effort", "config"])
            self.assertEqual(json.loads(out), {"high": "a", "fast": "b"})

    def test_cli_update_only_without_map_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            rc, _, err = self._run(["--review-root", d, "--effort", "high"])
            self.assertEqual(rc, 2)
            self.assertIn("--models", err)
            self.assertFalse((Path(d) / ".model_map.json").exists())

    def test_cli_rejects_bad_values_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            for extra in (["--effort", "High"], ["--effort", ""]):
                with self.subTest(extra=extra):
                    rc, _, err = self._run(["--review-root", d, "--models", "high=a,fast=b", *extra])
                    self.assertEqual(rc, 2)
                    self.assertIn("Error:", err)
            self.assertFalse((Path(d) / ".model_map.json").exists())

    def test_check_applies_flags_over_saved_map_without_writing(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, effort="low")
            before = (Path(d) / ".model_map.json").read_text()
            rc, out, _ = self._run(["--check", "--review-root", d, "--effort", "high"])
            self.assertEqual((rc, json.loads(out)), (0, {
                "high": "a", "fast": "b", "effort": "high"}))
            rc, out, _ = self._run(["--check", "--review-root", d, "--models", "high=c,fast=d"])
            self.assertEqual(json.loads(out), {"high": "c", "fast": "d", "effort": "low"})
            self.assertEqual((Path(d) / ".model_map.json").read_text(), before)

    def test_check_update_only_errors(self):
        with tempfile.TemporaryDirectory() as d:
            rc, _, err = self._run(["--check", "--review-root", d, "--effort", "high"])
            self.assertEqual(rc, 2)
            self.assertIn("--models", err)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            mr.main(["--check", "--effort", "high"])
        self.assertEqual(cm.exception.code, 2)

    def test_describe_reports_effort_and_source(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, effort="high")
            rc, out, _ = self._run(["--describe", "--review-root", d])
            self.assertEqual((rc, json.loads(out)), (0, {
                "status": "usable", "high": "a", "fast": "b", "effort": "high",
                "effective_effort_source": "map"}))

    def test_describe_invalid_saved_field(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, effort="HIGH")
            rc, out, _ = self._run(["--describe", "--review-root", d])
            self.assertEqual(json.loads(out), {"status": "invalid"})



class RemovedFallbackTests(unittest.TestCase):
    """The provider-refusal fallback was removed in 5.6.0."""

    def _write(self, d, **fields):
        (Path(d) / ".model_map.json").write_text(json.dumps({"high": "a", "fast": "b", **fields}))

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mr.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_old_map_with_any_fallback_model_is_usable(self):
        for value in ("model-x", "", 7, "a b", None):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as d:
                self._write(d, effort="high", fallback_model=value)
                self.assertEqual(mr.inspect_persisted(Path(d)),
                                 ("usable", mr.TierMap("a", "b", "high")))

    def test_load_names_the_dead_key(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, fallback_model="model-x")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(mr.load_persisted(Path(d)), mr.TierMap("a", "b"))
            msg = err.getvalue()
            self.assertIn("fallback_model", msg)
            self.assertIn("removed in 5.6.0", msg)
            self.assertIn("dropped the next time the map is saved", msg)
            self.assertIn("`frsr --models` or `--effort`", msg)

    def test_map_without_the_key_is_silent(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                mr.load_persisted(Path(d))
            self.assertEqual(err.getvalue(), "")

    def test_describe_and_check_warn_and_omit_the_key(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, fallback_model="model-x")
            rc, out, err = self._run(["--describe", "--review-root", d])
            self.assertEqual(rc, 0)
            self.assertNotIn("fallback_model", json.loads(out))
            self.assertIn("removed in 5.6.0", err)
            rc, out, err = self._run(["--check", "--review-root", d, "--effort", "high"])
            self.assertEqual((rc, json.loads(out)), (0, {"high": "a", "fast": "b", "effort": "high"}))
            self.assertIn("removed in 5.6.0", err)

    def test_next_models_write_drops_the_key(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, fallback_model="model-x")
            rc, _, err = self._run(["--review-root", d, "--models", "high=c,fast=d"])
            self.assertEqual(rc, 0)
            self.assertEqual(err, "")
            self.assertEqual(json.loads((Path(d) / ".model_map.json").read_text()),
                             {"high": "c", "fast": "d"})

    def test_effort_only_write_drops_the_key_without_a_note(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, fallback_model="model-x")
            rc, _, err = self._run(["--review-root", d, "--effort", "high"])
            self.assertEqual(rc, 0)
            self.assertEqual(err, "")
            self.assertEqual(json.loads((Path(d) / ".model_map.json").read_text()),
                             {"high": "a", "fast": "b", "effort": "high"})

    def test_fallback_flag_is_a_removed_error_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            for argv in (["--review-root", d, "--models", "high=a,fast=b", "--fallback", "m"],
                         ["--review-root", d, "--fallback", "none"],
                         ["--review-root", d, "--fallback"],
                         ["--check", "--models", "high=a,fast=b", "--fallback=m"]):
                with self.subTest(argv=argv):
                    rc, out, err = self._run(argv)
                    self.assertEqual(rc, 2)
                    self.assertEqual(out, "")
                    self.assertIn("--fallback was removed in 5.6.0", err)
            self.assertFalse((Path(d) / ".model_map.json").exists())

    def test_api_has_no_fallback(self):
        self.assertFalse(hasattr(mr, "parse_cli_fallback"))
        self.assertNotIn("fallback_model", mr.TierMap.__dataclass_fields__)


if __name__ == "__main__":
    unittest.main()
