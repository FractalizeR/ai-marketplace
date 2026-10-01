"""Cross-plugin enum sync check: parse_findings.CONDITION_KEYS,
FLAG_HARDENING_WITH_PRECONDITION and HARDENING_PRECONDITION_KEYS must mirror
security-review/bin/dedupe/models.py byte-for-byte (README.md Configuration:
"the two plugins must be kept in sync the same way the audit plugin's own
sink_kind/root_cause_family enums are"), and needs_reclass_decision must
agree with the engine's hardening_precondition_keys on an unflagged record.

Read-only: loads the audit plugin's models.py via importlib (no sys.path
mutation of the shared `dedupe` package name, so this cannot collide with
security-review's own test suite if ever run in the same process) purely to
compare its constants and call that one predicate. Never imports/executes
anything else from security-review, and never writes to security-review/.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import parse_findings as pf  # noqa: E402

_MODELS_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent
    / "security-review" / "bin" / "dedupe" / "models.py"
)


def _load_security_review_models():
    spec = importlib.util.spec_from_file_location("_sr_models_sync_check", _MODELS_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    # dataclasses' own type-hint resolution looks the module up in
    # sys.modules while exec'ing it (needed under `from __future__ import
    # annotations`) -- register it first, then remove it again once loaded
    # so this stays a read-only, isolated peek, not a lasting import.
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]
    return module


def _hardening(keys: tuple[str, ...], flags: tuple[str, ...] = ()) -> pf.Record:
    return pf.Record(
        record_id="hardening#0", verdict="hardening", sink_hash="0a0a0a0a",
        sink_file="src/Example/Svc.php", sink_line=1, sink_kind="csrf_missing",
        root_cause_family="authz", enclosing_symbol="Svc::run",
        condition_keys=keys, flags=flags,
    )


class ConditionKeysSyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = _load_security_review_models()

    def test_source_file_exists(self):
        self.assertTrue(_MODELS_PATH.is_file(), msg=f"expected {_MODELS_PATH} to exist")

    def test_condition_keys_match_security_review(self):
        self.assertEqual(
            pf.CONDITION_KEYS,
            self.models.CONDITION_KEYS,
            msg=(
                "audit-triage/bin/parse_findings.py:CONDITION_KEYS has drifted from "
                "security-review/bin/dedupe/models.py:CONDITION_KEYS -- update the "
                "mirror in parse_findings.py (and README.md's mention of it) to match."
            ),
        )

    def test_hardening_precondition_flag_matches_security_review(self):
        self.assertEqual(pf.FLAG_HARDENING_WITH_PRECONDITION, self.models.FLAG_HARDENING_WITH_PRECONDITION)

    def test_hardening_precondition_keys_match_security_review(self):
        self.assertEqual(
            pf.HARDENING_PRECONDITION_KEYS,
            self.models.HARDENING_PRECONDITION_KEYS,
            msg=(
                "audit-triage/bin/parse_findings.py:HARDENING_PRECONDITION_KEYS has drifted from "
                "security-review/bin/dedupe/models.py:HARDENING_PRECONDITION_KEYS -- update the mirror."
            ),
        )

    def test_needs_reclass_decision_agrees_with_engine_on_unflagged_records(self):
        key_lists = [()]
        key_lists += [(k,) for k in sorted(self.models.CONDITION_KEYS)]
        key_lists += [
            ("other:synthetic_x",),
            ("needs_separate_primitive", "other:synthetic_y"),
            ("admin_only", "internal_network_only"),
        ]
        for keys in key_lists:
            with self.subTest(keys=keys):
                engine = bool(self.models.hardening_precondition_keys(list(keys)))
                self.assertEqual(pf.needs_reclass_decision(_hardening(keys)), engine)
                self.assertEqual(pf.has_precondition_key(keys), engine)


if __name__ == "__main__":
    unittest.main()
