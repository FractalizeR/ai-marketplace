"""Tests for build_index.py -- validate_sidecar / validate_all (sidecar
contract v2, rules 1-13), emit_verdicts, emit_index (INDEX.md v2), and the
CLI that wires them to a triage run's .work/ artifacts.

Sidecar fixtures follow agents/triage-verify.md's OUTPUT CONTRACT (v2):
locations are addressed by `record_id`; `sink_hash` is carried as data.
Most tests run over the REAL e2e fixture (fixtures_lib.build_review_root),
which already has confirmed+needs_validation and confirmed+hardening pairs
sharing a sink_hash plus merge groups; the bucket fixture
(fixtures_lib.build_bucket_review_root) supplies `[ATTACHED_WITHOUT_HASH]`
and two needs_validation records sharing one sink_hash.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_index as bi  # noqa: E402
import parse_findings as pf  # noqa: E402
import fixtures_lib  # noqa: E402

EXAMPLE_CONFIG = fixtures_lib.BIN_DIR.parent / ".audit-triage.example.json"

# Every sink_file the e2e fixture names, plus a file with a blank line 2 for
# the rule-6 "blank refute line" case.
PROJECT_FILES = ["src/Repo.php", "src/Token.php", "src/Misc.php", "src/AlsoUnrelated.php", "src/Unrelated.php"]

UNIT_FILES = {
    "u1injection": "med-u1injection-dql-injection.md",
    "u2crypto": "high-u2crypto-token-storage.md",
    "triagemanual": "triage-triagemanual-misc-pattern.md",
    "triageleads": "triage-triageleads-leads.md",
}


def _loc(r: pf.Record, status: str, candidate=None, *, note="checked", condition_keys=(), **extra) -> dict:
    loc = {
        "record_id": r.record_id,
        "sink_hash": r.sink_hash,
        "sink_file": r.sink_file,
        "sink_line": r.sink_line,
        "status": status,
        "note": note,
        "condition_keys": list(condition_keys),
        "verdict_candidate": candidate,
    }
    loc.update(extra)
    return loc


def _sidecar(unit_id, disposition, *, unit_file, severity_before, severity_after, locations, rationale="", title=None):
    return {
        "sidecar_version": 2,
        "unit_id": unit_id,
        "disposition": disposition,
        "title": title or f"synthetic unit {unit_id}",
        "unit_file": unit_file,
        "severity_before": severity_before,
        "severity_after": severity_after,
        "severity_change_rationale": rationale,
        "locations": list(locations),
        "fix_pattern_note": "",
    }


def valid_sidecars(recs: dict[str, pf.Record]) -> dict[str, dict]:
    """A contract-valid v2 sidecar set over FULL_GROUPING on the e2e fixture.

    Expected hand-back: b55e8630 / 809bd41e / 116a9474 reaffirmed,
    2395c9e0 rejected (confirmed#4 + needs_validation#1, one refute);
    33c924c1 / c79c6e5e / cb6923b3 withheld; nohash00 never sent."""
    misc_refute = {"refute_file": "src/Misc.php", "refute_line": 2}
    return {
        "u1injection": _sidecar(
            "u1injection", "work_unit",
            unit_file=UNIT_FILES["u1injection"], severity_before="Critical", severity_after="Medium",
            rationale="reachable from the internal network only",
            locations=[
                _loc(recs["confirmed#0"], "confirmed", "reaffirmed", condition_keys=["internal_network_only"]),
                _loc(recs["confirmed#1"], "confirmed", "reaffirmed"),
                _loc(recs["needs_validation#0"], "confirmed", "reaffirmed"),
            ],
        ),
        "u2crypto": _sidecar(
            "u2crypto", "work_unit",
            unit_file=UNIT_FILES["u2crypto"], severity_before="High", severity_after="High",
            locations=[
                _loc(recs["confirmed#2"], "confirmed", "reaffirmed"),
                _loc(recs["confirmed#3"], "changed"),
                _loc(recs["hardening#0"], "manual_review"),
            ],
        ),
        "triagemanual": _sidecar(
            "triagemanual", "triage",
            unit_file=UNIT_FILES["triagemanual"], severity_before="High", severity_after=None,
            rationale="refuted by an in-repo guard",
            locations=[
                _loc(recs["confirmed#4"], "false_positive", "rejected", **misc_refute),
                _loc(recs["confirmed#5"], "manual_review"),
                _loc(recs["needs_validation#1"], "false_positive", "rejected", **misc_refute),
            ],
        ),
        "triageleads": _sidecar(
            "triageleads", "triage",
            unit_file=UNIT_FILES["triageleads"], severity_before=None, severity_after=None,
            locations=[
                _loc(recs["needs_validation#2"], "manual_review"),
                _loc(
                    recs["hardening#1"], "false_positive", None,
                    note="closed by the ingress (synthetic)", condition_keys=["deployment_control_not_in_source"],
                ),
            ],
        ),
    }


class _E2EFixture(unittest.TestCase):
    """One real review_root + project tree + TICKETS_ROOT with every unit
    file, shared by a test class. Tests mutate deep copies of the sidecars."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.review_root = fixtures_lib.build_review_root(base / "review")
        cls.records = pf.load(cls.review_root)
        cls.recs = {r.record_id: r for r in cls.records}
        cls.grouping = copy.deepcopy(fixtures_lib.FULL_GROUPING)
        cls.project_root = fixtures_lib.build_project_tree(base / "project", PROJECT_FILES)
        (cls.project_root / "src" / "Blank.php").write_text("<?php\n\n// synthetic\n", encoding="utf-8")
        (cls.project_root / "src" / "Comments.php").write_text(
            "<?php\n// synthetic slash\n# synthetic hash\n/* synthetic open\n * synthetic star\n */\n"
            "    // indented\n#[Synthetic]\n$x = 1;\n",
            encoding="utf-8",
        )
        cls.tickets_root = base / "tickets"
        cls.tickets_root.mkdir()
        for name in UNIT_FILES.values():
            (cls.tickets_root / name).write_text("synthetic unit body\n", encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def sidecars(self) -> dict[str, dict]:
        return valid_sidecars(self.recs)

    def violations(self, sidecars, *, project_root="default") -> list[str]:
        root = self.project_root if project_root == "default" else project_root
        return bi.validate_all(sidecars, self.grouping, self.records, self.tickets_root, root)

    def assertRule(self, violations: list[str], rule: int, *fragments: str):
        hits = [v for v in violations if f"rule {rule}:" in v and all(f in v for f in fragments)]
        self.assertTrue(hits, msg=f"no 'rule {rule}' violation mentioning {fragments}; got {violations}")

    @staticmethod
    def loc_of(sidecar: dict, record_id: str) -> dict:
        return next(loc for loc in sidecar["locations"] if loc["record_id"] == record_id)


# ---------------------------------------------------------------------------
# validate_sidecar / validate_all.
# ---------------------------------------------------------------------------


class ValidateSidecarTests(_E2EFixture):
    def test_valid_sidecar_set_has_no_violations(self):
        self.assertEqual(self.violations(self.sidecars()), [])

    def test_rule1_v1_sidecar_is_one_message_and_skips_the_rest(self):
        sidecars = self.sidecars()
        sidecars["u2crypto"]["sidecar_version"] = 1
        sidecars["u2crypto"]["locations"] = []  # would be a rule-3 violation if checked
        v = self.violations(sidecars)
        self.assertRule(v, 1, "u2crypto")
        self.assertEqual([x for x in v if x.startswith("u2crypto")], [x for x in v if "rule 1:" in x])
        self.assertEqual(len(v), 1)

    def test_rule2_placeholder_severity_before_rejected(self):
        sidecars = self.sidecars()
        sidecars["triageleads"]["severity_before"] = "—"
        self.assertRule(self.violations(sidecars), 2, "triageleads", "severity_before")

    def test_rule2_header_schema(self):
        sidecars = self.sidecars()
        sidecars["u1injection"]["unit_id"] = "other"
        sidecars["u1injection"]["disposition"] = "ticket"
        sidecars["u1injection"]["title"] = "  "
        del sidecars["u1injection"]["fix_pattern_note"]
        v = self.violations(sidecars)
        self.assertRule(v, 2, "u1injection", "unit_id")
        self.assertRule(v, 2, "u1injection", "disposition")
        self.assertRule(v, 2, "u1injection", "title")
        self.assertRule(v, 2, "u1injection", "fix_pattern_note")

    def test_rule2_sidecar_for_unknown_unit(self):
        sidecars = self.sidecars()
        sidecars["ghost"] = copy.deepcopy(sidecars["u2crypto"])
        self.assertRule(self.violations(sidecars), 2, "ghost", "not in grouping")

    def test_rule3_missing_location(self):
        sidecars = self.sidecars()
        sidecars["u1injection"]["locations"] = [
            loc for loc in sidecars["u1injection"]["locations"] if loc["record_id"] != "needs_validation#0"
        ]
        self.assertRule(self.violations(sidecars), 3, "u1injection", "needs_validation#0")

    def test_rule3_duplicate_and_foreign_location(self):
        sidecars = self.sidecars()
        locs = sidecars["u1injection"]["locations"]
        locs.append(copy.deepcopy(locs[0]))
        locs.append(_loc(self.recs["confirmed#2"], "confirmed", "reaffirmed"))
        v = self.violations(sidecars)
        self.assertRule(v, 3, "u1injection", "duplicated", "confirmed#0")
        self.assertRule(v, 3, "u1injection", "not in this unit", "confirmed#2")

    def test_rule4_sink_hash_must_match_the_record(self):
        sidecars = self.sidecars()
        # needs_validation#0 shares 809bd41e with confirmed#1; citing the
        # merge primary's hash instead is the #4 mix-up.
        self.loc_of(sidecars["u1injection"], "needs_validation#0")["sink_hash"] = "b55e8630"
        self.assertRule(self.violations(sidecars), 4, "u1injection/needs_validation#0")

    def test_rule4_status_enum(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["u2crypto"], "confirmed#3")["status"] = "fixed"
        self.assertRule(self.violations(sidecars), 4, "u2crypto/confirmed#3", "status")

    def test_rule5_confirmed_needs_reaffirmed(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["u2crypto"], "confirmed#2")["verdict_candidate"] = None
        self.assertRule(self.violations(sidecars), 5, "u2crypto/confirmed#2")

    def test_rule5_changed_and_manual_review_need_null(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["u2crypto"], "confirmed#3")["verdict_candidate"] = "reaffirmed"
        self.loc_of(sidecars["u2crypto"], "hardening#0").update(verdict_candidate="rejected", refute_file="src/Token.php", refute_line=1)
        v = self.violations(sidecars)
        self.assertRule(v, 5, "u2crypto/confirmed#3")
        self.assertRule(v, 5, "u2crypto/hardening#0")

    def test_rule5_false_positive_reaffirmed_rejected(self):
        sidecars = self.sidecars()
        loc = self.loc_of(sidecars["triagemanual"], "confirmed#4")
        loc["verdict_candidate"] = "reaffirmed"
        del loc["refute_file"], loc["refute_line"]
        self.assertRule(self.violations(sidecars), 5, "triagemanual/confirmed#4")

    def test_rule5_false_positive_null_needs_condition_keys_and_note(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["triageleads"], "hardening#1").update(condition_keys=[], note=" ")
        v = self.violations(sidecars)
        self.assertRule(v, 5, "triageleads/hardening#1", "condition_keys")
        self.assertRule(v, 5, "triageleads/hardening#1", "note")

    def test_false_positive_closed_outside_repo_is_valid(self):
        # triageleads/hardening#1 in the valid set is exactly this case.
        loc = self.loc_of(self.sidecars()["triageleads"], "hardening#1")
        self.assertEqual((loc["status"], loc["verdict_candidate"]), ("false_positive", None))
        self.assertEqual(self.violations(self.sidecars()), [])

    def _refute_violations(self, **refute) -> list[str]:
        sidecars = self.sidecars()
        loc = self.loc_of(sidecars["triagemanual"], "confirmed#4")
        loc.pop("refute_file", None)
        loc.pop("refute_line", None)
        loc.update(refute)
        return self.violations(sidecars)

    def test_rule6_absolute_refute_file(self):
        v = self._refute_violations(refute_file=str(self.project_root / "src" / "Misc.php"), refute_line=2)
        self.assertRule(v, 6, "triagemanual/confirmed#4", "relative")

    def test_rule6_dotdot_refute_file(self):
        v = self._refute_violations(refute_file="src/../../outside.php", refute_line=1)
        self.assertRule(v, 6, "triagemanual/confirmed#4", "'..'")

    def test_rule6_refute_file_missing(self):
        v = self._refute_violations(refute_file="src/Nope.php", refute_line=1)
        self.assertRule(v, 6, "triagemanual/confirmed#4", "does not exist")

    def test_rule6_refute_line_past_end(self):
        v = self._refute_violations(refute_file="src/Misc.php", refute_line=99)
        self.assertRule(v, 6, "triagemanual/confirmed#4", "past the end")

    def test_rule6_refute_line_blank(self):
        v = self._refute_violations(refute_file="src/Blank.php", refute_line=2)
        self.assertRule(v, 6, "triagemanual/confirmed#4", "blank")

    def test_rule6_refute_line_is_comment(self):
        for line in (2, 3, 4, 5, 6, 7):
            with self.subTest(line=line):
                v = self._refute_violations(refute_file="src/Comments.php", refute_line=line)
                self.assertRule(v, 6, "triagemanual/confirmed#4", "comment")

    def test_rule6_code_lines_are_not_comments(self):
        for line in (8, 9):
            with self.subTest(line=line):
                v = self._refute_violations(refute_file="src/Comments.php", refute_line=line)
                self.assertFalse([e for e in v if "rule 6" in e], v)

    def test_rule6_rejected_without_refute(self):
        v = self._refute_violations()
        self.assertRule(v, 6, "triagemanual/confirmed#4", "refute_file")
        self.assertRule(v, 6, "triagemanual/confirmed#4", "refute_line")

    def test_rule6_refute_on_non_rejected_location(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["u2crypto"], "confirmed#2").update(refute_file="src/Token.php", refute_line=1)
        self.assertRule(self.violations(sidecars), 6, "u2crypto/confirmed#2", "only with")

    def test_rule6_project_root_unknown_only_when_needed(self):
        v = self.violations(self.sidecars(), project_root=None)
        self.assertRule(v, 6, "triagemanual/confirmed#4", "project_root unknown")
        self.assertTrue(all("triagemanual/" in x for x in v), msg=v)

        sidecars = self.sidecars()
        for rid in ("confirmed#4", "needs_validation#1"):
            loc = self.loc_of(sidecars["triagemanual"], rid)
            loc.update(verdict_candidate=None, condition_keys=["deployment_control_not_in_source"])
            del loc["refute_file"], loc["refute_line"]
        self.assertEqual(self.violations(sidecars, project_root=None), [])

    def test_rule7_unknown_condition_key(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["u1injection"], "confirmed#1")["condition_keys"] = ["not_a_real_key"]
        self.assertRule(self.violations(sidecars), 7, "u1injection/confirmed#1", "not_a_real_key")

    def test_rule8_work_unit_without_confirmed_or_changed(self):
        sidecars = self.sidecars()
        s = sidecars["u2crypto"]
        s["locations"] = [
            _loc(self.recs["confirmed#2"], "false_positive", None, condition_keys=["admin_only"]),
            _loc(self.recs["confirmed#3"], "manual_review"),
            _loc(self.recs["hardening#0"], "manual_review"),
        ]
        self.assertRule(self.violations(sidecars), 8, "u2crypto", "confirmed or changed")

    def test_rule8_work_unit_severity_and_prefix(self):
        sidecars = self.sidecars()
        sidecars["u2crypto"]["severity_after"] = "Low"
        self.assertRule(self.violations(sidecars), 8, "u2crypto", "prefix")
        sidecars["u2crypto"]["severity_after"] = None
        self.assertRule(self.violations(sidecars), 8, "u2crypto", "severity_after")

    def test_rule8_confirmed_hardening_note_does_not_justify_a_work_unit(self):
        # confirmed#2 refuted, confirmed#3 unresolved, the hardening note on
        # confirmed#3's hash verified correct: nothing real to fix.
        sidecars = self.sidecars()
        sidecars["u2crypto"]["locations"] = [
            _loc(self.recs["confirmed#2"], "false_positive", None, condition_keys=["admin_only"]),
            _loc(self.recs["confirmed#3"], "manual_review"),
            _loc(self.recs["hardening#0"], "confirmed", "reaffirmed"),
        ]
        self.assertRule(self.violations(sidecars), 8, "u2crypto", "confirmed or changed")

    def test_rule12_confirmed_finding_in_a_triage_unit(self):
        sidecars = self.sidecars()
        s = sidecars["u2crypto"]
        s.update(disposition="triage", severity_after=None, unit_file="triage-u2crypto-token-storage.md")
        (self.tickets_root / s["unit_file"]).write_text("synthetic\n", encoding="utf-8")
        self.addCleanup((self.tickets_root / s["unit_file"]).unlink)
        v = self.violations(sidecars)
        self.assertRule(v, 12, "u2crypto/confirmed#2", "status confirmed", "Phase 4.5")
        self.assertRule(v, 12, "u2crypto/confirmed#3", "status changed")
        self.assertFalse([x for x in v if "rule 12:" in x and "hardening#0" in x], msg=v)

    def test_rule12_confirmed_lead_in_a_triage_unit(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["triageleads"], "needs_validation#2").update(status="confirmed", verdict_candidate="reaffirmed")
        v = self.violations(sidecars)
        self.assertRule(v, 12, "triageleads/needs_validation#2", "needs_validation")
        self.assertEqual([x for x in v if "rule 12:" not in x], [])

    def test_rule12_confirmed_hardening_note_may_stay_in_triage(self):
        sidecars = self.sidecars()
        loc = self.loc_of(sidecars["triageleads"], "hardening#1")
        loc.update(status="confirmed", verdict_candidate="reaffirmed", condition_keys=[])
        self.assertEqual(self.violations(sidecars), [])

    def test_promoted_lead_is_a_valid_work_unit(self):
        sidecars = self.sidecars()
        name = "high-triageleads-promoted-lead.md"
        (self.tickets_root / name).write_text("synthetic\n", encoding="utf-8")
        self.addCleanup((self.tickets_root / name).unlink)
        s = sidecars["triageleads"]
        s.update(disposition="work_unit", unit_file=name, severity_before=None, severity_after="High")
        self.loc_of(s, "needs_validation#2").update(status="confirmed", verdict_candidate="reaffirmed")
        # The old triage file is now unclaimed -> rule 11, not a sidecar fault.
        v = self.violations(sidecars)
        self.assertEqual([x for x in v if "rule 11" not in x], [])

    def test_rule9_triage_needs_null_severity_and_triage_prefix(self):
        sidecars = self.sidecars()
        sidecars["triageleads"]["severity_after"] = "Low"
        sidecars["u2crypto"]["disposition"] = "triage"
        sidecars["u2crypto"]["severity_after"] = None
        v = self.violations(sidecars)
        self.assertRule(v, 9, "triageleads", "severity_after")
        self.assertRule(v, 9, "u2crypto", "prefix")

    def test_rule10_unit_file_missing_malformed_or_shared(self):
        sidecars = self.sidecars()
        sidecars["u1injection"]["unit_file"] = "med-u1injection-not-written.md"
        sidecars["u2crypto"]["unit_file"] = "High u2crypto.md"
        sidecars["triageleads"]["unit_file"] = UNIT_FILES["triagemanual"]
        v = self.violations(sidecars)
        self.assertRule(v, 10, "u1injection", "does not exist")
        self.assertRule(v, 10, "u2crypto", "basename")
        self.assertRule(v, 10, "triageleads", "names unit_id")
        self.assertRule(v, 10, "claimed by more than one")

    def test_rule11_orphan_unit_file_only_when_nothing_pending(self):
        orphan = self.tickets_root / "low-stale-leftover.md"
        orphan.write_text("stale\n", encoding="utf-8")
        self.addCleanup(orphan.unlink)
        self.assertRule(self.violations(self.sidecars()), 11, "low-stale-leftover.md")

        # A pending unit may already have written its file: no orphan call yet.
        sidecars = self.sidecars()
        del sidecars["triageleads"]
        self.assertEqual(self.violations(sidecars), [])

    def test_unit_file_written_sidecar_missing_is_pending_not_orphan(self):
        sidecars = self.sidecars()
        del sidecars["u2crypto"]
        self.assertEqual(self.violations(sidecars), [])
        self.assertEqual(bi.pending_units(sidecars, self.grouping), ["u2crypto"])

    def test_all_violations_reported_at_once(self):
        sidecars = self.sidecars()
        sidecars["triageleads"]["severity_before"] = "—"
        self.loc_of(sidecars["u1injection"], "confirmed#1")["condition_keys"] = ["bogus"]
        v = self.violations(sidecars)
        self.assertRule(v, 2, "triageleads")
        self.assertRule(v, 7, "u1injection")


# ---------------------------------------------------------------------------
# emit_verdicts.
# ---------------------------------------------------------------------------


def _bare(*locs, unit="u") -> dict:
    return {unit: {"locations": list(locs)}}


class EmitVerdictsTests(_E2EFixture):
    def test_valid_set_hand_back(self):
        result = bi.emit_verdicts(self.records, self.sidecars())
        by_hash = {e["sink_hash"]: e for e in result["verdicts"]}
        self.assertEqual(
            {h: e["verdict"] for h, e in by_hash.items()},
            {"b55e8630": "reaffirmed", "809bd41e": "reaffirmed", "116a9474": "reaffirmed", "2395c9e0": "rejected"},
        )
        self.assertEqual(by_hash["2395c9e0"]["refute_file"], "src/Misc.php")
        self.assertEqual(by_hash["2395c9e0"]["refute_line"], 2)
        self.assertEqual(by_hash["b55e8630"]["condition_keys"], ["internal_network_only"])
        self.assertTrue(all(e["source"] == "audit-triage" for e in result["verdicts"]))
        self.assertEqual(result["conflicts"], [])
        self.assertEqual(result["withheld"], ["33c924c1", "c79c6e5e", "cb6923b3"])
        self.assertEqual([e["sink_hash"] for e in result["verdicts"]], sorted(by_hash))

    def test_hash_with_an_unverified_record_is_withheld(self):
        # confirmed#1 reaffirmed, needs_validation#0 (same 809bd41e) sits in
        # a unit with no sidecar yet: the hash is not decided.
        sidecars = _bare(_loc(self.recs["confirmed#1"], "confirmed", "reaffirmed"))
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertEqual(result["verdicts"], [])
        self.assertIn("809bd41e", result["withheld"])

    def test_nv_rejected_vs_confirmed_manual_review_in_another_unit_is_withheld(self):
        sidecars = {
            **_bare(_loc(self.recs["needs_validation#0"], "false_positive", "rejected", refute_file="src/Repo.php", refute_line=1), unit="a"),
            **_bare(_loc(self.recs["confirmed#1"], "manual_review"), unit="b"),
        }
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertNotIn("809bd41e", [e["sink_hash"] for e in result["verdicts"]])
        self.assertIn("809bd41e", result["withheld"])
        self.assertNotIn("809bd41e", result["conflicts"])

    def test_nv_rejected_vs_confirmed_confirmed_is_a_conflict(self):
        sidecars = {
            **_bare(_loc(self.recs["needs_validation#0"], "false_positive", "rejected", refute_file="src/Repo.php", refute_line=1), unit="a"),
            **_bare(_loc(self.recs["confirmed#1"], "confirmed", "reaffirmed"), unit="b"),
        }
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertEqual(result["conflicts"], ["809bd41e"])
        self.assertEqual(result["verdicts"], [])

    def test_changed_vs_false_positive_is_a_conflict(self):
        sidecars = _bare(
            _loc(self.recs["confirmed#1"], "changed"),
            _loc(self.recs["needs_validation#0"], "false_positive", None, condition_keys=["admin_only"]),
        )
        self.assertEqual(bi.emit_verdicts(self.records, sidecars)["conflicts"], ["809bd41e"])

    def test_confirmed_hardening_note_does_not_block_a_rejection(self):
        # confirmed#3 and hardening#0 share 33c924c1.
        sidecars = _bare(
            _loc(self.recs["confirmed#3"], "false_positive", "rejected", refute_file="src/Token.php", refute_line=1),
            _loc(self.recs["hardening#0"], "confirmed", "reaffirmed"),
        )
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertEqual(result["conflicts"], [])
        self.assertEqual(
            [(e["sink_hash"], e["verdict"]) for e in result["verdicts"]], [("33c924c1", "rejected")]
        )

    def test_hardening_status_never_votes_on_the_finding(self):
        # An unverified hardening note does not hold the finding's verdict
        # back, and a false_positive one does not conflict with it.
        for hardening_loc in ([], [_loc(self.recs["hardening#0"], "false_positive", None, condition_keys=["admin_only"])]):
            sidecars = _bare(_loc(self.recs["confirmed#3"], "confirmed", "reaffirmed"), *hardening_loc)
            result = bi.emit_verdicts(self.records, sidecars)
            self.assertEqual([(e["sink_hash"], e["verdict"]) for e in result["verdicts"]], [("33c924c1", "reaffirmed")])

    def test_hardening_only_hash_is_withheld(self):
        # cb6923b3 is carried by hardening#1 alone.
        sidecars = _bare(_loc(self.recs["hardening#1"], "confirmed", "reaffirmed"))
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertEqual(result["verdicts"], [])
        self.assertIn("cb6923b3", result["withheld"])

    def test_real_hardening_defect_holds_a_rejection_back(self):
        rejected = _loc(self.recs["confirmed#3"], "false_positive", "rejected", refute_file="src/Token.php", refute_line=1)
        defect = _loc(self.recs["hardening#0"], "confirmed", "reaffirmed", hardening_reclass="defect", affected_principal="x")
        result = bi.emit_verdicts(self.records, _bare(rejected, defect))
        self.assertEqual(result["verdicts"], [])
        self.assertIn("33c924c1", result["withheld"])
        self.assertEqual(result["conflicts"], [])

    def test_hardening_that_is_not_a_real_defect_leaves_the_rejection(self):
        rejected = _loc(self.recs["confirmed#3"], "false_positive", "rejected", refute_file="src/Token.php", refute_line=1)
        for name, note in {
            "observation": _loc(self.recs["hardening#0"], "confirmed", "reaffirmed", hardening_reclass="observation",
                                observation_reason="no_principal_beyond_attacker"),
            "defect but manual_review": _loc(self.recs["hardening#0"], "manual_review", hardening_reclass="defect",
                                             affected_principal="x"),
        }.items():
            with self.subTest(name):
                result = bi.emit_verdicts(self.records, _bare(rejected, note))
                self.assertEqual([(e["sink_hash"], e["verdict"]) for e in result["verdicts"]], [("33c924c1", "rejected")])

    def test_real_hardening_defect_does_not_block_a_reaffirmation(self):
        sidecars = _bare(
            _loc(self.recs["confirmed#3"], "confirmed", "reaffirmed"),
            _loc(self.recs["hardening#0"], "confirmed", "reaffirmed", hardening_reclass="defect", affected_principal="x"),
        )
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertEqual([(e["sink_hash"], e["verdict"]) for e in result["verdicts"]], [("33c924c1", "reaffirmed")])

    def test_hash_carried_only_by_a_hardening_defect_is_withheld(self):
        sidecars = _bare(_loc(self.recs["hardening#1"], "confirmed", "reaffirmed", hardening_reclass="defect", affected_principal="x"))
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertEqual(result["verdicts"], [])
        self.assertIn("cb6923b3", result["withheld"])

    def test_false_positive_closed_outside_repo_is_withheld(self):
        sidecars = _bare(_loc(self.recs["hardening#1"], "false_positive", None, condition_keys=["admin_only"]))
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertEqual(result["verdicts"], [])
        self.assertIn("cb6923b3", result["withheld"])

    def test_rejected_mixed_with_false_positive_null_is_withheld(self):
        sidecars = _bare(
            _loc(self.recs["confirmed#4"], "false_positive", "rejected", refute_file="src/Misc.php", refute_line=2),
            _loc(self.recs["needs_validation#1"], "false_positive", None, condition_keys=["admin_only"]),
        )
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertEqual(result["verdicts"], [])
        self.assertIn("2395c9e0", result["withheld"])

    def test_nohash00_never_emitted(self):
        sidecars = _bare(_loc(self.recs["needs_validation#2"], "confirmed", "reaffirmed"))
        result = bi.emit_verdicts(self.records, sidecars)
        self.assertNotIn("nohash00", json.dumps(result))

    def test_unknown_condition_key_dropped_known_kept_and_unioned(self):
        sidecars = _bare(
            _loc(self.recs["confirmed#1"], "confirmed", "reaffirmed", condition_keys=["admin_only", "not_a_real_key"]),
            _loc(self.recs["needs_validation#0"], "confirmed", "reaffirmed", condition_keys=["internal_network_only"]),
        )
        entry = bi.emit_verdicts(self.records, sidecars)["verdicts"][0]
        self.assertEqual(entry["condition_keys"], ["admin_only", "internal_network_only"])

    def test_reaffirmed_never_carries_refute(self):
        loc = _loc(self.recs["confirmed#2"], "confirmed", "reaffirmed", refute_file="src/Token.php", refute_line=1)
        entry = bi.emit_verdicts(self.records, _bare(loc))["verdicts"][0]
        self.assertNotIn("refute_file", entry)
        self.assertNotIn("refute_line", entry)

    def test_location_citing_the_wrong_hash_counts_as_unverified(self):
        loc = _loc(self.recs["confirmed#2"], "confirmed", "reaffirmed")
        loc["sink_hash"] = "33c924c1"
        result = bi.emit_verdicts(self.records, _bare(loc))
        self.assertEqual(result["verdicts"], [])


class EmitVerdictsBucketTests(unittest.TestCase):
    """Two needs_validation records share `ece1e87f` with different sink_kind
    (bucket fixture; precondition in test_fixtures_buckets.py)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.records = pf.load(fixtures_lib.build_bucket_review_root(Path(cls.tmp.name) / "review"))
        cls.pair = [r for r in cls.records if r.sink_hash == "ece1e87f"]
        assert len(cls.pair) == 2, cls.pair

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_two_nv_same_hash_same_refute_is_one_verdict(self):
        locs = [_loc(r, "false_positive", "rejected", refute_file="src/Example/Guard.php", refute_line=3) for r in self.pair]
        result = bi.emit_verdicts(self.records, _bare(*locs))
        self.assertEqual(
            result["verdicts"],
            [{"sink_hash": "ece1e87f", "verdict": "rejected", "source": "audit-triage",
              "refute_file": "src/Example/Guard.php", "refute_line": 3}],
        )

    def test_two_nv_same_hash_different_refute_is_a_conflict(self):
        locs = [
            _loc(r, "false_positive", "rejected", refute_file="src/Example/Guard.php", refute_line=line)
            for r, line in zip(self.pair, (3, 4))
        ]
        result = bi.emit_verdicts(self.records, _bare(*locs))
        self.assertEqual(result["verdicts"], [])
        self.assertEqual(result["conflicts"], ["ece1e87f"])

    def test_one_of_the_pair_unverified_is_withheld(self):
        loc = _loc(self.pair[0], "false_positive", "rejected", refute_file="src/Example/Guard.php", refute_line=3)
        result = bi.emit_verdicts(self.records, _bare(loc))
        self.assertEqual(result["verdicts"], [])
        self.assertIn("ece1e87f", result["withheld"])


# ---------------------------------------------------------------------------
# emit_index.
# ---------------------------------------------------------------------------


def _section(text: str, heading: str) -> str:
    start = text.index(f"## {heading}")
    nxt = text.find("\n## ", start + 1)
    return text[start : nxt if nxt != -1 else len(text)]


def _trace_rows(text: str) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in _section(text, "Traceability").splitlines():
        if line.startswith("| `"):
            cells = [c.strip() for c in line.strip("|").split(" | ")]
            rows[cells[0].strip("`")] = cells
    return rows


TRACE_COLUMNS = ["record_id", "sink_hash", "verdict", "location", "unit_file", "status", "condition_keys", "flags", "matched_to", "discovered_via"]


class EmitIndexTests(_E2EFixture):
    HEADER = {
        "audit_root": "/synthetic/review",
        "findings_json_sha256": "0" * 64,
        "project_root": "/synthetic/project",
        "project_root_resolved": [5, 6],
    }

    def index(self, sidecars=None, **kwargs) -> str:
        return bi.emit_index(
            self.records, self.grouping, self.sidecars() if sidecars is None else sidecars, header=self.HEADER, **kwargs
        )

    def test_every_record_has_its_own_traceability_row(self):
        rows = _trace_rows(self.index())
        self.assertEqual(set(rows), {r.record_id for r in self.records})
        for r in self.records:
            self.assertEqual(rows[r.record_id][1], f"`{r.sink_hash}`")

    def test_records_sharing_a_hash_keep_their_own_status(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["u1injection"], "needs_validation#0").update(status="manual_review", verdict_candidate=None)
        rows = _trace_rows(self.index(sidecars))
        status = TRACE_COLUMNS.index("status")
        self.assertEqual(rows["confirmed#1"][status], "confirmed")
        self.assertEqual(rows["needs_validation#0"][status], "manual_review")
        self.assertEqual(rows["confirmed#3"][status], "changed")
        self.assertEqual(rows["hardening#0"][status], "manual_review")

    def test_traceability_carries_unit_file_and_verified_condition_keys(self):
        rows = _trace_rows(self.index())
        self.assertEqual(rows["confirmed#0"][TRACE_COLUMNS.index("unit_file")], f"`{UNIT_FILES['u1injection']}`")
        self.assertEqual(rows["confirmed#0"][TRACE_COLUMNS.index("condition_keys")], "— → internal_network_only")
        self.assertEqual(rows["confirmed#0"][TRACE_COLUMNS.index("discovered_via")], "checklist:injection.md")

    def test_traceability_flags_and_matched_to_from_the_e2e_fixture(self):
        rows = _trace_rows(self.index())
        self.assertIn("[MERGED_DESPITE_HASH_MISMATCH]", rows["confirmed#1"][TRACE_COLUMNS.index("flags")])
        self.assertEqual(rows["needs_validation#0"][TRACE_COLUMNS.index("matched_to")], "b55e8630")

    def test_traceability_shows_the_actual_location_of_a_changed_record(self):
        sidecars = self.sidecars()
        r = self.recs["confirmed#3"]
        self.loc_of(sidecars["u2crypto"], "confirmed#3").update(sink_file="src/Moved.php", sink_line=r.sink_line + 7)
        rows = _trace_rows(self.index(sidecars))
        col = TRACE_COLUMNS.index("location")
        self.assertEqual(rows["confirmed#3"][col], f"`{r.sink_file}:{r.sink_line} → src/Moved.php:{r.sink_line + 7}`")
        # Unchanged location: the audit one alone.
        r0 = self.recs["confirmed#0"]
        self.assertEqual(rows["confirmed#0"][col], f"`{r0.sink_file}:{r0.sink_line}`")

    def test_triage_units_not_in_work_units(self):
        text = self.index()
        work = _section(text, "Work units")
        triage = _section(text, "Triage")
        for u in ("u1injection", "u2crypto"):
            self.assertIn(UNIT_FILES[u], work)
            self.assertNotIn(UNIT_FILES[u], triage)
        for u in ("triagemanual", "triageleads"):
            self.assertIn(UNIT_FILES[u], triage)
            self.assertNotIn(UNIT_FILES[u], work)

    def test_triage_section_lists_each_record_with_status_and_note(self):
        triage = _section(self.index(), "Triage")
        self.assertIn("`hardening#1` hardening `src/Unrelated.php:99`", triage)
        self.assertIn("**false_positive**: closed by the ingress (synthetic)", triage)
        self.assertIn("`needs_validation#1` needs_validation", triage)

    def test_work_unit_section_lists_each_record_with_status_and_note(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["u2crypto"], "confirmed#2")["note"] = "also reachable via a second sink (synthetic)"
        work = _section(self.index(sidecars), "Work units")
        self.assertIn(f"### `{UNIT_FILES['u2crypto']}`", work)
        self.assertIn("`confirmed#2` confirmed", work)
        self.assertIn("**confirmed**: also reachable via a second sink (synthetic)", work)
        self.assertIn("`hardening#0` hardening", work)
        self.assertNotIn(UNIT_FILES["triagemanual"], work)

    def test_work_unit_row_shows_severity_history_and_status_counts(self):
        work = _section(self.index(), "Work units")
        row = next(l for l in work.splitlines() if UNIT_FILES["u1injection"] in l)
        self.assertIn("Critical → Medium", row)
        self.assertIn("confirmed 3", row)
        row = next(l for l in work.splitlines() if UNIT_FILES["u2crypto"] in l)
        self.assertIn("confirmed 1, changed 1, manual_review 1", row)

    def test_severity_history_lists_only_changed_units_with_rationale(self):
        history = _section(self.index(), "Severity history")
        self.assertIn(UNIT_FILES["u1injection"], history)
        self.assertIn("reachable from the internal network only", history)
        self.assertIn(UNIT_FILES["triagemanual"], history)  # High -> null (re-filed as triage)
        self.assertNotIn(UNIT_FILES["u2crypto"], history)
        self.assertNotIn(UNIT_FILES["triageleads"], history)  # null -> null

    def test_priority_column_only_with_config(self):
        self.assertNotIn("Priority", _section(self.index(), "Work units"))
        self.assertNotIn("Tracker priority", self.index())
        pmap = {"crit": "P0", "high": "P1", "med": "P2", "low": "P3", "triage": "P4"}
        text = self.index(priority_map=pmap)
        work = _section(text, "Work units")
        self.assertIn("Priority", work)
        self.assertIn("| P2 |", next(l for l in work.splitlines() if UNIT_FILES["u1injection"] in l))
        self.assertIn("| P1 |", next(l for l in work.splitlines() if UNIT_FILES["u2crypto"] in l))
        self.assertIn("Tracker priority: P4", _section(text, "Triage"))

    def test_header(self):
        text = self.index()
        self.assertIn("- project_root: `/synthetic/project` (sink files resolved: 5/6)", text)
        self.assertIn(f"- findings_json_sha256: `{'0' * 64}`", text)
        self.assertIn("- records: confirmed 6, needs_validation 3, hardening 2", text)
        self.assertIn("- units: work_unit 2, triage 2, pending 0", text)

    def test_pending_unit_listed_and_traced_as_pending(self):
        sidecars = self.sidecars()
        del sidecars["triageleads"]
        text = self.index(sidecars)
        self.assertIn("- `triageleads` — 2 record(s)", _section(text, "Pending verification"))
        rows = _trace_rows(text)
        self.assertEqual(rows["hardening#1"][TRACE_COLUMNS.index("status")], "pending")
        self.assertEqual(rows["hardening#1"][TRACE_COLUMNS.index("unit_file")], "`triageleads` (pending)")
        self.assertIn("pending 1", text)

    def test_hand_back_section_counts_conflicts_and_withheld(self):
        sidecars = self.sidecars()
        self.loc_of(sidecars["u1injection"], "needs_validation#0").update(
            status="false_positive", verdict_candidate="rejected", refute_file="src/Repo.php", refute_line=1
        )
        hand_back = _section(self.index(sidecars), "Verdict hand-back")
        self.assertIn("- Sent: 3 (reaffirmed 2, rejected 1)", hand_back)
        self.assertIn("Conflicts", hand_back)
        self.assertIn("  - `809bd41e`: `confirmed#1`, `needs_validation#0`", hand_back)
        self.assertIn("- Withheld (not sent, not an error): 3", hand_back)

    def test_discovered_via_for_leads_and_hardening_notes(self):
        rows = _trace_rows(self.index())
        col = TRACE_COLUMNS.index("discovered_via")
        self.assertEqual(rows["needs_validation#0"][col], "checklist:injection.md")
        self.assertEqual(rows["hardening#0"][col], "checklist:crypto.md")
        self.assertEqual(rows["hardening#1"][col], "checklist:other.md")

    def test_no_reclass_fields_no_reclass_markers(self):
        text = self.index()
        self.assertNotIn(" · ", _section(text, "Traceability"))
        self.assertNotIn("(hardening →", text)
        self.assertIn("- hardening: needs decision 0, defect 0 (real 0), observation 0, spot-check 0", text)
        self.assertIn("None.", _section(text, "Precondition hardening to spot-check"))
        self.assertIn("None.", _section(text, "Possible duplicate work units"))

    def test_no_prior_resolution_section_on_a_fresh_run(self):
        self.assertFalse(any(r.prior_resolution for r in self.records))
        self.assertNotIn("## Prior-run resolutions", self.index())


class EmitIndexBucketTests(unittest.TestCase):
    def test_attached_without_hash_flag_and_matched_to_in_traceability(self):
        with tempfile.TemporaryDirectory() as td:
            records = pf.load(fixtures_lib.build_bucket_review_root(Path(td) / "review"))
        flagged = [r for r in records if "[ATTACHED_WITHOUT_HASH]" in r.flags]
        self.assertTrue(flagged, msg="bucket fixture precondition -- see test_fixtures_buckets.py")
        grouping = {"triagebucket": [r.record_id for r in records]}
        rows = _trace_rows(bi.emit_index(records, grouping, {}, header={}))
        for r in flagged:
            self.assertIn("[ATTACHED_WITHOUT_HASH]", rows[r.record_id][TRACE_COLUMNS.index("flags")])
            self.assertEqual(rows[r.record_id][TRACE_COLUMNS.index("matched_to")], r.matched_to)


# ---------------------------------------------------------------------------
# CLI.
# ---------------------------------------------------------------------------


def _run_bi(argv) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = bi.main(argv)
    return rc, out.getvalue(), err.getvalue()


class BuildIndexCliTests(unittest.TestCase):
    """Writes `.work/parsed.json` directly (parse_findings.py's persisted
    shape incl. `project_root`), so these tests don't depend on Phase 1's CLI."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.review_root = fixtures_lib.build_review_root(base / "review")
        self.records = pf.load(self.review_root)
        self.recs = {r.record_id: r for r in self.records}
        self.project_root = fixtures_lib.build_project_tree(base / "project", PROJECT_FILES)
        self.tickets_root = base / "tickets"
        self.work = self.tickets_root / ".work"
        self.work.mkdir(parents=True)

    def prepare(self, sidecars: dict | None = None, *, project_root=True, grouping=None):
        parsed = {
            "schema_version": 1,
            "audit_root": str(self.review_root),
            "findings_json_sha256": pf.findings_json_sha256(self.review_root),
            "records": [r.to_dict() for r in self.records],
        }
        if project_root:
            parsed["project_root"] = str(self.project_root)
            parsed["project_root_resolved"] = [5, 5]
        (self.work / "parsed.json").write_text(json.dumps(parsed), encoding="utf-8")
        (self.work / "grouping.json").write_text(json.dumps(grouping or fixtures_lib.FULL_GROUPING), encoding="utf-8")
        sidecars = valid_sidecars(self.recs) if sidecars is None else sidecars
        verify = self.work / "verify"
        verify.mkdir(exist_ok=True)
        for unit_id, sidecar in sidecars.items():
            (verify / f"{unit_id}.json").write_text(json.dumps(sidecar), encoding="utf-8")
            (self.tickets_root / sidecar["unit_file"]).write_text("synthetic\n", encoding="utf-8")

    def outputs_exist(self) -> tuple[bool, bool]:
        return (self.tickets_root / "INDEX.md").exists(), (self.work / "verdicts.json").exists()

    def test_valid_run_writes_both_and_the_engine_accepts_the_verdicts(self):
        self.prepare()
        rc, out, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 0, msg=err)
        self.assertEqual(self.outputs_exist(), (True, True))
        payload = json.loads((self.work / "verdicts.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["findings_json_sha256"], pf.findings_json_sha256(self.review_root))
        self.assertEqual(
            sorted((e["sink_hash"], e["verdict"]) for e in payload["verdicts"]),
            [("116a9474", "reaffirmed"), ("2395c9e0", "rejected"), ("809bd41e", "reaffirmed"), ("b55e8630", "reaffirmed")],
        )
        result = fixtures_lib.run_dedupe(
            self.review_root, "--verdicts-in", str(self.work / "verdicts.json"), "--project-root", str(self.project_root)
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)

    def test_violation_exits_2_and_writes_neither_output(self):
        sidecars = valid_sidecars(self.recs)
        sidecars["triageleads"]["severity_before"] = "—"
        sidecars["u2crypto"]["locations"].pop()
        self.prepare(sidecars)
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 2)
        self.assertEqual(self.outputs_exist(), (False, False))
        self.assertIn("rule 2:", err)
        # A previous run's outputs are left as they were, not rewritten.
        (self.tickets_root / "INDEX.md").write_text("previous run\n", encoding="utf-8")
        rc, _, _ = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 2)
        self.assertEqual((self.tickets_root / "INDEX.md").read_text(encoding="utf-8"), "previous run\n")
        self.assertIn("rule 3:", err)

    def test_pending_unit_is_a_warning_exit_0(self):
        sidecars = valid_sidecars(self.recs)
        del sidecars["triageleads"]
        self.prepare(sidecars)
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 0, msg=err)
        self.assertIn("pending verification", err)
        self.assertIn("triageleads", (self.tickets_root / "INDEX.md").read_text(encoding="utf-8"))

    def test_corrupt_sidecar_is_a_violation(self):
        self.prepare()
        (self.work / "verify" / "u2crypto.json").write_text("{not json", encoding="utf-8")
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 2)
        self.assertIn("u2crypto: rule 2:", err)
        self.assertEqual(self.outputs_exist(), (False, False))

    def test_conflict_exits_0_and_is_not_handed_back(self):
        sidecars = valid_sidecars(self.recs)
        loc = next(l for l in sidecars["u1injection"]["locations"] if l["record_id"] == "needs_validation#0")
        loc.update(status="false_positive", verdict_candidate="rejected", refute_file="src/Repo.php", refute_line=1)
        self.prepare(sidecars)
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 0, msg=err)
        self.assertIn("809bd41e", err)
        payload = json.loads((self.work / "verdicts.json").read_text(encoding="utf-8"))
        self.assertNotIn("809bd41e", [e["sink_hash"] for e in payload["verdicts"]])

    def test_duplicate_work_unit_location_warns_and_exits_0(self):
        # u2crypto's confirmed#2 verified at the sink u1injection also holds.
        sidecars = valid_sidecars(self.recs)
        next(l for l in sidecars["u2crypto"]["locations"] if l["record_id"] == "confirmed#2").update(
            sink_file="src/Repo.php", sink_line=42
        )
        self.prepare(sidecars)
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 0, msg=err)
        self.assertIn("Warning: 1 location(s) verified real in more than one work unit", err)
        self.assertIn("src/Repo.php:42 (u1injection, u2crypto)", err)
        dup = _section((self.tickets_root / "INDEX.md").read_text(encoding="utf-8"), "Possible duplicate work units")
        self.assertIn(f"- `src/Repo.php:42` — `{UNIT_FILES['u1injection']}`, `{UNIT_FILES['u2crypto']}`", dup)

    def test_no_duplicate_warning_on_the_valid_set(self):
        self.prepare()
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 0, msg=err)
        self.assertNotIn("more than one work unit", err)

    def test_missing_project_root_fails_only_on_rejected(self):
        self.prepare(project_root=False)
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 2)
        self.assertIn("project_root unknown", err)

    def test_config_adds_priority_column(self):
        self.prepare()
        rc, _, err = _run_bi([str(self.tickets_root), "--config", str(EXAMPLE_CONFIG)])
        self.assertEqual(rc, 0, msg=err)
        text = (self.tickets_root / "INDEX.md").read_text(encoding="utf-8")
        work = _section(text, "Work units")
        self.assertIn("| blocker |", next(l for l in work.splitlines() if UNIT_FILES["u2crypto"] in l))
        self.assertIn("| normal |", next(l for l in work.splitlines() if UNIT_FILES["u1injection"] in l))
        self.assertIn("Tracker priority: minor", text)

    def test_bad_config_exits_2(self):
        self.prepare()
        cfg = Path(self.tmp.name) / "cfg.json"
        cfg.write_text(json.dumps({"severity_to_priority": {"crit": "x", "high": "y", "medium": "z"}}), encoding="utf-8")
        rc, _, err = _run_bi([str(self.tickets_root), "--config", str(cfg)])
        self.assertEqual(rc, 2)
        self.assertIn("severity_to_priority.med", err)
        self.assertIn("triage_bucket_priority", err)
        self.assertEqual(self.outputs_exist(), (False, False))

    def test_grouping_edited_after_phase_3_is_rechecked(self):
        grouping = copy.deepcopy(fixtures_lib.FULL_GROUPING)
        grouping["triageleads"].remove("hardening#1")
        sidecars = valid_sidecars(self.recs)
        sidecars["triageleads"]["locations"].pop()
        self.prepare(sidecars, grouping=grouping)
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 2)
        self.assertIn("orphan", err)

    def test_malformed_grouping_exits_2_without_a_traceback(self):
        # parse_findings.assert_full_coverage reports these as CoverageError,
        # naming the offending unit.
        base = copy.deepcopy(fixtures_lib.FULL_GROUPING)
        cases = {
            "non-string element": ({**base, "u1injection": [*base["u1injection"], {"record_id": "confirmed#0"}]}, "u1injection"),
            "non-list value": ({**base, "extra": 7}, "extra (int)"),
            "empty group": ({**base, "emptyunit": []}, "emptyunit"),
        }
        for name, (grouping, unit_fragment) in cases.items():
            with self.subTest(name):
                for p in (self.tickets_root / "INDEX.md", self.work / "verdicts.json"):
                    p.unlink(missing_ok=True)
                self.prepare(grouping=grouping)
                rc, _, err = _run_bi([str(self.tickets_root)])
                self.assertEqual(rc, 2, msg=err)
                self.assertIn("coverage check failed", err)
                self.assertIn(unit_fragment, err)
                self.assertEqual(self.outputs_exist(), (False, False))

    def test_missing_parsed_json_fails_loudly(self):
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 2)
        self.assertIn("parsed.json not found", err)

    def test_missing_grouping_fails_loudly(self):
        self.prepare()
        (self.work / "grouping.json").unlink()
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 2)
        self.assertIn("grouping.json not found", err)


class RelatedIssuesTests(unittest.TestCase):
    """The verifier's optional `<unit_id>.related.md` side channel: copied
    verbatim into INDEX.md, never a verdict, never an exit-code factor."""

    SECTION = "## Related issues found during verification"
    setUp = BuildIndexCliTests.setUp
    prepare = BuildIndexCliTests.prepare

    def related_path(self, unit_id: str) -> Path:
        return self.work / "verify" / f"{unit_id}{bi.RELATED_SUFFIX}"

    def build(self) -> tuple[str, str]:
        rc, _, err = _run_bi([str(self.tickets_root)])
        self.assertEqual(rc, 0, msg=err)
        return (self.tickets_root / "INDEX.md").read_text(encoding="utf-8"), err

    def test_section_rendered_verbatim_with_header_count(self):
        self.prepare()
        body = (
            "- src/Synthetic/Widget.php:10 — Widget::render — unescaped output — different class than this unit\n"
            "- src/Synthetic/Other.php:5 — Other::load — unsafe deserialization — different root cause\n"
        )
        self.related_path("u2crypto").write_text(body, encoding="utf-8")
        index, err = self.build()
        self.assertIn(self.SECTION, index)
        self.assertIn("\n".join("> " + l for l in body.strip().splitlines()), index)
        self.assertIn("- related issues found during verification: 2 in 1 unit(s)", index)
        self.assertNotIn("skipped", err)

    def test_headings_in_related_text_cannot_forge_index_sections(self):
        self.prepare()
        body = "- src/A.php:1 — A::x — issue — other class\n\n## Traceability: record -> unit\n# Forged\n"
        self.related_path("u2crypto").write_text(body, encoding="utf-8")
        index, _ = self.build()
        heading_lines = [l for l in index.splitlines() if l.startswith("#")]
        self.assertEqual(sum(1 for l in heading_lines if l.startswith("## Traceability")), 1)
        self.assertNotIn("# Forged", heading_lines)
        self.assertIn("> ## Traceability: record -> unit", index)

    def test_no_related_files_means_no_section_and_no_count(self):
        self.prepare()
        index, _ = self.build()
        self.assertNotIn(self.SECTION, index)
        self.assertNotIn("related issues found", index)

    def test_orphan_is_warned_and_skipped(self):
        self.prepare()
        self.related_path("ghostunit").write_text("- a.php:1 — f — bad — other class\n", encoding="utf-8")
        index, err = self.build()
        self.assertIn("ghostunit.related.md", err)
        self.assertNotIn(self.SECTION, index)
        self.assertNotIn("a.php:1", index)

    def test_removed_file_disappears_on_rebuild(self):
        self.prepare()
        self.related_path("u2crypto").write_text("- b.php:2 — g — bad — other class\n", encoding="utf-8")
        index, _ = self.build()
        self.assertIn("b.php:2", index)
        self.related_path("u2crypto").unlink()
        index, _ = self.build()
        self.assertNotIn("b.php:2", index)
        self.assertNotIn(self.SECTION, index)

    def test_related_file_does_not_change_verdicts_or_sidecar_glob(self):
        self.prepare()
        self.build()
        before = (self.work / "verdicts.json").read_text(encoding="utf-8")
        self.related_path("u2crypto").write_text("- c.php:3 — h — bad — other class\n", encoding="utf-8")
        self.build()
        self.assertEqual((self.work / "verdicts.json").read_text(encoding="utf-8"), before)


class FullCliChainTests(unittest.TestCase):
    """`--check-only` -> step 0.3 -> Phase 1 -> grouping -> Phase 3 -> v2
    sidecars -> build_index -> the engine's real `--verdicts-in`. Depends on
    parse_findings.py's `--check-only` / `--project-root` / persisted
    `project_root`."""

    def test_full_cli_chain(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            review_root = fixtures_lib.build_review_root(base / "review")
            project_root = fixtures_lib.build_project_tree(base / "project", PROJECT_FILES)
            tickets_root = base / "tickets"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = pf.main([str(review_root), "--tickets-root", str(tickets_root), "--check-only"])
            self.assertEqual(rc, 0)
            self.assertFalse(tickets_root.exists(), msg="--check-only must not write")

            (tickets_root / ".work").mkdir(parents=True)  # step 0.3
            (tickets_root / ".gitignore").write_text("*\n", encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                rc = pf.main([str(review_root), "--tickets-root", str(tickets_root), "--project-root", str(project_root)])
            self.assertEqual(rc, 0)
            parsed = json.loads((tickets_root / ".work" / "parsed.json").read_text(encoding="utf-8"))
            self.assertEqual(Path(parsed["project_root"]).resolve(), project_root.resolve())

            grouping_path = tickets_root / ".work" / "grouping.json"
            grouping_path.write_text(json.dumps(fixtures_lib.FULL_GROUPING), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                rc = pf.main([str(review_root), "--tickets-root", str(tickets_root), "--grouping", str(grouping_path)])
            self.assertEqual(rc, 0)

            recs = {r.record_id: r for r in pf.load(review_root)}
            verify = tickets_root / ".work" / "verify"
            verify.mkdir()
            for unit_id, sidecar in valid_sidecars(recs).items():
                (verify / f"{unit_id}.json").write_text(json.dumps(sidecar), encoding="utf-8")
                (tickets_root / sidecar["unit_file"]).write_text("synthetic\n", encoding="utf-8")

            rc, _, err = _run_bi([str(tickets_root)])
            self.assertEqual(rc, 0, msg=err)
            index_text = (tickets_root / "INDEX.md").read_text(encoding="utf-8")
            for rid in recs:
                self.assertIn(f"`{rid}`", index_text)

            result = fixtures_lib.run_dedupe(
                review_root, "--verdicts-in", str(tickets_root / ".work" / "verdicts.json"),
                "--project-root", str(project_root),
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)


# ---------------------------------------------------------------------------
# Hardening reclassification (rule 13, the widened rules 8/12, the INDEX
# spot-check and duplicate sections) over synthetic records -- the e2e
# fixture has no hardening note carrying a condition key.
# ---------------------------------------------------------------------------

_FLAG = pf.FLAG_HARDENING_WITH_PRECONDITION


def _rec(record_id: str, n: int, *, keys=(), flags=()) -> pf.Record:
    return pf.Record(
        record_id=record_id,
        verdict=record_id.split("#")[0],
        sink_hash=f"{n:08x}",
        sink_file=f"src/Example/F{n}.php",
        sink_line=10 + n,
        sink_kind="missing_authz",
        root_cause_family="authz",
        enclosing_symbol=f"Example\\F{n}::run",
        condition_keys=tuple(keys),
        flags=tuple(flags),
    )


SYN_RECORDS = [
    _rec("hardening#0", 1, keys=["needs_trusted_integration_compromise"], flags=[_FLAG]),
    _rec("hardening#1", 2, keys=["other:synthetic_precondition"]),  # predates the flag
    _rec("hardening#2", 3, keys=["needs_separate_primitive"]),
    _rec("hardening#3", 4, keys=["admin_only"], flags=[_FLAG]),
    _rec("hardening#4", 5, keys=["internal_network_only"], flags=[_FLAG]),
    _rec("hardening#5", 6, keys=["deployment_control_not_in_source"], flags=[_FLAG]),
    _rec("confirmed#0", 7),
    _rec("needs_validation#0", 8),
]
SYN = {r.record_id: r for r in SYN_RECORDS}
SYN_GROUPING = {
    "hdefect": ["hardening#0", "hardening#1"],
    "hplain": ["hardening#2"],
    "hrest": ["hardening#3", "hardening#4", "hardening#5"],
    "cfinding": ["confirmed#0"],
    "nlead": ["needs_validation#0"],
}


def _defect(rid, status="confirmed", candidate="reaffirmed", **extra):
    return _loc(SYN[rid], status, candidate, hardening_reclass="defect", affected_principal="another tenant (synthetic)", **extra)


def syn_sidecars() -> dict[str, dict]:
    """Valid: hdefect is a work unit of two hardening defects (hardening#0
    keeps its precondition key, hardening#1's `other:` key is dropped);
    hrest holds an observation, a false_positive and a defect left
    manual_review."""
    return {
        "hdefect": _sidecar(
            "hdefect", "work_unit", unit_file="med-hdefect-synthetic.md", severity_before=None, severity_after="Medium",
            rationale="needs a shared integration key (synthetic)",
            locations=[_defect("hardening#0", condition_keys=["needs_trusted_integration_compromise"]), _defect("hardening#1")],
        ),
        "hplain": _sidecar(
            "hplain", "triage", unit_file="triage-hplain-synthetic.md", severity_before=None, severity_after=None,
            locations=[_loc(SYN["hardening#2"], "confirmed", "reaffirmed", condition_keys=["needs_separate_primitive"])],
        ),
        "hrest": _sidecar(
            "hrest", "triage", unit_file="triage-hrest-synthetic.md", severity_before=None, severity_after=None,
            locations=[
                _loc(SYN["hardening#3"], "confirmed", "reaffirmed", note="only the caller's own record (synthetic)",
                     hardening_reclass="observation", observation_reason="no_principal_beyond_attacker"),
                _loc(SYN["hardening#4"], "false_positive", None, note="closed by the ingress (synthetic)",
                     condition_keys=["internal_network_only"]),
                _defect("hardening#5", "manual_review", None, note="what to check: the deployed value (synthetic)"),
            ],
        ),
        "cfinding": _sidecar(
            "cfinding", "work_unit", unit_file="high-cfinding-synthetic.md", severity_before="High", severity_after="High",
            locations=[_loc(SYN["confirmed#0"], "confirmed", "reaffirmed")],
        ),
        "nlead": _sidecar(
            "nlead", "triage", unit_file="triage-nlead-synthetic.md", severity_before=None, severity_after=None,
            locations=[_loc(SYN["needs_validation#0"], "manual_review")],
        ),
    }


class HardeningReclassTests(unittest.TestCase):
    def violations(self, sidecars, grouping=None) -> list[str]:
        with tempfile.TemporaryDirectory() as td:
            for s in sidecars.values():
                (Path(td) / s["unit_file"]).write_text("synthetic\n", encoding="utf-8")
            return bi.validate_all(sidecars, grouping or SYN_GROUPING, SYN_RECORDS, Path(td), None)

    assertRule = _E2EFixture.assertRule
    loc_of = staticmethod(_E2EFixture.loc_of)

    def rule13(self, sidecars) -> list[str]:
        return [v for v in self.violations(sidecars) if "rule 13" in v]

    def promote(self, s: dict, unit_id: str, severity: str, *, rationale="synthetic rationale"):
        prefix = bi.SEVERITY_PREFIX[severity]
        s.update(disposition="work_unit", severity_after=severity, severity_change_rationale=rationale,
                 unit_file=f"{prefix}-{unit_id}-synthetic.md")

    def test_valid_set_has_no_violations(self):
        self.assertEqual(self.violations(syn_sidecars()), [])

    def test_counts_as_real(self):
        h, c = SYN["hardening#2"], SYN["confirmed#0"]
        self.assertTrue(bi.counts_as_real({"status": "confirmed"}, c))
        self.assertTrue(bi.counts_as_real({"status": "changed", "hardening_reclass": "defect"}, h))
        self.assertFalse(bi.counts_as_real({"status": "confirmed"}, h))
        self.assertFalse(bi.counts_as_real({"status": "confirmed", "hardening_reclass": "observation"}, h))
        self.assertFalse(bi.counts_as_real({"status": "manual_review", "hardening_reclass": "defect"}, h))

    def test_rule13a_fields_on_a_non_hardening_record(self):
        for key, value in (("hardening_reclass", "defect"), ("affected_principal", "x"), ("observation_reason", "artifact_not_deployed")):
            with self.subTest(key):
                sidecars = syn_sidecars()
                self.loc_of(sidecars["cfinding"], "confirmed#0")[key] = value
                self.assertRule(self.violations(sidecars), "13a", "cfinding/confirmed#0", key)
                self.loc_of(sidecars["cfinding"], "confirmed#0")[key] = None
                self.assertEqual(self.violations(sidecars), [])

    def test_rule13b_bad_values(self):
        sidecars = syn_sidecars()
        self.loc_of(sidecars["hdefect"], "hardening#0")["hardening_reclass"] = "promoted"
        self.loc_of(sidecars["hrest"], "hardening#3")["observation_reason"] = "defense_in_depth"
        self.loc_of(sidecars["hdefect"], "hardening#1")["affected_principal"] = 7
        v = self.violations(sidecars)
        self.assertRule(v, "13b", "hdefect/hardening#0", "hardening_reclass")
        self.assertRule(v, "13b", "hrest/hardening#3", "observation_reason")
        self.assertRule(v, "13b", "hdefect/hardening#1", "affected_principal")

    def test_rule13c_decision_required_by_flag_or_key(self):
        sidecars = syn_sidecars()
        sidecars["hdefect"].update(disposition="triage", severity_after=None, unit_file="triage-hdefect-synthetic.md")
        for rid in ("hardening#0", "hardening#1"):
            loc = self.loc_of(sidecars["hdefect"], rid)
            del loc["hardening_reclass"], loc["affected_principal"]
        loc = self.loc_of(sidecars["hrest"], "hardening#3")
        loc.update(hardening_reclass=None, observation_reason=None)  # null == absent
        v = self.violations(sidecars)
        self.assertRule(v, "13c", "hdefect/hardening#0")
        self.assertRule(v, "13c", "hdefect/hardening#1")  # `other:` key, no flag
        self.assertRule(v, "13c", "hrest/hardening#3")
        self.assertEqual(len([x for x in v if "rule 13c:" in x]), 3, msg=v)

    def test_rule13c_not_required_without_flag_or_precondition_key(self):
        sidecars = syn_sidecars()
        self.assertNotIn("hardening_reclass", self.loc_of(sidecars["hplain"], "hardening#2"))
        self.assertEqual(self.rule13(sidecars), [])

    def test_false_positive_on_a_flagged_note_needs_no_decision(self):
        loc = self.loc_of(syn_sidecars()["hrest"], "hardening#4")
        self.assertEqual((loc["status"], loc.get("hardening_reclass")), ("false_positive", None))
        self.assertEqual(self.violations(syn_sidecars()), [])

    def test_rule13d_defect_on_a_false_positive(self):
        sidecars = syn_sidecars()
        self.loc_of(sidecars["hrest"], "hardening#4").update(hardening_reclass="defect", affected_principal="x")
        self.assertRule(self.violations(sidecars), "13d", "hrest/hardening#4", "false_positive")

    def test_rule13e_affected_principal_pairs_with_defect(self):
        for value in (None, "  "):
            with self.subTest(principal=value):
                sidecars = syn_sidecars()
                self.loc_of(sidecars["hdefect"], "hardening#0")["affected_principal"] = value
                self.assertRule(self.violations(sidecars), "13e", "hdefect/hardening#0", "non-empty affected_principal")
        sidecars = syn_sidecars()
        del self.loc_of(sidecars["hdefect"], "hardening#1")["affected_principal"]
        self.assertRule(self.violations(sidecars), "13e", "hdefect/hardening#1")
        sidecars = syn_sidecars()
        self.loc_of(sidecars["hrest"], "hardening#3")["affected_principal"] = "x"
        self.assertRule(self.violations(sidecars), "13e", "hrest/hardening#3", "only with hardening_reclass defect")

    def test_rule13f_hardening_only_work_unit_needs_a_rationale(self):
        sidecars = syn_sidecars()
        sidecars["hdefect"]["severity_change_rationale"] = " "
        self.assertRule(self.violations(sidecars), "13f", "hdefect", "severity_change_rationale")
        # A unit that holds a real finding keeps the old rule.
        sidecars = syn_sidecars()
        sidecars["cfinding"]["severity_change_rationale"] = ""
        self.assertEqual(self.violations(sidecars), [])

    def test_rule13g_observation_needs_reason_and_note(self):
        sidecars = syn_sidecars()
        self.loc_of(sidecars["hrest"], "hardening#3").update(observation_reason=None, note=" ")
        v = self.violations(sidecars)
        self.assertRule(v, "13g", "hrest/hardening#3", "observation_reason")
        self.assertRule(v, "13g", "hrest/hardening#3", "note")
        sidecars = syn_sidecars()
        self.loc_of(sidecars["hdefect"], "hardening#0")["observation_reason"] = "artifact_not_deployed"
        self.assertRule(self.violations(sidecars), "13g", "hdefect/hardening#0", "only with hardening_reclass observation")

    def test_rule13h_critical_with_a_verified_precondition_key(self):
        sidecars = syn_sidecars()
        s = sidecars["hplain"]
        self.promote(s, "hplain", "Critical")
        s["locations"] = [_defect("hardening#2", condition_keys=["admin_only"])]
        self.assertRule(self.violations(sidecars), "13h", "hplain", "hardening#2")

    def test_rule13h_critical_with_only_an_audit_other_key(self):
        sidecars = syn_sidecars()
        s = sidecars["hdefect"]
        self.promote(s, "hdefect", "Critical")
        self.loc_of(s, "hardening#0").update(hardening_reclass="observation", observation_reason="no_principal_beyond_attacker",
                                              affected_principal=None)
        v = self.violations(sidecars)
        self.assertRule(v, "13h", "hdefect", "hardening#1")
        self.assertEqual([x for x in v if "rule 13h" not in x], [])

    def test_rule13h_silent_without_precondition_or_below_critical(self):
        sidecars = syn_sidecars()
        s = sidecars["hplain"]
        self.promote(s, "hplain", "Critical")
        s["locations"] = [_defect("hardening#2")]  # audit: needs_separate_primitive only
        self.assertEqual(self.violations(sidecars), [])
        sidecars = syn_sidecars()
        self.promote(sidecars["hdefect"], "hdefect", "High")
        self.assertEqual(self.violations(sidecars), [])

    def test_rule13h_not_applied_to_a_unit_holding_a_finding(self):
        grouping = {**SYN_GROUPING, "hdefect": [*SYN_GROUPING["hdefect"], "confirmed#0"]}
        del grouping["cfinding"]
        sidecars = syn_sidecars()
        del sidecars["cfinding"]
        s = sidecars["hdefect"]
        self.promote(s, "hdefect", "Critical")
        s["locations"].append(_loc(SYN["confirmed#0"], "confirmed", "reaffirmed"))
        self.assertEqual(self.violations(sidecars, grouping), [])

    def test_every_rule13_violation_reported_at_once(self):
        sidecars = syn_sidecars()
        sidecars["hdefect"]["severity_change_rationale"] = ""
        self.loc_of(sidecars["hdefect"], "hardening#0")["affected_principal"] = ""
        self.loc_of(sidecars["hrest"], "hardening#3")["observation_reason"] = None
        self.loc_of(sidecars["hrest"], "hardening#4").update(hardening_reclass="defect", affected_principal="x")
        self.loc_of(sidecars["cfinding"], "confirmed#0")["hardening_reclass"] = "defect"
        v = self.violations(sidecars)
        for rule, where in (("13a", "cfinding/confirmed#0"), ("13d", "hrest/hardening#4"), ("13e", "hdefect/hardening#0"),
                            ("13f", "hdefect"), ("13g", "hrest/hardening#3")):
            self.assertRule(v, rule, where)

    def test_location_for_an_unknown_record_gets_no_rule_13(self):
        sidecars = syn_sidecars()
        ghost = _loc(SYN["hardening#2"], "confirmed", "reaffirmed", hardening_reclass="bogus")
        sidecars["hdefect"]["locations"].append(ghost)  # hardening#2 belongs to hplain
        v = self.violations(sidecars)
        self.assertRule(v, 3, "hdefect", "hardening#2")
        self.assertFalse([x for x in v if "rule 13" in x], msg=v)

    def test_rule8_single_hardening_defect_is_a_valid_work_unit(self):
        sidecars = syn_sidecars()
        s = sidecars["hplain"]
        self.promote(s, "hplain", "Low")
        s["locations"] = [_defect("hardening#2")]
        self.assertEqual(self.violations(sidecars), [])

    def test_rule8_observations_do_not_justify_a_work_unit(self):
        sidecars = syn_sidecars()
        for rid in ("hardening#0", "hardening#1"):
            self.loc_of(sidecars["hdefect"], rid).update(
                hardening_reclass="observation", observation_reason="artifact_not_deployed", affected_principal=None
            )
        v = self.violations(sidecars)
        self.assertRule(v, 8, "hdefect", "confirmed or changed")
        self.assertFalse([x for x in v if "rule 13f" in x or "rule 13h" in x], msg=v)

    def test_rule12_hardening_defect_in_a_triage_unit(self):
        sidecars = syn_sidecars()
        sidecars["hdefect"].update(disposition="triage", severity_after=None, unit_file="triage-hdefect-synthetic.md")
        v = self.violations(sidecars)
        self.assertRule(v, 12, "hdefect/hardening#0", "status confirmed", "Phase 4.5", "hardening record reclassified as defect")
        self.assertRule(v, 12, "hdefect/hardening#1")

    def test_rule12_observation_and_unreal_defect_may_stay_in_triage(self):
        # hrest: an observation and a defect left manual_review.
        self.assertFalse([x for x in self.violations(syn_sidecars()) if "rule 12" in x])

    # --- INDEX ------------------------------------------------------------

    def index(self, sidecars=None) -> str:
        return bi.emit_index(SYN_RECORDS, SYN_GROUPING, syn_sidecars() if sidecars is None else sidecars, header={})

    def test_index_header_counters(self):
        self.assertIn("- hardening: needs decision 5, defect 3 (real 2), observation 1, spot-check 4", self.index())

    def test_index_traceability_marks_the_decision(self):
        rows = _trace_rows(self.index())
        status = TRACE_COLUMNS.index("status")
        self.assertEqual(rows["hardening#0"][status], "confirmed · defect")
        self.assertEqual(rows["hardening#3"][status], "confirmed · observation")
        self.assertEqual(rows["hardening#5"][status], "manual_review · defect")
        self.assertEqual(rows["hardening#2"][status], "confirmed")
        self.assertEqual(rows["hardening#4"][status], "false_positive")

    def test_index_unit_detail_shows_principal_and_reason(self):
        text = self.index()
        self.assertIn("**confirmed** (hardening → defect; affected: another tenant (synthetic)):", _section(text, "Work units"))
        self.assertIn("**confirmed** (hardening → observation: no_principal_beyond_attacker): only the caller's", _section(text, "Triage"))
        self.assertNotIn("(hardening →", next(l for l in text.splitlines() if l.startswith("- `hardening#2`")))

    def test_index_spot_check_section(self):
        spot = _section(self.index(), "Precondition hardening to spot-check")
        rows = {l.split("`")[1]: l for l in spot.splitlines() if l.startswith("- `")}
        self.assertEqual(set(rows), {"hardening#1", "hardening#3", "hardening#4", "hardening#5"})
        self.assertIn("precondition dropped", rows["hardening#1"])
        self.assertIn("other:synthetic_precondition → —", rows["hardening#1"])
        self.assertIn("decision observation (no_principal_beyond_attacker)", rows["hardening#3"])
        self.assertIn("status **false_positive**, decision none", rows["hardening#4"])
        self.assertIn("status **manual_review**, decision defect (affected: another tenant (synthetic))", rows["hardening#5"])
        self.assertIn("`triage-hrest-synthetic.md`", rows["hardening#5"])

    # --- duplicate work-unit locations -----------------------------------

    def _at(self, sidecars, unit_id, rid, sink_file, sink_line, **extra):
        self.loc_of(sidecars[unit_id], rid).update(sink_file=sink_file, sink_line=sink_line, **extra)

    def test_duplicate_real_locations_across_work_units(self):
        sidecars = syn_sidecars()
        self._at(sidecars, "hdefect", "hardening#0", "src/Example/F7.php", 17)  # confirmed#0's place
        self.assertEqual(bi.duplicate_work_unit_locations(SYN_RECORDS, sidecars, SYN_GROUPING),
                         [("src/Example/F7.php", 17, ["cfinding", "hdefect"])])
        dup = _section(self.index(sidecars), "Possible duplicate work units")
        self.assertIn("- `src/Example/F7.php:17` — `high-cfinding-synthetic.md`, `med-hdefect-synthetic.md`", dup)

    def test_duplicate_check_ignores_unreal_file_level_triage_and_same_unit(self):
        cases = {
            "manual_review place": lambda s: self._at(s, "hdefect", "hardening#0", "src/Example/F7.php", 17,
                                                      status="manual_review", verdict_candidate=None),
            "sink_line 0": lambda s: (self._at(s, "hdefect", "hardening#0", "src/Example/F7.php", 0),
                                      self._at(s, "cfinding", "confirmed#0", "src/Example/F7.php", 0)),
            "triage unit": lambda s: self._at(s, "nlead", "needs_validation#0", "src/Example/F7.php", 17,
                                              status="confirmed", verdict_candidate="reaffirmed"),
            "one unit, two records": lambda s: self._at(s, "hdefect", "hardening#1", "src/Example/F1.php", 11),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                sidecars = syn_sidecars()
                mutate(sidecars)
                self.assertEqual(bi.duplicate_work_unit_locations(SYN_RECORDS, sidecars, SYN_GROUPING), [])


if __name__ == "__main__":
    unittest.main()
