"""End-to-end chain for the hardening reclassification decision (rule 13):
the real `dedupe_findings.py` over `fixtures/hardening_precondition/` (one
confirmed finding, two hardening notes carrying a precondition key -- a
closed one and an `other:` one -- and one carrying only
`needs_separate_primitive`) -> `parse_findings.py` -> v2 sidecars ->
`build_index.py`. All names and paths are synthetic placeholders.
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_index as bi  # noqa: E402
import parse_findings as pf  # noqa: E402
import fixtures_lib  # noqa: E402

PRECONDITION_WAVE_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "hardening_precondition"

PARTNER = "src/Example/PartnerController.php"  # needs_trusted_integration_compromise
EXPORT = "src/Example/ExportService.php"  # other:synthetic_requires_job_id
QUEUE = "src/Example/QueueConfig.php"  # needs_separate_primitive only
INVOICE = "src/Example/InvoiceController.php"  # the confirmed finding


def _build_review_root(dest: Path) -> Path:
    waves = dest / "waves"
    waves.mkdir(parents=True)
    for src in sorted(PRECONDITION_WAVE_FIXTURES.glob("*.md")):
        shutil.copy(src, waves / src.name)
    result = subprocess.run(
        [
            sys.executable, str(fixtures_lib.DEDUPE_FINDINGS),
            "--input-glob", str(waves / "*.md"),
            "--output", str(dest / "REPORT.md"),
            "--details-dir", str(dest / "REPORT"),
        ],
        capture_output=True, text=True, timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(f"dedupe_findings.py failed: {result.stderr}")
    return dest


def _quiet(fn, argv) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(argv)
    return rc, out.getvalue(), err.getvalue()


def _loc(r: pf.Record, status="confirmed", candidate="reaffirmed", **extra) -> dict:
    loc = {
        "record_id": r.record_id,
        "sink_hash": r.sink_hash,
        "sink_file": r.sink_file,
        "sink_line": r.sink_line,
        "status": status,
        "note": "checked (synthetic)",
        "condition_keys": [],
        "verdict_candidate": candidate,
    }
    loc.update(extra)
    return loc


def _sidecar(unit_id, disposition, unit_file, locations, *, severity_after=None, rationale="") -> dict:
    return {
        "sidecar_version": 2,
        "unit_id": unit_id,
        "disposition": disposition,
        "title": f"synthetic unit {unit_id}",
        "unit_file": unit_file,
        "severity_before": None,
        "severity_after": severity_after,
        "severity_change_rationale": rationale,
        "locations": locations,
        "fix_pattern_note": "",
    }


class HardeningReclassChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.review_root = _build_review_root(base / "review")
        self.project_root = fixtures_lib.build_project_tree(base / "project", [PARTNER, EXPORT, QUEUE, INVOICE])
        self.tickets_root = base / "tickets"
        (self.tickets_root / ".work").mkdir(parents=True)  # step 0.3
        (self.tickets_root / ".gitignore").write_text("*\n", encoding="utf-8")
        rc, _, err = _quiet(
            pf.main, [str(self.review_root), "--tickets-root", str(self.tickets_root), "--project-root", str(self.project_root)]
        )
        self.assertEqual(rc, 0, msg=err)
        parsed = json.loads((self.tickets_root / ".work" / "parsed.json").read_text(encoding="utf-8"))
        self.records = [pf.Record.from_dict(d) for d in parsed["records"]]
        by_file = {r.sink_file: r for r in self.records}
        self.partner, self.export, self.queue, self.invoice = (by_file[f] for f in (PARTNER, EXPORT, QUEUE, INVOICE))

    def run_build(self, grouping: dict, sidecars: dict) -> tuple[int, str, str]:
        work = self.tickets_root / ".work"
        (work / "grouping.json").write_text(json.dumps(grouping), encoding="utf-8")
        verify = work / "verify"
        shutil.rmtree(verify, ignore_errors=True)
        verify.mkdir()
        for p in self.tickets_root.glob("*.md"):
            p.unlink()
        for unit_id, sidecar in sidecars.items():
            (verify / f"{unit_id}.json").write_text(json.dumps(sidecar), encoding="utf-8")
            (self.tickets_root / sidecar["unit_file"]).write_text("synthetic\n", encoding="utf-8")
        return _quiet(bi.main, [str(self.tickets_root)])

    def index_section(self, heading: str) -> str:
        text = (self.tickets_root / "INDEX.md").read_text(encoding="utf-8")
        start = text.index(f"## {heading}")
        nxt = text.find("\n## ", start + 1)
        return text[start : nxt if nxt != -1 else len(text)]

    def base(self) -> tuple[dict, dict]:
        grouping = {
            "finding": [self.invoice.record_id],
            "precond": [self.partner.record_id, self.export.record_id],
            "plain": [self.queue.record_id],
        }
        sidecars = {
            "finding": _sidecar(
                "finding", "work_unit", "high-finding-synthetic.md", [_loc(self.invoice)], severity_after="High"
            ),
            "plain": _sidecar("plain", "triage", "triage-plain-synthetic.md", [_loc(self.queue)]),
        }
        return grouping, sidecars

    def test_engine_flags_exactly_the_two_precondition_notes(self):
        flagged = {r.sink_file for r in self.records if pf.FLAG_HARDENING_WITH_PRECONDITION in r.flags}
        self.assertEqual(flagged, {PARTNER, EXPORT})
        self.assertEqual({r.sink_file for r in self.records if pf.needs_reclass_decision(r)}, {PARTNER, EXPORT})

    def test_missing_decision_exits_2_with_rule_13c_on_both_flagged_notes_only(self):
        grouping, sidecars = self.base()
        sidecars["precond"] = _sidecar(
            "precond", "triage", "triage-precond-synthetic.md", [_loc(self.partner), _loc(self.export)]
        )
        rc, _, err = self.run_build(grouping, sidecars)
        self.assertEqual(rc, 2)
        rule13 = [line for line in err.splitlines() if "rule 13" in line]
        self.assertEqual(len(rule13), 2, msg=err)
        for r in (self.partner, self.export):
            self.assertIn(f"precond/{r.record_id}: rule 13c:", err)
        self.assertNotIn(self.queue.record_id, err)
        self.assertFalse((self.tickets_root / "INDEX.md").exists())

    def test_two_defects_make_one_work_unit(self):
        grouping, sidecars = self.base()
        sidecars["precond"] = _sidecar(
            "precond", "work_unit", "med-precond-synthetic.md",
            [
                _loc(self.partner, hardening_reclass="defect", affected_principal="another partner (synthetic)",
                     condition_keys=["needs_trusted_integration_compromise"]),
                _loc(self.export, hardening_reclass="defect", affected_principal="the job's owner (synthetic)"),
            ],
            severity_after="Medium", rationale="needs a shared integration key (synthetic)",
        )
        rc, _, err = self.run_build(grouping, sidecars)
        self.assertEqual(rc, 0, msg=err)
        work = self.index_section("Work units")
        self.assertEqual(work.count("| `med-precond-synthetic.md` |"), 1)
        self.assertIn("(hardening → defect; affected: another partner (synthetic))", work)
        trace = self.index_section("Traceability")
        for r in (self.partner, self.export):
            row = next(line for line in trace.splitlines() if line.startswith(f"| `{r.record_id}` "))
            self.assertIn("`med-precond-synthetic.md`", row)
            self.assertIn("confirmed · defect", row)
        # The `other:` key never reaches the sidecar: the dropped-precondition
        # row is the export note, not the partner note that kept its key.
        spot = self.index_section("Precondition hardening to spot-check")
        self.assertIn(f"`{self.export.record_id}`", spot)
        self.assertIn("precondition dropped", spot)
        self.assertNotIn(f"`{self.partner.record_id}`", spot)

    def test_defect_plus_observation_goes_through_phase_4_5(self):
        grouping, sidecars = self.base()
        observation = _loc(self.export, hardening_reclass="observation", observation_reason="no_principal_beyond_attacker",
                           note="only the caller's own job is cancelled (synthetic)")
        defect = _loc(self.partner, hardening_reclass="defect", affected_principal="another partner (synthetic)",
                      condition_keys=["needs_trusted_integration_compromise"])
        sidecars["precond"] = _sidecar("precond", "triage", "triage-precond-synthetic.md", [defect, observation])
        rc, _, err = self.run_build(grouping, sidecars)
        self.assertEqual(rc, 2)
        self.assertIn(f"precond/{self.partner.record_id}: rule 12:", err)
        self.assertNotIn(f"precond/{self.export.record_id}: rule 12:", err)

        # Phase 4.5 by hand: the defect moves to a new unit, the observation stays.
        grouping["precond"] = [self.export.record_id]
        grouping["precondpromo"] = [self.partner.record_id]
        sidecars["precond"] = _sidecar("precond", "triage", "triage-precond-synthetic.md", [observation])
        sidecars["precondpromo"] = _sidecar(
            "precondpromo", "work_unit", "med-precondpromo-synthetic.md", [defect],
            severity_after="Medium", rationale="needs a shared integration key (synthetic)",
        )
        rc, _, err = self.run_build(grouping, sidecars)
        self.assertEqual(rc, 0, msg=err)
        spot = self.index_section("Precondition hardening to spot-check")
        self.assertIn(f"`{self.export.record_id}`", spot)
        self.assertIn("decision observation (no_principal_beyond_attacker)", spot)
        self.assertNotIn(f"`{self.partner.record_id}`", spot)
        self.assertIn("med-precondpromo-synthetic.md", self.index_section("Work units"))


if __name__ == "__main__":
    unittest.main()
