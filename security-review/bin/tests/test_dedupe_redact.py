"""Secret-value redaction in everything dedupe renders and exports
(`dedupe/redact.py` + its wiring in `dedupe_findings.py`).

Every value below is synthetic and obviously fake (`FAKE...` prefixes, a
`.test` host): this is a public repository.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dedupe_findings as dff  # noqa: E402
from dedupe.export import build_findings_export  # noqa: E402
from dedupe.models import Finding, HardeningNote, NeedsValidation, _sink_hash_from_snippet  # noqa: E402
from dedupe.pipeline import attach_side_records, dedupe  # noqa: E402
from dedupe.redact import REDACTED, Redactor  # noqa: E402

ENV_VALUE = "FAKEenvSecret0001xyz"
YAML_VALUE = "FAKEyamlPass0002"
PHP_VALUE = "FAKEphpApiKey0003"
JSON_VALUE = "FAKEjsonToken0004"
DSN_VALUE = "FAKEdsnPass0005"
NV_VALUE = "FAKEnvClaim0006abc"
HN_VALUE = "FAKEhardening0007q"
ALL_VALUES = (ENV_VALUE, YAML_VALUE, PHP_VALUE, JSON_VALUE, DSN_VALUE, NV_VALUE, HN_VALUE)


def _redact(records, text: str) -> str:
    return Redactor.from_records(records).redact(text)


class PairFormsTests(unittest.TestCase):
    def _assert_redacted(self, text: str, value: str) -> None:
        out = _redact([Finding(title_line="t", sink_snippet=text)], text)
        self.assertNotIn(value, out)
        self.assertIn(REDACTED, out)

    def test_env_pair(self):
        self._assert_redacted(f"APP_SECRET={ENV_VALUE}", ENV_VALUE)

    def test_env_pair_in_backticks_and_quotes(self):
        self._assert_redacted(f'`MAILER_PASSWORD="{ENV_VALUE}"`', ENV_VALUE)

    def test_yaml_pair(self):
        self._assert_redacted(f"doctrine:\n    db_password: {YAML_VALUE}\n", YAML_VALUE)

    def test_yaml_pair_as_inline_code_span(self):
        self._assert_redacted(f"* **sink_snippet**: `db_password: {YAML_VALUE}`", YAML_VALUE)

    def test_php_array_pair(self):
        self._assert_redacted(f"'api_key' => '{PHP_VALUE}',", PHP_VALUE)

    def test_json_pair(self):
        self._assert_redacted(f'{{"clientSecret": "{JSON_VALUE}"}}', JSON_VALUE)

    def test_dsn_userinfo_password(self):
        text = f"DATABASE_URL=postgresql://app:{DSN_VALUE}@db.example.test:5432/app"
        out = _redact([Finding(title_line="t", sink_snippet=text)], text)
        self.assertNotIn(DSN_VALUE, out)
        self.assertIn(f"postgresql://app:{REDACTED}@db.example.test", out)

    def test_placeholders_and_references_are_not_harvested(self):
        text = (
            "APP_SECRET='%env(APP_SECRET)%'\n"
            "DB_PASSWORD=${DB_PASSWORD}\n"
            "API_TOKEN=changeme\n"
            "AUTH_TOKEN=xxxxxxxx\n"
            "JWT_SECRET=<redacted>\n"
            "SHORT_TOKEN=abc12\n"
            f"MAILER_TOKEN={ENV_VALUE}\n"
        )
        redactor = Redactor.from_records([Finding(title_line="t", sink_snippet=text)])
        out = redactor.redact(text)
        self.assertEqual(redactor.count, 1)
        for kept in ("%env(APP_SECRET)%", "${DB_PASSWORD}", "changeme", "xxxxxxxx", "abc12"):
            self.assertIn(kept, out)
        self.assertNotIn(ENV_VALUE, out)

    def test_non_secret_keys_and_prose_are_untouched(self):
        text = (
            "AUTHOR_NAME=FAKEauthor0008\n"
            "Auth: requires a logged-in session\n"
            "$token = bin2hex(random_bytes(32));\n"
            f"APP_SECRET={ENV_VALUE}\n"
        )
        out = _redact([Finding(title_line="t", sink_snippet=text)], text)
        self.assertIn("FAKEauthor0008", out)
        self.assertIn("Auth: requires a logged-in session", out)
        self.assertIn("bin2hex(random_bytes(32))", out)
        self.assertNotIn(ENV_VALUE, out)


class CrossRecordTests(unittest.TestCase):
    def test_bare_value_in_another_field_is_redacted(self):
        f = Finding(
            title_line="t",
            sink_snippet=f"APP_SECRET={ENV_VALUE}",
            description=f"The committed value {ENV_VALUE} signs every session.",
        )
        out = _redact([f], f.description)
        self.assertNotIn(ENV_VALUE, out)

    def test_value_harvested_from_one_record_redacted_in_another_records_text(self):
        source = HardeningNote(sink_snippet=f"'api_key' => '{PHP_VALUE}'")
        other = NeedsValidation(claimed_root_cause=f"the key {PHP_VALUE} is reused by the client")
        out = _redact([source, other], other.claimed_root_cause)
        self.assertNotIn(PHP_VALUE, out)

    def test_harvests_list_fields(self):
        nv = NeedsValidation(blockers=[f"is SMTP_PASSWORD={NV_VALUE} still live?"])
        redactor = Redactor.from_records([nv])
        self.assertEqual(redactor.count, 1)
        self.assertNotIn(NV_VALUE, redactor.redact(f"bare {NV_VALUE}"))

    def test_repr_hides_values(self):
        redactor = Redactor.from_records([Finding(title_line="t", sink_snippet=f"APP_SECRET={ENV_VALUE}")])
        self.assertNotIn(ENV_VALUE, repr(redactor))
        self.assertNotIn(ENV_VALUE, str(redactor))


# ---------------------------------------------------------------------------
# End to end through the CLI (in-process, so stdout/stderr are captured).
# ---------------------------------------------------------------------------

WAVE_MARKER = "<!-- wave_format: 2 -->\n"


def _vuln(n, sink_file, line, kind, family, symbol, snippet, *, desc="test desc",
          severity="High", confidence=9, category="hardcoded_secret"):
    return (
        f"# Vulnerability {n}: [{category}]: `{sink_file}:{line}`\n\n"
        f"* **Severity**: {severity}\n"
        f"* **Confidence**: {confidence}/10\n"
        f"* **Category**: {category}\n"
        f"* **sink_kind**: {kind}\n"
        f"* **root_cause_family**: {family}\n"
        f"* **enclosing_symbol**: {symbol}\n"
        f"* **sink_snippet**: `{snippet}`\n"
        f"* **Description**: {desc}\n"
        f"* **Data path**: X -> {sink_file}:{line}\n"
        f"* **Exploitation scenario**: test payload\n"
        f"* **Impact**: test impact\n"
        f"* **Recommendation**: rotate the key\n"
        f"* **Discovered via**: checklist:core/crypto.md\n\n"
    )


def _nv(n, sink_file, line, kind, family, symbol, snippet, claimed):
    return (
        f"# Needs validation {n}: [{kind}]: `{sink_file}:{line}`\n\n"
        f"* **sink_kind**: {kind}\n"
        f"* **root_cause_family**: {family}\n"
        f"* **enclosing_symbol**: {symbol}\n"
        f"* **sink_snippet**: `{snippet}`\n"
        f"* **claimed_root_cause**: {claimed}\n"
        f"* **trace**: some -> trace\n"
        f"* **blockers**: whether the deployed value differs\n"
        f"* **validation_plan_deployment**: compare with the deployed env\n\n"
    )


def _hn(n, sink_file, line, kind, family, symbol, snippet, text):
    return (
        f"# Hardening {n}: [{kind}]: `{sink_file}:{line}`\n\n"
        f"* **sink_kind**: {kind}\n"
        f"* **root_cause_family**: {family}\n"
        f"* **enclosing_symbol**: {symbol}\n"
        f"* **sink_snippet**: `{snippet}`\n"
        f"* **text**: {text}\n\n"
    )


ENV_SNIPPET = f"APP_SECRET={ENV_VALUE}"


def _make_waves(tmpdir: Path) -> None:
    w1 = WAVE_MARKER + "\n".join([
        # Confirmed; the value also appears bare in its own description.
        _vuln(1, ".env", 3, "hardcoded_secret", "crypto", "unknown", ENV_SNIPPET,
              desc=f"The tracked value {ENV_VALUE} signs sessions."),
        # Attached NV (same snippet -> same sink_hash), value bare in claimed_root_cause.
        _nv(1, ".env", 3, "hardcoded_secret", "crypto", "unknown", ENV_SNIPPET,
            f"whether {ENV_VALUE} is the production key"),
        # Attached hardening by hash.
        _hn(1, ".env", 3, "hardcoded_secret", "crypto", "unknown", ENV_SNIPPET,
            f"rotate {ENV_VALUE} and move it to a vault"),
    ])
    w2 = WAVE_MARKER + "\n".join([
        # Manual-review finding (custom sink) quoting a YAML and a DSN secret.
        _vuln(2, "config/packages/mailer.yaml", 4, "other:mailer_creds", "other:mailer_creds",
              "unknown", f"mailer_password: {YAML_VALUE}", severity="Medium", confidence=5,
              desc=f"The DSN smtp://bot:{DSN_VALUE}@mail.example.test:25 is committed too."),
        # Standalone NV with a PHP pair; value bare in the claim.
        _nv(2, "config/services.php", 9, "hardcoded_secret", "crypto", "Cfg::load",
            f"'api_key' => '{PHP_VALUE}'", f"{PHP_VALUE} may be a test-only key"),
        # Standalone hardening with a JSON pair.
        _hn(2, "public/manifest.json", 1, "secret_in_response", "disclosure", "unknown",
            f'"authToken": "{JSON_VALUE}"', f"the bundle ships {JSON_VALUE} to browsers"),
        # Standalone NV with only a bare value; its key sits in the hardening note below.
        _nv(3, "src/Client.php", 20, "hardcoded_secret", "crypto", "Client::call",
            "return $this->send($payload);", f"the client sends {HN_VALUE} as a header"),
        _hn(3, "src/Client.php", 30, "hardcoded_secret", "crypto", "Client::init",
            f"CLIENT_TOKEN={HN_VALUE}", "token committed in source"),
    ])
    (tmpdir / "W1.md").write_text(w1, encoding="utf-8")
    (tmpdir / "W2.md").write_text(w2, encoding="utf-8")


def _run_cli(tmpdir: Path, *extra: str) -> tuple[str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = dff.main([
            "--input-glob", str(tmpdir / "W*.md"),
            "--output", str(tmpdir / "REPORT.md"),
            "--no-state", *extra,
        ])
    assert rc == 0, err.getvalue()
    return out.getvalue(), err.getvalue()


class CliRedactionTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._td.name)
        _make_waves(self.tmpdir)

    def tearDown(self):
        self._td.cleanup()

    def _outputs(self) -> dict[str, str]:
        files = [self.tmpdir / "REPORT.md", self.tmpdir / "findings.json"]
        files += sorted((self.tmpdir / "REPORT").glob("*.md"))
        return {p.relative_to(self.tmpdir).as_posix(): p.read_text(encoding="utf-8") for p in files}

    def _assert_clean(self, outputs: dict[str, str]) -> None:
        for name, text in outputs.items():
            for value in ALL_VALUES:
                self.assertNotIn(value, text, f"{name} leaks a secret value")

    def test_split_report_and_findings_json_carry_no_values(self):
        stdout, stderr = _run_cli(self.tmpdir)
        outputs = self._outputs()
        self.assertIn("REPORT/crypto.md", outputs)
        self.assertIn("REPORT/manual_review.md", outputs)
        self._assert_clean(outputs)
        self._assert_clean({"stdout": stdout, "stderr": stderr})
        self.assertIn(REDACTED, outputs["REPORT/crypto.md"])
        self.assertIn(REDACTED, outputs["REPORT/manual_review.md"])

    def test_single_file_report_carries_no_values(self):
        stdout, stderr = _run_cli(self.tmpdir, "--single-file")
        report = (self.tmpdir / "REPORT.md").read_text(encoding="utf-8")
        self._assert_clean({"REPORT.md": report, "stdout": stdout, "stderr": stderr})
        self.assertIn("Secret values redacted from worker output: 6", report)

    def test_summary_line_counts_distinct_values(self):
        _run_cli(self.tmpdir)
        report = (self.tmpdir / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("- Secret values redacted from worker output: 6 ", report)

    def test_attached_and_standalone_records_are_redacted(self):
        _run_cli(self.tmpdir)
        crypto = (self.tmpdir / "REPORT" / "crypto.md").read_text(encoding="utf-8")
        index = (self.tmpdir / "REPORT.md").read_text(encoding="utf-8")
        # Attached NV / hardening render as field blocks under the finding.
        self.assertIn(f"* **claimed_root_cause**: whether {REDACTED} is the production key", crypto)
        self.assertIn(f"rotate {REDACTED} and move it to a vault", crypto)
        # Standalone records replay raw_body in the index.
        self.assertIn(f"'api_key' => '{REDACTED}'", index)
        self.assertIn(f"the client sends {REDACTED} as a header", index)

    def test_findings_json_text_fields_redacted_identity_kept(self):
        _run_cli(self.tmpdir)
        payload = json.loads((self.tmpdir / "findings.json").read_text(encoding="utf-8"))
        claims = {nv["claimed_root_cause"] for nv in payload["needs_validation"]}
        self.assertIn(f"whether {REDACTED} is the production key", claims)
        self.assertIn(f"{REDACTED} may be a test-only key", claims)
        texts = {hn["text"] for hn in payload["hardening"]}
        self.assertIn(f"rotate {REDACTED} and move it to a vault", texts)
        self.assertIn(f"the bundle ships {REDACTED} to browsers", texts)
        files = {row["sink_file"] for rows in (payload["confirmed"], payload["needs_validation"]) for row in rows}
        self.assertIn(".env", files)

    def test_sink_hash_comes_from_the_original_snippet(self):
        _run_cli(self.tmpdir)
        payload = json.loads((self.tmpdir / "findings.json").read_text(encoding="utf-8"))
        expected = _sink_hash_from_snippet(f"`{ENV_SNIPPET}`")
        env_rows = [r for r in payload["confirmed"] if r["sink_file"] == ".env"]
        self.assertEqual([r["sink_hash"] for r in env_rows], [expected])
        self.assertEqual(
            {nv["matched_to"] for nv in payload["needs_validation"] if nv["sink_file"] == ".env"},
            {expected},
        )
        crypto = (self.tmpdir / "REPORT" / "crypto.md").read_text(encoding="utf-8")
        self.assertIn(f"* **sink_hash**: {expected}", crypto)
        self.assertNotIn(ENV_VALUE, crypto)

    def test_redacted_export_matches_unredacted_on_identity_fields(self):
        findings = [Finding(title_line="t", sink_file=".env", sink_line=3, sink_kind="hardcoded_secret",
                            root_cause_family="crypto", sink_snippet=ENV_SNIPPET,
                            description=f"value {ENV_VALUE}")]
        nvs = [NeedsValidation(sink_file="a.php", sink_line=1, sink_kind="hardcoded_secret",
                               root_cause_family="crypto", sink_snippet=f"'api_key' => '{PHP_VALUE}'",
                               claimed_root_cause=f"{PHP_VALUE} reused")]
        redactor = Redactor.from_records(findings + nvs)
        merged, manual = dedupe(findings)
        side = attach_side_records(merged + manual, nvs, [])
        args = (merged, manual, side.unmatched_needs_validation, side.unmatched_hardening)
        plain = build_findings_export(*args)
        safe = build_findings_export(*args, redactor=redactor)
        self.assertIn(PHP_VALUE, json.dumps(plain))
        self.assertNotIn(PHP_VALUE, json.dumps(safe))
        for key in ("confirmed", "needs_validation"):
            self.assertEqual(
                [(r["sink_hash"], r.get("matched_to"), r["sink_file"]) for r in plain[key]],
                [(r["sink_hash"], r.get("matched_to"), r["sink_file"]) for r in safe[key]],
            )

    def test_wave_files_are_not_rewritten(self):
        before = (self.tmpdir / "W1.md").read_text(encoding="utf-8")
        _run_cli(self.tmpdir)
        self.assertEqual((self.tmpdir / "W1.md").read_text(encoding="utf-8"), before)

    def test_byte_identical_across_runs(self):
        _run_cli(self.tmpdir)
        first = self._outputs()
        _run_cli(self.tmpdir)
        self.assertEqual(self._outputs(), first)
        self._assert_clean(first)

    def test_no_summary_line_without_secrets(self):
        for p in self.tmpdir.glob("W*.md"):
            p.unlink()
        (self.tmpdir / "W1.md").write_text(
            WAVE_MARKER + _vuln(1, "src/Repo.php", 4, "dql_concat", "injection", "Repo::find",
                                "$dql = 'SELECT' . $s;", category="sql_injection"),
            encoding="utf-8",
        )
        _run_cli(self.tmpdir)
        report = (self.tmpdir / "REPORT.md").read_text(encoding="utf-8")
        self.assertNotIn("Secret values redacted", report)


if __name__ == "__main__":
    unittest.main()
