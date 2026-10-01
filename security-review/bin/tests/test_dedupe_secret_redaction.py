"""Secret values of the audited project never reach what dedupe writes.

End to end through `dedupe_findings.main`. Every credential is synthetic
(`FAKE…`).
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

BIN_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BIN_DIR))

import dedupe_findings  # noqa: E402

MARKER = "<!-- wave_format: 2 -->\n"
DOTENV = "\n".join((
    "APP_ENV=dev",
    "APP_SECRET=FAKEappSecret0123",
    'DB_PASSWORD="FAKEpre\\"FAKEsuf"',
    "APP_KEY=base64:FAKEbase64PayloadAAAA=",
    'DATABASE_URL="mysql://app:%23FAKEp%40ss@db.internal:3306/appdb"',
    "MAILER_DSN=slack://xoxb-FAKE0123456789abc@default",
    'JWT_KEY="-----BEGIN RSA PRIVATE KEY-----',
    "MIIEFAKEpemBodyLineOne0123456789abcdef",
    '-----END RSA PRIVATE KEY-----"',
    "REPLICA_DB_PASSWORD=postgres",
    "",
))
VALUES = (
    "FAKEappSecret0123", "FAKEpre", "FAKEsuf", "FAKEbase64PayloadAAAA", "%23FAKEp%40ss", "#FAKEp@ss",
    "xoxb-FAKE0123456789abc", "MIIEFAKEpemBodyLineOne", "FAKEliteral0042", "sk_live_FAKE",
)


def _vuln(n, sink_file, line, snippet, *, symbol="AuthController::login", description="desc",
          data_path=None, sink_kind="hardcoded_secret", family="crypto"):
    return (
        f"# Vulnerability {n}: [{sink_kind}]: `{sink_file}:{line}`\n\n"
        "* **Severity**: High\n* **Confidence**: 9/10\n"
        f"* **Category**: {sink_kind}\n* **sink_kind**: {sink_kind}\n"
        f"* **root_cause_family**: {family}\n* **enclosing_symbol**: {symbol}\n"
        f"* **sink_snippet**: {snippet}\n"
        f"* **Description**: {description}\n"
        f"* **Data path**: {data_path or f'X -> {sink_file}:{line}'}\n"
        "* **Exploitation scenario**: read the value\n* **Impact**: impact\n"
        "* **Recommendation**: rotate\n* **Discovered via**: checklist:core/secrets.md\n\n"
    )


def _nv(n, sink_file, line, snippet, claimed):
    return (
        f"# Needs validation {n}: [hardcoded_secret]: `{sink_file}:{line}`\n\n"
        "* **sink_kind**: hardcoded_secret\n* **root_cause_family**: crypto\n"
        "* **enclosing_symbol**: unknown\n"
        f"* **sink_snippet**: {snippet}\n* **claimed_root_cause**: {claimed}\n"
        "* **trace**: a -> b\n* **blockers**: deployment\n\n"
    )


def _hardening(n, sink_file, line, snippet, text):
    return (
        f"# Hardening {n}: [hardcoded_secret]: `{sink_file}:{line}`\n\n"
        "* **sink_kind**: hardcoded_secret\n* **root_cause_family**: crypto\n"
        "* **enclosing_symbol**: unknown\n"
        f"* **sink_snippet**: {snippet}\n* **text**: {text}\n\n"
    )


CLEAN_WAVE = MARKER + "\n".join((
    _vuln(1, "src/Controller/AuthController.php", 42, "$qb->where('u.name = ' . $var_1)",
          sink_kind="dql_concat", family="injection",
          description="`password_parameter: _password` from security.yaml reaches the query",
          data_path="request -> templates/reset_password/request.html.twig:12 -> AuthController::login"),
    _hardening(1, "config/packages/security.yaml", 8, "password_parameter: _password",
               "csrf_token_id: authenticate is fine; the postgres password hasher is auto"),
))


class _Run(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.project = self.tmp / "project"
        self.project.mkdir()
        self.review = self.tmp / "review"
        (self.review / "waves").mkdir(parents=True)

    def wave(self, name, text):
        (self.review / "waves" / name).write_text(text, encoding="utf-8")

    def run_dedupe(self, *, project_root=True):
        argv = ["--input-glob", str(self.review / "waves" / "*.md"),
                "--output", str(self.review / "REPORT.md"), "--no-state"]
        if project_root:
            argv += ["--project-root", str(self.project)]
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(err):
            self.assertEqual(dedupe_findings.main(argv), 0)
        return out.getvalue() + err.getvalue()

    def outputs(self) -> dict[str, str]:
        files = [self.review / "REPORT.md", self.review / "findings.json",
                 *sorted((self.review / "REPORT").glob("*.md"))]
        return {p.name: p.read_text(encoding="utf-8") for p in files}

    def findings(self) -> dict:
        return json.loads((self.review / "findings.json").read_text(encoding="utf-8"))


class LeakTests(_Run):
    def setUp(self):
        super().setUp()
        (self.project / ".env").write_text(DOTENV, encoding="utf-8")
        (self.project / "src").mkdir()
        (self.project / "src" / "Billing.php").write_text(
            "<?php\n$db = ['password' => 'FAKEliteral0042'];\n", encoding="utf-8")
        (self.review / "CONTEXT.md").write_text("\n".join((
            "---", "schema_version: 2", "---", "", "## Secrets", "<!-- section_id: secrets -->",
            "<!-- enrichment_marker: secrets__pending__0000 -->", "", "```yaml",
            "status: pending_enrichment", "enrichment_hint: classify", "data:", "  candidates:",
            "    - file: src/Billing.php", "      line: 2", "      key: password",
            "      regex_match: key_value_pair", "source_files:", "  - .env", "```", "",
        )), encoding="utf-8")
        self.wave("W1_PART1.md", MARKER + "\n".join((
            _vuln(1, ".env", 2, "APP_SECRET=FAKEappSecret0123",
                  description="The committed APP_SECRET FAKEappSecret0123 signs sessions; "
                              'DB_PASSWORD="FAKEpre\\"FAKEsuf" too, and the DSN '
                              "mysql://app:%23FAKEp%40ss@db.internal:3306/appdb (#FAKEp@ss decoded)."),
            _vuln(2, ".env", 4, "APP_KEY=base64:FAKEbase64PayloadAAAA=",
                  description="slack://xoxb-FAKE0123456789abc@default and the key body "
                              "MIIEFAKEpemBodyLineOne0123456789abcdef; also sk_live_FAKE0123456789xyz"),
            _vuln(3, "src/Billing.php", 2, "$db = ['password' => 'FAKEliteral0042'];"),
            _nv(1, ".env", 10, "REPLICA_DB_PASSWORD=postgres",
                "the bare value FAKEappSecret0123 may be the production one"),
            _hardening(1, ".env", 3, 'DB_PASSWORD="FAKEpre\\"FAKEsuf"', "rotate FAKEliteral0042"),
        )))

    def test_no_value_reaches_any_output(self):
        log = self.run_dedupe()
        outputs = self.outputs()
        for name, text in outputs.items():
            for value in VALUES:
                with self.subTest(file=name, value=value):
                    self.assertNotIn(value, text)
        for value in VALUES:
            self.assertNotIn(value, log)
        self.assertIn("mysql://app:<redacted>@db.internal:3306/appdb", outputs["crypto.md"])
        self.assertIn("REPLICA_DB_PASSWORD=<redacted>", outputs["REPORT.md"])
        self.assertRegex(outputs["REPORT.md"], r"- Secret values redacted from worker output: \d+")

    def test_identity_fields_survive(self):
        self.run_dedupe()
        rows = self.findings()["confirmed"]
        self.assertEqual({r["enclosing_symbol"] for r in rows}, {"AuthController::login"})
        self.assertEqual(sorted(r["sink_file"] for r in rows), [".env", ".env", "src/Billing.php"])
        self.assertIn("* **enclosing_symbol**: AuthController::login", self.outputs()["crypto.md"])

    def test_compliant_and_copying_workers_share_a_sink_hash(self):
        self.wave("W2_PART1.md", MARKER + _vuln(1, ".env", 2, "APP_SECRET=<redacted>"))
        self.run_dedupe()
        hashes = {r["slice_id"]: r["sink_hash"] for r in self.findings()["confirmed"]
                  if r["sink_file"] == ".env" and r["sink_line"] == 2}
        self.assertEqual(len(hashes), 2)
        self.assertEqual(len(set(hashes.values())), 1)
        groups = {r["primary_sink_hash"] for r in self.findings()["confirmed"]
                  if r["sink_file"] == ".env" and r["sink_line"] == 2}
        self.assertEqual(len(groups), 1)
        self.assertNotIn("MERGED_DESPITE_HASH_MISMATCH", self.outputs()["REPORT.md"])

    def test_credential_patterns_apply_without_project_values(self):
        shutil.rmtree(self.project)
        self.project.mkdir()
        self.run_dedupe()
        for name, text in self.outputs().items():
            with self.subTest(file=name):
                self.assertNotIn("sk_live_FAKE", text)
                self.assertNotIn("xoxb-FAKE", text)


class OverRedactionTests(_Run):
    def test_report_without_secrets_is_byte_identical(self):
        self.wave("W1_PART1.md", CLEAN_WAVE)
        self.run_dedupe()
        before = self.outputs()
        (self.project / ".env").write_text(
            DOTENV + "SESSION_SECRET=_password\nPASSWORD_SALT=authenticat\n", encoding="utf-8")
        self.run_dedupe()
        self.assertEqual(self.outputs(), before)
        self.assertNotIn("Secret values redacted", before["REPORT.md"])

    def test_identifiers_and_paths_are_intact(self):
        (self.project / ".env").write_text(DOTENV, encoding="utf-8")
        self.wave("W1_PART1.md", CLEAN_WAVE)
        self.run_dedupe()
        outputs = self.outputs()
        joined = "\n".join(outputs.values())
        for text in ("AuthController::login", "templates/reset_password/request.html.twig",
                     "password_parameter: _password", "csrf_token_id: authenticate"):
            self.assertIn(text, joined)
        self.assertNotIn("<redacted>", joined)



class ReviewRoundDedupeTests(_Run):
    def _context(self, *candidates):
        rows = []
        for file, line in candidates:
            rows += [f"    - file: {file}", f"      line: {line}", "      key: secret",
                     "      regex_match: key_value_pair"]
        (self.review / "CONTEXT.md").write_text("\n".join((
            "---", "schema_version: 2", "---", "", "## Secrets", "<!-- section_id: secrets -->", "",
            "```yaml", "status: pending_enrichment", "enrichment_hint: classify", "data:",
            "  candidates:", *rows, "source_files: []", "```", "",
        )), encoding="utf-8")

    def test_two_secrets_in_one_file_stay_two_findings(self):
        lines = ["<?php", "return ["] + [f"    'x{i}' => 1," for i in range(3, 25)] + ["];"]
        lines[9] = "    'secret' => 'FAKEfirstSecret01',"
        lines[19] = "    'secret' => 'FAKEsecondSecret02',"
        (self.project / "config").mkdir()
        (self.project / "config" / "services.php").write_text("\n".join(lines) + "\n", encoding="utf-8")
        self._context(("config/services.php", 10), ("config/services.php", 20))
        self.wave("W1_PART1.md", MARKER + "\n".join((
            _vuln(1, "config/services.php", 10, "'secret' => 'FAKEfirstSecret01',", symbol="unknown"),
            _vuln(2, "config/services.php", 20, "'secret' => 'FAKEsecondSecret02',", symbol="unknown"),
        )))
        self.run_dedupe()
        rows = self.findings()["confirmed"]
        self.assertEqual(sorted((r["sink_line"], r["is_primary"]) for r in rows), [(10, True), (20, True)])
        report = self.outputs()["REPORT.md"]
        self.assertIn("- After dedup: 2", report)
        self.assertIn("config/services.php:10", report)
        self.assertIn("config/services.php:20", report)

    def test_redacted_hash_binds_side_records_only_within_its_file(self):
        (self.project / ".env").write_text("APP_SECRET=FAKEappSecret0123\n", encoding="utf-8")
        self.wave("W1_PART1.md", MARKER + "\n".join((
            _vuln(1, ".env", 1, "APP_SECRET=FAKEappSecret0123", symbol="unknown"),
            _hardening(1, ".env.test", 1, "APP_SECRET=<redacted>", "a test-only value"),
        )))
        self.run_dedupe()
        [note] = self.findings()["hardening"]
        self.assertIsNone(note["matched_to"])

    def test_markdown_and_findings_json_agree_on_locations(self):
        (self.project / ".env").write_text("APP_SECRET=FAKEsymbol9Runner\n", encoding="utf-8")
        self.wave("W1_PART1.md", MARKER + _vuln(
            1, "src/FAKEsymbol9Runner/Job.php", 42, "$this->run($cmd)",
            symbol="FAKEsymbol9Runner::run", sink_kind="command_injection", family="injection",
            description="the APP_SECRET value FAKEsymbol9Runner is printed"))
        self.run_dedupe()
        [row] = self.findings()["confirmed"]
        self.assertEqual(row["sink_file"], "src/FAKEsymbol9Runner/Job.php")
        outputs = self.outputs()
        self.assertIn("`src/FAKEsymbol9Runner/Job.php:42`", outputs["REPORT.md"])
        self.assertIn("`src/FAKEsymbol9Runner/Job.php:42`", outputs["injection.md"])
        self.assertIn("* **enclosing_symbol**: FAKEsymbol9Runner::run", outputs["injection.md"])
        self.assertIn("the APP_SECRET value <redacted> is printed", outputs["injection.md"])


if __name__ == "__main__":
    unittest.main()
