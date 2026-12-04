"""Tests for the dedupe package (formerly dedupe_findings.py)."""

from __future__ import annotations

import hashlib
import re
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dedupe as df  # noqa: E402
import dedupe_findings as dff  # noqa: E402
from dedupe import pipeline  # noqa: E402
from dedupe.parser import _parse_finding_block  # noqa: E402
from dedupe.pipeline import _normalize_symbol  # noqa: E402
from dedupe.renderer import _family_slug, _group_by_family  # noqa: E402

# Path to the CLI entry point (for subprocess tests).
_CLI_SCRIPT = str(Path(__file__).resolve().parent.parent / "dedupe_findings.py")


def _mk_finding_md(
    n: int,
    sink_file: str,
    sink_line: int,
    sink_kind: str,
    root_cause_family: str,
    enclosing_symbol: str,
    sink_snippet: str,
    *,
    severity: str = "High",
    confidence: int = 9,
    category: str = "sql_injection",
    description: str = "Test desc",
    discovered_via: str = "checklist:auth.md",
) -> str:
    snippet_block = "\n".join("    " + ln for ln in sink_snippet.splitlines())
    return (
        f"# Vulnerability {n}: [{category}]: `{sink_file}:{sink_line}`\n"
        f"\n"
        f"* **Severity**: {severity}\n"
        f"* **Confidence**: {confidence}/10\n"
        f"* **Category**: {category}\n"
        f"* **sink_kind**: {sink_kind}\n"
        f"* **root_cause_family**: {root_cause_family}\n"
        f"* **enclosing_symbol**: {enclosing_symbol}\n"
        f"* **sink_snippet**: |\n"
        f"{snippet_block}\n"
        f"* **Description**: {description}\n"
        f"* **Data path**: X -> Y -> {sink_file}:{sink_line}\n"
        f"* **Exploitation scenario**: test payload\n"
        f"* **Impact**: test impact\n"
        f"* **Recommendation**: test fix\n"
        f"* **Discovered via**: {discovered_via}\n"
        f"\n"
    )


def _write_findings(content: str, filename: str) -> Path:
    tmpdir = Path(tempfile.mkdtemp())
    path = tmpdir / filename
    path.write_text(content, encoding="utf-8")
    return path


WAVE_FORMAT_MARKER = "<!-- wave_format: 2 -->\n"


def _mk_needs_validation_md(
    n: int,
    sink_file: str,
    sink_line: int,
    sink_kind: str,
    root_cause_family: str,
    enclosing_symbol: str,
    sink_snippet: str,
    *,
    claimed_root_cause: str = "IP spoofing via X-Forwarded-For",
    trace: str = "request -> RateLimiter::getClientKey -> $request->getClientIp()",
    blockers: str = "actual `trusted_proxies` value in the prod proxy config",
    validation_plan_local: str = "",
    validation_plan_deployment: str = "check reverse proxy config for trusted_proxies",
    condition_keys: str = "deployment_control_not_in_source",
    discovered_via: str = "",
) -> str:
    snippet_block = "\n".join("    " + ln for ln in sink_snippet.splitlines())
    lines = [
        f"# Needs validation {n}: [{sink_kind}]: `{sink_file}:{sink_line}`",
        "",
        f"* **sink_kind**: {sink_kind}",
        f"* **root_cause_family**: {root_cause_family}",
        f"* **enclosing_symbol**: {enclosing_symbol}",
        "* **sink_snippet**: |",
        snippet_block,
        f"* **claimed_root_cause**: {claimed_root_cause}",
        f"* **trace**: {trace}",
        f"* **blockers**: {blockers}",
    ]
    if validation_plan_local:
        lines.append(f"* **validation_plan_local**: {validation_plan_local}")
    if validation_plan_deployment:
        lines.append(f"* **validation_plan_deployment**: {validation_plan_deployment}")
    if condition_keys:
        lines.append(f"* **condition_keys**: {condition_keys}")
    if discovered_via:
        lines.append(f"* **Discovered via**: {discovered_via}")
    lines.append("")
    return "\n".join(lines)


def _mk_hardening_md(
    n: int,
    sink_file: str,
    sink_line: int,
    sink_kind: str,
    root_cause_family: str,
    enclosing_symbol: str,
    sink_snippet: str,
    *,
    text: str = "no rate limiting on this endpoint, but no principal/resource is affected",
    condition_keys: str = "needs_separate_primitive",
    discovered_via: str = "",
) -> str:
    snippet_block = "\n".join("    " + ln for ln in sink_snippet.splitlines())
    discovered_via_line = f"* **Discovered via**: {discovered_via}\n" if discovered_via else ""
    return (
        f"# Hardening {n}: [{sink_kind}]: `{sink_file}:{sink_line}`\n"
        f"\n"
        f"* **sink_kind**: {sink_kind}\n"
        f"* **root_cause_family**: {root_cause_family}\n"
        f"* **enclosing_symbol**: {enclosing_symbol}\n"
        f"* **sink_snippet**: |\n"
        f"{snippet_block}\n"
        f"* **text**: {text}\n"
        f"* **condition_keys**: {condition_keys}\n"
        f"{discovered_via_line}"
        f"\n"
    )


class ParserTests(unittest.TestCase):
    def test_parses_single_finding(self):
        md = _mk_finding_md(
            n=1,
            sink_file="src/Repo.php",
            sink_line=42,
            sink_kind="dql_concat",
            root_cause_family="injection",
            enclosing_symbol="Repo::find",
            sink_snippet="$dql = 'SELECT u FROM u ' . $sort;",
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W2.md")
        findings = df.parse_findings_file(p)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.sink_file, "src/Repo.php")
        self.assertEqual(f.sink_line, 42)
        self.assertEqual(f.sink_kind, "dql_concat")
        self.assertEqual(f.root_cause_family, "injection")
        self.assertEqual(f.enclosing_symbol, "Repo::find")
        self.assertIn("$dql", f.sink_snippet)
        self.assertIn("SELECT", f.sink_snippet)
        self.assertEqual(f.severity, "High")
        self.assertEqual(f.confidence, 9)
        self.assertEqual(f.slice_id, "W2")

    def test_parses_english_keys(self):
        """Regression: FIELD_RE must accept English field keys
        (Category, Description, Data path, Exploitation scenario,
        Impact, Recommendation) -- without this `category` is empty
        and the index shows `--`, the header shows `[]`."""
        md = _mk_finding_md(
            n=1,
            sink_file="src/X.php",
            sink_line=1,
            sink_kind="csrf_missing",
            root_cause_family="authz",
            enclosing_symbol="X::m",
            sink_snippet="$x = 1;",
            category="oauth_state_missing",
            description="OAuth state missing",
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        findings = df.parse_findings_file(p)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.category, "oauth_state_missing")
        self.assertEqual(f.description, "OAuth state missing")
        self.assertEqual(f.data_path, "X -> Y -> src/X.php:1")
        self.assertEqual(f.trigger, "test payload")
        self.assertEqual(f.impact, "test impact")
        self.assertEqual(f.recommendation, "test fix")

    def test_parses_trigger_condition_key(self):
        """Both keys are current and fill the same attribute: Codex workers write
        `Trigger condition`, Claude workers `Exploitation scenario`."""
        md = _mk_finding_md(
            n=1,
            sink_file="src/X.php",
            sink_line=1,
            sink_kind="csrf_missing",
            root_cause_family="authz",
            enclosing_symbol="X::m",
            sink_snippet="$x = 1;",
            category="oauth_state_missing",
            description="OAuth state missing",
        )
        self.assertIn("Exploitation scenario", md)
        current = md.replace("Exploitation scenario", "Trigger condition")
        p = _write_findings(current, "SECURITY_REVIEW_RESULTS_W1.md")
        self.assertEqual(df.parse_findings_file(p)[0].trigger, "test payload")
        legacy = _write_findings(md, "SECURITY_REVIEW_RESULTS_W2.md")
        self.assertEqual(df.parse_findings_file(legacy)[0].trigger, "test payload")

    def test_parses_multiple_findings(self):
        md = _mk_finding_md(
            1, "src/A.php", 10, "dql_concat", "injection", "A::m",
            "line1\nline2\nline3",
        ) + _mk_finding_md(
            2, "src/B.php", 20, "missing_authz", "authz", "B::m",
            "other1\nother2",
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        findings = df.parse_findings_file(p)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].sink_file, "src/A.php")
        self.assertEqual(findings[1].sink_file, "src/B.php")

    def test_php_attribute_in_snippet_not_treated_as_heading(self):
        """Regression: the parser broke sink_snippet on any line starting with `#`,
        including PHP attributes `#[ORM\\Column]` / `#[Route]` / `#[AsCommand]`.
        This produced an empty snippet -> sink_hash='nohash00' -> dedupe lost the
        stable hash for all Doctrine entity property findings (encryption-at-rest).
        Now it only breaks on real markdown headings (`# H1`, `## H2`)."""
        snippet = (
            "#[ORM\\Column(type: 'string', nullable: false)]\n"
            "private string $accessToken;\n"
            "#[ORM\\Column(type: 'string', nullable: true)]\n"
            "private ?string $refreshToken;"
        )
        md = _mk_finding_md(
            1, "src/Entity/IntegrationToken.php", 33,
            "hardcoded_secret", "crypto", "IntegrationToken",
            snippet,
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        findings = df.parse_findings_file(p)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIn("#[ORM\\Column", f.sink_snippet)
        self.assertIn("$accessToken", f.sink_snippet)
        self.assertIn("$refreshToken", f.sink_snippet)
        self.assertNotEqual(f.sink_hash, "nohash00",
                            f"snippet must produce stable hash, got nohash00 with snippet={f.sink_snippet!r}")

    def test_markdown_heading_in_snippet_still_breaks(self):
        """Control: a real markdown heading can only ever appear at column 0
        (a genuine `# Vulnerability N` / `# Needs validation N` / `# Hardening
        N` block header is never indented). A column-0 line inside a snippet's
        YAML block scalar still stops extraction -- via the indent-drop rule
        (`block_indent == 0` / `ind < block_indent`), not via matching `#` --
        otherwise one block would consume its neighbor."""
        from dedupe.parser import _extract_snippet_block
        lines = [
            "* **sink_snippet**: |",
            "    valid line",
            "# Vulnerability 2: next finding header",
            "    after heading",
        ]
        snippet, _ = _extract_snippet_block(lines, 0, "|")
        self.assertIn("valid line", snippet)
        self.assertNotIn("after heading", snippet,
                         "a column-0 line must stop extraction regardless of its text")

    def test_todo_comment_in_snippet_not_truncated(self):
        """Regression: `_extract_snippet_block` used to stop on ANY indented
        line starting with `#`+space (`re.match(r"^#+\\s", stripped)`),
        including a `# TODO` PHP comment inside the snippet -- silently
        truncating sink_snippet, which desyncs sink_hash from the finding's
        real (untruncated) content. A real markdown heading can only appear
        at column 0 (see the control test above), so there is no ambiguity
        lost by not special-casing `#` at the indented level.

        `# TODO` is placed on the MIDDLE line, not the first: a first-line
        break would still leave a (wrong) hash rather than surfacing the
        truncation as a content mismatch."""
        from dedupe.parser import _extract_snippet_block
        lines = [
            "* **sink_snippet**: |",
            "    $dql = 'SELECT u FROM u WHERE id = ' . $id;",
            "    # TODO: parametrize this before the next release",
            "    $result = $conn->query($dql);",
            "* **Description**: test",
        ]
        snippet, _ = _extract_snippet_block(lines, 0, "|")
        self.assertIn("# TODO", snippet)
        self.assertIn(
            "$result = $conn->query($dql);", snippet,
            "line after the '# TODO' comment must survive -- the snippet "
            "must not truncate at the comment",
        )

    def test_todo_comment_does_not_corrupt_sink_hash(self):
        """End-to-end version of the regression above, through the full
        finding parse + hash pipeline (not just the extraction helper)."""
        snippet = (
            "$dql = 'SELECT u FROM u WHERE id = ' . $id;\n"
            "# TODO: parametrize this before the next release\n"
            "$result = $conn->query($dql);"
        )
        md = _mk_finding_md(
            1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find", snippet,
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W2.md")
        findings = df.parse_findings_file(p)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIn("# TODO", f.sink_snippet)
        self.assertIn("$result = $conn->query($dql);", f.sink_snippet)
        expected_hash = hashlib.sha256(f.sink_snippet.encode("utf-8")).hexdigest()[:8]
        self.assertEqual(f.sink_hash, expected_hash)

    def test_parser_unknown_sink_kind(self):
        """Regression: a typo `weakrandom` (instead of `weak_random`) does not
        slip through silently -- the parser emits a UserWarning, the finding
        gets `is_custom_sink=True`, and `dedupe()` flags it as `[CUSTOM_SINK]`
        (either in main via auto-promote, or in manual_review)."""
        import warnings as _warnings
        md = _mk_finding_md(
            n=1,
            sink_file="src/Util/Random.php",
            sink_line=15,
            sink_kind="weakrandom",   # typo of weak_random
            root_cause_family="crypto",
            enclosing_symbol="Random::token",
            sink_snippet="$token = mt_rand();",
            severity="High",
            confidence=9,
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W4.md")
        with _warnings.catch_warnings(record=True) as caught:
            _warnings.simplefilter("always")
            findings = df.parse_findings_file(p)
        # Warning was emitted with the bad identifier in the message.
        warn_msgs = [str(w.message) for w in caught if issubclass(w.category, UserWarning)]
        self.assertTrue(
            any("weakrandom" in m for m in warn_msgs),
            f"expected UserWarning mentioning `weakrandom`, got {warn_msgs!r}",
        )
        # is_custom_sink kicks in for unknown kind even without `other:` prefix.
        self.assertEqual(len(findings), 1)
        self.assertTrue(
            findings[0].is_custom_sink,
            "finding with unknown sink_kind must be flagged as custom_sink",
        )
        # End-to-end: the finding emerges with [CUSTOM_SINK] flag from dedupe
        # (auto-promoted to main because severity High + confidence 9 + known
        # symbol + sink_file present — see _should_promote_custom_sink).
        merged, manual = df.dedupe(findings)
        all_results = merged + manual
        self.assertEqual(len(all_results), 1)
        self.assertIn(df.FLAG_CUSTOM_SINK, all_results[0].flags)

    def test_route_attribute_in_snippet_kept(self):
        """Covers `#[Route('/path')]` -- another typical PHP attribute
        frequently seen in controller findings."""
        snippet = (
            "#[Route('/api/v1/oauth/callback', methods: ['GET'])]\n"
            "public function handleAccessCode(Request $request): Response {"
        )
        md = _mk_finding_md(
            1, "src/Crm/Api/Integration/IntegrationController.php", 29,
            "csrf_missing", "authz", "IntegrationController::handleAccessCode",
            snippet,
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        findings = df.parse_findings_file(p)
        self.assertIn("#[Route(", findings[0].sink_snippet)
        self.assertIn("handleAccessCode", findings[0].sink_snippet)


class WaveFormatMarkerTests(unittest.TestCase):
    """`<!-- wave_format: 2 -->` must be the first non-empty line to be
    recognized. Stage 2 — verdict buckets."""

    def test_no_marker_uses_legacy_rules(self):
        from dedupe.parser import _detect_wave_format
        md = _mk_finding_md(
            1, "src/A.php", 10, "dql_concat", "injection", "A::m", "line1",
        )
        self.assertIsNone(_detect_wave_format(md))

    def test_marker_on_first_line_detected(self):
        from dedupe.parser import _detect_wave_format
        md = WAVE_FORMAT_MARKER + _mk_finding_md(
            1, "src/A.php", 10, "dql_concat", "injection", "A::m", "line1",
        )
        self.assertEqual(_detect_wave_format(md), 2)

    def test_marker_not_first_line_not_recognized(self):
        """The marker must be the FIRST non-empty line, not merely present
        somewhere in the file. A marker placed after the first finding header
        is treated as absent -- legacy rules apply -- and its literal text
        ends up inside that finding's raw_body (residual risk, no protection
        claimed; see the plan's own case table)."""
        from dedupe.parser import _detect_wave_format
        md = _mk_finding_md(
            1, "src/A.php", 10, "dql_concat", "injection", "A::m", "line1",
        ) + WAVE_FORMAT_MARKER
        self.assertIsNone(_detect_wave_format(md))
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        findings = df.parse_findings_file(p)
        self.assertEqual(len(findings), 1)
        self.assertIn("wave_format", findings[0].raw_body,
                       "misplaced marker leaks into raw_body -- documented residual risk")

    def test_future_version_is_noisy_refusal(self):
        from dedupe.parser import WaveFormatError, parse_wave
        md = "<!-- wave_format: 99 -->\n" + _mk_finding_md(
            1, "src/A.php", 10, "dql_concat", "injection", "A::m", "line1",
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        with self.assertRaises(WaveFormatError):
            parse_wave(p)

    def test_blank_lines_before_marker_skipped(self):
        from dedupe.parser import _detect_wave_format
        md = "\n\n" + WAVE_FORMAT_MARKER + _mk_finding_md(
            1, "src/A.php", 10, "dql_concat", "injection", "A::m", "line1",
        )
        self.assertEqual(_detect_wave_format(md), 2)

    def test_marker_never_leaks_into_first_block_raw_body(self):
        from dedupe.parser import parse_wave
        md = WAVE_FORMAT_MARKER + _mk_finding_md(
            1, "src/A.php", 10, "dql_concat", "injection", "A::m", "line1",
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        wave = parse_wave(p)
        self.assertEqual(len(wave.findings), 1)
        self.assertNotIn("wave_format", wave.findings[0].raw_body)


class VerdictSplitterTests(unittest.TestCase):
    """Regression: the legacy splitter (`FINDING_HEADER_RE` alone) lets a
    trailing `needs_validation`/`hardening` block bleed into the preceding
    Vulnerability block's body, and the field loop's last-field-wins
    behavior lets it silently overwrite that finding's `sink_kind` /
    `sink_snippet` -- corrupting its sink_hash and desyncing dedupe.
    `wave_format: 2` fixes this via a single closed-keyword splitter."""

    def test_trailing_nv_block_does_not_steal_finding_fields(self):
        md = (
            WAVE_FORMAT_MARKER
            + _mk_finding_md(
                1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
                "$dql = 'SELECT u FROM u ' . $sort;",
            )
            + _mk_needs_validation_md(
                1, "src/RateLimiter.php", 10, "missing_authz", "authz", "RateLimiter::check",
                "$ip = $request->getClientIp();",
            )
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W2.md")
        from dedupe.parser import parse_wave
        wave = parse_wave(p)
        self.assertEqual(len(wave.findings), 1)
        self.assertEqual(len(wave.needs_validation), 1)
        finding = wave.findings[0]
        self.assertEqual(finding.sink_kind, "dql_concat",
                          "the NV block's sink_kind must not overwrite the finding's")
        self.assertIn("SELECT u FROM u", finding.sink_snippet)
        self.assertEqual(
            finding.sink_hash,
            hashlib.sha256(finding.sink_snippet.encode("utf-8")).hexdigest()[:8],
        )
        nv = wave.needs_validation[0]
        self.assertEqual(nv.sink_kind, "missing_authz")
        self.assertIn("getClientIp", nv.sink_snippet)

    def test_hardening_block_after_finding_also_isolated(self):
        md = (
            WAVE_FORMAT_MARKER
            + _mk_finding_md(
                1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
                "$dql = 'SELECT u FROM u ' . $sort;",
            )
            + _mk_hardening_md(
                1, "src/Admin.php", 5, "csrf_missing", "authz", "Admin::update",
                "$this->save($request->all());",
            )
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        from dedupe.parser import parse_wave
        wave = parse_wave(p)
        self.assertEqual(len(wave.findings), 1)
        self.assertEqual(len(wave.hardening), 1)
        self.assertEqual(wave.findings[0].sink_kind, "dql_concat")
        self.assertEqual(wave.hardening[0].sink_kind, "csrf_missing")


class LegacyNvContaminationTests(unittest.TestCase):
    """Explicit documented expectation (not a bug this package fixes): a
    `# Needs validation N` block in a wave file WITHOUT the wave_format
    marker is invisible to the legacy splitter (`FINDING_HEADER_RE` only
    matches `# Vulnerability`). Its body -- including sink_kind/sink_snippet
    fields, but never Severity/Confidence, since needs_validation never had
    those -- is swallowed into the preceding Vulnerability block via
    last-field-wins, and the resulting Finding silently keeps the class
    defaults `severity="Medium"`, `confidence=8`, with sink_kind/sink_snippet
    taken from the NV block, not the real finding. Backward compatibility
    means preserving this contamination, not fixing it -- only wave_format=2
    files get the closed splitter."""

    def test_unmarked_nv_block_contaminates_preceding_finding_as_medium_8(self):
        # No marker. A single `# Vulnerability` header (legacy splitter's only
        # boundary), followed by NV-shaped field content with no Severity/
        # Confidence field anywhere in the swallowed body -- neither block
        # ever sets severity/confidence, so `Finding`'s class defaults win.
        md = (
            "# Vulnerability 1: [missing_authz]: `src/RateLimiter.php:10`\n"
            "\n"
            "* **sink_kind**: missing_authz\n"
            "* **root_cause_family**: authz\n"
            "* **enclosing_symbol**: RateLimiter::check\n"
            "* **sink_snippet**: |\n"
            "    $ip = $request->getClientIp();\n"
            "\n"
            "# Needs validation 1: [missing_authz]: `src/RateLimiter.php:10`\n"
            "\n"
            "* **claimed_root_cause**: trusted-proxy spoofing\n"
            "* **trace**: Controller -> RateLimiter::check -> getClientIp\n"
            "* **blockers**: real trusted_proxies value in prod\n"
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W2.md")
        findings = df.parse_findings_file(p)
        self.assertEqual(len(findings), 1,
                          "no marker -> legacy splitter sees only one # Vulnerability header; "
                          "'# Needs validation 1' is not a recognized boundary")
        f = findings[0]
        self.assertEqual(f.sink_kind, "missing_authz")
        self.assertIn("getClientIp", f.sink_snippet)
        # Neither block ever emits Severity/Confidence -> class defaults.
        self.assertEqual(f.severity, "Medium")
        self.assertEqual(f.confidence, 8)
        # The NV header text and its own fields end up inert inside raw_body
        # (harmless: `claimed_root_cause`/`trace`/`blockers` match no Finding
        # field key) -- but still visible, which is exactly the "silent"
        # contamination the marker exists to prevent.
        self.assertIn("Needs validation", f.raw_body)
        self.assertIn("trusted-proxy spoofing", f.raw_body)


class NeedsValidationParsingTests(unittest.TestCase):
    """Parsing `# Needs validation N` blocks into `NeedsValidation` objects."""

    def _parse_single_nv(self, md: str):
        from dedupe.parser import parse_wave
        p = _write_findings(WAVE_FORMAT_MARKER + md, "SECURITY_REVIEW_RESULTS_W3.md")
        wave = parse_wave(p)
        self.assertEqual(len(wave.needs_validation), 1)
        return wave.needs_validation[0]

    def test_full_field_set_parsed(self):
        md = _mk_needs_validation_md(
            1, "src/RateLimiter.php", 10, "missing_authz", "authz",
            "RateLimiter::check", "$ip = $request->getClientIp();",
            claimed_root_cause="trusted-proxy spoofing",
            trace="Controller::index -> RateLimiter::check -> getClientIp",
            blockers="real `trusted_proxies` value in prod",
            validation_plan_deployment="inspect proxy config",
            condition_keys="deployment_control_not_in_source, admin_only",
        )
        nv = self._parse_single_nv(md)
        self.assertEqual(nv.sink_file, "src/RateLimiter.php")
        self.assertEqual(nv.sink_line, 10)
        self.assertEqual(nv.sink_kind, "missing_authz")
        self.assertEqual(nv.root_cause_family, "authz")
        self.assertEqual(nv.enclosing_symbol, "RateLimiter::check")
        self.assertIn("getClientIp", nv.sink_snippet)
        self.assertEqual(nv.claimed_root_cause, "trusted-proxy spoofing")
        self.assertIn("RateLimiter::check", nv.trace)
        self.assertEqual(nv.blockers, ["real `trusted_proxies` value in prod"])
        self.assertIsNone(nv.validation_plan_local)
        self.assertEqual(nv.validation_plan_deployment, "inspect proxy config")
        self.assertEqual(
            nv.condition_keys,
            ["deployment_control_not_in_source", "admin_only"],
        )
        self.assertEqual(nv.flags, [])
        self.assertEqual(
            nv.sink_hash,
            hashlib.sha256(nv.sink_snippet.encode("utf-8")).hexdigest()[:8],
        )

    def test_has_no_severity_or_confidence_attribute(self):
        """NeedsValidation must not carry severity/confidence -- structural
        check, not just 'field is absent from output'."""
        from dedupe.models import NeedsValidation
        field_names = {f.name for f in __import__("dataclasses").fields(NeedsValidation)}
        self.assertNotIn("severity", field_names)
        self.assertNotIn("confidence", field_names)

    def test_worker_supplied_severity_dropped_and_flagged(self):
        md = _mk_needs_validation_md(
            1, "src/RateLimiter.php", 10, "missing_authz", "authz",
            "RateLimiter::check", "$ip = $request->getClientIp();",
        )
        # Splice in a Severity field the worker should not have emitted.
        md = md.replace(
            "* **claimed_root_cause**:",
            "* **Severity**: High\n* **claimed_root_cause**:",
        )
        nv = self._parse_single_nv(md)
        self.assertIn(df.models.FLAG_VERDICT_HAS_SEVERITY, nv.flags)
        self.assertFalse(hasattr(nv, "severity"))

    def test_missing_blockers_flagged_incomplete(self):
        md = _mk_needs_validation_md(
            1, "src/RateLimiter.php", 10, "missing_authz", "authz",
            "RateLimiter::check", "$ip = $request->getClientIp();",
            blockers="",
        )
        nv = self._parse_single_nv(md)
        self.assertEqual(nv.blockers, [])
        self.assertIn(df.models.FLAG_NV_INCOMPLETE, nv.flags)

    def test_missing_both_validation_plans_flagged_incomplete(self):
        md = _mk_needs_validation_md(
            1, "src/RateLimiter.php", 10, "missing_authz", "authz",
            "RateLimiter::check", "$ip = $request->getClientIp();",
            validation_plan_local="", validation_plan_deployment="",
        )
        nv = self._parse_single_nv(md)
        self.assertIsNone(nv.validation_plan_local)
        self.assertIsNone(nv.validation_plan_deployment)
        self.assertIn(df.models.FLAG_NV_INCOMPLETE, nv.flags)

    def test_multiline_blockers_parsed_as_list(self):
        md = (
            "# Needs validation 1: [missing_authz]: `src/RateLimiter.php:10`\n"
            "\n"
            "* **sink_kind**: missing_authz\n"
            "* **root_cause_family**: authz\n"
            "* **enclosing_symbol**: RateLimiter::check\n"
            "* **sink_snippet**: |\n"
            "    $ip = $request->getClientIp();\n"
            "* **claimed_root_cause**: trusted-proxy spoofing\n"
            "* **trace**: Controller -> RateLimiter\n"
            "* **blockers**: |\n"
            "    - real trusted_proxies value in prod, not the dev default\n"
            "    - confirmation the reverse proxy rewrites X-Forwarded-For\n"
            "* **validation_plan_deployment**: inspect proxy config\n"
        )
        nv = self._parse_single_nv(md)
        self.assertEqual(len(nv.blockers), 2)
        self.assertIn("not the dev default", nv.blockers[0])
        self.assertIn("X-Forwarded-For", nv.blockers[1])

    def test_discovered_via_parsed_and_normalized(self):
        md = _mk_needs_validation_md(
            1, "src/RateLimiter.php", 10, "missing_authz", "authz",
            "RateLimiter::check", "$ip = $request->getClientIp();",
            discovered_via="checklist:/opt/example-install/checklists/core/auth.md",
        )
        self.assertEqual(self._parse_single_nv(md).discovered_via, "checklist:checklists/core/auth.md")

    def test_missing_discovered_via_is_empty(self):
        md = _mk_needs_validation_md(
            1, "src/RateLimiter.php", 10, "missing_authz", "authz",
            "RateLimiter::check", "$ip = $request->getClientIp();",
        )
        self.assertEqual(self._parse_single_nv(md).discovered_via, "")


class HardeningParsingTests(unittest.TestCase):
    """Parsing `# Hardening N` blocks into `HardeningNote` objects."""

    def _parse_single_hardening(self, md: str):
        from dedupe.parser import parse_wave
        p = _write_findings(WAVE_FORMAT_MARKER + md, "SECURITY_REVIEW_RESULTS_W1.md")
        wave = parse_wave(p)
        self.assertEqual(len(wave.hardening), 1)
        return wave.hardening[0]

    def test_full_field_set_parsed(self):
        md = _mk_hardening_md(
            1, "src/Admin.php", 5, "csrf_missing", "authz", "Admin::update",
            "$this->save($request->all());",
            text="config write reachable only with a separate injection primitive, single-tenant",
            condition_keys="needs_separate_primitive",
        )
        hn = self._parse_single_hardening(md)
        self.assertEqual(hn.sink_file, "src/Admin.php")
        self.assertEqual(hn.sink_line, 5)
        self.assertEqual(hn.sink_kind, "csrf_missing")
        self.assertEqual(hn.root_cause_family, "authz")
        self.assertEqual(hn.enclosing_symbol, "Admin::update")
        self.assertIn("save($request", hn.sink_snippet)
        self.assertIn("single-tenant", hn.text)
        self.assertEqual(hn.condition_keys, ["needs_separate_primitive"])
        self.assertEqual(hn.flags, [])
        self.assertEqual(
            hn.sink_hash,
            hashlib.sha256(hn.sink_snippet.encode("utf-8")).hexdigest()[:8],
        )

    def test_discovered_via_parsed_and_normalized(self):
        md = _mk_hardening_md(
            1, "src/Admin.php", 5, "csrf_missing", "authz", "Admin::update",
            "$this->save($request->all());",
            discovered_via="checklist:stacks/symfony/auth.md",
        )
        self.assertEqual(
            self._parse_single_hardening(md).discovered_via,
            "checklist:checklists/stacks/symfony/auth.md",
        )

    def test_has_no_severity_or_confidence_attribute(self):
        from dedupe.models import HardeningNote
        field_names = {f.name for f in __import__("dataclasses").fields(HardeningNote)}
        self.assertNotIn("severity", field_names)
        self.assertNotIn("confidence", field_names)

    def test_worker_supplied_confidence_dropped_and_flagged(self):
        md = _mk_hardening_md(
            1, "src/Admin.php", 5, "csrf_missing", "authz", "Admin::update",
            "$this->save($request->all());",
        )
        md = md.replace(
            "* **text**:",
            "* **Confidence**: 8/10\n* **text**:",
        )
        hn = self._parse_single_hardening(md)
        self.assertIn(df.models.FLAG_VERDICT_HAS_SEVERITY, hn.flags)

    def _flags_for(self, condition_keys: str) -> list[str]:
        md = _mk_hardening_md(
            1, "src/Admin.php", 5, "csrf_missing", "authz", "Admin::update",
            "$this->save($request->all());",
            condition_keys=condition_keys,
        )
        return self._parse_single_hardening(md).flags

    def test_each_precondition_key_flags_the_note(self):
        for key in sorted(df.HARDENING_PRECONDITION_KEYS):
            with self.subTest(key=key):
                self.assertEqual(self._flags_for(key), [df.FLAG_HARDENING_WITH_PRECONDITION])

    def test_any_other_key_flags_the_note(self):
        self.assertEqual(
            self._flags_for("other:any_key_holder"), [df.FLAG_HARDENING_WITH_PRECONDITION]
        )

    def test_keys_compatible_with_hardening_do_not_flag(self):
        for keys in (
            "needs_separate_primitive",
            "requires_victim_interaction, requires_attacker_owned_account",
        ):
            with self.subTest(keys=keys):
                self.assertEqual(self._flags_for(keys), [])

    def test_no_condition_keys_does_not_flag(self):
        md = _mk_hardening_md(
            1, "src/Admin.php", 5, "csrf_missing", "authz", "Admin::update",
            "$this->save($request->all());",
        ).replace("* **condition_keys**: needs_separate_primitive\n", "")
        hn = self._parse_single_hardening(md)
        self.assertEqual(hn.condition_keys, [])
        self.assertEqual(hn.flags, [])

    def test_mixed_keys_flag_once_alongside_other_flags(self):
        md = _mk_hardening_md(
            1, "src/Admin.php", 5, "csrf_missing", "authz", "Admin::update",
            "$this->save($request->all());",
            condition_keys="needs_separate_primitive, admin_only, other:shared_key",
        ).replace("* **text**:", "* **Severity**: Low\n* **text**:")
        hn = self._parse_single_hardening(md)
        self.assertEqual(
            sorted(hn.flags),
            sorted([df.FLAG_VERDICT_HAS_SEVERITY, df.FLAG_HARDENING_WITH_PRECONDITION]),
        )
        self.assertEqual(
            df.models.hardening_precondition_keys(hn.condition_keys),
            ["admin_only", "other:shared_key"],
        )


class ParseWaveMutabilityTests(unittest.TestCase):
    """E6 probe contract: NeedsValidation/HardeningNote are mutable (not
    frozen) and mutate cleanly like Finding, with no list-field __hash__ trap."""

    def test_needs_validation_and_hardening_are_not_frozen(self):
        from dedupe.models import HardeningNote, NeedsValidation
        self.assertFalse(NeedsValidation.__dataclass_params__.frozen)
        self.assertFalse(HardeningNote.__dataclass_params__.frozen)

    def test_needs_validation_mutation_in_place_works(self):
        from dedupe.models import NeedsValidation
        nv = NeedsValidation(sink_kind="other:custom_thing", root_cause_family="other:custom_thing")
        nv.sink_kind = "missing_authz"  # mirrors pipeline._normalize_known_other_kinds
        nv.root_cause_family = "authz"
        self.assertEqual(nv.sink_kind, "missing_authz")

    def test_condition_keys_list_field_does_not_break_construction(self):
        from dedupe.models import HardeningNote, NeedsValidation
        nv = NeedsValidation(condition_keys=["admin_only", "needs_separate_primitive"])
        hn = HardeningNote(condition_keys=["admin_only"])
        self.assertEqual(len(nv.condition_keys), 2)
        self.assertEqual(len(hn.condition_keys), 1)


class ParseWaveApiTests(unittest.TestCase):
    """`parse_wave` / `parse_findings_file` contract (parse_findings_file's
    signature must stay `(path) -> list[Finding]` -- callers outside this
    package depend on it: bin/dedupe_findings.py)."""

    def test_parse_findings_file_signature_unchanged_returns_only_findings(self):
        """`parse_findings_file` on a wave_format=2 file returns ONLY the
        confirmed findings -- NV/Hardening are invisible through this API,
        by design (it's the pre-Stage-2 contract, preserved verbatim)."""
        md = (
            WAVE_FORMAT_MARKER
            + _mk_finding_md(
                1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find", "line1",
            )
            + _mk_needs_validation_md(
                1, "src/RL.php", 10, "missing_authz", "authz", "RL::check", "line2",
            )
            + _mk_hardening_md(
                1, "src/Admin.php", 5, "csrf_missing", "authz", "Admin::update", "line3",
            )
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        findings = df.parse_findings_file(p)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].sink_kind, "dql_concat")

    def test_parse_wave_returns_all_three_buckets(self):
        from dedupe.parser import parse_wave
        md = (
            WAVE_FORMAT_MARKER
            + _mk_finding_md(
                1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find", "line1",
            )
            + _mk_needs_validation_md(
                1, "src/RL.php", 10, "missing_authz", "authz", "RL::check", "line2",
            )
            + _mk_hardening_md(
                1, "src/Admin.php", 5, "csrf_missing", "authz", "Admin::update", "line3",
            )
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        wave = parse_wave(p)
        self.assertEqual(len(wave.findings), 1)
        self.assertEqual(len(wave.needs_validation), 1)
        self.assertEqual(len(wave.hardening), 1)

    def test_parse_wave_no_marker_returns_empty_buckets_for_nv_hardening(self):
        from dedupe.parser import parse_wave
        md = _mk_finding_md(
            1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find", "line1",
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        wave = parse_wave(p)
        self.assertEqual(len(wave.findings), 1)
        self.assertEqual(wave.needs_validation, [])
        self.assertEqual(wave.hardening, [])


class SliceIdDerivationTests(unittest.TestCase):
    """Verify _derive_slice_id resolution order (v3 layout / legacy / fallback)."""

    def test_v3_layout_uses_path_stem(self):
        from dedupe.parser import _derive_slice_id

        self.assertEqual(_derive_slice_id(Path("/tmp/security-review-claude/waves/W1.md")), "W1")
        self.assertEqual(_derive_slice_id(Path("/x/security-review-foo/waves/W2_PART1.md")), "W2_PART1")
        self.assertEqual(_derive_slice_id(Path("waves/W∞.md")), "W∞")

    def test_legacy_layout_uses_captured_group(self):
        from dedupe.parser import _derive_slice_id

        self.assertEqual(_derive_slice_id(Path("/tmp/SECURITY_REVIEW_RESULTS_W2.md")), "W2")
        self.assertEqual(_derive_slice_id(Path("SECURITY_REVIEW_RESULTS_W3_PART1.md")), "W3_PART1")

    def test_fallback_to_path_stem(self):
        from dedupe.parser import _derive_slice_id

        self.assertEqual(_derive_slice_id(Path("/tmp/some_other_file.md")), "some_other_file")

    def test_v3_layout_takes_precedence_over_legacy_regex(self):
        """File in waves/ named like legacy → v3 rule wins (path.stem keeps the prefix)."""
        from dedupe.parser import _derive_slice_id

        path = Path("/x/security-review-claude/waves/SECURITY_REVIEW_RESULTS_W1.md")
        self.assertEqual(_derive_slice_id(path), "SECURITY_REVIEW_RESULTS_W1")

    def test_parse_findings_file_v3_layout(self):
        """parse_findings_file should set slice_id correctly for v3 layout."""
        md = _mk_finding_md(
            n=1, sink_file="src/X.php", sink_line=10,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="X::m", sink_snippet="raw",
        )
        tmpdir = Path(tempfile.mkdtemp())
        waves_dir = tmpdir / "waves"
        waves_dir.mkdir()
        path = waves_dir / "W1_PART1.md"
        path.write_text(md, encoding="utf-8")
        findings = df.parse_findings_file(path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].slice_id, "W1_PART1")


class SinkHashTests(unittest.TestCase):
    def test_hash_deterministic(self):
        f1 = df.Finding(title_line="x", sink_snippet="hello world")
        f2 = df.Finding(title_line="y", sink_snippet="hello world")
        self.assertEqual(f1.sink_hash, f2.sink_hash)

    def test_hash_differs_on_content(self):
        f1 = df.Finding(title_line="x", sink_snippet="hello world")
        f2 = df.Finding(title_line="y", sink_snippet="hello worldz")
        self.assertNotEqual(f1.sink_hash, f2.sink_hash)

    def test_hash_value_matches_sha256(self):
        f = df.Finding(title_line="x", sink_snippet="abc")
        expected = hashlib.sha256(b"abc").hexdigest()[:8]
        self.assertEqual(f.sink_hash, expected)


class DedupeTests(unittest.TestCase):
    def test_single_finding_not_merged(self):
        f = df.Finding(
            title_line="h",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet="x",
        )
        merged, manual = df.dedupe([f])
        self.assertEqual(len(merged), 1)
        self.assertEqual(len(merged[0].merged_from), 0)
        self.assertEqual(manual, [])

    def test_two_identical_merge(self):
        snippet = "$q = $em->createQuery($s);"
        f1 = df.Finding(
            title_line="h1",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet=snippet, slice_id="W1", severity="High", confidence=8,
        )
        f2 = df.Finding(
            title_line="h2",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet=snippet, slice_id="W2", severity="Critical", confidence=10,
        )
        merged, manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged), 1)
        self.assertEqual(len(merged[0].merged_from), 1)
        self.assertEqual(merged[0].severity, "Critical")
        self.assertEqual(merged[0].confidence, 10)
        self.assertCountEqual(merged[0].slice_ids, ["W1", "W2"])

    def test_different_sink_hash_fallback_merge(self):
        """After v6.1 adaptive dedupe: different hash with identical
        (file, kind, family, symbol) -> merge with flag, not split."""
        f1 = df.Finding(
            title_line="h1",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet="line A",
        )
        f2 = df.Finding(
            title_line="h2",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet="line B",
        )
        merged, manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged), 1)
        self.assertIn(df.FLAG_MERGED_DESPITE_HASH_MISMATCH, merged[0].flags)

    def test_hash_mismatch_merges_pick_higher_confidence(self):
        """Pinned regression for [MERGED_DESPITE_HASH_MISMATCH]: with identical
        (file, kind, family, symbol) but different snippets (-> different
        sink_hash) and different confidence -- the Pass 2 fallback heuristic
        merges both records and picks the primary with the higher confidence.
        (`_pick_primary` ranks by (severity, confidence, len(raw_body));
        confidence breaks the tie here before raw_body length is even
        consulted.) On a production run this heuristic fired 4 times; the test
        guards it against unintentional changes during refactoring."""
        f_low = df.Finding(
            title_line="h_low",
            sink_file="src/Repo.php", sink_line=42,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="Repo::find",
            sink_snippet="$q = $em->createQuery($a);",
            severity="High", confidence=8,
            raw_body="short body",
            slice_id="W_low",
        )
        f_high = df.Finding(
            title_line="h_high",
            sink_file="src/Repo.php", sink_line=42,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="Repo::find",
            sink_snippet="$q = $em->createQuery($b);",  # different → different hash
            severity="High", confidence=10,
            raw_body="much longer body with more details about the sink",
            slice_id="W_high",
        )
        # Sanity: confirm hashes really differ so the test exercises Pass 2.
        self.assertNotEqual(f_low.sink_hash, f_high.sink_hash)

        merged, manual = df.dedupe([f_low, f_high])
        self.assertEqual(len(merged), 1)
        self.assertEqual(manual, [])
        mf = merged[0]
        self.assertIn(df.FLAG_MERGED_DESPITE_HASH_MISMATCH, mf.flags)
        # Primary must be the finding with the higher confidence (severity tied -> confidence wins).
        self.assertEqual(mf.primary.title_line, "h_high")
        self.assertEqual(mf.primary.confidence, 10)
        self.assertCountEqual(mf.slice_ids, ["W_low", "W_high"])

    def test_hash_mismatch_does_not_cross_sink_kind(self):
        """Negative control for [MERGED_DESPITE_HASH_MISMATCH]: the Pass 2
        fallback heuristic drops only sink_hash, NOT sink_kind. Two findings
        with identical (file, family, symbol) and different sink_kind stay as
        separate merged records (guard against over-merge when refactoring
        Pass 2).

        Different sink_line is used so that Pass 3 cross-sink merge does not
        collapse them either (it groups by (file, line, symbol)) -- otherwise
        the test would verify Pass 3, not Pass 2."""
        f_dql = df.Finding(
            title_line="h_dql",
            sink_file="src/Repo.php", sink_line=42,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="Repo::find",
            sink_snippet="$q = $em->createQuery($a);",
            severity="High", confidence=9,
        )
        f_sql = df.Finding(
            title_line="h_sql",
            sink_file="src/Repo.php", sink_line=99,
            sink_kind="sql_concat", root_cause_family="injection",
            enclosing_symbol="Repo::find",
            sink_snippet="$conn->exec(\"SELECT \" . $b);",
            severity="High", confidence=9,
        )
        merged, manual = df.dedupe([f_dql, f_sql])
        self.assertEqual(
            len(merged), 2,
            "Pass 2 hash-mismatch heuristic must not collapse different sink_kind",
        )
        for mf in merged:
            self.assertNotIn(df.FLAG_MERGED_DESPITE_HASH_MISMATCH, mf.flags)
            self.assertNotIn(df.FLAG_CROSS_SINK_MERGE, mf.flags)

    def test_different_family_not_merged_but_cross_referenced(self):
        snippet = "code"
        f_auth = df.Finding(
            title_line="h1", category="missing_authz",
            sink_file="a.php", sink_kind="missing_authz",
            root_cause_family="authz", enclosing_symbol="A::m",
            sink_snippet=snippet,
        )
        f_inj = df.Finding(
            title_line="h2", category="dql",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet=snippet,
        )
        merged, manual = df.dedupe([f_auth, f_inj])
        self.assertEqual(len(merged), 2)
        labels0 = merged[0].related
        labels1 = merged[1].related
        self.assertTrue(labels0, "expected cross-reference on first finding")
        self.assertTrue(labels1, "expected cross-reference on second finding")

    def test_unknown_symbol_still_merged_between_each_other(self):
        """Two findings with enclosing_symbol=unknown, same file+sink_kind+family+hash
        should NOT go to Manual review — they merge via fallback-1 strategy."""
        snippet = "code"
        f1 = df.Finding(
            title_line="h1",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="unknown",
            sink_snippet=snippet, slice_id="W1",
        )
        f2 = df.Finding(
            title_line="h2",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="unknown",
            sink_snippet=snippet, slice_id="W2",
        )
        merged, manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged), 1)
        self.assertEqual(manual, [])
        self.assertIn(df.FLAG_MERGED_WITHOUT_SYMBOL, merged[0].flags)

    def test_custom_sink_merges_by_file_line_in_manual(self):
        """Custom sinks go to Manual but MERGE if same file+line_bucket+category."""
        f1 = df.Finding(
            title_line="h1",
            sink_file=".env", sink_line=3, category="hardcoded_secret",
            sink_kind="other:dotenv_secret",
            root_cause_family="disclosure", enclosing_symbol="A::m",
            sink_snippet="APP_SECRET=leak",
        )
        f2 = df.Finding(
            title_line="h2",
            sink_file=".env", sink_line=4, category="hardcoded_secret",
            sink_kind="other:dotenv_secret",
            root_cause_family="disclosure", enclosing_symbol="A::m",
            sink_snippet="APP_SECRET=leak",
        )
        merged, manual = df.dedupe([f1, f2])
        self.assertEqual(merged, [])
        self.assertEqual(len(manual), 1, "two findings in same line_bucket should merge")
        self.assertIn(df.FLAG_CUSTOM_SINK, manual[0].flags)
        self.assertIn(df.FLAG_MERGED_BY_FILE_LINE, manual[0].flags)

    def test_conflicting_severity_flag(self):
        snippet = "code"
        f_medium = df.Finding(
            title_line="h1",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet=snippet, severity="Medium", confidence=9,
        )
        f_critical = df.Finding(
            title_line="h2",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet=snippet, severity="Critical", confidence=9,
        )
        merged, manual = df.dedupe([f_medium, f_critical])
        self.assertEqual(len(merged), 1)
        self.assertIn(df.FLAG_CONFLICTING_SEVERITY, merged[0].flags)

    def test_confidence_disagreement_flag(self):
        snippet = "code"
        f_low = df.Finding(
            title_line="h1",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet=snippet, severity="High", confidence=8,
        )
        f_high = df.Finding(
            title_line="h2",
            sink_file="a.php", sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="A::m",
            sink_snippet=snippet, severity="High", confidence=10,
        )
        merged, manual = df.dedupe([f_low, f_high])
        self.assertIn(df.FLAG_CONFIDENCE_DISAGREEMENT, merged[0].flags)

    def test_every_known_other_kind_canonicalizes_kind_and_family(self):
        for custom, (kind, family) in pipeline.KNOWN_OTHER_KINDS.items():
            with self.subTest(custom=custom):
                self.assertTrue(custom.startswith("other:"))
                self.assertEqual(df.SINK_KIND_TO_FAMILY.get(kind), family)
                f = df.Finding(
                    title_line="h", sink_file="src/X.php", sink_line=1,
                    sink_kind=custom, root_cause_family="",
                    enclosing_symbol="X::run", sink_snippet="run();",
                    severity="Medium", confidence=8,
                )
                merged, manual = df.dedupe([f])
                self.assertEqual(manual, [])
                self.assertEqual(
                    (merged[0].primary.sink_kind, merged[0].primary.root_cause_family),
                    (kind, family),
                )

    def test_old_wave_other_rate_limit_key_joins_auto_dedupe(self):
        """A pre-5.3 wave spelling merges with a canonical `rate_limit_missing`
        finding on the same sink instead of going to manual review."""
        snippet = "$limiter = $this->factory->create($request->getClientIp());"
        md = _mk_finding_md(
            1, "src/Security/LoginThrottle.php", 21, "other:rate_limit_key",
            "other:rate_limit_key", "LoginThrottle::consume", snippet, severity="Medium",
        ) + _mk_finding_md(
            2, "src/Security/LoginThrottle.php", 21, "rate_limit_missing",
            "authz", "LoginThrottle::consume", snippet, severity="High",
        )
        findings = df.parse_findings_file(_write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md"))
        merged, manual = df.dedupe(findings)
        self.assertEqual(manual, [])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].primary.sink_kind, "rate_limit_missing")
        self.assertEqual(merged[0].primary.root_cause_family, "authz")

    def test_known_other_kind_normalised_to_canonical(self):
        """`other:tokens_visible_in_ui` is a known custom kind that recurs
        across projects (admin UI exposes OAuth tokens as plain TextField).
        Pre-pass normalisation rewrites it to `sensitive_field_unmasked` /
        `disclosure` so the finding loses CUSTOM_SINK and lands in the main
        list (no manual review needed even at Medium severity)."""
        f = df.Finding(
            title_line="h",
            sink_file="src/Admin/IntegrationTokenCrudController.php",
            sink_line=43,
            sink_kind="other:tokens_visible_in_ui",
            root_cause_family="other:disclosure",
            enclosing_symbol="IntegrationTokenCrudController::configureFields",
            sink_snippet="TextField::new('accessToken', 'Access Token'),",
            severity="Medium", confidence=9,
        )
        merged, manual = df.dedupe([f])
        self.assertEqual(len(merged), 1, "should NOT go to manual review")
        self.assertEqual(manual, [])
        self.assertEqual(merged[0].primary.sink_kind, "sensitive_field_unmasked")
        self.assertEqual(merged[0].primary.root_cause_family, "disclosure")
        self.assertNotIn(df.FLAG_CUSTOM_SINK, merged[0].flags,
                         "normalised kind must not retain CUSTOM_SINK flag")

    def test_known_other_kind_overrides_worker_family_with_enum_family(self):
        """A worker's explicit standard family that disagrees with the enum
        is replaced: `rate_limit_missing` belongs to `authz`."""
        f = df.Finding(
            title_line="h",
            sink_file="src/Security/LoginThrottle.php", sink_line=21,
            sink_kind="other:rate_limit_key",
            root_cause_family="business_logic",
            enclosing_symbol="LoginThrottle::consume",
            sink_snippet="$limiter->consume();",
            severity="Medium", confidence=8,
        )
        merged, manual = df.dedupe([f])
        self.assertEqual(manual, [])
        self.assertEqual(
            (merged[0].primary.sink_kind, merged[0].primary.root_cause_family),
            ("rate_limit_missing", "authz"),
        )

    def test_known_other_kind_keeps_matching_explicit_family(self):
        """A worker family that already equals the enum family stays as is."""
        f = df.Finding(
            title_line="h",
            sink_file="src/Admin/X.php", sink_line=10,
            sink_kind="other:tokens_visible_in_ui",
            root_cause_family="disclosure",  # already standard
            enclosing_symbol="X::configureFields",
            sink_snippet="TextField::new('secretKey'),",
            severity="High", confidence=9,
        )
        merged, _ = df.dedupe([f])
        self.assertEqual(merged[0].primary.sink_kind, "sensitive_field_unmasked")
        self.assertEqual(merged[0].primary.root_cause_family, "disclosure")

    def test_unknown_other_kind_still_goes_to_manual_review(self):
        """Control: an `other:*` kind NOT in KNOWN_OTHER_KINDS still flows
        through the custom-sink path. Severity Medium → manual review."""
        f = df.Finding(
            title_line="h",
            sink_file="src/X.php", sink_line=10,
            sink_kind="other:novel_unmapped_pattern",
            root_cause_family="other:weird",
            enclosing_symbol="X::method",
            sink_snippet="snippet",
            severity="Medium", confidence=9,
        )
        merged, manual = df.dedupe([f])
        self.assertEqual(merged, [])
        self.assertEqual(len(manual), 1)
        self.assertIn(df.FLAG_CUSTOM_SINK, manual[0].flags)

    def test_known_other_kinds_merge_with_canonical_peers(self):
        """Two findings: one with `other:plaintext_oauth_tokens`, one with the
        canonical `hardcoded_secret`. After normalisation they merge as one
        (same file + canonical kind + family + symbol + snippet)."""
        snippet = "#[ORM\\Column(type: 'string')] private string $accessToken;"
        f_other = df.Finding(
            title_line="h1",
            sink_file="src/Entity/IntegrationToken.php", sink_line=33,
            sink_kind="other:plaintext_oauth_tokens",
            root_cause_family="crypto",
            enclosing_symbol="IntegrationToken",
            sink_snippet=snippet, severity="High", confidence=9,
        )
        f_canonical = df.Finding(
            title_line="h2",
            sink_file="src/Entity/IntegrationToken.php", sink_line=33,
            sink_kind="hardcoded_secret",
            root_cause_family="crypto",
            enclosing_symbol="IntegrationToken",
            sink_snippet=snippet, severity="High", confidence=9,
        )
        merged, manual = df.dedupe([f_other, f_canonical])
        self.assertEqual(len(merged), 1)
        self.assertEqual(manual, [])
        self.assertEqual(merged[0].primary.sink_kind, "hardcoded_secret")

    def test_trait_aggregation(self):
        """Same sink_file (trait), two vulnerabilities from different callers
        but same enclosing trait method → merge (trait is root cause)."""
        snippet = "$q = $em->createQuery($dql);"
        f1 = df.Finding(
            title_line="h1",
            sink_file="src/Repository/QueryTrait.php",
            sink_kind="dql_concat",
            root_cause_family="injection",
            enclosing_symbol="QueryTrait::buildQuery",
            sink_snippet=snippet, slice_id="W2_UserRepo",
        )
        f2 = df.Finding(
            title_line="h2",
            sink_file="src/Repository/QueryTrait.php",
            sink_kind="dql_concat",
            root_cause_family="injection",
            enclosing_symbol="QueryTrait::buildQuery",
            sink_snippet=snippet, slice_id="W2_ProductRepo",
        )
        merged, manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged), 1)
        self.assertCountEqual(merged[0].slice_ids, ["W2_UserRepo", "W2_ProductRepo"])


class AttachSideRecordsTests(unittest.TestCase):
    """P2.2: `attach_side_records` binds NeedsValidation/HardeningNote bucket
    records (P2.1) to the MergedFindings `dedupe()` already produced, by
    sink_hash -- without ever calling or altering `dedupe()` itself (see the
    E6 probe: `memory/cloudflare-borrow-plan/E6-pipeline-probe.md`)."""

    def _confirmed(self, snippet="$q = $em->createQuery($s);", **kw):
        base = dict(
            title_line="h", sink_file="src/Repo.php", sink_line=42,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="Repo::find", sink_snippet=snippet,
            severity="High", confidence=9,
        )
        base.update(kw)
        return df.Finding(**base)

    def test_matching_sink_hash_attaches_as_annotation_not_new_row(self):
        """The plan's pinned case: `confirmed` in one wave, `needs_validation`
        for the SAME sink in another -- must become a note on the finding,
        not a second report entry."""
        snippet = "$q = $em->createQuery($s);"
        merged, manual = df.dedupe([self._confirmed(snippet, slice_id="W1")])
        nv = df.NeedsValidation(
            sink_file="src/Repo.php", sink_line=42, sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="Repo::find",
            sink_snippet=snippet, slice_id="W3",
        )

        result = pipeline.attach_side_records(merged, [nv], [])

        self.assertEqual(len(merged), 1, "attach_side_records must not add/remove report rows")
        self.assertEqual(merged[0].needs_validation, [nv])
        self.assertEqual(result.unmatched_needs_validation, [])
        self.assertEqual(result.matched, [(nv.sink_hash, merged[0])])

    def test_matching_hardening_attaches_to_finding(self):
        snippet = "$q = $em->createQuery($s);"
        merged, manual = df.dedupe([self._confirmed(snippet)])
        hn = df.HardeningNote(
            sink_file="src/Repo.php", sink_line=42, sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="Repo::find",
            sink_snippet=snippet, text="Consider parameter binding anyway.",
        )

        result = pipeline.attach_side_records(merged, [], [hn])

        self.assertEqual(merged[0].hardening, [hn])
        self.assertEqual(result.unmatched_hardening, [])

    def test_matches_a_losing_snippet_absorbed_into_merged_from(self):
        """[MERGED_DESPITE_HASH_MISMATCH] (Pass 2) can absorb a finding with
        a DIFFERENT sink_hash than the winning `primary` into `merged_from`.
        A bucket record whose sink_hash matches the LOSER's snippet must
        still attach -- it's the same real sink, just not the primary's
        exact wording."""
        f_low = self._confirmed("$q = $em->createQuery($a);", confidence=8, raw_body="short")
        f_high = self._confirmed(
            "$q = $em->createQuery($b);",  # different snippet -> different hash
            confidence=10, raw_body="much longer body wins as primary",
        )
        merged, manual = df.dedupe([f_low, f_high])
        self.assertEqual(len(merged), 1)
        self.assertIn(df.FLAG_MERGED_DESPITE_HASH_MISMATCH, merged[0].flags)
        self.assertEqual(merged[0].primary.sink_snippet, "$q = $em->createQuery($b);")
        self.assertEqual(len(merged[0].merged_from), 1)
        loser_hash = merged[0].merged_from[0].sink_hash
        self.assertNotEqual(loser_hash, merged[0].primary.sink_hash)

        nv = df.NeedsValidation(
            sink_file="src/Repo.php", sink_line=42, sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="Repo::find",
            sink_snippet="$q = $em->createQuery($a);",  # matches the LOSER
        )
        self.assertEqual(nv.sink_hash, loser_hash)

        result = pipeline.attach_side_records(merged, [nv], [])

        self.assertEqual(merged[0].needs_validation, [nv])
        self.assertEqual(result.unmatched_needs_validation, [])

    def test_same_location_different_snippet_attaches_and_is_marked(self):
        """Two workers quoting one sink differently is the ordinary case, not
        the exception: every coordinate but the text agrees, so the record
        binds on `dedupe()`'s own fallback key and says it did so by location."""
        merged, manual = df.dedupe([self._confirmed("$q = $em->createQuery($s);")])
        nv = df.NeedsValidation(
            sink_file="src/Repo.php", sink_line=42, sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="Repo::find",
            sink_snippet="$q = $em->createQuery($totally_different_var);",
        )
        self.assertNotEqual(nv.sink_hash, merged[0].primary.sink_hash)

        result = pipeline.attach_side_records(merged, [nv], [])

        self.assertEqual(merged[0].needs_validation, [nv])
        self.assertEqual(result.unmatched_needs_validation, [])
        self.assertIn(df.FLAG_ATTACHED_WITHOUT_HASH, nv.flags)

    def test_non_matching_sink_hash_goes_to_unmatched(self):
        merged, manual = df.dedupe([self._confirmed()])
        nv = df.NeedsValidation(
            sink_file="src/Other.php", sink_line=7, sink_kind="command_exec",
            root_cause_family="injection", enclosing_symbol="Other::run",
            sink_snippet="exec($cmd);",
        )
        hn = df.HardeningNote(
            sink_file="src/Other.php", sink_line=8, sink_kind="weak_hash",
            root_cause_family="crypto", enclosing_symbol="Other::hash",
            sink_snippet="md5($x);",
        )

        result = pipeline.attach_side_records(merged, [nv], [hn])

        self.assertEqual(merged[0].needs_validation, [])
        self.assertEqual(merged[0].hardening, [])
        self.assertEqual(result.unmatched_needs_validation, [nv])
        self.assertEqual(result.unmatched_hardening, [hn])

    def test_empty_snippet_nohash_does_not_bind_across_files(self):
        """`nohash00` is a sentinel for an empty snippet, not a real hash, so
        two unrelated empty-snippet records must not collide on it. Such a
        record CAN still bind by location (see LooseAttachmentTests); what it
        must never do is bind to a finding somewhere else entirely."""
        merged, manual = df.dedupe([self._confirmed(snippet="")])
        self.assertEqual(merged[0].primary.sink_hash, "nohash00")
        nv = df.NeedsValidation(
            sink_file="src/Elsewhere.php", sink_line=1, sink_snippet="",
        )
        self.assertEqual(nv.sink_hash, "nohash00")

        result = pipeline.attach_side_records(merged, [nv], [])

        self.assertEqual(merged[0].needs_validation, [])
        self.assertEqual(result.unmatched_needs_validation, [nv])

    def test_other_kind_bucket_record_normalized_by_same_pre_pass(self):
        """A bucket record's `other:*` sink_kind must canonicalize exactly
        like a Finding's (same `_normalize_known_other_kinds` pre-pass),
        or it would carry a different sink_kind than the finding it
        annotates for no reason."""
        nv = df.NeedsValidation(
            sink_file="admin/UserCrud.php", sink_line=10,
            sink_kind="other:tokens_visible_in_ui", root_cause_family="other:tokens_visible_in_ui",
            sink_snippet="TextField::new('accessToken')",
        )
        pipeline.attach_side_records([], [nv], [])
        self.assertEqual(nv.sink_kind, "sensitive_field_unmasked")
        self.assertEqual(nv.root_cause_family, "disclosure")

    def test_dedupe_signature_and_behavior_unchanged(self):
        """Guard against P2.2 accidentally routing bucket records through
        `dedupe()` -- its signature and return shape must stay exactly what
        `bin/dedupe_findings.py` calls today."""
        merged, manual = df.dedupe([self._confirmed()])
        self.assertIsInstance(merged, list)
        self.assertIsInstance(manual, list)
        self.assertTrue(all(isinstance(m, df.MergedFinding) for m in merged))


class LooseAttachmentTests(unittest.TestCase):
    """Tiers 2 and 3: a bucket record binds exactly when `dedupe()` would have
    merged it had it been `confirmed`. Measured on two live runs before it was
    written -- a plain "same file" rule would have bound three records to
    findings about a different sink in that file, and zero correct ones."""

    def _confirmed(self, **kw):
        base = dict(
            title_line="h", sink_file="src/Repo.php", sink_line=42,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="Repo::find", sink_snippet="$q = $em->createQuery($s);",
            severity="High", confidence=9,
        )
        base.update(kw)
        return df.Finding(**base)

    def _nv(self, **kw):
        base = dict(
            sink_file="src/Repo.php", sink_line=42, sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="Repo::find",
            sink_snippet="a different quotation of the same line",
        )
        base.update(kw)
        return df.NeedsValidation(**base)

    def _attach(self, findings, records):
        merged, manual = df.dedupe(findings)
        return merged, pipeline.attach_side_records(merged, records, [])

    def test_same_file_other_line_and_kind_does_not_bind(self):
        # The one class of false binding actually observed: an unrelated
        # observation about another sink in the same file.
        merged, result = self._attach(
            [self._confirmed()],
            [self._nv(sink_line=180, sink_kind="ssrf", root_cause_family="ssrf",
                      enclosing_symbol="Repo::fetch")],
        )
        self.assertEqual(merged[0].needs_validation, [])
        self.assertEqual(len(result.unmatched_needs_validation), 1)

    def test_same_file_and_kind_other_family_does_not_bind(self):
        merged, result = self._attach(
            [self._confirmed()],
            [self._nv(sink_line=180, root_cause_family="disclosure")],
        )
        self.assertEqual(merged[0].needs_validation, [])
        self.assertEqual(len(result.unmatched_needs_validation), 1)

    def test_same_location_other_kind_binds_via_the_location_tier(self):
        # `dedupe()` keeps Pass 3 for exactly this: one place in the code that
        # two workers classified differently.
        merged, result = self._attach(
            [self._confirmed()],
            [self._nv(sink_kind="ssrf", root_cause_family="ssrf")],
        )
        self.assertEqual(len(merged[0].needs_validation), 1)
        self.assertEqual(result.unmatched_needs_validation, [])
        self.assertIn(df.FLAG_ATTACHED_WITHOUT_HASH, merged[0].needs_validation[0].flags)

    def test_unknown_symbol_binds_within_the_line_bucket_and_not_across_it(self):
        merged, result = self._attach(
            [self._confirmed(sink_line=22, enclosing_symbol="unknown")],
            [self._nv(sink_line=24, enclosing_symbol="unknown"),
             self._nv(sink_line=25, enclosing_symbol="unknown")],
        )
        # 22 and 24 share bucket 4; 25 opens bucket 5, and its line is too far
        # for the location tier as well.
        self.assertEqual(len(merged[0].needs_validation), 1)
        self.assertEqual(merged[0].needs_validation[0].sink_line, 24)
        self.assertEqual(len(result.unmatched_needs_validation), 1)

    def test_empty_snippet_record_still_binds(self):
        # `nohash00` is a sentinel, so tier 1 cannot help; the location tiers
        # carry no hash and are exactly what such a record needs.
        nv = self._nv(sink_snippet="")
        self.assertEqual(nv.sink_hash, "nohash00")
        merged, result = self._attach([self._confirmed()], [nv])
        self.assertEqual(merged[0].needs_validation, [nv])
        self.assertIn(df.FLAG_ATTACHED_WITHOUT_HASH, nv.flags)

    def test_unknown_other_kind_gets_no_special_treatment(self):
        merged, result = self._attach(
            [self._confirmed()],
            [self._nv(sink_kind="other:tenant_id_confusion",
                      root_cause_family="other:tenant_id_confusion")],
        )
        # Same location, so it binds via the location tier like any other kind.
        self.assertEqual(len(merged[0].needs_validation), 1)
        self.assertIn(df.FLAG_ATTACHED_WITHOUT_HASH, merged[0].needs_validation[0].flags)

    def test_custom_sink_finding_is_left_out_of_the_loose_tiers(self):
        # `dedupe()` excludes a custom_sink finding from its own fallback merge
        # and keys it differently; the record beside one stays unattached. The
        # single place this rule is narrower than "whatever dedupe() would do".
        confirmed = self._confirmed(
            sink_kind="other:tenant_id_confusion",
            root_cause_family="other:tenant_id_confusion",
            category="custom",
        )
        merged, manual = df.dedupe([confirmed])
        target = (merged + manual)[0]
        self.assertTrue(target.primary.is_custom_sink)
        result = pipeline.attach_side_records(
            merged + manual,
            [self._nv(sink_kind="other:tenant_id_confusion",
                      root_cause_family="other:tenant_id_confusion")],
            [],
        )
        self.assertEqual(target.needs_validation, [])
        self.assertEqual(len(result.unmatched_needs_validation), 1)

    def test_exact_hash_wins_over_a_nearer_location(self):
        merged, manual = df.dedupe([
            self._confirmed(sink_line=42, enclosing_symbol="Repo::find"),
            self._confirmed(sink_line=43, enclosing_symbol="Repo::fetch",
                            sink_snippet="$q = $em->createQuery($t);"),
        ])
        self.assertEqual(len(merged), 2)
        # The record sits exactly where the SECOND finding is, but quotes the
        # first one's text. Text is the more exact signal, so it wins.
        nv = self._nv(sink_line=43, enclosing_symbol="Repo::fetch",
                      sink_snippet="$q = $em->createQuery($s);")
        pipeline.attach_side_records(merged, [nv], [])
        owner = next(mf for mf in merged if mf.needs_validation)
        self.assertEqual(owner.primary.sink_line, 42)
        self.assertNotIn(df.FLAG_ATTACHED_WITHOUT_HASH, nv.flags)

    def test_pick_nearest_prefers_the_closer_line(self):
        a, b = object(), object()
        self.assertIs(pipeline._pick_nearest([(10, a), (40, b)], 38), b)
        self.assertIs(pipeline._pick_nearest([(40, b), (10, a)], 12), a)

    def test_pick_nearest_breaks_an_exact_tie_by_index_order(self):
        # Equidistant on either side: the first indexed wins, so the choice
        # does not depend on dict/set iteration order between runs.
        a, b = object(), object()
        self.assertIs(pipeline._pick_nearest([(8, a), (12, b)], 10), a)
        self.assertIs(pipeline._pick_nearest([(12, b), (8, a)], 10), b)

    def test_two_competing_findings_resolve_to_the_nearer_one(self):
        # Two SEPARATE MergedFindings really claiming one key — the fixture
        # has to keep them apart, or `_pick_nearest` is never called at all.
        merged, manual = df.dedupe([
            self._confirmed(sink_line=3, enclosing_symbol="unknown"),
            self._confirmed(sink_line=8, enclosing_symbol="unknown",
                            sink_snippet="$q = $em->createQuery($t);"),
        ])
        self.assertEqual(len(merged), 2)
        pipeline.attach_side_records(
            merged, [self._nv(sink_line=9, enclosing_symbol="unknown")], [])
        owner = next(mf for mf in merged if mf.needs_validation)
        self.assertEqual(owner.primary.sink_line, 8)

    def test_fallback_key_tier_wins_over_the_location_tier(self):
        # Both loose tiers claim the record and point at DIFFERENT findings.
        # Tier 2 agrees on the classification too, so it is the better answer;
        # the order must be pinned by a test, not only by the tuple literal.
        merged, manual = df.dedupe([
            self._confirmed(sink_line=50, enclosing_symbol="Repo::find"),
            self._confirmed(sink_line=42, enclosing_symbol="Repo::find",
                            sink_kind="command_exec", root_cause_family="injection",
                            sink_snippet="exec($cmd);"),
        ])
        self.assertEqual(len(merged), 2)
        pipeline.attach_side_records(merged, [self._nv(sink_line=42)], [])
        owner = next(mf for mf in merged if mf.needs_validation)
        self.assertEqual(owner.primary.sink_kind, "dql_concat")
        self.assertEqual(owner.primary.sink_line, 50)

    def test_record_without_a_location_stays_standalone(self):
        # A record whose location the parser could not read has nothing to
        # match on; binding it would hide it under an unrelated finding.
        merged, manual = df.dedupe([self._confirmed()])
        nv = self._nv(sink_file="", sink_line=0, enclosing_symbol="unknown")
        result = pipeline.attach_side_records(merged, [nv], [])
        self.assertEqual(merged[0].needs_validation, [])
        self.assertEqual(result.unmatched_needs_validation, [nv])

    def test_malformed_finding_never_collects_records(self):
        # `dedupe()` drops a finding with no sink_file on Pass 0, before any
        # location merge, so it is not somewhere a record could have merged.
        merged, manual = df.dedupe([
            df.Finding(title_line="h", sink_file="", sink_line=0,
                       sink_kind="dql_concat", root_cause_family="injection",
                       enclosing_symbol="unknown", sink_snippet="something"),
        ])
        self.assertEqual(merged, [])
        self.assertIn(df.FLAG_PARSE_FAILED, manual[0].flags)
        nv = self._nv(sink_file="", sink_line=0, enclosing_symbol="unknown")
        result = pipeline.attach_side_records(merged + manual, [nv], [])
        self.assertEqual(manual[0].needs_validation, [])
        self.assertEqual(result.unmatched_needs_validation, [nv])

    def test_flag_reflects_this_call_not_an_earlier_one(self):
        nv = self._nv()
        loose, _ = df.dedupe([self._confirmed()])
        pipeline.attach_side_records(loose, [nv], [])
        self.assertIn(df.FLAG_ATTACHED_WITHOUT_HASH, nv.flags)
        exact, _ = df.dedupe([self._confirmed(sink_snippet=nv.sink_snippet)])
        pipeline.attach_side_records(exact, [nv], [])
        self.assertNotIn(df.FLAG_ATTACHED_WITHOUT_HASH, nv.flags)

    def test_same_kind_other_family_at_one_location_does_not_bind(self):
        # Pass 3 fires only when a location carries MORE THAN ONE sink_kind.
        # Same kind, different family is two groups to `dedupe()` — checked by
        # feeding it both as findings — so it must be two here as well.
        confirmed = self._confirmed()
        rival = self._confirmed(root_cause_family="disclosure",
                                sink_snippet="$q = $em->createQuery($t);")
        self.assertEqual(len(df.dedupe([confirmed, rival])[0]), 2)

        merged, result = self._attach(
            [confirmed], [self._nv(root_cause_family="disclosure")])
        self.assertEqual(merged[0].needs_validation, [])
        self.assertEqual(len(result.unmatched_needs_validation), 1)

    def test_calling_twice_does_not_duplicate_the_annotation(self):
        merged, manual = df.dedupe([self._confirmed()])
        nv = self._nv()
        pipeline.attach_side_records(merged, [nv], [])
        pipeline.attach_side_records(merged, [nv], [])
        self.assertEqual(merged[0].needs_validation, [nv])
        self.assertEqual(nv.flags.count(df.FLAG_ATTACHED_WITHOUT_HASH), 1)

    def test_hardening_binds_by_location_too(self):
        merged, manual = df.dedupe([self._confirmed()])
        hn = df.HardeningNote(
            sink_file="src/Repo.php", sink_line=42, sink_kind="dql_concat",
            root_cause_family="injection", enclosing_symbol="Repo::find",
            sink_snippet="another quotation", text="prefer a parameter binder",
        )
        pipeline.attach_side_records(merged, [], [hn])
        self.assertEqual(merged[0].hardening, [hn])
        self.assertIn(df.FLAG_ATTACHED_WITHOUT_HASH, hn.flags)


class AttachSideRecordsSpyTests(unittest.TestCase):
    """Accept test for the P2.2 architectural constraint (E6 probe,
    `memory/cloudflare-borrow-plan/E6-pipeline-probe.md`): a bucket record has
    no `severity`/`confidence` by construction, so `attach_side_records` must
    never read them off one. `NeedsValidation`/`HardeningNote` genuinely lack
    these fields today, so a stray real access would already crash with
    `AttributeError` -- but that is not durable proof against a future
    refactor (e.g. routing bucket records through a shared Finding-like
    helper). This test uses a donor-backed Spy, exactly like E6's own
    `probe_pipeline.py`, so a stray access resolves silently instead of
    crashing, and the assertion -- not luck -- is what catches it."""

    def _spy_and_log(self, **field_overrides):
        touched: set[str] = set()

        class Donor:
            def __init__(self):
                self.sink_file = "src/Repo.php"
                self.sink_line = 42
                self.sink_kind = "dql_concat"
                self.enclosing_symbol = "Repo::find"
                self.sink_snippet = "$q = $em->createQuery($s);"
                self.root_cause_family = "injection"
                self.flags = []
                self.sink_hash = df.Finding(
                    title_line="h", sink_snippet=self.sink_snippet,
                ).sink_hash
                # Fields a real NeedsValidation/HardeningNote does NOT have.
                # If attach_side_records ever asks for these, this donor
                # answers silently instead of raising -- the test must catch
                # it via `touched`, not via an incidental crash.
                self.severity = "High"
                self.confidence = 9
                self.raw_body = "* **Severity**: High\n"
                self.is_custom_sink = False
                self.is_unknown_symbol = False
                for k, v in field_overrides.items():
                    setattr(self, k, v)

        class Spy:
            def __init__(self, donor):
                object.__setattr__(self, "_donor", donor)

            def __getattr__(self, name):
                touched.add(name)
                return getattr(object.__getattribute__(self, "_donor"), name)

            def __setattr__(self, name, value):
                touched.add(f"{name}:WRITE")
                setattr(object.__getattribute__(self, "_donor"), name, value)

        return Spy(Donor()), touched

    def test_never_reads_severity_confidence_or_raw_body_off_bucket_records(self):
        merged, manual = df.dedupe([
            df.Finding(
                title_line="h", sink_file="src/Repo.php", sink_line=42,
                sink_kind="dql_concat", root_cause_family="injection",
                enclosing_symbol="Repo::find",
                sink_snippet="$q = $em->createQuery($s);",
            )
        ])

        nv_spy, nv_touched = self._spy_and_log()
        hn_spy, hn_touched = self._spy_and_log()

        pipeline.attach_side_records(merged, [nv_spy], [hn_spy])

        for touched in (nv_touched, hn_touched):
            self.assertNotIn("severity", touched)
            self.assertNotIn("confidence", touched)
            self.assertNotIn("raw_body", touched)
            self.assertNotIn("is_custom_sink", touched)
            self.assertNotIn("is_unknown_symbol", touched)

    def test_never_reads_them_on_the_loose_tiers_either(self):
        """The strict tier returns before the location tiers ever run, so the
        guard above only covers tier 1. Here the spy's hash deliberately does
        NOT match, forcing the binding through the fallback and location keys."""
        merged, manual = df.dedupe([
            df.Finding(
                title_line="h", sink_file="src/Repo.php", sink_line=42,
                sink_kind="dql_concat", root_cause_family="injection",
                enclosing_symbol="Repo::find",
                sink_snippet="$q = $em->createQuery($s);",
            )
        ])

        # The donor derives sink_hash before the overrides land, so the hash is
        # overridden too — otherwise the spy would still match on tier 1.
        nv_spy, nv_touched = self._spy_and_log(
            sink_snippet="a different quotation",
            sink_hash=df.Finding(title_line="h", sink_snippet="a different quotation").sink_hash,
        )
        hn_spy, hn_touched = self._spy_and_log(
            sink_snippet="another quotation",
            sink_hash=df.Finding(title_line="h", sink_snippet="another quotation").sink_hash,
        )
        self.assertNotEqual(nv_spy.sink_hash, merged[0].primary.sink_hash)

        pipeline.attach_side_records(merged, [nv_spy], [hn_spy])

        self.assertEqual(len(merged[0].needs_validation), 1, "the loose tier must have run")
        self.assertEqual(len(merged[0].hardening), 1, "the loose tier must have run")
        for touched in (nv_touched, hn_touched):
            self.assertNotIn("severity", touched)
            self.assertNotIn("confidence", touched)
            self.assertNotIn("raw_body", touched)
            self.assertNotIn("is_custom_sink", touched)
            self.assertNotIn("is_unknown_symbol", touched)

    def test_other_kind_normalization_spy_reads_and_writes_are_location_only(self):
        """E6 probe calls out `_normalize_known_other_kinds`'s in-place
        mutation as the one branch that actually WRITES to a record (the
        reason the new types are mutable, not frozen). On a bucket record it
        must read/write only sink_kind/root_cause_family -- never touch
        severity/confidence, and never write anything beyond that pair."""
        nv_spy, touched = self._spy_and_log(
            sink_kind="other:tokens_visible_in_ui",
            root_cause_family="other:tokens_visible_in_ui",
        )

        pipeline.attach_side_records([], [nv_spy], [])

        self.assertNotIn("severity", touched)
        self.assertNotIn("confidence", touched)
        self.assertNotIn("raw_body", touched)
        writes = {t for t in touched if t.endswith(":WRITE")}
        self.assertEqual(writes, {"sink_kind:WRITE", "root_cause_family:WRITE"})


class EndToEndTests(unittest.TestCase):
    def test_dedupe_cli_end_to_end(self):
        md1 = _mk_finding_md(
            1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
            "$dql = 'SELECT' . $s;",
            severity="High", confidence=9,
        )
        md2 = _mk_finding_md(
            1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
            "$dql = 'SELECT' . $s;",
            severity="Critical", confidence=10,
        )
        tmpdir = Path(tempfile.mkdtemp())
        (tmpdir / "SECURITY_REVIEW_RESULTS_W1.md").write_text(md1)
        (tmpdir / "SECURITY_REVIEW_RESULTS_W2.md").write_text(md2)
        output = tmpdir / "SECURITY_REVIEW_RESULTS.md"

        import subprocess
        result = subprocess.run(
            [
                sys.executable,
                _CLI_SCRIPT,
                "--input-glob",
                str(tmpdir / "SECURITY_REVIEW_RESULTS_*.md"),
                "--output",
                str(output),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertTrue(output.is_file())
        report = output.read_text()
        self.assertIn("# SECURITY_REVIEW_RESULTS", report)
        self.assertIn("Critical", report)
        self.assertIn("dql_concat", report)

    def test_idempotent_rehash(self):
        """Two runs over same files produce the same sink_hash."""
        md = _mk_finding_md(
            1, "src/R.php", 10, "dql_concat", "injection", "R::m",
            "some snippet with $var",
        )
        p1 = _write_findings(md, "SECURITY_REVIEW_RESULTS_X.md")
        f1 = df.parse_findings_file(p1)[0]
        f2 = df.parse_findings_file(p1)[0]
        self.assertEqual(f1.sink_hash, f2.sink_hash)


class AbsolutePathNormalizationEndToEndTests(unittest.TestCase):
    """A wave file authored (`Discovered via`) and a `waves_plan.json` saved
    by a DIFFERENT, foreign plugin install must not leak that install's
    absolute path into findings.json, REPORT.md, or REPORT/<family>.md, and
    the checklist's `## Checklist coverage` count must still be non-zero (the
    finding's `discovered_via` and the plan's `checklists` entry resolve to
    the same tail via `checklist_tail`, not by literal string equality).

    Also covers a standalone (unmatched) `needs_validation` lead and a
    standalone `hardening` note -- these replay `raw_body` verbatim rather
    than a parsed `discovered_via` field, so they are a separate leak
    channel from the confirmed finding above.

    `FOREIGN_ROOT` is a fabricated, non-existent path -- never a real path
    on this machine -- per the public-repo synthetic-fixture convention.
    """

    FOREIGN_ROOT = "/opt/example-install/other-plugin-root"
    FOREIGN_CHECKLIST = f"{FOREIGN_ROOT}/checklists/core/business_logic.md"

    def _run_cli(self, tmpdir: Path) -> tuple[Path, Path]:
        import json
        import subprocess

        md = _mk_finding_md(
            1, "src/Checkout.php", 88, "race_condition", "business_logic",
            "Checkout::confirm", "$total = $cart->total();",
            severity="High", confidence=9,
            discovered_via=f"checklist:{self.FOREIGN_CHECKLIST}",
        )
        waves_dir = tmpdir / "waves"
        waves_dir.mkdir()
        (waves_dir / "W5_PART1.md").write_text(md, encoding="utf-8")

        # Standalone (unmatched) needs_validation + hardening -- distinct
        # sink_file/sink_line and sink_snippet from the finding above, so
        # neither binds to it by hash or by location and both stay
        # standalone, rendered by `render_needs_validation_entry` /
        # `render_hardening_entry`.
        nv_hn_md = WAVE_FORMAT_MARKER + _mk_needs_validation_md(
            1, "src/RateLimiter.php", 12, "missing_authz", "authz",
            "RateLimiter::check", "$ip = $request->getClientIp();",
            discovered_via=f"checklist:{self.FOREIGN_CHECKLIST}",
        ) + _mk_hardening_md(
            1, "src/Admin.php", 20, "csrf_missing", "authz", "Admin::update",
            "$this->save($request->all());",
            discovered_via=f"checklist:{self.FOREIGN_CHECKLIST}",
        )
        (waves_dir / "W1_PART1.md").write_text(nv_hn_md, encoding="utf-8")

        waves_plan_path = tmpdir / "waves_plan.json"
        waves_plan_path.write_text(
            json.dumps([
                {
                    "wave_id": "W5",
                    "slice_id": "W5_PART1",
                    "checklists": [self.FOREIGN_CHECKLIST],
                }
            ]),
            encoding="utf-8",
        )

        output = tmpdir / "REPORT.md"
        details_dir = tmpdir / "REPORT"
        subprocess.run(
            [
                sys.executable, _CLI_SCRIPT,
                "--input-glob", str(waves_dir / "*.md"),
                "--output", str(output),
                "--details-dir", str(details_dir),
                "--waves-plan", str(waves_plan_path),
                "--no-state",
            ],
            capture_output=True, text=True, check=True,
        )
        return output, details_dir

    def test_no_foreign_prefix_and_nonzero_checklist_count(self):
        tmpdir = Path(tempfile.mkdtemp())
        output, details_dir = self._run_cli(tmpdir)

        findings_json = output.parent / "findings.json"
        self.assertTrue(findings_json.is_file())

        report_text = output.read_text(encoding="utf-8")
        findings_json_text = findings_json.read_text(encoding="utf-8")
        detail_texts = [p.read_text(encoding="utf-8") for p in details_dir.glob("*.md")]
        self.assertTrue(detail_texts, "expected at least one REPORT/<family>.md detail file")

        # Guard against a vacuous pass: the standalone sections must actually
        # have rendered (not silently bound to the finding or dropped) for
        # the FOREIGN_ROOT check below to exercise them.
        self.assertIn("## Needs validation", report_text)
        self.assertIn("## Hardening notes", report_text)

        for text in [report_text, findings_json_text] + detail_texts:
            self.assertNotIn(self.FOREIGN_ROOT, text)

        self.assertIn(
            "`checklists/core/business_logic.md` (W5): activated, 1 confirmed, "
            "1 needs_validation, 1 hardening",
            report_text,
        )
        self.assertIn(
            "* **Discovered via**: checklist:checklists/core/business_logic.md",
            report_text,
        )


_CONTEXT_WITH_GAP = """---
schema_version: 2
recipe_used: symfony
environment:
  containerized: true
  container_signals:
    - docker-compose.yml
  host_php_present: true
  host_php_version: "8.4.1"
  console_mode: disabled
  console_gap: true
  console_gap_reason: "env_runner_unknown: containerized project"
---
body
"""

_CONTEXT_NO_GAP = """---
schema_version: 2
recipe_used: symfony
environment:
  containerized: false
  host_php_present: true
  host_php_version: "8.4.1"
  console_mode: host
  console_gap: false
  console_gap_reason: null
---
body
"""


class CoverageGapsTests(unittest.TestCase):
    def test_read_coverage_gaps_returns_line_when_gap(self):
        rr = Path(tempfile.mkdtemp())
        (rr / "CONTEXT.md").write_text(_CONTEXT_WITH_GAP, encoding="utf-8")
        gaps = dff.read_coverage_gaps(rr)
        self.assertEqual(len(gaps), 1)
        self.assertIn("Console enrichment not performed", gaps[0])
        self.assertIn("env_runner_unknown", gaps[0])

    def test_flag_reason_says_who_asked_for_the_static_only_run(self):
        # The bare token reads as if the tool decided; a report reader has to
        # be able to tell an operator's deliberate choice from a tool's
        # inability to resolve a runner.
        rr = Path(tempfile.mkdtemp())
        (rr / "CONTEXT.md").write_text(
            _CONTEXT_WITH_GAP.replace(
                'console_gap_reason: "env_runner_unknown: containerized project"',
                "console_gap_reason: console_disabled_by_flag",
            ),
            encoding="utf-8",
        )
        gaps = dff.read_coverage_gaps(rr)
        self.assertIn("--no-console was passed", gaps[0])

    def test_read_coverage_gaps_empty_when_no_gap(self):
        rr = Path(tempfile.mkdtemp())
        (rr / "CONTEXT.md").write_text(_CONTEXT_NO_GAP, encoding="utf-8")
        self.assertEqual(dff.read_coverage_gaps(rr), [])

    def test_read_coverage_gaps_empty_when_no_context(self):
        rr = Path(tempfile.mkdtemp())
        self.assertEqual(dff.read_coverage_gaps(rr), [])

    def test_report_includes_coverage_gaps_section(self):
        import subprocess
        rr = Path(tempfile.mkdtemp())
        (rr / "CONTEXT.md").write_text(_CONTEXT_WITH_GAP, encoding="utf-8")
        waves = rr / "waves"
        waves.mkdir()
        (waves / "W1.md").write_text(
            _mk_finding_md(
                1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
                "$dql = 'SELECT' . $s;",
            )
        )
        output = rr / "REPORT.md"
        result = subprocess.run(
            [sys.executable, _CLI_SCRIPT,
             "--input-glob", str(waves / "*.md"),
             "--output", str(output), "--no-state"],
            capture_output=True, text=True, check=True,
        )
        report = output.read_text()
        self.assertIn("## Coverage Gaps", report)
        self.assertIn("Console enrichment not performed", report)
        # The console_gap_reason from CONTEXT.md must propagate into the report,
        # not just the static prefix — otherwise a reason-formatting regression
        # would go unnoticed.
        self.assertIn("env_runner_unknown", report)

    def test_report_omits_section_when_no_gap(self):
        import subprocess
        rr = Path(tempfile.mkdtemp())
        (rr / "CONTEXT.md").write_text(_CONTEXT_NO_GAP, encoding="utf-8")
        waves = rr / "waves"
        waves.mkdir()
        (waves / "W1.md").write_text(
            _mk_finding_md(
                1, "src/Repo.php", 42, "dql_concat", "injection", "Repo::find",
                "$dql = 'SELECT' . $s;",
            )
        )
        output = rr / "REPORT.md"
        subprocess.run(
            [sys.executable, _CLI_SCRIPT,
             "--input-glob", str(waves / "*.md"),
             "--output", str(output), "--no-state"],
            capture_output=True, text=True, check=True,
        )
        self.assertNotIn("## Coverage Gaps", output.read_text())


class SymbolNormalizationTests(unittest.TestCase):
    def test_strips_namespace(self):
        self.assertEqual(
            _normalize_symbol("App\\Foo\\Bar\\Listener::onRequest"),
            "Listener::onRequest",
        )

    def test_strips_backticks(self):
        self.assertEqual(
            _normalize_symbol("`Listener::onRequest`"),
            "Listener::onRequest",
        )

    def test_strips_parenthetical(self):
        self.assertEqual(
            _normalize_symbol("Foo::bar (and all other event controllers)"),
            "Foo::bar",
        )

    def test_already_short(self):
        self.assertEqual(
            _normalize_symbol("Listener::onRequest"),
            "Listener::onRequest",
        )

    def test_strips_namespace_from_bare_class(self):
        """Regression from event v2.2.0: entity-sink findings carry
        enclosing_symbol = full FQCN without `::method`."""
        self.assertEqual(
            _normalize_symbol("App\\Crm\\Core\\Common\\Integration\\IntegrationToken"),
            "IntegrationToken",
        )
        self.assertEqual(
            _normalize_symbol("IntegrationToken"),
            "IntegrationToken",
        )
        self.assertEqual(
            _normalize_symbol("App\\Foo\\IntegrationToken (entity)"),
            "IntegrationToken",
        )

    def test_unknown_stays_unknown(self):
        self.assertEqual(_normalize_symbol("unknown"), "unknown")
        self.assertEqual(_normalize_symbol(""), "unknown")
        self.assertEqual(_normalize_symbol("UNKNOWN"), "unknown")

    def test_merges_findings_with_namespace_variations(self):
        """Regression from a production run: workers write the symbol in
        different ways, fallback merge must collapse them."""
        snippet = "code"
        f1 = df.Finding(
            title_line="h1",
            sink_file="src/Log/Listener.php", sink_line=20,
            sink_kind="pii_in_logs", root_cause_family="disclosure",
            enclosing_symbol="App\\Crm\\Log\\Listener::onRequest",
            sink_snippet=snippet + "_a",
        )
        f2 = df.Finding(
            title_line="h2",
            sink_file="src/Log/Listener.php", sink_line=20,
            sink_kind="pii_in_logs", root_cause_family="disclosure",
            enclosing_symbol="Listener::onRequest",
            sink_snippet=snippet + "_b",
        )
        f3 = df.Finding(
            title_line="h3",
            sink_file="src/Log/Listener.php", sink_line=20,
            sink_kind="pii_in_logs", root_cause_family="disclosure",
            enclosing_symbol="`Listener::onRequest`",
            sink_snippet=snippet + "_c",
        )
        merged, _manual = df.dedupe([f1, f2, f3])
        self.assertEqual(len(merged), 1,
                         f"expected 1 merged finding, got {len(merged)}")


class FallbackMergeTests(unittest.TestCase):
    """Regression: different workers produce different sink_hash for same
    vulnerability because sink_snippet normalisation varies across LLM instances."""

    def _mk(self, snippet: str, severity: str = "High") -> df.Finding:
        return df.Finding(
            title_line="h", severity=severity, confidence=9,
            sink_file="src/Log/Listener.php", sink_line=20,
            sink_kind="pii_in_logs",
            root_cause_family="disclosure",
            enclosing_symbol="Listener::onKernelRequest",
            sink_snippet=snippet,
            description="logging headers",
            raw_body="raw body",
        )

    def test_same_hash_primary_merge(self):
        f1 = self._mk("$logger->debug(...)")
        f2 = self._mk("$logger->debug(...)")
        self.assertEqual(f1.sink_hash, f2.sink_hash)
        merged, _manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged), 1)
        self.assertNotIn(df.FLAG_MERGED_DESPITE_HASH_MISMATCH, merged[0].flags)

    def test_different_hash_same_identity_fallback_merge(self):
        """Different snippets (different normalization), but matching
        file + kind + family + symbol -> must merge with a flag."""
        f1 = self._mk("$logger->debug('Request', ['headers' => $var_1])")
        f2 = self._mk("$this->logger->debug('Request', ['headers' => $req])")
        f3 = self._mk("$requestLogger->debug(..., ['headers' => $request->headers])")
        hashes = {f.sink_hash for f in (f1, f2, f3)}
        self.assertEqual(len(hashes), 3, "expected different hashes")

        merged, _manual = df.dedupe([f1, f2, f3])
        self.assertEqual(len(merged), 1,
                         f"expected 1 merged finding, got {len(merged)}")
        self.assertIn(df.FLAG_MERGED_DESPITE_HASH_MISMATCH, merged[0].flags)
        all_items = [merged[0].primary] + merged[0].merged_from
        self.assertEqual(len(all_items), 3)

    def test_different_identity_no_fallback_merge(self):
        """Different files -- do not merge even via fallback."""
        f1 = self._mk("code1")
        f1.sink_file = "src/A.php"
        f2 = self._mk("code2")
        f2.sink_file = "src/B.php"
        merged, _manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged), 2)

    def test_different_sink_kind_cross_sink_merge(self):
        """Different sink_kind but identical (file, line, symbol) -- pass 3
        cross-sink merge collapses them with the [CROSS_SINK_MERGE] flag."""
        f1 = self._mk("code")
        f1.sink_kind = "pii_in_logs"
        f2 = self._mk("code2")
        f2.sink_kind = "hardcoded_secret"
        merged, _manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged), 1,
                         f"expected 1 merged (cross-sink), got {len(merged)}")
        self.assertIn(df.FLAG_CROSS_SINK_MERGE, merged[0].flags)
        alt = merged[0].alternative_sink_kinds
        self.assertTrue(
            {merged[0].primary.sink_kind, *alt} == {"pii_in_logs", "hardcoded_secret"},
            f"unexpected kinds: primary={merged[0].primary.sink_kind!r}, alt={alt!r}",
        )

    def test_different_sink_kind_different_location_no_merge(self):
        """Different sink_kind AND different locations -- do not merge."""
        f1 = self._mk("code")
        f1.sink_kind = "pii_in_logs"
        f1.sink_line = 20
        f2 = self._mk("code2")
        f2.sink_kind = "hardcoded_secret"
        f2.sink_file = "src/Entity/Token.php"
        f2.sink_line = 50
        merged, _manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged), 2)


class SnippetParserTests(unittest.TestCase):
    def test_snippet_with_yaml_pipe_indent(self):
        body = (
            "* **sink_kind**: dql_concat\n"
            "* **sink_snippet**: |\n"
            "    $q = 'SELECT';\n"
            "    $q .= $user;\n"
            "* **Description**: test\n"
        )
        f = _parse_finding_block("# Vulnerability 1: [x]: `a.php:1`", body)
        self.assertIn("SELECT", f.sink_snippet)
        self.assertIn("$user", f.sink_snippet)
        self.assertNotIn("Description", f.sink_snippet)

    def test_snippet_with_fenced_block(self):
        body = (
            "* **sink_kind**: dql_concat\n"
            "* **sink_snippet**:\n"
            "    ```\n"
            "    $q = 'SELECT';\n"
            "    $q .= $user;\n"
            "    ```\n"
            "* **Description**: test\n"
        )
        f = _parse_finding_block("# Vulnerability 1: [x]: `a.php:1`", body)
        self.assertIn("SELECT", f.sink_snippet)
        self.assertNotIn("```", f.sink_snippet)

    def test_snippet_inline_single_line(self):
        body = (
            "* **sink_kind**: dql_concat\n"
            "* **sink_snippet**: $q = $user . $x;\n"
            "* **Description**: test\n"
        )
        f = _parse_finding_block("# Vulnerability 1: [x]: `a.php:1`", body)
        self.assertEqual(f.sink_snippet, "$q = $user . $x;")

    def test_snippet_multiline_without_pipe(self):
        body = (
            "* **sink_kind**: dql_concat\n"
            "* **sink_snippet**:\n"
            "    $a = 1;\n"
            "    $b = 2;\n"
            "* **Description**: test\n"
        )
        f = _parse_finding_block("# Vulnerability 1: [x]: `a.php:1`", body)
        self.assertIn("$a", f.sink_snippet)
        self.assertIn("$b", f.sink_snippet)


class RenderingTests(unittest.TestCase):
    def test_render_replays_full_body(self):
        """The final report must contain Description / Exploit / Recommendation
        from the original raw_body, not lose them."""
        md = _mk_finding_md(
            1, "src/R.php", 10, "dql_concat", "injection", "R::m",
            "$q = 'SELECT' . $user;",
            description="SQL injection via user input",
        )
        p = _write_findings(md, "SECURITY_REVIEW_RESULTS_W1.md")
        findings = df.parse_findings_file(p)
        merged, manual = df.dedupe(findings)
        self.assertEqual(len(merged), 1)
        report = df.render_finding(1, merged[0])
        self.assertIn("Description", report)
        self.assertIn("SQL injection via user input", report)
        self.assertIn("Exploitation scenario", report)
        self.assertIn("Recommendation", report)
        self.assertIn("sink_hash", report)

    def test_title_single_category_verbatim(self):
        """The header shows the category verbatim when there is only one."""
        md = _mk_finding_md(
            1, "src/R.php", 10, "dql_concat", "injection", "R::m",
            "$q = 'SELECT' . $user;", category="sql_injection_dql",
        )
        findings = df.parse_findings_file(_write_findings(md, "W1.md"))
        merged, _ = df.dedupe(findings)
        title_line = df.render_finding(1, merged[0]).splitlines()[0]
        self.assertIn("[sql_injection_dql]", title_line)
        self.assertNotIn("more)", title_line)

    def test_title_multiple_categories_trimmed(self):
        """Regression v2.2.0 event: multi-merge of categories bloated the header."""
        f1 = df.Finding(
            title_line="h1",
            sink_file="src/R.php", sink_line=10,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="R::m",
            sink_snippet="snip",
            category="sql_injection_primary",
            raw_body="* **Category**: sql_injection_primary\n",
        )
        f2 = df.Finding(
            title_line="h2",
            sink_file="src/R.php", sink_line=10,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="R::m",
            sink_snippet="snip",
            category="sql_injection_variant_two",
            raw_body="* **Category**: sql_injection_variant_two\n",
        )
        f3 = df.Finding(
            title_line="h3",
            sink_file="src/R.php", sink_line=10,
            sink_kind="dql_concat", root_cause_family="injection",
            enclosing_symbol="R::m",
            sink_snippet="snip",
            category="sql_injection_variant_three",
            raw_body="* **Category**: sql_injection_variant_three\n",
        )
        merged, _ = df.dedupe([f1, f2, f3])
        self.assertEqual(len(merged), 1)
        title_line = df.render_finding(1, merged[0]).splitlines()[0]
        self.assertIn("(+2 more)", title_line)
        self.assertLess(len(title_line), 150)

    def test_render_with_merged_updates_severity_and_confidence(self):
        snippet = "$x = 1;"
        md1 = _mk_finding_md(
            1, "src/R.php", 10, "dql_concat", "injection", "R::m",
            snippet, severity="Medium", confidence=8,
        )
        md2 = _mk_finding_md(
            1, "src/R.php", 10, "dql_concat", "injection", "R::m",
            snippet, severity="Critical", confidence=10,
        )
        p1 = _write_findings(md1, "SECURITY_REVIEW_RESULTS_W1.md")
        p2 = _write_findings(md2, "SECURITY_REVIEW_RESULTS_W2.md")
        findings = df.parse_findings_file(p1) + df.parse_findings_file(p2)
        merged, _manual = df.dedupe(findings)
        self.assertEqual(len(merged), 1)
        report = df.render_finding(1, merged[0])
        self.assertIn("Severity**: Critical", report)
        self.assertIn("Confidence**: 10/10", report)


class ParseFailedFindingTests(unittest.TestCase):
    """Findings without sink_file are not dropped -- they go to manual_review
    with the [PARSE_FAILED] flag."""

    def _mk(self, sink_file: str = "src/X.php", sink_line: int = 10) -> df.Finding:
        return df.Finding(
            title_line="h", severity="High", confidence=9,
            sink_file=sink_file, sink_line=sink_line,
            sink_kind="pii_in_logs", root_cause_family="disclosure",
            enclosing_symbol="X::y",
            sink_snippet="code",
            raw_body="raw",
        )

    def test_empty_sink_file_goes_to_manual_with_parse_failed(self):
        f = self._mk(sink_file="")
        merged, manual = df.dedupe([f])
        self.assertEqual(len(merged), 0)
        self.assertEqual(len(manual), 1)
        self.assertIn(df.FLAG_PARSE_FAILED, manual[0].flags)
        self.assertIn(df.FLAG_NO_FILE, manual[0].flags)

    def test_whitespace_sink_file_goes_to_manual_with_parse_failed(self):
        f = self._mk(sink_file="   ")
        merged, manual = df.dedupe([f])
        self.assertEqual(len(manual), 1)
        self.assertIn(df.FLAG_PARSE_FAILED, manual[0].flags)

    def test_line_zero_alone_tolerated(self):
        """sink_line=0 with a valid sink_file -- keep in main."""
        f = self._mk(sink_file="config/packages/security.yaml", sink_line=0)
        merged, manual = df.dedupe([f])
        parse_failed = [m for m in manual if df.FLAG_PARSE_FAILED in m.flags]
        self.assertEqual(len(parse_failed), 0)
        self.assertEqual(len(merged) + len(manual), 1)

    def test_valid_and_parse_failed_split_correctly(self):
        ok = self._mk(sink_file="src/OK.php", sink_line=5)
        bad = self._mk(sink_file="")
        merged, manual = df.dedupe([ok, bad])
        self.assertEqual(len(merged), 1)
        self.assertEqual(len(manual), 1)
        self.assertIn(df.FLAG_PARSE_FAILED, manual[0].flags)


class CrossSinkMergeTests(unittest.TestCase):
    """Pass 3: different workers pick different sink_kind for the same vulnerability."""

    def _mk(self, sink_kind: str, family: str = "crypto",
            severity: str = "High", snippet: str = "code") -> df.Finding:
        return df.Finding(
            title_line="h", severity=severity, confidence=9,
            sink_file="src/Entity/Token.php", sink_line=33,
            sink_kind=sink_kind, root_cause_family=family,
            enclosing_symbol="Token::__construct",
            sink_snippet=snippet,
            raw_body=f"body-{sink_kind}",
        )

    def test_cross_sink_merge_collapses(self):
        f1 = self._mk("hardcoded_secret", snippet="#[ORM\\Column]")
        f2 = self._mk("other:plaintext_oauth_token_at_rest", snippet="#[ORM\\Column]\n    string $token;")
        merged, manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged) + len(manual), 1,
                         f"merged={len(merged)}, manual={len(manual)}")
        target = merged[0] if merged else manual[0]
        self.assertIn(df.FLAG_CROSS_SINK_MERGE, target.flags)
        self.assertTrue(len(target.alternative_sink_kinds) >= 1)

    def test_cross_sink_prefers_well_known_kind(self):
        """When choosing the primary -- prefer a non-other:* sink_kind."""
        f_custom = self._mk("other:plaintext_oauth_token_at_rest",
                            snippet="code_a")
        f_known = self._mk("hardcoded_secret", snippet="code_b")
        merged, _manual = df.dedupe([f_custom, f_known])
        self.assertEqual(len(merged) + len(_manual), 1)
        target = merged[0] if merged else _manual[0]
        self.assertEqual(target.primary.sink_kind, "hardcoded_secret")
        self.assertIn("other:plaintext_oauth_token_at_rest",
                      target.alternative_sink_kinds)

    def test_cross_sink_takes_max_severity(self):
        f_high = self._mk("hardcoded_secret", severity="High", snippet="a")
        f_medium = self._mk("other:secret", severity="Medium", snippet="b")
        merged, manual = df.dedupe([f_high, f_medium])
        target = (merged + manual)[0]
        self.assertEqual(target.severity, "High")

    def test_cross_sink_different_symbol_no_merge(self):
        """Different enclosing_symbol -> no pass3 merge."""
        f1 = self._mk("hardcoded_secret", snippet="a")
        f2 = self._mk("other:x", snippet="b")
        f2.enclosing_symbol = "OtherClass::foo"
        merged, manual = df.dedupe([f1, f2])
        self.assertEqual(len(merged) + len(manual), 2)


class AutoPromoteTests(unittest.TestCase):
    """other:* findings with severity>=High, confidence>=8 and a known symbol
    are promoted to the main list."""

    def _mk(self, severity: str = "Critical", confidence: int = 9,
            symbol: str = "Auth::check", sink_file: str = "src/Auth.php") -> df.Finding:
        return df.Finding(
            title_line="h", severity=severity, confidence=confidence,
            sink_file=sink_file, sink_line=10,
            sink_kind="other:identity_from_unsigned_headers",
            root_cause_family="authz",
            enclosing_symbol=symbol,
            sink_snippet="code",
            raw_body="body",
        )

    def test_critical_with_known_symbol_promoted(self):
        f = self._mk(severity="Critical", confidence=9)
        merged, manual = df.dedupe([f])
        self.assertEqual(len(merged), 1,
                         f"expected Critical other:* to promote, got merged={len(merged)}")
        self.assertEqual(len(manual), 0)
        self.assertIn(df.FLAG_CUSTOM_SINK, merged[0].flags)

    def test_high_with_known_symbol_promoted(self):
        f = self._mk(severity="High", confidence=8)
        merged, manual = df.dedupe([f])
        self.assertEqual(len(merged), 1)
        self.assertEqual(len(manual), 0)

    def test_medium_stays_in_manual(self):
        f = self._mk(severity="Medium", confidence=9)
        merged, manual = df.dedupe([f])
        self.assertEqual(len(merged), 0)
        self.assertEqual(len(manual), 1)

    def test_unknown_symbol_stays_in_manual(self):
        f = self._mk(severity="High", confidence=9, symbol="unknown")
        merged, manual = df.dedupe([f])
        self.assertEqual(len(merged), 0)
        self.assertEqual(len(manual), 1)

    def test_low_confidence_stays_in_manual(self):
        f = self._mk(severity="High", confidence=7)
        merged, manual = df.dedupe([f])
        self.assertEqual(len(merged), 0)
        self.assertEqual(len(manual), 1)


class SplitReportTests(unittest.TestCase):
    """Report is sliced by root_cause_family into separate files + index."""

    def _mk(self, family: str, severity: str = "High",
            sink_file: str = "src/X.php", sink_line: int = 10,
            sink_kind: str = "") -> df.Finding:
        return df.Finding(
            title_line="h", severity=severity, confidence=9,
            sink_file=sink_file, sink_line=sink_line,
            sink_kind=sink_kind or family + "_kind",
            root_cause_family=family,
            enclosing_symbol="X::y",
            sink_snippet=f"code-{family}",
            raw_body=f"body-{family}",
        )

    def test_family_slug_normalization(self):
        self.assertEqual(_family_slug("authz"), "authz")
        self.assertEqual(_family_slug("Authz"), "authz")
        self.assertEqual(_family_slug("business_logic"), "business_logic")
        self.assertEqual(_family_slug(""), "uncategorized")
        self.assertEqual(_family_slug("cross-site scripting"), "cross_site_scripting")

    def test_group_by_family_splits(self):
        f1 = self._mk("authz", sink_file="src/A.php")
        f2 = self._mk("injection", sink_file="src/B.php")
        f3 = self._mk("authz", sink_file="src/C.php")
        merged, _manual = df.dedupe([f1, f2, f3])
        groups = _group_by_family(merged)
        self.assertEqual(set(groups.keys()), {"authz", "injection"})
        self.assertEqual(len(groups["authz"]), 2)
        self.assertEqual(len(groups["injection"]), 1)

    def test_other_prefix_in_family_stripped(self):
        f = self._mk("other:custom_family")
        merged, manual = df.dedupe([f])
        all_f = merged + manual
        if merged:
            groups = _group_by_family(merged)
            self.assertIn("custom_family", groups)

    def test_write_split_report_creates_files(self):
        f1 = self._mk("authz", sink_file="src/A.php")
        f2 = self._mk("injection", sink_file="src/B.php")
        merged, manual = df.dedupe([f1, f2])
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            out = td_path / "SECURITY_REVIEW_RESULTS.md"
            details = td_path / "SECURITY_REVIEW_RESULTS"
            written = df.write_split_report(merged, manual, out, details)
            self.assertTrue(out.exists())
            self.assertTrue((details / "authz.md").exists())
            self.assertTrue((details / "injection.md").exists())
            index = out.read_text(encoding="utf-8")
            self.assertIn("Executive Summary", index)
            self.assertIn("src/A.php:10", index)
            self.assertIn("src/B.php:10", index)
            self.assertIn("authz.md", index)
            self.assertIn("injection.md", index)
            authz_detail = (details / "authz.md").read_text(encoding="utf-8")
            self.assertIn("body-authz", authz_detail)
            self.assertEqual(len(written), 3)

    def test_write_split_report_manual_includes_parse_failed(self):
        """Custom-sink Medium and parse-failed both land in manual_review.md."""
        f_manual = self._mk("authz", severity="Medium",
                            sink_kind="other:experimental")
        f_bad = df.Finding(
            title_line="h", severity="High", confidence=9,
            sink_file="", sink_line=0,
            sink_kind="pii_in_logs", root_cause_family="disclosure",
            enclosing_symbol="X::y",
            sink_snippet="code",
            raw_body="body",
        )
        merged, manual = df.dedupe([f_manual, f_bad])
        self.assertEqual(len(manual), 2)
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            out = td_path / "R.md"
            details = td_path / "R"
            df.write_split_report(merged, manual, out, details)
            self.assertTrue((details / "manual_review.md").exists())
            self.assertFalse((details / "malformed.md").exists(),
                             "malformed.md is no longer generated -- everything in manual_review.md")
            index_text = out.read_text(encoding="utf-8")
            self.assertIn("Manual review: 2 finding", index_text)
            self.assertIn("parse failed: 1", index_text)
            self.assertIn("Action required", index_text)
            mr_text = (details / "manual_review.md").read_text(encoding="utf-8")
            self.assertIn(df.FLAG_PARSE_FAILED, mr_text)


class EndToEndFixtureTests(unittest.TestCase):
    """Fixture of two wave files covering the key dedupe paths together."""

    FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "e2e"

    def _run_dedupe(self) -> tuple[list, list]:
        paths = sorted(self.FIXTURE_DIR.glob("SECURITY_REVIEW_RESULTS_*.md"))
        self.assertGreaterEqual(len(paths), 2, "fixture must have ≥ 2 wave files")
        all_f: list = []
        for p in paths:
            all_f.extend(df.parse_findings_file(p))
        return df.dedupe(all_f)

    def test_counts_match_expected(self):
        main, manual = self._run_dedupe()
        self.assertEqual(len(main), 2,
                         f"main={[m.primary.sink_file for m in main]}")
        self.assertEqual(len(manual), 2,
                         f"manual={[m.primary.sink_file for m in manual]}")
        parse_failed = [m for m in manual if df.FLAG_PARSE_FAILED in m.flags]
        self.assertEqual(len(parse_failed), 1)

    def test_repo_fallback_merge_with_conflict_flags(self):
        main, _ = self._run_dedupe()
        repo = next((m for m in main if "Repo.php" in m.primary.sink_file), None)
        self.assertIsNotNone(repo)
        self.assertEqual(repo.severity, "Critical")
        self.assertEqual(repo.confidence, 10)
        self.assertIn(df.FLAG_MERGED_DESPITE_HASH_MISMATCH, repo.flags)
        self.assertIn(df.FLAG_CONFLICTING_SEVERITY, repo.flags)
        self.assertIn(df.FLAG_CONFIDENCE_DISAGREEMENT, repo.flags)

    def test_token_cross_sink_merge_and_autopromote(self):
        main, _ = self._run_dedupe()
        token = next((m for m in main if "Token.php" in m.primary.sink_file), None)
        self.assertIsNotNone(token, "Token.php:33 must be in main list (auto-promoted)")
        self.assertIn(df.FLAG_CROSS_SINK_MERGE, token.flags)
        self.assertIn(df.FLAG_CUSTOM_SINK, token.flags)
        self.assertEqual(len(token.alternative_sink_kinds), 1)

    def test_low_confidence_custom_sink_stays_manual(self):
        _, manual = self._run_dedupe()
        misc = next((m for m in manual if "Misc.php" in m.primary.sink_file), None)
        self.assertIsNotNone(misc)
        self.assertTrue(misc.primary.sink_kind.startswith("other:"))

    def test_parse_failed_empty_sink_file_goes_to_manual(self):
        main, manual = self._run_dedupe()
        self.assertTrue(all(m.primary.sink_file for m in main))
        parse_failed = [m for m in manual if df.FLAG_PARSE_FAILED in m.flags]
        self.assertEqual(len(parse_failed), 1)
        self.assertEqual(parse_failed[0].primary.sink_file, "")

    def test_category_parsed(self):
        main, _ = self._run_dedupe()
        for mf in main:
            self.assertTrue(
                mf.categories or mf.primary.category,
                f"category empty for {mf.primary.sink_file}:{mf.primary.sink_line}",
            )


class TitleFallbackParsingTests(unittest.TestCase):
    """Fallback: title without :line -- parser extracts the file from backtick content."""

    def test_title_with_file_no_line_extracts_file(self):
        header = "# Vulnerability 5: [Secrets in URL]: `config/api/packages/security.yaml`"
        body = (
            "* **Severity**: Medium\n"
            "* **Confidence**: 8/10\n"
            "* **Category**: Secrets in URL\n"
            "* **sink_kind**: pii_in_logs\n"
            "* **root_cause_family**: disclosure\n"
            "* **enclosing_symbol**: lexik_jwt_authentication config\n"
            "* **sink_snippet**: |\n"
            "    $var_1->getRequestUri()\n"
            "* **Description**: test\n"
        )
        f = _parse_finding_block(header, body)
        self.assertEqual(f.sink_file, "config/api/packages/security.yaml")
        self.assertEqual(f.sink_line, 0)

    def test_title_with_multi_path_extracts_first(self):
        header = "# Vulnerability 5: [x]: `config/api/packages/security.yaml + LogRequestListener`"
        body = "* **Severity**: Medium\n* **sink_kind**: pii_in_logs\n"
        f = _parse_finding_block(header, body)
        self.assertEqual(f.sink_file, "config/api/packages/security.yaml")

    def test_title_with_proper_loc_still_preferred(self):
        header = "# Vulnerability 1: [x]: `src/Foo.php:42`"
        body = "* **Severity**: High\n"
        f = _parse_finding_block(header, body)
        self.assertEqual(f.sink_file, "src/Foo.php")
        self.assertEqual(f.sink_line, 42)

    def test_title_no_backticks_no_file(self):
        header = "# Vulnerability 1: [x]: no backticks"
        body = "* **Severity**: High\n"
        f = _parse_finding_block(header, body)
        self.assertEqual(f.sink_file, "")

    def test_fallback_finding_not_parse_failed(self):
        header = "# Vulnerability 1: [x]: `config/security.yaml`"
        body = (
            "* **Severity**: High\n"
            "* **Confidence**: 9/10\n"
            "* **sink_kind**: missing_authz\n"
            "* **root_cause_family**: authz\n"
            "* **enclosing_symbol**: X::y\n"
            "* **sink_snippet**: |\n"
            "    admin_tokens:\n"
        )
        f = _parse_finding_block(header, body)
        self.assertEqual(f.sink_file, "config/security.yaml")
        merged, manual = df.dedupe([f])
        parse_failed = [m for m in manual if df.FLAG_PARSE_FAILED in m.flags]
        self.assertEqual(len(parse_failed), 0)


class ReflowMarkdownTests(unittest.TestCase):
    """Final .md formatting: reflow must wrap to <=width."""

    def test_short_lines_unchanged(self):
        text = "# Header\n\nShort line.\n\n* **Severity**: Critical\n"
        self.assertEqual(df.reflow_markdown(text, width=100), text)

    def test_wraps_long_prose(self):
        long_line = "This is a very long paragraph " * 20
        out = df.reflow_markdown(long_line, width=80)
        self.assertNotEqual(out, long_line)
        for line in out.splitlines():
            self.assertLessEqual(len(line), 80)

    def test_preserves_fenced_code(self):
        text = (
            "```\n"
            "def f():\n"
            "    x = 'this is a very long string that would otherwise get wrapped by textwrap'\n"
            "```\n"
        )
        self.assertEqual(df.reflow_markdown(text, width=40), text)

    def test_preserves_indented_block_scalar(self):
        text = (
            "* **sink_snippet**: |\n"
            "    $very_long_var = $request->query->get('some_parameter_that_is_long');\n"
        )
        self.assertEqual(df.reflow_markdown(text, width=40), text)

    def test_preserves_table_rows(self):
        text = (
            "| Severity | File:Line | Category |\n"
            "|---|---|---|\n"
            "| Critical | `src/very/long/path/to/controller.php:1234` | `csrf_missing` |\n"
        )
        self.assertEqual(df.reflow_markdown(text, width=40), text)

    def test_wraps_field_line_with_hanging_indent(self):
        long_desc = (
            "* **Description**: OAuth state is missing, an attacker can substitute "
            "the token in the callback and gain access to another CRM via refresh in IntegrationTokenManager."
        )
        out = df.reflow_markdown(long_desc, width=80)
        lines = out.splitlines()
        self.assertGreater(len(lines), 1)
        self.assertTrue(lines[0].startswith("* **Description**:"))
        for cont in lines[1:]:
            self.assertTrue(cont.startswith(" "))
            self.assertFalse(cont.lstrip().startswith(("* ", "- ", "+ ")))
        for line in lines:
            self.assertLessEqual(len(line), 80)

    def test_wraps_numbered_list_with_hanging_indent(self):
        long_item = (
            "  1. Implement a state parameter (random >=128 bit, bound to the "
            "admin session or to a pending flow in the DB with TTL 5-10 min), compare in the callback via hash_equals."
        )
        out = df.reflow_markdown(long_item, width=80)
        lines = out.splitlines()
        self.assertGreater(len(lines), 1)
        self.assertTrue(lines[0].lstrip().startswith("1."))
        for cont in lines[1:]:
            self.assertFalse(cont.lstrip().startswith(("* ", "- ", "+ ")))
            self.assertFalse(re.match(r"^\s*\d+\.", cont))

    def test_preserves_heading_even_if_long(self):
        long_heading = "# " + "X" * 200
        out = df.reflow_markdown(long_heading, width=40)
        self.assertEqual(out, long_heading)

    def test_reflow_applied_in_split_report(self):
        """Regression: confirm that write_split_report applies reflow."""
        f = _parse_finding_block(
            "# Vulnerability 1: [x]: `a.php:1`",
            "* **Severity**: High\n"
            "* **Confidence**: 9/10\n"
            "* **Category**: test_cat\n"
            "* **sink_kind**: native_sql_concat\n"
            "* **root_cause_family**: injection\n"
            "* **enclosing_symbol**: A::m\n"
            "* **sink_snippet**: |\n"
            "    $x = 1;\n"
            "* **Description**: " + ("very long text " * 30) + "\n",
        )
        f.source_file = "W1.md"
        merged, manual = df.dedupe([f])
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            out = td_path / "R.md"
            df.write_split_report(merged, manual, out, td_path / "R")
            detail = (td_path / "R" / "injection.md").read_text(encoding="utf-8")
            for line in detail.splitlines():
                self.assertLessEqual(
                    len(line), df.DEFAULT_WRAP_WIDTH,
                    f"line exceeds DEFAULT_WRAP_WIDTH: {line!r}",
                )


class RefuteFlagRemovedTests(unittest.TestCase):
    def test_refute_flag_is_an_argparse_error(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SystemExit) as ctx:
                dff.main(["--output", str(Path(td) / "REPORT.md"), "--refute", str(Path(td) / "refute.md")])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
