"""scripts/codex_cachebuster.py: dist-only `+codex.<ts>` bump of the plugin version."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent
REPO = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
import codex_cachebuster  # noqa: E402

NOW = datetime(2026, 12, 4, 10, 30, 5, tzinfo=timezone.utc)


class CachebusterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cachebust_test_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plugin = self.tmp / "plugins/fr-security-review"
        (self.plugin / ".codex-plugin").mkdir(parents=True)
        self.manifest = self.plugin / ".codex-plugin/plugin.json"
        shutil.copy(REPO / "harness/codex/plugin.json", self.manifest)

    def version(self) -> str:
        return json.loads(self.manifest.read_text())["version"]

    def test_appends_suffix_and_keeps_other_fields(self):
        before = json.loads(self.manifest.read_text())
        codex_cachebuster.bump(self.plugin, NOW)
        after = json.loads(self.manifest.read_text())
        self.assertEqual(after["version"], before["version"] + "+codex.20261204103005")
        after["version"] = before["version"]
        self.assertEqual(after, before)
        self.assertEqual(list(after), list(before))

    def test_rebump_replaces_previous_suffix(self):
        base = self.version()
        codex_cachebuster.bump(self.plugin, NOW)
        codex_cachebuster.bump(self.plugin, NOW.replace(second=6))
        self.assertEqual(self.version(), base + "+codex.20261204103006")

    def test_authored_manifest_untouched(self):
        authored = REPO / "harness/codex/plugin.json"
        snapshot = authored.read_bytes()
        codex_cachebuster.bump(self.plugin, NOW)
        self.assertEqual(authored.read_bytes(), snapshot)

    def test_rejects_non_semver(self):
        with self.assertRaises(ValueError):
            codex_cachebuster.bumped_version("1.2", NOW)

    def test_cli_prints_version_and_fails_on_missing_manifest(self):
        ok = subprocess.run([sys.executable, str(SCRIPTS / "codex_cachebuster.py"), str(self.plugin)],
                            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(ok.stdout.strip(), self.version())
        self.assertRegex(ok.stdout.strip(), r"\+codex\.\d{14}$")
        bad = subprocess.run([sys.executable, str(SCRIPTS / "codex_cachebuster.py"), str(self.tmp / "nope")],
                             capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("error:", bad.stderr)

    def test_install_script_uses_repo_helper(self):
        text = (SCRIPTS / "install-codex.sh").read_text()
        self.assertIn('scripts/codex_cachebuster.py" "$PLUGIN_DIR"', text)
        self.assertNotIn("update_plugin_cachebuster", text)


if __name__ == "__main__":
    unittest.main()
