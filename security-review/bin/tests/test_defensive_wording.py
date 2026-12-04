"""Structural guard: the worker prompt and the checklists frame the job as a
defensive review and never ask for exploit material."""

from __future__ import annotations

import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parent.parent.parent

FORBIDDEN = (
    "concrete exploit",
    "concrete payload",
    "exploitation scenario",
    "exploit path",
)


def _files() -> list[Path]:
    files = [PLUGIN / "agents" / "security.md"]
    files += sorted((PLUGIN / "checklists").rglob("*.md"))
    return files


class DefensiveWordingTests(unittest.TestCase):
    def test_no_exploit_demanding_phrases(self):
        files = _files()
        self.assertGreater(len(files), 50)
        offenders = []
        for f in files:
            text = f.read_text(encoding="utf-8").lower()
            for phrase in FORBIDDEN:
                if phrase in text:
                    offenders.append(f"{f.relative_to(PLUGIN)}: {phrase!r}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
