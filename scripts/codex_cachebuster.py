#!/usr/bin/env python3
"""Bump the Codex cachebuster of a built plugin: `<semver>+codex.<UTC timestamp>`.

Codex caches an installed plugin by its manifest version, so reinstalling an
unchanged version is a no-op. Only the dist copy is rewritten; the authored
harness/codex/plugin.json stays a clean semver.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "build"))
from codex_manifest import SEMVER_RE  # noqa: E402

MANIFEST = Path(".codex-plugin") / "plugin.json"


def bumped_version(version: str, now: datetime) -> str:
    base = version.split("+", 1)[0]
    new = f"{base}+codex.{now.strftime('%Y%m%d%H%M%S')}"
    if SEMVER_RE.fullmatch(new) is None:
        raise ValueError(f"not a semver version: {version!r}")
    return new


def bump(plugin_dir: Path, now: datetime | None = None) -> str:
    path = plugin_dir / MANIFEST
    data = json.loads(path.read_text(encoding="utf-8"))
    data["version"] = bumped_version(data["version"], now or datetime.now(timezone.utc))
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return data["version"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("plugin_dir", type=Path, help="bundle plugin dir holding .codex-plugin/plugin.json")
    args = parser.parse_args(argv)
    try:
        version = bump(args.plugin_dir)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
