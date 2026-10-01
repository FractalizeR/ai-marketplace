"""Stand-in for `bin/console` of the `symfony_vendor_entry/project` fixture.

Usage (as a recon `--console-cmd`): fake_console.py [env=<env>] <console args...>

Serves `debug:router --format=json` from `debug_router.json` and
`debug:config <alias> --format=json` from `<alias>.json` next to this file; an
alias without a file answers like an unregistered bundle (exit 1).
`debug:container --parameter=kernel.environment` answers <env> (default
`prod`); any other command prints `{}`. Refuses `--resolve-env`: recon must
never ask for resolved env values.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main(argv: list[str]) -> int:
    env = "prod"
    if argv and argv[0].startswith("env="):
        env, argv = argv[0][len("env="):], argv[1:]
    if "--resolve-env" in argv:
        print("fake_console: --resolve-env is forbidden", file=sys.stderr)
        return 2
    cmd = argv[0] if argv else "list"
    if cmd == "debug:router":
        sys.stdout.write((HERE / "debug_router.json").read_text(encoding="utf-8"))
        return 0
    if cmd == "debug:config":
        path = HERE / f"{argv[1]}.json"
        if not path.is_file():
            print(f'There is no extension able to load the configuration for "{argv[1]}".',
                  file=sys.stderr)
            return 1
        sys.stdout.write(path.read_text(encoding="utf-8"))
        return 0
    if cmd == "debug:container" and "--parameter=kernel.environment" in argv:
        print(json.dumps({"kernel.environment": env}))
        return 0
    print("{}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
