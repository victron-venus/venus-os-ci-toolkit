#!/usr/bin/env python3
"""Run the toolkit's workflow checks against a consumer tree, from the verified payload.

The consumer no longer carries `workflow_contracts.py` or `actionlint_compat.py`: this
entry runs the toolkit's own copies at the revision `entry/resolve.py` accepted, so the
checker and the rules it enforces can move without a consumer commit and cannot drift
from the toolkit's tested version.
"""

from __future__ import annotations

import argparse
import subprocess  # nosec B404: fixed argv, no shell, no caller-provided command
import sys
from pathlib import Path

MODES = ("layout", "actionlint", "all")


def run(command: list[str], consumer: Path) -> int:
    completed = subprocess.run(  # nosec B603,B607 -- fixed argv, no shell, no caller command
        command, cwd=consumer, text=True, check=False
    )  # NOSONAR: argv is built from the interpreter and fixed toolkit script paths
    return completed.returncode


def checks(toolkit: Path, mode: str) -> list[tuple[str, list[str]]]:
    selected = []
    if mode in ("layout", "all"):
        selected.append(
            ("workflow layout", [sys.executable, str(toolkit / "scripts" / "workflow_contracts.py"), "--workflow-layout"])
        )
    if mode in ("actionlint", "all"):
        selected.append(("actionlint", [sys.executable, str(toolkit / "scripts" / "actionlint_compat.py")]))
    return selected


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consumer", default=".")
    parser.add_argument("--toolkit", required=True)
    parser.add_argument("--mode", choices=MODES, default="all")
    arguments = parser.parse_args(argv)
    consumer = Path(arguments.consumer).resolve()
    toolkit = Path(arguments.toolkit).resolve()
    failures = 0
    for name, command in checks(toolkit, arguments.mode):
        print(f"entry: {name}", flush=True)
        if run(command, consumer) != 0:
            failures += 1
    if failures:
        print(f"entry: {failures} toolkit check(s) failed", file=sys.stderr)
        return 1
    print("entry: toolkit checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
