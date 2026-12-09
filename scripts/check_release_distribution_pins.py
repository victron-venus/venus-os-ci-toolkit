#!/usr/bin/env python3
"""Reject stale compact-distribution pins before the release suite runs.

The delta pins the reviewed bytes of every toolkit source it ships. When a
toolkit edit lands without a matching successor layer, consumers cannot be
rendered and CI fails minutes later. This check reads only the working tree
and reports every stale pin in one run.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import release_distribution_migration as migration  # noqa: E402

HINT = "add a successor layer to scripts/release_distribution_delta.json for this file"


def latest_addition_digest(entry: dict) -> str:
    """Return the newest accepted digest of one copied addition."""
    copy_layers = entry.get("copy_successor_layers", [])
    if copy_layers:
        return copy_layers[-1]["after_sha256"]
    if entry.get("successor_layers"):
        return entry["successor_layers"][-1]["after_sha256"]
    return entry["after_sha256"]


def expected_source_pin(entry: dict) -> str:
    """Resolve the reviewed source pin with the shipped-test precedence."""
    production_layers = entry.get("successor_layers", [])
    production_base = (
        production_layers[-1]["after_sha256"] if production_layers else entry["after_sha256"]
    )
    overlay = next(
        (group for group in reversed(entry.get("test_only_overlay_successors", []))
         if group.get("base_sha256") == production_base),
        None,
    )
    independent_layers = entry.get("test_only_successor_layers", [])
    if entry.get("copy_successor_layers"):
        return entry["copy_successor_layers"][-1].get("canonical_source_sha256")
    if overlay:
        return overlay["layers"][-1].get("canonical_source_sha256")
    if independent_layers and independent_layers[0].get("before_sha256") == production_base:
        return independent_layers[-1].get("canonical_source_sha256")
    if production_layers:
        return production_layers[-1].get("canonical_source_sha256")
    return entry["canonical_source_sha256"]


def vendored_text(canonical_source: str, source: bytes) -> str:
    """Convert canonical bytes to the exact vendored consumer text."""
    text = source.decode("utf-8")
    if canonical_source.startswith("tests/"):
        text = text.replace("Path(__file__).parents[1]", "Path(__file__).parents[2]")
        text = text.replace(
            "Path(__file__).resolve().parents[1]",
            "Path(__file__).resolve().parents[2]",
        )
    if canonical_source.endswith(".py"):
        lines = text.splitlines(keepends=True)
        offset = 1 if lines and lines[0].startswith("#!") else 0
        lines.insert(offset, migration.HEADER)
        text = "".join(lines)
    return text


def fragment_problems(name: str, text: str, layers, source_pin: str) -> list[str]:
    """Report reviewed fragments that no longer occur exactly once."""
    problems = []
    for layer in layers:
        if layer.get("canonical_source_sha256") != source_pin:
            continue
        for fragment in layer.get("canonical_fragments", []):
            if text.count(fragment) != 1:
                problems.append(
                    f"stale fragment: {name}: reviewed fragment is missing or not unique; {HINT}"
                )
    return problems


def entry_problems(name: str, entry: dict) -> list[str]:
    """Report every stale pin or fragment of one delta entry."""
    if not migration.destination(name):
        return [f"invalid destination: {name}: outside scripts/tests/docs"]
    if entry.get("before_sha256") is None:
        actual = migration.digest(migration.canonical_copy(entry))
        expected = latest_addition_digest(entry)
        if actual != expected:
            return [f"stale pin: {name}: expected {expected}, actual {actual}; {HINT}"]
        return []
    source = (ROOT / entry["canonical_source"]).read_bytes()
    actual = migration.digest(source)
    expected = expected_source_pin(entry)
    if actual != expected:
        return [f"stale pin: {name}: expected {expected}, actual {actual}; {HINT}"]
    if name == "docs/release-workflow.md":
        return []
    text = vendored_text(entry["canonical_source"], source)
    problems = []
    if not entry.get("successor_layers"):
        for hunk in entry["hunks"]:
            for fragment in hunk.get("canonical_fragments", [hunk["after"]]):
                if text.count(fragment) != 1:
                    problems.append(
                        f"stale fragment: {name}: reviewed fragment is missing or not unique; {HINT}"
                    )
    problems.extend(fragment_problems(name, text, entry.get("successor_layers", []), actual))
    problems.extend(
        fragment_problems(name, text, entry.get("test_only_successor_layers", []), actual)
    )
    for group in entry.get("test_only_overlay_successors", []):
        problems.extend(fragment_problems(name, text, group["layers"], actual))
    return problems


def check() -> list[str]:
    """Return every problem in the reviewed delta for the current tree."""
    specification = migration.load_specification()
    problems = []
    for name, entry in specification["files"].items():
        problems.extend(entry_problems(name, entry))
    return problems


def main() -> int:
    """Print all stale pins; never write to the working tree."""
    try:
        problems = check()
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f"release pins: {error}", file=sys.stderr)
        return 1
    if problems:
        for problem in problems:
            print(problem)
        return 1
    print("release pins: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
