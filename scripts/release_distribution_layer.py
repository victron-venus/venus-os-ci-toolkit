#!/usr/bin/env python3
"""Build one compact-delta successor layer from a postimage and its source.

The layer is reproducible. The script checks the previous postimage digest
against the recorded chain, renders the current canonical source with the same
vendoring rules as the migration, derives line hunks, and proves that the hunks
rebuild the new postimage exactly. It never writes the delta.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import release_distribution_migration as migration  # noqa: E402
from check_release_distribution_pins import vendored_text  # noqa: E402

MERGE_GAP = 3
DEFINITION = re.compile(r"^(?:async )?def (\w+)|^class (\w+)")


def digest(text: str | bytes) -> str:
    """Return the sha256 digest of text or bytes."""
    data = text.encode("utf-8") if isinstance(text, str) else text
    return hashlib.sha256(data).hexdigest()


def current_postimage(entry: dict) -> str:
    """Return the latest recorded consumer postimage digest."""
    layers = entry.get("successor_layers", [])
    return layers[-1]["after_sha256"] if layers else entry["after_sha256"]


def current_source_pin(entry: dict) -> str:
    """Return the canonical source digest pinned by the latest layer."""
    layers = entry.get("successor_layers", [])
    return layers[-1].get("canonical_source_sha256") if layers else entry["canonical_source_sha256"]


def change_regions(before_lines, after_lines, matcher, merge_gap: int = MERGE_GAP):
    """Group changed lines, joining regions with a short equal run between them."""
    regions = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        if (regions and i1 - regions[-1][1] < merge_gap and j1 - regions[-1][3] < merge_gap):
            start, _, begin, _ = regions[-1]
            regions[-1] = (start, i2, begin, j2)
        else:
            regions.append((i1, i2, j1, j2))
    return regions


def grow_region(region, before_lines, after_lines, before_text: str) -> dict:
    """Expand one region through equal lines until its preimage is unique."""
    start, end, begin, finish = region
    while True:
        fragment = "".join(before_lines[start:end])
        if fragment and before_text.count(fragment) == 1:
            return {"before": fragment, "after": "".join(after_lines[begin:finish])}
        grew = False
        if start > 0 and begin > 0 and before_lines[start - 1] == after_lines[begin - 1]:
            start -= 1
            begin -= 1
            grew = True
        if end < len(before_lines) and finish < len(after_lines):
            if before_lines[end] == after_lines[finish]:
                end += 1
                finish += 1
                grew = True
        if not grew:
            raise ValueError("Changed region has no unique line context")


def build_hunks(before: str, after: str) -> list[dict]:
    """Return ordered line hunks that rebuild after from before."""
    before_lines = before.splitlines(keepends=True)
    after_lines = after.splitlines(keepends=True)
    matcher = difflib.SequenceMatcher(None, before_lines, after_lines, autojunk=False)
    hunks = [
        grow_region(region, before_lines, after_lines, before)
        for region in change_regions(before_lines, after_lines, matcher)
    ]
    if not hunks:
        raise ValueError("Source renders to the recorded postimage; there is no layer to build")
    source = before
    for hunk in hunks:
        if source.count(hunk["before"]) != 1:
            raise ValueError("Hunk preimage is no longer unique")
        source = source.replace(hunk["before"], hunk["after"], 1)
    if digest(source) != digest(after):
        raise ValueError("Hunks do not rebuild the new postimage")
    return hunks


def canonical_fragments(hunks: list[dict], source_text: str) -> list[str]:
    """Name the reviewed definitions that the changed lines touch."""
    fragments = []
    for hunk in hunks:
        for line in hunk["after"].splitlines():
            match = DEFINITION.match(line)
            if not match:
                continue
            fragment = ("def " if match.group(1) else "class ") + (match.group(1) or match.group(2))
            if fragment not in fragments and source_text.count(fragment) == 1:
                fragments.append(fragment)
    return fragments


def layer_for(name: str, previous: str, source: bytes, entry: dict) -> dict:
    """Return a checked successor layer for one postimage and source pair."""
    expected = current_postimage(entry)
    if digest(previous) != expected:
        raise ValueError(
            "Previous postimage does not match the recorded chain: "
            f"{name}: expected {expected}, actual {digest(previous)}"
        )
    after = vendored_text(entry["canonical_source"], source)
    if digest(after) == expected:
        raise ValueError("Source already renders to the recorded postimage: " + name)
    hunks = build_hunks(previous, after)
    return {
        "before_sha256": expected,
        "after_sha256": digest(after),
        "canonical_source_before_sha256": current_source_pin(entry),
        "canonical_source_sha256": digest(source),
        "hunks": hunks,
        "canonical_fragments": canonical_fragments(hunks, after),
    }


def parse_arguments(argv):
    """Read the file name, the previous postimage and the source override."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--name", required=True, help="delta file name, for example scripts/publish_verified.py")
    parser.add_argument("--previous", required=True, type=Path, help="previous consumer postimage")
    parser.add_argument("--source", type=Path, help="canonical source to render instead of the working tree")
    parser.add_argument("--output", type=Path, help="write the layer JSON here instead of stdout")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    """Build one layer and print or write it; never edit the delta."""
    arguments = parse_arguments(argv)
    try:
        specification = migration.load_specification()
        entry = specification["files"][arguments.name]
        source_path = arguments.source or ROOT / entry["canonical_source"]
        layer = layer_for(
            arguments.name,
            arguments.previous.read_text(encoding="utf-8"),
            source_path.read_bytes(),
            entry,
        )
    except (KeyError, ValueError, OSError) as error:
        print(f"release layer: {error}", file=sys.stderr)
        return 1
    text = json.dumps(layer, indent=2, ensure_ascii=False) + "\n"
    if arguments.output:
        arguments.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
