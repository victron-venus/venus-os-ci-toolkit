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

import release_control  # noqa: E402
import release_distribution_migration as migration  # noqa: E402
from check_release_distribution_pins import vendored_text  # noqa: E402

MERGE_GAP = 3
DEFINITION = re.compile(r"^(?:async )?def (\w+)|^class (\w+)")


def digest(text: str | bytes) -> str:
    """Return the sha256 digest of text or bytes."""
    data = text.encode("utf-8") if isinstance(text, str) else text
    return hashlib.sha256(data).hexdigest()


def successor_chain(entry: dict) -> list[dict]:
    """Return the source or copy layer chain the entry advances through."""
    if "successor_layers" in entry:
        return entry["successor_layers"]
    return entry.get("copy_successor_layers", [])


def source_name(entry: dict) -> str:
    """Return the canonical source a copied file or a regular entry reads."""
    if "canonical_source" in entry:
        return entry["canonical_source"]
    return entry["source"]


def source_pin(entry: dict) -> str:
    """Return the recorded digest of the entry's canonical source."""
    if "canonical_source_sha256" in entry:
        return entry["canonical_source_sha256"]
    return entry["source_sha256"]


def production_postimage(entry: dict) -> str:
    """Return the latest recorded production postimage digest."""
    layers = successor_chain(entry)
    return layers[-1]["after_sha256"] if layers else entry["after_sha256"]


def overlay_group(entry: dict) -> dict | None:
    """Return the test-only overlay group that sits on the latest production postimage."""
    production = production_postimage(entry)
    groups = [group for group in entry.get("test_only_overlay_successors", [])
              if group.get("base_sha256") == production]
    return groups[-1] if groups else None


def consumer_postimage(entry: dict) -> str:
    """Return the postimage the consumer holds: production plus its test-only overlay."""
    group = overlay_group(entry)
    return group["layers"][-1]["after_sha256"] if group else production_postimage(entry)


def current_source_pin(entry: dict) -> str:
    """Return the canonical source digest pinned by the latest layer."""
    layers = successor_chain(entry)
    return layers[-1].get("canonical_source_sha256") if layers else source_pin(entry)


def rendered_source(entry: dict, source: bytes) -> str:
    """Render a canonical source with the rules of the entry that owns it."""
    name = source_name(entry)
    if "canonical_source" in entry:
        return vendored_text(name, source)
    return migration.copy_text(name, source).decode("utf-8")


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


def hunks_apply(hunks: list[dict], before: str, after: str) -> bool:
    """Report whether the ordered hunks rebuild after from before."""
    source = before
    for hunk in hunks:
        if source.count(hunk["before"]) != 1:
            return False
        source = source.replace(hunk["before"], hunk["after"], 1)
    return digest(source) == digest(after)


def build_hunks(before: str, after: str) -> list[dict]:
    """Return ordered line hunks that rebuild after from before.

    Regions that disturb a neighbour keep merging until every hunk applies in
    order. Repeated test bodies make a short fragment non-unique, so the merge
    keeps the reviewed text moving instead of failing on duplicate context.
    """
    before_lines = before.splitlines(keepends=True)
    after_lines = after.splitlines(keepends=True)
    matcher = difflib.SequenceMatcher(None, before_lines, after_lines, autojunk=False)
    regions = change_regions(before_lines, after_lines, matcher)
    if not regions:
        raise ValueError("Source renders to the recorded postimage; there is no layer to build")
    while True:
        try:
            hunks = [
                grow_region(region, before_lines, after_lines, before)
                for region in regions
            ]
        except ValueError:
            hunks = None
        if hunks is not None and hunks_apply(hunks, before, after):
            return hunks
        if len(regions) == 1:
            raise ValueError("Changed region cannot be described by unique line hunks")
        regions = merge_regions(regions, hunks, before, after)


def merge_regions(regions, hunks, before: str, after: str):
    """Join the region that breaks the ordered application with its neighbour."""
    if hunks is not None:
        source = before
        for index, hunk in enumerate(hunks):
            if source.count(hunk["before"]) != 1:
                break
            source = source.replace(hunk["before"], hunk["after"], 1)
        else:
            index = len(hunks) - 1
    else:
        index = 0
    start = index if index + 1 < len(regions) else index - 1
    first, second = regions[start], regions[start + 1]
    merged = (min(first[0], second[0]), max(first[1], second[1]),
              min(first[2], second[2]), max(first[3], second[3]))
    return regions[:start] + [merged] + regions[start + 2:]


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


def rebuild_overlay(text: str, group: dict, source: bytes, name: str) -> list[dict]:
    """Replay the reviewed test-only hunks on a new production postimage.

    The reviewed hunks stay byte-identical. Only their chain digests move, so the
    overlay remains the same test change the reviewer accepted.
    """
    layers = []
    for previous in group["layers"]:
        started = text
        for hunk in previous["hunks"]:
            if not hunk.get("before") or text.count(hunk["before"]) != 1:
                raise ValueError("Test-only overlay no longer applies to the new production text: " + name)
            text = text.replace(hunk["before"], hunk["after"], 1)
        rebuilt = {
            "before_sha256": digest(started),
            "after_sha256": digest(text),
            "canonical_source_sha256": digest(source),
            "hunks": previous["hunks"],
        }
        if previous.get("canonical_source_before_sha256"):
            rebuilt["canonical_source_before_sha256"] = previous["canonical_source_before_sha256"]
        if previous.get("source_hunks"):
            rebuilt["source_hunks"] = previous["source_hunks"]
        if previous.get("canonical_fragments"):
            for fragment in previous["canonical_fragments"]:
                if text.count(fragment) != 1:
                    raise ValueError("Test-only overlay fragment is missing or not unique: " + name)
            rebuilt["canonical_fragments"] = previous["canonical_fragments"]
        layers.append(rebuilt)
    return layers


def overlay_embedded(text: str, group: dict) -> bool:
    """Report whether the canonical text already contains the whole overlay."""
    return all(
        hunk.get("after") and text.count(hunk["after"]) == 1
        for layer in group["layers"]
        for hunk in layer["hunks"]
    )


def layer_for(name: str, previous: str, source: bytes, entry: dict) -> dict:
    """Return a checked successor layer for one postimage and source pair.

    A file with test-only overlays keeps a second postimage: production plus the
    reviewed test changes. The returned layer carries that overlay group for the
    new production digest, so the delta keeps both parts in step.
    """
    expected = consumer_postimage(entry)
    if digest(previous) != expected:
        raise ValueError(
            "Previous postimage does not match the recorded chain: "
            f"{name}: expected {expected}, actual {digest(previous)}"
        )
    production = production_postimage(entry)
    group = overlay_group(entry)
    if group is not None:
        try:
            production_before = migration.undo_overlay_layers(previous, group["layers"], name)
        except ValueError as error:
            raise ValueError("Previous postimage cannot lose its test-only overlay: " + str(error)) from error
        if digest(production_before) != production:
            raise ValueError("Previous postimage does not reduce to the recorded production postimage: " + name)
    else:
        production_before = previous
    after = rendered_source(entry, source)
    if group is not None and overlay_embedded(after, group):
        # The canonical source of a file with a test-only overlay can already
        # carry that overlay. Remove it before deriving production hunks, so the
        # reviewed overlay is replayed onto the new production text below.
        after = migration.undo_overlay_layers(after, group["layers"], name)
    if digest(after) == production:
        raise ValueError("Source already renders to the recorded postimage: " + name)
    hunks = build_hunks(production_before, after)
    built = {
        "before_sha256": production,
        "after_sha256": digest(after),
        "canonical_source_before_sha256": current_source_pin(entry),
        "canonical_source_sha256": digest(source),
        "hunks": hunks,
        "canonical_fragments": canonical_fragments(hunks, after),
    }
    if group is not None:
        layers = rebuild_overlay(after, group, source, name)
        built["test_only_overlay_successors"] = [
            {"base_sha256": digest(after), "layers": layers}
        ]
    return built


def confined_output(path: Path) -> Path:
    """Return a write target confined to the working or system temporary directory.

    The output path comes from the command line, so it uses the repository's
    shared review guard instead of a second confinement copy.
    """
    try:
        return release_control.reviewed_path(
            path,
            "Output path",
            must_exist=False,
            scope="working or temporary directory",
        )
    except release_control.ReleaseError as error:
        raise ValueError(str(error)) from error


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
        source_path = arguments.source or ROOT / source_name(entry)
        output = confined_output(arguments.output) if arguments.output else None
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
    if output is not None:
        output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
