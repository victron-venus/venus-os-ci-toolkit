"""Apply only reviewed compact-manifest scripts/tests/docs to known consumers.

The delta admits exact whole-file preimages and postimages. It does not refresh
workflows, policy, signing restrictions or a consumer's whole-toolkit revision.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DELTA = Path(__file__).with_name("release_distribution_delta.json")
HEADER = (
    "# Vendored release toolkit; change the toolkit source, then render again.\n"
    "# ruff: noqa\n# mypy: ignore-errors\n# pylint: skip-file\n# fmt: off\n"
)
POLICY = ".release-policy.json"
INVALID_COPIED_SOURCE_SUCCESSOR_CHAIN = "Invalid compact copied-source successor chain: "
INVALID_PREVIOUS_GENERATION = "Invalid compact migration previous generation: "
POSTIMAGE_CHANGED = "Compact migration postimage changed: "
UNKNOWN_PREIMAGE = "Unknown compact migration preimage: "
PARTIAL_BUNDLE = "Partially migrated compact bundle requires explicit review"


def is_sha256(value: object) -> bool:
    """Report whether a value is a lowercase 64-character SHA-256 digest."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def digest(data: bytes) -> str:
    """Hash exact bytes, including consumer headers and line endings."""
    return hashlib.sha256(data).hexdigest()


def _copied_successor_hashes(layers: object, previous: str, name: str) -> list[str]:
    """Validate the exact source-bound postimage chain for copied files."""
    if not isinstance(layers, list):
        raise ValueError(INVALID_COPIED_SOURCE_SUCCESSOR_CHAIN + name)
    accepted = [previous]
    for layer in layers:
        if (not isinstance(layer, dict) or layer.get("before_sha256") != previous or
                not is_sha256(layer.get("after_sha256")) or
                not is_sha256(layer.get("canonical_source_before_sha256")) or
                not is_sha256(layer.get("canonical_source_sha256")) or
                not isinstance(layer.get("source_hunks"), list) or not layer["source_hunks"]):
            raise ValueError(INVALID_COPIED_SOURCE_SUCCESSOR_CHAIN + name)
        previous = layer["after_sha256"]
        accepted.append(previous)
    return accepted


def digest_chain(layers, previous, name, message):
    """Validate predecessor-linked hunk layers and return every digest."""
    accepted = [previous]
    for layer in layers:
        if (not isinstance(layer, dict) or layer.get("before_sha256") != previous or
                not is_sha256(layer.get("after_sha256")) or
                not isinstance(layer.get("hunks"), list) or not layer["hunks"]):
            raise ValueError(message + name)
        previous = layer["after_sha256"]
        accepted.append(previous)
    return accepted


def linked_hunks(layers, previous, name, message):
    """Validate predecessor-linked hunk layers without reading their digests."""
    for layer in layers:
        if (not isinstance(layer, dict) or layer.get("before_sha256") != previous or
                not isinstance(layer.get("hunks"), list) or not layer["hunks"]):
            raise ValueError(message + name)
        previous = layer.get("after_sha256")


def hunk_layers(layers, name, message):
    """Validate unlinked hunk layers that are chained by their own base."""
    for layer in layers:
        if (not isinstance(layer, dict) or not is_sha256(layer.get("after_sha256")) or
                not isinstance(layer.get("hunks"), list) or not layer["hunks"]):
            raise ValueError(message + name)


def destination(name: str) -> bool:
    """Keep every writable destination inside the explicit migration boundary."""
    parts = Path(name).parts
    return (name == Path(name).as_posix() and not Path(name).is_absolute() and ".." not in parts and
            ((name.startswith("scripts/") and name.endswith(".py")) or
             (name.startswith(".github/release-tests/") and name.endswith(".py")) or
             (name.startswith("docs/") and name.endswith(".md"))))


def local_path(directory: Path, name: str) -> Path:
    """Reject symlinks and non-directory parents before reading or staging."""
    root = directory.resolve(strict=True)
    relative = Path(name)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("Invalid compact migration path")
    path = root / relative
    for parent in (path, *path.parents):
        if parent == root:
            break
        if parent.is_symlink():
            raise ValueError("Compact migration rejects file aliases: " + name)
        if parent != path and (not parent.exists() or not parent.is_dir()):
            raise ValueError("Compact migration requires existing directories: " + name)
    return path


def read_optional(directory: Path, name: str) -> bytes | None:
    """Read only bounded, singly linked local regular files."""
    path = local_path(directory, name)
    if not path.exists():
        return None
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1_000_000:
        raise ValueError("Compact migration requires bounded regular files: " + name)
    return path.read_bytes()


def unique_object(pairs):
    """Do not admit duplicate policy or migration keys."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate compact migration JSON key")
        result[key] = value
    return result


def copy_text(name: str, data: bytes) -> bytes:
    """Apply the reviewed copy transformation to one source file.

    A copied test moves its repository root up one level, and every Python copy
    receives the consumer header. Layer building uses the same rules, so a copy
    always renders to the bytes the migration installs.
    """
    source = data.decode("utf-8")
    if name.startswith("tests/"):
        source = source.replace("Path(__file__).parents[1]", "Path(__file__).parents[2]")
        source = source.replace("Path(__file__).resolve().parents[1]", "Path(__file__).resolve().parents[2]")
    if name.endswith(".py"):
        lines = source.splitlines(keepends=True)
        lines.insert(1 if lines and lines[0].startswith("#!") else 0, HEADER)
        source = "".join(lines)
    return source.encode("utf-8")


def canonical_copy(specification: dict) -> bytes:
    """Copy only newly introduced, hash-pinned helper/test/document sources."""
    name = specification["source"]
    if not name.startswith(("scripts/", "tests/", "docs/")):
        raise ValueError("Unsupported compact source inventory")
    data = read_optional(ROOT, name)
    layers = specification.get("successor_layers", [])
    copy_layers = specification.get("copy_successor_layers", [])
    expected_source = specification["source_sha256"]
    if layers:
        expected_source = layers[-1].get("canonical_source_sha256")
    elif copy_layers:
        expected_source = copy_layers[-1].get("canonical_source_sha256")
    if data is None or digest(data) != expected_source:
        raise ValueError("Compact source changed; review migration inventory: " + name)
    return copy_text(name, data)


def overlay_successors(test_layers, test_overlays, production_digests, name):
    """Validate independent test overlays and return them with their bases."""
    hunk_layers(test_layers, name, "Invalid independent compact test successor chain: ")
    overlay_groups = []
    if test_layers:
        base = test_layers[0].get("before_sha256")
        if base not in production_digests:
            raise ValueError("Independent test overlay has an unknown production base: " + name)
        digest_chain(test_layers, base, name, "Invalid independent compact test successor chain: ")
        overlay_groups.append({"base_sha256": base, "layers": test_layers})
    for group in test_overlays:
        if not isinstance(group, dict) or group.get("base_sha256") not in production_digests:
            raise ValueError("Independent test overlay has an unknown production base: " + name)
        group_layers = group.get("layers")
        if not isinstance(group_layers, list) or not group_layers:
            raise ValueError("Invalid independent test overlay successor: " + name)
        digest_chain(
            group_layers, group["base_sha256"], name,
            "Invalid independent test overlay successor chain: ",
        )
        overlay_groups.append({"base_sha256": group["base_sha256"], "layers": group_layers})
    return overlay_groups


def undo_overlay_layers(source, layers, name):
    """Reverse applied overlay hunks back to their recorded preimages."""
    for layer in reversed(layers):
        for hunk in reversed(layer["hunks"]):
            after_hunk = hunk.get("after")
            if not after_hunk or source.count(after_hunk) != 1:
                raise ValueError("Independent test successor cannot be reversed: " + name)
            source = source.replace(after_hunk, hunk["before"], 1)
    return source


def reverse_overlay(before, identity, overlay_groups, name):
    """Undo an already applied independent test overlay to its production base."""
    applied_overlay = None
    matches = []
    for group_index, group in enumerate(overlay_groups):
        for index, layer in enumerate(group["layers"], 1):
            if identity == layer["after_sha256"]:
                matches.append((group_index, index))
    if len(matches) > 1:
        raise ValueError("Ambiguous independent test overlay state: " + name)
    if not matches:
        return before, identity, None
    group_index, applied_generation = matches[0]
    source_before_overlay = undo_overlay_layers(
        before.decode("utf-8"), overlay_groups[group_index]["layers"][:applied_generation], name
    )
    before = source_before_overlay.encode("utf-8")
    identity = digest(before)
    if identity != overlay_groups[group_index]["base_sha256"]:
        raise ValueError("Independent test overlay preimage changed: " + name)
    applied_overlay = (group_index, applied_generation)
    return before, identity, applied_overlay


def successor_generation(entry, identity, layers, previous_generation, name):
    """Locate an accepted successor generation and its required source layer."""
    prior = entry["after_sha256"]
    generation = 0 if identity == prior else None
    for index, layer in enumerate(layers, 1):
        if (not isinstance(layer, dict) or layer.get("before_sha256") != prior or
                not isinstance(layer.get("hunks"), list) or not layer["hunks"]):
            raise ValueError("Invalid compact migration successor chain: " + name)
        prior = layer.get("after_sha256")
        if identity == prior:
            generation = index
    if generation is None:
        raise ValueError(UNKNOWN_PREIMAGE + name)
    successor = None
    if previous_generation is not None:
        # This file advances in the current round. Files that did not
        # gain a layer stay at their latest generation and sit the
        # round out, so only the files that must move are compared.
        successor = generation == len(layers)
    elif layers and generation != len(layers):
        successor = False
    expected = (entry["after_sha256"] if generation == 0 else layers[generation - 1]["after_sha256"])
    return generation, successor, expected


def copied_addition(entry, identity, name):
    """Resolve one copy-layered addition and its successor observation.

    Returns the addition group, whether this consumer is at the latest copy
    generation, the successor observation and the source bytes to install.
    """
    copy_layers = entry.get("copy_successor_layers", [])
    addition_group = entry.get("addition_group", "default")
    if (entry.get("before_sha256") is not None or entry.get("hunks") or
            not isinstance(copy_layers, list) or
            not isinstance(addition_group, str) or not addition_group):
        raise ValueError("Invalid compact migration addition: " + name)
    accepted = _copied_successor_hashes(copy_layers, entry["after_sha256"], name)
    addition_previous = entry.get("previous_after_sha256")
    if addition_previous is not None and addition_previous not in accepted:
        raise ValueError(INVALID_PREVIOUS_GENERATION + name)
    if identity is None:
        return addition_group, False, None, copied_source(
            entry, accepted[-1], name, POSTIMAGE_CHANGED
        )
    if identity not in accepted:
        raise ValueError(UNKNOWN_PREIMAGE + name)
    generation = accepted.index(identity)
    successor = None
    if addition_previous is not None:
        # An addition that gains a copy successor next round sits the
        # round out only while it is already at its latest generation.
        successor = generation == len(copy_layers)
    elif copy_layers and generation != len(copy_layers):
        successor = False
    if generation == len(copy_layers):
        return addition_group, True, successor, None
    return addition_group, generation == len(copy_layers), successor, copied_source(
        entry, accepted[-1], name, "Compact migration copied-source postimage changed: "
    )


def load_specification():
    """Read the reviewed delta inventory and require its exact schema."""
    specification = json.loads(DELTA.read_bytes(), object_pairs_hook=unique_object)
    if (not isinstance(specification, dict) or type(specification.get("schema")) is not int or
            specification["schema"] != 1 or not isinstance(specification.get("files"), dict) or
            not specification["files"]):
        raise ValueError("Invalid compact migration inventory")
    return specification


def compact_consumer(directory: Path, specification: dict) -> bool:
    """Report whether the policy names a consumer the delta still governs.

    Only a reviewed consumer keeps a partial bundle, so only it is compared
    through the compact migration. This reads the declared identity and runs no
    migration validator: the compact render then reports its own policy error
    instead of presenting that error as drift of a whole-render consumer. A
    delta retired with "compact": false leaves the consumer to the full render,
    which compares every rendered file.
    """
    if specification.get("compact") is False:
        return False
    policy_raw = read_optional(directory, POLICY)
    if policy_raw is None:
        return False
    policy = json.loads(policy_raw, object_pairs_hook=unique_object)
    return isinstance(policy, dict) and policy.get("repository") == specification["repository"]


def recorded_revision(directory: Path) -> str | None:
    """Return the toolkit revision the policy records for its vendored files."""
    policy_raw = read_optional(directory, POLICY)
    if policy_raw is None:
        return None
    policy = json.loads(policy_raw, object_pairs_hook=unique_object)
    if not isinstance(policy, dict):
        raise ValueError("Vendored check requires a policy object")
    versioning = policy.get("versioning")
    if versioning is None:
        return None
    if not isinstance(versioning, dict):
        raise ValueError("versioning must be an object")
    revision = versioning.get("toolkit_revision")
    if revision is None:
        return None
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("versioning.toolkit_revision must be a full 40-character commit SHA")
    return revision


def load_policy(directory: Path, specification: dict) -> None:
    """Require the reviewed public promote-bytes consumer policy."""
    policy_raw = read_optional(directory, POLICY)
    if policy_raw is None:
        raise ValueError("Compact migration requires an existing policy")
    policy = json.loads(policy_raw, object_pairs_hook=unique_object)
    if not isinstance(policy, dict):
        raise ValueError("Compact migration requires a policy object")
    versioning = policy.get("versioning")
    if (policy.get("repository") != specification["repository"] or
            policy.get("mode", "release") != "release" or
            policy.get("visibility", "public") != "public" or
            policy.get("ci_execution", "github") != "github" or
            not isinstance(versioning, dict) or type(versioning.get("schema")) is not int or
            versioning["schema"] != 1 or versioning.get("promotion") != "promote-bytes"):
        raise ValueError("Compact migration requires the reviewed public promote-bytes consumer")
    if "stable_distribution" in policy and policy["stable_distribution"] != "rc-payloads-v1":
        raise ValueError("stable_distribution must be rc-payloads-v1 or absent")
    if policy.get("stable_distribution") == "rc-payloads-v1" and policy.get("sign_releases") is True:
        raise ValueError("Compact stable_distribution does not support full-inventory signing")


def check_absent_paths(directory: Path, specification: dict) -> None:
    """Require every declared optional module to be absent."""
    for name in specification.get("absent_paths", []):
        if not destination(name) or read_optional(directory, name) is not None:
            raise ValueError("Compact migration requires reviewed optional-module absence")


def overlay_already_applied(identity, overlay_groups, applied_overlay):
    """Report whether this consumer already sits on the final overlay layer."""
    matching_overlay = [i for i, group in enumerate(overlay_groups)
                        if group["base_sha256"] == identity]
    if not matching_overlay:
        return True
    return bool(applied_overlay and
                applied_overlay[0] == matching_overlay[0] and
                applied_overlay[1] == len(overlay_groups[matching_overlay[0]]["layers"]))


def finish_change(source, layers, start_layer, overlay_groups, applied_overlay, name):
    """Advance one production source through its layers and test overlays."""
    for layer in layers[start_layer:]:
        source = apply_hunk_layer(
            source, layer, name,
            "Compact migration successor context changed: ",
            "Compact migration successor postimage changed: ",
        )
    final_production = digest(source.encode("utf-8"))
    matching_overlay = [i for i, group in enumerate(overlay_groups)
                        if group["base_sha256"] == final_production]
    if len(matching_overlay) > 1:
        raise ValueError("Multiple independent test overlays target one production generation: " + name)
    if matching_overlay:
        group_index = matching_overlay[0]
        overlay_start = (applied_overlay[1] if applied_overlay and applied_overlay[0] == group_index
                         else 0)
        for layer in overlay_groups[group_index]["layers"][overlay_start:]:
            source = apply_hunk_layer(
                source, layer, name,
                "Independent test successor context changed: ",
                "Independent test successor postimage changed: ",
            )
    return source


def check_bundle(states, successor_states, additions, lagging=()) -> None:
    """Refuse a bundle that mixes migrations of different rounds.

    One reviewed successor layer can land alone. The consumer then lags by that
    single layer in one file while every other file already sits on the current
    round, so the bundle advances just that file.
    """
    if len(states) > 1:
        raise ValueError(PARTIAL_BUNDLE)
    if len(successor_states) > 1 and not (
            successor_states == {True, False} and len(lagging) == 1 and
            lagging[0]["lag"] == 1 and
            lagging[0]["previous"] == lagging[0]["layer_before"]):
        raise ValueError(PARTIAL_BUNDLE)
    for group, generations in additions.items():
        check_addition_group(group, generations, states, successor_states)


def check_addition_group(group, generations, states, successor_states) -> None:
    """Refuse an addition group whose files disagree about their round."""
    if any(generations) != all(generations):
        raise ValueError(PARTIAL_BUNDLE)
    if group == "default" and generations and generations[0]:
        # The helpers are installed; only a bundle that mixes original and
        # current files is inconsistent, while a bundle one round behind is
        # exactly the merge-base consumer this delta advances.
        if states != {"current"}:
            raise ValueError(PARTIAL_BUNDLE)
    elif (group == "default" and generations and states == {"current"}
          and successor_states == {True}):
        raise ValueError(PARTIAL_BUNDLE)


def collect_change(directory: Path, name: str, entry: dict, bundle: dict) -> None:
    """Resolve one selected file into the bundle's changes and observations."""
    if not destination(name):
        raise ValueError("Compact migration destination is outside scripts/tests/docs")
    if not is_sha256(entry.get("after_sha256")):
        raise ValueError("Invalid compact migration postimage identity")
    before = read_optional(directory, name)
    if before is None and entry.get("optional"):
        return
    identity = digest(before) if before is not None else None
    if entry.get("addition") is True:
        collect_addition(entry, identity, name, bundle)
        return
    layers, test_layers, test_overlays = successor_inputs(entry, name)
    previous_generation = checked_previous_generation(entry, name)
    production_digests = digest_chain(
        layers, entry["after_sha256"], name, "Invalid compact migration successor chain: "
    )
    if previous_generation is not None and previous_generation not in production_digests:
        raise ValueError(INVALID_PREVIOUS_GENERATION + name)
    overlay_groups = overlay_successors(test_layers, test_overlays, production_digests, name)
    applied_overlay = None
    if before is not None:
        before, identity, applied_overlay = reverse_overlay(
            before, identity, overlay_groups, name
        )
    if entry["before_sha256"] is None:
        collect_absent_change(entry, identity, name, bundle)
        return
    if identity == entry["before_sha256"]:
        collect_original_change(
            before, entry, layers, name, bundle, overlay_groups, applied_overlay
        )
        return
    collect_current_change(
        before, entry, identity, layers, previous_generation, name, bundle,
        overlay_groups, applied_overlay,
    )


def collect_original_change(before, entry, layers, name, bundle, overlay_groups,
                            applied_overlay) -> None:
    """Record one entry still on its reviewed preimage, then its layers."""
    bundle["states"].add("original")
    source = apply_entry_hunks(before, entry, name)
    if layers:
        bundle["successor_states"].add(False)
    source = finish_change(source, layers, 0, overlay_groups, applied_overlay, name)
    checked_change(source, name, bundle)


def collect_current_change(before, entry, identity, layers, previous_generation, name,
                           bundle, overlay_groups, applied_overlay) -> None:
    """Advance one entry already on an accepted postimage through its layers."""
    # A consumer already on an accepted postimage may advance through its
    # successors. One file may lag by one layer; see check_bundle.
    generation, successor, expected = successor_generation(
        entry, identity, layers, previous_generation, name
    )
    bundle["states"].add("current")
    if successor is not None:
        bundle["successor_states"].add(successor)
    if len(layers) - generation > 0:
        bundle["lagging"].append({
            "name": name,
            "lag": len(layers) - generation,
            "previous": previous_generation,
            "layer_before": layers[-1]["before_sha256"],
        })
    if digest(before) != expected:
        raise ValueError("Compact migration successor preimage changed: " + name)
    if generation == len(layers) and overlay_already_applied(
            identity, overlay_groups, applied_overlay):
        return
    source = finish_change(
        before.decode("utf-8"), layers, generation, overlay_groups, applied_overlay, name
    )
    checked_change(source, name, bundle)


def successor_inputs(entry, name):
    """Read the three declared successor lists and require their shape."""
    layers = entry.get("successor_layers", [])
    test_layers = entry.get("test_only_successor_layers", [])
    test_overlays = entry.get("test_only_overlay_successors", [])
    if not isinstance(layers, list):
        raise ValueError("Invalid compact migration successor layers: " + name)
    if (not isinstance(test_layers, list) or not isinstance(test_overlays, list) or
            ((test_layers or test_overlays) and name != ".github/release-tests/test_release_control.py")):
        raise ValueError("Invalid independent compact test successor layers: " + name)
    return layers, test_layers, test_overlays


def checked_previous_generation(entry, name):
    """Read the optional previous generation digest of one entry."""
    previous_generation = entry.get("previous_after_sha256")
    if previous_generation is not None and not is_sha256(previous_generation):
        raise ValueError(INVALID_PREVIOUS_GENERATION + name)
    return previous_generation


def apply_entry_hunks(before, entry, name):
    """Apply one entry's reviewed hunks and require its exact postimage."""
    source = before.decode("utf-8")
    for hunk in entry["hunks"]:
        if not hunk["before"] or source.count(hunk["before"]) != 1:
            raise ValueError("Compact migration hunk context changed: " + name)
        source = source.replace(hunk["before"], hunk["after"], 1)
    if digest(source.encode("utf-8")) != entry["after_sha256"]:
        raise ValueError(POSTIMAGE_CHANGED + name)
    return source


def checked_change(source: str, name: str, bundle: dict) -> None:
    """Record one migration change after it parses as Python."""
    after = source.encode("utf-8")
    if name.endswith(".py"):
        ast.parse(after, filename=name)
    bundle["changes"][name] = after.decode("utf-8")


def collect_addition(entry, identity, name, bundle):
    """Record one copy-layered addition and its successor observation."""
    group, latest, successor, source_bytes = copied_addition(entry, identity, name)
    bundle["additions"].setdefault(group, []).append(latest)
    if successor is not None:
        bundle["successor_states"].add(successor)
    if source_bytes is not None:
        bundle["changes"][name] = source_bytes.decode("utf-8")


def collect_absent_change(entry, identity, name, bundle):
    """Record one absent-path addition by its accepted generation."""
    state, successor, source_bytes = resolve_addition(entry, identity, name)
    bundle["states"].add(state)
    if successor is not None:
        bundle["successor_states"].add(successor)
    if source_bytes is not None:
        bundle["changes"][name] = source_bytes.decode("utf-8")


def render(directory: Path) -> dict[str, str]:
    """Validate the complete selected bundle, then return only known changes."""
    specification = load_specification()
    load_policy(directory, specification)
    check_absent_paths(directory, specification)
    bundle = {
        "states": set(), "successor_states": set(), "additions": {}, "changes": {},
        "lagging": [],
    }
    for name, entry in specification["files"].items():
        collect_change(directory, name, entry, bundle)
    check_bundle(
        bundle["states"], bundle["successor_states"], bundle["additions"], bundle["lagging"],
    )
    return bundle["changes"]


def apply_hunk_layer(source, layer, name, context_message, postimage_message):
    """Apply one reviewed hunk layer, then require its exact postimage."""
    for hunk in layer["hunks"]:
        if not hunk.get("before") or source.count(hunk["before"]) != 1:
            raise ValueError(context_message + name)
        source = source.replace(hunk["before"], hunk["after"], 1)
    if digest(source.encode("utf-8")) != layer["after_sha256"]:
        raise ValueError(postimage_message + name)
    return source


def resolve_addition(entry, identity, name):
    """Resolve one absent-path addition by its accepted generation.

    Returns the migration state, the successor observation and the source bytes
    to install, or None when the consumer already sits on the latest generation.
    """
    if entry.get("test_only_successor_layers") or entry.get("test_only_overlay_successors"):
        raise ValueError("Independent test successors cannot extend additions: " + name)
    copy_layers = entry.get("copy_successor_layers", [])
    addition_layers = entry.get("successor_layers", [])
    accepted = digest_chain(
        addition_layers, entry["after_sha256"], name,
        INVALID_COPIED_SOURCE_SUCCESSOR_CHAIN,
    )
    accepted.extend(_copied_successor_hashes(copy_layers, accepted[-1], name)[1:])
    if identity is None:
        return "original", None, copied_source(entry, accepted[-1], name, POSTIMAGE_CHANGED)
    if identity not in accepted:
        raise ValueError(UNKNOWN_PREIMAGE + name)
    generation = accepted.index(identity)
    successor = None
    addition_previous = entry.get("previous_after_sha256")
    if addition_previous is not None:
        if addition_previous not in accepted:
            raise ValueError(INVALID_PREVIOUS_GENERATION + name)
        successor = generation == len(accepted) - 1
    elif (copy_layers or addition_layers) and generation != len(accepted) - 1:
        successor = False
    if generation == len(accepted) - 1:
        return "current", successor, None
    return "current", successor, copied_source(
        entry, accepted[-1], name, "Compact migration copied-source postimage changed: "
    )


def copied_source(entry, expected, name, message):
    """Copy one reviewed addition and require its exact source bytes."""
    source_bytes = canonical_copy(entry)
    if digest(source_bytes) != expected:
        raise ValueError(message + name)
    if name.endswith(".py"):
        ast.parse(source_bytes, filename=name)
    return source_bytes


def stage(path: Path, data: bytes, mode: int) -> Path:
    """Prepare and fsync one sibling file without replacing its destination."""
    descriptor, name = tempfile.mkstemp(prefix=".release-distribution-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(mode)
        return temporary
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def apply(directory: Path, changes: dict[str, str]) -> None:
    """Stage all files, recheck preimages, replace atomically and roll back errors.

    Filesystem rename is atomic per file. A process crash is not a multi-file
    transaction; mixed states are deliberately rejected by the next invocation.
    """
    if render(directory) != changes:
        raise ValueError("Compact migration inputs changed before staging")
    before, prepared, backups, committed = {}, {}, {}, []
    try:
        stage_changes(directory, changes, before, prepared, backups)
        replace_staged(directory, before, prepared, committed)
    except BaseException:
        rollback(directory, changes, before, backups, committed)
        raise
    finally:
        for temporary in (*prepared.values(), *backups.values()):
            temporary.unlink(missing_ok=True)


def stage_changes(directory, changes, before, prepared, backups) -> None:
    """Write every replacement beside its destination and keep its preimage."""
    for name, source in changes.items():
        path = local_path(directory, name)
        before[name] = read_optional(directory, name)
        if before[name] is not None:
            mode = stat.S_IMODE(path.stat().st_mode)
        else:
            mode = 0o755 if name.endswith(".py") else 0o644
        prepared[name] = stage(path, source.encode("utf-8"), mode)
        if before[name] is not None:
            backups[name] = stage(path, before[name], mode)
    for name, original in before.items():
        if read_optional(directory, name) != original:
            raise ValueError("Compact migration inputs changed during staging")


def replace_staged(directory, before, prepared, committed) -> None:
    """Recheck each preimage and rename its staged replacement into place."""
    for name, temporary in prepared.items():
        if read_optional(directory, name) != before[name]:
            raise ValueError("Compact migration input changed before replacement")
        os.replace(temporary, local_path(directory, name))
        committed.append(name)


def rollback(directory, changes, before, backups, committed) -> None:
    """Restore every replaced file, refusing to hide concurrent drift."""
    for name in reversed(committed):
        if read_optional(directory, name) != changes[name].encode("utf-8"):
            raise ValueError("Compact rollback found concurrent drift; explicit review required") from None
        path = local_path(directory, name)
        if before[name] is None:
            path.unlink()
        else:
            os.replace(backups[name], path)
