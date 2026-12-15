#!/usr/bin/env python3
# Vendored release toolkit; change the toolkit source, then render again.
"""Build release fixtures without rediscovering the single-source rule.

A test that copies committed manifests into a scratch checkout and asks for the
base version reads the declared manifest, which a single-source tree fills with
a placeholder. Fixtures therefore need one of two things, and hand-copying paths
gets both of them wrong sooner or later:

* the committed base, which comes from the authored file when a policy declares
  `version_state` and from the declared manifest otherwise; or
* a checkout whose declared inputs carry a real base, for fixtures that exercise
  the legacy reader or synchronizer, written over proven placeholders so the
  fixture cannot quietly start from a release number.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

try:  # scripts on sys.path, the way the workflows run them
    import version_plan
    import version_state
except ModuleNotFoundError:  # imported as a package member, scripts not on the path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import version_plan
    import version_state

COUNTERS = {"build", "apple-build"}


def committed_base(root, policy):
    """Return the base a tree commits, from the authored file when there is one."""
    return version_state.base_version(Path(root), policy)


def input_paths(policy):
    """Return the authored file and every declared input a fixture must copy."""
    files = version_plan.validate_policy(policy)["files"]
    authored = version_state.state_file(policy)
    declared = {str(item["path"]) for item in files}
    return ([authored] if authored else []) + sorted(declared - {authored})


def copy_inputs(source, destination, policy):
    """Copy the authored file and every declared input into a scratch checkout."""
    source = Path(source).resolve(strict=True)
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    destination = destination.resolve()
    copied = []
    for name in input_paths(policy):
        origin = version_plan._path(source, name)
        if origin.is_symlink() or not origin.is_file():
            raise version_state.VersionStateError(
                f"Version input is not a regular file: {name}"
            )
        target = destination.joinpath(*version_plan._relative(name).parts)
        version_plan.require(
            target.resolve().is_relative_to(destination),
            f"Fixture path must stay inside the scratch checkout: {name}",
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(origin, target)
        copied.append(name)
    return copied


def materialize(root, policy, base):
    """Write a real committed base over the placeholders a scratch checkout carries.

    Counters keep their placeholder: only a frozen plan allocates a build number.
    """
    version_plan.validate_policy(policy)
    version_state.require(
        version_plan.BASE.fullmatch(str(base)) is not None,
        "Fixture base must be strict X.Y.Z",
    )
    root = Path(root).resolve(strict=True)
    written = []
    for declaration in policy["versioning"]["files"]:
        expected = version_state.placeholder(declaration)
        name = declaration["path"]
        path = version_plan._path(root, name)
        raw = path.read_bytes()
        checked, old = version_plan._edit(raw, declaration, expected)
        version_state.require(
            checked == raw and old and all(value == expected for value in old),
            f"Fixture input must carry the placeholder {expected}: {name}",
        )
        if declaration.get("value") in COUNTERS:
            continue
        edited, _ = version_plan._edit(raw, declaration, str(base))
        if edited != raw:
            path.write_bytes(edited)
            written.append(name)
    return written


def main(argv=None):
    """Run one fixture helper command against explicit directories."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("committed-base", "copy", "materialize"):
        command = commands.add_parser(name)
        command.add_argument("--policy", type=Path, default=Path(".release-policy.json"))
    commands.choices["committed-base"].add_argument("--root", type=Path, required=True)
    commands.choices["copy"].add_argument("--source", type=Path, required=True)
    commands.choices["copy"].add_argument("--destination", type=Path, required=True)
    commands.choices["materialize"].add_argument("--root", type=Path, required=True)
    commands.choices["materialize"].add_argument("--base", required=True)
    options = parser.parse_args(argv)
    try:
        policy_root = options.source if options.command == "copy" else options.root
        policy = json.loads((Path(policy_root) / options.policy).read_bytes())
        if options.command == "committed-base":
            result = {"base_version": committed_base(options.root, policy)}
        elif options.command == "copy":
            result = {"copied": copy_inputs(options.source, options.destination, policy)}
        else:
            result = {"materialized": materialize(options.root, policy, options.base)}
        print(json.dumps(result, indent=2))
        return 0
    except (
        version_state.VersionStateError,
        version_plan.VersionError,
        OSError,
        json.JSONDecodeError,
        KeyError,
    ) as error:
        print(f"version-fixture: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
