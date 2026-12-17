#!/usr/bin/env python3
"""Complete a toolkit upgrade as one pin move, or refuse to publish it.

A toolkit revision is written in more than one place in a consumer: the `uses:`
refs and `with.toolkit-ref` inputs a dependency bot can see, the policy fields
the renderer reads (`fuzzing`, `coverage`, `runner_ladder`), the record the drift
gate compares against (`versioning.toolkit_revision`), and the generated files
whose names carry the revision. A bot moves a subset, so an uncompleted upgrade
lands a tree that calls one revision while the policy records another and the
drift gate refuses the pull request.

This is the missing half of that upgrade. It runs the toolkit's own renderer
from the tree at the revision the branch calls, then derives the record from the
pins the render wrote, and finally runs the drift check itself. Nothing here
rewrites a pin by hand: a branch this task cannot complete is reverted to the
state the bot produced and the task fails, so a half-moved pin never reaches a
pull request as a proposed change.
"""

from __future__ import annotations

import argparse
import json
import subprocess  # nosec B404 - fixed argument vectors, never shell text
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import install_release  # pylint: disable=wrong-import-position
import source_revision  # pylint: disable=wrong-import-position

TOOLKIT_ROOT = Path(__file__).resolve().parents[1]
TOOLKIT_REPOSITORY = install_release.TOOLKIT_REPOSITORY
POLICY_FILE = install_release.POLICY_FILE
WORKFLOWS = install_release.WORKFLOWS
LOCK_FILE = ".github/ci-toolkit-workflows.lock.json"


class Refused(Exception):
    """The upgrade cannot be made whole; the caller reverts and fails."""


def git(root: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    """Run one git query in the consumer checkout."""
    return subprocess.run(  # nosec B603, B607 - fixed argv without a shell
        ["git", "-C", str(root), *arguments], capture_output=True, text=True, check=False,
    )


def dirty_paths(root: Path) -> list[str]:
    """Return every path the checkout reports as changed, deleted or untracked."""
    status = git(root, "status", "--porcelain", "-z")
    if status.returncode != 0:
        raise Refused("This consumer is not a git checkout: " + status.stderr.strip())
    names = []
    for entry in status.stdout.split("\0"):
        if len(entry) < 4:
            continue
        # A rename reports both paths; the second record holds the source.
        names.append(entry[3:].strip())
    return [name for name in names if name]


def snapshot(root: Path) -> dict[str, tuple[bytes, int] | None]:
    """Record what the checkout already held, so a refused task can restore it.

    The bot's own edits are in the working tree before this task runs and are not
    ours to undo: restoring the whole checkout with git would delete them too.
    """
    saved: dict[str, tuple[bytes, int] | None] = {}
    for name in dirty_paths(root):
        path = root / name
        saved[name] = (path.read_bytes(), path.stat().st_mode) if path.is_file() else None
    return saved


def restore_one(root: Path, name: str, saved: dict[str, tuple[bytes, int] | None]) -> bool:
    """Return one path to what the bot left: its own bytes, else the committed blob."""
    path = root / name
    if name in saved:
        entry = saved[name]
        if entry is None:
            if not path.exists():
                return False
            path.unlink()
            return True
        contents, mode = entry
        if path.is_file() and path.read_bytes() == contents:
            return False
        path.write_bytes(contents)
        path.chmod(mode)
        return True
    if git(root, "cat-file", "-e", "HEAD:" + name).returncode == 0:
        git(root, "checkout", "--", name)
    elif path.exists():
        path.unlink()
    return True


def restore(root: Path, saved: dict[str, tuple[bytes, int] | None]) -> list[str]:
    """Return every path this task touched to the state the bot left behind."""
    return [name for name in dirty_paths(root) if restore_one(root, name, saved)]


def policy_of(consumer: Path) -> dict:
    """Read the consumer's policy, or say why there is nothing to complete."""
    path = consumer / POLICY_FILE
    if not path.is_file():
        raise Refused("No " + POLICY_FILE + ": this repository vendors the toolkit "
                      "without a release policy, so there is no record to complete")
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise Refused("Unreadable policy: " + str(error)) from error
    if not isinstance(policy, dict):
        raise Refused("The policy is not a JSON object")
    return policy


def proposed_revision(consumer: Path) -> str | None:
    """Return the one revision the upgrade proposes, refusing an ambiguous tree.

    Two revisions describe two renders, so a branch that names both says nothing
    about which move the bot intended and no single record can be true for it.
    """
    pins = install_release.workflow_pins(consumer)
    if not pins:
        return None
    if len(pins) > 1:
        raise Refused(
            "The workflows name more than one toolkit revision (" +
            ", ".join(sorted(pins)) + "), so no single record describes this tree: "
            "align the call sites with a render before the revision can move as a unit"
        )
    return pins.pop()


def run(command: list[str], consumer: Path) -> None:
    """Run one reviewed toolkit command in the consumer, failing on any refusal."""
    completed = subprocess.run(  # nosec B603 - reviewed argv without a shell
        command, cwd=consumer, capture_output=True, text=True, timeout=1800, check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise Refused(" ".join(command[1:3]) + " refused: " + detail)


def complete(consumer: Path) -> list[str]:
    """Make one pin move whole, or refuse; return the paths it changed."""
    if not (consumer / WORKFLOWS).is_dir():
        return []
    if not (consumer / POLICY_FILE).is_file():
        return []
    policy = policy_of(consumer)
    if policy.get("repository") == TOOLKIT_REPOSITORY:
        # The toolkit's own pins are rendered with the toolkit's own queue.
        return []
    proposed = proposed_revision(consumer)
    if proposed is None:
        return []
    running = source_revision.current(TOOLKIT_ROOT)
    if running != proposed:
        raise Refused(
            "This task renders with the toolkit at " + str(running) +
            ", but the upgrade moves to " + proposed +
            ": the renderer must be the revision it records, so run the task from " +
            proposed
        )
    renderer = TOOLKIT_ROOT / "scripts" / "install_release.py"
    before = snapshot(consumer)
    try:
        run([sys.executable, str(renderer), str(consumer)], consumer)
        run([sys.executable, str(renderer), str(consumer), "--record-revision"], consumer)
        recorded = install_release.recorded_revision(consumer)
        if recorded != proposed:
            raise Refused(
                "The render left the policy recording " + str(recorded) + " rather than " +
                proposed + ": the policy does not own this pin, so the move cannot be "
                "completed as a unit"
            )
        if (consumer / LOCK_FILE).is_file():
            vendor = TOOLKIT_ROOT / "scripts" / "vendor_workflows.py"
            run([sys.executable, str(vendor), str(consumer),
                 "--toolkit-repository", str(TOOLKIT_ROOT)], consumer)
        run([sys.executable, str(renderer), str(consumer), "--vendored-check", "--check"], consumer)
        if (consumer / LOCK_FILE).is_file():
            run([sys.executable, str(vendor), str(consumer),
                 "--toolkit-repository", str(TOOLKIT_ROOT), "--check"], consumer)
    except Refused:
        restore(consumer, before)
        raise
    changed = dirty_paths(consumer)
    if any(not name.startswith(("docs/", "scripts/", "tests/")) and name != POLICY_FILE
           and not name.startswith(".github/") for name in changed):
        restore(consumer, before)
        raise Refused("The render wrote outside the files this task may commit: " +
                      ", ".join(sorted(changed)))
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("consumer", nargs="?", type=Path, default=Path("."),
                        help="the repository checkout the upgrade updates (default: .)")
    args = parser.parse_args()
    consumer = args.consumer.resolve()
    try:
        changed = complete(consumer)
    except Refused as error:
        print("Refused: " + str(error), file=sys.stderr)
        return 1
    if not changed:
        print("No toolkit pin to complete in " + str(consumer))
        return 0
    print("Completed the toolkit pin at " + str(install_release.recorded_revision(consumer)) +
          "; changed " + ", ".join(sorted(changed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
