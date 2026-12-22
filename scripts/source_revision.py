#!/usr/bin/env python3
"""Name the revision a toolkit tree came from, whether a checkout or an archive.

A released source archive is exactly what a consumer unpacks, and it is not a
checkout: `git rev-parse` has nothing to answer with there, so a render taken
inside one cannot name what it came from and must refuse (`#813`). The packager
therefore states the revision it built from as `SOURCE_REVISION` beside
`SOURCE_VERSION`, and the renderer reads that when the tree is not a checkout.
One module owns both sides so the name the archive writes and the name a render
reads cannot drift apart.
"""

from __future__ import annotations

import os
import re
# Subprocess calls below use argument vectors with shell=False.
import subprocess  # nosec B404
from pathlib import Path

MEMBER = "SOURCE_REVISION"
VERSION = "SOURCE_VERSION"
SHA = re.compile(r"[0-9a-f]{40}")
VERSION_STRING = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
VERSION_TAG = re.compile(r"v[0-9][0-9A-Za-z.+-]*")
# git reads these before it reads `-C`, so a caller that has them set - a hook, a
# wrapper, a nested git command - would have every answer here describe its
# repository instead of the one this component names.
SELECTORS = ("GIT_DIR", "GIT_WORK_TREE")


def environment() -> dict[str, str]:
    """Return the caller's environment without the selectors that redirect git."""
    return {name: value for name, value in os.environ.items() if name not in SELECTORS}


def recorded(root: Path) -> str | None:
    """Return the revision an unpacked archive states, or None when it states none."""
    path = Path(root) / MEMBER
    if path.is_symlink() or not path.is_file():
        return None
    try:
        revision = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return revision if SHA.fullmatch(revision) else None


def checkout(root: Path) -> str | None:
    """Return this checkout's own commit, or None when git cannot name it."""
    try:
        completed = subprocess.run(  # nosec B603, B607 -- fixed argv without a shell
            ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
            check=True, capture_output=True, text=True, timeout=30, env=environment(),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    revision = completed.stdout.strip()
    return revision if SHA.fullmatch(revision) else None


def current(root: Path) -> str | None:
    """Return the revision this tree is, preferring the checkout it renders from.

    A checkout is authoritative about itself: its working tree may already
    differ from the commit that carries its name, and only git knows which
    commit that is. An archive can only answer with the revision it was built
    from, which is the same answer for a tree that was unpacked and never
    touched.
    """
    return checkout(root) or recorded(root)


def version_string(root: Path) -> str | None:
    """Return the version this tree says it is building toward, or None."""
    path = Path(root) / VERSION
    if path.is_symlink() or not path.is_file():
        return None
    try:
        value = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return value if VERSION_STRING.fullmatch(value) else None


def version_key(tag: str) -> tuple:
    """Order two version tags numerically, so `v0.1.10` follows `v0.1.9`."""
    return tuple((0, int(part), "") if part.isdigit() else (1, 0, part)
                 for part in re.split(r"[.+-]", tag.removeprefix("v")) if part)


def version_tag(root: Path, revision: str) -> str | None:
    """Return the exact version tag this checkout carries on a revision, if any."""
    if not SHA.fullmatch(revision):
        return None
    try:
        completed = subprocess.run(  # nosec B603, B607 -- fixed argv without a shell
            ["git", "-C", str(root), "tag", "--points-at", revision],
            check=True, capture_output=True, text=True, timeout=30, env=environment(),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    tags = [tag for tag in completed.stdout.split() if VERSION_TAG.fullmatch(tag)]
    return max(tags, key=version_key) if tags else None


def comment(root: Path, revision: str) -> str | None:
    """Return the `# v…` comment that truthfully names this revision, or None.

    A pin's comment is read by a machine: Renovate refuses a digest whose comment
    it cannot read as a version, and a comment that names a release the pin is not
    is worse than none, because it reads correct. So the answer is derived rather
    than guessed — the exact version tag on the revision when it has one, and the
    version this tree states it is building toward when it has none (the honest
    answer for a commit between releases, and the only one a source archive can
    give). None means neither could be established, and a caller that would rewrite
    a pin must refuse rather than write a plausible string.
    """
    tag = version_tag(root, revision)
    if tag:
        return "# " + tag
    value = version_string(root)
    return "# v" + value if value else None


def member_bytes(revision: str) -> bytes:
    """Return the exact member content an archive ships for a revision."""
    if not SHA.fullmatch(revision):
        raise ValueError("Source archive needs a full 40-character commit SHA")
    return (revision + "\n").encode("ascii")
