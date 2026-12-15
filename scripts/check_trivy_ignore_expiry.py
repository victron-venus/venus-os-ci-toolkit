#!/usr/bin/env python3
"""Fail before a reviewed inline Trivy disposition lapses.

A `# trivy:ignore:<check>:exp:<yyyy-mm-dd>` comment is a time-boxed acceptance.
Trivy stops honouring it on that date, so an expired directive turns every
dependent gate red at once: `main` and every open pull request fail on the same
unchanged file, and the failure looks like whichever change happens to run
next. That is a repository-wide outage, not a finding.

This read-only check reads the tracked files where Trivy honours an inline
comment (a Dockerfile, a Terraform file, or a YAML/template file) and fails when
a directive expires within `--min-days` days (14 by default) or already has. An
acceptance dated decades away is a permanent waiver with a date attached, so an
expiration further out than `--max-days` days (730 by default, `0` disables the
cap) is refused as well.
Sources and tests that merely quote a directive are not scanned, so this check
cannot fail on its own documentation. Reporting early keeps the renewal a
scheduled review instead of a merge-window surprise under pressure to merge past
it. An undated directive is refused as well: it would suppress its finding
forever and never come back for review.

A tracked `.trivyignore` is read the same way, except that one line there
suppresses a finding in every scanned file. Any other Trivy ignore file is
refused rather than left unchecked, because the YAML `expired_at` format needs a
parser this check cannot assume before dependencies are installed; refusing
keeps that gap visible.

Exit status is 0 when every disposition keeps enough headroom, 1 when one is
expired, inside the window, malformed, or of an ignore-file format this check
does not read, and 2 when the checkout itself is unreadable.
"""

from __future__ import annotations

import argparse
import datetime
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
DIRECTIVE = "trivy:ignore:"
IGNORE_FILE = ".trivyignore"
SKIP_DIRECTORIES = {".git", ".venv", "node_modules", "__pycache__"}
INLINE_SUFFIXES = {".tf", ".yaml", ".yml", ".tpl"}
MAX_BYTES = 1024 * 1024
DEFAULT_MIN_DAYS = 14
DEFAULT_MAX_DAYS = 730


def tracked_files(root):
    """Return candidate files: the Git index when present, otherwise a walk."""
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=root,
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return sorted(
            path
            for path in root.rglob("*")
            if path.is_file()
            and not SKIP_DIRECTORIES.intersection(
                path.relative_to(root).parts
            )
        )
    names = result.stdout.decode("utf-8", "surrogateescape").split("\0")
    return [root / name for name in names if name]


def candidate(path):
    """Report whether Trivy honours an inline ignore in this file's format."""
    return (
        "dockerfile" in path.name.lower()
        or path.suffix.lower() in INLINE_SUFFIXES
    )


def _directive_fields(tail):
    """Read one directive's check id and optional expiration from its tail."""
    tokens = re.split(r"\s", tail, maxsplit=1)[0].split(":")
    if not tokens[0]:
        return None, None
    expiration = None
    for offset, token in enumerate(tokens[1:], 1):
        if token == "exp" and offset + 1 < len(tokens):
            expiration = tokens[offset + 1]
    return tokens[0], expiration


def directives(text):
    """Yield (line number, check id, expiration) for each inline directive."""
    for number, line in enumerate(text.splitlines(), 1):
        position = 0
        while True:
            index = line.find(DIRECTIVE, position)
            if index < 0:
                break
            position = index + len(DIRECTIVE)
            check, expiration = _directive_fields(line[position:])
            if check is not None:
                yield number, check, expiration


def ignore_file_entries(text):
    """Yield (line number, identifier, expiration) from a .trivyignore."""
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        expiration = next(
            (field[4:] for field in fields[1:] if field.startswith("exp:")),
            None,
        )
        yield number, fields[0], expiration


def _parse_expiration(expiration):
    """Read an expiration date, rejecting the lenient forms Trivy ignores."""
    try:
        expires = datetime.date.fromisoformat(expiration)
    except ValueError:
        return None
    # fromisoformat is lenient ("2026-2-3", "20260203"); Trivy is not.
    if str(expires) != expiration:
        return None
    return expires


def _disposition_problem(where, check, expiration, today, min_days, max_days):
    """Return one message for a disposition, or None when it keeps headroom."""
    if expiration is None:
        return (
            f"{where}: {check} has no exp:<yyyy-mm-dd>; an undated "
            "disposition would never come back for review. Give it a reviewed "
            "expiry, or repair the finding so the directive can go"
        )
    expires = _parse_expiration(expiration)
    if expires is None:
        return (
            f"{where}: {check} has an invalid expiration "
            f"{expiration!r}; write exp:<yyyy-mm-dd>"
        )
    remaining = (expires - today).days
    if remaining < 0:
        # Trivy stops honouring the directive on its own date, so this is the day
        # the accepted finding comes back fatal with nothing in the file changed.
        # The message says when it lapsed, in days rather than a negative
        # "-N days left", and what renews or retires it.
        return (
            f"{where}: {check} expired on {expiration} "
            f"({-remaining} day(s) ago, minimum {min_days} days of headroom); "
            "the finding it accepted is unsuppressed again, so every gate that "
            "scans this file fails on the unchanged file. Renew it with a fresh "
            "review of the finding and a new exp:<yyyy-mm-dd>, or repair the "
            "finding and delete the directive"
        )
    if remaining < min_days:
        return (
            f"{where}: {check} expires on {expiration} "
            f"({remaining} days left, minimum {min_days}); renew it with a fresh "
            "review of the finding before that date, or repair the finding and "
            "delete the directive"
        )
    if max_days and remaining > max_days:
        return (
            f"{where}: {check} is accepted until {expiration}, "
            f"{remaining} days away, beyond the {max_days}-day maximum; "
            "a dated acceptance must return for review sooner. Re-review it for "
            "a nearer date rather than accepting the same risk for years"
        )
    return None


def _file_problems(path, relative, today, min_days, max_days):
    """Return the messages and reviewed count of one candidate file."""
    ignore_file = path.name == IGNORE_FILE
    if not ignore_file and path.name.startswith(IGNORE_FILE):
        return [
            f"{relative}: only a plain .trivyignore is expiry-checked; a "
            "YAML or other Trivy ignore file is refused rather than left "
            "unchecked. Keep the disposition inline or as `.trivyignore` "
            "entries with exp:<yyyy-mm-dd>"
        ], 0
    if not ignore_file and not candidate(path):
        return [], 0
    try:
        data = path.read_bytes()
    except OSError as error:
        return [f"{relative} could not be read: {error}"], 0
    if len(data) > MAX_BYTES or b"\0" in data[:8192]:
        return [], 0
    text = data.decode("utf-8", "replace")
    entries = ignore_file_entries(text) if ignore_file else directives(text)
    return _review_entries(relative, entries, today, min_days, max_days)


def _review_entries(relative, entries, today, min_days, max_days):
    """Review one file's dispositions, counting the dated ones."""
    problems = []
    reviewed = 0
    for number, check, expiration in entries:
        if expiration is not None:
            reviewed += 1
        message = _disposition_problem(
            f"{relative}:{number}", check, expiration, today, min_days, max_days
        )
        if message is not None:
            problems.append(message)
    return problems, reviewed


def problems_in(root, today, min_days, max_days=DEFAULT_MAX_DAYS):
    """Return one message per disposition that is expired, near or far out."""
    problems = []
    reviewed = 0
    for path in tracked_files(root):
        relative = path.relative_to(root).as_posix()
        file_problems, file_reviewed = _file_problems(
            path, relative, today, min_days, max_days
        )
        problems.extend(file_problems)
        reviewed += file_reviewed
    return problems, reviewed


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--root", type=Path, default=ROOT, help="checkout to inspect"
    )
    parser.add_argument(
        "--today",
        type=datetime.date.fromisoformat,
        default=None,
        help="evaluation date in yyyy-mm-dd (default: today, UTC)",
    )
    parser.add_argument(
        "--min-days",
        type=int,
        default=DEFAULT_MIN_DAYS,
        help="required days between review and expiry (default: 14)",
    )
    parser.add_argument(
        "--max-days",
        type=int,
        default=DEFAULT_MAX_DAYS,
        help="refuse an expiry further out than this (default: 730, 0 disables)",
    )
    args = parser.parse_args(argv)
    if args.min_days < 0:
        parser.error("--min-days must not be negative")
    if args.max_days < 0 or 0 < args.max_days < args.min_days:
        parser.error("--max-days must be 0 (no cap) or at least --min-days")
    today = args.today or datetime.datetime.now(datetime.timezone.utc).date()
    try:
        problems, reviewed = problems_in(
            args.root.resolve(), today, args.min_days, args.max_days
        )
    except OSError as error:
        print(
            "trivy dispositions could not be read: " + str(error),
            file=sys.stderr,
        )
        return 2
    for problem in problems:
        print("trivy ignore expiry: " + problem, file=sys.stderr)
    if problems:
        print(
            "Renew or remove each disposition above in review; never extend it "
            "without recording why the accepted risk is unchanged.",
            file=sys.stderr,
        )
        return 1
    print(
        f"{reviewed} reviewed Trivy dispositions keep at least "
        f"{args.min_days} days of headroom."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
