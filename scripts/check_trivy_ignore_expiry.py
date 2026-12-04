#!/usr/bin/env python3
"""Fail before a reviewed inline Trivy disposition lapses.

A `# trivy:ignore:<check>:exp:<yyyy-mm-dd>` comment is a time-boxed acceptance.
Trivy stops honouring it on that date, so an expired directive turns every
dependent gate red at once: `main` and every open pull request fail on the same
unchanged file, and the failure looks like whichever change happens to run
next. That is a repository-wide outage, not a finding.

This read-only check reads the tracked files where Trivy honours an inline
comment (a Dockerfile, a Terraform file, or a YAML/template file) and fails when
a directive expires within `--min-days` days (14 by default) or already has.
Sources and tests that merely quote a directive are not scanned, so this check
cannot fail on its own documentation. Reporting early keeps the renewal a
scheduled review instead of a merge-window surprise under pressure to merge past
it. Directives without `exp:` are not reviewed here.

Exit status is 0 when every disposition keeps enough headroom, 1 when one is
expired, inside the window, or malformed, and 2 when the checkout is unreadable.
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
SKIP_DIRECTORIES = {".git", ".venv", "node_modules", "__pycache__"}
INLINE_SUFFIXES = {".tf", ".yaml", ".yml", ".tpl"}
MAX_BYTES = 1024 * 1024
DEFAULT_MIN_DAYS = 14
ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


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
    if "dockerfile" in path.name.lower():
        return True
    return path.suffix.lower() in INLINE_SUFFIXES


def directives(text):
    """Yield (line number, check id, expiration) for each inline directive."""
    for number, line in enumerate(text.splitlines(), 1):
        position = 0
        while True:
            index = line.find(DIRECTIVE, position)
            if index < 0:
                break
            position = index + len(DIRECTIVE)
            tokens = re.split(r"\s", line[position:], maxsplit=1)[0].split(":")
            if not tokens[0]:
                continue
            expiration = None
            for offset, token in enumerate(tokens[1:], 1):
                if token == "exp" and offset + 1 < len(tokens):
                    expiration = tokens[offset + 1]
            yield number, tokens[0], expiration


def problems_in(root, today, min_days):
    """Return one message per disposition that is expired or nearly expired."""
    problems = []
    reviewed = 0
    for path in tracked_files(root):
        if not candidate(path):
            continue
        try:
            data = path.read_bytes()
        except OSError as error:
            problems.append(
                path.relative_to(root).as_posix()
                + " could not be read: "
                + str(error)
            )
            continue
        if len(data) > MAX_BYTES or b"\0" in data[:8192]:
            continue
        text = data.decode("utf-8", "replace")
        if DIRECTIVE not in text:
            continue
        for number, check, expiration in directives(text):
            if expiration is None:
                continue
            reviewed += 1
            where = f"{path.relative_to(root).as_posix()}:{number}"
            if not ISO_DATE.fullmatch(expiration):
                problems.append(
                    f"{where}: {check} has an unreadable expiration "
                    f"{expiration!r}; write exp:<yyyy-mm-dd>"
                )
                continue
            try:
                expires = datetime.date.fromisoformat(expiration)
            except ValueError:
                problems.append(
                    f"{where}: {check} has an invalid date {expiration!r}"
                )
                continue
            remaining = (expires - today).days
            if remaining < min_days:
                state = "expired" if remaining < 0 else "expires"
                problems.append(
                    f"{where}: {check} {state} on {expiration} "
                    f"({remaining} days left, minimum {min_days})"
                )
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
    args = parser.parse_args(argv)
    if args.min_days < 0:
        parser.error("--min-days must not be negative")
    today = args.today or datetime.datetime.now(datetime.timezone.utc).date()
    try:
        problems, reviewed = problems_in(
            args.root.resolve(), today, args.min_days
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
