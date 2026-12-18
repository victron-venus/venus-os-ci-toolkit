#!/usr/bin/env python3
"""Refuse a channel promotion unless the commit's own verification is green.

A promotion moves the payload consumers execute, so the gate reads every check run
and commit status attached to the revision and refuses unless all of them
succeeded. "Attached to the revision" is not the same as "about the revision", and
one workflow here attaches runs that are about something else.

`toolkit-pin-converge.yml` renders the consumer estate and reports which trees
could not be rendered, at which revision - a statement about the estate. By design
a wave attaches its check runs to whatever commit it was dispatched from, whether
that run was pushed, cancelled, or dispatched by hand to watch a different
revision. On 2026-12-18 a cancelled wave left five `completed/cancelled` check
runs on `462e1c61b45b612233cd15238dba9d8b6d3131aa`, and the gate refused that
commit. It could not repair itself: a wave from that commit resolves
`channel/stable` to a revision whose renderer cannot produce a green wave before
the promotion the wave is blocked by, so the gate required a precondition only the
thing it gates could create.

So a check run is a condition of the promotion unless the workflow that produced
it does not speak about the commit it is attached to. `EXCLUDED_WORKFLOWS` names
those workflows with a reason each, and the identity is read from the run behind
the check run's `details_url` - never from a job name, which a workflow chooses
and may change. Everything else still refuses: another workflow's failed,
cancelled or queued check run, a check run from an app that is not Actions, and
every commit status that is not `success`. A provenance the gate cannot read is
not an exclusion either, so an unreadable check run refuses.

A count is not actionable, so a refusal names each offending check with its status
and conclusion, and a pass names what it was told not to look at.

Every value interpolated into an API path is matched against the shape of that path
component before it is used - a repository is `owner/name`, a revision is 40 hex
characters, a run id is a positive integer - and a value that is anything else is
refused by name. `gh api` reads its argument verbatim, so a value carrying a space,
a newline or another slash would silently become a different call than the one this
gate decided to make.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

# The workflows whose check runs are not verification of the commit they are
# attached to. Identity is the workflow file that produced the run, so a renamed
# job or a new matrix leg stays covered and a same-named job in another workflow
# does not.
EXCLUDED_WORKFLOWS = {
    ".github/workflows/channel-promote.yml": (
        "the promotion's own check runs are not evidence about the commit: the run "
        "reading this list is still in progress, and a refused promotion leaves a "
        "failed 'Promote <channel>' check run on the commit it aimed at, which would "
        "disqualify that commit permanently and force every retry onto a new commit"
    ),
    ".github/workflows/toolkit-pin-converge.yml": (
        "a convergence run reports which consumer trees could not be rendered and at "
        "which revision, and by design attaches to whatever commit the wave was "
        "dispatched from - pushed, cancelled, or dispatched by hand from another "
        "revision - so it states the condition of the consumer estate rather than "
        "verifying this commit's payload"
    ),
}
OWN_WORKFLOW = ".github/workflows/channel-promote.yml"

# `skipped` is what a change-scope guard reports for work the commit did not need,
# and `neutral` is a passing check that had nothing to say.
ACCEPTED_CONCLUSIONS = frozenset({"success", "skipped", "neutral"})
RUN_IN_DETAILS_URL = re.compile(r"/actions/runs/(\d+)(?:/|$)")

# The shapes of the values this script puts in an API path. `fullmatch` and not
# `match`, so a value with a trailing newline is refused rather than accepted up to
# the newline.
REPOSITORY_SHAPE = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
REVISION_SHAPE = re.compile(r"[0-9a-f]{40}")
RUN_ID_SHAPE = re.compile(r"[1-9][0-9]*")


class Refusal(ValueError):
    """A value this gate will not interpolate into an API path, named for a reader."""


def checked(shape, name, value, description):
    """The value when it is exactly `shape`, otherwise a refusal that names it."""
    if not isinstance(value, str) or shape.fullmatch(value) is None:
        raise Refusal(f"{name} must be {description} ({shape.pattern}), not {value!r}")
    return value


def checked_repository(value):
    return checked(REPOSITORY_SHAPE, "repository", value,
                   "the owner/name of a GitHub repository")


def checked_revision(value):
    return checked(REVISION_SHAPE, "revision", value, "a full lowercase commit SHA")


def checked_run_id(value):
    return int(checked(RUN_ID_SHAPE, "run id", value, "a positive integer"))


def status_text(check):
    """One line of a check run's own result: `completed/failure`, `queued`."""
    status = check.get("status") or "unknown"
    conclusion = check.get("conclusion")
    return f"{status}/{conclusion}" if conclusion else status


def refused(check):
    """Whether this check run's own result cannot clear the gate."""
    if (check.get("status") or "") != "completed":
        return True
    return (check.get("conclusion") or "") not in ACCEPTED_CONCLUSIONS


def actions_run_id(check):
    """The workflow run behind a check run, or None when another app published it."""
    if ((check.get("app") or {}).get("slug") or "") != "github-actions":
        return None
    match = RUN_IN_DETAILS_URL.search(check.get("details_url") or "")
    if match is None:
        return None
    try:
        return checked_run_id(match.group(1))
    except Refusal:
        # A URL that names no run leaves the provenance unread, and an unread
        # provenance is not an exclusion.
        return None


def decide(check_runs, commit_statuses, workflow_of, own_job):
    """Split a commit's recorded checks into what refuses, what was excluded, and why.

    `workflow_of` maps a check run to the workflow file that produced it, or None
    when that provenance is not readable; an unreadable provenance is not an
    exclusion, so the gate still refuses on the check run itself.
    """
    refusals = []
    exclusions = []
    for check in check_runs:
        if check.get("name") == own_job:
            # The name alone exempts this job while its own run cannot be read - the run
            # doing the reading is the one that may not answer - and never exempts a job
            # another workflow chose to name the same way.
            if not refused(check):
                continue
            workflow = workflow_of(check)
            if workflow in (None, OWN_WORKFLOW):
                exclusions.append((check, OWN_WORKFLOW))
            else:
                refusals.append(check)
            continue
        if not refused(check):
            continue
        workflow = workflow_of(check)
        if workflow in EXCLUDED_WORKFLOWS:
            exclusions.append((check, workflow))
        else:
            refusals.append(check)
    statuses = [
        status for status in commit_statuses
        if (status.get("state") or "") != "success"
    ]
    return refusals, exclusions, statuses


class Provenance:
    """The workflow that produced a check run, read once per run."""

    def __init__(self, repository):
        self._repository = checked_repository(repository)
        self._paths = {}

    def __call__(self, check):
        run_id = actions_run_id(check)
        if run_id is None:
            return None
        if run_id not in self._paths:
            try:
                record = api(f"repos/{self._repository}/actions/runs/{run_id}", paginate=False)
            except RuntimeError as error:
                print(
                    f"::warning::could not read the workflow behind {check.get('name')}: {error}",
                    file=sys.stderr,
                )
                record = None
            self._paths[run_id] = (record or {}).get("path")
        return self._paths[run_id]


def api(path, paginate=True):
    """Read one API path through `gh`, which owns the token, and parse the JSON."""
    arguments = ["gh", "api"]
    if paginate:
        # `--slurp` makes every page one array, so a paginated list parses as a list
        # of pages instead of concatenated documents.
        arguments += ["--paginate", "--slurp"]
    arguments.append(path)
    completed = subprocess.run(arguments, capture_output=True, text=True)
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or f"gh api {path} exited {completed.returncode}")
    try:
        return json.loads(completed.stdout or "null")
    except json.JSONDecodeError as error:
        raise RuntimeError(f"gh api {path} returned no JSON: {error}") from error


def read(repository, revision):
    """Every check run and commit status on a revision, and the count the API states."""
    repository = checked_repository(repository)
    revision = checked_revision(revision)
    pages = api(f"repos/{repository}/commits/{revision}/check-runs?per_page=100")
    check_runs = [run for page in pages or [] for run in (page or {}).get("check_runs") or []]
    stated = max([(page or {}).get("total_count") or 0 for page in pages or []] or [0])
    statuses = [
        status
        for page in api(f"repos/{repository}/commits/{revision}/statuses?per_page=100") or []
        for status in page or []
    ]
    return check_runs, stated, statuses


def report(check_runs, stated, refusals, exclusions, statuses, revision):
    """Print the verdict; the only lines a reader needs are the ones this writes."""
    if len(check_runs) != stated:
        print(
            f"::error::read {len(check_runs)} of {stated} check run(s) at {revision}; "
            "an incomplete list cannot clear a promotion",
            file=sys.stderr,
        )
        return 1
    failed = 0
    if refusals:
        failed = 1
        print(
            f"::error::{len(refusals)} check run(s) at {revision} are not successful "
            "and completed",
            file=sys.stderr,
        )
        for check in refusals:
            print(f"  {check.get('name')}: {status_text(check)}", file=sys.stderr)
    if statuses:
        failed = 1
        print(
            f"::error::{len(statuses)} commit status(es) at {revision} are not successful",
            file=sys.stderr,
        )
        for status in statuses:
            print(f"  {status.get('context')}: {status.get('state')}", file=sys.stderr)
    if failed:
        return 1
    print(f"check runs: {len(check_runs)} at {revision}, commit statuses: clean")
    if not exclusions:
        print("excluded: none - every check run was a condition of this promotion")
        return 0
    workflows = {}
    for check, workflow in exclusions:
        workflows.setdefault(workflow, []).append(check)
    print(
        f"excluded {len(exclusions)} check run(s) from {len(workflows)} workflow(s) "
        "that do not verify this commit:"
    )
    for workflow, checks in workflows.items():
        print(f"  {workflow}: {EXCLUDED_WORKFLOWS[workflow]}")
        for check in checks:
            print(f"    {check.get('name')}: {status_text(check)}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Decide whether a commit's checks allow moving a channel tag onto it.")
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--revision", default=os.environ.get("REVISION", ""))
    parser.add_argument("--channel", default=os.environ.get("CHANNEL", ""))
    arguments = parser.parse_args(argv)
    if not arguments.channel:
        parser.error("--channel or CHANNEL is required")
    try:
        repository = checked_repository(arguments.repository)
        revision = checked_revision(arguments.revision)
    except Refusal as refusal:
        print(f"::error::{refusal}", file=sys.stderr)
        return 1
    check_runs, stated, statuses = read(repository, revision)
    if not check_runs:
        print(
            f"::error::{revision} has no check runs; an unverified commit cannot be promoted",
            file=sys.stderr,
        )
        return 1
    refusals, exclusions, failing = decide(
        check_runs, statuses, Provenance(repository), f"Promote {arguments.channel}")
    return report(check_runs, stated, refusals, exclusions, failing, revision)


if __name__ == "__main__":
    raise SystemExit(main())
