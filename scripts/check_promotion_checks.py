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
it does not speak about the commit it is attached to. `WORKFLOW_CLASSIFICATION`
classifies every workflow the repository carries as a **payload** check - it builds,
tests, scans, lints or validates the tree at this commit - or as **not payload**,
with a reason each, because it observes the estate: the runner levers, the consumer
trees, the pull-request bookkeeping, the spending. The identity is read from the run
behind the check run's `details_url` - never from a job name, which a workflow
chooses and may change - and the run itself is classified, so a renamed job or a new
matrix leg inherits its workflow's classification.

A workflow the table does not name is a **payload** check: the gate refuses on it,
and says in its own output that it is unclassified, so a workflow added since this
table was written can block a promotion but can never be silently excluded from
one. The table is held to the directory by the test suite, and the gate reads the
`.github/workflows/` listing at the revision being promoted - not a remembered list -
so the run states the workflows the commit actually carries.

Everything else still refuses: another workflow's failed, cancelled or queued check
run, a check run from an app that is not Actions, a workflow list it could not read,
and every commit status that is not `success`. A provenance the gate cannot read is
not an exclusion either, so an unreadable check run refuses.

A check that never ran is not a red. In the week to 2026-12-23, 126 of 428 macOS legs
on this estate's revisions settled `cancelled` with `runner_name: ""` and an empty
step list: no runner was ever placed, so nothing about the commit was evaluated, and
refusing on it held a promotion back for a runner that never arrived. `evaluated()`
reads that evidence from the job behind the check run - never from a job name, which
a workflow chooses and may change - and only an unassigned runner with no step lets
the promotion proceed. A job that took a step before it settled still refuses, a
`failure` still refuses, and an evidence this gate cannot distinguish (another app's
check, a job the API would not answer, a runner assigned with no step recorded)
refuses with the reason it could not tell them apart. A pass then names every leg it
did not evaluate and counts it, in its own output, in the run summary and in
`PROMOTION_UNEVALUATED` for the tag's annotation: a promotion that proceeds past an
unevaluated leg says so where it is recorded, so "did not run" is never published as
"passed".

A count is not actionable, so a refusal names each offending check with its status
and conclusion, and states how many it refused and how many it excluded from how
many workflows; excluded runs are named with the reason they were excluded, on a
refusal as well as on a pass.

Two things keep a caller's string from deciding what this gate asks for. Every
value interpolated into an API path is matched against the shape of that path
component before it is used - a repository is `owner/name`, a revision is 40 hex
characters, a run id is a positive integer - and a value that is anything else is
refused by name. And the reads are HTTP requests with the token the workflow
already exports, not a `gh` command line: an argument vector has no way to say
"this word is a value", so a repository carrying a space, a newline or a leading
dash would silently become a different call than the one this gate decided to
make.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import typing
import urllib.error
import urllib.request

PAYLOAD = "payload"
NOT_PAYLOAD = "not payload"


class Classification(typing.NamedTuple):
    """What a workflow's check runs are about, and why it is classified that way."""

    kind: str
    reason: str


# Every workflow this repository carries, classified. A workflow whose check runs
# verify the payload being promoted - it builds, tests, scans, lints or validates
# the tree at that commit - is `PAYLOAD`. A workflow whose check runs observe the
# estate instead - the runner levers, the consumer trees, other repositories' heads,
# the spending, the pull-request bookkeeping - is `NOT_PAYLOAD`, and is not a
# condition of a promotion. Identity is the workflow file that produced the run, so a
# renamed job or a new matrix leg inherits its workflow's classification and a
# same-named job in another workflow does not.
#
# A workflow this table does not name is `PAYLOAD`, and the gate says so in its own
# output rather than excluding it. `test_channel_promote_gates` holds the table to
# the `.github/workflows/` directory, so a new workflow arrives as a red suite rather
# than as a check run nobody classified.
WORKFLOW_CLASSIFICATION = {
    ".github/workflows/auto-approve-reusable.yml": Classification(
        PAYLOAD,
        "the approval logic auto-approve.yml calls; its jobs report under the "
        "caller's run, so it attaches no check run of its own",
    ),
    ".github/workflows/auto-approve.yml": Classification(
        PAYLOAD,
        "records the approval a pull request's own green checks justify; it attaches "
        "to a pull request's head and never to a commit on main, so it can only ever "
        "be a statement about that head's payload",
    ),
    ".github/workflows/auto-merge-prs.yml": Classification(
        NOT_PAYLOAD,
        "the auto-merge automation arms and reports merges across dependency pull "
        "requests - it reads the estate's merge bookkeeping and attaches to whatever "
        "commit its trigger fired from, so its run is a merge it attempted rather "
        "than a verification of this commit",
    ),
    ".github/workflows/auto-merge.yml": Classification(
        NOT_PAYLOAD,
        "the auto-merge job asks GitHub to merge a pull request and reports whether "
        "the request was accepted; a run of it is a merge attempted on another head, "
        "not an assertion about this commit",
    ),
    ".github/workflows/cache-prune.yml": Classification(
        NOT_PAYLOAD,
        "the cache prune deletes the caches a closed pull request owned — it reads a "
        "ref scope and the cache service, never the tree, and it attaches to the "
        "closing event rather than to a commit, so its run says nothing about this "
        "commit's payload",
    ),
    ".github/workflows/behind-head-updater.yml": Classification(
        NOT_PAYLOAD,
        "the behind-head updater advances pull-request heads that fell behind main - "
        "it reads mergeable state across the estate and attaches to whatever commit "
        "its schedule or its event fired from, so its run reports on pull requests "
        "rather than verifying this commit",
    ),
    ".github/workflows/change-scope.yml": Classification(
        PAYLOAD,
        "the reusable classifier that tells a caller which paths a commit changed, "
        "and so how much of the payload a caller verifies; its jobs report under the "
        "caller's run",
    ),
    ".github/workflows/channel-guard.yml": Classification(
        PAYLOAD,
        "re-verifies every channel tag against the commit it names and fails when "
        "they disagree - a run on main reports whether the payload a channel serves "
        "is the one its tags claim",
    ),
    ".github/workflows/channel-promote.yml": Classification(
        NOT_PAYLOAD,
        "the promotion's own check runs are not evidence about the commit: the run "
        "reading this table is still in progress, and a refused promotion leaves a "
        "failed 'Promote <channel>' check run on the commit it aimed at, which would "
        "disqualify that commit permanently and force every retry onto a new commit",
    ),
    ".github/workflows/ci.yml": Classification(
        PAYLOAD,
        "the reusable CodeQL analysis of the tree at the checked-out revision; its "
        "jobs report under the caller's run",
    ),
    ".github/workflows/coderabbit-autofix-reusable.yml": Classification(
        PAYLOAD,
        "the request logic coderabbit-autofix.yml calls; its jobs report under the "
        "caller's run, so it attaches no check run of its own",
    ),
    ".github/workflows/coderabbit-autofix.yml": Classification(
        PAYLOAD,
        "requests a review bot's autofix on a pull request and reports whether the "
        "request was made, and still fails a pull request when the request it owns "
        "cannot be delivered; it attaches to a pull request's head and never to a "
        "commit on main",
    ),
    ".github/workflows/coderabbit-review-reusable.yml": Classification(
        PAYLOAD,
        "the review-request logic coderabbit-review.yml calls; its jobs report under "
        "the caller's run, so it attaches no check run of its own",
    ),
    ".github/workflows/coderabbit-review.yml": Classification(
        PAYLOAD,
        "requests a review bot's review of a pull request and reports whether the "
        "request was made, without failing the pull request when it was refused; it "
        "attaches to a pull request's head and never to a commit on main",
    ),
    ".github/workflows/contract-tests.yml": Classification(
        PAYLOAD,
        "asserts the workflow, action, tool and consumer contracts this tree ships",
    ),
    ".github/workflows/coverage-upload.yml": Classification(
        PAYLOAD,
        "preserves the coverage the caller's suite measured of this tree; its jobs "
        "report under the caller's run",
    ),
    ".github/workflows/disposition-expiry.yml": Classification(
        PAYLOAD,
        "closes review deadlines on pull requests; it attaches to a pull request's "
        "head and never to a commit on main",
    ),
    ".github/workflows/docker-build.yml": Classification(
        PAYLOAD,
        "a retired entry point that fails closed, so any run of it says the tree was "
        "not migrated to its successor",
    ),
    ".github/workflows/docs-check.yml": Classification(
        PAYLOAD,
        "validates the documentation and the links this tree carries",
    ),
    ".github/workflows/entry.yml": Classification(
        PAYLOAD,
        "resolves and verifies the payload a consumer's entry point executes",
    ),
    ".github/workflows/esp-web-installer.yml": Classification(
        PAYLOAD,
        "builds the ESP web installer from the firmware sources in this tree",
    ),
    ".github/workflows/fuzz.yml": Classification(
        PAYLOAD,
        "fuzzes the release candidate this tree produces",
    ),
    ".github/workflows/go-ci.yml": Classification(
        PAYLOAD,
        "builds and tests the Go code in this tree",
    ),
    ".github/workflows/gvisor-vfs-candidate.yml": Classification(
        PAYLOAD,
        "builds and checks a reviewed gVisor VFS candidate from this tree's sources",
    ),
    ".github/workflows/nightly.yml": Classification(
        PAYLOAD,
        "a retired entry point that fails closed, so any run of it says the tree was "
        "not migrated to its successor",
    ),
    ".github/workflows/oci-builder-qualification.yml": Classification(
        PAYLOAD,
        "builds and qualifies the native OCI builder image this tree's sources "
        "produce",
    ),
    ".github/workflows/oci-tool-qualification.yml": Classification(
        PAYLOAD,
        "qualifies the OCI tool sources this tree carries, natively and in a "
        "reviewed disposable runtime",
    ),
    ".github/workflows/oci-tool-staging.yml": Classification(
        PAYLOAD,
        "stages the qualified bytes this tree's tool sources produced and verifies "
        "they are the original ones",
    ),
    ".github/workflows/python-action-tests.yml": Classification(
        PAYLOAD,
        "runs the Python actions this repository publishes on the platforms it names",
    ),
    ".github/workflows/python-ci.yml": Classification(
        PAYLOAD,
        "the reusable Python build and test suite over this tree",
    ),
    ".github/workflows/quality-gate.yml": Classification(
        PAYLOAD,
        "runs this repository's validation suite and its CI gate over the tree at "
        "the checked-out revision",
    ),
    ".github/workflows/post-release-version-bump.yml": Classification(
        NOT_PAYLOAD,
        "a bump run moves the authored version of every consumer whose released base "
        "is still the authored one, and it clones and commits in other repositories: "
        "it states the condition of the consumer estate, never this commit's payload",
    ),
    ".github/workflows/red-audit.yml": Classification(
        NOT_PAYLOAD,
        "the red audit reads the open reds across every repository and default "
        "branch and names each as the tree's or the environment's, so its run states "
        "the condition of other heads rather than this commit's payload",
    ),
    ".github/workflows/release-build.yml": Classification(
        PAYLOAD,
        "builds the source assets a channel tag publishes - the build/package check "
        "a promotion of this tree must wait for",
    ),
    ".github/workflows/release-pipeline.yml": Classification(
        PAYLOAD,
        "the release qualification itself: change scope, quality gate, checks, "
        "build, release gate, candidate, stable, final and fuzz over this tree",
    ),
    ".github/workflows/release.yml": Classification(
        PAYLOAD,
        "a retired entry point that fails closed, so any run of it says the tree was "
        "not migrated to its successor",
    ),
    ".github/workflows/renovate-ci-reconcile.yml": Classification(
        NOT_PAYLOAD,
        "reconciles the derived pin and fixture on a dependency bot pull request "
        "from the trusted default branch and reports on that pull request's head; "
        "a manual dispatch on main only checks its dispatcher and never reports "
        "anything about main's payload",
    ),
    ".github/workflows/renovate.yml": Classification(
        NOT_PAYLOAD,
        "the dependency updater resolves the versions this repository and the estate "
        "pin against upstream package indexes and opens update pull requests from the "
        "result, so its outcome reports what those indexes offered rather than "
        "anything about this commit's bytes, and a scheduled, dispatched or "
        "rate-limited run of it attaches to whatever commit on main its trigger fired "
        "from while it is still in progress",
    ),
    ".github/workflows/review-policy-reusable.yml": Classification(
        PAYLOAD,
        "evaluates a pull request's reviews and labels against the review policy; "
        "its jobs report under the caller's run",
    ),
    ".github/workflows/runner-budget.yml": Classification(
        NOT_PAYLOAD,
        "the runner-budget publisher reads this month's job records for the whole "
        "estate and writes the tier levers - 22,708 runs on its last complete pass - "
        "so its run states what the estate has spent, takes as long as that read "
        "takes, and says nothing about this commit",
    ),
    ".github/workflows/runner-image-artifacts.yml": Classification(
        PAYLOAD,
        "builds the nondeployable runner image artifacts this tree's sources define",
    ),
    ".github/workflows/runner-ladder.yml": Classification(
        PAYLOAD,
        "places the caller's payload suite on a runner tier and reports which tier "
        "ran it; its jobs report under the caller's run",
    ),
    ".github/workflows/runner-smoke.yml": Classification(
        PAYLOAD,
        "proves the pool the calling job landed on, which is a statement about that "
        "run's infrastructure; its jobs report under the caller's run",
    ),
    ".github/workflows/runner-tier-proof.yml": Classification(
        PAYLOAD,
        "proves that a placement on the given labels runs the suite and that the "
        "ladder hands it to a tier behind a refusal - it exercises this tree, and a "
        "push to main attaches its run to main's head",
    ),
    ".github/workflows/rust-ci.yml": Classification(
        PAYLOAD,
        "builds and tests the Rust and frontend code in this tree",
    ),
    ".github/workflows/scanner-database-refresh.yml": Classification(
        NOT_PAYLOAD,
        "the scheduled scanner-database refresh resolves the upstream :2 tag, scans "
        "the locked native closure under the old and new databases, and opens a pull "
        "request or issue from the result; a scheduled or dispatched run attaches to "
        "whatever commit on main its trigger fired from, so it states the upstream "
        "database's condition rather than verifying this commit's payload",
    ),
    ".github/workflows/security-required.yml": Classification(
        PAYLOAD,
        "the full-source security scan a consumer's required check runs over this tree",
    ),
    ".github/workflows/security-scan.yml": Classification(
        PAYLOAD,
        "the reusable CodeQL analysis, Trivy scan and dependency review over this tree",
    ),
    ".github/workflows/stuck-queue-closer.yml": Classification(
        PAYLOAD,
        "closes the queue the caller's own run left behind, so it states whether that "
        "run's verification of this tree could settle; its jobs report under the "
        "caller's run",
    ),
    ".github/workflows/terraform-ci.yml": Classification(
        PAYLOAD,
        "plans and validates the Terraform roots in this tree",
    ),
    ".github/workflows/toolkit-drift.yml": Classification(
        PAYLOAD,
        "asserts that this tree's vendored release files match the recorded toolkit "
        "revision",
    ),
    ".github/workflows/toolkit-pin-converge.yml": Classification(
        NOT_PAYLOAD,
        "a convergence run reports which consumer trees could not be rendered and at "
        "which revision, and by design attaches to whatever commit the wave was "
        "dispatched from - pushed, cancelled, or dispatched by hand from another "
        "revision - so it states the condition of the consumer estate rather than "
        "verifying this commit's payload",
    ),
    ".github/workflows/typescript-ci.yml": Classification(
        PAYLOAD,
        "builds, tests and browser-qualifies the TypeScript this tree ships",
    ),
    ".github/workflows/vendor-update.yml": Classification(
        PAYLOAD,
        "re-asserts a vendored file against the recorded toolkit revision, so it "
        "verifies this tree's vendored bytes",
    ),
}
OWN_WORKFLOW = ".github/workflows/channel-promote.yml"
WORKFLOW_DIRECTORY = ".github/workflows"


def classification(workflow):
    """`PAYLOAD`, `NOT_PAYLOAD`, or None for a workflow the table does not name."""
    entry = WORKFLOW_CLASSIFICATION.get(workflow or "")
    return entry.kind if entry else None


def reason_for(workflow):
    """Why a workflow is not a condition of a promotion; refused here if it is one."""
    entry = WORKFLOW_CLASSIFICATION.get(workflow or "")
    return entry.reason if entry else ""

# The API the promotion's own token already governs. Actions spells it in the
# environment, so a promotion on another GitHub instance reads that one.
API = (os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
TOKEN_NAMES = ("GH_TOKEN", "GITHUB_TOKEN")
HTTP_OK = 200
TIMEOUT = 60

# `skipped` is what a change-scope guard reports for work the commit did not need,
# and `neutral` is a passing check that had nothing to say.
ACCEPTED_CONCLUSIONS = frozenset({"success", "skipped", "neutral"})
# The two conclusions a job can reach having evaluated nothing: GitHub cancels one
# whose runner it cannot place, and times out one that never got a step. Neither is a
# statement about the commit, so the job behind the check decides what each is.
NEVER_EVALUATED_CONCLUSIONS = frozenset({"cancelled", "timed_out"})
RUN_IN_DETAILS_URL = re.compile(r"/actions/runs/(\d+)(?:/|$)")
JOB_IN_DETAILS_URL = re.compile(r"/actions/runs/[1-9]\d*/job/([1-9]\d*)(?:/|$)")

# The shapes of the values this script puts in an API path. `fullmatch` and not
# `match`, so a value with a trailing newline is refused rather than accepted up to
# the newline.
REPOSITORY_SHAPE = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
REVISION_SHAPE = re.compile(r"[0-9a-f]{40}")
RUN_ID_SHAPE = re.compile(r"[1-9]\d*")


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


def job_url_id(check):
    """The Actions job behind a check run, or None when another app published it."""
    if ((check.get("app") or {}).get("slug") or "") != "github-actions":
        return None
    match = JOB_IN_DETAILS_URL.search(check.get("details_url") or "")
    if match is None:
        return None
    try:
        return checked_run_id(match.group(1))
    except Refusal:
        return None


def evaluated(check, jobs):
    """What the job behind an unsettled check run proves it evaluated.

    `("never", why)` is the absence of a runner: the job was placed on nothing and ran
    no step, so the check records that the commit was not looked at rather than a
    result about it. `("ran", why)` is a job that took a step before it settled - a
    cancellation or timeout after work began is not recoverable evidence, and a
    `failure` is not this function's business at all. `("unknown", why)` is the
    evidence this gate cannot distinguish, and it refuses: a check another app
    published, a job the API would not answer, a runner assigned with no step
    recorded. Only `never` lets a promotion past the check run.
    """
    if (check.get("conclusion") or "") not in NEVER_EVALUATED_CONCLUSIONS:
        return "ran", ""
    if jobs is None:
        return "unknown", "no job record was read, so whether any step ran is not knowable"
    job, why = jobs(check)
    if job is None:
        return "unknown", "the job behind it could not be read: " + why
    steps = job.get("steps") or []
    runner = (job.get("runner_name") or "").strip()
    if (job.get("status") or "") != "completed":
        return "unknown", "the job behind it has not settled: it is " + (
            job.get("status") or "unknown")
    settled = job.get("conclusion") or check.get("conclusion") or "unknown"
    if steps:
        return "ran", (f"{len(steps)} step(s) ran on " + (runner or "no runner") +
                       " before it settled " + str(settled))
    if runner:
        return "unknown", ("runner " + runner + " was assigned and no step is recorded, "
                           "so whether anything was evaluated cannot be told")
    return "never", ("no runner was assigned and no step ran: it settled " + str(settled) +
                     " in the queue")


class Decision(typing.NamedTuple):
    """A commit's checks: what refuses, what never evaluated, what was excluded."""

    refusals: list
    unevaluated: list
    exclusions: list
    statuses: list


def decide(check_runs, commit_statuses, workflow_of, own_job, jobs=None):
    """Split a commit's recorded checks into what refuses, what was excluded, and why.

    `workflow_of` maps a check run to the workflow file that produced it, or None
    when that provenance is not readable; an unreadable provenance is not an
    exclusion, so the gate still refuses on the check run itself. A workflow the
    table does not name is a payload check, so an unsettled run of it refuses unless
    `evaluated()` proves it never ran. `jobs` answers with the job behind a check run;
    without it a cancellation is refused, because an unevaluated leg is only ever as
    good as the record that says it never ran.
    """
    refusals = []
    unevaluated = []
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
                refusals.append((check, ""))
            continue
        if not refused(check):
            continue
        workflow = workflow_of(check)
        if classification(workflow) == NOT_PAYLOAD:
            exclusions.append((check, workflow))
            continue
        state, why = evaluated(check, jobs)
        if state == "never":
            unevaluated.append((check, why))
        else:
            refusals.append((check, why))
    statuses = [
        status for status in commit_statuses
        if (status.get("state") or "") != "success"
    ]
    return Decision(refusals, unevaluated, exclusions, statuses)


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


class Jobs:
    """The Actions job behind a check run - its runner and its step list - read once.

    The check-run object carries neither, so the only evidence that separates a red
    from a leg that never ran is the job's own record. `(job, why)` is the record, or
    None and the reason this gate could not read it; a read that failed is never
    reported as an absence of a runner.
    """

    def __init__(self, repository):
        self._repository = checked_repository(repository)
        self._read = {}

    def __call__(self, check):
        job_id = job_url_id(check)
        if job_id is None:
            return None, "its details_url names no Actions job"
        if job_id not in self._read:
            try:
                record = api(f"repos/{self._repository}/actions/jobs/{job_id}",
                             paginate=False)
            except RuntimeError as error:
                self._read[job_id] = (None, str(error))
            else:
                self._read[job_id] = (record, "")
        return self._read[job_id]


def token():
    """The token the promotion already exports, read from the environment `gh` reads."""
    for name in TOKEN_NAMES:
        if os.environ.get(name):
            return os.environ[name]
    raise RuntimeError("GH_TOKEN or GITHUB_TOKEN is required to read a commit's checks")


def call(path):
    """One GET, and its status, body and headers; a status is never an exception."""
    request = urllib.request.Request(
        API + "/" + path.lstrip("/"),
        headers={
            "Authorization": "Bearer " + token(),
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "venus-os-ci-toolkit-promotion-gate",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None, response.headers
    except urllib.error.HTTPError as error:
        return error.code, {"message": str(error.reason)}, error.headers or {}
    except (OSError, ValueError) as error:  # a refused connection reads as a status too
        return 0, {"message": str(error)}, {}


def next_page(header):
    """The path of the `rel="next"` page, when this API is the one it pages."""
    for part in header.split(","):
        if 'rel="next"' in part:
            match = re.search(r"<([^>]+)>", part)
            if match and match.group(1).startswith(API):
                return match.group(1)[len(API):]
    return ""


def api(path, paginate=True):
    """Read one API path, and every page of a listing when `paginate`.

    The paths are the ones `gh api` reads, requested over HTTP: a value a caller
    supplies becomes a path component, which is checked before it is used, and
    never a word in an argument vector, where nothing marks it as a value.
    """
    documents, reading = [], path
    while reading:
        status, document, headers = call(reading)
        if status != HTTP_OK:
            said = (document or {}).get("message") if isinstance(document, dict) else None
            raise RuntimeError(
                f"GET {reading} answered HTTP {status}" + (f": {said}" if said else ""))
        documents.append(document)
        reading = next_page(headers.get("Link") or "") if paginate else ""
    return documents if paginate else documents[0]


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


def workflows_at(repository, revision):
    """The workflows the promoted commit carries, read from that commit's own tree.

    The list the gate classifies has to be the one the commit carries, not one
    remembered here: a workflow added after this table was written then shows up in
    the run's own output instead of being classified by nobody, and a listing this
    gate could not read is a refusal rather than an empty classification.
    """
    repository = checked_repository(repository)
    revision = checked_revision(revision)
    entries = [
        entry
        for page in api(f"repos/{repository}/contents/{WORKFLOW_DIRECTORY}"
                        f"?ref={revision}&per_page=100") or []
        for entry in page or []
    ]
    paths = sorted(
        (entry.get("path") or "")
        for entry in entries
        if (entry.get("type") or "") == "file"
        and (entry.get("path") or "").startswith(WORKFLOW_DIRECTORY + "/")
        and (entry.get("path") or "").endswith((".yml", ".yaml"))
    )
    if not paths:
        raise RuntimeError(
            f"read no workflow file from {WORKFLOW_DIRECTORY} at {revision}; a commit "
            "whose workflow list cannot be read cannot be classified")
    return paths


def state_workflows(workflows, revision):
    """Say what the commit carries, and name anything the table could not classify."""
    kinds = [classification(workflow) for workflow in workflows]
    unclassified = [workflow for workflow, kind in zip(workflows, kinds) if kind is None]
    print(
        f"workflows at {revision}: {len(workflows)} ({kinds.count(PAYLOAD)} payload, "
        f"{kinds.count(NOT_PAYLOAD)} not payload, {len(unclassified)} unclassified)"
    )
    for workflow in unclassified:
        print(
            f"::warning::{workflow} at {revision} is not in WORKFLOW_CLASSIFICATION, so "
            "it is a payload check by default and an unsettled run of it refuses"
        )


def unevaluated_line(decision, repository):
    """`unevaluated: N (repo#job, …)` - a count and its names, never a sentence."""
    entries = [f"{repository}#{check.get('name')}" for check, _ in decision.unevaluated]
    return "unevaluated: " + str(len(entries)) + (
        " (" + ", ".join(entries) + ")" if entries else "")


def published(line):
    """Say the count where the promotion is recorded, not only where it is logged.

    The run summary is what a reader opens, and `PROMOTION_UNEVALUATED` is what the
    step that writes the channel tag's annotation reads: a promotion that proceeds
    past a leg nobody ran carries that fact onto the tag, not only into this log.
    """
    print(line)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        try:
            with open(path, "a", encoding="utf-8") as summary:  # noqa: PTH123
                summary.write("\n" + line + "\n")
        except OSError:
            pass
    environment = os.environ.get("GITHUB_ENV")
    if environment:
        try:
            with open(environment, "a", encoding="utf-8") as exported:  # noqa: PTH123
                exported.write(f"PROMOTION_UNEVALUATED={line}\n")
        except OSError:
            pass


def report(check_runs, stated, decision, revision, repository="", workflows=None):
    """Print the verdict; the only lines a reader needs are the ones this writes."""
    if len(check_runs) != stated:
        print(
            f"::error::read {len(check_runs)} of {stated} check run(s) at {revision}; "
            "an incomplete list cannot clear a promotion",
            file=sys.stderr,
        )
        return 1
    if workflows is not None:
        state_workflows(workflows, revision)
    excluded = {}
    for check, workflow in decision.exclusions:
        excluded.setdefault(workflow, []).append(check)
    failed = 0
    if decision.refusals:
        failed = 1
        print(
            f"::error::{len(decision.refusals)} check run(s) at {revision} are not "
            "successful and completed, and are not evidence of a leg that never ran",
            file=sys.stderr,
        )
        for check, why in decision.refusals:
            detail = status_text(check) + (" - " + why if why else "")
            print(f"  {check.get('name')}: {detail}", file=sys.stderr)
        print(
            f"::error::{len(decision.refusals)} check run(s) refused, "
            f"{len(decision.exclusions)} excluded from {len(excluded)} workflow(s)",
            file=sys.stderr,
        )
    if decision.statuses:
        failed = 1
        print(
            f"::error::{len(decision.statuses)} commit status(es) at {revision} are not "
            "successful",
            file=sys.stderr,
        )
        for status in decision.statuses:
            print(f"  {status.get('context')}: {status.get('state')}", file=sys.stderr)
    if decision.exclusions:
        print(
            f"excluded {len(decision.exclusions)} check run(s) from "
            f"{len(excluded)} workflow(s) that do not verify this commit:"
        )
        for workflow, checks in excluded.items():
            print(f"  {workflow}: {reason_for(workflow)}")
            for check in checks:
                print(f"    {check.get('name')}: {status_text(check)}")
    if decision.unevaluated:
        print(
            f"{len(decision.unevaluated)} check run(s) never evaluated: no runner was "
            "assigned and no step ran, so they are recorded as unevaluated, not passed"
        )
        for check, why in decision.unevaluated:
            print(f"  {check.get('name')}: {status_text(check)} - {why}")
    published(unevaluated_line(decision, repository))
    if failed:
        return 1
    print(f"check runs: {len(check_runs)} at {revision}, commit statuses: clean")
    if not decision.exclusions:
        print("excluded: none - every check run was a condition of this promotion")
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
    try:
        check_runs, stated, statuses = read(repository, revision)
    except RuntimeError as unreadable:
        # A read this gate could not make is not a verdict about the commit.
        print(f"::error::{unreadable}", file=sys.stderr)
        return 1
    if not check_runs:
        print(
            f"::error::{revision} has no check runs; an unverified commit cannot be promoted",
            file=sys.stderr,
        )
        return 1
    try:
        workflows = workflows_at(repository, revision)
    except RuntimeError as unreadable:
        print(f"::error::{unreadable}", file=sys.stderr)
        return 1
    decision = decide(
        check_runs, statuses, Provenance(repository), f"Promote {arguments.channel}",
        Jobs(repository))
    return report(check_runs, stated, decision, revision, repository, workflows)


if __name__ == "__main__":
    raise SystemExit(main())
