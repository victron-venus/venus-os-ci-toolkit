#!/usr/bin/env python3
"""Open the next release cycle of every repository whose authored base was published.

Nothing in this estate moved the authored version after a stable published, so the
next release of any repository began with the same refusal:

    release-versioned: Tag already exists: v0.1.6

The pipeline cannot be argued out of it - `release_versioned.check_plan_base`
refuses a plan whose version disagrees with the authored file, which is the right
guard and also the reason the work cannot be skipped. Four of nine repositories in
one batch hit it, each cost a hand-written comparison of every owned version field
against the tag list, a hand-written changelog section, a pull request and a merge
before the pipeline could start. Two repositories carried a `v0.1.6` tag with no
release behind it for three and a half weeks because the only surface that reports
the state is a release run nobody was running.

So this pass is that work, for the whole estate, once a day and on demand. It
enumerates the estate the way `converge_toolkit_pins.py` does - by reading the
accounts, never from a list - and for each repository:

1. reads the release policy from the default branch, and names the repositories
   that are not on the toolkit's release model instead of skipping them silently;
2. reads the authored version with the tree's own reader, so there is one answer;
3. asks the releases API for `v<base>` and acts only when that tag carries a
   published release whose `prerelease` is false - a nightly publishes every day
   with a suffixed tag and must never bump the authored base;
4. computes the number with `scripts/release.py prepare-version --bump next-patch`
   in the checkout, so `prepare_version._bumped_version` remains the only
   implementation of that arithmetic in the estate;
5. re-resolves the lock that bump invalidated - `uv.lock` when the policy's version
   fields include `pyproject.toml` - with the uv version the tree's own python lane
   pins, and refuses the cycle naming the lock when it cannot. A lock records the
   root package's version, so a manifest written without it opens a cycle whose
   first install command refuses the branch (`The lockfile at uv.lock needs to be
   updated, but --locked was provided`, `ha-homelab/ha-ottplay#132`), and a bumper
   that opens a red cycle is worse than one that names the work it could not do;
6. writes the changelog skeleton from the merged commit subjects between the last
   stable tag and the default branch, and refuses to invent `### Upgrade` and
   `### Security` prose: those read `TODO(release-owner)`, and a stable publish
   refuses the placeholder rather than publishing words this pass made up;
7. opens one pull request carrying the `automerge` label and nothing else. The
   label does not merge: `auto-merge.yml` merges only when every required context
   on that head is green, binds the merge to the head it read, and holds no admin
   bypass.

A bump pull request nobody merges would block the next release, which is worse than
the state this pass removes, because today's blockage at least surfaces as a failed
run. So the pass refuses to open a second pull request while one is open for the
same repository, refreshes its own open bump when the default branch has moved past
it (a `BEHIND` head is never merged by the gate), closes a bump a newer release
superseded, and never opens one on a default branch whose own checks are red - that
is how a bumper turns one red into two.

The authored version ends up ahead of the released one. That is the intent: the
file names the version the next release will carry, while the tag `v<base>` still
points at the commit that was published. Every pull request this pass opens says so
in its body, because the file otherwise reads as "what is released".
"""

from __future__ import annotations

import argparse
import atexit
import base64
import json
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argument vectors, never shell text
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import converge_toolkit_pins as converge  # pylint: disable=wrong-import-position
import release_control  # pylint: disable=wrong-import-position

API = converge.API
TOOLKIT = converge.TOOLKIT
TOOLKIT_ROOT = converge.TOOLKIT_ROOT
ACCOUNTS = converge.ACCOUNTS
REPOSITORIES = converge.REPOSITORIES
ISSUES = converge.ISSUES
ANSWERED_HTTP = converge.ANSWERED_HTTP
HELD = converge.HELD
MERGE_LABEL = converge.MERGE_LABEL
SIGNING_KEY_NAME = "post-release-bump-signing-key"
SUMMARY_ENV = converge.SUMMARY_ENV
Refused = converge.Refused
run = converge.run
last_line = converge.last_line
refusal = converge.refusal

POLICY = ".release-policy.json"
CHANGELOG = "CHANGELOG.md"
# The tag space a stable publish occupies: `v` and three numbers, nothing else.
# A nightly or a beta carries a suffix and is a different tag, which is why the
# decision below is made per released base rather than from "a release exists".
BASE = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\Z", re.ASCII)
STABLE_TAG = re.compile(r"v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))\Z", re.ASCII)
# The branch this pass owns. Its name carries the cycle it opens, because a branch
# named for one version while carrying another is the defect the pin converger
# already removed from this estate: a superseded bump is closed and deleted, never
# rewritten in place.
BRANCH_PREFIX = "release/bump-"
# `prepare_version` owns this branch name and verifies that its content is only the
# owned version fields. An operator's open preparation pull request is therefore a
# release-cycle request this pass must not duplicate - and must not push onto, since
# that verification refuses a branch carrying a changelog commit.
PREPARATION_PREFIX = "release/version-"
MARKER = "<!-- post-release-version-bump -->"
ISSUE_MARKER = "<!-- post-release-version-bump-attention -->"
ISSUE_TITLE = "Post-release version bumps that did not happen"
# The check conclusions that mean "this context finished red". A starved job is
# `cancelled` with an empty step list, and a `skipped` context never ran: neither is
# a red default branch, and treating them as one would stop the estate's bumps for
# a reason that has nothing to do with the tree.
RED_CONCLUSIONS = frozenset({"failure", "timed_out", "startup_failure", "action_required"})
RED_STATUSES = frozenset({"failure", "error"})
# The estate's merge and approval workflows finish red on a default branch whenever the
# pull request they are watching cannot be merged - which is a fact about that pull
# request, not about the tree. They are actors on this estate, and a bumper that read
# them as evidence would refuse every bump for a reason that has nothing to do with the
# software. A check run is named `<workflow file stem> / <job name>`, so the stem is
# what identifies the actor.
AUTOMATION_STEMS = frozenset({"auto-merge", "auto-approve", "withdraw-auto-merge",
                               "recover-auto-merge"})
# A changelog is quoted, not summarised, so the range is bounded by how many lines a
# reader will scan rather than by what happened: the rest is named as a count.
SUBJECT_LIMIT = 60
# The tree's own reader decides what its authored version is. This is the same
# selection `prepare_version.prepare` makes, run against the tree's own vendored
# modules, so the number this pass compares is the number that tool would write.
READ_AUTHORED = (
    "import json, sys\n"
    "sys.path.insert(0, \"scripts\")\n"
    "import version_state\n"
    "policy = json.load(open(\".release-policy.json\"))\n"
    "print(version_state.base_version(\".\", policy))\n"
)
PREPARE = ("scripts/release.py", "prepare-version", "--bump", "next-patch")
# A lock records the root package's version, so a bump that moves a manifest and
# leaves the lock behind opens a cycle whose first install command refuses it. The
# resolver is the uv the tree's own python lane pins: a lock's revision field is
# written by the resolver that made it, and another one refuses what it reads.
UV_ACTION = "astral-sh/setup-uv"
UV_VERSION = re.compile(r"version:\s*['\"]?(\d+\.\d+\.\d+)['\"]?\s*")
UV_MANIFEST, UV_LOCK = "pyproject.toml", "uv.lock"
LOCK_TIMEOUT_SECONDS = 1800
# One install of the pinned resolver serves every tree in the pass: the version is
# a property of the estate, and re-creating a virtual environment per checkout would
# spend the pass's time on its own tooling.
UV_RESOLVERS: dict[str, list[str]] = {}
VERSION_SECTION = re.compile(r"^## \[[^\]]+\]", re.MULTILINE)
ANY_SECTION = re.compile(r"^## ", re.MULTILINE)


def policy_at(github: converge.Api, full_name: str, branch: str) -> dict | None:
    """The release policy this repository's default branch carries, or `None`.

    `None` is a fact read from the tree - there is no `.release-policy.json` there -
    and the caller names it. A read that fails is not that fact, so it raises.
    """
    path = (REPOSITORIES + full_name + "/contents/" + POLICY + "?ref=" +
            urllib.parse.quote(branch, safe=""))
    status, body = get(github, path)
    if status == 404:
        return None
    if status != 200 or not isinstance(body, dict):
        return_message = body.get("message") if isinstance(body, dict) else None
        raise Refused("reading " + POLICY + ANSWERED_HTTP + str(status) + ": " +
                      str(return_message or "no message"))
    content = body.get("content")
    if body.get("type") != "file" or body.get("encoding") != "base64" or not isinstance(content, str):
        raise Refused(POLICY + " at " + branch + " is not a regular base64 file, so this"
                      " pass cannot read the release policy")
    try:
        policy = json.loads(base64.b64decode("".join(content.split()), validate=True).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise Refused(POLICY + " at " + branch + " does not decode: " + str(error)) from error
    if not isinstance(policy, dict):
        raise Refused(POLICY + " at " + branch + " is not an object")
    return policy


def clone(full_name: str, destination: Path, branch: str, token: str) -> None:
    """Clone one default branch with its tags and history, retrying a dropped connection.

    This is not the converger's shallow clone: the arithmetic this pass runs reads
    the tag list through `git tag --merged HEAD`, and the changelog quotes the
    commits between the last stable tag and the default branch. A depth-1 clone
    answers both questions with silence, and silence is the answer that bumps a
    version to the wrong number.
    """
    for attempt in range(1, converge.CLONE_ATTEMPTS + 1):
        if attempt > 1:
            # A clone that died halfway leaves a directory the next attempt refuses.
            shutil.rmtree(destination, ignore_errors=True)
        completed = run(["git", *converge.git_arguments(token), "clone", "--quiet",
                         "--single-branch", "--branch", branch,
                         "https://github.com/" + full_name + ".git", str(destination)])
        if completed.returncode == 0:
            return
        if attempt < converge.CLONE_ATTEMPTS:
            time.sleep(converge.CLONE_BACKOFF_SECONDS[attempt - 1])
    raise refusal(completed, "git clone")


def authored_version(checkout: Path) -> str:
    """The one authored release number, read by the tree's own vendored reader."""
    completed = run([sys.executable, "-c", READ_AUTHORED], cwd=checkout)
    if completed.returncode != 0:
        raise refusal(completed, "the tree's own version reader")
    value = last_line(completed)
    if not BASE.fullmatch(value):
        raise Refused("The tree's own reader returned " + repr(value) +
                      ", which is not a strict X.Y.Z authored version")
    return value


def published_release(github: converge.Api, full_name: str, base: str) -> dict | None:
    """The release published at exactly `v<base>`, or `None` when that tag is unspent.

    Reading the tag rather than the release list is the difference between "this
    base was published" and "something was published": a nightly publishes daily
    under a suffixed tag, and a bumper keyed on the newest release would move the
    authored base once a day.
    """
    status, body = get(github, REPOSITORIES + full_name + "/releases/tags/v" + base)
    if status == 404:
        return None
    if status != 200 or not isinstance(body, dict):
        raise Refused("reading the release at v" + base + ANSWERED_HTTP + str(status) +
                      ", so this pass cannot tell whether that tag is spent")
    return body


def get(github: converge.Api, path: str) -> tuple[int, object]:
    """One read, retried once when the connection itself was the failure.

    This device and this estate both drop connections: the converger named the dropped
    TLS handshake that left one tree per wave unconverged, and a read here that answered
    HTTP 0 was reported as a repository this pass could not carry. A connection that
    never answered is not an answer, so it is tried again before it is believed.
    """
    status, body, _headers = github.call("GET", path)
    if status != 0:
        return status, body
    time.sleep(converge.CLONE_BACKOFF_SECONDS[0])
    status, body, _headers = github.call("GET", path)
    return status, body


def required_contexts(github: converge.Api, full_name: str) -> list[str]:
    """The status contexts this repository's active branch rulesets require.

    This is the gate's own list, read from the rulesets rather than from branch
    protection: every repository in this estate is protected by rulesets, and
    `branches/.../protection` answers `Branch not protected` for all of them while the
    ruleset is what a pull request is actually judged by.
    """
    status, body = get(github, REPOSITORIES + full_name + "/rulesets")
    if status != 200 or not isinstance(body, list):
        raise Refused("reading the branch rulesets" + ANSWERED_HTTP + str(status) +
                      ", so this pass cannot say which gates a bump branch would be judged by")
    names: list[str] = []
    for row in body:
        if not isinstance(row, dict) or row.get("target") != "branch":
            continue
        if row.get("enforcement") != "active":
            continue
        status, detail = get(github, REPOSITORIES + full_name + "/rulesets/" + str(row.get("id")))
        if status != 200 or not isinstance(detail, dict):
            raise Refused("reading ruleset " + str(row.get("id")) + ANSWERED_HTTP + str(status))
        for rule in detail.get("rules") or []:
            if not isinstance(rule, dict) or rule.get("type") != "required_status_checks":
                continue
            parameters = rule.get("parameters")
            if not isinstance(parameters, dict):
                continue
            for check in parameters.get("required_status_checks") or []:
                if isinstance(check, dict) and check.get("context"):
                    names.append(str(check["context"]))
    return sorted(set(names))


def judged_by(name: str, required: list[str]) -> bool:
    """Whether a red check is a gate this repository's rulesets judge a head by.

    A check run is named `<workflow> / <job>`, while a required context names the check
    itself, so a required `CI gate` is the red `checks / CI gate` on the default branch.
    An exact name is also a match: a repository may require an app's own check.
    """
    if name in required:
        return True
    return any(name.endswith(" / " + context) for context in required)


def failing_contexts(github: converge.Api, full_name: str, branch: str,
                     required: list[str]) -> list[str]:
    """The gates that would stop a bump branch from merging, named in their own words.

    A bumper that opens a branch onto a red default branch doubles the red, because the
    bump's own checks inherit it. So the branch is read first and named in its own
    terms: the check names, not "checks are failing".

    Red means "a context that judges this head finished red", not "some check on this
    commit is red". Measured against the live estate on 2026-12-20, the difference is
    the whole pass: `codecov/patch` reports on a commit that has no patch, `Scorecard
    analysis` runs on a schedule, `approve` is the approval app, and `auto-merge` and
    `recover-auto-merge` finish red whenever a pull request they watch cannot be merged.
    All of them are red on default branches whose real gate is green, and a bumper that
    read them as evidence would refuse nine bumps for reasons about other pull requests.

    So: a context the rulesets require, finished red. When the rulesets require nothing,
    a bump branch is judged by nothing it could inherit, and the tree's own CI is what
    is left - a red check run named `<workflow> / <job>` whose workflow is not one of
    this estate's merge and approval actors, because an actor's red is about a pull
    request and an app's report carries no workflow prefix at all.
    """
    reference = urllib.parse.quote(branch, safe="")
    names: list[str] = []
    status, body = get(github, REPOSITORIES + full_name + "/commits/" + reference +
                       "/check-runs?per_page=100")
    if status != 200 or not isinstance(body, dict):
        raise Refused("reading the default branch's check runs" + ANSWERED_HTTP + str(status))
    for row in body.get("check_runs") or []:
        if not isinstance(row, dict) or row.get("conclusion") not in RED_CONCLUSIONS:
            continue
        name = str(row.get("name") or "an unnamed check")
        if required:
            if judged_by(name, required):
                names.append(name)
            continue
        if " / " not in name or name.split(" / ")[0].strip().lower() in AUTOMATION_STEMS:
            continue
        names.append(name)
    status, combined = get(github, REPOSITORIES + full_name + "/commits/" + reference +
                           "/status")
    if status != 200 or not isinstance(combined, dict):
        raise Refused("reading the default branch's commit statuses" + ANSWERED_HTTP + str(status))
    if combined.get("state") in RED_STATUSES:
        for row in combined.get("statuses") or []:
            if not isinstance(row, dict) or row.get("state") not in RED_STATUSES:
                continue
            context = str(row.get("context") or "a commit status")
            if not required or judged_by(context, required):
                names.append(context)
    return sorted(set(names))


def merged_subjects(checkout: Path, tag: str) -> tuple[list[str], int]:
    """The merged commit subjects between one stable tag and the default branch.

    `--no-merges` because this estate squash-merges: the remaining subjects are the
    pull request titles, which is what a reader of the changelog is owed. The count
    of subjects is returned beside the quoted ones so a truncated list says so.
    """
    completed = run(["git", "-C", str(checkout), "log", "--no-merges", "--pretty=%s",
                     tag + "..HEAD"])
    if completed.returncode != 0:
        raise refusal(completed, "git log " + tag + "..HEAD")
    subjects: list[str] = []
    for line in completed.stdout.splitlines():
        subject = line.strip()
        if subject and subject not in subjects:
            subjects.append(subject)
    return subjects[:SUBJECT_LIMIT], len(subjects)


def changelog_section(target: str, base: str, released_on: str,
                      subjects: list[str], total: int) -> str:
    """One cycle's skeleton: quoted subjects, and two headings nobody may guess at.

    `### Upgrade` and `### Security` are judgements - "no migration required" is true
    or it is not - so this pass does not write them. It writes the marker a stable
    publish refuses (`release_control.RELEASE_OWNER_MARKER`), which is a refusal with
    a named author rather than prose invented by a pass that never ran the software.
    """
    lines = ["## [" + target + "] - Unreleased", "", "### Changed", ""]
    if subjects:
        lines.extend("- " + subject for subject in subjects)
        if total > len(subjects):
            lines.append("- and " + str(total - len(subjects)) + " further commit(s) between `v" +
                         base + "` and the default branch.")
    else:
        lines.append("- No commit has merged since `v" + base + "` was published.")
    for heading in ("Upgrade", "Security"):
        lines.extend(["", "### " + heading, "", release_control.RELEASE_OWNER_MARKER])
    if not released_on:
        lines.append("")
    return "\n".join(lines) + "\n"


def sealed(changelog: str, base: str, released_on: str) -> str:
    """Date the released section, so no published version still reads `Unreleased`.

    The date is the release API's own `published_at`, not today: the section was
    published when the release was created, and a date this pass invented would be a
    claim about the software's history. A section that already carries a date is left
    exactly as it is.
    """
    if not released_on:
        return changelog
    pattern = re.compile(r"^(## \[" + re.escape(base) + r"\][ \t]*-[ \t]*Unreleased)[ \t]*$",
                         re.MULTILINE | re.IGNORECASE)
    return pattern.sub(lambda match: "## [" + base + "] - " + released_on, changelog)


def with_section(changelog: str, section: str) -> str:
    """Put the newest cycle above every existing version section, keeping the preamble."""
    match = VERSION_SECTION.search(changelog) or ANY_SECTION.search(changelog)
    if match:
        head = changelog[:match.start()].rstrip("\n")
        rest = changelog[match.start():].lstrip("\n")
        return (head + "\n\n" if head else "") + section + "\n" + rest
    return changelog.rstrip("\n") + "\n\n" + section


def open_pull_requests(github: converge.Api, full_name: str) -> list[dict]:
    """Every open pull request in one repository, with the fields the decision needs."""
    status, rows = github.paged(REPOSITORIES + full_name + "/pulls?state=open")
    if status == 0:
        status, rows = github.paged(REPOSITORIES + full_name + "/pulls?state=open")
    if status != 200:
        raise Refused("reading the open pull requests" + ANSWERED_HTTP + str(status))
    return [row for row in rows if isinstance(row, dict)]


def branch_of(pull: dict) -> str:
    """The head branch name of one pull request, or nothing when it is unreadable."""
    head = pull.get("head")
    return str((head or {}).get("ref") or "") if isinstance(head, dict) else ""


def current_base_in_head(github: converge.Api, full_name: str, branch: str, revision: str) -> bool:
    """Whether the default branch's current head is an ancestor of this pull request.

    This is the gate's own rule (`auto-merge.yml` merges only a head that contains the
    current base), and it is why a bump this pass opened yesterday is not "already
    open": under required checks, a `BEHIND` head is never merged, so it has to be
    rebuilt and pushed again rather than left as a claim with a timestamp.
    """
    if not revision:
        return False
    status, head = get(github, REPOSITORIES + full_name + "/git/ref/heads/" +
                       urllib.parse.quote(branch, safe=""))
    if status != 200 or not isinstance(head, dict):
        raise Refused("reading the default branch's head" + ANSWERED_HTTP + str(status))
    current = str((head.get("object") or {}).get("sha") or "")
    status, comparison = get(github, REPOSITORIES + full_name + "/compare/" + current +
                             "..." + revision)
    if status != 200 or not isinstance(comparison, dict):
        raise Refused("comparing the default branch with the open bump" + ANSWERED_HTTP +
                      str(status))
    merge_base = (comparison.get("merge_base_commit") or {}).get("sha")
    return merge_base == current


def supersede(github: converge.Api, full_name: str, pulls: list[dict], target: str) -> list[str]:
    """Close this pass's own bump pull requests for another cycle, and delete their branches.

    Only branches this pass names are touched. A closed-and-deleted branch is the
    whole of the state a bump leaves behind on a repository that moved on, so the
    sweep that closes it needs nothing else.
    """
    closed = []
    for pull in pulls:
        branch = branch_of(pull)
        if not branch.startswith(BRANCH_PREFIX) or branch == BRANCH_PREFIX + target:
            continue
        number = str(pull.get("number"))
        github.call("POST", REPOSITORIES + full_name + ISSUES + "/" + number + "/comments",
                     {"body": "Superseded by the bump to `" + target + "`: a later stable publish"
                              " moved the base this branch was cut from, and a bump branch names"
                              " the cycle it opens."})
        github.call("PATCH", REPOSITORIES + full_name + "/pulls/" + number, {"state": "closed"})
        github.call("DELETE", REPOSITORIES + full_name + "/git/refs/heads/" + branch)
        closed.append("#" + number + " (" + branch + ")")
    return closed


def prepare_target(checkout: Path) -> str:
    """What `prepare-version --bump next-patch` would write, without writing it."""
    completed = run([sys.executable, *PREPARE, "--dry-run"], cwd=checkout)
    if completed.returncode != 0:
        raise refusal(completed, "release.py prepare-version --dry-run")
    try:
        answer = json.loads(completed.stdout)
    except ValueError as error:
        raise Refused("prepare-version --dry-run wrote no JSON (" + str(error) + ")") from error
    target = str(answer.get("version") or "")
    if not BASE.fullmatch(target):
        raise Refused("prepare-version --dry-run named " + repr(target) +
                      ", which is not a strict X.Y.Z version")
    return target


def prepared(checkout: Path) -> tuple[str, list[str]]:
    """Run the estate's own preparation and keep its receipt.

    `prepare-version --bump next-patch` refreshes tags from the remote, requires a
    clean checkout of the default-branch HEAD, and synchronizes every owned version
    field the policy declares. Its answer is the only version this pass writes, and
    the receipt is quoted in the pull request so a reviewer can check the number
    against the tool rather than against this file.
    """
    completed = run([sys.executable, *PREPARE], cwd=checkout)
    if completed.returncode != 0:
        raise refusal(completed, "release.py prepare-version")
    try:
        answer = json.loads(completed.stdout)
    except ValueError as error:
        raise Refused("prepare-version wrote no JSON (" + str(error) + ")") from error
    target = str(answer.get("version") or "")
    if not BASE.fullmatch(target):
        raise Refused("prepare-version named " + repr(target) + ", which is not a strict X.Y.Z"
                      " version")
    changed = [str(row.get("path")) for row in answer.get("files") or [] if isinstance(row, dict)]
    return target, changed


def uv_versions(text: str) -> set[str]:
    """Every version the workflow's `setup-uv` steps pin.

    Read from the text rather than through a YAML document: this decides which
    resolver writes a lock, so it is deliberately the plainest read that can name
    the version - a step's own `uses:` line and the `version:` it is given.
    """
    versions, step = set(), False
    for line in text.splitlines():
        stripped = line.lstrip()
        if not stripped:
            continue
        if stripped.startswith("- "):
            step = False
        elif stripped.startswith("uses:") and UV_ACTION in stripped:
            step = True
        elif step and (match := UV_VERSION.fullmatch(stripped)):
            versions.add(match.group(1))
    return versions


def pinned_uv(checkout: Path) -> str:
    """The uv that will check this tree's lock, or a refusal naming the lock.

    Two reads, in the order the tree states them: the vendored python lane this
    checkout carries, which is the very workflow its own CI runs, and then the
    toolkit's lane - where a tree that calls the toolkit remotely gets the same
    answer, because that call is what installs the uv its lock is checked with. The
    version is not a detail: a lock records the revision its own resolver writes, so
    a lock resolved by another uv is one the lane refuses, and this pass will not
    open a cycle it cannot complete.
    """
    versions: set[str] = set()
    for lane in sorted((checkout / ".github/workflows").glob("toolkit-python-ci-*.yml")):
        versions |= uv_versions(lane.read_text(encoding="utf-8"))
    if not versions:
        versions = uv_versions(
            (TOOLKIT_ROOT / ".github/workflows/python-ci.yml").read_text(encoding="utf-8"))
    if len(versions) != 1:
        raise Refused(
            "Cannot tell which uv `" + UV_LOCK + "` must be resolved with: this tree's python"
            " lane declares " + (", ".join(sorted(versions)) or "no uv version at all") +
            ", and a lock written by another uv is one that lane refuses. Nothing was opened")
    return versions.pop()


def uv_binary(version: str) -> list[str]:
    """A uv of exactly that version: the one on PATH, or one install for the pass."""
    if version in UV_RESOLVERS:
        return UV_RESOLVERS[version]
    installed = shutil.which("uv")
    if installed:
        completed = subprocess.run(  # nosec B603 - fixed argument vector, never shell text
            [installed, "--version"], capture_output=True, text=True, check=False)
        if completed.returncode == 0 and version in completed.stdout.split():
            UV_RESOLVERS[version] = [installed]
            return UV_RESOLVERS[version]
    folder = Path(tempfile.mkdtemp(prefix="uv-pinned-"))
    venv = folder / "venv"
    created = subprocess.run(  # nosec B603 - fixed argument vector, never shell text
        [sys.executable, "-m", "venv", str(venv)], capture_output=True, text=True, check=False)
    if created.returncode != 0:
        shutil.rmtree(folder, ignore_errors=True)
        raise refusal(created, "python -m venv for uv " + version)
    installed_by_pip = subprocess.run(  # nosec B603 - fixed argument vector, never shell text
        [str(venv / "bin/python"), "-m", "pip", "install", "--quiet",
         "--disable-pip-version-check", "uv==" + version],
        capture_output=True, text=True, check=False,
    )
    if installed_by_pip.returncode != 0:
        shutil.rmtree(folder, ignore_errors=True)
        raise refusal(installed_by_pip, "pip install uv==" + version)
    atexit.register(shutil.rmtree, folder, True)
    UV_RESOLVERS[version] = [str(venv / "bin/uv")]
    return UV_RESOLVERS[version]


def relocked(checkout: Path, moved: list[str]) -> str:
    """Resolve the lock whose manifest this bump moved, or refuse the cycle.

    `prepare-version` writes the version fields a release policy owns, and a lock
    records the root package's version as one of them: a manifest written without
    its lock is a tree whose first install command refuses the whole cycle
    (`The lockfile at uv.lock needs to be updated, but --locked was provided`,
    ha-homelab/ha-ottplay#132). A tool that changes a manifest owns its lock, so the
    lock is re-resolved here and proved by a second read, and a cycle whose lock
    cannot be resolved is not opened at all.
    """
    if UV_MANIFEST not in moved or not (checkout / UV_LOCK).is_file():
        return ""
    version = pinned_uv(checkout)
    uv = uv_binary(version)
    resolve = subprocess.run(  # nosec B603 - fixed argument vector, never shell text
        [*uv, "lock"], cwd=str(checkout), capture_output=True, text=True, check=False,
        timeout=LOCK_TIMEOUT_SECONDS,
    )
    if resolve.returncode != 0:
        raise refusal(resolve, "uv lock (" + UV_MANIFEST + " moved and " + UV_LOCK +
                      " did not)")
    verified = subprocess.run(  # nosec B603 - fixed argument vector, never shell text
        [*uv, "lock", "--check"], cwd=str(checkout), capture_output=True, text=True,
        check=False, timeout=LOCK_TIMEOUT_SECONDS,
    )
    if verified.returncode != 0:
        raise refusal(verified, "uv lock --check after resolving " + UV_LOCK)
    return "lock             " + UV_LOCK + " resolved with uv " + version


def push(checkout: Path, branch: str, token: str, head: str | None = None) -> None:
    """Publish this cycle's branch, with a lease on the head it replaces.

    A refreshed bump replaces a branch that already exists on the remote, and a single
    branch clone has no remote-tracking ref to compare against - `--force-with-lease`
    alone refuses that push as "stale info" rather than guessing. So the lease names the
    head this pass read from the pull request: a branch somebody else moved in between is
    refused, never overwritten.
    """
    lease = ("--force-with-lease=refs/heads/" + branch + ":" + head if head
             else "--force-with-lease")
    completed = run(["git", "-C", str(checkout), *converge.git_arguments(token), "push",
                     "--quiet", lease, "origin", "HEAD:refs/heads/" + branch])
    if completed.returncode != 0:
        raise refusal(completed, "git push")


def commit(checkout: Path, message: str, identity: tuple[str, str] | None,
           key: Path | None) -> str:
    """Commit what this pass wrote, signed with the key the mergeable gate requires."""
    completed = run(["git", "-C", str(checkout), "add", "--all"])
    if completed.returncode != 0:
        raise refusal(completed, "git add")
    arguments = ["git", "-C", str(checkout)]
    if identity:
        arguments += ["-c", "user.name=" + identity[0], "-c", "user.email=" + identity[1]]
    if key:
        arguments += ["-c", "gpg.format=ssh", "-c", "commit.gpgsign=true",
                      "-c", "user.signingkey=" + str(key)]
    completed = run([*arguments, "commit", "--quiet", "--message", message])
    if completed.returncode != 0:
        raise refusal(completed, "git commit")
    return run(["git", "-C", str(checkout), "rev-parse", "HEAD"]).stdout.strip()


def pull_body(base: str, target: str, released_on: str, files: list[str],
              subjects: int, receipt: str, run_url: str) -> str:
    """What this pull request is and what it means, so a reader never has to guess."""
    changed = ", ".join("`" + name + "`" for name in files) or "the owned version fields"
    quoted = ("quoting the " + str(subjects) + " merged commit subject(s)" if subjects else
              "stating that no commit has merged since `v" + base + "` was published, so this"
              " cycle carries the owner's notes rather than a quoted list")
    lines = [
        MARKER,
        "",
        "`v" + base + "` was published" + (" on " + released_on if released_on else "") +
        ". Nothing had moved the authored version past it, so the next release of this",
        "repository would have started with `release-versioned: Tag already exists: v" + base + "`.",
        "",
        "This branch opens the **" + target + "** cycle:",
        "",
        "* the authored version now names `" + target + "`, which nobody has published. That is",
        "  deliberate - the file states the version the next release will carry, while the tag",
        "  `v" + base + "` still points at the commit that was published. Reading the file as",
        "  \"what is released\" was already wrong the moment `v" + base + "` was cut.",
        "* `scripts/release.py prepare-version --bump next-patch` wrote " + changed + ",",
        "  so the tree's own arithmetic chose the number: this pass holds no second",
        "  implementation of it.",
        "* `CHANGELOG.md` opens `## [" + target + "] - Unreleased` " + quoted + ",",
        "  and dates the released section from the release API's own `published_at`, so no",
        "  published section still reads `Unreleased`.",
        "",
        "`### Upgrade` and `### Security` read `" + release_control.RELEASE_OWNER_MARKER +
        "` on purpose. Those two are",
        "judgements - \"no migration required\" is true or it is not - and a stable publish",
        "refuses the marker rather than publishing prose this pass invented. Fill them before",
        "the next stable release of this repository.",
        "",
        "Receipts, from the written tree:",
        "",
        "```",
        receipt,
        "```",
        "",
        "This pull request carries the `" + MERGE_LABEL + "` label, and the label does not merge",
        "it: `auto-merge.yml` merges only when every required context on this head is green,",
        "binds the merge to the head it read, and holds no admin bypass. A required context",
        "that never starts, a `BEHIND` head or a failing check leaves it open and names what",
        "it waited for.",
    ]
    if run_url:
        lines += ["", "Opened by the post-release version bump: " + run_url]
    return "\n".join(lines) + "\n"


def publish(github: converge.Api, full_name: str, branch: str, base: str, target: str,
            released_on: str, files: list[str], subjects: int, receipt: str,
            revision: str, base_branch: str, existing: int | None, run_url: str) -> dict:
    """Open (or refresh) this cycle's pull request, and prove its commit is verified."""
    body = pull_body(base, target, released_on, files, subjects, receipt, run_url)
    title = "chore(release): open the " + target + " cycle after v" + base
    if existing:
        number = existing
        github.call("PATCH", REPOSITORIES + full_name + "/pulls/" + str(number),
                    {"title": title, "body": body})
    else:
        status, created, _headers = github.call(
            "POST", REPOSITORIES + full_name + "/pulls",
            {"title": title, "head": branch, "base": base_branch, "body": body})
        if status not in (200, 201):
            raise Refused("opening the pull request" + ANSWERED_HTTP + str(status) + ": " +
                          str((created or {}).get("message") or ""))
        number = created["number"]
    labelled, reason = converge.merge_label(github, full_name, number)
    verified, verification_reason = converge.commit_verification(github, full_name, revision)
    return {
        "pr": number,
        "url": "https://github.com/" + full_name + "/pull/" + str(number),
        "verified": verified,
        "verification_reason": verification_reason,
        "merge_label": labelled,
        "merge_label_reason": reason,
    }


def bump_checkout(github: converge.Api, checkout: Path, full_name: str, base_branch: str,
                  token: str, identity: tuple[str, str] | None, key: Path | None,
                  publish_allowed: bool, run_url: str) -> dict:
    """Decide whether this repository owes a bump, and open exactly one for it."""
    base = authored_version(checkout)
    release = published_release(github, full_name, base)
    if release is None:
        return {"repository": full_name, "state": "no-release-for-base", "authored": base,
                "detail": "The authored version is " + base + " and no release carries `v" +
                          base + "`: the tree is already ahead of every published stable tag,"
                          " so the next release has a free tag"}
    if release.get("prerelease") is not False:
        return {"repository": full_name, "state": "prerelease-at-base", "authored": base,
                "detail": "`v" + base + "` is published as a prerelease, which is a nightly or"
                          " a candidate and never the stable publish this pass follows"}
    released_on = str(release.get("published_at") or "")[:10]
    target = prepare_target(checkout)
    if tuple(map(int, target.split("."))) <= tuple(map(int, base.split("."))):
        raise Refused("prepare-version chose " + target + " for an authored base of " + base +
                      ", so the tool this pass defers to disagrees with itself; nothing was written")
    pulls = open_pull_requests(github, full_name)
    prepared_by_operator = [pull for pull in pulls
                            if branch_of(pull).startswith(PREPARATION_PREFIX)]
    if prepared_by_operator:
        pull = prepared_by_operator[0]
        return {"repository": full_name, "state": "open-preparation-pr", "authored": base,
                "target": target,
                "detail": "Pull request #" + str(pull.get("number")) + " (`" +
                          branch_of(pull) + "`) already prepares a release cycle, and"
                          " `prepare_version` verifies that branch's content is only the owned"
                          " version fields: a bump here would be a second answer to one question"}
    own = [pull for pull in pulls if branch_of(pull).startswith(BRANCH_PREFIX)]
    same = [pull for pull in own if branch_of(pull) == BRANCH_PREFIX + target]
    if same and current_base_in_head(github, full_name, base_branch,
                                     str((same[0].get("head") or {}).get("sha") or "")):
        return {"repository": full_name, "state": "open-bump-pr", "authored": base,
                "target": target, "pr": same[0].get("number"),
                "url": same[0].get("html_url"),
                "detail": "Pull request #" + str(same[0].get("number")) + " is open for this"
                          " cycle and already contains the current default-branch head; this"
                          " pass opens no second one"}
    red = failing_contexts(github, full_name, base_branch,
                           required_contexts(github, full_name))
    if red:
        return {"repository": full_name, "state": "default-branch-red", "authored": base,
                "target": target,
                "detail": "The default branch's own checks finish red (" + ", ".join(red) +
                          "), so a bump branch would inherit exactly that red; nothing was opened"}
    if not publish_allowed:
        subjects, total = merged_subjects(checkout, "v" + base)
        return {"repository": full_name, "state": "would-bump", "authored": base,
                "target": target, "subjects": total,
                "would_close": ["#" + str(pull.get("number")) + " (" + branch_of(pull) + ")"
                                for pull in own if branch_of(pull) != BRANCH_PREFIX + target],
                "detail": "Would open `" + BRANCH_PREFIX + target + "` with " + str(total) +
                          " quoted commit subject(s) and the `" + MERGE_LABEL + "` label"}
    target, files = prepared(checkout)
    lock = relocked(checkout, files)
    subjects, total = merged_subjects(checkout, "v" + base)
    changelog = checkout / CHANGELOG
    if changelog.is_file():
        text = changelog.read_text(encoding="utf-8")
        changelog.write_text(with_section(sealed(text, base, released_on),
                                          changelog_section(target, base, released_on,
                                                            subjects, total)),
                             encoding="utf-8")
    receipt = ("prepare-version  " + json.dumps({"version": target, "files": files}) +
               "\nchangelog        " + str(total) + " quoted commit subject(s) from v" + base +
               "..HEAD" + ("" if changelog.is_file() else " (this tree has no " + CHANGELOG + ")"))
    if lock:
        receipt += "\n" + lock
    if key is None:
        receipt += "\nsigned           with this checkout's own git configuration"
    message = (
        "chore(release): open the " + target + " cycle after " + base + "\n\n"
        "v" + base + " was published" + (" on " + released_on if released_on else "") +
        ". The authored version is now " + target + ", so the next release does not\n"
        "start with `Tag already exists: v" + base + "`.\n\n"
        "The version fields were written by scripts/release.py prepare-version --bump\n"
        "next-patch in this tree; CHANGELOG.md quotes the merged subjects between v" + base +
        "\nand the default branch, and leaves ### Upgrade and ### Security to the release\n"
        "owner.\n")
    revision = commit(checkout, message, identity, key)
    # The branch is pushed before the sweep closes anything: a sweep that ran first and
    # a push that then failed would leave the repository with no bump at all, while a
    # push that lands first can only add one.
    push(checkout, BRANCH_PREFIX + target, token,
         str((same[0].get("head") or {}).get("sha") or "") if same else None)
    superseded = supersede(github, full_name, own, target)
    published = publish(github, full_name, BRANCH_PREFIX + target, base, target, released_on,
                        files, total, receipt, revision, base_branch,
                        same[0].get("number") if same else None, run_url)
    row = {
        "repository": full_name,
        "state": "bump-refreshed" if same else "bumped",
        "authored": base,
        "target": target,
        "released": "v" + base,
        "released_on": released_on,
        "subjects": total,
        "pr": published["pr"],
        "url": published["url"],
        "revision": revision,
        "superseded": superseded,
        "verified": published["verified"],
        "detail": ("Refreshed pull request #" + str(published["pr"]) + " onto the current"
                   " default-branch head" if same else
                   "Opened pull request #" + str(published["pr"]) + " for the " + target +
                   " cycle"),
    }
    if published["verification_reason"]:
        row["verification_reason"] = published["verification_reason"]
    if published["verified"] is False:
        row["state"] = "failed"
        row["detail"] = ("The branch cannot merge: GitHub reports the commit as unverified (" +
                         (published["verification_reason"] or "no reason given") + ")")
    elif published["verified"] is None:
        row["state"] = "unresolved"
        row["detail"] = ("Pull request #" + str(published["pr"]) + " is open, and GitHub's"
                         " verification of its commit could not be read (" +
                         (published["verification_reason"] or "no reading") +
                         "), so this pass cannot say the branch is mergeable")
    if published["merge_label"] is None:
        row["label_reason"] = published["merge_label_reason"]
    return row


def examine(github: converge.Api, full_name: str, row: dict, work_root: Path, token: str,
            identity: tuple[str, str] | None, key: Path | None, publish_allowed: bool,
            run_url: str) -> dict:
    """Read one repository's policy, then decide and act in a throwaway checkout."""
    base_branch = row.get("default_branch") or "main"
    try:
        policy = policy_at(github, full_name, base_branch)
        if policy is None:
            # Not a silent skip: the day this repository lands on the toolkit's release
            # model it starts being bumped, and the day a standard release policy stops
            # being readable it moves out of this list and into a failure.
            return {"repository": full_name, "state": "no-standard-release-policy",
                    "detail": "No `" + POLICY + "` on `" + base_branch + "`: this repository is"
                              " not on the toolkit's release model yet, so there is no authored"
                              " version to move"}
        if policy.get("mode") != "release":
            return {"repository": full_name, "state": "not-a-release-product",
                    "detail": "Its policy mode is `" + str(policy.get("mode")) + "`: it ships"
                              " validation and deployment, not a versioned release"}
        scratch = Path(tempfile.mkdtemp(prefix="bump-", dir=str(work_root)))
        try:
            checkout = scratch / "tree"
            clone(full_name, checkout, base_branch, token)
            return bump_checkout(github, checkout, full_name, base_branch, token, identity,
                                 key, publish_allowed, run_url)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    except Refused as error:
        return {"repository": full_name, "state": "failed", "detail": str(error)}
    except (ValueError, OSError) as error:
        return {"repository": full_name, "state": "failed", "detail": str(error)}


def bump(github: converge.Api, accounts: tuple[str, ...], work_root: Path, token: str,
         identity: tuple[str, str] | None, key: Path | None, publish_allowed: bool,
         run_url: str, only: set[str] | None = None) -> dict:
    """Read the accounts and decide every repository in them, in one pass."""
    found, reading = converge.census(github, accounts)
    rows: list[dict] = []
    for decision in reading:
        if decision["status"] == 200:
            continue
        rows.append({"repository": decision["account"], "state": "failed",
                     "detail": "This credential cannot read " + decision["account"] +
                               ": the listing" + ANSWERED_HTTP + str(decision["status"])})
    for full_name in sorted(found):
        row = found[full_name]
        if only is not None and full_name not in only:
            continue
        if row.get("archived"):
            rows.append({"repository": full_name, "state": "archived",
                         "detail": "Archived: a named exception, not a releasing product"})
            continue
        if full_name in HELD:
            rows.append({"repository": full_name, "state": "held", "detail": HELD[full_name]})
            continue
        # A repository this credential cannot push to is still read: unreadable is not
        # the same as owing nothing, and a tree that owes no bump is not a failure just
        # because this pass could not have opened a branch in it.
        can_push = bool((row.get("permissions") or {}).get("push", True))
        outcome = examine(github, full_name, row, work_root, token, identity, key,
                          publish_allowed and can_push, run_url)
        if not can_push and outcome["state"] == "would-bump":
            outcome["state"] = "failed"
            outcome["detail"] = ("It owes the " + str(outcome.get("target")) + " cycle (authored `" +
                                 str(outcome.get("authored")) + "` is published at `v" +
                                 str(outcome.get("authored")) + "`), and this credential cannot"
                                 " push here: the listing reports no push permission")
        print(outcome["state"].ljust(14) + " " + full_name + "  " +
              str(outcome.get("detail") or ""), flush=True)
        rows.append(outcome)
    rows.extend(converge.roster_problems(github, found, accounts))
    return {"accounts": list(accounts), "published": publish_allowed, "repositories": rows}


def counts(rows: list[dict]) -> dict[str, int]:
    """How many repositories are in each state, so a run says what it did in one line."""
    summary: dict[str, int] = {}
    for row in rows:
        summary[row["state"]] = summary.get(row["state"], 0) + 1
    return summary


def of(rows: list[dict], *states: str) -> list[dict]:
    """The rows in any of these states, in the order the states were given."""
    return [row for row in rows if row["state"] in states]


FAILURE_STATES = ("failed", "unresolved", "unlisted")


def blocking_of(rows: list[dict]) -> list[dict]:
    """The rows that mean this pass did not do its job, as against a verdict it reached.

    A red default branch, a tree off the release model and a repository that is not a
    versioned product are decisions about that repository, each carried with its own
    reason and each named in the run summary. Colouring the run red for them would say
    the pass failed when it succeeded in refusing, so only a repository it could not
    read or could not carry reddens it.
    """
    return [row for row in rows if row["state"] in FAILURE_STATES]


def attention_of(rows: list[dict]) -> list[dict]:
    """The rows this pass cannot stand behind: a failure, a refusal, an unread answer.

    A repository that owes nothing, one that is not on the release model and one whose
    bump is already open are states, not defects. A red default branch is a refusal
    with a named cause - the estate's own rule says a bumper must not double a red -
    and it belongs here because a run that hid it would look like a quiet day.
    """
    return [row for row in rows
            if row["state"] in ("failed", "default-branch-red", "unresolved", "unlisted")]


def report_markdown(report: dict, run_url: str) -> str:
    """One table a reader can act on: every repository, its state and its reason."""
    rows = report["repositories"]
    opened = report.get("published")
    lines = ["## Post-release version bumps" + (" (dry run: nothing was opened)" if not opened
                                                else ""), ""]
    lines.append(", ".join("**" + key + "** " + str(value)
                           for key, value in sorted(counts(rows).items())) or "nothing read")
    lines.append("")
    attention = attention_of(rows)
    if attention:
        lines += ["### Repositories this pass could not carry", ""]
        for row in attention:
            lines.append("* **" + row["repository"] + "** — " + row["detail"])
        lines.append("")
    bumped = of(rows, "bumped", "bump-refreshed", "would-bump")
    if bumped:
        lines += [("Pull requests this pass opened" if opened else "Bumps this pass would open"),
                  "", "| repository | released base | next cycle | pull request | quoted commits |",
                  "| --- | --- | --- | --- | --- |"]
        for row in bumped:
            lines.append("| " + row["repository"] + " | `" + str(row.get("authored")) + "` | `" +
                         str(row.get("target")) + "` | " +
                         ("[#" + str(row["pr"]) + "](" + str(row["url"]) + ")"
                          if row.get("pr") else "not published") + " | " +
                         str(row.get("subjects", "-")) + " |")
        lines.append("")
    quiet = of(rows, "open-bump-pr", "open-preparation-pr")
    if quiet:
        lines += ["### Released, and already asked for", ""]
        for row in quiet:
            lines.append("* **" + row["repository"] + "** — " + row["detail"])
        lines.append("")
    owed_nothing = of(rows, "no-release-for-base", "prerelease-at-base")
    if owed_nothing:
        lines += ["### Read, and owing no bump", "",
                  "| repository | authored | why |", "| --- | --- | --- |"]
        for row in owed_nothing:
            lines.append("| " + row["repository"] + " | `" + str(row.get("authored")) + "` | " +
                         row["detail"].replace("|", "/") + " |")
        lines.append("")
    off_model = of(rows, "no-standard-release-policy")
    if off_model:
        lines += ["### Not on the toolkit's release model, and named for it", "",
                  ", ".join("`" + row["repository"] + "`" for row in off_model), "",
                  "These carry no `.release-policy.json`, so there is no authored version to"
                  " move. They are listed rather than skipped: the day one of them lands on the"
                  " model it starts being bumped, and the day a standard policy stops being"
                  " readable it leaves this list for `failed`.", ""]
    other = of(rows, "not-a-release-product", "held", "archived")
    if other:
        lines += ["### Read, and deliberately not bumped", "",
                  "| repository | state | why |", "| --- | --- | --- |"]
        for row in other:
            lines.append("| " + row["repository"] + " | " + row["state"] + " | " +
                         str(row["detail"]).replace("|", "/") + " |")
        lines.append("")
    if not attention and not bumped and not quiet and not off_model and not other:
        lines += ["No repository owes a bump: every authored base is either unpublished or"
                  " already past the tag it was released under.", ""]
    if run_url:
        lines += ["Run: " + run_url, ""]
    return "\n".join(lines)


def publish_summary(markdown: str) -> None:
    """Print the report where a reader looks, and onto the job summary when there is one."""
    converge.publish_summary(markdown)


def sync_issue(github: converge.Api, repository: str, report: dict, run_url: str) -> str:
    """Keep exactly one open issue for the bumps that did not happen, or none."""
    status, issues = github.paged(REPOSITORIES + repository + ISSUES + "?state=open")
    existing = []
    if status == 200:
        existing = [issue for issue in issues
                    if ISSUE_MARKER in (issue.get("body") or "") and "pull_request" not in issue]
    attention = attention_of(report["repositories"])
    if attention:
        title = ISSUE_TITLE + " (" + str(len(attention)) + ")"
        body = (ISSUE_MARKER + "\n\nA stable publish spends its tag, so the authored version has"
                " to move past it or the next release begins with `Tag already exists`. This pass"
                " moves it. These repositories did not reach a state it can stand behind:\n\n" +
                "\n".join("* `" + row["repository"] + "` — " + row["detail"]
                          for row in attention) +
                "\n\n" + (run_url + "\n\n" if run_url else "") +
                "This issue closes itself on the next run that finds nothing to report.\n")
        if existing:
            number = existing[0]["number"]
            github.call("PATCH", REPOSITORIES + repository + ISSUES + "/" + str(number),
                        {"title": title, "body": body})
            return "#" + str(number) + " updated"
        status, created, _headers = github.call("POST", REPOSITORIES + repository + "/issues",
                                                {"title": title, "body": body})
        if status not in (200, 201):
            return "could not open the tracking issue: HTTP " + str(status)
        return "#" + str(created["number"]) + " opened"
    for issue in existing:
        number = issue["number"]
        github.call("POST", REPOSITORIES + repository + ISSUES + "/" + str(number) + "/comments",
                    {"body": (ISSUE_MARKER + "\n\nClosed by a run that found every released base"
                              " already moved past its tag." +
                              ("\n\n" + run_url if run_url else ""))})
        github.call("PATCH", REPOSITORIES + repository + ISSUES + "/" + str(number),
                    {"state": "closed"})
    if not existing:
        return ""
    return "closed " + ", ".join("#" + str(issue["number"]) for issue in existing)


def report_path(name: str) -> Path:
    """The one place this pass writes its report: a bare name in the temporary area."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json", name):
        raise Refused("A report must be named as a plain file name ending in .json: " + str(name))
    area = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve()
    return area / name


def signing_key(required: bool) -> Path | None:
    """The signing key this pass commits with, read from the runner's temporary area."""
    if not required:
        return None
    key = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve() / SIGNING_KEY_NAME
    if not key.is_file():
        raise Refused("No signing key at " + str(key) + ": write it there before a publishing"
                      " pass, because a branch without a signed commit cannot be merged")
    completed = run(["ssh-keygen", "-y", "-P", "", "-f", str(key)])
    if completed.returncode != 0:
        raise Refused("The signing key cannot be read: " + (completed.stderr or "").strip())
    return key


def identity_of(github: converge.Api, name: str, email: str) -> tuple[str, str] | None:
    """Who is committing, or `None` to keep this checkout's own git identity.

    A local run has the owner's identity and signing configuration, which is the
    right thing for a run a person started by hand; the workflow names the bot.
    """
    if not name and not email:
        return None
    if not (name and email):
        raise Refused("Name and email must be given together, or neither")
    if not (converge.IDENTITY.match(name) and converge.IDENTITY.match(email) and "@" in email):
        raise Refused("The commit identity must be a single safe line: " + repr(name) +
                      " " + repr(email))
    return name, email


def main(argv: list[str] | None = None) -> int:
    """Decide every repository in the estate, or only the ones named, and report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--accounts", default=",".join(ACCOUNTS),
                        help="comma-separated organisations and user accounts to read")
    parser.add_argument("--only", default="",
                        help="comma-separated owner/repository names, for a narrowed pass")
    parser.add_argument("--dry-run", action="store_true",
                        help="decide every repository and publish nothing: the report names"
                             " what would be opened and what is refused, with the reason")
    parser.add_argument("--report-name", default=None, metavar="NAME.json",
                        help="write this pass's report as NAME.json in the runner's temporary area")
    parser.add_argument("--committer-name", default="")
    parser.add_argument("--committer-email", default="")
    parser.add_argument("--repository", default=TOOLKIT,
                        help="the repository the tracking issue lives in")
    parser.add_argument("--run-url", default="")
    parser.add_argument("--record-only", action="store_true",
                        help="report failures in the JSON instead of failing this job")
    arguments = parser.parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        print("::error title=No token::GH_TOKEN is unset, so no account could be read",
              file=sys.stderr)
        return 2
    github = converge.Api(token)
    try:
        accounts = tuple(name.strip() for name in arguments.accounts.split(",") if name.strip())
        identity = identity_of(github, arguments.committer_name, arguments.committer_email)
        key = signing_key(required=not arguments.dry_run and identity is not None)
        work_root = Path(tempfile.mkdtemp(prefix="bump-estate-"))
        only = {name.strip() for name in arguments.only.split(",") if name.strip()} or None
        report = bump(github, accounts, work_root, token, identity, key,
                      not arguments.dry_run, arguments.run_url, only)
        shutil.rmtree(work_root, ignore_errors=True)
        markdown = report_markdown(report, arguments.run_url)
        published = sync_issue(github, arguments.repository, report,
                               arguments.run_url) if not arguments.dry_run else ""
        if published:
            markdown += "\nTracking issue: " + published + "\n"
        publish_summary(markdown)
        if arguments.report_name:
            report_path(arguments.report_name).write_text(json.dumps(report, indent=2) + "\n",
                                                          encoding="utf-8")
        print("Post-release bumps " + ("(dry run) " if arguments.dry_run else "") + "at " +
              datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") + ": " +
              ", ".join(name + " " + str(value)
                        for name, value in sorted(counts(report["repositories"]).items())))
        blocking = blocking_of(report["repositories"])
        refused = [row for row in attention_of(report["repositories"])
                   if row not in blocking]
        if refused:
            print("Refused, and named in the run summary: " +
                  ", ".join(row["repository"] + " (" + row["state"] + ")" for row in refused))
        if blocking and not arguments.record_only:
            print("::error title=Post-release version bump::" + str(len(blocking)) +
                  " repositor(ies) did not get a bump: " +
                  ", ".join(row["repository"] for row in blocking), file=sys.stderr)
            return 1
        return 0
    except Refused as error:
        print("::error title=Post-release version bump::" + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
