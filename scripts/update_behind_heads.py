#!/usr/bin/env python3
"""Advance a bot head that strict required checks have stranded behind the default branch.

Strict required status checks demand a head that contains the default branch head.
Every merge into that branch therefore strands every other open head at once, and a
bot head has nobody to advance it: the native auto-merge request GitHub is holding
cannot fire, so the pull request waits on a gate that already passed. That was
`victron-venus/inverter-monitoring#292`, approved and green with a standing request,
which merged only after a branch update a human made by hand.

This pass does that one operation, and nothing else. It never merges, never approves,
never force-pushes and never runs an admin merge - it re-requests the suite on a head
that has already finished its own, so the merge GitHub is already holding can fire
under the same protection it would have used.

What it refuses, by name, and never by silence:

* a head this pass did not read as `BEHIND` in a fresh read;
* a head whose merge state is `CONFLICTING` or `DIRTY` - an update there cannot
  succeed, and a conflict is a human's decision;
* a head whose mergeability is `UNKNOWN` - GitHub has not finished computing it, and
  a guess would be a write;
* a draft, a head already current, a head whose checks are still running (advancing it
  would discard the run it is waiting for) or have settled red (an update would buy a
  second run of a suite that cannot carry it), and a pull request authored by anyone
  off the bot allowlist - a human's branch is advanced by the human;
* a repository this token cannot push to, and the one repository the owner keeps as a
  working tree.

A pass is bounded by `--limit` and by one update per head, so a fleet-wide sweep is a
sequence of small batches rather than a stampede, and a second pass over the same
state changes nothing.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tls_profile import open_url  # pylint: disable=wrong-import-position

API = "https://api.github.com"
# The accounts whose pull requests the estate expects auto-merge to carry by itself:
# the dependency bot, the two hosted bots, and the automation identity the toolkit's
# own workflows commit as. `4alvit` is deliberately absent - that is the owner, and a
# human's branch is advanced by the human.
BOT_AUTHORS = ("californiantiramisu", "dependabot[bot]", "renovate[bot]")
# The owner's own working tree, deliberately held one revision behind. Named, so its
# absence from every pass is a decision this program states rather than a silence.
HELD = {
    "open-ott-play/ottplay-lg": "the owner's working tree, deliberately one revision behind",
}
OPT_IN_LABEL = "automerge"
# The one merge state this pass acts on. Everything else - CLEAN, BLOCKED, DIRTY,
# DRAFT, UNSTABLE, UNKNOWN, HAS_HOOKS - is an answer that is not an update.
UPDATABLE = "BEHIND"
# A conflict is not this program's to resolve, and no update can clear it.
REFUSED_MERGEABLE = frozenset({"CONFLICTING", "DIRTY"})
# Check conclusions that give an update something to carry. A run still queued or in
# progress is a suite in flight: advancing the head would discard the run the pull
# request is waiting for, so that head is left for a later pass.
FAILED_CONCLUSIONS = frozenset(
    {"failure", "timed_out", "cancelled", "action_required", "stale", "startup_failure"})
FAILED_STATES = frozenset({"failure", "error"})
SHA = re.compile(r"[0-9a-f]{40}\Z")
PAGE = 100


class Refused(Exception):
    """This head is not advanced, and the reason is the whole report about it."""


class Api:
    """The smallest GitHub client this pass needs, and its status on every call."""

    def __init__(self, token: str, base: str = API):
        self.token = token
        self.base = base

    def call(self, method: str, path: str, payload=None):
        """Return (status, body, headers) for one call; never raise for a status."""
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "venus-os-ci-toolkit-behind-head-updater",
        }
        if data:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=data, method=method,
                                         headers=headers)
        try:
            with open_url(request, timeout=60) as response:
                raw = response.read()
                return response.status, (json.loads(raw) if raw else None), dict(response.headers)
        except urllib.error.HTTPError as error:
            body = error.read()
            try:
                parsed = json.loads(body) if body else None
            except ValueError:
                parsed = None
            return error.code, parsed, dict(error.headers or {})
        except OSError as error:  # a refused connection is a status too, never a stack
            return 0, {"message": str(error)}, {}

    def paged(self, path: str) -> tuple[int, list]:
        """Read every page of a listing, following the Link header."""
        url = path
        if "per_page=" not in url:
            url += ("&" if "?" in url else "?") + "per_page=" + str(PAGE)
        rows, status = [], 200
        while url:
            status, body, headers = self.call("GET", url)
            if status != 200:
                return status, rows
            rows.extend(body if isinstance(body, list) else [])
            url = next_link(headers.get("Link") or headers.get("link") or "")
        return 200, rows

    def read(self, path: str):
        """Read one resource, refusing anything but a complete answer."""
        status, body, _headers = self.call("GET", path)
        if status != 200:
            message = (body or {}).get("message", "no message") if isinstance(body, dict) else body
            raise Refused("reading " + path + " answered HTTP " + str(status) + ": " +
                          str(message))
        return body


def next_link(header: str) -> str:
    """The path of the `rel="next"` page in a Link header, or nothing."""
    for part in header.split(","):
        if 'rel="next"' in part:
            match = re.search(r"<([^>]+)>", part)
            if match:
                parsed = urllib.parse.urlparse(match.group(1))
                return parsed.path + ("?" + parsed.query if parsed.query else "")
    return ""


def estate(api: Api, org: str) -> dict[str, dict]:
    """Every repository this token can read in one organisation, and what it may do there.

    The listing already carries the token's permissions, so the write check costs no
    call of its own: an update this token is not allowed to make is refused from the
    same answer that named the repository.
    """
    status, rows = api.paged("/orgs/" + org + "/repos?type=all")
    if status != 200:
        raise Refused("reading the repositories of " + org + " answered HTTP " + str(status) +
                      ", so this pass cannot say what it swept")
    found = {
        row["full_name"]: {"default_branch": row.get("default_branch") or "main",
                           "writable": bool((row.get("permissions") or {}).get("push"))}
        for row in rows
        if isinstance(row, dict) and row.get("full_name")
    }
    if not found:
        raise Refused(org + " answered no repositories at all, which is not an estate")
    return found


def open_pull_requests(api: Api, repository: str, base: str) -> list[dict]:
    """The open pull requests one repository reports against its default branch."""
    status, rows = api.paged("/repos/" + repository + "/pulls?state=open&base=" +
                             urllib.parse.quote(base, safe=""))
    if status != 200:
        raise Refused("reading the open pull requests of " + repository +
                      " answered HTTP " + str(status))
    if len(rows) >= PAGE:
        raise Refused(repository + " reports " + str(len(rows)) +
                      " open pull requests on one branch; this pass reads one page and"
                      " will not call a truncated listing a sweep")
    return rows


def checks(api: Api, repository: str, head: str) -> str:
    """'running' / 'failed' / 'settled' / 'unreadable' for the checks on one head.

    SonarCloud reports a commit status and CodeQL a check run, so one reporter alone
    would call a head settled while the other was still working.
    """
    status, body, _headers = api.call("GET", "/repos/" + repository + "/commits/" + head +
                                      "/check-runs?filter=latest&per_page=" + str(PAGE))
    if status != 200:
        return "unreadable"
    for run in (body or {}).get("check_runs") or []:
        if run.get("status") != "completed":
            return "running"
        if str(run.get("conclusion") or "") in FAILED_CONCLUSIONS:
            return "failed"
    status, body, _headers = api.call("GET", "/repos/" + repository + "/commits/" + head +
                                      "/status")
    if status != 200:
        return "unreadable"
    states = [str(entry.get("state") or "") for entry in (body or {}).get("statuses") or []]
    if any(state not in FAILED_STATES for state in states):
        return "running"
    if any(state in FAILED_STATES for state in states):
        return "failed"
    return "settled"


def candidate(repository: str, pr: dict, default_branch: str) -> str:
    """What a listing can decide on its own: identity, opt-in, target, and the head.

    A listing leaves mergeability unknown - GitHub computes it per pull request - so
    this is the cheap half of the refusal, and the authoritative half is read for each
    candidate separately.
    """
    if repository in HELD:
        return "held: " + HELD[repository]
    if pr.get("draft"):
        return "draft"
    base = (pr.get("base") or {}).get("ref")
    if base != default_branch:
        return "targets " + str(base) + ", not " + default_branch
    author = ((pr.get("user") or {}).get("login")) or ""
    if author not in BOT_AUTHORS:
        return "authored by " + (author or "an unreadable account") + ", which is not a bot"
    labels = [label.get("name") for label in pr.get("labels") or [] if isinstance(label, dict)]
    if OPT_IN_LABEL not in labels:
        return "carries no " + OPT_IN_LABEL + " label, so no request is waiting on it"
    if not SHA.match(str((pr.get("head") or {}).get("sha") or "")):
        return "no readable head commit"
    return ""


def mergeability(pr: dict) -> tuple[str, str]:
    """(mergeable, merge state) in one vocabulary, from either shape GitHub answers in.

    A pull request read reports `mergeable` as a boolean and `mergeable_state` in lower
    case; a listing reports `mergeable: null` and `mergeable_state: "unknown"`, which is
    a question and never an answer. Both are read here so a caller cannot pass a listing
    for a deciding read.
    """
    mergeable = pr.get("mergeable")
    if isinstance(mergeable, bool):
        state = str(pr.get("mergeable_state") or ("MERGEABLE" if mergeable else "CONFLICTING"))
        return ("MERGEABLE" if mergeable else "CONFLICTING"), state.upper()
    if mergeable is None and pr.get("mergeable_state"):
        return str(pr.get("mergeable_state") or "UNKNOWN").upper(), \
            str(pr.get("mergeable_state") or "UNKNOWN").upper()
    return (str(pr.get("mergeable") or "UNKNOWN").upper(),
            str(pr.get("mergeStateStatus") or "UNKNOWN").upper())


def refusal(repository: str, pr: dict, default_branch: str) -> str:
    """Why this pull request is not a head to advance, or '' when it is one."""
    reason = candidate(repository, pr, default_branch)
    if reason:
        return reason
    mergeable, state = mergeability(pr)
    if mergeable in REFUSED_MERGEABLE:
        return "mergeable " + mergeable + ", which an update cannot fix"
    if mergeable != "MERGEABLE":
        return "mergeable " + mergeable + ", so this pass cannot say an update applies"
    if state != UPDATABLE:
        return "merge state " + state + ", not " + UPDATABLE
    return ""


def advance(api: Api, repository: str, pr: dict, default_branch: str,
            dry_run: bool) -> dict:
    """Re-read one head and update it, or refuse with what the fresh read says.

    The deciding read is the single pull request, because only that read computes
    mergeability: a listing answers `unknown` for every head, and acting on it would
    be a guess. The suite is read after the head has been confirmed, and a head whose
    run is still in flight is left for a later pass rather than bumped mid-run.
    """
    number = pr["number"]
    head = pr["head"]["sha"]
    fresh = api.read("/repos/" + repository + "/pulls/" + str(number))
    reason = refusal(repository, fresh, default_branch)
    if reason:
        raise Refused("the fresh read withdrew it: " + reason)
    if (fresh.get("head") or {}).get("sha") != head:
        raise Refused("the head moved while this pass was reading it")
    verdict = checks(api, repository, head)
    if verdict == "running":
        raise Refused("its checks are still running; advancing it would discard the run"
                      " it is waiting for")
    if verdict == "failed":
        raise Refused("its checks have settled red; an update would buy a second run of a"
                      " suite that cannot carry it")
    if verdict == "unreadable":
        raise Refused("its checks could not be read, so this pass cannot say they settled")
    if dry_run:
        return {"outcome": "would-update", "head": head}
    status, body, _headers = api.call(
        "PUT", "/repos/" + repository + "/pulls/" + str(number) + "/update-branch",
        {"expected_head_sha": head})
    if status not in {200, 202}:
        message = (body or {}).get("message", "no message") if isinstance(body, dict) else body
        raise Refused("the update was refused with HTTP " + str(status) + ": " + str(message))
    return {"outcome": "updated", "head": head}


def sweep(api: Api, orgs: tuple[str, ...], limit: int, dry_run: bool, pause: float,
          only: set[str] | None = None) -> dict:
    """One bounded pass over the estate: read every head, advance the stranded ones."""
    report = {"orgs": list(orgs), "limit": limit, "dryRun": dry_run,
              "repositories": [], "updated": [], "refused": [], "errors": []}
    budget = limit
    for org in orgs:
        try:
            found = estate(api, org)
        except Refused as error:
            report["errors"].append({"repository": org, "reason": str(error)})
            continue
        for repository, facts in sorted(found.items()):
            if only is not None and repository not in only:
                continue
            default_branch = facts["default_branch"]
            entry = {"repository": repository, "open": 0, "advanced": [], "refused": [],
                     "notSwept": 0}
            try:
                if not facts["writable"]:
                    raise Refused("this token cannot push to it")
                rows = open_pull_requests(api, repository, default_branch)
            except Refused as error:
                entry["refused"].append({"number": None, "reason": str(error)})
                report["refused"].append({"repository": repository, "number": None,
                                          "reason": str(error)})
                report["repositories"].append(entry)
                continue
            entry["open"] = len(rows)
            for pr in rows:
                reason = candidate(repository, pr, default_branch)
                if reason:
                    entry["refused"].append({"number": pr["number"], "reason": reason})
                    report["refused"].append({"repository": repository,
                                              "number": pr["number"], "reason": reason})
                    continue
                if budget <= 0:
                    entry["notSwept"] += 1
                    continue
                try:
                    outcome = advance(api, repository, pr, default_branch, dry_run)
                except Refused as error:
                    entry["refused"].append({"number": pr["number"], "reason": str(error)})
                    report["refused"].append({"repository": repository,
                                              "number": pr["number"], "reason": str(error)})
                    continue
                budget -= 1
                entry["advanced"].append({"number": pr["number"], **outcome})
                report["updated"].append({"repository": repository, "number": pr["number"],
                                          **outcome})
                if pause and not dry_run:
                    time.sleep(pause)
            report["repositories"].append(entry)
    return report


def report_path(name: str) -> Path:
    """The one place this pass writes its report: a bare name in the temporary area.

    The name is checked against the shape a file name may have and then joined to a
    directory this process did not take from the caller, so a dispatch cannot ask the
    pass to write a report into a checkout or over a path of its own choosing.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json", name):
        raise Refused("A report must be named as a plain file name ending in .json: " +
                      str(name))
    area = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve()
    return area / name


def summary(report: dict) -> str:
    """What this pass did, in the words the run's log is read in."""
    verb = "Would advance" if report["dryRun"] else "Advanced"
    lines = [verb + " " + str(len(report["updated"])) + " head(s), of a limit of " +
             str(report["limit"]) + "."]
    for row in report["updated"]:
        lines.append("  " + row["repository"] + "#" + str(row["number"]) + " at " + row["head"])
    for row in report["errors"]:
        lines.append("  could not read " + row["repository"] + ": " + row["reason"])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--orgs", default="victron-venus",
                        help="comma-separated organisations or accounts to sweep")
    parser.add_argument("--only", default="",
                        help="comma-separated owner/repository names, for one named branch")
    parser.add_argument("--limit", type=int, default=10,
                        help="how many heads this pass may advance at most")
    parser.add_argument("--pause", type=float, default=2.0,
                        help="seconds between updates, so a sweep is a sequence of writes")
    parser.add_argument("--dry-run", action="store_true",
                        help="report what this pass would advance, and write nothing")
    parser.add_argument("--report-name", default=None, metavar="NAME.json",
                        help="write this pass's report into the runner's temporary area")
    arguments = parser.parse_args(argv)
    if arguments.limit < 0:
        parser.error("--limit cannot be negative: a pass that may not run is --limit 0")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        print("::error title=No token::GH_TOKEN is unset, so no head could be read",
              file=sys.stderr)
        return 2
    orgs = tuple(name.strip() for name in arguments.orgs.split(",") if name.strip())
    if not orgs:
        print("::error title=No organisation::--orgs is empty, so nothing was swept",
              file=sys.stderr)
        return 2
    only = {name.strip() for name in arguments.only.split(",") if name.strip()} or None
    try:
        report = sweep(Api(token), orgs, arguments.limit, arguments.dry_run,
                       arguments.pause, only)
    except Refused as error:
        print("::error title=Behind head updater::" + str(error), file=sys.stderr)
        return 2
    print(summary(report))
    if arguments.report_name:
        report_path(arguments.report_name).write_text(json.dumps(report, indent=2) + "\n",
                                                      encoding="utf-8")
    return 1 if report["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
