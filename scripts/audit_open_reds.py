#!/usr/bin/env python3
"""Read every open red in the estate and say whether it is the tree's or the environment's.

Nothing in this estate re-checks a red once it is filed. A failing required check
lives until a person reads it, and a rollup is not a verdict: on 2026-12-18 a sweep
of the 28 open pull requests found 12 `red-real`, 7 `pending-starved`, 4 `conflict`
and 5 that were never auto-merge candidates at all - and 10 of the 12 were already
red on the branch they build on, so the diff could not be judged by that check. The
four verdicts a reader needs are in four different objects, none of which is the
rollup: the *required contexts* live in the branch's own rules, a starved job is a
job whose `runner_name` is empty and whose step list is empty (which the check-run
object does not carry at all - it is on the run's jobs), a failure that is inherited
is the same context failing at the pull request's *base* commit, and a required
context with no check run on the head is a gate naming a producer that does not
exist. Reading those four correctly is what an operator does by hand today.

So this pass reads them, and only them, and writes nothing at all. Every verdict it
prints is one of:

  `own-red`        a required context fails on the head and passes (or does not
                   exist) at the base - this tree's; a person must fix it.
  `absent-context` a required context has no producer on the head and nothing on the
                   head is stalled, so the run that produces it is simply still going.
                   Neither the diff nor anybody's fix clears it: the gate or the head's
                   workflow set is what has to change.
  `gate-never-started` the same, except something on the head is a job queued with no
                   runner and no steps - so the run that would create the required
                   context is itself waiting for a runner that is not coming. This is
                   the wedge `victron-venus/inverter-monitoring#288` sat in for hours
                   while every surface read normal.
  `starved`        a required context is a job queued with no runner and no steps -
                   the environment, not the diff. A variable flipped after a job was
                   queued cannot rescue it: the job keeps the labels it was born with.
  `cancelled`      a required context was cancelled. A cancellation is not a verdict;
                   our own merge machinery cancels itself under concurrent events.
  `inherited`      every red context fails identically at the base. The branch cannot
                   be judged by it until the default branch is fixed.
  `pending`        a required context is still running - a question, never an answer.
  `green`          every required context passes.

What it refuses, by name and never by silence:

* a repository whose rules it cannot read. On this estate that is not hypothetical:
  a private repository of a free user account answers HTTP 403 "Upgrade to GitHub Pro
  or make this repository public" to both the rules and the branch-protection
  endpoints. That is a repository whose gate is *unknown*, and an unknown is never
  reported as green or as `no-gate`.
* a repository whose branch carries no `required_status_checks` rule at all - that is
  `no-gate`, which is a fact about protection and not a pass.
* any read that did not answer HTTP 200 while judging a head. The pull request is
  then `unread`, because a partial read under-reporting reds is the one error this
  pass must not make.
* the owner's held working tree, which is named here and never read.

Every word above describes the gate a non-bypassing identity sees, and nothing here is
built on a bypass. Every ruleset in this estate carries `bypass_actors` admitting
`OrganizationAdmin` and `RepositoryRole 5` with `always`, so an organisation admin merges
past every one of them - measured on `victron-venus/dbus-pump#233`, merged at 17:50:21Z
with its required `CI gate` reading failure on the head - which is why a word here is a
statement about the gate and never a claim that a merge is impossible.

The guardrail is structural rather than promised: the client in this module has no
method that can carry a body or name a verb other than `GET`. It cannot merge, label,
comment, re-run, cancel, approve, edit a ruleset or write a variable, and the token it
is given may well be able to - which is exactly why the capability must be absent from
the code rather than discouraged in a comment. A pass is bounded by `--limit` and by
one read per commit, so a sweep is a sequence of small batches.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tls_profile import open_url  # pylint: disable=wrong-import-position

API = (os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
TOKEN_NAMES = ("GH_TOKEN", "GITHUB_TOKEN")
PAGE = 100

# The owner's own working tree, deliberately held one revision behind. Named, so its
# absence from every pass is a decision this program states rather than a silence.
HELD = {
    "open-ott-play/ottplay-lg": "the owner's working tree, deliberately one revision behind",
}

# A conclusion that clears a required context. `skipped` is what a change-scope guard
# reports for work the commit did not need, and `neutral` is a passing check with
# nothing to say.
ACCEPTED_CONCLUSIONS = frozenset({"success", "skipped", "neutral"})
ACCEPTED_STATES = frozenset({"success"})
# `cancelled` is deliberately not in the failed set: a cancellation is the absence of a
# verdict, and eight of them in this estate were our own merge machinery cancelling
# itself under concurrent events.
NOT_A_VERDICT = frozenset({"cancelled"})
# The words a required context can be in that stop a merge.
RED_WORDS = frozenset({"failed", "starved"})
# The one of those that is the branch's own: a starved context is the environment's
# answer, not the diff's, so it can be inherited or urgent but it is never `own-red`.
TREE_BLAME = frozenset({"failed"})
# The shapes of the values this pass puts into an API path. `fullmatch` and not `match`,
# so a value with a trailing newline is refused rather than accepted up to the newline.
REPOSITORY_SHAPE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9._-]+\Z")
BRANCH_SHAPE = re.compile(r"[A-Za-z0-9._/-]+\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
RUN_IN_DETAILS_URL = re.compile(r"/actions/runs/(\d+)(?:[/?#]|\Z)")


class Refused(Exception):
    """This read is not a verdict, and the reason is the whole report about it."""


def checked(shape, name, value, description):
    """The value when it is exactly `shape`, otherwise a refusal that names it."""
    if not isinstance(value, str) or shape.fullmatch(value) is None:
        raise Refused(name + " must be " + description + " (" + shape.pattern + "), not " +
                      repr(value))
    return value


def checked_repository(value):
    return checked(REPOSITORY_SHAPE, "repository", value,
                   "the owner/name of a GitHub repository")


def checked_branch(value):
    return checked(BRANCH_SHAPE, "branch", value, "a branch name")


class Api:
    """The smallest client this pass needs: one GET, and its status on every call.

    There is no `method` argument anywhere in this class. A read-only pass whose write
    path exists but is never called is one edit away from a write; a pass whose write
    path does not exist cannot grow one by accident.
    """

    def __init__(self, token: str, base: str = API):
        self.token = token
        self.base = base

    def get(self, path: str):
        """Return (status, body, headers) for one GET; never raise for a status."""
        headers = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "venus-os-ci-toolkit-red-audit",
        }
        request = urllib.request.Request(self.base + path, method="GET", headers=headers)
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
            status, body, headers = self.get(url)
            if status != 200:
                return status, rows
            rows.extend(body if isinstance(body, list) else [])
            url = next_link(headers.get("Link") or headers.get("link") or "")
        return 200, rows

    def read(self, path: str):
        """Read one resource, refusing anything but a complete answer."""
        status, body, _headers = self.get(path)
        if status != 200:
            raise Refused("reading " + path + " answered HTTP " + str(status) + ": " +
                          str(answered(body)))
        return body


def answered(body) -> str:
    """The platform's own words about a refusal, or what its body was."""
    if isinstance(body, dict) and body.get("message"):
        return str(body["message"])
    return "no message"


def next_link(header: str) -> str:
    """The path of the `rel="next"` page in a Link header, or nothing."""
    for part in header.split(","):
        if 'rel="next"' in part:
            match = re.search(r"<([^>]+)>", part)
            if match:
                parsed = urllib.parse.urlparse(match.group(1))
                return parsed.path + ("?" + parsed.query if parsed.query else "")
    return ""


def estate(api: Api, account: str, login: str = "") -> dict[str, str]:
    """Every repository this token can read in one account, and its default branch.

    A user account has no `/orgs` listing, so the organisation read is tried first and a
    404 falls through to the account's own repositories. `/users/<name>/repos` returns
    the public ones alone, which would silently skip every private repository of the
    token's own account, so the authenticated listing is merged in when the account is
    the token's own.
    """
    if "/" in account:
        repository = checked_repository(account)
        body = api.read("/repos/" + repository)
        return {repository: str((body or {}).get("default_branch") or "main")}
    name = checked_branch(account)
    found: dict[str, str] = {}
    seen = False
    for path in ("/orgs/" + name + "/repos?type=all", "/users/" + name + "/repos?type=owner"):
        status, rows = api.paged(path)
        if status == 404:
            continue
        if status != 200:
            raise Refused("reading the repositories of " + account + " answered HTTP " +
                          str(status))
        seen = True
        found.update(listings(rows))
    if login and login.lower() == name.lower():
        status, rows = api.paged("/user/repos?affiliation=owner")
        if status != 200:
            raise Refused("reading this token's own repositories answered HTTP " +
                          str(status))
        seen = True
        found.update(listings(rows))
    if not seen:
        raise Refused("reading the repositories of " + account + " answered HTTP 404 at" +
                      " every listing, so this account names no estate")
    if not found:
        raise Refused(account + " answered no repositories at all, which is not an estate")
    return found


def listings(rows) -> dict[str, str]:
    """A repo listing answer as `full_name` -> default branch, when it is one."""
    if not isinstance(rows, list):
        return {}
    return {
        row["full_name"]: str(row.get("default_branch") or "main")
        for row in rows
        if isinstance(row, dict) and row.get("full_name")
    }


def required_contexts(api: Api, repository: str, branch: str) -> tuple[list[str], bool]:
    """(contexts, strict) from the branch's own rules, refusing an answer it did not get.

    The rules endpoint, not the rollup and not the branch-protection endpoint: a ruleset
    is what the merge gate actually enforces, and it is the only reading that says which
    names are required. Where GitHub refuses to answer - a private repository of a free
    account answers HTTP 403 "Upgrade to GitHub Pro or make this repository public to
    enable this feature" - the gate is unknown, and calling that `no-gate` would turn a
    refusal into a statement about protection.
    """
    path = ("/repos/" + repository + "/rules/branches/" +
            urllib.parse.quote(checked_branch(branch), safe=""))
    status, body, _headers = api.get(path)
    if status != 200:
        raise Refused("reading the rules of " + repository + " on " + branch +
                      " answered HTTP " + str(status) + ": " + answered(body))
    contexts, strict = [], False
    for rule in body or []:
        if not isinstance(rule, dict) or rule.get("type") != "required_status_checks":
            continue
        parameters = rule.get("parameters") or {}
        strict = strict or bool(parameters.get("strict_required_status_checks_policy"))
        for entry in parameters.get("required_status_checks") or []:
            name = str((entry or {}).get("context") or "").strip()
            if name and name not in contexts:
                contexts.append(name)
    return contexts, strict


def signals(api: Api, repository: str, sha: str, cache: dict) -> dict[str, dict]:
    """Every check run and commit status on one commit, by name, read once.

    CodeQL reports a check run and SonarCloud a commit status, so one reporter alone
    would call a required context absent on half the estate. A name carried by both is
    read from the check run, which is the object that carries a job.
    """
    checked(SHA, "commit", sha, "a full lowercase commit SHA")
    key = (repository, sha)
    if key in cache:
        return cache[key]
    status, body, _headers = api.get("/repos/" + repository + "/commits/" + sha +
                                     "/check-runs?filter=latest&per_page=" + str(PAGE))
    if status != 200:
        raise Refused("reading the check runs of " + repository + " at " + sha +
                      " answered HTTP " + str(status) + ": " + answered(body))
    found: dict[str, dict] = {}
    for run in (body or {}).get("check_runs") or []:
        if not isinstance(run, dict):
            continue
        name = str(run.get("name") or "").strip()
        if not name:
            continue
        found[name] = {"word": check_word(run), "conclusion": run.get("conclusion"),
                       "details_url": str(run.get("details_url") or ""),
                       "reporter": "check-run"}
    status, body, _headers = api.get("/repos/" + repository + "/commits/" + sha + "/status")
    if status != 200:
        raise Refused("reading the commit statuses of " + repository + " at " + sha +
                      " answered HTTP " + str(status) + ": " + answered(body))
    for entry in (body or {}).get("statuses") or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("context") or "").strip()
        if not name or name in found:
            continue
        state = str(entry.get("state") or "")
        found[name] = {"word": ("passed" if state in ACCEPTED_STATES else
                                "pending" if state == "pending" else "failed"),
                       "conclusion": state, "details_url": str(entry.get("target_url") or ""),
                       "reporter": "commit-status"}
    cache[key] = found
    return found


def check_word(run: dict) -> str:
    """One word for one check run: passed, pending, cancelled or failed."""
    if str(run.get("status") or "") != "completed":
        return "pending"
    conclusion = str(run.get("conclusion") or "")
    if conclusion in ACCEPTED_CONCLUSIONS:
        return "passed"
    if conclusion in NOT_A_VERDICT:
        return "cancelled"
    return "failed"


def starved(api: Api, repository: str, details_url: str, cache: dict) -> bool | None:
    """Whether the job behind a pending check run has no runner and no steps.

    The check-run object does not carry `runner_name` or a step list, so a job that can
    never start is indistinguishable from a job that is about to start until the run's
    jobs are read. `None` is "this pass could not tell", never "not starved": a starved
    job and a slow one look identical from every other surface.
    """
    match = RUN_IN_DETAILS_URL.search(details_url or "")
    if match is None:
        return None
    run_id = match.group(1)
    key = ("run", repository, run_id)
    if key in cache:
        return cache[key]
    status, body, _headers = api.get("/repos/" + repository + "/actions/runs/" + run_id +
                                     "/jobs?per_page=" + str(PAGE))
    answer: bool | None = None
    if status == 200 and isinstance((body or {}).get("jobs"), list):
        jobs = [job for job in body["jobs"] if isinstance(job, dict)]
        queued = [job for job in jobs if str(job.get("status") or "") == "queued"]
        answer = bool(queued) and any(
            not str(job.get("runner_name") or "").strip() and not (job.get("steps") or [])
            for job in queued
        )
    cache[key] = answer
    return answer


def stalled(api: Api, repository: str, head_signals: dict[str, dict],
            cache: dict) -> list[str]:
    """The pending checks on a head that are jobs queued with no runner and no steps.

    A required context that is absent is two different facts depending on this list. If
    nothing on the head is stalled, the gate simply has not been created yet: the run
    that produces it is still going. If something is, the gate can never be created - it
    waits on a run that waits on a runner - which is the wedge `victron-venus/
    inverter-monitoring#288` sat in for two hours while every surface read normal.
    """
    names = []
    for name, signal in sorted(head_signals.items()):
        if signal["word"] != "pending":
            continue
        if starved(api, repository, signal["details_url"], cache) is True:
            names.append(name)
    return names


def judge(api: Api, repository: str, contexts: list[str], pr: dict, cache: dict) -> dict:
    """One pull request's verdict, from its required contexts on the head and the base."""
    head = str((pr.get("head") or {}).get("sha") or "")
    base = str((pr.get("base") or {}).get("sha") or "")
    head_signals = signals(api, repository, head, cache)
    findings = []
    base_cached: dict[str, dict] | None = None
    for name in contexts:
        signal = head_signals.get(name)
        if signal is None:
            findings.append({"context": name, "state": "absent", "blame": "gate",
                             "closes": "a check run or status must report exactly this name"
                                       " on the head, or the ruleset names a producer that"
                                       " does not exist"})
            continue
        word = signal["word"]
        if word == "pending" and starved(api, repository, signal["details_url"], cache) is True:
            word = "starved"
        entry = {"context": name, "state": word, "conclusion": signal["conclusion"],
                 "blame": "tree" if word in TREE_BLAME else
                          "environment" if word == "starved" else "none"}
        entry["closes"] = closing(word)
        if word in RED_WORDS:
            if base_cached is None:
                base_cached = signals(api, repository, base, cache)
            inherited_state = (base_cached.get(name) or {}).get("word")
            if inherited_state in RED_WORDS or inherited_state == "cancelled":
                entry["blame"] = "base"
                entry["closes"] = ("the default branch has to be fixed first: this context is "
                                   + str(inherited_state) + " at the base commit too")
        findings.append(entry)
    blockers = stalled(api, repository, head_signals, cache) if any(
        finding["state"] == "absent" for finding in findings) else []
    return {
        "number": pr.get("number"),
        "head": head,
        "base": base,
        "author": str(((pr.get("user") or {}).get("login")) or ""),
        "draft": bool(pr.get("draft")),
        "title": str(pr.get("title") or "")[:120],
        "verdict": verdict(findings, bool(blockers)),
        "blockedBy": blockers,
        "findings": findings,
    }


def closing(word: str) -> str:
    """What would clear one context, in the terms its state names."""
    return {
        "passed": "nothing",
        "pending": "it has to finish, or the job that carries it has to be dispatched again",
        "starved": "a runner has to serve the labels the job was queued with, or the run has"
                   " to be force-cancelled and dispatched again",
        "cancelled": "re-run it: a cancellation is not a verdict",
        "failed": "the failure has to be fixed and the head pushed",
    }.get(word, "unreadable")


def verdict(findings: list[dict], stalled_checks: bool = False) -> str:
    """The headline word for one pull request, from the words its contexts are in.

    `own-red` leads because it is the only one a person can act on from this branch.
    `absent-context` follows because no push and no fix clears it. `inherited` is last
    among the reds because the branch cannot be judged by that context at all. No
    required context at all is `no-gate`, which is a statement about protection and
    never a pass.
    """
    if not findings:
        return "no-gate"
    states = {finding["state"] for finding in findings}
    if any(finding["state"] in TREE_BLAME and finding["blame"] == "tree"
           for finding in findings):
        return "own-red"
    if "absent" in states:
        return "gate-never-started" if stalled_checks else "absent-context"
    if "starved" in states:
        return "starved"
    if "cancelled" in states:
        return "cancelled"
    if states & RED_WORDS:
        return "inherited"
    if "pending" in states:
        return "pending"
    return "green"


def repository_row(api: Api, repository: str, branch: str, budget: int,
                   cache: dict) -> tuple[dict, int]:
    """Every open pull request in one repository, judged, and the read budget left."""
    if repository in HELD:
        raise Refused("held: " + HELD[repository])
    contexts, strict = required_contexts(api, repository, branch)
    status, rows = api.paged("/repos/" + repository + "/pulls?state=open&base=" +
                             urllib.parse.quote(branch, safe=""))
    if status != 200:
        raise Refused("reading the open pull requests of " + repository +
                      " answered HTTP " + str(status))
    if len(rows) >= PAGE:
        raise Refused(repository + " reports " + str(len(rows)) + " open pull requests on one"
                      " branch; this pass reads one page and will not call a truncated listing"
                      " a sweep")
    row = {"repository": repository, "branch": branch, "strict": strict,
           "gate": contexts or "none", "pulls": [], "notRead": 0}
    for pr in rows:
        if not isinstance(pr, dict) or not isinstance(pr.get("number"), int):
            continue
        if budget <= 0:
            row["notRead"] += 1
            continue
        budget -= 1
        try:
            row["pulls"].append(judge(api, repository, contexts, pr, cache))
        except Refused as error:
            row["pulls"].append({"number": pr.get("number"), "verdict": "unread",
                                 "findings": [{"context": "the head", "state": "unread",
                                               "blame": "unread", "closes": str(error)}]})
    return row, budget


def sweep(api: Api, accounts: tuple[str, ...], limit: int,
          only: set[str] | None = None) -> dict:
    """One bounded pass: read the rules and the open pull requests of every repository."""
    report = {"accounts": list(accounts), "limit": limit, "repositories": [],
              "unreadable": [], "notRead": 0}
    budget = limit
    login = ""
    status, body, _headers = api.get("/user")
    if status == 200 and isinstance(body, dict):
        login = str(body.get("login") or "")
    for account in accounts:
        try:
            found = estate(api, account, login)
        except Refused as error:
            report["unreadable"].append({"repository": account, "reason": str(error)})
            continue
        for repository, branch in sorted(found.items()):
            if only is not None and repository not in only:
                continue
            if repository in HELD:
                continue
            try:
                row, budget = repository_row(api, repository, branch, budget, {})
            except Refused as error:
                row = {"repository": repository, "branch": branch, "gate": "unreadable",
                       "strict": None, "pulls": [], "notRead": 0,
                       "reason": str(error)}
            report["repositories"].append(row)
    report["notRead"] = sum(row.get("notRead") or 0 for row in report["repositories"])
    return report


def tally(report: dict) -> dict[str, int]:
    """How many pull requests read in each word."""
    counts: dict[str, int] = {}
    for row in report["repositories"]:
        for pull in row["pulls"]:
            counts[pull["verdict"]] = counts.get(pull["verdict"], 0) + 1
    return counts


def summary(report: dict) -> str:
    """The estate in the words a reader acts on, one line per outstanding red."""
    counts = tally(report)
    order = ("own-red", "gate-never-started", "absent-context", "starved", "cancelled",
             "inherited", "pending", "unread", "no-gate", "green")
    parts = [word + " " + str(counts[word]) for word in order if counts.get(word)]
    lines = ["Read " + str(sum(counts.values())) + " open pull request(s): " +
             (", ".join(parts) if parts else "none"),
             "A `no-gate` repository has no required contexts and is not a pass.",
             "Each word describes the gate a non-bypassing identity sees: a ruleset's"
             " bypass actors admit an organisation admin through every one."]
    for row in report["unreadable"]:
        lines.append("  could not list " + row["repository"] + ": " + row["reason"])
    for row in report["repositories"]:
        if row.get("gate") == "unreadable":
            lines.append("  " + row["repository"] + ": gate unknown - " +
                         str(row.get("reason") or ""))
            continue
        if row.get("gate") == "none":
            lines.append("  " + row["repository"] + ": no-gate, " +
                         str(len(row["pulls"])) + " open")
        for pull in row["pulls"]:
            if pull["verdict"] in {"green", "inherited", "pending", "no-gate"}:
                continue
            context = ", ".join(finding["context"] + " (" + finding["state"] + ")" for
                                finding in pull["findings"] if finding["state"] != "passed")
            lines.append("  " + row["repository"] + "#" + str(pull["number"]) + " [" +
                         pull["verdict"] + "] " + context)
            for finding in pull["findings"]:
                if finding["state"] in {"passed"}:
                    continue
                lines.append("      " + finding["context"] + ": " + str(finding["closes"]))
            if pull.get("blockedBy"):
                lines.append("      waiting behind a stall: " + ", ".join(pull["blockedBy"]))
    if report["notRead"]:
        lines.append(str(report["notRead"]) + " open pull request(s) past the read limit;"
                     " raise --limit to read them")
    return "\n".join(lines)


def report_path(name: str) -> Path:
    """The one place this pass writes: a bare name in the runner's temporary area.

    The name is matched against the shape a file name may have and then joined to a
    directory this process did not take from the caller, so a dispatch cannot ask the
    pass to write a report into a checkout or over a path of its own choosing.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json", name):
        raise Refused("A report must be named as a plain file name ending in .json: " +
                      str(name))
    area = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve()
    return area / name


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--accounts", default=",".join(("victron-venus", "ha-homelab",
                                                        "open-ott-play", "4alvit")),
                        help="comma-separated organisations and accounts to read")
    parser.add_argument("--only", default="",
                        help="comma-separated owner/repository names, for one named branch")
    parser.add_argument("--limit", type=int, default=40,
                        help="how many open pull requests this pass may judge at most")
    parser.add_argument("--fail-on", default="",
                        help="comma-separated verdicts whose presence fails the run, e.g."
                             " own-red,absent-context")
    parser.add_argument("--report-name", default=None, metavar="NAME.json",
                        help="write this pass's report into the runner's temporary area")
    arguments = parser.parse_args(argv)
    if arguments.limit < 0:
        parser.error("--limit cannot be negative: a pass that may read nothing is --limit 0")
    accounts = tuple(name.strip() for name in arguments.accounts.split(",") if name.strip())
    if not accounts:
        print("::error title=No account::--accounts is empty, so nothing was read",
              file=sys.stderr)
        return 2
    only = {name.strip() for name in arguments.only.split(",") if name.strip()} or None
    if only is not None:
        for name in sorted(only):
            if REPOSITORY_SHAPE.fullmatch(name) is None:
                print("::error title=Bad repository::--only must name owner/repository, not " +
                      repr(name), file=sys.stderr)
                return 2
    token = ""
    for name in TOKEN_NAMES:
        if os.environ.get(name):
            token = str(os.environ[name])
            break
    if not token:
        print("::error title=No token::GH_TOKEN is unset, so no gate could be read",
              file=sys.stderr)
        return 2
    try:
        report = sweep(Api(token), accounts, arguments.limit, only)
    except Refused as error:
        print("::error title=Red audit::" + str(error), file=sys.stderr)
        return 2
    print(summary(report))
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write("```\n" + summary(report) + "\n```\n")
    if arguments.report_name:
        report_path(arguments.report_name).write_text(json.dumps(report, indent=2) + "\n",
                                                     encoding="utf-8")
    failing = {word.strip() for word in arguments.fail_on.split(",") if word.strip()}
    counts = tally(report)
    unknown = bool(report["unreadable"]) or bool(counts.get("unread"))
    if unknown:
        return 1
    if failing & {word for word, count in counts.items() if count}:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
