#!/usr/bin/env python3
"""Skip a backup schedule only after a recent, completed production sweep."""

import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PRODUCER_STEP = "Update reviewed CI and application dependencies"
PRODUCTION_MARKER = "Record completion-qualified Renovate production sweep"
# Covers the 24h self-hosted queue limit, 150m job ceiling and daily cycle.
HISTORY_HOURS = 72
MAX_PAGES = 3
MAX_JOB_LOOKUPS = 12
PRIMARY_TIME = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d", re.ASCII)


class MetadataError(RuntimeError):
    """Incomplete metadata must not authorize another expensive sweep."""


def timestamp(value):
    if not isinstance(value, str):
        raise MetadataError("Missing Actions timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise MetadataError("Invalid Actions timestamp") from error
    if parsed.tzinfo is None:
        raise MetadataError("Actions timestamp has no timezone")
    return parsed


def cycle_start(now, primary_time):
    if not PRIMARY_TIME.fullmatch(primary_time):
        raise MetadataError("Invalid primary UTC schedule time")
    hour, minute = map(int, primary_time.split(":"))
    start = now.astimezone(dt.timezone.utc).replace(hour=hour, minute=minute, second=0, microsecond=0)
    return start if now >= start else start - dt.timedelta(days=1)


def positive_id(value):
    if isinstance(value, bool) or not str(value).isdigit() or int(value) <= 0:
        raise MetadataError("Invalid Actions identifier")
    return int(value)


class GitHub:
    def __init__(self, token):
        if not token:
            raise MetadataError("Read-only Actions token is missing")
        self.token = token

    def get(self, path):
        request = urllib.request.Request(
            "https://api.github.com/" + path,
            headers={"Authorization": "Bearer " + self.token,
                     "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"},
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                value = json.load(response)
        except urllib.error.HTTPError as error:
            raise MetadataError(f"Actions metadata request failed (HTTP {error.code})") from None
        except (ValueError, OSError):
            raise MetadataError("Actions metadata request failed") from None
        if not isinstance(value, dict):
            raise MetadataError("Unexpected Actions response")
        return value


def page(api, path, key, page):
    separator = "&" if "?" in path else "?"
    value = api.get(f"{path}{separator}per_page=100&page={page}")
    count = value.get("total_count")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise MetadataError("Missing Actions list count")
    items = value.get(key)
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise MetadataError("Incomplete Actions list")
    return count, items


def records(api, path, key):
    result = []
    expected = None
    for page_number in range(1, MAX_PAGES + 1):
        count, items = page(api, path, key, page_number)
        if expected is not None and expected != count:
            raise MetadataError("Actions list changed while paginating")
        expected = count
        result.extend(items)
        if len(items) < 100:
            if len(result) != expected:
                raise MetadataError("Incomplete Actions pagination")
            return result
    raise MetadataError("Actions history exceeds the bounded metadata budget")


def _schedule_context(api, prefix, run_id, branch):
    """The current scheduled run, its workflow and creation time."""
    current = api.get(f"{prefix}/runs/{positive_id(run_id)}")
    workflow_id = positive_id(current.get("workflow_id"))
    if current.get("event") != "schedule" or current.get("head_branch") != branch:
        raise MetadataError("Current run context does not match the schedule")
    if current.get("path") != ".github/workflows/renovate.yml":
        raise MetadataError("Unexpected updater workflow")
    return workflow_id, timestamp(current.get("created_at"))


def _history(api, prefix, workflow_id, branch, now):
    since = (now - dt.timedelta(hours=HISTORY_HOURS)).isoformat()
    query = urllib.parse.urlencode({"branch": branch, "created": ">=" + since})
    return records(api, f"{prefix}/workflows/{workflow_id}/runs?{query}", "workflow_runs")


def _earlier_active(candidate, candidate_id, current_created):
    """An earlier in-progress run for this branch, which normally settles first."""
    if candidate.get("event") not in {"schedule", "workflow_dispatch"}:
        return None
    if candidate.get("status") != "in_progress":
        return None
    if timestamp(candidate.get("created_at")) <= current_created:
        return candidate_id
    return None


def _lookup_eligible(candidate, cutoff):
    """Only recent successful runs can still carry this cycle's production sweep."""
    return (candidate.get("status") == "completed"
            and candidate.get("conclusion") == "success"
            and timestamp(candidate.get("updated_at")) >= cutoff)


def _updater_steps(job):
    """Return the single producer and marker steps, rejecting malformed job data."""
    steps = job.get("steps")
    if not isinstance(steps, list) or any(not isinstance(step, dict) for step in steps):
        raise MetadataError("Missing updater steps")
    producer = [s for s in steps if s.get("name") == PRODUCER_STEP]
    marker = [s for s in steps if s.get("name") == PRODUCTION_MARKER]
    if len(producer) > 1 or len(marker) > 1:
        raise MetadataError("Ambiguous updater steps")
    return producer, marker


def _production_completion(api, prefix, candidate):
    """Completion time of a run that produced a verified production sweep."""
    attempt = positive_id(candidate.get("run_attempt"))
    candidate_id = positive_id(candidate.get("id"))
    jobs = records(api, f"{prefix}/runs/{candidate_id}/attempts/{attempt}/jobs", "jobs")
    for job in jobs:
        if job.get("name") != "renovate" or job.get("conclusion") != "success":
            continue
        producer, marker = _updater_steps(job)
        if not producer or producer[0].get("conclusion") != "success":
            continue
        # Prior exit-zero schedules/markers predate artifact completion checks.
        # Only the new source-bound verification marker earns cycle credit.
        if not (marker and marker[0].get("conclusion") == "success"):
            continue
        return timestamp(producer[0].get("completed_at"))
    return None


def _completed_production(api, prefix, candidate, now):
    """Completion time of a candidate sweep, rejecting impossible timestamps."""
    completed = _production_completion(api, prefix, candidate)
    if completed is None:
        return None
    if completed > now + dt.timedelta(minutes=5):
        raise MetadataError("Production completion is unexpectedly in the future")
    return completed


def _history_verdict(api, prefix, workflow_id, branch, now, cutoff, run_id,
                     current_created):
    """Return why an earlier run blocks this cycle, or None when none does."""
    lookups = 0
    for candidate in _history(api, prefix, workflow_id, branch, now):
        candidate_id = positive_id(candidate.get("id"))
        if candidate_id == run_id or candidate.get("head_branch") != branch:
            continue
        active = _earlier_active(candidate, candidate_id, current_created)
        if active is not None:
            return f"earlier-run-still-active:{active}"
        if not _lookup_eligible(candidate, cutoff):
            continue
        lookups += 1
        if lookups > MAX_JOB_LOOKUPS:
            raise MetadataError("Too many recent successful runs to inspect safely")
        completed = _completed_production(api, prefix, candidate, now)
        if completed is not None and completed >= cutoff:
            return f"production-in-current-cycle:{candidate_id}"
    return None


def decide(event, repository, run_id, branch, api, now, primary_time="09:23"):
    # Dispatch retains its explicit dry-run/production input and never needs history.
    if event == "workflow_dispatch":
        return True, "manual-dispatch"
    if event != "schedule":
        raise MetadataError("Unsupported updater event")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise MetadataError("Invalid repository")
    prefix = f"repos/{repository}/actions"
    workflow_id, current_created = _schedule_context(api, prefix, run_id, branch)
    run_id = positive_id(run_id)
    cutoff = cycle_start(now, primary_time)
    blocked = _history_verdict(
        api, prefix, workflow_id, branch, now, cutoff, run_id, current_created
    )
    if blocked is not None:
        return False, blocked
    return True, "no-production-in-current-cycle"


def main():
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    api = None if event == "workflow_dispatch" else GitHub(os.environ.get("GH_TOKEN", ""))
    run, reason = decide(event, os.environ.get("GITHUB_REPOSITORY", ""),
                         os.environ.get("GITHUB_RUN_ID", ""),
                         os.environ.get("GITHUB_REF_NAME", ""), api,
                         dt.datetime.now(dt.timezone.utc),
                         os.environ.get("RENOVATE_PRIMARY_TIME", ""))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        output.write(f"run={str(run).lower()}\nreason={reason}\n")
    print(f"Renovate schedule decision: {reason}")


if __name__ == "__main__":
    try:
        main()
    except (MetadataError, KeyError) as error:
        print(f"Schedule admission failed: {error}", file=sys.stderr)
        sys.exit(1)
