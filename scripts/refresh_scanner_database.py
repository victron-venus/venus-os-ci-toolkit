#!/usr/bin/env python3
"""Refresh the pinned Trivy database when its review deadline approaches.

The pinned scanner database is a reviewed input: ``trivy_db`` in
``.github/oci-tools/sources.json`` names one manifest digest, the SHA-256 of
``trivy.db``, and the exact ``Version``, ``UpdatedAt`` and ``NextUpdate``
metadata. ``build_oci_tools.py validate`` refuses every action once the review
deadline (``NextUpdate`` plus ``SCANNER_DB_REVIEW_HORIZON``) is at most
``SCANNER_DB_REVIEW_LEAD`` away. This script is the scheduled refresh that runs
before that failure:

1. when the pinned lock is inside the warning band (or a dispatched lead), it
   resolves the digest the moving ``:2`` tag currently addresses;
2. it downloads that digest, computes ``db_sha256``, reads ``metadata.json``,
   and validates the candidate with the same bounds the lock check uses;
3. it installs the locked native closure and scans it under the old and the
   new database with ``--skip-db-update``, then diffs the findings;
4. a candidate that adds no HIGH or CRITICAL finding is written into
   ``sources.json`` with the review evidence the existing format expects and
   opened as a pull request against the default branch - never pushed to it;
5. a candidate that adds a HIGH or CRITICAL finding is not accepted: the
   script opens or updates an issue naming the new findings and the review
   they need, and says so in the run summary.

The gate itself is untouched: ``SCANNER_DB_REVIEW_LEAD``, the severity table,
the every-HIGH-blocks rule and ``--skip-db-update`` still decide every action.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
from pathlib import Path
import re
import subprocess  # nosec B404 - fixed argument vectors, never shell text
import sys
import tempfile
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_oci_tools as build  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs/OCI_TOOL_QUALIFICATION.md"
CHANGELOG = ROOT / "CHANGELOG.md"
ISSUE_MARKER = "<!-- scanner-database-refresh-issue -->"
PR_MARKER = "<!-- scanner-database-refresh -->"
ISSUE_TITLE_PREFIX = "Scanner database refresh needs review"
SIGNING_KEY_NAME = "scanner-db-refresh-signing-key"
SUMMARY_FILE = "summary.json"
DEFAULT_LEAD_DAYS = build.SCANNER_DB_REVIEW_WARNING.days
MAX_LEAD_DAYS = 30
BLOCKING_SEVERITIES = ("HIGH", "CRITICAL")
API = "https://api.github.com"
PACKAGE_VERSIONS = "/users/aquasecurity/packages/container/trivy-db/versions?per_page=20"
REGISTRY = "https://ghcr.io"
REGISTRY_TOKEN = "/token?scope=repository:aquasecurity/trivy-db:pull&service=ghcr.io"
REGISTRY_MANIFEST = "/v2/aquasecurity/trivy-db/manifests/"
MANIFEST_ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
))
USER_AGENT = "venus-os-ci-toolkit-scanner-db-refresh"
DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
ORDINALS = {
    1: "First", 2: "Second", 3: "Third", 4: "Fourth", 5: "Fifth",
    6: "Sixth", 7: "Seventh", 8: "Eighth", 9: "Ninth", 10: "Tenth",
    11: "Eleventh", 12: "Twelfth", 13: "Thirteenth", 14: "Fourteenth",
    15: "Fifteenth", 16: "Sixteenth", 17: "Seventeenth", 18: "Eighteenth",
    19: "Nineteenth", 20: "Twentieth",
}
ORDINAL_VALUES = {value.lower(): number for number, value in ORDINALS.items()}


def parse_lead_days(value):
    """Read the refresh lead as a bounded number of days."""
    try:
        days = int(str(value).strip())
    except (TypeError, ValueError) as error:
        raise ValueError("lead-days must be an integer number of days") from error
    if not 0 <= days <= MAX_LEAD_DAYS:
        raise ValueError(f"lead-days must be between 0 and {MAX_LEAD_DAYS}")
    return datetime.timedelta(days=days)


def review_deadline(spec):
    """The instant at which the lock's scheduled review falls due."""
    return build.scanner_database_time(spec["next_update"]) + build.SCANNER_DB_REVIEW_HORIZON


def refresh_due(spec, now, lead=None):
    """Whether the pinned lock is inside the refresh lead."""
    lead = build.SCANNER_DB_REVIEW_WARNING if lead is None else lead
    return review_deadline(spec) - now <= lead


def evaluate_candidate(spec, now):
    """Validate a candidate record with the lock's own bounds.

    The candidate must also clear ``SCANNER_DB_REVIEW_LEAD`` itself, so a
    refresh cannot replace one due pin with another.
    """
    try:
        _, _, deadline, remaining = build.validate_scanner_database_record(spec, now)
    except (ValueError, TypeError, KeyError) as error:
        return {"status": "unreadable-metadata", "reason": str(error)}
    if remaining <= build.SCANNER_DB_REVIEW_LEAD:
        return {
            "status": "stale-candidate",
            "reason": (
                "Candidate scanner database is already due for scheduled review: its "
                f"deadline {deadline:%Y-%m-%dT%H:%MZ} is at most "
                f"{build.SCANNER_DB_REVIEW_LEAD.days} days away"
            ),
        }
    return {
        "status": "valid",
        "deadline": deadline.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "remaining_seconds": int(remaining.total_seconds()),
    }


def candidate_spec(digest, db_sha256, metadata):
    """Build the ``trivy_db`` record from downloaded bytes and metadata."""
    return {
        "repository": build.SCANNER_DB_REPOSITORY,
        "digest": digest,
        "db_sha256": db_sha256,
        "version": metadata.get("Version"),
        "updated_at": metadata.get("UpdatedAt"),
        "next_update": metadata.get("NextUpdate"),
    }


def read_database_metadata(cache):
    """Read the downloaded database metadata, refusing anything unreadable."""
    path = cache / build.DB_METADATA
    if not path.is_file():
        raise ValueError("Downloaded scanner database has no metadata.json")
    try:
        metadata = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise ValueError(f"Downloaded scanner database metadata is unreadable: {error}") from error
    if not isinstance(metadata, dict):
        raise ValueError("Downloaded scanner database metadata is not a JSON object")
    return metadata


def unreadable_candidate(reason):
    """The candidate result for a database whose metadata cannot be read."""
    return {
        "spec": None,
        "metadata": None,
        "evaluation": {"status": "unreadable-metadata", "reason": reason},
    }


def read_candidate_from_cache(cache, digest, now):
    """Read and validate the candidate database from a downloaded cache."""
    database = cache / "db/trivy.db"
    if not database.is_file():
        return unreadable_candidate("Downloaded scanner database has no trivy.db")
    try:
        metadata = read_database_metadata(cache)
    except ValueError as error:
        return unreadable_candidate(str(error))
    spec = candidate_spec(digest, build.digest(database), metadata)
    return {"spec": spec, "metadata": metadata, "evaluation": evaluate_candidate(spec, now)}


def finding_from_vulnerability(vulnerability, target, klass, kind):
    """One scanner finding with the fields the gate reads."""
    data_source = vulnerability.get("DataSource") or {}
    return {
        "id": str(vulnerability.get("VulnerabilityID") or ""),
        "package": str(vulnerability.get("PkgName") or ""),
        "installed": str(vulnerability.get("InstalledVersion") or ""),
        "severity": str(vulnerability.get("Severity") or ""),
        "fixed": str(vulnerability.get("FixedVersion") or ""),
        "data_source": str(data_source.get("ID") or ""),
        "status": str(vulnerability.get("Status") or ""),
        "target": target,
        "class": klass,
        "type": kind,
    }


def extract_findings(data):
    """Extract every scanner finding with the fields the gate reads."""
    findings = []
    for result in data.get("Results", []) or []:
        target = str(result.get("Target") or "")
        klass = str(result.get("Class") or "")
        kind = str(result.get("Type") or "")
        for vulnerability in result.get("Vulnerabilities", []) or []:
            findings.append(finding_from_vulnerability(vulnerability, target, klass, kind))
    return findings


def finding_key(finding):
    """The identity that decides whether a finding is unchanged.

    A severity promotion, a newly published fixed version or a changed data
    source is a different finding to the gate even when the CVE ID is the same.
    """
    return (
        finding["id"],
        finding["package"],
        finding["installed"],
        finding["severity"],
        finding["fixed"],
        finding["data_source"],
        finding["status"],
        finding["class"],
        finding["type"],
    )


def diff_findings(old_findings, new_findings):
    """Return the added, removed and unchanged findings between two scans."""
    old_by_key = {finding_key(finding): finding for finding in old_findings}
    new_by_key = {finding_key(finding): finding for finding in new_findings}
    added = [new_by_key[key] for key in sorted(new_by_key.keys() - old_by_key.keys())]
    removed = [old_by_key[key] for key in sorted(old_by_key.keys() - new_by_key.keys())]
    unchanged = [new_by_key[key] for key in sorted(new_by_key.keys() & old_by_key.keys())]
    return {"added": added, "removed": removed, "unchanged": unchanged}


def count_by_severity(findings):
    """Count findings by severity, sorted by severity name."""
    counts = {}
    for finding in findings:
        severity = finding.get("severity") or "UNKNOWN"
        counts[severity] = counts.get(severity, 0) + 1
    return dict(sorted(counts.items()))


def classify_diff(old_findings, new_findings, header_package="linux-libc-dev"):
    """Decide whether the candidate database is safe to accept automatically.

    A safe diff adds no HIGH or CRITICAL finding; removals and non-blocking
    additions are recorded in the evidence. Any added HIGH or CRITICAL finding
    needs review, and the decision names whether it touches the exported header
    inventory.
    """
    diff = diff_findings(old_findings, new_findings)
    blocking_added = [finding for finding in diff["added"]
                      if finding["severity"] in BLOCKING_SEVERITIES]
    header_blocking = [finding for finding in blocking_added
                       if finding["package"] == header_package]
    if blocking_added:
        decision = "review"
        scope = (f", {len(header_blocking)} touching the exported header inventory"
                 if header_blocking else ", none touching the exported header inventory")
        reason = (f"{len(blocking_added)} HIGH/CRITICAL finding(s) added by the candidate "
                  f"database{scope}")
    else:
        decision = "safe"
        if not diff["added"] and not diff["removed"]:
            reason = "the candidate database adds and removes no finding"
        elif not diff["added"]:
            reason = (f"the candidate database removes {len(diff['removed'])} finding(s) "
                      "and adds none")
        else:
            reason = (f"the candidate database adds {len(diff['added'])} non-blocking "
                      f"finding(s) and removes {len(diff['removed'])}")
    return {
        "decision": decision,
        "reason": reason,
        "added": diff["added"],
        "removed": diff["removed"],
        "unchanged_count": len(diff["unchanged"]),
        "blocking_added": blocking_added,
        "header_blocking_added": header_blocking,
        "touches_header_inventory": bool(header_blocking),
        "severity_counts": {
            "added": count_by_severity(diff["added"]),
            "removed": count_by_severity(diff["removed"]),
            "blocking_added": count_by_severity(blocking_added),
        },
    }


def package_tags(entry):
    """The container tags a package version carries."""
    return ((entry.get("metadata") or {}).get("container") or {}).get("tags") or []


def package_updated_at(entry):
    """The package version's update time, or the epoch when it is unreadable."""
    value = entry.get("updated_at")
    if not isinstance(value, str):
        return datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
    try:
        return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)


def select_tag_digest(versions, tag="2"):
    """Pick the newest package version that carries the moving tag."""
    if not isinstance(versions, list):
        raise ValueError("Package versions response is not a list")
    candidates = []
    for entry in versions:
        if not isinstance(entry, dict):
            continue
        if tag not in package_tags(entry):
            continue
        digest = entry.get("name")
        if not isinstance(digest, str) or not DIGEST_PATTERN.fullmatch(digest):
            raise ValueError(f"Package version for tag {tag!r} has an invalid digest: {digest!r}")
        candidates.append(entry)
    if not candidates:
        raise ValueError(f"No package version carries the {tag!r} tag")
    candidates.sort(key=package_updated_at, reverse=True)
    return candidates[0]["name"]


def registry_token():
    """Fetch an anonymous pull token for the scanner database repository."""
    request = urllib.request.Request(REGISTRY + REGISTRY_TOKEN,
                                     headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = json.loads(response.read().decode("utf-8"))
    token = payload.get("token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise ValueError("Registry token response has no token")
    return token


def resolve_registry_digest(tag="2"):
    """Resolve the moving tag through the GHCR registry API."""
    headers = {
        "Accept": MANIFEST_ACCEPT,
        "Authorization": "Bearer " + registry_token(),
        "User-Agent": USER_AGENT,
    }
    request = urllib.request.Request(REGISTRY + REGISTRY_MANIFEST + tag, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        digest = response.headers.get("Docker-Content-Digest")
    if not isinstance(digest, str) or not DIGEST_PATTERN.fullmatch(digest):
        raise ValueError(f"Registry manifest for tag {tag!r} has an invalid digest: {digest!r}")
    return digest


def resolve_package_tag_digest(token, tag="2"):
    """Resolve the moving tag through the GitHub packages API."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
        "Authorization": "Bearer " + token,
    }
    request = urllib.request.Request(API + PACKAGE_VERSIONS, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = json.loads(response.read().decode("utf-8"))
    return select_tag_digest(payload, tag)


def resolve_tag_digest(token=None, tag="2"):
    """Resolve the digest the moving tag currently addresses.

    The GHCR registry API resolves the public tag anonymously, so the refresh
    does not depend on a packages-scoped token. The GitHub packages API is a
    fallback when a token is available.
    """
    try:
        return resolve_registry_digest(tag)
    except (ValueError, OSError) as registry_error:
        if not token:
            raise ValueError(
                f"Could not resolve the trivy-db :{tag} tag: {registry_error}"
            ) from registry_error
        try:
            return resolve_package_tag_digest(token, tag)
        except (ValueError, OSError) as package_error:
            raise ValueError(
                f"Could not resolve the trivy-db :{tag} tag: registry: {registry_error}; "
                f"packages API: {package_error}"
            ) from package_error


def header_package_name(arch):
    """The package whose exported headers the disposition policy reviews."""
    policy = json.loads((build.INPUTS / "header-disposition.json").read_text())
    return policy["packages"][arch]["name"]


def scan_native(stage, arch, scanner, old_cache, new_cache, evidence_dir):
    """Scan the locked native closure under both databases and return findings."""
    target = stage / "native-scan"
    expected = json.loads((build.INPUTS / f"native-{arch}.json").read_text())["packages"]
    findings = {}
    for label, cache in (("old", old_cache), ("new", new_cache)):
        report = evidence_dir / f"{label}-native-trivy.json"
        build.trivy_scan(scanner, cache, target, evidence_dir / f"{label}-native-trivy.log",
                         "--list-all-pkgs", "--format", "json", "--output", report)
        data = json.loads(report.read_text())
        build.trivy_failures(data, "native", expected)
        findings[label] = extract_findings(data)
    return findings["old"], findings["new"]


def update_sources(manifest, spec, path=None):
    """Write the candidate ``trivy_db`` record into the manifest."""
    path = build.MANIFEST if path is None else Path(path)
    updated = json.loads(json.dumps(manifest))
    updated["trivy_db"] = spec
    build.write_json(path, updated)
    return updated


def next_refresh_ordinal(text):
    """The ordinal word for the next refresh section."""
    matches = re.findall(r"^##\s+([A-Za-z]+)\s+scanner database refresh", text, re.MULTILINE)
    numbers = [ORDINAL_VALUES[match.lower()] for match in matches
               if match.lower() in ORDINAL_VALUES]
    number = (max(numbers) + 1) if numbers else 1
    return ORDINALS.get(number, f"{number}th")


def diff_summary(decision):
    """Describe the added and removed finding counts for a decision."""
    added = len(decision["added"])
    removed = len(decision["removed"])
    if not added and not removed:
        return "adds and removes no finding"
    if not added:
        return f"removes {removed} finding(s) and adds none"
    return f"adds {added} finding(s) and removes {removed}"


def render_docs_section(old_spec, new_spec, decision, run_url, arch, ordinal):
    """Render the qualification-doc section for a safe refresh."""
    old_deadline = review_deadline(old_spec)
    new_deadline = review_deadline(new_spec)
    warning = new_deadline - build.SCANNER_DB_REVIEW_WARNING
    date = new_spec["updated_at"][:10]
    diff_text = diff_summary(decision)
    if decision["decision"] == "safe":
        verdict = ("adds no HIGH or CRITICAL finding the reviewed set does not already cover, "
                   "so no disposition, waiver or batch is added and the reviewed CNA records "
                   "stand unchanged")
    else:
        verdict = (f"adds {len(decision['blocking_added'])} HIGH/CRITICAL finding(s) "
                   f"({len(decision['header_blocking_added'])} touching the exported header "
                   "inventory), so it is not accepted automatically; the scheduled refresh "
                   "opened an issue naming the findings and the review they need")
    return (
        f"## {ordinal} scanner database refresh: {date}\n\n"
        f"The previous pin's review deadline was {old_deadline:%Y-%m-%dT%H:%MZ}. The pinned "
        f"scanner database moved from `{old_spec['digest']}` (`trivy.db` "
        f"`{old_spec['db_sha256']}`, published {old_spec['updated_at']}, next update "
        f"{old_spec['next_update']}) to `{new_spec['digest']}` (`trivy.db` "
        f"`{new_spec['db_sha256']}`, published {new_spec['updated_at']}, next update "
        f"{new_spec['next_update']}). The scheduled scanner-database refresh workflow "
        f"([run]({run_url})) scanned the locked native closure on {arch} under both "
        "databases with `--skip-db-update` and diffed the findings.\n\n"
        f"The candidate {diff_text}; it {verdict}. The next review deadline is "
        f"{new_deadline:%Y-%m-%dT%H:%MZ}, and the warning band opens on "
        f"{warning:%Y-%m-%dT%H:%MZ}.\n"
    )


def insert_refresh_section(text, section):
    """Insert the new refresh section before the native closure re-lock section."""
    marker = "\n## Native closure re-lock"
    if marker in text:
        before, after = text.split(marker, 1)
        return (before.rstrip() + "\n\n" + section.strip() + "\n\n"
                + marker.lstrip("\n") + after)
    return text.rstrip() + "\n\n" + section.strip() + "\n"


def render_changelog_entry(new_spec, decision):
    """Render the one-line changelog entry for a refresh."""
    date = new_spec["updated_at"][:10]
    new_deadline = review_deadline(new_spec)
    if decision["decision"] == "safe":
        return (
            f"- oci: the pinned scanner database moves to the {date} dump and its review "
            f"deadline moves with it. The scheduled refresh resolved `:2` to "
            f"`{new_spec['digest']}` (`trivy.db` `{new_spec['db_sha256']}`, published "
            f"{new_spec['updated_at']}, next update {new_spec['next_update']}), scanned the "
            f"locked native closure under both databases with `--skip-db-update`, and "
            f"{diff_summary(decision)}; the next review deadline is {new_deadline:%Y-%m-%dT%H:%MZ}."
        )
    return (
        f"- oci: the scheduled scanner database refresh found "
        f"{len(decision['blocking_added'])} HIGH/CRITICAL finding(s) in the {date} dump and "
        "did not accept it automatically; the review is tracked in the refresh issue."
    )


def insert_changelog_entry(text, entry):
    """Insert one entry under the first release's ``### Fixed`` section."""
    lines = text.splitlines(keepends=True)
    start = next((index for index, line in enumerate(lines) if line.startswith("## [")), None)
    if start is None:
        raise ValueError("CHANGELOG has no release section")
    end = next((index for index in range(start + 1, len(lines))
                if lines[index].startswith("## [")), len(lines))
    fixed = next((index for index in range(start, end)
                  if lines[index].strip() == "### Fixed"), None)
    if fixed is None:
        insert_at = next((index for index in range(start, end)
                          if lines[index].strip() in ("### Upgrade", "### Security")), end)
        lines[insert_at:insert_at] = ["### Fixed\n", "\n", entry.rstrip("\n") + "\n", "\n"]
    else:
        insert_at = fixed + 1
        while insert_at < end and lines[insert_at].strip() == "":
            insert_at += 1
        if insert_at < end and lines[insert_at].startswith("###"):
            lines[insert_at:insert_at] = [entry.rstrip("\n") + "\n", "\n"]
        else:
            lines.insert(insert_at, entry.rstrip("\n") + "\n")
    return "".join(lines)


def format_finding(finding):
    """One line naming a finding for a summary or an issue."""
    fixed = finding.get("fixed") or "unfixed"
    return (f"{finding['id']} {finding['severity']} {finding['package']} "
            f"{finding['installed']} (fixed: {fixed}, status: "
            f"{finding.get('status') or 'unknown'})")


def render_findings_table(findings, limit=500):
    """Render findings as a Markdown table, bounded for the API body limit."""
    if not findings:
        return "No findings."
    lines = [
        "| CVE | Severity | Package | Installed | Fixed | Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for finding in findings[:limit]:
        lines.append(
            f"| `{finding['id']}` | {finding['severity']} | `{finding['package']}` | "
            f"`{finding['installed']}` | `{finding['fixed'] or 'unfixed'}` | "
            f"{finding['status'] or 'unknown'} |"
        )
    if len(findings) > limit:
        lines.append("")
        lines.append(f"_{len(findings) - limit} more finding(s) are in the evidence artifact._")
    return "\n".join(lines)


def render_database_table(spec, pinned_digest=None):
    """Render the candidate database identity table."""
    rows = [
        "| field | value |",
        "| --- | --- |",
        f"| `:2` manifest digest | `{spec['digest']}` |",
        f"| `trivy.db` sha256 | `{spec['db_sha256']}` |",
        f"| `Version` | `{spec['version']}` |",
        f"| `UpdatedAt` | `{spec['updated_at']}` |",
        f"| `NextUpdate` | `{spec['next_update']}` |",
    ]
    if pinned_digest is not None:
        rows.append(f"| Pinned digest | `{pinned_digest}` |")
    return rows


def evidence_lines(run_url, evidence_artifact):
    """The shared evidence section lines for a pull request or issue body."""
    return [
        "## Evidence",
        "",
        f"- Workflow run: {run_url}",
        f"- Evidence artifact: `{evidence_artifact}` (old and new native Trivy reports, "
        "`diff.json`, `candidate.json`, `summary.json`, and the downloaded metadata).",
    ]


def render_safe_pr_body(old_spec, new_spec, decision, run_url, arch, evidence_artifact):
    """Render the pull request body for a safe refresh."""
    new_deadline = review_deadline(new_spec)
    warning = new_deadline - build.SCANNER_DB_REVIEW_WARNING
    added = decision["added"]
    removed = decision["removed"]
    body = [
        PR_MARKER,
        "",
        "## Why",
        "",
        f"The pinned scanner database's review deadline "
        f"({review_deadline(old_spec):%Y-%m-%dT%H:%MZ}) is inside the refresh lead, so the "
        f"scheduled scanner-database refresh workflow ([run]({run_url})) resolved the "
        f"moving `:2` tag and scanned the locked native closure on {arch} under both "
        "databases with `--skip-db-update`.",
        "",
        "## What is pinned",
        "",
        *render_database_table(new_spec),
        "",
        f"The next review deadline is {new_deadline:%Y-%m-%dT%H:%MZ}, and the warning band "
        f"opens on {warning:%Y-%m-%dT%H:%MZ}.",
        "",
        "## What the new dump reports",
        "",
        f"The native scan diff is **{decision['reason']}**: {len(added)} finding(s) added, "
        f"{len(removed)} removed, {decision['unchanged_count']} unchanged. No HIGH or "
        "CRITICAL finding is added that the reviewed set does not already cover, so no "
        "disposition, waiver or batch is added and `header-cve-evidence.json` / "
        "`header-disposition.json` are unchanged.",
        "",
    ]
    if added:
        body += ["### Added findings", "", render_findings_table(added, limit=100), ""]
    if removed:
        body += ["### Removed findings", "", render_findings_table(removed, limit=100), ""]
    body += [
        *evidence_lines(run_url, evidence_artifact),
        "- The docs section and CHANGELOG entry in this pull request record the same "
        "identity and diff.",
        "",
        "The scanner gate is unchanged: `SCANNER_DB_REVIEW_LEAD`, the severity table, the "
        "every-HIGH-blocks rule and `--skip-db-update` still decide every action. This "
        "pull request was opened by the scheduled workflow and never pushes to the "
        "default branch.",
        "",
    ]
    return "\n".join(body)


def render_review_issue_body(old_spec, new_spec, decision, run_url, arch, evidence_artifact):
    """Render the issue body for a candidate that needs review."""
    blocking = decision["blocking_added"]
    header = decision["header_blocking_added"]
    body = [
        ISSUE_MARKER,
        "",
        "The scheduled scanner-database refresh resolved the moving `:2` tag and scanned "
        f"the locked native closure on {arch} under the pinned database and the candidate "
        "database with `--skip-db-update`. The candidate adds HIGH/CRITICAL findings, so "
        "it was **not accepted automatically** and `trivy_db` was not changed.",
        "",
        "## Candidate database",
        "",
        *render_database_table(new_spec, old_spec["digest"]),
        "",
        f"The candidate adds {len(decision['added'])} finding(s) and removes "
        f"{len(decision['removed'])}; **{len(blocking)} HIGH/CRITICAL finding(s)** are "
        f"added, of which **{len(header)} touch the exported header inventory** "
        f"(`{header_package_name(arch)}`).",
        "",
        "## New HIGH/CRITICAL findings",
        "",
        render_findings_table(blocking),
        "",
        "## Review needed",
        "",
        "Review every new HIGH/CRITICAL finding as a batch in "
        "`.github/oci-tools/header-cve-evidence.json` and "
        "`.github/oci-tools/header-disposition.json`, following "
        "`docs/OCI_TOOL_QUALIFICATION.md` (Pinned scanner database), and update "
        "`trivy_db` in `.github/oci-tools/sources.json` together with that evidence. "
        "Do not suppress findings or relax `--skip-db-update`: every HIGH blocks, the "
        "severity table is unchanged, and `SCANNER_DB_REVIEW_LEAD` is unchanged.",
        "",
        *evidence_lines(run_url, evidence_artifact),
        "",
    ]
    return "\n".join(body)


def render_commit_message(old_spec, new_spec, decision, lead):
    """Render the signed commit message for a safe refresh."""
    old_deadline = review_deadline(old_spec)
    new_deadline = review_deadline(new_spec)
    warning = new_deadline - build.SCANNER_DB_REVIEW_WARNING
    return (
        f"oci: pin the scanner database published {new_spec['updated_at'][:10]}\n\n"
        f"The pinned scanner database's review deadline ({old_deadline:%Y-%m-%dT%H:%MZ}) is "
        f"at most {lead.days} day(s) away, so the scheduled refresh resolved the moving "
        f"`:2` tag to `{new_spec['digest']}` (downloaded `trivy.db` "
        f"`{new_spec['db_sha256']}`, published {new_spec['updated_at']}, next update "
        f"{new_spec['next_update']}). The locked native closure was scanned under both "
        "databases with `--skip-db-update` and the candidate adds no HIGH or CRITICAL "
        f"finding the reviewed set does not already cover ({decision['reason']}).\n\n"
        f"The next review deadline is {new_deadline:%Y-%m-%dT%H:%MZ}, and the warning band "
        f"opens on {warning:%Y-%m-%dT%H:%MZ}.\n"
    )


def render_summary(status, message, details=None):
    """Render the run summary for one outcome."""
    lines = [f"## Scanner database refresh: {status}", "", message]
    if details:
        lines += ["", details]
    return "\n".join(lines) + "\n"


def write_step_summary(text):
    """Print and publish the run summary."""
    print(text)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as summary:
            summary.write(text)


def write_evidence(evidence_dir, name, value):
    """Write one evidence file, JSON for mappings and text otherwise."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    path = evidence_dir / name
    if isinstance(value, str):
        path.write_text(value)
    else:
        build.write_json(path, value)
    return path


def run_command(arguments, cwd=None, env=None, check=True):
    """Run one fixed argument vector without a shell."""
    completed = subprocess.run(  # nosec B603 - fixed argument vectors, never shell text
        [str(argument) for argument in arguments],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    if check and completed.returncode != 0:
        raise ValueError(
            f"Command failed ({completed.returncode}): {arguments[0]}\n"
            f"{completed.stdout}\n{completed.stderr}"
        )
    return completed


def git_authorization(token):
    """The basic authorization header git uses for this token."""
    return "AUTHORIZATION: basic " + base64.b64encode(
        ("x-access-token:" + token).encode("utf-8")).decode("ascii")


def git_push(branch, token):
    """Push the refresh branch without ever naming the default branch."""
    if branch in ("main", "master"):
        raise ValueError("Refusing to push the refresh branch to the default branch name")
    run_command([
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "http.https://github.com/.extraheader=" + git_authorization(token),
        "push", "origin", "HEAD:refs/heads/" + branch,
    ])


def signing_key(required=True):
    """Read and validate the SSH signing key the runner wrote."""
    if not required:
        return None
    key = (Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve()
           / SIGNING_KEY_NAME)
    if not key.is_file():
        raise ValueError(
            f"No signing key at {key}: write RENOVATE_SIGNING_KEY there before a publishing "
            "pass, because a branch without a signed commit cannot be merged"
        )
    completed = run_command(["ssh-keygen", "-y", "-P", "", "-f", key], check=False)
    if completed.returncode != 0:
        raise ValueError("The signing key cannot be read: " + (completed.stderr or "").strip())
    fingerprint = run_command(["ssh-keygen", "-lf", key, "-E", "sha256"], check=False)
    if fingerprint.returncode != 0:
        raise ValueError("The signing key's fingerprint cannot be read: "
                         + (fingerprint.stderr or "").strip())
    return key


def repository_slug():
    """The owner/repository this run writes to."""
    slug = os.environ.get("GITHUB_REPOSITORY")
    if slug:
        return slug
    completed = run_command(["git", "remote", "get-url", "origin"], check=False)
    url = (completed.stdout or "").strip()
    match = re.search(r"github\.com[:/]([^/]+/[^/.]+)(?:\.git)?$", url)
    if not match:
        raise ValueError("Cannot determine the repository from GITHUB_REPOSITORY or origin")
    return match.group(1)


def default_branch():
    """The branch the refresh pull request targets."""
    branch = os.environ.get("GITHUB_REF_NAME")
    if branch:
        return branch
    completed = run_command(["git", "rev-parse", "--abbrev-ref", "HEAD"], check=False)
    return (completed.stdout or "main").strip() or "main"


def existing_pull_request(slug, branch):
    """Return the open pull request for this branch, if one exists."""
    completed = run_command([
        "gh", "pr", "list", "--repo", slug, "--head", branch, "--state", "open",
        "--json", "number,url,title",
    ], check=False)
    if completed.returncode != 0:
        return None
    try:
        pulls = json.loads(completed.stdout or "[]")
    except ValueError:
        return None
    return pulls[0] if pulls else None


def branch_exists(slug, branch):
    """Whether the remote branch already exists."""
    completed = run_command(["gh", "api", f"repos/{slug}/git/ref/heads/{branch}"], check=False)
    return completed.returncode == 0


def unique_branch(slug, base):
    """A branch name that does not overwrite an existing remote branch."""
    candidate = base
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if branch_exists(slug, candidate):
        candidate = base + "-" + (run_id or "retry")
        counter = 2
        while branch_exists(slug, candidate):
            candidate = base + "-" + (run_id or "retry") + "-" + str(counter)
            counter += 1
    return candidate


def commit_and_push(branch, message, key, token, files, cwd=ROOT):
    """Commit the refresh files with a signed commit and push the branch."""
    run_command(["git", "-C", cwd, "checkout", "-B", branch])
    run_command(["git", "-C", cwd, "add", "--", *files])
    run_command([
        "git", "-C", cwd,
        "-c", "user.name=Scanner database refresh",
        "-c", "user.email=272257197+4alvit@users.noreply.github.com",
        "-c", "gpg.format=ssh",
        "-c", "commit.gpgsign=true",
        "-c", "user.signingkey=" + str(key),
        "commit", "--quiet", "--message", message,
    ])
    git_push(branch, token)


def last_output_line(completed):
    """The last non-empty line of a command's stdout."""
    lines = [line.strip() for line in (completed.stdout or "").splitlines() if line.strip()]
    return lines[-1] if lines else ""


def open_pull_request(slug, base, branch, title, body_path, token, key, message):
    """Commit, push and open the refresh pull request."""
    if branch == base:
        raise ValueError("Refusing to push the refresh branch to the default branch")
    files = [".github/oci-tools/sources.json", "docs/OCI_TOOL_QUALIFICATION.md", "CHANGELOG.md"]
    commit_and_push(branch, message, key, token, files)
    completed = run_command([
        "gh", "pr", "create", "--repo", slug, "--base", base, "--head", branch,
        "--title", title, "--body-file", str(body_path),
    ], check=False)
    if completed.returncode != 0:
        existing = existing_pull_request(slug, branch)
        if existing:
            return existing["url"]
        raise ValueError(f"gh pr create failed: {completed.stdout}\n{completed.stderr}")
    return last_output_line(completed)


def open_or_update_issue(slug, title, body_path):
    """Open the review issue, or update the open one this workflow owns."""
    completed = run_command([
        "gh", "issue", "list", "--repo", slug, "--state", "open",
        "--search", ISSUE_TITLE_PREFIX + " in:title",
        "--json", "number,url,title", "--limit", "20",
    ], check=False)
    existing = []
    if completed.returncode == 0:
        try:
            existing = json.loads(completed.stdout or "[]")
        except ValueError:
            existing = []
    if existing:
        number = existing[0]["number"]
        updated = run_command([
            "gh", "issue", "edit", str(number), "--repo", slug,
            "--title", title, "--body-file", str(body_path),
        ], check=False)
        if updated.returncode != 0:
            raise ValueError(f"gh issue edit failed: {updated.stdout}\n{updated.stderr}")
        return existing[0]["url"]
    created = run_command([
        "gh", "issue", "create", "--repo", slug, "--title", title,
        "--body-file", str(body_path),
    ], check=False)
    if created.returncode != 0:
        raise ValueError(f"gh issue create failed: {created.stdout}\n{created.stderr}")
    return last_output_line(created)


def close_open_issues(slug, pull_url):
    """Close the review issue a safe refresh supersedes."""
    completed = run_command([
        "gh", "issue", "list", "--repo", slug, "--state", "open",
        "--search", ISSUE_TITLE_PREFIX + " in:title",
        "--json", "number,url", "--limit", "20",
    ], check=False)
    if completed.returncode != 0:
        return []
    try:
        issues = json.loads(completed.stdout or "[]")
    except ValueError:
        return []
    closed = []
    for issue in issues:
        number = issue["number"]
        run_command([
            "gh", "issue", "comment", str(number), "--repo", slug,
            "--body", f"A safe scanner database candidate was found; {pull_url} "
                      "supersedes this review.",
        ], check=False)
        run_command(["gh", "issue", "close", str(number), "--repo", slug], check=False)
        closed.append(issue["url"])
    return closed


def branch_base_name(spec):
    """The branch name base for a candidate database."""
    return ("oci-trivy-db-refresh-" + spec["updated_at"][:10] + "-"
            + spec["digest"].removeprefix("sha256:")[:12])


def publish_safe_refresh(manifest, old_spec, new_spec, decision, run_url, arch, evidence_dir,
                         summary, token, lead, base, slug):
    """Write the safe refresh files and open the pull request."""
    key = signing_key(required=True)
    update_sources(manifest, new_spec)
    docs_text = DOCS.read_text()
    ordinal = next_refresh_ordinal(docs_text)
    section = render_docs_section(old_spec, new_spec, decision, run_url, arch, ordinal)
    DOCS.write_text(insert_refresh_section(docs_text, section))
    changelog_text = CHANGELOG.read_text()
    entry = render_changelog_entry(new_spec, decision)
    CHANGELOG.write_text(insert_changelog_entry(changelog_text, entry))
    body_path = evidence_dir / "pr-body.md"
    body_path.write_text(render_safe_pr_body(old_spec, new_spec, decision, run_url, arch,
                                             "scanner-database-refresh-evidence"))
    branch = unique_branch(slug, branch_base_name(new_spec))
    title = "oci: pin the scanner database published " + new_spec["updated_at"][:10]
    message = render_commit_message(old_spec, new_spec, decision, lead)
    url = open_pull_request(slug, base, branch, title, body_path, token, key, message)
    close_open_issues(slug, url)
    summary["pull_request"] = url
    write_evidence(evidence_dir, SUMMARY_FILE, summary)
    text = (
        f"Opened {url} for the safe candidate `{new_spec['digest']}` "
        f"(`trivy.db` `{new_spec['db_sha256']}`, published {new_spec['updated_at']}, "
        f"next update {new_spec['next_update']}). {decision['reason']}. "
        f"The next review deadline is {review_deadline(new_spec):%Y-%m-%dT%H:%MZ}."
    )
    write_step_summary(render_summary("safe candidate accepted", text))
    return 0


def review_issue_message(decision, new_spec, header_package):
    """The run-summary message for a candidate that needs review."""
    blocking = decision["blocking_added"]
    names = ", ".join(f"{finding['id']} ({finding['severity']}, {finding['package']})"
                      for finding in blocking[:20])
    if len(blocking) > 20:
        names += f", and {len(blocking) - 20} more"
    return (
        f"The candidate `{new_spec['digest']}` was **not accepted automatically**: it adds "
        f"{len(blocking)} HIGH/CRITICAL finding(s), of which "
        f"{len(decision['header_blocking_added'])} touch the exported header inventory "
        f"(`{header_package}`). New findings: {names}. The review needed is a batch in "
        "`header-cve-evidence.json` / `header-disposition.json` with `trivy_db` updated "
        "together with that evidence, per `docs/OCI_TOOL_QUALIFICATION.md`."
    )


def publish_review_issue(old_spec, new_spec, decision, run_url, arch, evidence_dir, summary,
                         slug):
    """Open or update the review issue for an unsafe candidate."""
    body_path = evidence_dir / "issue-body.md"
    body_path.write_text(render_review_issue_body(old_spec, new_spec, decision, run_url, arch,
                                                  "scanner-database-refresh-evidence"))
    title = (f"{ISSUE_TITLE_PREFIX}: {new_spec['updated_at'][:10]} :2 adds "
             f"{len(decision['blocking_added'])} HIGH/CRITICAL findings")
    url = open_or_update_issue(slug, title, body_path)
    summary["issue"] = url
    write_evidence(evidence_dir, SUMMARY_FILE, summary)
    return url


def main(argv=None):
    """Resolve, scan, decide and publish the scanner database refresh."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lead-days", default=str(DEFAULT_LEAD_DAYS),
                        help="Refresh when the review deadline is at most this many days away")
    parser.add_argument("--force", action="store_true",
                        help="Refresh even when the pin is outside the lead window")
    parser.add_argument("--dry-run", action="store_true",
                        help="Resolve, scan and decide, but open no pull request or issue")
    parser.add_argument("--run-url", default=os.environ.get("RUN_URL", ""))
    args = parser.parse_args(argv)

    now = build.scanner_database_now()
    manifest = json.loads(build.MANIFEST.read_text())
    old_spec = manifest.get("trivy_db")
    build.validate_scanner_database_record(old_spec, now)
    lead = parse_lead_days(args.lead_days)
    if not args.force and not refresh_due(old_spec, now, lead):
        deadline = review_deadline(old_spec)
        remaining = deadline - now
        message = (
            f"The pinned scanner database is outside the refresh lead: its review deadline "
            f"is {deadline:%Y-%m-%dT%H:%MZ} ({remaining.days} day(s) away), and the lead is "
            f"{lead.days} day(s). Nothing was downloaded or changed."
        )
        write_step_summary(render_summary("not due", message))
        return 0

    arch = build.hosted_arch()
    stage = build.stage_dir()
    evidence_dir = stage / "output/evidence/scanner-database-refresh"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    slug = repository_slug()
    base = default_branch()
    run_url = args.run_url or ("https://github.com/" + slug + "/actions/runs/"
                               + os.environ.get("GITHUB_RUN_ID", "0"))

    digest = resolve_tag_digest(token=token or None)
    if digest == old_spec["digest"]:
        message = (
            f"The moving `:2` tag still addresses the pinned digest `{digest}`; upstream has "
            "not published a newer database, so there is nothing to refresh."
        )
        write_step_summary(render_summary("upstream unchanged", message))
        return 0

    scanner = build.install_scanner(stage, arch, manifest)
    new_cache = stage / "new-db/trivy-cache"
    (new_cache / "db").mkdir(parents=True, exist_ok=True)
    build.run([scanner, "image", "--cache-dir", new_cache, "--download-db-only", "--no-progress",
               "--db-repository", build.SCANNER_DB_REPOSITORY + "@" + digest],
              log=evidence_dir / "new-db-download.log")
    candidate = read_candidate_from_cache(new_cache, digest, now)
    evaluation = candidate["evaluation"]
    if evaluation["status"] != "valid":
        write_evidence(evidence_dir, "candidate.json", {
            "old": old_spec, "candidate": candidate.get("spec"),
            "metadata": candidate.get("metadata"), "evaluation": evaluation,
        })
        message = (
            f"The downloaded `:2` candidate `{digest}` was not accepted: "
            f"{evaluation['status']}: {evaluation['reason']}"
        )
        write_step_summary(render_summary("candidate rejected", message))
        return 1
    new_spec = candidate["spec"]
    build.verify_database_cache(new_cache, new_spec)

    existing = existing_pull_request(slug, branch_base_name(new_spec)) if token else None
    if existing:
        close_open_issues(slug, existing["url"])
        message = (
            f"A pull request for this candidate is already open: {existing['url']}. "
            "Nothing was changed."
        )
        write_step_summary(render_summary("existing pull request", message))
        return 0

    build.install_native(stage, arch, manifest, verify_headers=False)
    old_cache = build.install_database(stage / "old-db", scanner, manifest,
                                       evidence_dir / "old-db-download.log")
    old_findings, new_findings = scan_native(stage, arch, scanner, old_cache, new_cache,
                                             evidence_dir)
    header_package = header_package_name(arch)
    decision = classify_diff(old_findings, new_findings, header_package)
    write_evidence(evidence_dir, "diff.json", {
        "old": old_spec, "new": new_spec, "decision": decision,
    })
    write_evidence(evidence_dir, "candidate.json", {
        "old": old_spec, "new": new_spec, "metadata": candidate["metadata"],
        "evaluation": evaluation,
    })
    summary = {
        "status": decision["decision"],
        "reason": decision["reason"],
        "arch": arch,
        "run_url": run_url,
        "old": old_spec,
        "new": new_spec,
        "severity_counts": decision["severity_counts"],
        "touches_header_inventory": decision["touches_header_inventory"],
        "blocking_added": [format_finding(finding) for finding in decision["blocking_added"]],
    }
    write_evidence(evidence_dir, SUMMARY_FILE, summary)

    if decision["decision"] == "safe":
        if args.dry_run:
            message = (
                f"The candidate `{new_spec['digest']}` is safe ({decision['reason']}); "
                "dry-run, so no pull request was opened and no file was changed."
            )
            write_step_summary(render_summary("safe candidate (dry run)", message))
            return 0
        if not token:
            raise ValueError("GH_TOKEN is required to open the refresh pull request")
        return publish_safe_refresh(manifest, old_spec, new_spec, decision, run_url, arch,
                                    evidence_dir, summary, token, lead, base, slug)

    message = review_issue_message(decision, new_spec, header_package)
    if args.dry_run:
        write_step_summary(render_summary("unsafe candidate (dry run)", message))
        return 1
    if not token:
        raise ValueError("GH_TOKEN is required to open the review issue")
    url = publish_review_issue(old_spec, new_spec, decision, run_url, arch, evidence_dir,
                               summary, slug)
    write_step_summary(render_summary("unsafe candidate needs review",
                                      message + f"\n\nIssue: {url}"))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as error:
        write_step_summary(render_summary("failed", str(error)))
        raise
