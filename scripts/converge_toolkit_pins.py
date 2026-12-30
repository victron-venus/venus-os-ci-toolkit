#!/usr/bin/env python3
"""Render every consumer of the toolkit at one revision, and open one pull request per tree.

The toolkit revision is written in more than one place in a consumer: the `uses:`
refs and `with.toolkit-ref` inputs a dependency bot can see, the policy fields the
renderer reads, the record the drift gate compares against, the generated files
whose names carry the revision, the bundle calls and source digests in the vendor
lock, the digest table a consumer's own suite enforces, and a `checkout` whose
`ref:` decides which bytes a job builds from. Two writers produced trees that
recorded one revision and called another, and two of them passed their own drift
gate while split, because a passing gate is evidence that the gate looked.

So the render is the only writer of the pin. This command is that writer for the
whole estate: it enumerates the accounts by reading them, decides per tree
whether anything moved, renders a drifting tree in a scratch directory with the
renderer pinned at the target revision, refuses to publish anything its own two
checks do not verify, and opens exactly one pull request per repository. A tree
that cannot be made whole is named in the render's own words and left untouched,
so one stuck repository never stops the wave.

The target is a channel and not a commit. The toolkit cuts a release on every
push to `main`, so a target read from the head made every commit a wave - 105 pull
requests, three times in one hour - while `channel/stable` moves only through
`channel-promote.yml`, onto a commit whose checks are all green. The channel is
resolved at the start of the run, the renderer is still pinned at the exact
revision it names, and the run names both so a reader can tell "nothing drifted"
from "the channel did not move".

Enumerate by reading, never from a list: this estate's population moved 19 -> 23
-> 42 in one night as each probe got closer to the tree, and never once backwards.
The roster in `renovate-repositories.json` is read here as a cross-check only - a
repository it names that no read returned is a failure, never a silent omission.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argument vectors, never shell text
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import install_release  # pylint: disable=wrong-import-position
import source_revision  # pylint: disable=wrong-import-position
import vendor_workflows  # pylint: disable=wrong-import-position
from tls_profile import open_url  # pylint: disable=wrong-import-position

API = "https://api.github.com"
TOOLKIT_ROOT = Path(__file__).resolve().parents[1]
TOOLKIT = install_release.TOOLKIT_REPOSITORY
ACCOUNTS = ("4alvit", "ha-homelab", "victron-venus", "open-ott-play")
# Repositories this wave must never touch, named with the reason so an absence
# from the report is a stated decision rather than a silence.
HELD = {}
ROSTER = "renovate-repositories.json"
WORKFLOWS = install_release.WORKFLOWS
POLICY = install_release.POLICY_FILE
LOCK = ".github/ci-toolkit-workflows.lock.json"
SHA = re.compile(r"[0-9a-f]{40}\Z")
# The pin fields of a release policy, at any depth: the record the drift gate
# compares against and the refs the renderer writes its own calls from.
POLICY_PIN_KEYS = ("toolkit_ref", "toolkit_revision")
# A composite action the toolkit publishes is a pin too: a consumer's job runs
# the action at that commit, and no scan of a reusable-workflow `uses:` reads it.
COMPOSITE_PIN = re.compile(re.escape(TOOLKIT) + r"/actions/[\w.-]+@([0-9a-f]{40})")
# A pin that states which release it is: `@<sha>  # v0.1.20`. The comment is the
# half Renovate reads and the half a substitution of the revision alone leaves
# behind, naming a release the pin no longer is.
PIN_COMMENT = re.compile(r"(@[0-9a-f]{40})([ \t]+)(#[^\r\n]*)")
# The literal a consumer's own suite pins the toolkit with, marked for the
# dependency bot that used to move it. The marker stays: it says what the value
# is, and this command is now what moves it.
MARKED_LITERAL = re.compile(
    r"(# renovate: toolkit-reference\r?\n(?:const )?TOOLKIT_REF = [\"'])([0-9a-f]{40})([\"'])"
)
# A digest table is a file that assigns the map at line start, not one that names it:
# the renderer's own `scripts/vendor_workflows.py` names it inside a string
# (`DIGEST_TABLE, DIGEST_SOURCE = "PINNED_SOURCE_HASHES", ...`), and reading that as a
# table refused the toolkit's own tree on every pass while it stated its pin plainly.
DIGEST_TABLE_ASSIGNMENT = re.compile(r"(?m)^" + vendor_workflows.DIGEST_TABLE + r"\s*=")
MARKED_SURFACE = ("scripts/*.py", "scripts/*.mjs", "scripts/*.cjs", "scripts/*.js",
                  "tests/*.py", "tests/*.mjs", "tests/*.cjs", "tests/*.js",
                  "tools/*.py", "tools/*.mjs", "tools/*.cjs", "tools/*.js",
                  ".github/scripts/**/*.py", ".github/scripts/**/*.mjs")
# The directories a tree keeps its own checker in, which is where a digest table a
# pin invalidates by construction lives. Discovery reads them all and then refuses a
# table it cannot rewrite: a wave that moves the pin and leaves the record hashing the
# bytes it moved reddens the tree on its next push, and nothing on the pull request
# that moved the pin says so.
TABLE_DIRECTORIES = ("scripts", "tests", "tools", ".github/scripts")
# A vendored bundle is this generator's own output and its name carries the
# revision it was rendered from. It is never edited by hand - the render retires
# the old file and writes the new one - so a pin wave rewrites the caller that
# names it and the lock that records it, never the bundle itself.
BUNDLE_NAME = re.compile(r"toolkit-[\w.-]+?-[0-9a-f]{40}\.ya?ml\Z")
BRANCH_PREFIX = "ci/render-"
# The label that asks the estate's own auto-merge path to carry this render. It is the
# only thing this pass writes that can end in a merge, so it is deliberately the weakest
# thing it could write: a label. Everything after it belongs to `auto-merge.yml`, which
# merges nothing until every required context on the head is green, binds the merge to the
# head it read, and holds no admin bypass.
MERGE_LABEL = "automerge"
# The toolkit cuts a release on every push to `main`, so a commit is not a
# decision: the pin follows the channel that `channel-promote.yml` moved onto a
# verified commit, and the channel is read at the start of every run and named in
# the run's own summary. `revision` in the record stays a full commit, because a
# consumer's `uses:` reference cannot follow a moving ref.
CHANNEL_PREFIX = "channel/"
DEFAULT_CHANNEL = "stable"
# The channels this toolkit publishes (`channels/<name>.json`), which is also the
# set `channel-promote.yml` offers. A channel name reaches a git ref, a pull
# request body and a renderer's command line, so it is chosen from this set and
# never passed through.
CHANNEL_NAMES = ("stable", "beta", "prototype")
GIT_TAGS = "/git/tags/"
ANSWERED_HTTP = " answered HTTP "
ISSUE_MARKER = "<!-- toolkit-pin-converge -->"
ISSUE_TITLE = "Toolkit pin convergence: trees the render could not move"
SUMMARY_ENV = "GITHUB_STEP_SUMMARY"
REPOSITORIES = "/repos/"
# The one place the runner writes this pass's commit key; never a CLI argument.
SIGNING_KEY_NAME = "converge-signing-key"
IDENTITY = re.compile(r"[A-Za-z0-9 ._+@-]{1,128}\Z")
ISSUES = "/issues"
NO_OUTPUT = "exit 0"


class Refused(Exception):
    """This tree cannot be made whole; it is named and left exactly as it was."""


class Unproven(Refused):
    """The render could not answer a question it refuses to guess at.

    A different fact from a refusal, and a different state in the report: the tree
    was not rendered because the renderer could not tell whether its pinned
    revision is on the default branch, so nothing here says the pin is wrong.
    """


class Api:
    """The smallest GitHub client this pass needs, and its status on every call."""

    def __init__(self, token: str, base: str = API):
        self.token = token
        self.base = base

    def call(self, method: str, path: str, payload=None, version: str = "2022-11-28"):
        """Return (status, body, headers) for one call; never raise for a status.

        `version` is the API version the endpoint was introduced in. Actions
        event policies answer only on 2026-03-10, so the caller names it rather
        than this class carrying two versions for everything else.
        """
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": version,
            "User-Agent": "venus-os-ci-toolkit-converge",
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
            url += ("&" if "?" in url else "?") + "per_page=100"
        rows, status = [], 200
        while url:
            status, body, headers = self.call("GET", url)
            if status != 200:
                return status, rows
            rows.extend(body if isinstance(body, list) else [])
            url = next_link(headers.get("Link") or headers.get("link") or "")
        return 200, rows


def next_link(header: str) -> str:
    """The path of the `rel="next"` page in a Link header, or nothing."""
    for part in header.split(","):
        if 'rel="next"' in part:
            match = re.search(r"<([^>]+)>", part)
            if match:
                return match.group(1).replace(API, "", 1)
    return ""


def run(arguments: list[str], cwd: Path | None = None,
        text_input: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run one reviewed command and keep its words for the report."""
    return subprocess.run(  # nosec B603, B607 - fixed argv without a shell
        arguments, cwd=str(cwd) if cwd else None, capture_output=True, text=True,
        check=False, timeout=3600, input=text_input,
    )


def last_line(completed: subprocess.CompletedProcess[str]) -> str:
    """The one line of output a receipt is worth."""
    lines = [line.strip() for line in (completed.stdout or "").splitlines() if line.strip()]
    return lines[-1] if lines else NO_OUTPUT


def verdict(completed: subprocess.CompletedProcess[str]) -> str:
    """What a check said, in its own words: a stated absence is not a receipt of zero."""
    text = (completed.stdout or "").strip()
    receipt = last_line(completed)
    # A tree the renderer judges without a policy now verifies something - its agent
    # guard - so the count is the receipt and the notice beside it says which part of
    # the tree was compared. `Verified N files` is the only evidence a render matched.
    if receipt.startswith("Verified "):
        return receipt
    if "No .release-policy.json" in text:
        # The renderer's own notice: nothing to compare, and the bundles are the
        # only part of this tree that is verified. Quoting it beats printing
        # `Verified 0 files`, which reads like a pass and means the opposite.
        for sentence in text.split(". "):
            if "No .release-policy.json" in sentence:
                return sentence.strip() + " (exit 0)"
    return receipt


def refusal_words(completed: subprocess.CompletedProcess[str]) -> str:
    """The one line a refused command wrote, in its own words."""
    lines = [line.strip() for line in (completed.stderr or completed.stdout).splitlines()
             if line.strip() and not line.startswith("::")]
    return lines[-1] if lines else "exit " + str(completed.returncode)


def refusal(completed: subprocess.CompletedProcess[str], command: str) -> Refused:
    """Name what refused in its own words: the last line it wrote."""
    return Refused(command + ": " + refusal_words(completed))


def record_refusal(completed: subprocess.CompletedProcess[str], command: str) -> Refused:
    """The state the renderer chose: 3 is "I could not tell", and it is not a refusal."""
    if completed.returncode == install_release.UNPROVEN_EXIT:
        return Unproven(command + ": " + refusal_words(completed))
    return refusal(completed, command)


def policy_pin_values(directory: Path) -> set[str]:
    """Every value held under a pin field of the release policy, at any depth."""
    path = directory / POLICY
    if not path.is_file():
        return set()
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return set()
    found: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in POLICY_PIN_KEYS and isinstance(value, str) and SHA.match(value):
                    found.add(value)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(policy)
    return found


def lock_pin_values(directory: Path) -> set[str]:
    """Every revision the vendor lock names: a call's ref and each source digest."""
    path = directory / LOCK
    if not path.is_file():
        return set()
    try:
        lock = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return set()
    found: set[str] = set()
    for jobs in (lock.get("calls") or {}).values():
        if isinstance(jobs, dict):
            for source in jobs.values():
                if isinstance(source, str) and "@" in source:
                    revision = source.rsplit("@", 1)[1]
                    if SHA.match(revision):
                        found.add(revision)
    for metadata in (lock.get("files") or {}).values():
        if isinstance(metadata, dict):
            revision = metadata.get("source_sha")
            if isinstance(revision, str) and SHA.match(revision):
                found.add(revision)
    return found


def marked_literal_values(directory: Path) -> set[str]:
    """Every revision a consumer's own suite pins the toolkit with, by marker."""
    found: set[str] = set()
    for pattern in MARKED_SURFACE:
        for path in sorted(directory.glob(pattern)):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in MARKED_LITERAL.findall(text):
                found.add(match[1])
    return found


def stated_revisions(directory: Path) -> set[str]:
    """Every toolkit revision this tree states, read through the renderer's readers.

    A tree that states one revision states it in several places; a tree that
    states two describes two renders. The readers are the renderer's own, so a
    class it learns to see is a class this command moves.
    """
    revisions = set(install_release.workflow_pins(directory))
    record = install_release.recorded_revision(directory)
    if record:
        revisions.add(record)
    revisions |= policy_pin_values(directory)
    revisions |= lock_pin_values(directory)
    revisions |= marked_literal_values(directory)
    workflows = directory / WORKFLOWS
    if workflows.is_dir():
        for path in sorted(workflows.glob("*.y*ml")):
            text = path.read_text(encoding="utf-8", errors="replace")
            revisions.update(COMPOSITE_PIN.findall(text))
    return revisions


def marked_files(directory: Path) -> set[Path]:
    """Every file the marked surface names, and so every file a pin wave may rewrite."""
    found = set()
    for pattern in MARKED_SURFACE:
        found.update(path for path in directory.glob(pattern) if path.is_file())
    return found


def text_pin_files(directory: Path) -> list[Path]:
    """The hand-written files a pin wave moves: the policy, its workflows, marked literals."""
    files = []
    if (directory / POLICY).is_file():
        files.append(directory / POLICY)
    workflows = directory / WORKFLOWS
    if workflows.is_dir():
        files.extend(path for path in sorted(workflows.glob("*.y*ml"))
                     if not BUNDLE_NAME.match(path.name))
    files.extend(sorted(marked_files(directory)))
    return sorted(set(files))


def digest_tables(directory: Path) -> dict[Path, str]:
    """Every digest table this tree declares, by the name it gives the table.

    A table is found by its assignment, under the name a marker declares or the
    rendered default, so a tree that keeps it under another name is read as the record
    it is instead of being guessed at from one literal.
    """
    found: dict[Path, str] = {}
    for name in TABLE_DIRECTORIES:
        base = directory / name
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if vendor_workflows.table_assignment(text):
                found[path] = vendor_workflows.table_name(text)
    return found


def table_file_resolver(directory: Path):
    """Resolve a digest table's file key to the bytes it names, or to nothing.

    A key names the tree's own file - a reviewed caller beside its workflows - so it is
    read as given and then beside the workflows. Nothing above the tree is resolved: a
    key that climbs out of the repository names bytes this pass has no business hashing.
    """

    def resolve(key: str):
        if not key or key.startswith(("/", "\\")) or ".." in Path(key).parts:
            return None
        for candidate in (directory / key, directory / WORKFLOWS / key):
            if candidate.is_file():
                return candidate
        return None

    return resolve


def retarget_comment(text: str, stale: set[str], comment: str | None) -> str:
    """Move the version comment beside each retargeted pin, or refuse the line.

    The comment beside a pin says which release the revision is, and a machine reads
    it: Renovate treats a digest with no version comment as `unversioned-reference`
    and refuses the tree. Substituting the SHA alone leaves the comment naming the
    release the pin no longer is, which is the defect `#957` removed for branches —
    a comment that claims a branch the pin is not — arriving one wave later with a
    version instead. So the comment moves with the SHA, and a line whose comment
    cannot be derived for the target is refused by name rather than given a
    plausible string: a refusal at wave time is visible, a wrong comment is not.
    """
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        match = PIN_COMMENT.search(line)
        if not match or match.group(1)[1:] not in stale:
            continue
        if comment is None:
            raise ValueError(
                "a pin at line %d carries a version comment this pass cannot derive"
                " for the target revision: %s" % (index + 1, line.strip()))
        lines[index] = line[:match.start(3)] + comment + line[match.end(3):]
    return "".join(lines)


def substitute_revisions(text: str, stale: set[str], target: str,
                         comment: str | None = None) -> str:
    """State the target revision wherever this text states a stale one."""
    text = retarget_comment(text, stale, comment)
    for revision in sorted(stale):
        text = text.replace(revision, target)
    return text


def without_table_history(text: str, stale: set[str], target: str,
                          comment: str | None = None) -> str:
    """Substitute a pin around a digest table, never inside the history it keeps.

    A table's keys are the revisions its source was published at, so moving them
    would rewrite the record of what those revisions published: the entries are left
    exactly as they are and the revision this pass renders from is recorded beside
    them, from the bytes Git has for it.
    """
    _name, block = vendor_workflows.table_block(text)
    if block is None:
        return substitute_revisions(text, stale, target, comment)
    return (substitute_revisions(text[:block.start()], stale, target, comment)
            + block.group(0)
            + substitute_revisions(text[block.end():], stale, target, comment))


def records_revisions(text: str) -> bool:
    """Whether a digest table keys revisions this toolkit published, not files."""
    _name, block = vendor_workflows.table_block(text)
    return bool(block) and bool(vendor_workflows.TABLE_ENTRY.search(block.group(0)))


def retarget_table(toolkit: Path, path: Path, relative: str, target: str,
                   stale: set[str]) -> str:
    """Move a pinned digest table's pin from the bytes, never by substitution.

    The keys of a digest table are the revisions its pinned source was published
    at and its values are the sha256 of that source at those revisions, so an
    occurrence here records bytes rather than stating which revision this tree
    runs. Substituting it leaves several revisions under one key while the digests
    stay with the revisions they were read from, and the consumer's own guard then
    reports a changed source: a table must never equate two revisions. So the pin
    is recorded from the bytes this checkout has at the target - the revision this
    pass renders from - and the history the table keeps is left alone.
    """
    text = path.read_text(encoding="utf-8")
    match = vendor_workflows.TABLE_BLOCK.search(text)
    if match is None:
        raise ValueError("A pinned digest table this pass cannot read is one it must not"
                         " rewrite: " + relative)
    head, block = text[:match.start()], text[match.start():match.end()]
    tail = text[match.end():]
    for revision in sorted(stale):
        head, tail = head.replace(revision, target), tail.replace(revision, target)
    return vendor_workflows.table_update(toolkit, head + block + tail, relative, [target])


def retarget(directory: Path, target: str, revisions: set[str]) -> list[str]:
    """Write this tree's toolkit pins at the target revision, and name what moved.

    Plain substitution of the exact revisions the tree states, in the files that
    write a pin by hand: an occurrence of a stated revision in a workflow, the
    policy or a marked literal is a statement about which toolkit revision the job
    runs. The vendor lock and the consumer's pinned-source digest table are edited
    structurally instead, because their keys name something other than the
    revision this tree runs - files on disk, and the bytes a revision published -
    so rewriting them equates things that disagree.
    """
    stale = {revision for revision in revisions if revision != target}
    if not stale:
        return []
    tables = digest_tables(directory)
    marked = marked_files(directory)
    unmarked = sorted(str(path.relative_to(directory)) for path in tables if path not in marked)
    if unmarked:
        raise ValueError(
            "A pinned digest table records this tree's pin and is outside the surface"
            " this pass rewrites: " + ", ".join(unmarked)
            + ". Move that file into the marked surface (scripts, tests, tools,"
            " .github/scripts), because a wave that moves the pin and leaves the record"
            " hashing the bytes it moved reddens this tree on its next push.")
    # Every pin this pass writes runs from this checkout, which the wave has already
    # checked out at the target: the comment beside a pin is derived from that
    # revision rather than carried over from the one it replaces.
    comment = source_revision.comment(TOOLKIT_ROOT, target)
    changed = []
    for path in text_pin_files(directory):
        text = path.read_text(encoding="utf-8")
        relative = str(path.relative_to(directory))
        try:
            if path in tables:
                new = without_table_history(text, stale, target, comment)
            else:
                new = substitute_revisions(text, stale, target, comment)
        except ValueError as error:
            raise ValueError(relative + ": " + str(error)) from error
        if new != text:
            path.write_text(new, encoding="utf-8")
            changed.append(relative)
    # A digest table is written after every pin has moved, never during the walk: its
    # file-keyed entries hash the very files this pass has just rewritten, so the bytes
    # are read once every substitution has landed.
    resolve = table_file_resolver(directory)
    for path in sorted(tables):
        relative = str(path.relative_to(directory))
        text = path.read_text(encoding="utf-8")
        if records_revisions(text):
            new = retarget_table(TOOLKIT_ROOT, path, relative, target, stale)
        else:
            new = vendor_workflows.local_table_update(text, relative, resolve)
        if new != text:
            path.write_text(new, encoding="utf-8")
            changed.append(relative)
    changed.extend(retarget_lock(directory, target, stale))
    return sorted(set(changed))


def retarget_lock(directory: Path, target: str, stale: set[str]) -> list[str]:
    """Move a vendor lock's calls and source digests; never the bundle file names."""
    path = directory / LOCK
    if not path.is_file():
        return []
    lock = json.loads(path.read_text(encoding="utf-8"))
    touched = False
    for jobs in (lock.get("calls") or {}).values():
        if not isinstance(jobs, dict):
            continue
        for job_id, source in jobs.items():
            if not isinstance(source, str) or "@" not in source:
                continue
            name, _separator, revision = source.rpartition("@")
            if revision in stale:
                jobs[job_id] = name + "@" + target
                touched = True
    for metadata in (lock.get("files") or {}).values():
        if isinstance(metadata, dict) and metadata.get("source_sha") in stale:
            metadata["source_sha"] = target
            touched = True
    if not touched:
        return []
    path.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return [LOCK]


VISIBILITY_FIELD = re.compile(r'("visibility"\s*:\s*")(public|private)(")')


def actual_visibility(row: dict | None) -> str | None:
    """The visibility this pass read for a tree, or None when it read none."""
    if not row or "private" not in row:
        return None
    return "private" if row["private"] else "public"


def reconcile_visibility(directory: Path, row: dict | None) -> str | None:
    """Write the repository's own visibility into the policy every render reads.

    `.release-policy.json`'s `visibility` chooses the profile a tree is rendered
    with, and it is a copy of a fact GitHub owns. Four trees went public on
    2026-12-15 and kept the private copy: their bot callers kept a job `if:`
    that requires `github.event.repository.private` and a `runner-labels` input
    that ends on `private-runner-not-configured`, so their approval and merge
    lanes could not start - `4alvit/claude-harness` and
    `4alvit/house-fiber-atlas` as `startup_failure`, `ha-homelab/scripts` and
    `ha-homelab/automations` as `skipped` - and no rollup showed anything,
    because a lane that never starts publishes no verdict. The census already
    reads the truth for every tree in the pass, so the render takes the profile
    from there instead of from whoever last edited the file.

    A policy that names no field is left to the renderer's own default, which is
    `public`; a private repository cannot rely on a default, so it is refused
    rather than rendered with the public profile.
    """
    visibility = actual_visibility(row)
    policy = directory / POLICY
    if visibility is None or not policy.is_file():
        return None
    text = policy.read_text(encoding="utf-8")
    if not VISIBILITY_FIELD.search(text):
        if visibility == "public":
            return None
        raise Refused("This repository is private and " + POLICY + " names no visibility,"
                      " so the render would take the public profile: declare"
                      ' "visibility": "private" and re-render')
    current = VISIBILITY_FIELD.search(text).group(2)
    if current == visibility:
        return None
    policy.write_text(VISIBILITY_FIELD.sub(r"\g<1>" + visibility + r"\g<3>", text, count=1),
                      encoding="utf-8")
    return ("Reconciled " + POLICY + " visibility " + current + " -> " + visibility +
            " from this repository's own visibility")


POLICIES = "/actions/policies"
POLICY_API_VERSION = "2026-03-10"
EVENT_RULE = "restrict_action_events"
PTR_EVENT = "pull_request_target"
PTR_POLICY_NAME = "Allow pull_request_target for the public callers this tree declares"


def declared_event_policy(policies: list, callers: list[str]) -> tuple[dict | None, list[str]]:
    """The active policy that already allows the event, and the paths it misses.

    A policy is the declaration and nothing else records one: `GET
    /repos/{o}/{r}/actions/policies` answers `total_count: 0` for every
    repository in the estate, including the ninety-nine public trees whose
    `pull_request_target` runs start today. So an allowance that is not in a
    policy is not recorded anywhere, which is how three trees went public and
    lost a lane without a surface saying so.
    """
    for policy in policies or []:
        if policy.get("enforcement") != "active":
            continue
        rules = [rule for rule in policy.get("rules") or []
                 if rule.get("type") == EVENT_RULE]
        allowed = {event for rule in rules
                   for event in (rule.get("parameters") or {}).get("allowed_events") or []}
        if PTR_EVENT not in allowed:
            continue
        paths = ((policy.get("conditions") or {}).get("workflow_path") or {}).get("include") or []
        covered = {path.removeprefix("./") for path in paths}
        missing = [caller for caller in callers if caller not in covered]
        return policy, missing
    return None, list(callers)


def ensure_event_policy(github: Api, full_name: str, callers: list[str],
                        publish_allowed: bool) -> tuple[str | None, str | None]:
    """Declare the Actions event policy a public tree's callers need, or say it exists.

    It answers two things: what it changed about the tree's policy (a change, which is
    published with the pin), and what it could not establish about the lane. The
    second exists because the platform answers 404 - not 403 - to an identity that
    cannot administer a repository: it hides what it will not let you manage, so "this
    credential cannot see the endpoint" and "this repository has no policy" are the
    same status, and only the identity that asked can tell them apart. A read refused
    that way is recorded against the tree and counted by the summary rather than
    failing the wave, because the render is the prevention and the policy is an
    add-on that must not hold the estate's checks hostage to a credential.

    The integrations/github provider at 6.13.0 carries no resource for an
    Actions event policy - `restrict_action_events` and `allowed_events` appear
    nowhere in its binary - so this cannot be declared in Terraform until it
    does. Until then the wave is the writer: it reads the policies, creates one
    when the tree has none, extends the one it finds when a caller is missing
    from it, and reports which of those it did in the tree's own line. The call
    is idempotent: a second pass over a tree this one covered changes nothing.
    """
    if not callers:
        return None, None
    status, body, _headers = github.call(
        "GET", REPOSITORIES + full_name + POLICIES, version=POLICY_API_VERSION)
    if status == 404:
        return None, ("lane unverified: this credential cannot read Actions event"
                      " policies (HTTP 404); the platform answers 404 rather than 403 to an"
                      " identity that cannot administer the repository, so the lane is not"
                      " proven either way")
    if status != 200:
        raise Refused("Reading " + full_name + "'s Actions event policies" + ANSWERED_HTTP +
                      str(status) + ": " + str((body or {}).get("message") or ""))
    policy, missing = declared_event_policy((body or {}).get("policies"), callers)
    if policy is not None and not missing:
        return None, None
    if policy is not None:
        includes = sorted({path.removeprefix("./") for path in (
            (policy.get("conditions") or {}).get("workflow_path") or {}).get("include") or []}
            | set(callers))
        payload = {
            "name": policy.get("name") or PTR_POLICY_NAME,
            "enforcement": policy.get("enforcement") or "active",
            "conditions": {"workflow_path": {"include": includes, "exclude": []}},
            "rules": [{"type": EVENT_RULE, "parameters": {"allowed_events": [PTR_EVENT]}}],
        }
        if not publish_allowed:
            return ("Would extend Actions event policy " + str(policy.get("id")) +
                    " to cover " + ", ".join(callers)), None
        status, created, _headers = github.call(
            "PATCH", REPOSITORIES + full_name + POLICIES + "/" + str(policy.get("id")),
            payload, version=POLICY_API_VERSION)
        action = "Extended"
    else:
        payload = {
            "name": PTR_POLICY_NAME,
            "enforcement": "active",
            "conditions": {"workflow_path": {"include": sorted(callers), "exclude": []}},
            "rules": [{"type": EVENT_RULE, "parameters": {"allowed_events": [PTR_EVENT]}}],
        }
        if not publish_allowed:
            return ("Would declare an Actions event policy allowing " + PTR_EVENT +
                    " for " + ", ".join(callers)), None
        status, created, _headers = github.call(
            "POST", REPOSITORIES + full_name + POLICIES, payload, version=POLICY_API_VERSION)
        action = "Declared"
    if status not in (200, 201):
        raise Refused("Declaring " + full_name + "'s Actions event policy" + ANSWERED_HTTP +
                      str(status) + ": " + str((created or {}).get("message") or ""))
    return (action + " Actions event policy " + str((created or {}).get("id")) +
            " allowing " + PTR_EVENT + " for " + ", ".join(sorted(callers))), None


def render_tree(directory: Path, channel: str) -> dict[str, str]:
    """Render a retargeted tree at the target, prove it twice, and keep the receipts.

    The renderer runs pinned at the target revision - the checkout this command
    itself came from - because a render records the revision it was taken from,
    and a record written by another revision is the defect this wave removes.

    Three orders are load-bearing. The vendored bundles come first, because a
    caller that names `toolkit-runner-smoke-<revision>.yml` names a file the
    render validates before it writes anything, and that file only exists once the
    bundle pass has written it. The policy record is derived last, from what the
    render and the bundle pass actually wrote: until the old bundles are retired
    the files they leave behind still state the revision before, and a derivation
    that runs ahead of them refuses a tree it is about to make whole. And a tree
    with no policy has no gate to render and no record to derive - the renderer reads
    the policy first - but it is still a tree an agent commits to, so it receives the
    agent guard there: the same assembly a policy render writes, delivered without a
    policy and verified by the same `--vendored-check` this command runs on every tree.
    """
    receipts: dict[str, str] = {}
    renderer = TOOLKIT_ROOT / "scripts/install_release.py"
    vendor = TOOLKIT_ROOT / "scripts/vendor_workflows.py"
    has_policy = (directory / POLICY).is_file()
    has_lock = (directory / LOCK).is_file()
    if has_lock:
        completed = run([sys.executable, str(vendor), str(directory),
                         "--toolkit-repository", str(TOOLKIT_ROOT)])
        if completed.returncode != 0:
            raise refusal(completed, "vendor_workflows.py")
        receipts["vendor"] = last_line(completed)
    if has_policy:
        completed = run([sys.executable, str(renderer), str(directory),
                         "--render-channel", channel])
        if completed.returncode != 0:
            raise refusal(completed, "install_release.py")
        receipts["render"] = last_line(completed)
    else:
        # No policy means no gate, no record and no release client - and no reason for
        # an agent instruction file to be committable. The guard is the one part of the
        # render a policy cannot change, so it is delivered alone rather than by
        # inventing a policy for a tree that publishes nothing. A commit hook the tree
        # wrote itself is withheld there and named in the renderer's own words.
        completed = run([sys.executable, str(renderer), str(directory), "--agent-guard-only"])
        if completed.returncode != 0:
            raise refusal(completed, "install_release.py --agent-guard-only")
        receipts["guard"] = last_line(completed)
    if has_policy and install_release.workflow_pins(directory):
        completed = run([sys.executable, str(renderer), str(directory), "--record-revision"])
        if completed.returncode != 0:
            raise record_refusal(completed, "install_release.py --record-revision")
        receipts["record"] = last_line(completed)
    completed = run([sys.executable, str(renderer), str(directory), "--vendored-check", "--check",
                     "--render-channel", channel])
    if completed.returncode != 0:
        raise refusal(completed, "install_release.py --vendored-check --check")
    receipts["vendored"] = verdict(completed)
    if has_lock:
        completed = run([sys.executable, str(vendor), str(directory),
                         "--toolkit-repository", str(TOOLKIT_ROOT), "--check"])
        if completed.returncode != 0:
            raise refusal(completed, "vendor_workflows.py --check")
        receipts["lock"] = last_line(completed)
    return receipts


def verify_only(directory: Path, channel: str) -> dict[str, str]:
    """Prove a tree that already names the target is the render it claims to be.

    The check is told the channel the wave holds the estate to, because a record
    written with a channel and compared by a check that was told none is drift on
    every consumer at once - the check owns the delivered bytes and the revision,
    and a channel it cannot compute is not a fact it can dispute.
    """
    receipts: dict[str, str] = {}
    renderer = TOOLKIT_ROOT / "scripts/install_release.py"
    vendor = TOOLKIT_ROOT / "scripts/vendor_workflows.py"
    completed = run([sys.executable, str(renderer), str(directory), "--vendored-check", "--check",
                     "--render-channel", channel])
    if completed.returncode != 0:
        raise refusal(completed, "install_release.py --vendored-check --check")
    receipts["vendored"] = verdict(completed)
    if (directory / LOCK).is_file():
        completed = run([sys.executable, str(vendor), str(directory),
                         "--toolkit-repository", str(TOOLKIT_ROOT), "--check"])
        if completed.returncode != 0:
            raise refusal(completed, "vendor_workflows.py --check")
        receipts["lock"] = last_line(completed)
    return receipts


def authorization(token: str) -> str:
    """The one header a clone and a push authenticate with, never a URL."""
    encoded = base64.b64encode(("x-access-token:" + token).encode("utf-8")).decode("ascii")
    return "AUTHORIZATION: basic " + encoded


def git_arguments(token: str) -> list[str]:
    """The git options every call here needs: no hooks, and this token."""
    return ["-c", "core.hooksPath=/dev/null",
            "-c", "http.https://github.com/.extraheader=" + authorization(token)]


# A dropped TLS connection, not an unreachable repository, has been leaving one tree
# per wave unconverged: `git clone: fatal: ... SSL connection timeout` hit
# amazon-echo-home-voice on one pass, dbus-event-log on the next and ha-desloc-card
# after that, always a different repository and never the same one twice. The
# connection is the variable, so three attempts with a short backoff turn it into a
# retry - and the third failure is still this tree's failure, in git's own words.
CLONE_ATTEMPTS = 3
CLONE_BACKOFF_SECONDS = (2, 5)


def clone(full_name: str, destination: Path, branch: str, token: str) -> None:
    """Shallow-clone one default branch, retrying a dropped connection a bounded number of times."""
    for attempt in range(1, CLONE_ATTEMPTS + 1):
        if attempt > 1:
            # A clone that died halfway leaves a directory the next attempt refuses
            # to write into, so an attempt clears the previous one's partial work.
            shutil.rmtree(destination, ignore_errors=True)
        completed = run(["git", *git_arguments(token), "clone", "--quiet", "--depth", "1",
                         "--no-tags", "--branch", branch,
                         "https://github.com/" + full_name + ".git", str(destination)])
        if completed.returncode == 0:
            return
        if attempt < CLONE_ATTEMPTS:
            time.sleep(CLONE_BACKOFF_SECONDS[attempt - 1])
    raise refusal(completed, "git clone")


def changed_paths(directory: Path, also: list[str] | None = None) -> list[str]:
    """Every path this render touched, tracked or not, plus the ones git would skip.

    `git status` hides an ignored path, so a render-owned file this tree's
    `.gitignore` covers is a change a reader and a receipt would both miss unless
    the caller names it.
    """
    completed = run(["git", "-C", str(directory), "status", "--porcelain"])
    names = []
    for line in completed.stdout.splitlines():
        if len(line) > 3:
            names.append(line[3:].strip())
    return sorted(set(names) | set(also or []))


def rendered_files(directory: Path, channel: str) -> dict[str, str]:
    """What the renderer at this revision would write for this tree, without writing it.

    The renderer is the authority on its own file set, so the wave asks it instead
    of keeping a second list of what a render owns and letting the two disagree.

    A tree with no policy is not an empty file set: the agent guard is rendered there
    too, so the guard arrives through the wave and is re-proved by it, rather than
    being delivered once by a path nothing verifies again.
    """
    if not (directory / POLICY).is_file():
        return install_release.render_agent_guard(directory)
    return install_release.render(directory, channel=channel)


def ignored_rendered(directory: Path, channel: str) -> list[str]:
    """Rendered paths this tree's `.gitignore` would keep out of the commit.

    `git add --all` skips an ignored path, so a render can write a file, verify it
    and deliver nothing. On 2026-12-18 the `base_reads` fixture's `Cargo.lock` was
    written and verified in `victron-venus/inverter-desktop` (`Cargo.lock` in its
    `.gitignore`) and `victron-venus/dbus-mqtt-battery` (`*.lock`), the pin pull
    request carried every other path, and both trees then failed every later wave on
    a file no render could land - `Generated files drifted: .../src-tauri/Cargo.lock`,
    wave after wave. `check-ignore` leaves tracked paths out on its own, which is the
    rule this needs: a tracked file is already carried by `git add --all`.
    """
    files = rendered_files(directory, channel)
    present = [relative for relative in sorted(files) if (directory / relative).is_file()]
    if not present:
        return []
    completed = run(["git", "-C", str(directory), "check-ignore", "--stdin"],
                    text_input="".join(relative + "\n" for relative in present))
    # `check-ignore` exits 1 when no path matched, which is not a failure.
    if completed.returncode not in (0, 1):
        raise refusal(completed, "git check-ignore")
    return sorted(line.strip() for line in completed.stdout.splitlines() if line.strip())


def tracked_paths(directory: Path, paths: list[str]) -> list[str]:
    """Which of these paths this tree has committed.

    A tracked path is one the tree claims: replacing it would overwrite the tree's
    own decision, and the vendored check exists to refuse exactly that. A path git
    does not track is a claim nobody made, so the render is still its only writer.
    """
    if not paths:
        return []
    completed = run(["git", "-C", str(directory), "ls-files", "-z", "--", *paths])
    if completed.returncode != 0:
        raise refusal(completed, "git ls-files")
    return sorted(name for name in completed.stdout.split("\0") if name)


def unclaimed_drift(directory: Path, channel: str) -> list[str] | None:
    """The drifted rendered paths this tree never carried, or `None` if it claimed any.

    The drift list is the renderer's own: `compare_or_write` is the comparison
    `--vendored-check` runs, so this cannot disagree with the refusal it answers.
    """
    files = rendered_files(directory, channel)
    if not files:
        return None
    drift = install_release.compare_or_write(directory, files, check=True)
    if not drift or tracked_paths(directory, drift):
        return None
    return sorted(drift)


def commit(directory: Path, target: str, identity: tuple[str, str], key: Path,
           force: list[str] | None = None) -> str:
    """Commit what the render wrote, signed with the key that makes it mergeable.

    `force` names the render-owned paths this tree's `.gitignore` covers: they are
    the render's to deliver, and a commit that quietly leaves them behind is how two
    trees converged onto a revision they could never satisfy again.
    """
    completed = run(["git", "-C", str(directory), "add", "--all"])
    if completed.returncode != 0:
        raise refusal(completed, "git add")
    if force:
        completed = run(["git", "-C", str(directory), "add", "--force", "--", *force])
        if completed.returncode != 0:
            raise refusal(completed, "git add --force")
    message = ("ci: render the toolkit pin at " + target[:8] + "\n\n"
               "Rendered by " + TOOLKIT + " at " + target + ".\n")
    completed = run(["git", "-C", str(directory),
                     "-c", "user.name=" + identity[0], "-c", "user.email=" + identity[1],
                     "-c", "gpg.format=ssh", "-c", "commit.gpgsign=true",
                     "-c", "user.signingkey=" + str(key),
                     "commit", "--quiet", "--message", message])
    if completed.returncode != 0:
        raise refusal(completed, "git commit")
    return run(["git", "-C", str(directory), "rev-parse", "HEAD"]).stdout.strip()


def push(directory: Path, branch: str, token: str) -> None:
    """Publish the branch this render wrote, with a lease on its own previous head."""
    completed = run(["git", "-C", str(directory), *git_arguments(token), "push", "--quiet",
                     "--force-with-lease", "origin", "HEAD:refs/heads/" + branch])
    if completed.returncode != 0:
        raise refusal(completed, "git push")


def supersede(github: Api, full_name: str, keep: str, target: str) -> list[str]:
    """Close this command's own older render pull requests, and delete their branches.

    A branch named for one revision while carrying another is the defect this
    command exists to remove, so an earlier wave's pull request is superseded with
    a pointer rather than updated in place. Only branches this command names are
    touched, and only in the repository it is rendering.
    """
    status, pulls = github.paged(REPOSITORIES + full_name + "/pulls?state=open")
    closed = []
    if status != 200:
        return closed
    for pull in pulls:
        branch = (pull.get("head") or {}).get("ref") or ""
        if branch == keep or not branch.startswith(BRANCH_PREFIX):
            continue
        github.call("POST", REPOSITORIES + full_name + ISSUES + "/" + str(pull["number"]) + "/comments",
                    {"body": "Superseded by the render at `" + target + "`: this branch named the"
                             " revision before it, and a render is the only thing that moves the"
                             " toolkit pin."})
        github.call("PATCH", REPOSITORIES + full_name + "/pulls/" + str(pull["number"]),
                    {"state": "closed"})
        github.call("DELETE", REPOSITORIES + full_name + "/git/refs/heads/" + branch)
        closed.append("#" + str(pull["number"]) + " (" + branch + ")")
    return closed


def pull_body(target: str, channel: str, branch: str, receipts: dict[str, str],
              changed: list[str], run_url: str) -> str:
    """What this pull request is, in the render's own terms, so a reader can check it."""
    lines = [
        "The render is the only writer of the toolkit pin. This branch is that render.",
        "",
        "```",
        "target     " + target,
        "channel    " + CHANNEL_PREFIX + channel,
        "branch     " + branch,
        "renderer   " + TOOLKIT + " at " + target,
        "```",
        "",
        "The pin follows a deliberate promotion: `" + CHANNEL_PREFIX + channel + "` names",
        "that commit, and the record this render writes names the channel beside it.",
        "",
        "What moved: every pin site this tree states - the policy record and its",
        "`toolkit_ref` fields, every `uses:` caller and `toolkit-ref` input, the",
        "generated bundle names and the vendor lock's calls and source digests, a",
        "composite action self-reference, and any `checkout` `ref:` at a literal commit.",
        "",
        "Receipts, from the written tree:",
        "",
    ]
    for name, receipt in receipts.items():
        lines.append("* `" + name + "`: `" + (receipt or "exit 0") + "`")
    if changed:
        lines += ["", "Paths this branch carries:", "", "```", *changed[:60], "```"]
        if len(changed) > 60:
            lines.append("and " + str(len(changed) - 60) + " more.")
    lines += [
        "",
        "No check was weakened: no ignore entry, no `assessed_not_affected`, no",
        "`continue-on-error`, and nothing under `operations/**/revisions/`.",
        "",
        "This pull request carries the `automerge` label. The render is still the thing a",
        "reviewer reads, and the label does not merge it: `auto-merge.yml` merges only when",
        "every required context on this head is green, binds the merge to the head it read,",
        "and holds no admin bypass. A required context that never starts, a `BEHIND` head or",
        "a failing check leaves it open and names what it waited for.",
    ]
    if run_url:
        lines += ["", "Opened by the pin converger: " + run_url]
    return "\n".join(lines) + "\n"


def commit_verification(github: Api, full_name: str, revision: str) -> tuple[bool | None, str]:
    """Whether GitHub verified the commit's signature, and its own reason if not.

    A repository with `required_signatures` cannot merge an unverified commit, so
    a branch whose only problem is its signature would look like a successful wave
    and sit unmergeable. That is a failure this report states, not a pass.

    GitHub nests this object under the commit: `GET /repos/<owner>/<name>/commits/<sha>`
    answers `{"sha": ..., "commit": {"verification": {"verified": true, ...}}}`, and
    nothing at the top level. Until 2026-12-18 this read `body["verification"]`,
    which is always `None` there, so `bool(None)` was `False` and every signed
    render was reported as unverified: run 50214468825 labelled 105 verified
    commits "cannot merge: GitHub reports the commit as unverified (no reason
    given)". Do not simplify this path back to a top-level `get`.

    Three answers, and they are not two. `True` and `False` are GitHub's own
    verdicts; a body without the object, or a read that did not answer 200, is
    this pass failing to read a verdict - unknown, never "unverified".
    """
    status, body, _headers = github.call("GET", REPOSITORIES + full_name + "/commits/" + revision)
    if status != 200 or not isinstance(body, dict):
        return None, "reading the commit" + ANSWERED_HTTP + str(status)
    commit = body.get("commit")
    verification = commit.get("verification") if isinstance(commit, dict) else None
    if not isinstance(verification, dict):
        return None, "the commit read carried no commit.verification object"
    verdict = verification.get("verified")
    if verdict is True:
        return True, str(verification.get("reason") or "")
    if verdict is False:
        return False, str(verification.get("reason") or "")
    return None, "the commit read carried commit.verification without a verified verdict"


def merge_label(github: Api, full_name: str, number: int) -> tuple[bool | None, str]:
    """Ask the auto-merge path to carry this render, and say what the API answered.

    The label is the only merge-adjacent thing this pass writes, and a refusal to write it
    must not fail the wave: the pull request exists either way, a person can merge it, and
    a render that published is a fact about the tree. So this returns `None` with the
    platform's own words instead of raising, and the run's report carries it.
    """
    status, body, _headers = github.call(
        "POST", REPOSITORIES + full_name + ISSUES + "/" + str(number) + "/labels",
        {"labels": [MERGE_LABEL]})
    if status in (200, 201):
        return True, ""
    message = body.get("message") if isinstance(body, dict) else None
    return None, ("labelling the pull request" + ANSWERED_HTTP + str(status) + ": " +
                  str(message or "no message"))


def publish(github: Api, full_name: str, branch: str, target: str, base: str,
            channel: str, receipts: dict[str, str], changed: list[str], revision: str,
            run_url: str) -> dict:
    """Open this branch's pull request, and prove its commit is verified."""
    superseded = supersede(github, full_name, branch, target)
    head = urllib.parse.quote(full_name.split("/")[0] + ":" + branch, safe="")
    status, existing = github.paged(REPOSITORIES + full_name + "/pulls?state=open&head=" + head)
    if status != 200:
        raise Refused("reading the open pull requests" + ANSWERED_HTTP + str(status))
    body = pull_body(target, channel, branch, receipts, changed, run_url)
    title = "ci: render the toolkit pin at " + target[:8]
    if existing:
        number = existing[0]["number"]
        github.call("PATCH", REPOSITORIES + full_name + "/pulls/" + str(number),
                    {"title": title, "body": body})
    else:
        status, created, _headers = github.call(
            "POST", REPOSITORIES + full_name + "/pulls",
            {"title": title, "head": branch, "base": base, "body": body})
        if status not in (200, 201):
            raise Refused("opening the pull request" + ANSWERED_HTTP + str(status) + ": " +
                          str((created or {}).get("message") or ""))
        number = created["number"]
    labelled, label_reason = merge_label(github, full_name, number)
    verified, reason = commit_verification(github, full_name, revision)
    return {
        "pr": number,
        "url": "https://github.com/" + full_name + "/pull/" + str(number),
        "verified": verified,
        "verification_reason": reason,
        "superseded": superseded,
        "merge_label": labelled,
        "merge_label_reason": label_reason,
    }


def census(github: Api, accounts: tuple[str, ...]) -> tuple[dict[str, dict], list[dict]]:
    """Every live repository these accounts own or share with this token, by reading.

    Two independent readings, because one view is a view: the owner's own listing
    and the token's own affiliations. The owner's listing is the only one that
    returns an organisation's private repositories; `/users/<name>/repos` returns
    a user's public ones alone, so a user account is read through the affiliations
    as well, which is also the only reading that returns a private repository this
    account merely collaborates on.
    """
    found: dict[str, dict] = {}
    reading: list[dict] = []
    for owner in accounts:
        status, _body, _headers = github.call("GET", "/orgs/" + owner)
        kind = "org" if status == 200 else "user" if status == 404 else "unknown"
        if kind == "org":
            status, rows = github.paged("/orgs/" + owner + "/repos?type=all")
        elif kind == "user":
            status, rows = github.paged("/users/" + owner + "/repos?type=owner")
        else:
            rows = []
        reading.append({"account": owner, "kind": kind, "status": status,
                        "read": len(rows or [])})
        for row in rows or []:
            found[row["full_name"]] = dict(row, readings={kind})
    status, affiliations = github.paged(
        "/user/repos?affiliation=owner,collaborator,organization_member")
    reading.append({"account": "affiliations", "kind": "token", "status": status,
                    "read": len(affiliations or [])})
    for row in affiliations or []:
        owner = (row.get("owner") or {}).get("login") or ""
        if owner not in accounts:
            continue
        if row["full_name"] in found:
            found[row["full_name"]]["readings"].add("affiliations")
        else:
            found[row["full_name"]] = dict(row, readings={"affiliations"})
    return found, reading


def roster_problems(github: Api, found: dict[str, dict],
                    accounts: tuple[str, ...]) -> list[dict]:
    """Name a repository an account this pass reads names and no reading returned.

    The roster is not the census: it is the one list that exists, and a repository
    on it that this pass cannot see is a failure with a status, not a repository
    that quietly stopped needing a render.

    Two things made this list name repositories that were present. A wave runs one
    job per account and each job called this against its own census, so the 27
    victron-venus, 10 open-ott-play and 21 4alvit repositories ha-homelab's job
    never read were named by it as "returned by no reading", with `GET /repos/...
    answered HTTP 200` in its own detail - 261 of the 374 rows of run 50214468825.
    So the roster is scoped to the accounts this pass reads: a repository another
    job answers for is not a fact this one can state.

    And a reading that answers 200 is a reading that saw the repository. What it
    says is that the *listing* did not return it, which is a defect of the reading,
    not a repository that cannot be seen - so it is `unlisted`, with both readings
    in its words, and never the failure "returned by no reading".
    """
    path = TOOLKIT_ROOT / ROSTER
    if not path.is_file():
        return []
    mine = {account.lower() for account in accounts}
    rows = []
    for full_name in json.loads(path.read_text(encoding="utf-8")):
        if full_name in found:
            continue
        if full_name.split("/")[0].lower() not in mine:
            continue
        status, body, _headers = github.call("GET", REPOSITORIES + full_name)
        if status == 200 and isinstance(body, dict) and body.get("archived"):
            continue
        if status == 200:
            rows.append({
                "repository": full_name,
                "state": "unlisted",
                "detail": "Named by " + ROSTER + " and readable - GET /repos/" + full_name +
                          " answered HTTP 200 - but no listing this pass read returned it,"
                          " so this pass did not render it",
            })
            continue
        rows.append({
            "repository": full_name,
            "state": "failed",
            "detail": "Named by " + ROSTER + " but returned by no reading: GET /repos/" +
                      full_name + ANSWERED_HTTP + str(status),
        })
    return rows


def remote_stated_revisions(full_name: str, row: dict, work_root: Path,
                            token: str) -> set[str] | None:
    """What one tree names, read from a shallow clone; `None` when it cannot be read.

    A credential that cannot push to a repository does not make that repository a
    failure: a tree that names no toolkit revision at any pin site is not a
    consumer, and that is a fact the pass can read. So the classification comes
    from the read - `set()` is not a consumer, a set is a consumer, and `None` is a
    tree this pass could not look at, which stays a failure because unreadable is
    not the same as needing nothing.
    """
    base = row.get("default_branch") or "main"
    scratch = Path(tempfile.mkdtemp(prefix="classify-", dir=str(work_root)))
    try:
        clone(full_name, scratch / "tree", base, token)
        return stated_revisions(scratch / "tree")
    except (Refused, ValueError, OSError):
        return None
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def converge_tree(github: Api, full_name: str, row: dict, target: str, channel: str,
                  work_root: Path, token: str, identity: tuple[str, str], key: Path | None,
                  verify: bool, publish_allowed: bool, run_url: str) -> dict:
    """Clone one tree into scratch, converge it there, and discard the scratch either way."""
    base = row.get("default_branch") or "main"
    scratch = Path(tempfile.mkdtemp(prefix="converge-", dir=str(work_root)))
    checkout = scratch / "tree"
    try:
        clone(full_name, checkout, base, token)
        return converge_checkout(github, checkout, full_name, base, target, channel, token,
                                 identity, key, verify, publish_allowed, run_url, row)
    except Refused as error:
        return {"repository": full_name, "state": "failed", "detail": str(error)}
    except (ValueError, OSError) as error:
        return {"repository": full_name, "state": "failed", "detail": str(error)}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def converge_checkout(github: Api, checkout: Path, full_name: str, base: str, target: str,
                      channel: str, token: str, identity: tuple[str, str], key: Path | None,
                      verify: bool, publish_allowed: bool, run_url: str,
                      row: dict | None = None) -> dict:
    """Make one checkout whole at the target, or leave it exactly as it is and say why."""
    branch = BRANCH_PREFIX + target
    try:
        reconciled = reconcile_visibility(checkout, row)
        # An event policy is repository state, not tree state, so it is declared
        # before the render decides anything: a tree whose lane the platform will
        # refuse is not made whole by a pin. Only a public repository needs it,
        # and only the callers that name the event are covered.
        policy_note, lane_note = None, None
        if actual_visibility(row) == "public":
            policy_note, lane_note = ensure_event_policy(
                github, full_name, install_release.pull_request_target_callers(checkout),
                publish_allowed)
        revisions = stated_revisions(checkout)
        record = install_release.recorded_revision(checkout)
        if not revisions:
            return {"repository": full_name, "state": "no-toolkit-pin",
                    "detail": "Nothing in this tree names the toolkit"}
        repaired: list[str] = []
        # A reconciled policy is a change this tree now carries, so it is rendered
        # and published even when every pin already names the target: taking the
        # verify-only path would discard the scratch tree the correction is in.
        if revisions == {target} and not reconciled and not policy_note:
            if not verify:
                return {"repository": full_name, "state": "at-target",
                        "detail": "States one revision, and it is the target",
                        "lane": lane_note or ""}
            try:
                receipts = verify_only(checkout, channel)
                return {"repository": full_name, "state": "at-target", "receipts": receipts,
                        "detail": "States the target, and re-renders to itself",
                        "lane": lane_note or ""}
            except Refused:
                repaired = unclaimed_drift(checkout, channel) or []
                if not repaired:
                    # Either a check the render cannot fix by rewriting, or a file
                    # this tree committed and changed: both stay refusals, and both
                    # keep the renderer's own words.
                    raise
                touched = []
                receipts = render_tree(checkout, channel)
                receipts["repair"] = ("rewrote " + str(len(repaired)) + " rendered file(s)"
                                      " this tree never carried: " + ", ".join(repaired))
        else:
            touched = retarget(checkout, target, revisions)
            receipts = render_tree(checkout, channel)
        after = stated_revisions(checkout)
        if after != {target}:
            raise Refused("The render left this tree naming " +
                          ", ".join(sorted(after)) + " rather than " + target +
                          ", so a pin site moved outside what this command rewrites")
        force = ignored_rendered(checkout, channel)
        carried = changed_paths(checkout, force)
        if not carried:
            raise Refused("The render produced no change although this tree named " +
                          ", ".join(sorted(revisions)) + ", so there is nothing to propose")
        detail = ("Rendered at the target over record " + str(record) if not repaired
                  else "Repaired at the target over record " + str(record) +
                  ": this tree never carried " + ", ".join(repaired))
        if reconciled:
            detail += ". " + reconciled
        if policy_note:
            detail += ". " + policy_note
        if not publish_allowed:
            return {"repository": full_name, "state": "would-render",
                    "detail": detail,
                    "record": record, "receipts": receipts, "changed": carried}
        if key is None:
            raise Refused("No signing key is configured, so a branch here would be"
                          " unmergeable under required_signatures: not published")
        revision = commit(checkout, target, identity, key, force)
        push(checkout, branch, token)
        published = publish(github, full_name, branch, target, base, channel, receipts,
                            carried, revision, run_url)
        result = {
            "repository": full_name,
            "state": "rendered",
            "detail": detail,
            "record": record,
            "revision": revision,
            "receipts": receipts,
            "changed": carried,
            "retargeted": touched,
            "repaired": repaired,
            "pr": published["pr"],
            "url": published["url"],
            "event_policy": policy_note or "",
            "lane": lane_note or "",
            "superseded": published.get("superseded") or [],
        }
        verified = published.get("verified")
        result["verified"] = verified
        result["verification_reason"] = published.get("verification_reason") or ""
        if verified is False:
            result["state"] = "failed"
            result["detail"] = ("The branch cannot merge: GitHub reports the commit as"
                                " unverified (" + (published.get("verification_reason") or
                                                   "no reason given") + ")")
        elif verified is None:
            # Not a pass and not "unverified": the branch is pushed and its pull
            # request is open, and what this pass could not read is GitHub's own
            # verdict on the signature. So it says unknown, keeps the push - and
            # stays unresolved, because a wave that cannot say a branch is mergeable
            # must not close the issue that reports it.
            result["state"] = "unresolved"
            result["detail"] = ("Rendered at the target over record " + str(record) +
                                "; the branch is pushed as pull request #" +
                                str(published["pr"]) + ", and GitHub's verification of its"
                                " commit is unknown (" +
                                (published.get("verification_reason") or "no reading") +
                                "), so this pass cannot say the branch is mergeable")
        return result
    except Unproven as error:
        # Not a failure and not a pass: the renderer could not tell whether the
        # revision is on the default branch, so this pass may not report the tree
        # converged and may not say its pin is wrong either.
        return {"repository": full_name, "state": "unproven", "detail": str(error)}
    except Refused as error:
        return {"repository": full_name, "state": "failed", "detail": str(error)}
    except (ValueError, OSError) as error:
        return {"repository": full_name, "state": "failed", "detail": str(error)}


def wave(github: Api, accounts: tuple[str, ...], target: str, channel: str, work_root: Path,
         token: str, identity: tuple[str, str], key: Path | None, verify: bool,
         publish_allowed: bool, run_url: str, only: set[str] | None = None) -> dict:
    """Read the accounts, decide and render every tree in them, and report every outcome."""
    found, reading = census(github, accounts)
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
                         "detail": "Archived: a named exception, not a consumer"})
            continue
        if full_name in HELD:
            rows.append({"repository": full_name, "state": "held", "detail": HELD[full_name]})
            continue
        if not (row.get("permissions") or {}).get("push", True):
            # The credential's own access is not the tree's verdict. A tree that
            # names no toolkit revision is not a consumer - and that is read, never
            # listed, because a list of repositories this pass may skip is a second
            # source of truth about who consumes the toolkit.
            revisions = remote_stated_revisions(full_name, row, work_root, token)
            note = " This credential cannot push here: the listing reports no push permission."
            if revisions is None:
                rows.append({"repository": full_name, "state": "failed",
                             "detail": "Its default branch could not be read, so this pass cannot"
                                       " tell whether it is a consumer." + note})
            elif not revisions:
                rows.append({"repository": full_name, "state": "no-toolkit-pin",
                             "detail": "Nothing in this tree names a toolkit revision, so it is not"
                                       " a consumer." + note})
            else:
                rows.append({"repository": full_name, "state": "failed",
                             "detail": "It names toolkit revision " + ", ".join(sorted(revisions)) +
                                       " at a pin site, so it is a consumer this wave cannot move." +
                                       note})
            print(f"{rows[-1]['state']:<14} {full_name}  {rows[-1]['detail']}", flush=True)
            continue
        # One line per tree as it is decided: a wave that goes quiet for twenty
        # minutes is indistinguishable, in a run log, from one that has hung.
        outcome = converge_tree(github, full_name, row, target, channel, work_root, token,
                                identity, key, verify, publish_allowed, run_url)
        print(f"{outcome['state']:<14} {full_name}  {outcome.get('detail', '')}", flush=True)
        rows.append(outcome)
    rows.extend(roster_problems(github, found, accounts))
    return {"channel": channel, "target": target, "accounts": list(accounts),
            "reading": reading, "trees": rows,
            "unevaluated": recorded_unevaluated(github, channel)}


def counts(trees: list[dict]) -> dict[str, int]:
    """How many trees are in each state, so a run says what it did in one line."""
    summary: dict[str, int] = {}
    for tree in trees:
        summary[tree["state"]] = summary.get(tree["state"], 0) + 1
    return summary


def failures_of(trees: list[dict]) -> list[dict]:
    """The trees the render could not make whole, named in its own words."""
    return [tree for tree in trees if tree["state"] == "failed"]


def attention_of(trees: list[dict]) -> list[dict]:
    """Every tree this pass cannot stand behind, in the four ways that are not a pass.

    A tree the render could not move is `failed`; a tree whose revision the renderer
    could not place on the default branch is `unproven`, which names no defect in
    the tree; a tree it pushed whose commit GitHub would not give a verdict for is
    `unresolved`; a tree no listing returned although a direct read saw it is
    `unlisted` and was never examined. Only the first is a red in the render's own
    words, and the rest are still reasons this run may not report the estate
    converged: a summary that closed the tracking issue while the render could not
    answer a question about a pin, while a branch may be unmergeable, or while a
    repository went unexamined, would be the same defect as the one this report
    exists to state.
    """
    return [tree for tree in trees
            if tree["state"] in ("failed", "unproven", "unresolved", "unlisted")]


def verdict_of(tree: dict) -> str:
    """GitHub's verdict on the commit a row published, so the table never hides it."""
    if "verified" not in tree:
        return "-"
    verdict = tree["verified"]
    reason = tree.get("verification_reason") or ""
    if verdict is True:
        return "verified"
    if verdict is False:
        return "unverified" + (": " + reason if reason else "")
    return "unknown" + (": " + reason if reason else "")


def unproven_lanes(trees: list) -> list:
    """The trees whose lane this run could not prove, in the render's own words."""
    return [tree for tree in trees if tree.get("lane")]


def report_markdown(report: dict, run_url: str) -> str:
    """One table a reader can act on: every tree, its state and the render's own words."""
    trees = report["trees"]
    channel = report.get("channel") or ""
    heading = "## Toolkit pin convergence at `" + report["target"] + "`"
    if channel:
        heading += " (channel `" + channel + "`)"
    lines = [heading, ""]
    if channel:
        # A reader has to be able to tell "nothing drifted" from "the channel did
        # not move", and neither from a run that never said what it held to.
        lines += ["Held to `" + CHANNEL_PREFIX + channel + "` = `" + report["target"] +
                  "`, resolved at the start of this run. A wave opens when the channel"
                  " moves; a tree already at that revision is a no-op.", ""]
        recorded = report.get("unevaluated") or ""
        if recorded:
            # The count is the promotion's, quoted: this pass judges renders, not checks,
            # and a leg nobody ran is unknown rather than passed.
            lines += ["The promotion recorded `" + recorded + "` on its own tag: those "
                      "legs were never evaluated, and no verdict about them exists.", ""]
        else:
            lines += ["The promotion's tag records no unevaluated count, so what it moved "
                      "past is not stated here.", ""]
    lines.append(", ".join("**" + key + "** " + str(value)
                           for key, value in sorted(counts(trees).items())) or "nothing read")
    lines.append("")
    if report.get("reading"):
        lines += ["| account | kind | HTTP | repositories read |", "| --- | --- | --- | --- |"]
        for row in report["reading"]:
            lines.append("| " + str(row["account"]) + " | " + str(row.get("kind")) + " | " +
                         str(row["status"]) + " | " + str(row.get("read")) + " |")
        lines.append("")
    unverified = unproven_lanes(trees)
    if unverified:
        lines += ["**lane unverified: " + str(len(unverified)) + " tree(s)** - the credential"
                  " that rendered this run cannot read Actions event policies, so the"
                  " `pull_request_target` lane of each is unproven. The render is unaffected.",
                  ""]
        for tree in unverified:
            lines.append("* **" + tree["repository"] + "** - " + tree["lane"])
        lines.append("")
    failed = failures_of(trees)
    if failed:
        lines += ["### Trees the render could not move", ""]
        for tree in failed:
            lines.append("* **" + tree["repository"] + "** — " + tree["detail"])
        lines.append("")
    rendered = [tree for tree in trees if tree["state"] in ("rendered", "would-render")]
    if rendered:
        lines += ["### " + ("Pull requests this wave opened" if any(
            tree["state"] == "rendered" for tree in rendered) else "Renders this pass made"),
            "", "| repository | pull request | head | verification | receipts |",
            "| --- | --- | --- | --- | --- |"]
        for tree in rendered:
            receipts = "; ".join(name + ": " + (value or "exit 0")
                                 for name, value in (tree.get("receipts") or {}).items())
            lines.append("| " + tree["repository"] + " | " +
                         ("[#" + str(tree["pr"]) + "](" + tree["url"] + ")"
                          if tree.get("pr") else "not published") + " | `" +
                         (tree.get("revision") or "-")[:12] + "` | " +
                         verdict_of(tree) + " | " +
                         receipts.replace("|", "/") + " |")
        lines.append("")
    unproven = [tree for tree in trees if tree["state"] == "unproven"]
    if unproven:
        lines += ["### Trees whose revision the render could not place on the default branch", "",
                  "The renderer refused to report its own blindness as a refusal, so it"
                  " recorded nothing here and neither that pin nor this tree is blamed:", ""]
        for tree in unproven:
            lines.append("* **" + tree["repository"] + "** — " + tree["detail"])
        lines.append("")
    unresolved = [tree for tree in trees if tree["state"] == "unresolved"]
    if unresolved:
        lines += ["### Pushed, and GitHub's verification of the commit could not be read", ""]
        for tree in unresolved:
            lines.append("* **" + tree["repository"] + "** — " + tree["detail"])
        lines.append("")
    at_target = [tree for tree in trees if tree["state"] == "at-target"]
    if at_target:
        lines += ["### Trees that already hold the target", "",
                  ", ".join("`" + tree["repository"] + "`" for tree in at_target), ""]
    quiet = [tree for tree in trees if tree["state"] in ("no-toolkit-pin", "held", "archived")]
    if quiet:
        lines += ["### Read, and deliberately not rendered", "",
                  "| repository | state | why |", "| --- | --- | --- |"]
        for tree in quiet:
            lines.append("| " + tree["repository"] + " | " + tree["state"] + " | " +
                         tree["detail"] + " |")
        lines.append("")
    unlisted = [tree for tree in trees if tree["state"] == "unlisted"]
    if unlisted:
        lines += ["### Readable, and not returned by this pass's listing", ""]
        for tree in unlisted:
            lines.append("* **" + tree["repository"] + "** — " + tree["detail"])
        lines.append("")
    if not failed and not unproven and not rendered and not unlisted and not unresolved:
        held = (", the revision `" + CHANNEL_PREFIX + report["channel"] + "` names"
                if report.get("channel") else "")
        lines += ["Nothing is drifting: every tree that pins the toolkit states `" +
                  report["target"] + "`" + held + ".", ""]
    if run_url:
        lines += ["Run: " + run_url, ""]
    return "\n".join(lines)


def publish_summary(markdown: str) -> None:
    """Print the report where a reader looks, and onto the job summary when there is one."""
    print(markdown)
    path = os.environ.get(SUMMARY_ENV)
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:  # noqa: PTH123 - the runner names it
            handle.write("\n" + markdown + "\n")
    except OSError:
        return


def sync_issue(github: Api, repository: str, report: dict, run_url: str) -> str:
    """Keep exactly one open issue for the trees that could not be rendered, or none.

    An issue that opens on a failure and never closes is a red claim with a
    timestamp, so the clean run is the one that closes it. Nothing else here
    creates state: the wave's own record is the run summary.
    """
    status, issues = github.paged(REPOSITORIES + repository + ISSUES + "?state=open")
    existing = []
    if status == 200:
        existing = [issue for issue in issues
                    if ISSUE_MARKER in (issue.get("body") or "") and "pull_request" not in issue]
    attention = attention_of(report["trees"])
    if attention:
        title = ISSUE_TITLE + " (" + str(len(attention)) + ")"
        body = (ISSUE_MARKER + "\n\nThe toolkit pin converger renders every consumer at `" +
                report["target"] + "`. These trees did not reach a state the render can stand"
                " behind - a tree it could not move was left exactly as it was, a tree whose"
                " revision it could not place on the default branch is named with the question"
                " it could not answer, a tree it pushed with an unreadable verification is"
                " named with its pull request, and a tree no listing returned was not"
                " examined:\n\n" +
                "\n".join("* `" + tree["repository"] + "` — " + tree["detail"]
                          for tree in attention) +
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
                    {"body": (ISSUE_MARKER + "\n\nClosed by a run that found nothing drifting at `" +
                              report["target"] + "`." +
                              ("\n\n" + run_url if run_url else ""))})
        github.call("PATCH", REPOSITORIES + repository + ISSUES + "/" + str(number),
                    {"state": "closed"})
    if not existing:
        return ""
    return "closed " + ", ".join("#" + str(issue["number"]) for issue in existing)


def channel_name(requested: str) -> str:
    """The channel this pass names, chosen from the set the toolkit publishes.

    A name that is not one of them is refused in its own words rather than passed
    on to a git ref or a command line: `refs/tags/channel/` is a tag namespace, and
    a name is not a channel because it looks like one.
    """
    for name in CHANNEL_NAMES:
        if name == requested:
            return name
    raise Refused("--channel must name a channel this toolkit publishes (" +
                  ", ".join(CHANNEL_NAMES) + "), not " + repr(requested))


def resolve_channel(github: Api, channel: str) -> str:
    """The commit a channel tag names, read at the start of the run.

    The promotion writes an annotated tag, so `refs/tags/channel/<name>` names a
    tag object and never the commit itself: the annotation is peeled here,
    because a record written at a tag object's sha names a revision nothing can
    check out. Three answers, and they are not two. A channel that does not exist
    (HTTP 404) is a promotion nobody made, and a read that fails - any other
    status, and 0 for a refused connection - is this pass not knowing what the
    estate should hold. Neither is "nothing to do", and only the first says the
    channel is absent rather than unread.
    """
    name = CHANNEL_PREFIX + channel_name(channel)
    status, body, _headers = github.call(
        "GET", REPOSITORIES + TOOLKIT + "/git/ref/tags/" + name)
    if status == 404:
        raise Refused(name + " does not exist in " + TOOLKIT + ": nothing has been promoted"
                      " there, so this pass will not render the estate at a revision no"
                      " promotion named")
    if status != 200 or not isinstance(body, dict):
        raise Refused("reading " + name + ANSWERED_HTTP + str(status) +
                      ", so this pass cannot say which revision the channel holds")
    target = (body.get("object") or {}).get("sha") or ""
    kind = (body.get("object") or {}).get("type")
    if kind == "tag":
        status, annotation, _headers = github.call(
            "GET", REPOSITORIES + TOOLKIT + GIT_TAGS + target)
        if status != 200 or not isinstance(annotation, dict):
            raise Refused("reading the annotation of " + name + ANSWERED_HTTP + str(status) +
                          ", so this pass cannot say which commit it names")
        target = (annotation.get("object") or {}).get("sha") or ""
        kind = (annotation.get("object") or {}).get("type")
    if kind != "commit" or not SHA.match(target):
        raise Refused("The annotation of " + name + " does not name a commit (" + str(kind) +
                      "), so no record this pass wrote could be checked out")
    return target


UNELEVALUATED_PREFIX = "unevaluated: "


def recorded_unevaluated(github: Api, channel: str) -> str:
    """What the promotion's own annotation says it moved past without evaluating.

    The wave renders trees and never judges a check, so the only honest number it can
    publish is the one the promotion wrote onto the tag it followed. A tag that carries
    no such line is reported as not recorded, never as zero: an older promotion did not
    state it, which is a different fact from having nothing to state.
    """
    name = CHANNEL_PREFIX + channel_name(channel)
    status, body, _headers = github.call(
        "GET", REPOSITORIES + TOOLKIT + "/git/ref/tags/" + name)
    if status != 200 or not isinstance(body, dict):
        return ""
    if (body.get("object") or {}).get("type") != "tag":
        return ""
    status, annotation, _headers = github.call(
        "GET", REPOSITORIES + TOOLKIT + GIT_TAGS + str((body.get("object") or {}).get("sha")))
    if status != 200 or not isinstance(annotation, dict):
        return ""
    for line in str(annotation.get("message") or "").splitlines():
        if line.strip().startswith(UNELEVALUATED_PREFIX):
            return line.strip()
    return ""


def resolve_target(github: Api, channel: str, requested: str | None = None) -> str:
    """The revision the channel names at run time, refusing a target this tree is not.

    A render records the revision it was taken from, so rendering at a revision
    this checkout is not is the very defect the wave removes: the record would
    name the target while the files came from somewhere else. `--target` survives
    as a cross-check and never as a second source: a run that names a revision the
    channel does not hold is refused, because the wave would otherwise pin the
    estate at a commit no promotion named.
    """
    target = resolve_channel(github, channel)
    if requested:
        if not SHA.match(requested):
            raise Refused("--target must be a full 40-character commit SHA")
        if requested != target:
            raise Refused("--target " + requested + " is not what " + CHANNEL_PREFIX +
                          channel + " names (" + target + ")")
    running = source_revision.current(TOOLKIT_ROOT)
    if running != target:
        raise Refused("This checkout is " + str(running) + " but the target is " + target +
                      ": a render must be the revision it records, so run this pass from " +
                      target)
    return target


def report_path(name: str) -> Path:
    """The one place this pass writes its report: a bare name in the temporary area.

    The name is checked against the shape a file name may have and then joined to a
    directory this process did not take from the caller, so a pass cannot be asked
    to write a report into a checkout or over a path of somebody else's choosing.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json", name):
        raise Refused("A report must be named as a plain file name ending in .json: " + str(name))
    area = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve()
    return area / name


def signing_key(required: bool) -> Path | None:
    """The signing key this pass commits with, validated before any tree is touched.

    It is read from the one place the runner writes it rather than from a command
    line, so no argument can point the signing step at another file.
    """
    if not required:
        return None
    key = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve() / SIGNING_KEY_NAME
    if not key.is_file():
        raise Refused("No signing key at " + str(key) + ": write it there before a publishing"
                      " pass, because a branch without a signed commit cannot be merged")
    completed = run(["ssh-keygen", "-y", "-P", "", "-f", str(key)])
    if completed.returncode != 0:
        raise Refused("The signing key cannot be read: " + (completed.stderr or "").strip())
    fingerprint = run(["ssh-keygen", "-lf", str(key), "-E", "sha256"])
    if fingerprint.returncode != 0:
        raise Refused("The signing key's fingerprint cannot be read: " +
                      (fingerprint.stderr or "").strip())
    return key


def identity_of(github: Api, name: str, email: str) -> tuple[str, str]:
    """Who is committing: named explicitly, or the token's own account.

    An identity is one line of text written into a commit header and into a git
    option, so it is checked before either uses it.
    """
    if name and email:
        if not (IDENTITY.match(name) and IDENTITY.match(email) and "@" in email):
            raise Refused("The commit identity must be a single safe line: " + repr(name) +
                          " " + repr(email))
        return name, email
    status, body, _headers = github.call("GET", "/user")
    login = body.get("login") if status == 200 and isinstance(body, dict) else ""
    if not login:
        raise Refused("Cannot read this token's account (HTTP " + str(status) + "), so a commit"
                      " identity cannot be named")
    return login + " (toolkit pin render)", login + "@users.noreply.github.com"


def join_trees(reports: list[dict]) -> list[dict]:
    """One row per repository, from the reports of jobs that each read one account.

    A wave is one estate described four times, and every job wrote a row for every
    repository it met - so concatenating the four reports named one repository up
    to four times in one failure list (run 50214468825: 377 rows for 94 live
    repositories). A report speaks with authority for the accounts it read, so its
    row wins over a job that only met the name while reading another account; a tie
    keeps the first, because the same fact twice is the defect this removes.
    """
    rows: dict[str, dict] = {}
    authority: dict[str, bool] = {}
    for report in reports:
        accounts = {str(account).lower() for account in report.get("accounts") or []}
        for tree in report.get("trees") or []:
            name = tree["repository"]
            speaks = name.split("/")[0].lower() in accounts
            if name not in rows or (speaks and not authority[name]):
                rows[name] = tree
                authority[name] = speaks
    return list(rows.values())


def summarise(reports: list[dict], github: Api, repository: str, run_url: str,
              expected: tuple[str, ...] = ACCOUNTS, matrix_result: str = "") -> int:
    """Join the per-account reports, print them once, and be the run's only verdict."""
    # A report that never arrived is not a clean account. The matrix publishes
    # pull requests and stays green while the summary is the only thing that
    # reads them, so an absent report has to be a named plumbing failure: a wave
    # that opened a hundred pull requests and delivered no report must never read
    # as a wave that found nothing to do.
    if not reports:
        # Two causes, one symptom, and they are different defects: the matrix
        # concluded without writing, or it wrote and the reports did not reach
        # this job. Saying which is the difference between reading a suite and
        # reading a plumbing fault, and the wave's pull requests are unaffected
        # either way — this job decides a verdict, it never touches the work.
        cause = ("the render matrix concluded " + matrix_result
                 if matrix_result and matrix_result != "success"
                 else "the render matrix finished and no report reached this job")
        print("::error title=No report::no account report was readable for " +
              ", ".join(expected) + ": " + cause + ", so this run can verify nothing"
              " about the wave — the pull requests it opened stand as they are",
              file=sys.stderr)
        return 1
    reported = {account for report in reports for account in report.get("accounts") or []}
    missing = [account for account in expected if account not in reported]
    if missing:
        print("::error title=No report from " + ", ".join(missing) +
              "::the matrix finished without a report for " + ", ".join(missing) +
              ", so this run cannot speak for " + ("it" if len(missing) == 1 else "them") +
              " and reports no verdict about the wave", file=sys.stderr)
        return 1
    # Four jobs resolve the channel one after another, so a promotion between two
    # of them describes two revisions. Joining those reports would say the estate
    # converged on whichever one was read first, so a disagreement is named and
    # the run publishes no verdict.
    held = {(str(report.get("channel") or ""), str(report.get("target") or ""))
            for report in reports}
    if len(held) > 1:
        print("::error title=Channel moved::a channel moved while the matrix was reading it:"
              " this run's accounts resolved " +
              ", ".join((CHANNEL_PREFIX + channel + " at " + (target or "nothing")
                         if channel else (target or "nothing")) for channel, target in sorted(held)) +
              ", so the run describes more than one revision and reports no verdict",
              file=sys.stderr)
        return 1
    channel, target = held.pop()
    trees = join_trees(reports)
    reading = [row for report in reports for row in report.get("reading") or []]
    report = {"channel": channel, "target": target, "trees": trees, "reading": reading,
              "unevaluated": recorded_unevaluated(github, channel) if channel else ""}
    markdown = report_markdown(report, run_url)
    published = sync_issue(github, repository, report, run_url) if repository else ""
    if published:
        markdown += "\nTracking issue: " + published + "\n"
    publish_summary(markdown)
    unverified = unproven_lanes(trees)
    if unverified:
        print("lane unverified: " + str(len(unverified)) + " of " + str(len(trees)) +
              " tree(s) - the credential that rendered this run cannot read Actions event"
              " policies, so their pull_request_target lane is unproven; the render is"
              " unaffected and this is not a refusal")
    attention = attention_of(trees)
    if attention:
        named = [tree["repository"] if tree["state"] == "failed"
                 else tree["repository"] + " (" + tree["state"] + ")" for tree in attention]
        print("::error title=Toolkit pin convergence::" + str(len(attention)) +
              " tree(s) did not converge at " + target + ": " + ", ".join(named))
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """Converge one account or the whole estate, or join what a matrix of jobs reported."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", default=DEFAULT_CHANNEL,
                        help="the channel this pass holds the estate to; its tag names the"
                             " target revision (default: " + DEFAULT_CHANNEL + ")")
    parser.add_argument("--target", default=None,
                        help="a revision this run expects the channel to name; refused when the"
                             " channel names another one")
    parser.add_argument("--resolve-channel", default=None, metavar="NAME",
                        help="print the commit channel NAME names and exit, so a caller can check"
                             " that revision out before rendering from it")
    parser.add_argument("--accounts", default=",".join(ACCOUNTS),
                        help="comma-separated organisations and user accounts to read")
    parser.add_argument("--only", default="",
                        help="comma-separated owner/repository names to consider, for a narrowed pass")
    parser.add_argument("--report-name", default=None, metavar="NAME.json",
                        help="write this pass's report as NAME.json in the runner's temporary"
                             " area, for a summary job to join")
    parser.add_argument("--no-push", action="store_true",
                        help="render in scratch and report what would be published, publishing nothing")
    parser.add_argument("--no-verify-clean", dest="verify_clean", action="store_false",
                        help="do not re-render a tree that already names the target")
    parser.add_argument("--committer-name", default="")
    parser.add_argument("--committer-email", default="")
    parser.add_argument("--repository", default=TOOLKIT,
                        help="the repository the tracking issue lives in")
    parser.add_argument("--summarise", nargs="*", default=None, metavar="REPORT.json",
                        help="join the reports these jobs wrote, by bare name in the temporary"
                             " area, and be the run's verdict")
    parser.add_argument("--expect", default=",".join(ACCOUNTS),
                        help="the accounts whose reports this run must join; one that arrives"
                             " with no report is a named failure, never an empty account")
    parser.add_argument("--matrix-result", default="",
                        help="the render matrix's conclusion, so a run that received no report"
                             " can say whether the job failed or the hand-off did")
    parser.add_argument("--run-url", default="")
    parser.add_argument("--record-only", action="store_true",
                        help="report failures in the JSON instead of failing this job")
    arguments = parser.parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        print("::error title=No token::GH_TOKEN is unset, so no account could be read",
              file=sys.stderr)
        return 2
    github = Api(token)
    try:
        if arguments.summarise is not None:
            # The same rule as the writer: a report is read by its bare name from
            # the runner's temporary area, never by a path an argument chose.
            reports = []
            for name in arguments.summarise:
                path = report_path(name)
                if path.is_file():
                    reports.append(json.loads(path.read_text(encoding="utf-8")))
            expected = tuple(name.strip() for name in arguments.expect.split(",") if name.strip())
            # The program owns the message for a run that received nothing: the
            # workflow hands it whatever it collected, including an empty list.
            return summarise(reports, github, arguments.repository, arguments.run_url, expected,
                             arguments.matrix_result)
        if arguments.resolve_channel:
            # Exactly one value on stdout: this mode exists for a caller that has to
            # know the revision before it can check it out.
            print(resolve_channel(github, arguments.resolve_channel))
            return 0
        channel = channel_name(arguments.channel)
        target = resolve_target(github, channel, arguments.target)
        key = signing_key(required=not arguments.no_push)
        identity = identity_of(github, arguments.committer_name, arguments.committer_email)
        accounts = tuple(name.strip() for name in arguments.accounts.split(",") if name.strip())
        # The scratch clones are this process's own; nothing outside it names them.
        work_root = Path(tempfile.mkdtemp(prefix="converge-"))
        only = {name.strip() for name in arguments.only.split(",") if name.strip()} or None
        report = wave(github, accounts, target, channel, work_root, token, identity,
                      key, arguments.verify_clean, not arguments.no_push, arguments.run_url, only)
        publish_summary(report_markdown(report, arguments.run_url))
        if arguments.report_name:
            report_path(arguments.report_name).write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8")
        attention = attention_of(report["trees"])
        print("Converged at " + target + " on " + CHANNEL_PREFIX + channel + ": " +
              ", ".join(key_name + " " + str(value)
                        for key_name, value in sorted(counts(report["trees"]).items())))
        if attention and not arguments.record_only:
            return 1
        return 0
    except Refused as error:
        print("::error title=Toolkit pin convergence::" + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
