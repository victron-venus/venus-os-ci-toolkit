#!/usr/bin/env python3
"""Resolve the toolkit payload revision and verify it against the consumer's allow-list.

The consumer pins ONE reference: this repository's `entry.yml` at a full commit SHA.
That SHA is the pointer. The payload (the toolkit code the entry point executes) is
resolved at run time from a channel tag and must pass every check below before any
of it runs. Nothing here falls back to the pinned copy when a check fails: a rejected
channel is a failed run with a reason, not a silently frozen one.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess  # nosec B404: fixed argv, no shell, no caller-provided command
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TOOLKIT_REPOSITORY = "victron-venus/venus-os-ci-toolkit"
ENTRY_WORKFLOW = ".github/workflows/entry.yml"
POLICY_PATH = ".release-policy.json"
MANIFEST_DIRECTORY = "channels"
TAG_PREFIX = "channel/"
MAIN_REF = "refs/remotes/origin/main"

CHANNEL_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,31}")
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
ENTRY_CALLER = re.compile(
    r"uses:\s*(?P<repository>[\w.-]+/[\w.-]+)/" + re.escape(ENTRY_WORKFLOW) + r"@(?P<revision>\S+)"
)

POLICY_KEYS = {
    "entry",
    "entry_revision",
    "channel",
    "allowed_channels",
    "allowed_revisions",
    "require_annotated_tag",
    "require_main_ancestry",
    "trusted_taggers",
}

EXIT_OK = 0
EXIT_POLICY = 2
EXIT_TAG = 3
EXIT_ANCESTRY = 4
EXIT_ALLOW_LIST = 5
EXIT_GIT = 6


class Rejection(Exception):
    """A verification failure with the exit code that classifies it."""

    def __init__(self, code: int, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class Policy:
    entry: str
    entry_revision: str
    channel: str
    allowed_channels: tuple[str, ...]
    allowed_revisions: tuple[str, ...]
    require_annotated_tag: bool
    require_main_ancestry: bool
    trusted_taggers: tuple[str, ...]


@dataclass(frozen=True)
class Resolution:
    channel: str
    revision: str
    tag: str
    tagger: str
    annotated: bool
    version: str
    accepted_by: str
    policy: Policy

    def payload(self) -> dict:
        return {
            "channel": self.channel,
            "revision": self.revision,
            "tag": self.tag,
            "tagger": self.tagger,
            "annotated": self.annotated,
            "version": self.version,
            "accepted_by": self.accepted_by,
            "entry_revision": self.policy.entry_revision,
            "allowed_revisions": list(self.policy.allowed_revisions),
        }


def checkout(value: str, name: str) -> Path:
    """Normalize a checkout path once, so nothing downstream joins a raw argument."""
    path = Path(value).resolve()
    if not path.is_dir():
        raise Rejection(EXIT_POLICY, f"{name} is not a directory: {path}")
    return path


def strings(value: object, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise Rejection(EXIT_POLICY, f"toolkit.{name} must be a list of strings")
    return tuple(value)


def boolean(value: object, name: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise Rejection(EXIT_POLICY, f"toolkit.{name} must be true or false")
    return value


def read_document(consumer: Path) -> dict:
    path = consumer / POLICY_PATH
    try:
        return json.loads(path.read_text())  # NOSONAR: constant name joined to a resolved checkout
    except FileNotFoundError:
        raise Rejection(EXIT_POLICY, f"{POLICY_PATH} is missing; the entry point fails closed") from None
    except (OSError, ValueError) as error:
        raise Rejection(EXIT_POLICY, f"{POLICY_PATH} is unreadable: {error}") from None


def policy_from_block(block: object, toolkit_repository: str) -> Policy:
    if not isinstance(block, dict):
        raise Rejection(EXIT_POLICY, f"{POLICY_PATH} declares no toolkit block; the entry point fails closed")
    unknown = sorted(set(block) - POLICY_KEYS)
    if unknown:
        raise Rejection(EXIT_POLICY, f"toolkit block has unknown keys: {', '.join(unknown)}")
    entry = block.get("entry")
    if not isinstance(entry, str) or not entry.startswith(f"{toolkit_repository}/"):
        raise Rejection(EXIT_POLICY, f"toolkit.entry must point into {toolkit_repository}")
    entry_revision = block.get("entry_revision")
    if not isinstance(entry_revision, str) or SHA_PATTERN.fullmatch(entry_revision) is None:
        raise Rejection(EXIT_POLICY, "toolkit.entry_revision must be a full lowercase commit SHA")
    channel = block.get("channel")
    if not isinstance(channel, str) or CHANNEL_PATTERN.fullmatch(channel) is None:
        raise Rejection(EXIT_POLICY, "toolkit.channel must be a plain channel name")
    allowed_channels = strings(block.get("allowed_channels"), "allowed_channels")
    if not allowed_channels:
        raise Rejection(EXIT_POLICY, "toolkit.allowed_channels must name at least one channel")
    allowed_revisions = strings(block.get("allowed_revisions", []), "allowed_revisions")
    for revision in allowed_revisions:
        if SHA_PATTERN.fullmatch(revision) is None:
            raise Rejection(EXIT_POLICY, f"toolkit.allowed_revisions entry is not a full commit SHA: {revision}")
    require_main_ancestry = boolean(block.get("require_main_ancestry"), "require_main_ancestry", True)
    if not allowed_revisions and not require_main_ancestry:
        raise Rejection(
            EXIT_POLICY,
            "toolkit.require_main_ancestry=false is only valid together with allowed_revisions",
        )
    return Policy(
        entry=entry,
        entry_revision=entry_revision,
        channel=channel,
        allowed_channels=allowed_channels,
        allowed_revisions=allowed_revisions,
        require_annotated_tag=boolean(block.get("require_annotated_tag"), "require_annotated_tag", True),
        require_main_ancestry=require_main_ancestry,
        trusted_taggers=strings(block.get("trusted_taggers", []), "trusted_taggers"),
    )


def load_policy(consumer: Path, toolkit_repository: str) -> Policy:
    return policy_from_block(read_document(consumer).get("toolkit"), toolkit_repository)


def git(toolkit: Path, *arguments: str) -> str:
    command = ["git", "-C", str(toolkit), *arguments]
    try:
        completed = subprocess.run(  # nosec B603,B607 -- fixed argv, no shell, no caller command
            command, text=True, capture_output=True, check=False
        )  # NOSONAR: fixed argv list, shell disabled, arguments are internal literals
    except OSError as error:
        raise Rejection(EXIT_GIT, f"cannot run git: {error}") from None
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "git failed").strip().splitlines()[-1]
        raise Rejection(EXIT_GIT, f"{' '.join(arguments)}: {detail}")
    return completed.stdout.strip()


def optional_git(toolkit: Path, *arguments: str) -> str:
    command = ["git", "-C", str(toolkit), *arguments]
    completed = subprocess.run(  # nosec B603,B607 -- fixed argv, no shell, no caller command
        command, text=True, capture_output=True, check=False
    )  # NOSONAR: fixed argv list, shell disabled, arguments are internal literals
    return completed.stdout.strip() if completed.returncode == 0 else ""


def channel_revision(toolkit: Path, policy: Policy) -> tuple[str, str, bool]:
    """Return the payload revision, its tagger and whether the tag is annotated."""
    tag = f"refs/tags/{TAG_PREFIX}{policy.channel}"
    object_type = optional_git(toolkit, "cat-file", "-t", tag)
    if not object_type:
        raise Rejection(EXIT_TAG, f"channel tag {TAG_PREFIX}{policy.channel} does not exist in the toolkit checkout")
    annotated = object_type == "tag"
    if policy.require_annotated_tag and not annotated:
        raise Rejection(
            EXIT_TAG, f"channel tag {TAG_PREFIX}{policy.channel} is a lightweight tag; an annotated tag is required"
        )
    revision = git(toolkit, "rev-parse", "--verify", "--end-of-options", f"{tag}^{{commit}}")
    if SHA_PATTERN.fullmatch(revision) is None:
        raise Rejection(EXIT_TAG, f"channel tag {TAG_PREFIX}{policy.channel} does not resolve to a commit")
    head = git(toolkit, "rev-parse", "HEAD")
    if head != revision:
        raise Rejection(
            EXIT_TAG,
            f"checkout is at {head} but channel {policy.channel} resolves to {revision}; "
            "the payload was not checked out from the channel",
        )
    tagger = optional_git(toolkit, "for-each-ref", "--format=%(taggername)", tag)
    if policy.trusted_taggers and tagger not in policy.trusted_taggers:
        raise Rejection(
            EXIT_TAG,
            f"channel {policy.channel} was tagged by {tagger or 'an unknown identity'}, "
            "which is outside trusted_taggers",
        )
    return revision, tagger, annotated


def require_on_main(toolkit: Path, policy: Policy, revision: str) -> None:
    if not policy.require_main_ancestry:
        return
    command = ["git", "-C", str(toolkit), "merge-base", "--is-ancestor", revision, MAIN_REF]
    completed = subprocess.run(  # nosec B603,B607 -- fixed argv, no shell, no caller command
        command, text=True, capture_output=True, check=False
    )  # NOSONAR: fixed argv list, shell disabled, revision is a verified 40-character SHA
    if completed.returncode == 1:
        raise Rejection(
            EXIT_ANCESTRY,
            f"channel {policy.channel} resolves to {revision}, which is not on the toolkit main branch",
        )
    if completed.returncode != 0:
        detail = (completed.stderr or "git failed").strip().splitlines()[-1]
        raise Rejection(EXIT_GIT, f"main ancestry check failed to run: {detail}")


def require_allowed(policy: Policy, revision: str) -> str:
    if policy.channel not in policy.allowed_channels:
        raise Rejection(
            EXIT_ALLOW_LIST,
            f"channel {policy.channel} is not in toolkit.allowed_channels "
            f"({', '.join(policy.allowed_channels)})",
        )
    if policy.allowed_revisions and revision not in policy.allowed_revisions:
        raise Rejection(
            EXIT_ALLOW_LIST,
            f"channel {policy.channel} resolves to {revision}, which is not in toolkit.allowed_revisions",
        )
    return "revision" if policy.allowed_revisions else "channel"


def require_manifest(toolkit: Path, policy: Policy, revision: str, version: str) -> None:
    manifest = optional_git(toolkit, "show", f"{revision}:{MANIFEST_DIRECTORY}/{policy.channel}.json")
    if not manifest:
        return
    try:
        record = json.loads(manifest)
    except ValueError:
        raise Rejection(EXIT_TAG, f"channels/{policy.channel}.json at {revision} is not valid JSON") from None
    if record.get("channel") != policy.channel:
        raise Rejection(EXIT_TAG, f"channels/{policy.channel}.json names channel {record.get('channel')!r}")
    if version and record.get("version") != version:
        raise Rejection(
            EXIT_TAG,
            f"channels/{policy.channel}.json names version {record.get('version')!r} "
            f"but the tagged tree carries {version!r}",
        )


def verify(toolkit: Path, policy: Policy) -> Resolution:
    revision, tagger, annotated = channel_revision(toolkit, policy)
    require_on_main(toolkit, policy, revision)
    accepted_by = require_allowed(policy, revision)
    version = optional_git(toolkit, "show", f"{revision}:SOURCE_VERSION")
    require_manifest(toolkit, policy, revision, version)
    return Resolution(
        channel=policy.channel,
        revision=revision,
        tag=f"{TAG_PREFIX}{policy.channel}",
        tagger=tagger,
        annotated=annotated,
        version=version,
        accepted_by=accepted_by,
        policy=policy,
    )


def check_callers(consumer: Path, policy: Policy, toolkit_repository: str) -> list[str]:
    directory = consumer / ".github" / "workflows"
    callers = []
    for path in sorted(directory.glob("*.y*ml")):
        for match in ENTRY_CALLER.finditer(path.read_text()):
            if match.group("repository") != toolkit_repository:
                continue
            revision = match.group("revision")
            if revision != policy.entry_revision:
                raise Rejection(
                    EXIT_POLICY,
                    f"{path.name} calls the entry point at {revision} but toolkit.entry_revision is "
                    f"{policy.entry_revision}",
                )
            callers.append(path.name)
    if not callers:
        raise Rejection(EXIT_POLICY, f"no workflow calls {toolkit_repository}/{ENTRY_WORKFLOW}")
    return sorted(set(callers))


def summary(resolution: Resolution, callers: list[str]) -> str:
    accepted = "revision list" if resolution.accepted_by == "revision" else "channel allow-list"
    lines = [
        "### Toolkit entry point",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Pointer (pinned entry) | `{resolution.policy.entry_revision}` |",
        f"| Channel | `{resolution.channel}` |",
        f"| Payload revision | `{resolution.revision}` |",
        f"| Toolkit version | `{resolution.version or 'unknown'}` |",
        f"| Tag | `{resolution.tag}` ({'annotated' if resolution.annotated else 'lightweight'}), "
        f"tagged by {resolution.tagger or 'unknown'} |",
        f"| Accepted by | {accepted} |",
    ]
    if callers:
        lines.append(f"| Callers | {', '.join(f'`{name}`' for name in callers)} |")
    return "\n".join(lines) + "\n"


def write_output(path: Path, resolution: Resolution) -> None:
    values = {
        "revision": resolution.revision,
        "channel": resolution.channel,
        "version": resolution.version,
    }
    with path.open("a", encoding="utf-8") as output:  # NOSONAR: the workflow passes $GITHUB_OUTPUT
        for key, value in values.items():
            output.write(f"{key}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consumer", default=".", help="consumer checkout to read the policy from")
    parser.add_argument("--toolkit", required=True, help="toolkit checkout the payload runs from")
    parser.add_argument("--channel", default=None, help="the channel this call resolves; must match the policy")
    parser.add_argument("--toolkit-repository", default=DEFAULT_TOOLKIT_REPOSITORY)
    parser.add_argument("--github-output", default=None)
    parser.add_argument("--summary", default=None)
    parser.add_argument("--json", action="store_true", help="print the resolution as JSON")
    arguments = parser.parse_args(argv)
    try:
        consumer = checkout(arguments.consumer, "consumer")
        toolkit = checkout(arguments.toolkit, "toolkit")
        policy = load_policy(consumer, arguments.toolkit_repository)
        if arguments.channel is not None and arguments.channel != policy.channel:
            raise Rejection(
                EXIT_POLICY,
                f"this call resolves channel {arguments.channel} but toolkit.channel is {policy.channel}",
            )
        callers = check_callers(consumer, policy, arguments.toolkit_repository)
        resolution = verify(toolkit, policy)
    except Rejection as rejection:
        print(f"entry: rejected: {rejection.reason}", file=sys.stderr)
        print(f"entry: exit {rejection.code}", file=sys.stderr)
        return rejection.code
    if arguments.github_output:
        write_output(Path(arguments.github_output), resolution)
    if arguments.summary:
        with Path(arguments.summary).open("a", encoding="utf-8") as output:
            output.write(summary(resolution, callers))
    if arguments.json:
        print(json.dumps(resolution.payload(), indent=2))
    else:
        print(f"entry: accepted {resolution.channel} -> {resolution.revision} (toolkit {resolution.version})")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
