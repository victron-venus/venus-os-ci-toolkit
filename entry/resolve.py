#!/usr/bin/env python3
"""Resolve the toolkit payload revision and verify it against the consumer's allow-list.

The consumer pins ONE reference: this repository's `entry.yml` at a full commit SHA.
That SHA is the pointer. The payload (the toolkit code the entry point executes) is
resolved at run time from a channel tag and must pass every check below before any
of it runs. Nothing here falls back to the pinned copy when a check fails: a rejected
channel is a failed run with a reason, not a silently frozen one.

The tagger check reads a field the pusher chooses, so it is advisory. The control that
makes it real is the `refs/tags/channel/*` ruleset, or a signature; see
docs/STABLE_ENTRY_POINT.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess  # nosec B404: fixed argv, no shell, no caller-provided command
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

DEFAULT_TOOLKIT_REPOSITORY = "victron-venus/venus-os-ci-toolkit"
ENTRY_WORKFLOW = ".github/workflows/entry.yml"
ACTION_PATH = "actions/toolkit-entry"
POLICY_PATH = ".release-policy.json"
MANIFEST_DIRECTORY = "channels"
TAG_PREFIX = "channel/"
MAIN_REF = "refs/remotes/origin/main"

CHANNEL_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,31}")
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")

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
    policy_source: str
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
            "policy_source": self.policy_source,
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


def read_document(path: Path) -> dict:
    try:
        document = json.loads(path.read_text())  # NOSONAR: the workflow names this path
    except FileNotFoundError:
        raise Rejection(EXIT_POLICY, f"{path} is missing; the entry point fails closed") from None
    except (OSError, ValueError) as error:
        raise Rejection(EXIT_POLICY, f"{path} is unreadable: {error}") from None
    if not isinstance(document, dict):
        raise Rejection(EXIT_POLICY, f"{path} must be a JSON object")
    return document


def policy_path(consumer: Path, policy: str | None, fallback: str) -> tuple[Path, str]:
    """Choose the policy file: the trusted checkout first, the event tree only on bootstrap."""
    if policy:
        candidate = Path(policy).resolve()
        if candidate.is_file():
            return candidate, "trusted checkout"
        if fallback != "head":
            raise Rejection(
                EXIT_POLICY,
                f"{candidate} is missing from the trusted checkout; the entry point fails closed",
            )
    local = consumer / POLICY_PATH
    if local.is_file():
        return local, "consumer tree (bootstrap: no trusted policy)" if policy else "consumer tree"
    raise Rejection(EXIT_POLICY, f"no {POLICY_PATH} to read; the entry point fails closed")


def policy_from_block(block: object, toolkit_repository: str) -> Policy:
    if not isinstance(block, dict):
        raise Rejection(EXIT_POLICY, f"{POLICY_PATH} declares no toolkit block; the entry point fails closed")
    unknown = sorted(set(block) - POLICY_KEYS)
    if unknown:
        raise Rejection(EXIT_POLICY, f"toolkit block has unknown keys: {', '.join(unknown)}")
    expected_entry = f"{toolkit_repository}/{ENTRY_WORKFLOW}"
    entry = block.get("entry")
    if entry != expected_entry:
        raise Rejection(EXIT_POLICY, f"toolkit.entry must be exactly {expected_entry}")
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
    trusted_taggers = strings(block.get("trusted_taggers", []), "trusted_taggers")
    if not trusted_taggers:
        raise Rejection(
            EXIT_POLICY,
            "toolkit.trusted_taggers must name at least one identity; an empty list would accept any tagger",
        )
    return Policy(
        entry=entry,
        entry_revision=entry_revision,
        channel=channel,
        allowed_channels=allowed_channels,
        allowed_revisions=allowed_revisions,
        require_annotated_tag=boolean(block.get("require_annotated_tag"), "require_annotated_tag", True),
        require_main_ancestry=require_main_ancestry,
        trusted_taggers=trusted_taggers,
    )


def load_policy(consumer: Path, policy: str | None, fallback: str, toolkit_repository: str) -> tuple[Policy, str]:
    path, source = policy_path(consumer, policy, fallback)
    return policy_from_block(read_document(path).get("toolkit"), toolkit_repository), source


def git(toolkit: Path, *arguments: str) -> str:
    command = ["git", "-C", str(toolkit), *arguments]
    try:
        completed = subprocess.run(  # nosec B603,B607 -- fixed argv, no shell  # NOSONAR
            command, text=True, capture_output=True, check=False
        )
    except OSError as error:
        raise Rejection(EXIT_GIT, f"cannot run git: {error}") from None
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "git failed").strip().splitlines()[-1]
        raise Rejection(EXIT_GIT, f"{' '.join(arguments)}: {detail}")
    return completed.stdout.strip()


def optional_git(toolkit: Path, *arguments: str) -> str:
    command = ["git", "-C", str(toolkit), *arguments]
    completed = subprocess.run(  # nosec B603,B607 -- fixed argv, no shell  # NOSONAR
        command, text=True, capture_output=True, check=False
    )
    return completed.stdout.strip() if completed.returncode == 0 else ""


def require_repository(toolkit: Path, toolkit_repository: str) -> None:
    """Refuse a checkout that is not the repository the policy names."""
    remote = optional_git(toolkit, "config", "--get", "remote.origin.url")
    if toolkit_repository not in remote:
        raise Rejection(
            EXIT_POLICY,
            f"toolkit checkout origin is {remote or 'unset'}, which is not {toolkit_repository}",
        )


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
    if tagger not in policy.trusted_taggers:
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
    completed = subprocess.run(  # nosec B603,B607 -- fixed argv, no shell  # NOSONAR
        command, text=True, capture_output=True, check=False
    )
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


def require_manifest(toolkit: Path, policy: Policy, revision: str) -> str:
    """Require the manifest and the version it declares; absence is not agreement."""
    version = optional_git(toolkit, "show", f"{revision}:SOURCE_VERSION")
    if not version:
        raise Rejection(EXIT_TAG, f"{revision} carries no SOURCE_VERSION")
    manifest = optional_git(toolkit, "show", f"{revision}:{MANIFEST_DIRECTORY}/{policy.channel}.json")
    if not manifest:
        raise Rejection(
            EXIT_TAG,
            f"{revision} carries no {MANIFEST_DIRECTORY}/{policy.channel}.json; "
            "the channel does not declare a release",
        )
    try:
        record = json.loads(manifest)
    except ValueError:
        raise Rejection(EXIT_TAG, f"{MANIFEST_DIRECTORY}/{policy.channel}.json at {revision} is not valid JSON") from None
    if not isinstance(record, dict):
        raise Rejection(EXIT_TAG, f"{MANIFEST_DIRECTORY}/{policy.channel}.json at {revision} is not an object")
    if record.get("channel") != policy.channel:
        raise Rejection(EXIT_TAG, f"{MANIFEST_DIRECTORY}/{policy.channel}.json names channel {record.get('channel')!r}")
    if record.get("version") != version:
        raise Rejection(
            EXIT_TAG,
            f"{MANIFEST_DIRECTORY}/{policy.channel}.json names version {record.get('version')!r} "
            f"but the tagged tree carries {version!r}",
        )
    return version


def verify(toolkit: Path, policy: Policy, policy_source: str, toolkit_repository: str) -> Resolution:
    require_repository(toolkit, toolkit_repository)
    revision, tagger, annotated = channel_revision(toolkit, policy)
    require_on_main(toolkit, policy, revision)
    accepted_by = require_allowed(policy, revision)
    version = require_manifest(toolkit, policy, revision)
    return Resolution(
        channel=policy.channel,
        revision=revision,
        tag=f"{TAG_PREFIX}{policy.channel}",
        tagger=tagger,
        annotated=annotated,
        version=version,
        accepted_by=accepted_by,
        policy_source=policy_source,
        policy=policy,
    )


def uses_references(path: Path) -> list[str]:
    """Every `uses:` scalar in one workflow, including quoted and step-level ones."""
    try:
        document = yaml.compose(path.read_text())
    except yaml.YAMLError as error:
        raise Rejection(EXIT_POLICY, f"{path.name} is not valid YAML: {error}") from None
    references = []
    pending = [document]
    while pending:
        node = pending.pop()
        if isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                if key.value == "uses" and isinstance(value, yaml.ScalarNode):
                    references.append(value.value)
                pending.append(value)
        elif isinstance(node, yaml.SequenceNode):
            pending.extend(node.value)
    return references


def check_callers(consumer: Path, policy: Policy, toolkit_repository: str) -> list[str]:
    """Require every caller to name entry_revision, and at least one caller to exist."""
    directory = consumer / ".github" / "workflows"
    entry_prefix = f"{toolkit_repository}/{ENTRY_WORKFLOW}@"
    action_prefix = f"{toolkit_repository}/{ACTION_PATH}@"
    callers = []
    for path in sorted(directory.glob("*.y*ml")):
        for reference in uses_references(path):
            for prefix, label in ((entry_prefix, "the entry point"), (action_prefix, "the toolkit action")):
                if not reference.startswith(prefix):
                    continue
                revision = reference[len(prefix):]
                if revision != policy.entry_revision:
                    raise Rejection(
                        EXIT_POLICY,
                        f"{path.name} calls {label} at {revision} but toolkit.entry_revision is "
                        f"{policy.entry_revision}",
                    )
                callers.append(path.name)
    if not callers:
        raise Rejection(EXIT_POLICY, f"no workflow calls {toolkit_repository}/{ENTRY_WORKFLOW} or its action")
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
        f"| Toolkit version | `{resolution.version}` |",
        f"| Tag | `{resolution.tag}` ({'annotated' if resolution.annotated else 'lightweight'}), "
        f"tagged by {resolution.tagger} |",
        f"| Accepted by | {accepted} |",
        f"| Policy source | {resolution.policy_source} |",
    ]
    if callers:
        lines.append(f"| Callers | {', '.join(f'`{name}`' for name in callers)} |")
    return "\n".join(lines) + "\n"


def append(environment: str, text: str) -> None:
    """Append to a file the runner named in the environment, when it named one."""
    destination = os.environ.get(environment)
    if not destination:
        return
    with Path(destination).open("a", encoding="utf-8") as output:  # runner-provided path  # NOSONAR
        output.write(text)


def publish(resolution: Resolution, callers: list[str]) -> None:
    append(
        "GITHUB_OUTPUT",
        f"revision={resolution.revision}\nchannel={resolution.channel}\nversion={resolution.version}\n"
        f"tag={resolution.tag}\npolicy_source={resolution.policy_source}\n",
    )
    append("GITHUB_STEP_SUMMARY", summary(resolution, callers))  # NOSONAR


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consumer", default=".", help="consumer checkout whose callers are checked")
    parser.add_argument("--toolkit", required=True, help="toolkit checkout the payload runs from")
    parser.add_argument("--policy", default=None, help="policy file from the trusted checkout")
    parser.add_argument(
        "--policy-fallback",
        choices=("head", "none"),
        default="none",
        help="head reads the consumer tree's policy when the trusted checkout has none (bootstrap only)",
    )
    parser.add_argument("--channel", default=None, help="the channel this call resolves; must match the policy")
    parser.add_argument("--toolkit-repository", default=DEFAULT_TOOLKIT_REPOSITORY)
    parser.add_argument("--json", action="store_true", help="print the resolution as JSON")
    arguments = parser.parse_args(argv)
    try:
        consumer = checkout(arguments.consumer, "consumer")
        toolkit = checkout(arguments.toolkit, "toolkit")
        policy, policy_source = load_policy(
            consumer, arguments.policy, arguments.policy_fallback, arguments.toolkit_repository
        )
        if arguments.channel is not None and arguments.channel != policy.channel:
            raise Rejection(
                EXIT_POLICY,
                f"this call resolves channel {arguments.channel} but toolkit.channel is {policy.channel}",
            )
        callers = check_callers(consumer, policy, arguments.toolkit_repository)
        resolution = verify(toolkit, policy, policy_source, arguments.toolkit_repository)
    except Rejection as rejection:
        print(f"entry: rejected: {rejection.reason}", file=sys.stderr)
        print(f"entry: exit {rejection.code}", file=sys.stderr)
        return rejection.code
    publish(resolution, callers)
    if arguments.json:
        print(json.dumps(resolution.payload(), indent=2))
    else:
        print(f"entry: accepted {resolution.channel} -> {resolution.revision} (toolkit {resolution.version})")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
