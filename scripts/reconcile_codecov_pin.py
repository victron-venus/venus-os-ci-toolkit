#!/usr/bin/env python3
"""Align the pinned Codecov uploader workflow and its integrity fixture with the action manifest."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render_coverage_upload  # pylint: disable=wrong-import-position

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "codecov/codecov-action"
FIXTURE_PREFIX = "tests/fixtures/codecov-"
SOURCE_BASE = "https://raw.githubusercontent.com/" + PACKAGE + "/"
VERSION_PATTERN = re.compile(r"^v[0-9][0-9A-Za-z.+_-]*$")
DIGEST_PATTERN = re.compile(r"^[0-9a-f]{40}$")
BRANCH_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
MAX_BYTES = 16 * 1024 * 1024
SIGNING_KEY_NAME = "reconcile-signing-key"
README_TEMPLATE = """# Pinned Codecov integrity regression fixture

`codecov.sh` is the unmodified wrapper from
[codecov-action @DIGEST@](https://github.com/codecov/codecov-action/blob/@DIGEST@/dist/codecov.sh),
the action pinned by the Python workflow. Its SHA256 is
`@HASH@`.
The upstream MIT license is included.

Tests run this exact wrapper with fake curl, GPG, checksum and sleep commands.
No network access or real downloaded executable is used. The fake uploader
leaves an execution marker, allowing the tests to prove that verification errors
prevent execution while a verified upload failure remains visible as failure.
Update the fixture, hash and action reference together when changing the pin.
"""


class Refused(Exception):
    """A condition that makes reconciliation unsafe or incomplete."""


def load_pin(root: Path) -> tuple[str, str]:
    """Read the single Codecov action pin from the repository manifest."""
    manifest = root / ".github/action-pins.json"
    try:
        pins = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Refused("Cannot read " + str(manifest) + ": " + str(error)) from error
    matches = [pin for pin in pins if pin.get("packageName") == PACKAGE]
    if len(matches) != 1:
        raise Refused(
            ".github/action-pins.json must name exactly one " + PACKAGE + " pin"
        )
    version = matches[0].get("version")
    digest = matches[0].get("digest")
    if not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version):
        raise Refused("Unsafe Codecov action version: " + repr(version))
    if not isinstance(digest, str) or not DIGEST_PATTERN.fullmatch(digest):
        raise Refused("Codecov action digest must be a full commit SHA: " + repr(digest))
    return version, digest


def download(url: str) -> bytes:
    """Fetch one bounded upstream fixture file."""
    request = urllib.request.Request(url, headers={"User-Agent": "venus-os-ci-toolkit"})
    with urllib.request.urlopen(request, timeout=30) as response:  # nosec B310 - fixed HTTPS upstream
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise Refused("Upstream fixture exceeds the size limit: " + url)
    return data


def replace_required(text: str, pattern: str, replacement: str, filename: str) -> str:
    """Replace a required pattern and fail closed when the file shape changed."""
    updated, count = re.subn(pattern, replacement, text)
    if count == 0:
        raise Refused(filename + " no longer contains " + pattern)
    return updated


def reconcile(root: Path, fetch=download, write: bool = True) -> list[str]:
    """Write every Codecov pin derivative from the manifest and return changed paths."""
    version, digest = load_pin(root)
    fixture_name = "codecov-" + version
    fixture_relative = "tests/fixtures/" + fixture_name
    wrapper_url = SOURCE_BASE + digest + "/dist/codecov.sh"
    license_url = SOURCE_BASE + digest + "/LICENSE"
    wrapper = fetch(wrapper_url)
    license_text = fetch(license_url)
    if not wrapper:
        raise Refused("Upstream codecov.sh is empty: " + wrapper_url)
    wrapper_hash = hashlib.sha256(wrapper).hexdigest()
    readme = (
        README_TEMPLATE.replace("@DIGEST@", digest).replace("@HASH@", wrapper_hash)
    )

    updates: dict[str, bytes] = {
        fixture_relative + "/codecov.sh": wrapper,
        fixture_relative + "/LICENSE": license_text,
        fixture_relative + "/README.md": readme.encode("utf-8"),
    }

    source = (root / "scripts/coverage_reports.py").read_text(encoding="utf-8")
    rendered = render_coverage_upload.render(source, root=root)
    updates[".github/workflows/coverage-upload.yml"] = rendered.encode("utf-8")

    inventory_path = root / "source-files.json"
    try:
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Refused("Cannot read source-files.json: " + str(error)) from error
    kept = [
        name
        for name in inventory
        if not (isinstance(name, str) and name.startswith(FIXTURE_PREFIX))
    ]
    declared = kept + [
        fixture_relative + "/LICENSE",
        fixture_relative + "/README.md",
        fixture_relative + "/codecov.sh",
    ]
    updates["source-files.json"] = (
        json.dumps(sorted(set(declared)), indent=2) + "\n"
    ).encode("utf-8")

    integrity_path = "tests/test_coverage_integrity.py"
    integrity = (root / integrity_path).read_text(encoding="utf-8")
    integrity = replace_required(
        integrity,
        r'FIXTURE = ROOT / "tests/fixtures/codecov-[^"/]+/codecov\.sh"',
        'FIXTURE = ROOT / "' + fixture_relative + '/codecov.sh"',
        integrity_path,
    )
    integrity = replace_required(
        integrity,
        r'ACTION = "codecov/codecov-action@[0-9a-f]{40}"',
        'ACTION = "' + PACKAGE + "@" + digest + '"',
        integrity_path,
    )
    integrity = replace_required(
        integrity,
        r'WRAPPER_SHA256 = "[0-9a-f]{64}"',
        'WRAPPER_SHA256 = "' + wrapper_hash + '"',
        integrity_path,
    )
    updates[integrity_path] = integrity.encode("utf-8")

    sonar_path = ".sonarcloud.properties"
    sonar_file = root / sonar_path
    if sonar_file.is_file():
        sonar = sonar_file.read_text(encoding="utf-8")
        sonar = replace_required(
            sonar,
            r"tests/fixtures/codecov-[^/\s]+/codecov\.sh",
            fixture_relative + "/codecov.sh",
            sonar_path,
        )
        sonar = replace_required(
            sonar,
            r"codecov/codecov-action@[0-9a-f]{40}",
            PACKAGE + "@" + digest,
            sonar_path,
        )
        sonar = replace_required(
            sonar,
            r"\(v[0-9][0-9A-Za-z.+_-]*\), the action our workflows pin",
            "(" + version + "), the action our workflows pin",
            sonar_path,
        )
        sonar = replace_required(
            sonar,
            r"SHA256 \([0-9a-f]{64}\)",
            "SHA256 (" + wrapper_hash + ")",
            sonar_path,
        )
        updates[sonar_path] = sonar.encode("utf-8")

    changed: list[str] = []
    for relative, content in sorted(updates.items()):
        path = root / relative
        if path.is_file() and path.read_bytes() == content:
            continue
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        changed.append(relative)

    fixture_root = root / "tests/fixtures"
    for candidate in sorted(fixture_root.glob("codecov-*")):
        if candidate.name == fixture_name or not candidate.is_dir():
            continue
        if not re.fullmatch(r"codecov-v[0-9][0-9A-Za-z.+_-]*", candidate.name):
            continue
        if write:
            shutil.rmtree(candidate)
        changed.append(candidate.relative_to(root).as_posix() + "/")
    return changed


def run_git(arguments: list[str], *, token: str = "") -> subprocess.CompletedProcess[str]:
    """Run one git command without repository hooks and with optional token auth."""
    command = ["git", "-c", "core.hooksPath=/dev/null"]
    if token:
        encoded = base64.b64encode(
            ("x-access-token:" + token).encode("utf-8")
        ).decode("ascii")
        command += [
            "-c",
            "http.https://github.com/.extraheader=AUTHORIZATION: basic " + encoded,
        ]
    return subprocess.run(  # nosec B603 - fixed argument vector, never shell text
        [*command, *arguments],
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )


def refused(completed: subprocess.CompletedProcess[str], action: str) -> Refused:
    return Refused(action + " failed: " + ((completed.stderr or completed.stdout).strip() or "no output"))


def signing_key() -> Path:
    """Read and verify the SSH key the bot branch signs with."""
    area = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve()
    key = area / SIGNING_KEY_NAME
    if not key.is_file():
        raise Refused("No signing key at " + str(key))
    completed = subprocess.run(  # nosec B603, B607 - fixed command and path
        ["ssh-keygen", "-y", "-P", "", "-f", str(key)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if completed.returncode != 0:
        raise Refused("The signing key cannot be read: " + (completed.stderr or "").strip())
    return key


def commit_and_push(
    root: Path,
    branch: str,
    identity: tuple[str, str],
    key: Path,
    token: str,
) -> None:
    """Commit the reconciled tree and fast-forward the PR branch."""
    if not BRANCH_PATTERN.fullmatch(branch) or ".." in branch:
        raise Refused("Unsafe branch name: " + repr(branch))
    for value in identity:
        if not value or "\n" in value or "\r" in value:
            raise Refused("Committer name and email must be single safe lines")
    added = run_git(["-C", str(root), "add", "--all"])
    if added.returncode != 0:
        raise refused(added, "git add")
    message = (
        "chore(deps): reconcile the Codecov pin with the action manifest\n\n"
        "Regenerated coverage-upload.yml and the vendored codecov wrapper fixture\n"
        "from .github/action-pins.json so workflow, fixture hash and tests agree.\n"
    )
    committed = run_git(
        [
            "-C",
            str(root),
            "-c",
            "user.name=" + identity[0],
            "-c",
            "user.email=" + identity[1],
            "-c",
            "gpg.format=ssh",
            "-c",
            "commit.gpgsign=true",
            "-c",
            "user.signingkey=" + str(key),
            "commit",
            "--quiet",
            "--message",
            message,
        ]
    )
    if committed.returncode != 0:
        raise refused(committed, "git commit")
    signature = run_git(["-C", str(root), "log", "--format=%G?", "-1"])
    if signature.stdout.strip() != "G":
        raise Refused("The reconciliation commit is not signed")
    pushed = run_git(
        ["-C", str(root), "push", "--quiet", "origin", "HEAD:refs/heads/" + branch],
        token=token,
    )
    if pushed.returncode != 0:
        raise refused(pushed, "git push")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT), help="repository checkout to reconcile")
    parser.add_argument(
        "--check", action="store_true", help="report drift without writing anything"
    )
    parser.add_argument("--push", action="store_true", help="commit and push changed files")
    parser.add_argument("--branch", default="renovate/ci-workflows")
    parser.add_argument("--committer-name", default="")
    parser.add_argument("--committer-email", default="")
    arguments = parser.parse_args(argv)
    root = Path(arguments.root).resolve()
    try:
        if arguments.check:
            changed = reconcile(root, write=False)
            if changed:
                print(
                    "Codecov pin drift: "
                    + ", ".join(sorted(changed))
                    + ". Run scripts/reconcile_codecov_pin.py.",
                    file=sys.stderr,
                )
                return 1
            print("Codecov pin, workflow and fixture agree with the action manifest.")
            return 0
        changed = reconcile(root)
        if not changed:
            print("Codecov pin, workflow and fixture already agree.")
            return 0
        print("Reconciled: " + ", ".join(sorted(changed)))
        if arguments.push:
            if not (arguments.committer_name and arguments.committer_email):
                raise Refused("--push requires --committer-name and --committer-email")
            token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
            if not token:
                raise Refused("--push requires GH_TOKEN or GITHUB_TOKEN")
            key = signing_key()
            commit_and_push(
                root,
                arguments.branch,
                (arguments.committer_name, arguments.committer_email),
                key,
                token,
            )
            print("Pushed the reconciled pin to " + arguments.branch + ".")
        return 0
    except Refused as error:
        print("::error title=Codecov pin reconciliation::" + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
