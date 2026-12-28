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
WRAPPER_NAME = "codecov.sh"
LICENSE_NAME = "LICENSE"
README_NAME = "README.md"
WRAPPER_SUFFIX = "/" + WRAPPER_NAME
LICENSE_SUFFIX = "/" + LICENSE_NAME
README_SUFFIX = "/" + README_NAME
VERSION_PATTERN = re.compile(r"^v\d[A-Za-z\d.+_-]*$")
DIGEST_PATTERN = re.compile(r"^[a-f\d]{40}$")
BRANCH_PATTERN = re.compile(r"^[A-Za-z\d][A-Za-z\d._/-]*$")
FIXTURE_DIR_PATTERN = re.compile(r"codecov-v\d[A-Za-z\d.+_-]*")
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


def safe_path(root: Path, relative: str) -> Path:
    """Refuse a checkout path whose entry or parent inside root is a symlink."""
    path = root / relative
    try:
        parts = path.relative_to(root).parts
    except ValueError as error:
        raise Refused("Reconciliation path escapes the checkout: " + relative) from error
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise Refused("Refusing symlinked reconciliation path: " + relative)
    return path


def load_pin(root: Path) -> tuple[str, str]:
    """Read the single Codecov action pin from the repository manifest."""
    manifest = safe_path(root, ".github/action-pins.json")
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


def inventory_updates(root: Path, fixture_relative: str) -> dict[str, bytes]:
    """Return the source inventory with the current fixture path declared."""
    inventory_path = safe_path(root, "source-files.json")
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
        fixture_relative + LICENSE_SUFFIX,
        fixture_relative + README_SUFFIX,
        fixture_relative + WRAPPER_SUFFIX,
    ]
    return {
        "source-files.json": (
            json.dumps(sorted(set(declared)), indent=2) + "\n"
        ).encode("utf-8")
    }


def integrity_update(
    root: Path, fixture_relative: str, digest: str, wrapper_hash: str
) -> dict[str, bytes]:
    """Return the integrity test constants aligned with the new fixture."""
    integrity_path = "tests/test_coverage_integrity.py"
    integrity = safe_path(root, integrity_path).read_text(encoding="utf-8")
    integrity = replace_required(
        integrity,
        r'FIXTURE = ROOT / "tests/fixtures/codecov-[^"/]+/codecov\.sh"',
        'FIXTURE = ROOT / "' + fixture_relative + WRAPPER_SUFFIX + '"',
        integrity_path,
    )
    integrity = replace_required(
        integrity,
        r'ACTION = "codecov/codecov-action@[a-f\d]{40}"',
        'ACTION = "' + PACKAGE + "@" + digest + '"',
        integrity_path,
    )
    integrity = replace_required(
        integrity,
        r'WRAPPER_SHA256 = "[a-f\d]{64}"',
        'WRAPPER_SHA256 = "' + wrapper_hash + '"',
        integrity_path,
    )
    return {integrity_path: integrity.encode("utf-8")}


def sonar_updates(
    root: Path, fixture_relative: str, digest: str, version: str, wrapper_hash: str
) -> dict[str, bytes]:
    """Return updated Sonar settings when the repository carries them."""
    sonar_path = ".sonarcloud.properties"
    sonar_file = safe_path(root, sonar_path)
    if not sonar_file.is_file():
        return {}
    sonar = sonar_file.read_text(encoding="utf-8")
    sonar = replace_required(
        sonar,
        r"tests/fixtures/codecov-[^/\s]+/codecov\.sh",
        fixture_relative + WRAPPER_SUFFIX,
        sonar_path,
    )
    sonar = replace_required(
        sonar,
        r"codecov/codecov-action@[a-f\d]{40}",
        PACKAGE + "@" + digest,
        sonar_path,
    )
    sonar = replace_required(
        sonar,
        r"\(v\d[A-Za-z\d.+_-]*\), the action our workflows pin",
        "(" + version + "), the action our workflows pin",
        sonar_path,
    )
    sonar = replace_required(
        sonar,
        r"SHA256 \([a-f\d]{64}\)",
        "SHA256 (" + wrapper_hash + ")",
        sonar_path,
    )
    return {sonar_path: sonar.encode("utf-8")}


def write_updates(root: Path, updates: dict[str, bytes], write: bool) -> list[str]:
    """Write only changed files and return their relative paths."""
    changed: list[str] = []
    for relative, content in sorted(updates.items()):
        path = safe_path(root, relative)
        if path.is_file() and path.read_bytes() == content:
            continue
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        changed.append(relative)
    return changed


def remove_old_fixtures(
    root: Path, fixture_name: str, write: bool
) -> list[str]:
    """Remove older codecov fixture directories and report them as changed."""
    changed: list[str] = []
    fixture_root = safe_path(root, "tests/fixtures")
    for candidate in sorted(fixture_root.glob("codecov-*")):
        safe_path(root, candidate.relative_to(root).as_posix())
        if candidate.name == fixture_name or not candidate.is_dir():
            continue
        if not FIXTURE_DIR_PATTERN.fullmatch(candidate.name):
            continue
        if write:
            shutil.rmtree(candidate)
        changed.append(candidate.relative_to(root).as_posix() + "/")
    return changed


def reconcile(root: Path, fetch=download, write: bool = True) -> list[str]:
    """Write every Codecov pin derivative from the manifest and return changed paths."""
    version, digest = load_pin(root)
    fixture_name = "codecov-" + version
    fixture_relative = "tests/fixtures/" + fixture_name
    wrapper = fetch(SOURCE_BASE + digest + "/dist" + WRAPPER_SUFFIX)
    license_text = fetch(SOURCE_BASE + digest + LICENSE_SUFFIX)
    if not wrapper:
        raise Refused("Upstream codecov.sh is empty for " + digest)
    wrapper_hash = hashlib.sha256(wrapper).hexdigest()
    readme = README_TEMPLATE.replace("@DIGEST@", digest).replace("@HASH@", wrapper_hash)
    updates: dict[str, bytes] = {
        fixture_relative + WRAPPER_SUFFIX: wrapper,
        fixture_relative + LICENSE_SUFFIX: license_text,
        fixture_relative + README_SUFFIX: readme.encode("utf-8"),
    }
    source = safe_path(root, "scripts/coverage_reports.py").read_text(encoding="utf-8")
    updates[".github/workflows/coverage-upload.yml"] = render_coverage_upload.render(
        source, root=root
    ).encode("utf-8")
    updates.update(inventory_updates(root, fixture_relative))
    updates.update(integrity_update(root, fixture_relative, digest, wrapper_hash))
    updates.update(sonar_updates(root, fixture_relative, digest, version, wrapper_hash))
    changed = write_updates(root, updates, write)
    changed.extend(remove_old_fixtures(root, fixture_name, write))
    return changed


def run_git(arguments: list[str], *, token: str = "") -> subprocess.CompletedProcess[str]:
    """Run one git command without repository hooks and with optional token auth."""
    for index, argument in enumerate(arguments):
        message = index > 0 and arguments[index - 1] == "--message"
        if (
            not isinstance(argument, str)
            or "\0" in argument
            or ("\n" in argument and not message)
        ):
            raise Refused("Git arguments must be single strings without control bytes")
    command = ["git", "-c", "core.hooksPath=/dev/null"]
    if token:
        encoded = base64.b64encode(
            ("x-access-token:" + token).encode("utf-8")
        ).decode("ascii")
        command += [
            "-c",
            "http.https://github.com/.extraheader=AUTHORIZATION: basic " + encoded,
        ]
    return subprocess.run(  # nosec B603 - fixed argument vector, never shell text  # NOSONAR - fixed git argv; branch, roots and identity are validated and passed without a shell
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
    public = subprocess.run(
        ["ssh-keygen", "-y", "-P", "", "-f", str(key)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if public.returncode != 0 or not public.stdout.strip():
        raise Refused("The signing key cannot be read for commit verification")
    allowed_handle = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        prefix="reconcile-allowed-signers-",
        delete=False,
    )
    allowed_path = Path(allowed_handle.name)
    try:
        with allowed_handle:
            allowed_handle.write(identity[1] + " " + public.stdout.strip() + "\n")
        signature = run_git(
            [
                "-C",
                str(root),
                "-c",
                "gpg.format=ssh",
                "-c",
                "gpg.ssh.allowedSignersFile=" + str(allowed_path),
                "log",
                "--format=%G?",
                "-1",
            ]
        )
        if signature.returncode != 0 or signature.stdout.strip() != "G":
            raise Refused("The reconciliation commit is not signed")
        pushed = run_git(
            ["-C", str(root), "push", "--quiet", "origin", "HEAD:refs/heads/" + branch],
            token=token,
        )
        if pushed.returncode != 0:
            raise refused(pushed, "git push")
    finally:
        allowed_path.unlink(missing_ok=True)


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
