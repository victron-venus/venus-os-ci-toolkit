"""Single-source version state: one authored number, placeholders elsewhere."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import prepare_version  # noqa: E402
import publish_verified  # noqa: E402
import version_plan  # noqa: E402


def policy(files: list[dict[str, object]] | None = None, state: bool = True) -> dict[str, object]:
    versioning: dict[str, object] = {
        "schema": 1,
        "promotion": "promote-bytes",
        "files": files
        or [
            {"path": "pyproject.toml", "format": "toml", "field": "project.version", "value": "package"},
            {"path": "package.json", "format": "json", "field": "version", "value": "package"},
            {"path": "src/example/__init__.py", "format": "python", "field": "__version__", "value": "package"},
        ],
    }
    if state:
        versioning["version_state"] = {"file": "VERSION"}
    return {
        "mode": "release",
        "repository": "example/product",
        "version_file": "pyproject.toml",
        "versioning": versioning,
    }


def tree(tmp_path: Path, base: str = "1.2.3", placeholder_values: bool = True) -> Path:
    (tmp_path / "VERSION").write_text(f"{base}\n")
    toml = placeholder_values and "0.0.0+state" or base
    json_version = placeholder_values and "0.0.0-state" or base
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname = "example"\nversion = "{toml}"\n'
    )
    (tmp_path / "package.json").write_text(json.dumps({"version": json_version}) + "\n")
    (tmp_path / "src" / "example").mkdir(parents=True)
    (tmp_path / "src" / "example" / "__init__.py").write_text(
        f'__version__ = "{toml}"\n'
    )
    return tmp_path


def test_policy_rejects_an_unbounded_state_file():
    bad = policy()
    bad["versioning"]["version_state"] = {"file": "../VERSION"}
    with pytest.raises(version_plan.VersionError):
        version_plan.validate_policy(bad)


def test_policy_rejects_extra_state_fields():
    bad = policy()
    bad["versioning"]["version_state"] = {"file": "VERSION", "placeholder": "0.0.0"}
    with pytest.raises(version_plan.VersionError):
        version_plan.validate_policy(bad)


def test_placeholder_follows_the_ecosystem():
    assert version_plan.placeholder({"path": "pyproject.toml", "format": "toml"}) == "0.0.0+state"
    assert version_plan.placeholder({"path": "package.json", "format": "json"}) == "0.0.0-state"
    assert version_plan.placeholder({"path": "Cargo.toml", "format": "toml"}) == "0.0.0-state"
    assert version_plan.placeholder({"path": "Cargo.lock", "format": "cargo-lock"}) == "0.0.0-state"
    assert version_plan.placeholder({"path": "App.xcodeproj/project.pbxproj", "format": "pbxproj"}) == "0.0.0"


def test_read_base_version_reads_the_authored_file(tmp_path):
    root = tree(tmp_path)
    assert version_plan.read_base_version(root, policy()) == "1.2.3"


def test_read_base_version_rejects_a_placeholder_as_base(tmp_path):
    root = tree(tmp_path, base="0.0.0+state")
    with pytest.raises(version_plan.VersionError, match="strict X.Y.Z"):
        version_plan.read_base_version(root, policy())


def test_check_base_versions_proves_placeholders(tmp_path):
    root = tree(tmp_path)
    evidence = version_plan.check_base_versions(root, policy())
    assert evidence[0]["base_version"] == "1.2.3"
    assert {item["placeholder"] for item in evidence[0]["placeholders"]} == {
        "0.0.0+state",
        "0.0.0-state",
    }


def test_check_base_versions_rejects_a_publishable_tree(tmp_path):
    root = tree(tmp_path, placeholder_values=False)
    with pytest.raises(version_plan.VersionError, match="placeholder"):
        version_plan.check_base_versions(root, policy())


def test_check_base_versions_rejects_a_mixed_tree(tmp_path):
    root = tree(tmp_path)
    (tmp_path / "package.json").write_text(json.dumps({"version": "1.2.3"}) + "\n")
    with pytest.raises(version_plan.VersionError, match="0.0.0-state"):
        version_plan.check_base_versions(root, policy())


def test_write_base_version_changes_one_file(tmp_path):
    root = tree(tmp_path)
    before = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
    evidence = version_plan.write_base_version(root, policy(), "1.3.0")
    assert [item["path"] for item in evidence] == ["VERSION"]
    assert (root / "VERSION").read_text() == "1.3.0\n"
    changed = [
        path
        for path, raw in before.items()
        if path.read_bytes() != raw
    ]
    assert [path.name for path in changed] == ["VERSION"]


def test_write_base_version_is_idempotent(tmp_path):
    root = tree(tmp_path)
    version_plan.write_base_version(root, policy(), "1.3.0")
    assert version_plan.write_base_version(root, policy(), "1.3.0")[0]["changed"] is False


def test_write_base_version_refuses_a_placeholder(tmp_path):
    root = tree(tmp_path)
    for value in ("0.0.0+state", "1.2", "v1.3.0"):
        with pytest.raises(version_plan.VersionError):
            version_plan.write_base_version(root, policy(), value)


def test_write_base_version_requires_declared_state(tmp_path):
    root = tree(tmp_path)
    with pytest.raises(version_plan.VersionError, match="version_state"):
        version_plan.write_base_version(root, policy(state=False), "1.3.0")


def test_sync_writes_the_plan_identity_over_placeholders(tmp_path):
    root = tree(tmp_path)
    editable = policy()
    plan = version_plan.create_plan("1.3.0", "stable", None, "0" * 40, editable)
    evidence = version_plan.sync_versions(root, editable, plan)
    assert (root / "pyproject.toml").read_text().count("1.3.0") == 1
    assert (root / "src" / "example" / "__init__.py").read_text().count("1.3.0") == 1
    assert json.loads((root / "package.json").read_text())["version"] == "1.3.0"
    assert all(item["changed"] for item in evidence)
    assert version_plan.sync_versions(root, editable, plan, check=True)


def test_a_plan_cannot_carry_a_placeholder():
    editable = policy()
    with pytest.raises(version_plan.VersionError):
        version_plan.create_plan("0.0.0+state", "stable", None, "0" * 40, editable)


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_verify_checkout_accepts_placeholder_committed_inputs(tmp_path):
    root = tree(tmp_path)
    git(root, "init", "-q")
    git(root, "config", "user.email", "release@example.invalid")
    git(root, "config", "user.name", "Release Fixture")
    git(root, "config", "commit.gpgSign", "false")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "placeholder tree")
    head = git(root, "rev-parse", "HEAD")
    editable = policy()
    plan = version_plan.create_plan("1.3.0", "stable", None, head, editable)
    version_plan.verify_checkout(root, editable, plan)
    (root / "pyproject.toml").write_text('[project]\nname = "example"\nversion = "1.4.0"\n')
    with pytest.raises(version_plan.VersionError, match="Undeclared changes in version input"):
        version_plan.verify_checkout(root, editable, plan)


def test_publish_refuses_a_local_version():
    assert publish_verified.require_publishable("1.2.3b1") is None
    for value in ("0.0.0+state", "0.0.0+local", " 1.2.3"):
        with pytest.raises(Exception):
            publish_verified.require_publishable(value)


def prepare_fixture(tmp_path: Path) -> Path:
    root = tree(tmp_path)
    git(root, "init", "-q", "--initial-branch=main")
    git(root, "config", "user.email", "release@example.invalid")
    git(root, "config", "user.name", "Release Fixture")
    git(root, "config", "commit.gpgSign", "false")
    (root / ".release-policy.json").write_text(json.dumps(policy()))
    git(root, "add", "-A")
    git(root, "commit", "-qm", "placeholder tree")
    git(root, "tag", "v1.2.3")
    return root


def test_prepare_dry_run_reports_the_one_file(tmp_path, monkeypatch):
    root = prepare_fixture(tmp_path)
    head = git(root, "rev-parse", "HEAD")
    monkeypatch.setattr(
        prepare_version, "_validate_preparation_checkout",
        lambda root, policy: ("example/product", "main", head),
    )
    monkeypatch.setattr(prepare_version, "advertised_tags", lambda root: ([], set()))
    result = prepare_version.prepare(root, bump="minor", dry_run=True)
    assert result["files"] == ["VERSION"]
    assert result["version"] == "1.3.0"


def test_prepare_writes_one_line_locally(tmp_path, monkeypatch):
    root = prepare_fixture(tmp_path)
    head = git(root, "rev-parse", "HEAD")
    monkeypatch.setattr(
        prepare_version, "_validate_preparation_checkout",
        lambda root, policy: ("example/product", "main", head),
    )
    monkeypatch.setattr(prepare_version, "advertised_tags", lambda root: ([], set()))
    before = (root / "pyproject.toml").read_bytes()
    result = prepare_version.prepare(root, bump="minor")
    assert result["version"] == "1.3.0"
    assert [item["path"] for item in result["files"]] == ["VERSION"]
    assert (root / "pyproject.toml").read_bytes() == before
    assert git(root, "diff", "--name-only").split() == ["VERSION"]
