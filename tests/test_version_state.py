"""Single-source version state: one authored number, placeholders elsewhere."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import prepare_version  # noqa: E402
import publish_verified  # noqa: E402
import version_plan  # noqa: E402


def policy(files=None, state=True):
    versioning = {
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


class VersionStateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def tree(self, base="1.2.3", placeholders=True):
        (self.root / "VERSION").write_text(f"{base}\n")
        pep440 = "0.0.0+state" if placeholders else base
        semver = "0.0.0-state" if placeholders else base
        (self.root / "pyproject.toml").write_text(f'[project]\nname = "example"\nversion = "{pep440}"\n')
        (self.root / "package.json").write_text(json.dumps({"version": semver}) + "\n")
        (self.root / "src" / "example").mkdir(parents=True, exist_ok=True)
        (self.root / "src" / "example" / "__init__.py").write_text(f'__version__ = "{pep440}"\n')
        return self.root

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    def test_policy_rejects_an_unbounded_state_file(self):
        bad = policy()
        bad["versioning"]["version_state"] = {"file": "../VERSION"}
        with self.assertRaises(version_plan.VersionError):
            version_plan.validate_policy(bad)

    def test_policy_rejects_extra_state_fields(self):
        bad = policy()
        bad["versioning"]["version_state"] = {"file": "VERSION", "placeholder": "0.0.0"}
        with self.assertRaises(version_plan.VersionError):
            version_plan.validate_policy(bad)

    def test_placeholder_follows_the_ecosystem(self):
        self.assertEqual(version_plan.placeholder({"path": "pyproject.toml", "format": "toml"}), "0.0.0+state")
        self.assertEqual(version_plan.placeholder({"path": "package.json", "format": "json"}), "0.0.0-state")
        self.assertEqual(version_plan.placeholder({"path": "Cargo.toml", "format": "toml"}), "0.0.0-state")
        self.assertEqual(version_plan.placeholder({"path": "Cargo.lock", "format": "cargo-lock"}), "0.0.0-state")
        self.assertEqual(
            version_plan.placeholder({"path": "App.xcodeproj/project.pbxproj", "format": "pbxproj"}), "0.0.0"
        )

    def test_read_base_version_reads_the_authored_file(self):
        self.assertEqual(version_plan.read_base_version(self.tree(), policy()), "1.2.3")

    def test_read_base_version_rejects_a_placeholder_as_base(self):
        with self.assertRaisesRegex(version_plan.VersionError, "strict X.Y.Z"):
            version_plan.read_base_version(self.tree(base="0.0.0+state"), policy())

    def test_check_base_versions_proves_placeholders(self):
        evidence = version_plan.check_base_versions(self.tree(), policy())
        self.assertEqual(evidence[0]["base_version"], "1.2.3")
        self.assertEqual(
            {item["placeholder"] for item in evidence[0]["placeholders"]},
            {"0.0.0+state", "0.0.0-state"},
        )

    def test_check_base_versions_rejects_a_publishable_tree(self):
        with self.assertRaisesRegex(version_plan.VersionError, "placeholder"):
            version_plan.check_base_versions(self.tree(placeholders=False), policy())

    def test_check_base_versions_rejects_a_mixed_tree(self):
        root = self.tree()
        (root / "package.json").write_text(json.dumps({"version": "1.2.3"}) + "\n")
        with self.assertRaisesRegex(version_plan.VersionError, "0.0.0-state"):
            version_plan.check_base_versions(root, policy())

    def test_write_base_version_changes_one_file(self):
        root = self.tree()
        before = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
        evidence = version_plan.write_base_version(root, policy(), "1.3.0")
        self.assertEqual([item["path"] for item in evidence], ["VERSION"])
        self.assertEqual((root / "VERSION").read_text(), "1.3.0\n")
        changed = [path.name for path, raw in before.items() if path.read_bytes() != raw]
        self.assertEqual(changed, ["VERSION"])

    def test_write_base_version_is_idempotent(self):
        root = self.tree()
        version_plan.write_base_version(root, policy(), "1.3.0")
        self.assertFalse(version_plan.write_base_version(root, policy(), "1.3.0")[0]["changed"])

    def test_write_base_version_refuses_a_placeholder(self):
        root = self.tree()
        for value in ("0.0.0+state", "1.2", "v1.3.0"):
            with self.subTest(value=value):
                with self.assertRaises(version_plan.VersionError):
                    version_plan.write_base_version(root, policy(), value)

    def test_write_base_version_requires_declared_state(self):
        with self.assertRaisesRegex(version_plan.VersionError, "version_state"):
            version_plan.write_base_version(self.tree(), policy(state=False), "1.3.0")

    def test_sync_writes_the_plan_identity_over_placeholders(self):
        root = self.tree()
        editable = policy()
        plan = version_plan.create_plan("1.3.0", "stable", None, "0" * 40, editable)
        evidence = version_plan.sync_versions(root, editable, plan)
        self.assertEqual((root / "pyproject.toml").read_text().count("1.3.0"), 1)
        self.assertEqual((root / "src" / "example" / "__init__.py").read_text().count("1.3.0"), 1)
        self.assertEqual(json.loads((root / "package.json").read_text())["version"], "1.3.0")
        self.assertTrue(all(item["changed"] for item in evidence))
        self.assertTrue(version_plan.sync_versions(root, editable, plan, check=True))

    def test_a_plan_cannot_carry_a_placeholder(self):
        with self.assertRaises(version_plan.VersionError):
            version_plan.create_plan("0.0.0+state", "stable", None, "0" * 40, policy())

    def test_verify_checkout_accepts_placeholder_committed_inputs(self):
        root = self.tree()
        self.git("init", "-q")
        self.git("config", "user.email", "release@example.invalid")
        self.git("config", "user.name", "Release Fixture")
        self.git("config", "commit.gpgSign", "false")
        self.git("add", "-A")
        self.git("commit", "-qm", "placeholder tree")
        head = self.git("rev-parse", "HEAD")
        editable = policy()
        plan = version_plan.create_plan("1.3.0", "stable", None, head, editable)
        version_plan.verify_checkout(root, editable, plan)
        (root / "pyproject.toml").write_text('[project]\nname = "example"\nversion = "1.4.0"\n')
        with self.assertRaisesRegex(version_plan.VersionError, "Undeclared changes in version input"):
            version_plan.verify_checkout(root, editable, plan)

    def test_publish_refuses_a_local_version(self):
        self.assertIsNone(publish_verified.require_publishable("1.2.3b1"))
        for value in ("0.0.0+state", "0.0.0+local", " 1.2.3"):
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    publish_verified.require_publishable(value)

    def prepare_fixture(self, monkeypatch_free=True):
        root = self.tree()
        self.git("init", "-q", "--initial-branch=main")
        self.git("config", "user.email", "release@example.invalid")
        self.git("config", "user.name", "Release Fixture")
        self.git("config", "commit.gpgSign", "false")
        (root / ".release-policy.json").write_text(json.dumps(policy()))
        self.git("add", "-A")
        self.git("commit", "-qm", "placeholder tree")
        self.git("tag", "v1.2.3")
        return root, self.git("rev-parse", "HEAD")

    def test_prepare_dry_run_reports_the_one_file(self):
        root, head = self.prepare_fixture()
        with mock.patch.object(
            prepare_version, "_validate_preparation_checkout",
            lambda root, policy: ("example/product", "main", head),
        ), mock.patch.object(prepare_version, "advertised_tags", lambda root: ([], set())):
            result = prepare_version.prepare(root, bump="minor", dry_run=True)
        self.assertEqual(result["files"], ["VERSION"])
        self.assertEqual(result["version"], "1.3.0")

    def test_prepare_writes_one_line_locally(self):
        root, head = self.prepare_fixture()
        before = (root / "pyproject.toml").read_bytes()
        with mock.patch.object(
            prepare_version, "_validate_preparation_checkout",
            lambda root, policy: ("example/product", "main", head),
        ), mock.patch.object(prepare_version, "advertised_tags", lambda root: ([], set())):
            result = prepare_version.prepare(root, bump="minor")
        self.assertEqual(result["version"], "1.3.0")
        self.assertEqual([item["path"] for item in result["files"]], ["VERSION"])
        self.assertEqual((root / "pyproject.toml").read_bytes(), before)
        self.assertEqual(self.git("diff", "--name-only").split(), ["VERSION"])


if __name__ == "__main__":
    unittest.main()
