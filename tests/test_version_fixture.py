"""Release fixtures get the committed base and a placeholder-proven copy."""

from __future__ import annotations

import json
import subprocess  # nosec B404
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import version_fixture  # noqa: E402
import version_plan  # noqa: E402
import version_state  # noqa: E402


def policy(state=True):
    files = [
        {"path": "package.json", "format": "json", "field": "version", "value": "package"},
        {"path": "Cargo.toml", "format": "toml", "field": "package.version", "value": "package"},
        {
            "path": "Info.plist",
            "format": "plist",
            "field": "CFBundleVersion",
            "value": "apple-build",
        },
    ]
    config = {
        "mode": "release",
        "repository": "example/product",
        "version_file": "package.json",
        "versioning": {"schema": 1, "promotion": "promote-bytes", "files": files},
    }
    if state:
        config["version_state"] = {"file": "VERSION"}
    return config


class FixtureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def tree(self, placeholders=True):
        """Write a single-source tree whose inputs are either placeholders or a release."""
        package = "0.0.0-state" if placeholders else "1.2.3"
        cargo = "0.0.0-state" if placeholders else "1.2.3"
        (self.root / "VERSION").write_text("1.2.3\n")
        (self.root / "package.json").write_text(json.dumps({"version": package}) + "\n")
        (self.root / "Cargo.toml").write_text(f'[package]\nversion = "{cargo}"\n')
        (self.root / "Info.plist").write_bytes(
            b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>'
            b"<key>CFBundleVersion</key><string>"
            + ("1" if placeholders else "2.3.40").encode()
            + b"</string></dict></plist>\n"
        )
        (self.root / ".release-policy.json").write_text(json.dumps(policy()) + "\n")
        return self.root

    def test_the_committed_base_comes_from_the_authored_file(self):
        tree = self.tree()
        self.assertEqual(version_fixture.committed_base(tree, policy()), "1.2.3")

    def test_a_legacy_tree_reads_its_declared_manifest(self):
        tree = self.tree(placeholders=False)
        (tree / "VERSION").unlink()
        self.assertEqual(
            version_fixture.committed_base(tree, policy(state=False)), "1.2.3"
        )

    def test_every_declared_input_and_the_authored_file_are_copied(self):
        source = self.tree()
        destination = self.root / "checkout"
        copied = version_fixture.copy_inputs(source, destination, policy())
        self.assertEqual(copied, ["VERSION", "Cargo.toml", "Info.plist", "package.json"])
        for name in copied:
            self.assertEqual((destination / name).read_bytes(), (source / name).read_bytes())

    def test_a_copy_refuses_to_leave_the_repository(self):
        source = self.tree()
        config = policy()
        config["versioning"]["files"][0]["path"] = "../package.json"
        with self.assertRaisesRegex(version_plan.VersionError, "Unsafe version path"):
            version_fixture.copy_inputs(source, self.root / "checkout", config)

    def test_materialize_writes_the_base_over_proven_placeholders(self):
        tree = self.tree()
        written = version_fixture.materialize(tree, policy(), "1.3.0")
        self.assertEqual(written, ["package.json", "Cargo.toml"])
        self.assertEqual(json.loads((tree / "package.json").read_text())["version"], "1.3.0")
        self.assertIn('version = "1.3.0"', (tree / "Cargo.toml").read_text())
        self.assertIn(b"<string>1</string>", (tree / "Info.plist").read_bytes())
        self.assertEqual(version_fixture.committed_base(tree, policy()), "1.2.3")

    def test_materialize_refuses_a_checkout_that_already_carries_a_release(self):
        tree = self.tree(placeholders=False)
        with self.assertRaisesRegex(version_state.VersionStateError, "placeholder"):
            version_fixture.materialize(tree, policy(), "1.3.0")
        self.assertEqual(
            json.loads((tree / "package.json").read_text())["version"], "1.2.3"
        )

    def test_materialize_requires_a_strict_base(self):
        tree = self.tree()
        for base in ("1.3", "v1.3.0", "1.3.0-beta.1", ""):
            with self.subTest(base=base), self.assertRaises(version_state.VersionStateError):
                version_fixture.materialize(tree, policy(), base)

    def test_the_cli_reports_the_base_and_materializes(self):
        tree = self.tree()
        base = subprocess.run(  # nosec B603 - fixed local interpreter and argv
            [sys.executable, str(ROOT / "scripts/version_fixture.py"),
             "committed-base", "--root", str(tree)],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(json.loads(base.stdout), {"base_version": "1.2.3"})
        materialized = subprocess.run(  # nosec B603 - fixed local interpreter and argv
            [sys.executable, str(ROOT / "scripts/version_fixture.py"),
             "materialize", "--root", str(tree), "--base", "1.3.0"],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(
            json.loads(materialized.stdout)["materialized"], ["package.json", "Cargo.toml"]
        )


if __name__ == "__main__":
    unittest.main()
