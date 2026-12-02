"""Caller-supplied release paths and names stay inside their reviewed roots."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_runner_go_tools as go_tools  # noqa: E402
import release_closed as closed  # noqa: E402
import release_control as rc  # noqa: E402
import version_plan as version  # noqa: E402

OUTSIDE_FILE = Path("/etc/hosts")


class GuardTestCase(unittest.TestCase):
    """Give each guard one worker-owned temporary root to accept and reject."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def assert_accepts(self, guard, path, expected):
        self.assertEqual(guard(path), expected)

    def assert_rejects(self, guard, paths, error=ValueError):
        for path in paths:
            with self.subTest(path=str(path)), self.assertRaises(error):
                guard(path)


class ManifestInputGuardTests(GuardTestCase):
    """`verify-manifest --manifest` may only read a reviewed writable file."""

    def setUp(self):
        super().setUp()
        self.manifest = self.root / "release-manifest.json"
        self.manifest.write_text("{}")
        self.enterContext(patch.dict(os.environ, {"RUNNER_TEMP": str(self.root)}))

    def test_accepts_a_regular_file_inside_the_runner_temp_directory(self):
        self.assert_accepts(rc.read_manifest_input, self.manifest, b"{}")

    def test_rejects_traversal_symlinks_directories_and_outside_files(self):
        alias = self.root / "alias.json"
        alias.symlink_to(self.manifest)
        self.assert_rejects(
            rc.read_manifest_input,
            (Path("../release-manifest.json"), alias, self.root, OUTSIDE_FILE),
            rc.ReleaseError,
        )

    def test_rejects_hardlinked_manifests_and_git_directories(self):
        hardlink = self.root / "hard.json"
        os.link(self.manifest, hardlink)
        git_directory = self.root / ".git"
        git_directory.mkdir()
        (git_directory / "config").write_text("{}")
        alias = self.root / "alias-directory"
        alias.symlink_to(git_directory, target_is_directory=True)
        self.assert_rejects(
            rc.read_manifest_input,
            (hardlink, git_directory / "config", alias / "config",
             Path("nested/.GIT/config")),
            rc.ReleaseError,
        )


class DestinationGuardTests(GuardTestCase):
    """A public context destination may only be created inside a writable root."""

    def setUp(self):
        super().setUp()
        self.enterContext(patch.dict(os.environ, {"RUNNER_TEMP": str(self.root)}))

    def test_accepts_a_runner_temp_destination(self):
        destination = self.root / "context"
        self.assert_accepts(closed._owned_destination, destination, destination.resolve())

    def test_rejects_traversal_symlinks_and_outside_destinations(self):
        kept = self.root / "kept"
        kept.write_text("keep")
        alias = self.root / "alias"
        alias.symlink_to(kept)
        self.assert_rejects(
            closed._owned_destination,
            (Path("../context"), alias, OUTSIDE_FILE),
            rc.ReleaseError,
        )
        self.assertEqual(kept.read_text(), "keep")


class SharedRootGuardTests(GuardTestCase):
    """Both CLI boundaries must dispatch through the one reviewed-root guard."""

    def setUp(self):
        super().setUp()
        self.enterContext(patch.dict(os.environ, {"RUNNER_TEMP": str(self.root)}))

    def test_manifest_input_uses_the_shared_guard(self):
        manifest = self.root / "release-manifest.json"
        manifest.write_text("{}")
        with patch.object(rc, "reviewed_path", wraps=rc.reviewed_path) as guard:
            self.assertEqual(rc.read_manifest_input(manifest), b"{}")
        guard.assert_called_once_with(manifest, "Manifest", must_exist=True)

    def test_closed_destination_uses_the_shared_guard(self):
        destination = self.root / "context"
        with patch.object(rc, "reviewed_path", wraps=rc.reviewed_path) as guard:
            self.assertEqual(closed._owned_destination(destination), destination.resolve())
        guard.assert_called_once_with(
            destination, "Public release destination", must_exist=False)

    def test_rejects_hardlinks_git_components_and_missing_roots(self):
        target = self.root / "target.json"
        target.write_text("{}")
        hardlink = self.root / "alias.json"
        os.link(target, hardlink)
        git_directory = self.root / ".git"
        git_directory.mkdir()
        (git_directory / "config").write_text("{}")
        self.assert_rejects(
            lambda path: rc.reviewed_path(path, "Probe", must_exist=True),
            (hardlink, git_directory / "config", Path("sub/.git/config"),
             Path("sub/.GIT/config")),
            rc.ReleaseError,
        )
        for root in (self.root / "missing", target):
            with self.subTest(root=str(root)), self.assertRaises(rc.ReleaseError):
                rc.reviewed_path(target, "Probe", must_exist=True, roots=[root])

    def test_destination_may_still_name_an_existing_hardlink(self):
        target = self.root / "target.json"
        target.write_text("keep")
        hardlink = self.root / "destination"
        os.link(target, hardlink)
        self.assert_accepts(
            lambda path: rc.reviewed_path(path, "Probe", must_exist=False),
            hardlink,
            hardlink.resolve(),
        )
        self.assertEqual(target.read_text(), "keep")


class VersionInputGuardTests(GuardTestCase):
    """`--plan` and `--policy` may only read files inside the resolved root."""

    def setUp(self):
        super().setUp()
        self.checkout = self.root / "checkout"
        self.checkout.mkdir()
        (self.checkout / "plan.json").write_text("{}")

    def test_accepts_a_relative_input_inside_the_root(self):
        self.assert_accepts(
            lambda path: version._rooted_input(self.checkout.resolve(), path, "plan"),
            Path("plan.json"),
            (self.checkout / "plan.json").resolve(),
        )

    def test_rejects_traversal_and_inputs_outside_the_root(self):
        self.assert_rejects(
            lambda path: version._rooted_input(self.checkout.resolve(), path, "plan"),
            (Path("../plan.json"), OUTSIDE_FILE),
            version.VersionError,
        )

    def test_explicit_roots_replace_the_default_temp_directory(self):
        sibling = self.root / "sibling.json"
        sibling.write_text("{}")
        self.assert_rejects(
            lambda path: version._rooted_input(self.checkout.resolve(), path, "plan"),
            (sibling,),
            version.VersionError,
        )

    def test_rejects_a_symlinked_input_even_inside_the_root(self):
        alias = self.checkout / "alias.json"
        alias.symlink_to(self.checkout / "plan.json")
        self.assert_rejects(
            lambda path: version._rooted_input(self.checkout.resolve(), path, "plan"),
            (alias,),
            version.VersionError,
        )

    def test_rejects_hardlinked_plans_and_git_directories(self):
        hardlink = self.checkout / "hard.json"
        os.link(self.checkout / "plan.json", hardlink)
        git_directory = self.checkout / ".git"
        git_directory.mkdir()
        (git_directory / "plan.json").write_text("{}")
        self.assert_rejects(
            lambda path: version._rooted_input(self.checkout.resolve(), path, "plan"),
            (hardlink, git_directory / "plan.json"),
            version.VersionError,
        )


class CiDirectoryNameTests(GuardTestCase):
    """CI mode only stages inside a literal `victron-go-tools-<component>` path."""

    def setUp(self):
        super().setUp()
        self.enterContext(
            patch.dict(
                os.environ,
                {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux", "RUNNER_TEMP": str(self.root)},
            )
        )

    def test_accepts_a_literal_component_name(self):
        source, output = go_tools.ci_directories("buildx")
        self.assertEqual(source.parent, output.parent)
        self.assertTrue(source.parent.is_relative_to(self.root.resolve()))

    def test_rejects_traversal_absolute_and_non_literal_names(self):
        for name in ("../buildx", "/tmp/buildx", "", None, "Buildx", "a" * 65, "build x"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                go_tools.ci_directories(name)


if __name__ == "__main__":
    unittest.main()
