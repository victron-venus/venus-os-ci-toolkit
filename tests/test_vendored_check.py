"""The read-only vendored drift check must fit every consumer."""
import importlib
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
installer = importlib.import_module("install_release")


class VendoredCheckTests(unittest.TestCase):
    """Exercise the read-only mode without a per-repository allow list."""

    def write_policy(self, consumer, policy):
        """Write the only file the read-only check inspects before rendering."""
        (consumer / ".release-policy.json").write_text(json.dumps(policy), encoding="utf-8")

    def test_consumer_is_compared_with_its_full_render(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            installer, "render", return_value={"scripts/release.py": "full"}
        ) as full:
            self.write_policy(Path(temporary), {"repository": "owner/other"})
            self.assertEqual(
                installer.check_vendored(Path(temporary)),
                {"scripts/release.py": "full"},
            )
        full.assert_called_once()

    def test_recorded_revision_must_match_this_checkout(self):
        """An old pin must name its own revision, not another one's drift."""
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
        ), patch.object(installer, "toolkit_revision", return_value="2" * 40), \
                patch.object(installer, "render") as full, \
                patch.object(sys, "stderr", errors):
            self.write_policy(Path(temporary), {
                "repository": "owner/other",
                "versioning": {"schema": 1, "toolkit_revision": "1" * 40},
            })
            self.assertEqual(installer.main(), 1)
        message = errors.getvalue()
        self.assertIn("1" * 40, message)
        self.assertIn("2" * 40, message)
        self.assertIn("run the check from the recorded revision", message)
        full.assert_not_called()

    def test_unproven_checkout_revision_refuses_to_compare(self):
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
        ), patch.object(installer, "toolkit_revision", return_value=None), \
                patch.object(installer, "render") as full, \
                patch.object(sys, "stderr", errors):
            self.write_policy(Path(temporary), {
                "repository": "owner/other",
                "versioning": {"schema": 1, "toolkit_revision": "1" * 40},
            })
            self.assertEqual(installer.main(), 1)
        self.assertIn("cannot prove this toolkit revision", errors.getvalue())
        full.assert_not_called()

    def test_recorded_revision_must_be_a_full_commit(self):
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
        ), patch.object(installer, "render") as full, patch.object(sys, "stderr", errors):
            self.write_policy(Path(temporary), {
                "repository": "owner/other",
                "versioning": {"schema": 1, "toolkit_revision": "main"},
            })
            self.assertEqual(installer.main(), 1)
        self.assertIn("full 40-character commit SHA", errors.getvalue())
        full.assert_not_called()

    def test_partial_bundle_fails_closed(self):
        """A consumer with only part of the toolkit must report the other files."""
        with tempfile.TemporaryDirectory() as temporary:
            consumer = Path(temporary)
            shutil.copytree(installer.ROOT / ".github/workflows", consumer / ".github/workflows")
            shutil.copyfile(installer.ROOT / installer.POLICY_FILE, consumer / installer.POLICY_FILE)
            shutil.copyfile(installer.ROOT / ".github/fuzz.json", consumer / ".github/fuzz.json")
            policy = json.loads((consumer / installer.POLICY_FILE).read_text(encoding="utf-8"))
            revision = policy["versioning"]["toolkit_revision"]
            expected = installer.render(consumer)
            kept = "scripts/release.py"
            (consumer / kept).parent.mkdir()
            (consumer / kept).write_text(expected[kept], encoding="utf-8")
            errors = io.StringIO()
            with patch.object(
                sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
            ), patch.object(installer, "toolkit_revision", return_value=revision), \
                    patch.object(sys, "stderr", errors):
                self.assertEqual(installer.main(), 1)
            message = errors.getvalue()
            self.assertIn("Generated files drifted", message)
            self.assertIn(".github/workflows/quality-gate.yml", message)
            self.assertNotIn(kept, message)

    def test_vendored_check_refuses_to_render(self):
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sys, "argv", ["install_release.py", temporary, "--vendored-check"]
        ), patch.object(sys, "stderr", errors):
            self.assertEqual(installer.main(), 1)
        self.assertIn("read-only", errors.getvalue())

    def test_vendored_check_reports_each_drifted_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            consumer = Path(temporary)
            (consumer / "scripts").mkdir()
            (consumer / "scripts/release.py").write_text("stale")
            errors = io.StringIO()
            with patch.object(
                sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
            ), patch.object(
                installer, "check_vendored",
                return_value={"scripts/release.py": "fresh"},
            ), patch.object(sys, "stderr", errors):
                self.assertEqual(installer.main(), 1)
            self.assertIn("Generated files drift", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
