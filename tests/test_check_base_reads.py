"""A repository-owned base read is a defect; the engine's own reads are not."""

import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_base_reads  # noqa: E402


class BaseReadTests(unittest.TestCase):
    def tree(self, temporary):
        root = Path(temporary)
        (root / "scripts").mkdir()
        return root

    def test_repository_owned_read_fails_with_file_and_line(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.tree(temporary)
            (root / "scripts" / "build.py").write_text(
                "import version_plan\n\nbase = version_plan.read_base_version(root, policy)\n"
            )
            found = check_base_reads.findings(root)
            self.assertEqual(
                found,
                [
                    {
                        "path": "scripts/build.py",
                        "line": 3,
                        "text": "base = version_plan.read_base_version(root, policy)",
                    }
                ],
            )
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(check_base_reads.main([str(temporary)]), 1)
            self.assertIn("scripts/build.py:3", errors.getvalue())

    def test_vendored_and_state_aware_files_are_allowed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.tree(temporary)
            (root / "scripts" / "release.py").write_text(
                "# Vendored release toolkit; change the toolkit source, then render again.\n"
                "if version_plan.check_base_versions(root, policy, base):\n    pass\n"
            )
            (root / "scripts" / "own.py").write_text(
                "import version_state\nbase = version_state.base_version(root, policy)\n"
                "if unknown:\n    version_plan.check_base_versions(root, policy, base)\n"
            )
            self.assertEqual(check_base_reads.findings(root), [])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check_base_reads.main([str(temporary)]), 0)


if __name__ == "__main__":
    unittest.main()
