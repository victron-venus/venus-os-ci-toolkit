"""A consumer rendered without fuzzing passes the release suite it receives.

The pin wave promotes a toolkit revision only after this repository is green, and
then opens one render pull request per consumer. A change that renders a consumer
and breaks a test copied into `.github/release-tests/` would otherwise be found
only in those pull requests, one repository at a time. This smoke test renders a
temporary versioned consumer with no fuzzing policy and runs its complete release
suite, so a render/test mismatch fails before any pin update pull request opens.
"""

import json
# Subprocesses use explicit argv and never a shell.
import subprocess  # nosec B404
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
INSTALLER = SCRIPTS / "install_release.py"
POLICY = {
    "repository": "example/consumer",
    "mode": "release",
    "visibility": "public",
    "default_branch": "main",
    "validation_workflows": ["ci.yml"],
    "single_entry_ci": True,
    "change_scope": {
        "documentation_paths": ["docs/README.md"],
        "required_paths": ["CHANGELOG.md"],
        "always_validate_workflows": ["ci.yml"],
    },
    "version_file": "VERSION",
    "release_notes": "CHANGELOG.md",
    "versioning": {
        "schema": 1,
        "promotion": "promote-bytes",
        "files": [{"path": "VERSION", "format": "text", "value": "package"}],
    },
}


class RenderedConsumerSmokeTests(unittest.TestCase):
    """Render a consumer without fuzzing and execute the release suite it gets."""

    def test_rendered_consumer_without_fuzzing_passes_its_release_tests(self):
        self.assertNotIn("fuzzing", POLICY)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                "on:\n  workflow_call:\n    inputs:\n      run-heavy-tests:\n"
                "        type: boolean\n        default: true\njobs: {}\n",
                encoding="utf-8",
            )
            (workflows / "release-build.yml").write_text(
                "on:\n  workflow_call:\n    inputs:\n      release_plan_artifact:\n"
                "        type: string\n        required: true\njobs: {}\n",
                encoding="utf-8",
            )
            (root / ".release-policy.json").write_text(
                json.dumps(POLICY, indent=2) + "\n",
                encoding="utf-8",
            )
            (root / "VERSION").write_text("1.2.3\n", encoding="utf-8")
            (root / "CHANGELOG.md").write_text(
                "## [1.2.3]\n### Upgrade\nKeep a rollback package.\n"
                "### Security\nKeep TLS enabled.\n",
                encoding="utf-8",
            )

            rendered = subprocess.run(  # nosec B603 - fixed local interpreter and test argv
                [sys.executable, str(INSTALLER), str(root)],
                cwd=root, capture_output=True, text=True, check=False, timeout=120,
            )
            self.assertEqual(
                rendered.returncode, 0, rendered.stdout + rendered.stderr
            )
            for absent in (
                ".github/workflows/fuzz.yml",
                "scripts/release_fuzz.py",
                "scripts/fuzz_python_preflight.py",
                "docs/rc-fuzzing.md",
            ):
                self.assertFalse((root / absent).exists(), absent)
            self.assertTrue(
                (root / ".github/release-tests/test_release_validation.py").is_file()
            )

            checked = subprocess.run(  # nosec B603 - fixed local interpreter and test argv
                [sys.executable, "-B", "-m", "unittest", "discover",
                 "-s", ".github/release-tests", "-p", "test_*.py", "-v"],
                cwd=root, capture_output=True, text=True, check=False, timeout=600,
            )
            output = checked.stdout + checked.stderr
            self.assertEqual(checked.returncode, 0, output[-4000:])
            self.assertNotIn("NO TESTS RAN", output)
            for executed in (
                "test_release_validation.ReleaseValidationTests."
                "test_direct_stable_validation_skips_profile_but_still_checks_fuzz",
                "test_release_client_consumer",
                "test_release_control",
            ):
                self.assertIn(executed, output)


if __name__ == "__main__":
    unittest.main()
