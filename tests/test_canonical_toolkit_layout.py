"""The toolkit repository keeps its canonical layout from any invoking checkout.

A render started from a sibling clone used to treat the toolkit's own directory
as a consumer and wrote `.github/release-tests/`, `.github/workflow-tests/` and
the vendored marker into it, which the next canonical render then reported as
drift.
"""

import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import install_release

TOOLKIT = Path(__file__).resolve().parents[1]


def toolkit_policy(**overrides):
    policy = json.loads((TOOLKIT / install_release.POLICY_FILE).read_text())
    policy.update(overrides)
    return policy


class CanonicalToolkitLayoutTests(unittest.TestCase):
    def checkout(self, policy):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / install_release.POLICY_FILE).write_text(json.dumps(policy))
        return directory

    def test_the_guard_names_the_repository_that_owns_the_canonical_layout(self):
        policy = json.loads((TOOLKIT / install_release.POLICY_FILE).read_text())
        self.assertEqual(install_release.TOOLKIT_REPOSITORY, policy["repository"])

    def test_foreign_toolkit_checkout_runs_the_original_contract_suites(self):
        policy = toolkit_policy()
        directory = self.checkout(policy)
        self.assertFalse(install_release.is_consumer(directory))

        workflows = install_release.workflow_contract_job(directory, policy)
        self.assertIn("discover -s tests ", workflows["steps"][-1]["run"])

        contracts = install_release.release_contract_job(policy, directory)
        self.assertEqual(contracts["name"], "Release tooling contracts")
        self.assertIn("discover -s tests ", contracts["steps"][-1]["run"])
        self.assertNotIn(".github/release-tests", json.dumps(contracts))
        self.assertNotIn(".github/requirements-generator-consumer.txt", json.dumps(contracts))

    def test_rendering_marks_a_consumer_script_and_keeps_the_toolkit_modes(self):
        toolkit_dir = self.checkout(toolkit_policy())
        consumer_dir = self.checkout(toolkit_policy(repository="owner/consumer"))
        for directory in (toolkit_dir, consumer_dir):
            install_release.compare_or_write(
                directory, {"scripts/example.py": "VALUE = 1\n"}, False
            )
        toolkit_mode = stat.S_IMODE((toolkit_dir / "scripts/example.py").stat().st_mode)
        consumer_mode = stat.S_IMODE((consumer_dir / "scripts/example.py").stat().st_mode)
        self.assertEqual(toolkit_mode, 0o644)
        self.assertEqual(consumer_mode, 0o755)

    def test_foreign_toolkit_checkout_copies_sources_without_the_vendored_marker(self):
        directory = self.checkout(toolkit_policy())
        prepared = install_release.prepare_consumer_files(
            directory, {"scripts/release_state.py": "VALUE = 1\n"}
        )
        self.assertEqual(prepared, {"scripts/release_state.py": "VALUE = 1\n"})

    def test_consumer_checkout_still_receives_the_consumer_copy(self):
        policy = toolkit_policy(repository="victron-venus/dbus-mqtt-battery")
        directory = self.checkout(policy)
        self.assertTrue(install_release.is_consumer(directory))

        workflows = install_release.workflow_contract_job(directory, policy)
        self.assertIn("discover -s .github/workflow-tests ", workflows["steps"][-1]["run"])

        contracts = install_release.release_contract_job(policy, directory)
        self.assertIn("discover -s .github/release-tests ", contracts["steps"][-1]["run"])

        prepared = install_release.prepare_consumer_files(
            directory, {"scripts/release_state.py": "VALUE = 1\n"}
        )
        self.assertIn(install_release.VENDOR_MARKER, prepared["scripts/release_state.py"])


if __name__ == "__main__":
    unittest.main()
