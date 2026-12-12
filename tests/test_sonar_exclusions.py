"""A rendered consumer excludes the vendored toolkit paths from duplication."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import install_release

TOOLKIT = Path(__file__).resolve().parents[1]

CONSUMER_CONFIG = """sonar.organization=victron-venus
sonar.projectKey=victron-venus_dbus-mqtt-battery
sonar.sources=.
sonar.exclusions=**/test_*.py,**/tests/**,logs/**,.venv/**
sonar.sourceEncoding=UTF-8
"""


def consumer_policy(repository="victron-venus/dbus-mqtt-battery"):
    policy = json.loads((TOOLKIT / install_release.POLICY_FILE).read_text())
    policy["repository"] = repository
    return policy


class SonarExclusionTests(unittest.TestCase):
    def checkout(self, config=None, name=".sonarcloud.properties"):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / install_release.POLICY_FILE).write_text(json.dumps(consumer_policy()))
        if config is not None:
            (directory / name).write_text(config)
        return directory

    def generated(self):
        return {
            "scripts/async_process.py": "VALUE = 1\n",
            "scripts/release_control.py": "VALUE = 2\n",
            ".github/release-tests/test_release_control.py": "VALUE = 3\n",
            ".github/release-tests/release_push_scope.py": "VALUE = 4\n",
            ".github/workflow-tests/test_workflow_yaml_contracts.py": "VALUE = 5\n",
            "docs/release-workflow.md": "# guide\n",
            ".github/workflows/quality-gate.yml": "name: gate\n",
        }

    def test_a_consumer_config_excludes_every_generated_path_for_duplication(self):
        directory = self.checkout(CONSUMER_CONFIG)
        rendered = install_release.sonar_configuration(directory, self.generated())
        merged = rendered[".sonarcloud.properties"]
        excluded = next(
            line for line in merged.splitlines()
            if line.startswith(install_release.SONAR_CPD_EXCLUSIONS)
        )
        entries = excluded[len(install_release.SONAR_CPD_EXCLUSIONS):].split(",")
        self.assertEqual(entries, sorted(entries))
        self.assertIn("scripts/async_process.py", entries)
        self.assertIn("scripts/release_control.py", entries)
        self.assertIn(".github/release-tests/test_release_control.py", entries)
        self.assertIn(".github/workflow-tests/test_workflow_yaml_contracts.py", entries)
        self.assertNotIn("docs/release-workflow.md", entries)
        self.assertNotIn(".github/workflows/quality-gate.yml", entries)
        for line in CONSUMER_CONFIG.splitlines():
            if not line.startswith(install_release.SONAR_CPD_EXCLUSIONS):
                self.assertIn(line, merged.splitlines())

    def test_a_consumer_that_declares_its_own_exclusions_keeps_them(self):
        config = CONSUMER_CONFIG + "sonar.cpd.exclusions=**/migrations/**\n"
        directory = self.checkout(config)
        merged = install_release.sonar_configuration(
            directory, self.generated()
        )[".sonarcloud.properties"]
        self.assertIn("**/migrations/**", merged)
        self.assertIn("scripts/async_process.py", merged)
        self.assertEqual(merged.count(install_release.SONAR_CPD_EXCLUSIONS), 1)

    def test_the_merge_is_idempotent_across_renders(self):
        directory = self.checkout(CONSUMER_CONFIG)
        first = install_release.sonar_configuration(directory, self.generated())
        (directory / ".sonarcloud.properties").write_text(first[".sonarcloud.properties"])
        second = install_release.sonar_configuration(directory, self.generated())
        self.assertEqual(first, second)

    def test_a_consumer_without_sonar_configuration_gets_no_file(self):
        directory = self.checkout()
        self.assertEqual(install_release.sonar_configuration(directory, self.generated()), {})

    def test_a_sonar_project_properties_file_is_used_when_present(self):
        directory = self.checkout(CONSUMER_CONFIG, name="sonar-project.properties")
        rendered = install_release.sonar_configuration(directory, self.generated())
        self.assertEqual(tuple(rendered), ("sonar-project.properties",))
        self.assertIn("scripts/async_process.py", rendered["sonar-project.properties"])

    def test_the_toolkit_itself_never_excludes_its_own_sources(self):
        directory = self.checkout(CONSUMER_CONFIG)
        (directory / install_release.POLICY_FILE).write_text(
            json.dumps(json.loads((TOOLKIT / install_release.POLICY_FILE).read_text()))
        )
        self.assertFalse(install_release.is_consumer(directory))


if __name__ == "__main__":
    unittest.main()
