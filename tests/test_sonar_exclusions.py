"""A rendered consumer excludes the vendored toolkit paths from duplication."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import install_release

TOOLKIT = Path(__file__).resolve().parents[1]
REPOSITORY = "victron-venus/dbus-mqtt-battery"
DECLARED_ANALYSIS_EXCLUSIONS = {"**/test_*.py", "**/tests/**", "logs/**", ".venv/**"}


def consumer_config(repository):
    """Build a consumer's Sonar settings for the organisation that owns it."""
    owner, _, name = repository.partition("/")
    return (
        f"sonar.organization={owner}\n"
        f"sonar.projectKey={owner}_{name}\n"
        "sonar.sources=.\n"
        "sonar.exclusions=**/test_*.py,**/tests/**,logs/**,.venv/**\n"
        "sonar.sourceEncoding=UTF-8\n"
    )


def consumer_policy(repository):
    policy = json.loads((TOOLKIT / install_release.POLICY_FILE).read_text())
    policy["repository"] = repository
    return policy


class SonarExclusionTests(unittest.TestCase):
    def checkout(self, config=None, name=".sonarcloud.properties", repository=REPOSITORY):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / install_release.POLICY_FILE).write_text(
            json.dumps(consumer_policy(repository))
        )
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

    def exclusions(self, merged):
        excluded = next(
            line for line in merged.splitlines()
            if line.startswith(install_release.SONAR_CPD_EXCLUSIONS)
        )
        return excluded[len(install_release.SONAR_CPD_EXCLUSIONS):].split(",")

    def analysed_out(self, merged):
        excluded = next(
            line for line in merged.splitlines()
            if line.startswith(install_release.SONAR_EXCLUSIONS)
        )
        return excluded[len(install_release.SONAR_EXCLUSIONS):].split(",")

    def test_a_consumer_config_excludes_every_generated_path_for_duplication(self):
        directory = self.checkout(consumer_config(REPOSITORY))
        rendered = install_release.sonar_configuration(directory, self.generated())
        merged = rendered[".sonarcloud.properties"]
        entries = self.exclusions(merged)
        self.assertEqual(entries, sorted(entries))
        self.assertIn("scripts/async_process.py", entries)
        self.assertIn("scripts/release_control.py", entries)
        self.assertIn(".github/release-tests/test_release_control.py", entries)
        self.assertIn(".github/workflow-tests/test_workflow_yaml_contracts.py", entries)
        self.assertNotIn("docs/release-workflow.md", entries)
        self.assertNotIn(".github/workflows/quality-gate.yml", entries)
        analysed_out = self.analysed_out(merged)
        self.assertEqual(analysed_out, sorted(analysed_out))
        self.assertEqual(
            analysed_out,
            sorted(DECLARED_ANALYSIS_EXCLUSIONS | set(self.generated())),
        )
        self.assertIn("docs/release-workflow.md", analysed_out)
        self.assertIn(".github/workflows/quality-gate.yml", analysed_out)
        for line in consumer_config(REPOSITORY).splitlines():
            if not line.startswith(
                (install_release.SONAR_CPD_EXCLUSIONS, install_release.SONAR_EXCLUSIONS)
            ):
                self.assertIn(line, merged.splitlines())

    def test_a_consumer_without_configuration_gets_the_owning_organisation(self):
        for repository in ("victron-venus/dbus-mqtt-battery", "4alvit/dbus-service-template"):
            owner = repository.partition("/")[0]
            with self.subTest(repository=repository):
                directory = self.checkout(repository=repository)
                rendered = install_release.sonar_configuration(
                    directory, self.generated()
                )
                merged = rendered[".sonarcloud.properties"]
                self.assertIn(f"sonar.organization={owner}", merged.splitlines())
                self.assertEqual(merged.count("sonar.organization="), 1)
                self.assertIn("scripts/async_process.py", self.exclusions(merged))
                self.assertIn(
                    ".github/workflow-tests/test_workflow_yaml_contracts.py",
                    self.exclusions(merged),
                )
                self.assertEqual(self.analysed_out(merged), sorted(self.generated()))

    def test_an_existing_file_keeps_the_organisation_of_its_repository(self):
        for repository in ("victron-venus/dbus-mqtt-battery", "4alvit/solar-forecast-langgraph"):
            owner = repository.partition("/")[0]
            config = consumer_config(repository)
            with self.subTest(repository=repository):
                directory = self.checkout(config, repository=repository)
                merged = install_release.sonar_configuration(
                    directory, self.generated()
                )[".sonarcloud.properties"]
                self.assertIn(f"sonar.organization={owner}", merged.splitlines())
                self.assertEqual(merged.count("sonar.organization="), 1)
                for line in config.splitlines():
                    if not line.startswith(
                        (install_release.SONAR_CPD_EXCLUSIONS, install_release.SONAR_EXCLUSIONS)
                    ):
                        self.assertIn(line, merged.splitlines())
                self.assertEqual(
                    self.analysed_out(merged),
                    sorted(DECLARED_ANALYSIS_EXCLUSIONS | set(self.generated())),
                )

    def test_a_stale_organisation_is_corrected_and_the_other_lines_are_kept(self):
        repository = "4alvit/dbus-service-template"
        stale = consumer_config(REPOSITORY)
        directory = self.checkout(stale, repository=repository)
        merged = install_release.sonar_configuration(
            directory, self.generated()
        )[".sonarcloud.properties"]
        self.assertIn("sonar.organization=4alvit", merged.splitlines())
        self.assertNotIn("sonar.organization=victron-venus", merged.splitlines())
        self.assertEqual(merged.count("sonar.organization="), 1)
        for line in stale.splitlines():
            if not line.startswith(
                (
                    install_release.SONAR_CPD_EXCLUSIONS,
                    install_release.SONAR_EXCLUSIONS,
                    "sonar.organization=",
                )
            ):
                self.assertIn(line, merged.splitlines())
        self.assertEqual(
            self.analysed_out(merged),
            sorted(DECLARED_ANALYSIS_EXCLUSIONS | set(self.generated())),
        )

    def test_a_consumer_that_declares_its_own_exclusions_keeps_them(self):
        config = consumer_config(REPOSITORY) + "sonar.cpd.exclusions=**/migrations/**\n"
        directory = self.checkout(config)
        merged = install_release.sonar_configuration(
            directory, self.generated()
        )[".sonarcloud.properties"]
        self.assertIn("**/migrations/**", merged)
        self.assertIn("scripts/async_process.py", merged)
        self.assertEqual(merged.count(install_release.SONAR_CPD_EXCLUSIONS), 1)

    def test_the_merge_is_idempotent_across_renders(self):
        directory = self.checkout(consumer_config(REPOSITORY))
        first = install_release.sonar_configuration(directory, self.generated())
        (directory / ".sonarcloud.properties").write_text(first[".sonarcloud.properties"])
        second = install_release.sonar_configuration(directory, self.generated())
        self.assertEqual(first, second)

    def test_the_created_file_is_idempotent_across_renders(self):
        directory = self.checkout(repository="4alvit/dbus-service-template")
        first = install_release.sonar_configuration(directory, self.generated())
        (directory / ".sonarcloud.properties").write_text(first[".sonarcloud.properties"])
        second = install_release.sonar_configuration(directory, self.generated())
        self.assertEqual(first, second)

    def test_a_sonar_project_properties_file_is_used_when_present(self):
        directory = self.checkout(
            consumer_config(REPOSITORY), name="sonar-project.properties"
        )
        rendered = install_release.sonar_configuration(directory, self.generated())
        self.assertEqual(tuple(rendered), ("sonar-project.properties",))
        self.assertIn("scripts/async_process.py", rendered["sonar-project.properties"])

    def test_the_analysis_exclusion_set_is_the_render_record(self):
        directory = self.checkout(repository="4alvit/dbus-service-template")
        files = self.generated()
        merged = install_release.sonar_configuration(directory, files)[
            ".sonarcloud.properties"
        ]
        record = json.loads(
            install_release.render_record(files, revision="a" * 40, channel="stable")
        )
        self.assertEqual(self.analysed_out(merged), sorted(record["files"]))
        self.assertNotIn(install_release.RENDER_RECORD_PATH, self.analysed_out(merged))

    def test_a_hand_written_file_in_a_rendered_directory_stays_analysed(self):
        directory = self.checkout(repository="4alvit/dbus-service-template")
        merged = install_release.sonar_configuration(
            directory, self.generated()
        )[".sonarcloud.properties"]
        self.assertIn("scripts/async_process.py", self.analysed_out(merged))
        self.assertNotIn("scripts/consumer_only.py", self.analysed_out(merged))
        self.assertNotIn("scripts/**", self.analysed_out(merged))
        self.assertNotIn("scripts/*", self.analysed_out(merged))

    def test_the_toolkit_itself_never_excludes_its_own_sources(self):
        directory = self.checkout(consumer_config(REPOSITORY))
        (directory / install_release.POLICY_FILE).write_text(
            json.dumps(json.loads((TOOLKIT / install_release.POLICY_FILE).read_text()))
        )
        self.assertFalse(install_release.is_consumer(directory))


if __name__ == "__main__":
    unittest.main()
