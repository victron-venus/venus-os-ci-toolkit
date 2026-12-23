"""Exercise the gate's cancellation policy where it composes a macOS acceptance lane.

A macOS leg has no ladder tier behind it and can wait most of an hour for a
hosted image, so a superseded run that cancels it spends that leg's whole
progress - its place in the queue - and the replacement starts at the back.
These cases pin the rendered policy, and pin that the gate still requires every
validator's own result so the protection cannot hide a regression.
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "install_release", ROOT / "scripts/install_release.py"
)
assert SPEC is not None
assert SPEC.loader is not None
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

CANCEL_STALE_PRS = "${{ github.event_name == 'pull_request' }}"


class MacosAcceptanceLaneTests(unittest.TestCase):
    """A gate that composes a macOS lane never cancels a run in progress."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workflows = self.root / ".github/workflows"
        self.workflows.mkdir(parents=True)
        self.policy = {
            "repository": "owner/repo",
            "mode": "release",
            "validation_workflows": ["ci.yml"],
        }

    def validator(self, job):
        """Write one callable validator whose single job runs where `job` says."""
        document = {
            "on": {"workflow_call": {}},
            "permissions": {"contents": "read"},
            "jobs": {"validate": {**job, "steps": [{"run": "true"}]}},
        }
        (self.workflows / "ci.yml").write_text(yaml.safe_dump(document))
        return installer.quality(self.policy, self.root)

    def gate(self, workflow):
        """The rendered gate job and the workflow-level concurrency block."""
        return workflow["concurrency"], workflow["jobs"]["gate"]

    def assert_never_cancels(self, concurrency, gate):
        """The lane keeps its queue position and the gate still judges everything."""
        self.assertIs(concurrency["cancel-in-progress"], False)
        self.assertEqual(concurrency["group"].startswith("quality-${{ github.event_name }}-"), True)
        self.assertEqual(gate["if"], "${{ always() }}")
        self.assertIn("check-0", gate["needs"])

    def test_a_named_image_never_cancels_in_progress(self):
        concurrency, gate = self.gate(self.validator({"runs-on": "macos-15"}))
        self.assert_never_cancels(concurrency, gate)

    def test_a_matrix_value_names_the_lane(self):
        """A label chosen by matrix is still a macOS lane."""
        concurrency, gate = self.gate(
            self.validator(
                {
                    "runs-on": "${{ matrix.os }}",
                    "strategy": {
                        "fail-fast": False,
                        "matrix": {"os": ["ubuntu-latest", "macos-26-intel"]},
                    },
                }
            )
        )
        self.assert_never_cancels(concurrency, gate)

    def test_an_expression_naming_the_image_counts(self):
        """A `fromJSON` image table is where several trees keep the label."""
        runner = "${{ fromJSON('{\"arm\":\"macos-15\",\"x64\":\"ubuntu-24.04\"}')[inputs.arch] }}"
        concurrency, gate = self.gate(self.validator({"runs-on": runner}))
        self.assert_never_cancels(concurrency, gate)

    def test_a_linux_only_gate_keeps_cancelling_stale_pull_requests(self):
        concurrency, gate = self.gate(self.validator({"runs-on": "ubuntu-24.04"}))
        self.assertEqual(concurrency["cancel-in-progress"], CANCEL_STALE_PRS)
        self.assertEqual(gate["if"], "${{ always() }}")

    def test_a_tree_without_a_validator_directory_keeps_its_policy(self):
        """The toolkit renders itself from a policy whose bytes are elsewhere."""
        workflow = installer.quality(self.policy)
        self.assertEqual(
            workflow["concurrency"]["cancel-in-progress"], CANCEL_STALE_PRS
        )

    def test_the_rendered_file_carries_the_policy(self):
        """What is written, not just what is built, decides how the run behaves."""
        text = installer.dump_gate(self.validator({"runs-on": "macos-15"}))
        loaded = yaml.load(text, Loader=installer.WorkflowLoader)
        self.assertIs(loaded["concurrency"]["cancel-in-progress"], False)


if __name__ == "__main__":
    unittest.main()
