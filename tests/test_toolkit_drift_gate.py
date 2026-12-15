"""A declared drift gate is generated, called, and hand edits to it are drift."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "drift_gate_installer", ROOT / "scripts/install_release.py"
)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

GATE = ".github/workflows/toolkit-drift.yml"
ADAPTER = """name: CI
on: {workflow_call: {}}
permissions: {contents: read}
jobs:
  tests:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: python3 -m pytest
"""


class ToolkitDriftGateTests(unittest.TestCase):
    """The canonical check ships as a rendered file, not as a hand copy."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.policy = {
            "repository": "owner/repo",
            "mode": "validation-only",
            "visibility": "public",
            "single_entry_ci": True,
            "validation_workflows": ["ci.yml"],
        }
        self.write(".github/workflows/ci.yml", ADAPTER)
        self.write_policy()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def write_policy(self):
        self.write(".release-policy.json", json.dumps(self.policy, indent=2) + "\n")

    def declared(self, *validators):
        self.policy["validation_workflows"] = list(validators)
        self.write_policy()
        return installer.render(self.root)

    def test_a_declared_gate_is_the_canonical_example(self):
        files = self.declared("ci.yml", "toolkit-drift.yml")
        canonical = (ROOT / "docs/examples/toolkit-drift.yml").read_text()
        # This fixture records under `provenance` (no versioning block), so the gate
        # is canonical except for the single line that reads the record.
        self.assertEqual(files[GATE], installer.drift_workflow(self.policy))
        rendered = files[GATE].splitlines()
        expected = canonical.splitlines()
        self.assertEqual(len(rendered), len(expected))
        differing = [(a, b) for a, b in zip(rendered, expected) if a != b]
        self.assertEqual(len(differing), 1)
        self.assertIn('record.get("provenance")', differing[0][0])

    def test_the_gate_calls_the_generated_workflow_without_sarif_rights(self):
        files = self.declared("ci.yml", "toolkit-drift.yml")
        gate = yaml.safe_load(files[".github/workflows/quality-gate.yml"])
        jobs = [job for job in gate["jobs"].values()
                if job.get("uses") == "./" + GATE]
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0]["permissions"],
                         {"contents": "read", "actions": "write"})
        self.assertIn("scope", jobs[0]["needs"])

    def test_an_undeclared_gate_is_not_rendered(self):
        files = self.declared("ci.yml")
        self.assertNotIn(GATE, files)

    def test_the_toolkits_own_tree_is_checked_by_its_own_renderer(self):
        # The toolkit repository is the source its record names, so it proves its
        # tree against this checkout's renderer rather than a checkout of the record.
        policy = json.loads((ROOT / ".release-policy.json").read_text())
        gate = installer.drift_workflow(policy)
        self.assertEqual(gate, (ROOT / GATE).read_text())
        self.assertIn('python3 scripts/install_release.py "$GITHUB_WORKSPACE" '
                      "--vendored-check --check", gate)
        self.assertNotIn(".toolkit", gate)

    def test_a_consumer_keeps_the_recorded_revision_checkout(self):
        gate = installer.drift_workflow(self.policy)
        self.assertIn("ref: ${{ steps.revision.outputs.revision }}", gate)
        self.assertIn("python3 .toolkit/scripts/install_release.py", gate)

    def test_the_source_tree_is_not_proven_against_its_own_record(self):
        with (
            mock.patch.object(installer, "require_record_matches_workflows"),
            mock.patch.object(
                installer, "require_recorded_revision",
                side_effect=AssertionError("the source tree is not a consumer"),
            ),
        ):
            self.assertTrue(installer.check_vendored(ROOT))

    def test_a_consumer_is_proven_against_its_record(self):
        with (
            mock.patch.object(installer, "require_record_matches_workflows"),
            mock.patch.object(
                installer, "require_recorded_revision",
                side_effect=ValueError("recorded revision differs"),
            ) as recorded,
        ):
            with self.assertRaisesRegex(ValueError, "recorded revision differs"):
                installer.check_vendored(self.root)
            recorded.assert_called_once()

    def test_a_hand_edit_to_the_generated_gate_is_drift(self):
        files = self.declared("ci.yml", "toolkit-drift.yml")
        for name, content in files.items():
            self.write(name, content)
        self.assertEqual(
            installer.compare_or_write(self.root, installer.render(self.root), True), []
        )
        self.write(GATE, files[GATE] + "\n# hand edit\n")
        self.assertEqual(
            installer.compare_or_write(self.root, installer.render(self.root), True),
            [GATE],
        )


if __name__ == "__main__":
    unittest.main()
