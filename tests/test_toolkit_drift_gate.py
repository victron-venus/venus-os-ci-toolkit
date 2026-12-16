"""A declared drift gate is generated, called, and hand edits to it are drift."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import test_vendor_workflows as fixtures

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "drift_gate_installer", ROOT / "scripts/install_release.py"
)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

GATE = ".github/workflows/toolkit-drift.yml"
BUNDLES = "Compare the vendored bundles with the recorded toolkit revision"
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

    def test_the_gate_compares_the_vendored_bundles_on_the_pull_request(self):
        """The pin wave's own pull request runs the bundle renderer, not only CI after it."""
        gate = yaml.safe_load(self.declared("ci.yml", "toolkit-drift.yml")[GATE])
        steps = gate["jobs"]["release-distribution"]["steps"]
        self.assertEqual(steps[-1]["name"], BUNDLES, "the bundle comparison runs last")
        self.assertIn(
            'python3 .toolkit/scripts/vendor_workflows.py "$GITHUB_WORKSPACE"'
            " --toolkit-repository .toolkit --check", steps[-1]["run"])
        self.assertIn(".github/ci-toolkit-workflows.lock.json", steps[-1]["run"],
                      "a repository that pins remotely names why it vendored nothing")

    def test_the_toolkits_own_gate_does_not_compare_its_own_bundles(self):
        policy = json.loads((ROOT / ".release-policy.json").read_text())
        gate = installer.drift_workflow(policy)
        self.assertNotIn("vendor_workflows", gate,
                         "the toolkit is the source every bundle is rendered from")
        self.assertEqual(gate, (ROOT / GATE).read_text())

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


class VendoredBundleGateTests(fixtures.Fixture, unittest.TestCase):
    """Run the step a pin wave's pull request executes, against a real tree."""

    def pinned_renderer(self):
        """The toolkit checkout the gate runs: the renderer its record pins."""
        (self.source / "scripts").mkdir(exist_ok=True)
        for name in ("vendor_workflows.py", "runner_selection.py", "release_validation.py",
                     "runner_tiers.py"):
            shutil.copy(ROOT / "scripts" / name, self.source / "scripts" / name)

    def gate_command(self):
        gate = yaml.safe_load(installer.drift_workflow({"repository": "owner/repo"}))
        step = next(step for step in gate["jobs"]["release-distribution"]["steps"]
                    if step.get("name") == BUNDLES)
        return step["run"]

    def run_gate(self):
        return subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c",
             self.gate_command().replace(".toolkit", str(self.source))
                               .replace("python3", sys.executable)],
            cwd=self.consumer, capture_output=True, text=True,
            env={**os.environ, "GITHUB_WORKSPACE": str(self.consumer)},
        )

    def test_the_gate_refuses_a_table_missing_the_revision_about_to_be_pinned(self):
        self.pinned_renderer()
        self.apply()
        self.table()
        refused = self.run_gate()
        self.assertNotEqual(refused.returncode, 0, refused.stdout + refused.stderr)
        self.assertIn(".github/scripts/test_renovate_merge_base.py", refused.stderr)
        self.assertIn(self.revision, refused.stderr)
        self.apply()
        passed = self.run_gate()
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)

    def test_the_gate_says_why_a_remotely_pinned_tree_has_no_bundles(self):
        ran = self.run_gate()
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("pins the toolkit remotely", ran.stdout)


if __name__ == "__main__":
    unittest.main()
