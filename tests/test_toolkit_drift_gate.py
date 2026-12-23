"""A declared drift gate is generated, called, and hand edits to it are drift."""

import contextlib
import importlib.util
import io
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
        # The canonical check reads `versioning`, `provenance` or the vendored lock
        # itself, so a hosted consumer gets it byte for byte whatever it records.
        self.assertEqual(files[GATE], canonical)
        self.assertEqual(files[GATE], installer.drift_workflow(self.policy))

    def test_the_workflow_call_variant_the_quality_gate_calls_asks_for_the_control_lane(self):
        """A bare hosted label leaves the check unrunnable the moment minutes run out.

        Only the standalone variant was rewritten to the control lane, so on the
        six carriers whose quality gate calls this `workflow_call` variant
        (`alvit-meet`, `house-fiber-atlas`, `claude-harness`, `ruview-home-sensing`,
        `speeddial-private`, `home-floorplan-3d`) the drift check resolved to
        `ubuntu-latest`, failed at scheduling with a billing annotation and
        reported a red check with `runner_name: ""` — so their CI gate concluded on
        a job that never ran.
        """
        rendered = self.declared("ci.yml", "toolkit-drift.yml")[GATE]
        job = yaml.safe_load(rendered)["jobs"]["release-distribution"]
        self.assertEqual(
            "${{ fromJSON(vars.CI_RUNNER_CONTROL_LABELS || '[\"ubuntu-24.04\"]') }}",
            job["runs-on"])
        self.assertNotIn("runs-on: ubuntu-latest", rendered)
        self.assertNotIn("runs-on: ubuntu-24.04", rendered)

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


class SelfHostedGateTests(unittest.TestCase):
    """A `self-hosted` consumer renders the gate it declares, with its own triggers."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write("scripts/ci.sh", "exit 0\n")
        self.write(".github/workflows/ci.yml", ADAPTER)
        self.policy = {
            "repository": "owner/repo",
            "mode": "validation-only",
            "visibility": "private",
            "ci_execution": "self-hosted",
            "local_checks": ["scripts/ci.sh"],
            "validation_workflows": ["ci.yml", "toolkit-drift.yml"],
        }
        self.write(".release-policy.json", json.dumps(self.policy, indent=2) + "\n")

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def test_the_declared_gate_is_rendered_and_stays_rendered(self):
        files = installer.render(self.root)
        self.assertIn(GATE, files, "self-hosted mode renders no gate to call it")
        # A push is not a duplicate of the pull request: this tree has no gate and
        # no release pipeline to ask the branch question later, so the drift check
        # is the only place `main` can be answered at all.
        self.assertIn(
            "on:\n  pull_request:\n    branches: [main]\n"
            "  push:\n    branches: [main]\n  workflow_dispatch:\n",
            files[GATE],
        )
        self.assertNotIn("\n  workflow_call:", files[GATE], "nothing generated calls it here")
        for name, content in files.items():
            self.write(name, content)
        self.assertEqual(
            installer.compare_or_write(self.root, installer.render(self.root), True), []
        )

    def test_only_the_triggers_differ_from_the_canonical_check(self):
        """Both variants stand on the same lane, so the two can no longer disagree."""
        gate = yaml.safe_load(installer.render(self.root)[GATE])
        canonical = yaml.safe_load((ROOT / "docs/examples/toolkit-drift.yml").read_text())
        self.assertEqual(gate["permissions"], canonical["permissions"])
        self.assertEqual(gate["jobs"]["release-distribution"],
                         canonical["jobs"]["release-distribution"],
                         "same job, runner, steps, timeouts and commands")

    def test_the_gate_runs_on_the_control_lane_not_a_budget_it_could_lose(self):
        """A self-hosted budget can stand hosted compute down; the gate must still start."""
        rendered = installer.render(self.root)[GATE]
        self.assertIn(
            "runs-on: ${{ fromJSON(vars.CI_RUNNER_CONTROL_LABELS || '[\"ubuntu-24.04\"]') }}",
            rendered,
        )
        self.assertNotIn("runs-on: ubuntu-latest", rendered)

    def test_an_undeclared_gate_is_still_not_written(self):
        self.policy["validation_workflows"] = ["ci.yml"]
        self.write(".release-policy.json", json.dumps(self.policy, indent=2) + "\n")
        self.assertNotIn(GATE, installer.render(self.root))


class GateRevisionTests(unittest.TestCase):
    """The gate finds the revision wherever a repository actually records it."""

    LOCK = ".github/ci-toolkit-workflows.lock.json"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def policy(self, record):
        body = {"repository": "owner/repo", "mode": "validation-only", "visibility": "private"}
        body.update(record)
        self.write(".release-policy.json", json.dumps(body))

    def lock(self, *revisions):
        self.write(self.LOCK, json.dumps({"schema": 1, "calls": {}, "local": {}, "files": {
            f".github/workflows/toolkit-x-{revision}.yml":
                {"sha256": "0" * 64, "source_path": ".github/workflows/x.yml",
                 "source_sha": revision}
            for revision in revisions
        }}))

    def read_revision(self):
        gate = yaml.safe_load(installer.drift_workflow({"repository": "owner/repo"}))
        step = next(step for step in gate["jobs"]["release-distribution"]["steps"]
                    if step.get("name") == "Read the recorded toolkit revision")
        output = self.root / "output"
        ran = subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
            cwd=self.root, capture_output=True, text=True,
            env={**os.environ, "GITHUB_OUTPUT": str(output)},
        )
        return ran

    def test_a_versioned_policy_still_supplies_the_revision(self):
        self.policy({"versioning": {"toolkit_revision": "a" * 40}})
        ran = self.read_revision()
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual((self.root / "output").read_text(), "revision=" + "a" * 40 + "\n")

    def test_a_provenance_policy_supplies_the_revision(self):
        self.policy({"provenance": {"toolkit_revision": "b" * 40}})
        ran = self.read_revision()
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertIn("revision=" + "b" * 40, (self.root / "output").read_text())

    def test_the_vendored_lock_supplies_the_revision_a_policy_does_not_record(self):
        # The self-hosted shape: a policy that names no revision at all.
        self.policy({"ci_execution": "self-hosted"})
        self.lock("c" * 40)
        ran = self.read_revision()
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertIn("revision=" + "c" * 40, (self.root / "output").read_text())

    def test_a_policy_less_vendor_takes_its_revision_from_the_lock(self):
        # The alvit-meet shape: bundles and a lock, no policy anywhere.
        self.lock("d" * 40)
        ran = self.read_revision()
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertIn("revision=" + "d" * 40, (self.root / "output").read_text())

    def test_a_tree_that_records_no_revision_at_all_fails_loudly(self):
        self.policy({})
        ran = self.read_revision()
        self.assertNotEqual(ran.returncode, 0)
        self.assertIn("lock.json to read one from", ran.stderr)

    def test_a_lock_naming_two_revisions_is_refused_rather_than_guessed(self):
        self.policy({})
        self.lock("e" * 40, "f" * 40)
        ran = self.read_revision()
        self.assertNotEqual(ran.returncode, 0)
        self.assertIn("more than one toolkit revision", ran.stderr)


class PolicyLessVendorTests(unittest.TestCase):
    """A repository that vendors the toolkit without a policy is judged by its guard."""

    def test_the_renderer_step_states_what_it_compares(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / ".github/workflows").mkdir(parents=True)
        (root / ".github/ci-toolkit-workflows.lock.json").write_text(json.dumps(
            {"schema": 1, "calls": {}, "local": {}, "files": {}}))
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            files = installer.check_vendored(root)
        # No gate, no record and no release client - and something to compare all the
        # same: a tree with no policy is still a tree an agent commits to.
        self.assertEqual(files, installer.agent_guard_files(root))
        self.assertIn("outside the release standard", printed.getvalue())
        self.assertIn("agent guard", printed.getvalue())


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
