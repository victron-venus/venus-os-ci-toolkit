"""The entry point's static guarantees: what a run can and cannot be told to execute.

The job graph is pinned by the consumer, so these properties are the ones a consumer is
trusting when it holds a constant SHA. They are asserted here rather than reviewed by eye
because a single unpinned `uses:` or a `${{ }}` inside a shell line reopens the hole the
entry point exists to close.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / ".github" / "workflows" / "entry.yml"
ACTION = ROOT / "actions" / "toolkit-entry" / "action.yml"
SHA = re.compile(r"[0-9a-f]{40}")
INTERPOLATION = re.compile(r"\$\{\{\s*(inputs|secrets|github\.event\.pull_request)\.")


def steps(node):
    """Yield every step mapping in a workflow or composite action document."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "steps" and isinstance(value, list):
                for step in value:
                    if isinstance(step, dict):
                        yield step
            else:
                yield from steps(value)
    elif isinstance(node, list):
        for item in node:
            yield from steps(item)


def mappings(node):
    """Yield every mapping in a document, so job-level `uses:` and `secrets:` are seen too."""
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from mappings(value)
    elif isinstance(node, list):
        for item in node:
            yield from mappings(item)


def document(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


class EntryWorkflow(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = document(ENTRY)
        self.steps = list(steps(self.workflow))
        self.every = list(mappings(self.workflow))
        self.calls = [entry for entry in self.every if "uses" in entry]

    def test_every_reference_is_pinned_to_a_commit(self) -> None:
        for call in self.calls:
            reference = call["uses"]
            if reference.startswith("./"):
                continue
            self.assertRegex(reference, r"@[0-9a-f]{40}$", reference)

    def test_the_only_unpinned_reference_is_a_relative_nested_call(self) -> None:
        relative = [call["uses"] for call in self.calls if call["uses"].startswith("./")]
        self.assertEqual(sorted(relative), ["./.github/workflows/auto-approve-reusable.yml",
                                            "./.github/workflows/auto-merge.yml"])

    def test_no_step_interpolates_an_input_into_a_shell_line(self) -> None:
        for step in self.steps:
            script = step.get("run")
            if script is None:
                continue
            self.assertIsNone(INTERPOLATION.search(script), step.get("name", script[:60]))

    def test_inputs_reach_the_shell_through_the_environment(self) -> None:
        environment = {key for step in self.steps for key in (step.get("env") or {})}
        self.assertIn("CHANNEL", environment)
        self.assertIn("MODE", environment)

    def test_required_inputs_and_tasks_are_declared(self) -> None:
        inputs = self.workflow[True]["workflow_call"]["inputs"]
        self.assertEqual(inputs["task"]["type"], "string")
        self.assertTrue(inputs["task"]["required"])
        self.assertEqual(inputs["channel"]["default"], "stable")
        self.assertEqual(
            inputs["toolkit-repository"]["default"], "victron-venus/venus-os-ci-toolkit"
        )

    def test_secrets_are_declared_before_they_are_forwarded(self) -> None:
        declared = self.workflow[True]["workflow_call"]["secrets"]
        self.assertEqual(set(declared), {"BOT_PAT", "APPROVAL_PAT"})
        calls = [entry for entry in self.every if "uses" in entry]
        forwarded = {name for entry in calls for name in (entry.get("secrets") or {})}
        self.assertEqual(forwarded, {"BOT_PAT", "APPROVAL_PAT"})
        for entry in calls:
            for name, value in (entry.get("secrets") or {}).items():
                self.assertIn(f"secrets.{name}", value)

    def test_the_nested_calls_receive_every_declared_input(self) -> None:
        merge = next(step for step in self.calls if step["uses"].endswith("auto-merge.yml"))
        implementation = document(ROOT / ".github" / "workflows" / "auto-merge.yml")
        declared = set(implementation[True]["workflow_call"]["inputs"])
        self.assertEqual(set(merge["with"]), declared)

    def test_each_task_is_gated_by_its_own_job(self) -> None:
        jobs = self.workflow["jobs"]
        self.assertEqual(set(jobs), {"resolve", "contracts", "approve", "merge"})
        self.assertEqual(jobs["contracts"]["if"], "inputs.task == 'contracts'")
        self.assertEqual(jobs["approve"]["if"], "inputs.task == 'approve'")
        self.assertEqual(jobs["merge"]["if"], "inputs.task == 'merge'")
        self.assertEqual(jobs["contracts"]["needs"], "resolve")

    def test_the_automation_jobs_do_not_depend_on_the_channel(self) -> None:
        jobs = self.workflow["jobs"]
        for name in ("approve", "merge"):
            self.assertNotIn("needs", jobs[name], name)
        self.assertEqual(
            jobs["resolve"]["if"], "inputs.task == 'verify' || inputs.task == 'contracts'"
        )

    def test_the_verified_revision_is_a_job_output(self) -> None:
        outputs = self.workflow["jobs"]["resolve"]["outputs"]
        self.assertEqual(outputs["revision"], "${{ steps.verify.outputs.revision }}")
        self.assertEqual(outputs["version"], "${{ steps.verify.outputs.version }}")

    def test_the_payload_job_checks_out_the_verified_revision_and_asserts_it(self) -> None:
        contracts = self.workflow["jobs"]["contracts"]
        payload = next(step for step in contracts["steps"] if step.get("name") == "Check out the payload at the verified revision")
        self.assertEqual(payload["with"]["ref"], "${{ needs.resolve.outputs.revision }}")
        assertion = next(step for step in contracts["steps"] if step.get("name") == "Require the verified revision")
        self.assertEqual(assertion["env"]["VERIFIED"], "${{ needs.resolve.outputs.revision }}")
        self.assertIn("rev-parse HEAD", assertion["run"])

    def test_every_declared_default_matches_its_declared_type(self) -> None:
        inputs = self.workflow[True]["workflow_call"]["inputs"]
        for name, spec in inputs.items():
            if "default" not in spec:
                continue
            self.assertIsNotNone(spec["default"], f"{name} default is null")
            if spec["type"] == "string":
                self.assertIsInstance(spec["default"], str, f"{name} default is {spec['default']!r}")
            if spec["type"] == "boolean":
                self.assertIsInstance(spec["default"], bool, f"{name} default is {spec['default']!r}")

    def test_the_policy_is_read_from_the_trusted_revision(self) -> None:
        resolve = self.workflow["jobs"]["resolve"]
        policy = next(step for step in resolve["steps"] if step.get("name") == "Check out the policy from the trusted revision")
        self.assertEqual(policy["with"]["ref"], "${{ github.event.pull_request.base.sha || github.sha }}")
        self.assertEqual(policy["with"]["path"], ".policy")
        verify = next(step for step in resolve["steps"] if step.get("id") == "verify")
        self.assertIn("--policy", verify["run"])
        self.assertIn("--policy-fallback", verify["run"])
        self.assertIn("--toolkit-repository", verify["run"])

    def test_the_verification_job_reads_the_consumer_policy_and_the_channel(self) -> None:
        resolve = next(step for step in self.steps if step.get("id") == "verify")
        self.assertIn("entry/resolve.py", resolve["run"])
        self.assertIn("--consumer", resolve["run"])
        self.assertIn("--toolkit", resolve["run"])


class CompositeAction(unittest.TestCase):
    def setUp(self) -> None:
        self.action = document(ACTION)
        self.steps = list(steps(self.action))

    def test_every_reference_is_pinned_to_a_commit(self) -> None:
        for step in mappings(self.action):
            if "uses" in step:
                self.assertRegex(step["uses"], r"@[0-9a-f]{40}$", step["uses"])

    def test_every_script_step_declares_a_shell(self) -> None:
        for step in self.steps:
            if "run" in step:
                self.assertIn("shell", step, step.get("name"))

    def test_no_step_interpolates_an_input_into_a_shell_line(self) -> None:
        for step in self.steps:
            script = step.get("run")
            if script is not None:
                self.assertIsNone(INTERPOLATION.search(script), step.get("name", script[:60]))

    def test_every_input_default_is_a_string(self) -> None:
        for name, spec in self.action["inputs"].items():
            if "default" in spec:
                self.assertIsInstance(spec["default"], str, f"{name} default is {spec['default']!r}")

    def test_it_runs_the_same_verifier_and_checkers_as_the_workflow(self) -> None:
        joined = "\n".join(step.get("run", "") for step in self.steps)
        self.assertIn("entry/resolve.py", joined)
        self.assertIn("entry/contracts.py", joined)
        self.assertIn("entry/install-actionlint.sh", joined)


if __name__ == "__main__":
    unittest.main()
