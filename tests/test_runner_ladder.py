"""Keep the shared runner ladder able to fail over inside one run."""

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LADDER = ROOT / ".github/workflows/runner-ladder.yml"
TIERS = ["ladder-runcloud", "ladder-github-hosted", "ladder-blacksmith", "ladder-self-hosted"]


class RunnerLadderTests(unittest.TestCase):
    def setUp(self):
        self.text = LADDER.read_text()
        self.workflow = yaml.load(self.text, Loader=yaml.BaseLoader)

    def test_every_tier_exists_and_never_fails_the_run_by_itself(self):
        jobs = self.workflow["jobs"]
        for tier in TIERS:
            self.assertIn(tier, jobs)
            self.assertEqual(jobs[tier].get("continue-on-error"), "true", tier)

    def test_tier_names_are_static(self):
        # A skipped job keeps the uninterpolated template, so a job name built
        # from inputs resolves differently per tier. The gate looks tiers up by
        # name and would wait forever on a name that never appears that way.
        for tier in TIERS + ["ladder-run-closer"]:
            name = self.workflow["jobs"][tier]["name"]
            self.assertNotIn("${{", name, tier)
            self.assertTrue(name.startswith("Runner ladder"), tier)

    def test_gate_looks_up_the_static_tier_names_by_suffix(self):
        # A nested call prefixes the published name with the caller chain
        # ("CI / Runner ladder (github-hosted)"), so an equality lookup never
        # matches and the gate waits on a tier that already succeeded.
        steps = self.workflow["jobs"]["ladder-gate"]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        for tier in TIERS:
            name = self.workflow["jobs"][tier]["name"]
            self.assertIn('"%s"' % name, script, tier)
        self.assertIn("endswith", script)
        self.assertNotIn('jobs.get(name)', script)

    def test_gate_is_the_only_job_that_owns_the_check_name(self):
        jobs = self.workflow["jobs"]
        gate = jobs["ladder-gate"]
        self.assertEqual(gate["name"], "${{ inputs.gate-name }}")
        for tier in TIERS:
            self.assertNotEqual(jobs[tier]["name"], "${{ inputs.gate-name }}", tier)

    def test_no_tier_waits_on_a_tier_that_can_stay_queued(self):
        jobs = self.workflow["jobs"]
        # The gate must not use `needs` on hosted/blacksmith/self-hosted: a job
        # that never gets a runner stays queued forever and would hang the run.
        self.assertEqual(jobs["ladder-gate"]["needs"], ["ladder-runcloud"])
        self.assertNotIn("ladder-github-hosted", jobs["ladder-gate"]["needs"])

    def test_gate_reads_tier_conclusions_from_the_api(self):
        steps = self.workflow["jobs"]["ladder-gate"]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        self.assertIn("actions/runs", script)
        self.assertIn("conclusion", script)
        self.assertIn("gate-name", self.text)

    def test_gate_and_closer_run_where_the_chain_can_always_start(self):
        for job in ("ladder-gate", "ladder-run-closer"):
            runner = self.workflow["jobs"][job]["runs-on"]
            self.assertIn("CI_RUNNER_CLOUD_LABELS", runner, job)
            self.assertIn("ubuntu-24.04", runner, job)

    def test_closer_cancels_tiers_left_without_a_runner(self):
        steps = self.workflow["jobs"]["ladder-run-closer"]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        self.assertIn("/cancel", script)

    def test_self_hosted_tier_needs_an_explicit_pool_and_a_declared_mode(self):
        job = self.workflow["jobs"]["ladder-self-hosted"]
        self.assertIn("CI_RUNNER_LABELS", job["runs-on"])
        self.assertIn("private-runner-not-configured", job["runs-on"])
        self.assertIn("CI_RUNNER_MODE", job["if"])

    def test_optional_tiers_are_skipped_when_their_label_is_unset(self):
        jobs = self.workflow["jobs"]
        self.assertIn("CI_RUNNER_CLOUD_LABELS", jobs["ladder-runcloud"]["if"])
        self.assertIn("CI_RUNNER_BLACKSMITH_LABELS", jobs["ladder-blacksmith"]["if"])

    def test_suite_is_a_parameter_so_one_definition_serves_every_repository(self):
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["suite-command"]["required"], "true")
        body = "\n".join(line for line in self.text.splitlines()
                         if not line.lstrip().startswith("#"))
        self.assertNotIn("scripts/ci.sh", body)

    def test_declared_permissions_cover_what_callers_grant_and_the_gate_needs(self):
        # A caller passing a permission this workflow does not declare is
        # rejected before any job starts: `startup_failure` with no jobs, which
        # reads like a broken workflow and is invisible in the caller's logs.
        declared = self.workflow["permissions"]
        self.assertEqual(declared["contents"], "read")
        self.assertIn("actions", declared)
        self.assertEqual(declared["actions"], "write")

    def test_every_action_reference_is_pinned_to_a_full_commit(self):
        # Only job/step keys count: the header comment shows a calling example.
        used = [line.split("uses:", 1)[1].split()[0]
                for line in self.text.splitlines() if line.strip().startswith(("- uses:", "uses:"))]
        for reference in used:
            if reference.startswith("./"):
                continue
            self.assertRegex(reference, r"@[0-9a-f]{40}$", reference)


if __name__ == "__main__":
    unittest.main()
