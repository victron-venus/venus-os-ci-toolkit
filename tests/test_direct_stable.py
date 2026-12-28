"""Contracts for the explicit direct-stable release path.

A direct stable dispatch builds and publishes stable without an RC, fuzz
campaign or validation matrix. The checks call is skipped, the gate expects
exactly that skip and records the bypassed validation legs, and the publisher
refuses to proceed without the gate's exact bypass record.
"""

from __future__ import annotations

import json
import unittest

from rendered_gate import RenderedGateCase
from test_change_aware_workflows import job_runs

import install_release  # noqa: E402

REPOSITORY = "open-ott-play/ottplay-foss"
RUN = "60000000001"
BYPASSED = (
    f"bypassed: 6 ({REPOSITORY}#checks/scope, {REPOSITORY}#checks/attribution, "
    f"{REPOSITORY}#checks/agent-config, {REPOSITORY}#checks/check-0, "
    f"{REPOSITORY}#checks/workflow-contracts, {REPOSITORY}#checks/release-contracts)"
)

POLICY = {
    "repository": REPOSITORY,
    "mode": "release",
    "visibility": "public",
    "default_branch": "main",
    "single_entry_ci": True,
    "validation_workflows": ["ci.yml"],
    "versioning": {
        "schema": 1,
        "promotion": "promote-bytes",
        "files": [{"path": "VERSION", "format": "text", "value": "package"}],
    },
    "release_notes": "CHANGELOG.md",
    "channel_validation_workflows": {"beta": ["beta-checks.yml"]},
    "fuzzing": {"toolkit_ref": "a" * 40},
    "build_secrets": ["SIGNING_KEY"],
    "sign_releases": True,
}

PROVEN_POLICY = {
    "repository": REPOSITORY,
    "mode": "release",
    "visibility": "public",
    "default_branch": "main",
    "validation_workflows": ["ci.yml"],
    "versioning": {
        "schema": 1,
        "promotion": "final-build",
        "files": [{"path": "VERSION", "format": "text", "value": "package"}],
    },
    "release_notes": "CHANGELOG.md",
}


def results(
    checks="skipped", build="success", sign="success", fuzz="skipped",
    prepare_result="success", prepare_outputs=None,
):
    outputs = {
        "status": "planned",
        "channel": "stable",
        "build": "true",
        "direct": "true",
        "bypassed": BYPASSED,
    }
    if prepare_outputs is not None:
        outputs = prepare_outputs
    return {
        "prepare": {"result": prepare_result, "outputs": outputs},
        "checks": {"result": checks, "outputs": {}},
        "build": {"result": build, "outputs": {}},
        "sign": {"result": sign, "outputs": {}},
        "fuzz": {"result": fuzz, "outputs": {}},
    }


class DirectStableWorkflowTests(unittest.TestCase):
    def workflow(self):
        return install_release.release(dict(POLICY))

    def test_direct_input_is_an_explicit_stable_only_boolean(self):
        inputs = self.workflow()["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["direct"]["type"], "boolean")
        self.assertIs(inputs["direct"]["default"], False)
        self.assertIs(inputs["direct"]["required"], False)
        self.assertIn("stable", inputs["direct"]["description"])
        self.assertIn("bypassing", inputs["direct"]["description"])

    def test_operator_guide_mentions_direct_stable_only_for_versioned_policies(self):
        self.assertIn("## Direct stable", install_release.operator_guide(dict(POLICY)))
        legacy = {
            "repository": REPOSITORY,
            "mode": "release",
            "visibility": "public",
            "default_branch": "main",
            "validation_workflows": ["ci.yml"],
        }
        self.assertNotIn("## Direct stable", install_release.operator_guide(legacy))

    def test_prepare_gate_and_publish_carry_the_bypass_record(self):
        jobs = self.workflow()["jobs"]
        self.assertEqual(jobs["prepare"]["outputs"]["direct"],
                         "${{ steps.metadata.outputs.direct }}")
        self.assertEqual(jobs["prepare"]["outputs"]["bypassed"],
                         "${{ steps.metadata.outputs.bypassed }}")
        self.assertEqual(jobs["gate"]["outputs"]["bypassed"],
                         "${{ steps.unevaluated.outputs.bypassed }}")
        profile = jobs["gate"]["steps"][0]
        self.assertEqual(profile["env"]["DIRECT"], "${{ needs.prepare.outputs.direct }}")
        self.assertEqual(profile["env"]["BYPASSED_LEGS"],
                         "${{ needs.prepare.outputs.bypassed }}")
        step = next(item for item in jobs["gate"]["steps"]
                    if item.get("id") == "unevaluated")
        self.assertEqual(step["env"]["BYPASSED"], "${{ steps.profile.outputs.bypassed }}")
        self.assertIn("bypassed=%s", step["run"])
        for name in ("candidate", "final"):
            publish = next(
                item for item in jobs[name]["steps"]
                if "BYPASSED_LEGS" in (item.get("env") or {})
            )
            self.assertEqual(publish["env"]["BYPASSED_LEGS"],
                             "${{ needs.gate.outputs.bypassed }}")

    def test_checks_skip_only_for_a_prepared_direct_stable(self):
        checks = self.workflow()["jobs"]["checks"]
        context = {"github": {"repository": REPOSITORY, "ref": "refs/heads/main"}}
        values = {
            "prepare": {"result": "success", "outputs": {
                "build": "true", "channel": "stable", "direct": "true"}},
            "proven": {"result": "success", "outputs": {"proven": "false"}},
        }
        self.assertFalse(job_runs(checks, values, **context))
        values["prepare"]["outputs"]["direct"] = "false"
        self.assertTrue(job_runs(checks, values, **context))
        values["prepare"] = {"result": "failure", "outputs": {}}
        self.assertTrue(job_runs(checks, values, **context))

    def test_build_runs_after_direct_skipped_checks_but_not_after_failure(self):
        build = self.workflow()["jobs"]["build"]
        context = {"github": {"repository": REPOSITORY, "ref": "refs/heads/main"}}
        values = {
            "prepare": {"result": "success", "outputs": {
                "build": "true", "channel": "stable", "direct": "true"}},
            "checks": {"result": "skipped"},
            "proven": {"result": "success", "outputs": {"proven": "false"}},
        }
        self.assertTrue(job_runs(build, values, **context))
        values["checks"]["result"] = "failure"
        self.assertFalse(job_runs(build, values, **context))
        values["checks"]["result"] = "skipped"
        values["prepare"]["outputs"]["direct"] = "false"
        self.assertFalse(job_runs(build, values, **context))

    def test_signer_runs_after_direct_skipped_checks_but_not_after_failure(self):
        sign = self.workflow()["jobs"]["sign"]
        context = {"github": {"repository": REPOSITORY, "ref": "refs/heads/main"}}
        values = {
            "prepare": {"result": "success", "outputs": {
                "build": "true", "channel": "stable", "direct": "true"}},
            "checks": {"result": "skipped"},
            "build": {"result": "success"},
            "fuzz": {"result": "skipped"},
        }
        self.assertTrue(job_runs(sign, values, **context))
        values["checks"]["result"] = "failure"
        self.assertFalse(job_runs(sign, values, **context))
        values["checks"]["result"] = "skipped"
        values["prepare"]["outputs"]["direct"] = "false"
        self.assertFalse(job_runs(sign, values, **context))
        values["prepare"]["outputs"]["direct"] = "true"
        values["build"]["result"] = "failure"
        self.assertFalse(job_runs(sign, values, **context))


class DirectStableGateTests(RenderedGateCase):
    REPOSITORY = REPOSITORY
    RUN = RUN

    def gate_script(self):
        workflow = install_release.release(dict(POLICY))
        step = next(step for step in workflow["jobs"]["gate"]["steps"]
                    if "Release blocked" in str(step.get("run") or ""))
        return step["run"]

    def run_gate(self, payload, direct="true", bypassed=BYPASSED):
        return self.run_script(self.gate_script(), [], {
            "RESULTS": json.dumps(payload),
            "DIRECT": direct,
            "BYPASSED_LEGS": bypassed,
            "FUZZ_REQUIRED": "false",
            "GH_TOKEN": "fixture-token",  # nosec B106 - a fixture, not a credential
        })

    def test_direct_stable_gate_records_the_bypass_line(self):
        completed = self.run_gate(results())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(BYPASSED, completed.stdout)
        self.assertIn(BYPASSED, self.written(self.summary))
        self.assertIn("bypassed=" + BYPASSED, self.written(self.output))
        self.assertIn("unevaluated=unevaluated: 0", self.written(self.output))

    def test_direct_stable_gate_rejects_every_non_skipped_checks_result(self):
        for outcome in ("success", "failure", "cancelled", "abandoned", "timed_out"):
            with self.subTest(outcome=outcome):
                completed = self.run_gate(results(checks=outcome))
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn(f"Release blocked: {{'checks': '{outcome}'}}",
                              completed.stderr)

    def test_non_direct_gate_still_requires_successful_checks(self):
        completed = self.run_gate(results(checks="skipped"), direct="false")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("Release blocked: {'checks': 'skipped'}", completed.stderr)

    def test_direct_stable_gate_requires_a_valid_bypass_record(self):
        for value in ("", "not-a-bypass-line", "unevaluated: 0"):
            with self.subTest(value=value):
                completed = self.run_gate(results(), bypassed=value)
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn("bypassed-leg record", completed.stderr)

    def test_direct_stable_gate_still_requires_build_sign_and_skipped_fuzz(self):
        for field, outcome in (("build", "failure"), ("sign", "failure"),
                               ("fuzz", "success"), ("prepare_result", "failure")):
            with self.subTest(field=field, outcome=outcome):
                payload = results(**{field: outcome})
                completed = self.run_gate(payload)
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn("Release blocked:", completed.stderr)


class DirectProvenGateTests(RenderedGateCase):
    REPOSITORY = REPOSITORY
    RUN = RUN

    def gate_script(self):
        workflow = install_release.release(dict(PROVEN_POLICY))
        step = next(step for step in workflow["jobs"]["gate"]["steps"]
                    if "Release blocked" in str(step.get("run") or ""))
        return step["run"]

    def payload(self, checks="skipped"):
        return {
            "prepare": {"result": "success", "outputs": {
                "status": "planned", "channel": "stable", "build": "true",
                "direct": "true", "bypassed": BYPASSED}},
            "checks": {"result": checks},
            "build": {"result": "success"},
            "proven": {"result": "success", "outputs": {"proven": "false"}},
        }

    def run_gate(self, payload, direct="true"):
        return self.run_script(self.gate_script(), [], {
            "RESULTS": json.dumps(payload),
            "DIRECT": direct,
            "BYPASSED_LEGS": BYPASSED,
            "GH_TOKEN": "fixture-token",  # nosec B106 - a fixture, not a credential
        })

    def test_direct_stable_does_not_need_a_recorded_proof(self):
        completed = self.run_gate(self.payload())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(BYPASSED, completed.stdout)

    def test_non_direct_skipped_checks_still_need_a_recorded_proof(self):
        completed = self.run_gate(self.payload(), direct="false")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("no proof covers this tree", completed.stderr)

    def test_direct_stable_still_rejects_a_successful_checks_run(self):
        completed = self.run_gate(self.payload(checks="success"))
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("Release blocked: {'checks': 'success'}", completed.stderr)


if __name__ == "__main__":
    unittest.main()
