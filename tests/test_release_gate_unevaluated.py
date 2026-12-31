"""The release gate reads an abandoned checks call as its aggregate's verdict.

`victron-venus/venus-os-ci-toolkit` refused its own beta with
`Release blocked: {'checks': 'abandoned'}` while the called gate itself had concluded
success and named the two hosted `macos-26` workers nobody placed. `needs` carries
the call's result alone and a cancelled call drops its outputs, so the release gate
had no way to tell an aggregate that passed over absent workers from a validation
that failed.

These contracts drive the rendered step itself, as the workflow writes it, against a
local API serving job records: a call abandoned over absent workers promotes and names
them, an abandoned call whose aggregate failed refuses, unreadable evidence refuses,
a run with no gate job refuses, and a plain failure refuses as it did.

A signing build that needs the checks call must still run when a starved leg left it
abandoned; the gate keeps the verdict, so an abandoned call whose own CI gate failed
still refuses.
"""

from __future__ import annotations

import json
import unittest

from rendered_gate import RenderedGateCase, job

import install_release  # noqa: E402

REPOSITORY = "4alvit/travel-documents-ios"
RUN = "51290253638"

POLICY = {
    "repository": REPOSITORY,
    "mode": "release",
    "validation_workflows": ["ci.yml"],
    "versioning": {"schema": 1, "kind": "single"},
    "release_notes": "CHANGELOG.md",
}


def results(checks="success"):
    return {
        "prepare": {"result": "success", "outputs": {"status": "version-required",
                                                     "channel": "beta", "build": "false"}},
        "checks": {"result": checks, "outputs": {}},
        "build": {"result": "skipped", "outputs": {}},
        "proven": {"result": "success", "outputs": {"proven": "false"}},
    }


GATE = job("checks / CI gate", runner="GitHub Actions 1", steps=6, conclusion="success")
STARVED = job("checks / check-2 / python-action-contracts / Secret recovery (macos-26, 3.14)")
LANDED = job("checks / check-2 / python-action-contracts / Python action (ubuntu-latest, 3.12)",
             runner="GitHub Actions 2", steps=10, conclusion="success")


class RenderedReleaseGateTests(RenderedGateCase):
    """The step the release pipeline writes, run the way the workflow runs it."""

    REPOSITORY = REPOSITORY
    RUN = RUN

    def gate_script(self):
        workflow = install_release.release(dict(POLICY))
        step = next(step for step in workflow["jobs"]["gate"]["steps"]
                    if "Release blocked" in str(step.get("run") or ""))
        return step["run"]

    def run_gate(self, payload=None, jobs=None, api=None):
        return self.run_script(self.gate_script(), jobs, {
            "RESULTS": json.dumps(payload if payload is not None else results("abandoned")),
            "FUZZ_REQUIRED": "false",
            "GH_TOKEN": "fixture-token",  # nosec B106 - a fixture, not a credential
        }, api=api)

    def test_an_abandoned_call_over_absent_workers_promotes_and_names_them(self):
        completed = self.run_gate(jobs=[GATE, LANDED, STARVED])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        named = "unevaluated: 1 (" + REPOSITORY + "#check-2:Secret recovery (macos-26, 3.14))"
        self.assertIn(named, completed.stdout)
        self.assertIn(named, self.written(self.summary))
        self.assertIn(named, self.written(self.output))

    def test_an_abandoned_call_whose_aggregate_failed_still_refuses(self):
        failed_gate = job("checks / CI gate", runner="GitHub Actions 1", steps=6,
                          conclusion="failure")
        completed = self.run_gate(jobs=[failed_gate, LANDED, STARVED])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("Release blocked: {'checks': {'actual': 'abandoned'", completed.stderr)
        self.assertIn("the CI gate job settled failure", completed.stderr)

    def test_an_abandoned_call_with_unreadable_evidence_refuses(self):
        completed = self.run_gate(jobs=None, api="http://127.0.0.1:9")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("this run's jobs could not be read", completed.stderr)

    def test_an_abandoned_call_with_no_gate_job_refuses(self):
        completed = self.run_gate(jobs=[LANDED, STARVED])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("no single CI gate job of this run carries the verdict",
                      completed.stderr)

    def test_a_failed_checks_call_refuses_without_reading_the_run(self):
        completed = self.run_gate(payload=results("failure"), jobs=[GATE])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("Release blocked: {'checks': 'failure'}", completed.stderr)

    def test_a_green_run_names_nothing(self):
        completed = self.run_gate(payload=results("success"), jobs=[GATE, LANDED])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("unevaluated: 0\n", completed.stdout)
        self.assertNotIn("unevaluated: 0 (", completed.stdout)

    def test_a_green_run_warns_about_a_job_nobody_placed(self):
        """`open-ott-play/ottplay-foss` rc run 52861875722: a never-placed leg left
        the run's conclusion `failure` while the release published correctly, and
        nothing in the gate's output said why. The gate now annotates every job
        that settled without a runner or a step, even when the checks call passed."""
        completed = self.run_gate(payload=results("success"), jobs=[GATE, LANDED, STARVED])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("unevaluated: 0\n", completed.stdout)
        warning = ("::warning::" + REPOSITORY + "#" +
                   "check-2:Secret recovery (macos-26, 3.14)")
        self.assertIn(warning, completed.stdout)
        self.assertNotIn(warning, self.written(self.summary))

    def test_a_failed_checks_call_does_not_warn_without_reading_the_run(self):
        completed = self.run_gate(payload=results("failure"), jobs=None,
                                  api="http://127.0.0.1:9")
        self.assertNotEqual(completed.returncode, 0)
        self.assertNotIn("::warning::", completed.stdout)

    def test_the_step_reads_the_run_with_the_token_it_is_rendered_with(self):
        workflow = install_release.release(dict(POLICY))
        gate = workflow["jobs"]["gate"]
        step = next(step for step in gate["steps"]
                    if "Release blocked" in str(step.get("run") or ""))
        self.assertEqual(step["env"]["GH_TOKEN"], install_release.GITHUB_TOKEN)
        self.assertIn("actions", gate["permissions"])
        self.assertEqual(gate["outputs"],
                         {"unevaluated": "${{ steps.unevaluated.outputs.unevaluated }}",
                          "bypassed": "${{ steps.unevaluated.outputs.bypassed }}"})
        fallback = next(step for step in gate["steps"] if step.get("id") == "unevaluated")
        self.assertIn("needs.checks.outputs.unevaluated || steps.profile.outputs.unevaluated",
                      fallback["env"]["LEGS"])


STARVED_POLICY = {
    "repository": "open-ott-play/ottplay-foss",
    "mode": "release",
    "visibility": "public",
    "default_branch": "main",
    "single_entry_ci": True,
    "validation_workflows": ["ci.yml"],
    "versioning": {"schema": 1, "kind": "single"},
    "release_notes": "CHANGELOG.md",
    "channel_validation_workflows": {"beta": ["beta-checks.yml"]},
    "build_secrets": ["SIGNING_KEY"],
}


def build_results(checks="success", build="success"):
    return {
        "prepare": {"result": "success", "outputs": {"status": "ok",
                                                     "channel": "beta", "build": "true"}},
        "checks": {"result": checks, "outputs": {}},
        "build": {"result": build, "outputs": {}},
    }


def build_runs(condition, checks_result):
    """Evaluate the rendered build condition for one checks outcome."""
    expression = condition.removeprefix("${{").removesuffix("}}").strip()
    expression = expression.replace("!cancelled()", "True")
    expression = expression.replace("needs.prepare.outputs.build", "'true'")
    expression = expression.replace("needs.prepare.outputs.direct", "'false'")
    expression = expression.replace("needs.checks.result", repr(checks_result))
    expression = expression.replace("&&", " and ").replace("||", " or ")
    return bool(eval(expression, {"__builtins__": {}}, {}))  # nosec B307 - fixed rendered condition


class StarvedChecksBuildTests(RenderedGateCase):
    """A signing build still runs when a starved leg abandons the checks call.

    `open-ott-play/ottplay-foss` push run 52038532029: the macOS-15 Unix multiview
    leg was cancelled with no runner and no step, so the called checks workflow
    settled abandoned even though its own CI gate succeeded. The build job needed
    checks for its signing credentials and GitHub skipped it, so the release gate
    refused `{'build': 'skipped'}`. The build condition now tolerates a starved
    checks result and the gate keeps the verdict.
    """

    REPOSITORY = "open-ott-play/ottplay-foss"
    RUN = "52038532029"

    def workflow(self):
        return install_release.release(dict(STARVED_POLICY))

    def build_condition(self):
        return self.workflow()["jobs"]["build"]["if"]

    def gate_script(self):
        step = next(step for step in self.workflow()["jobs"]["gate"]["steps"]
                    if "Release blocked" in str(step.get("run") or ""))
        return step["run"]

    def run_gate(self, payload, jobs):
        return self.run_script(self.gate_script(), jobs, {
            "RESULTS": json.dumps(payload),
            "GH_TOKEN": "fixture-token",  # nosec B106 - a fixture, not a credential
        })

    def test_checks_success_runs_the_build(self):
        self.assertTrue(build_runs(self.build_condition(), "success"))

    def test_starved_checks_results_run_the_build(self):
        for result in ("abandoned", "cancelled", "timed_out"):
            with self.subTest(result=result):
                self.assertTrue(build_runs(self.build_condition(), result))

    def test_abandoned_checks_with_a_passing_gate_runs_the_build_and_passes(self):
        self.assertTrue(build_runs(self.build_condition(), "abandoned"))
        completed = self.run_gate(build_results("abandoned"), [GATE, LANDED, STARVED])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("unevaluated: 1", completed.stdout)

    def test_abandoned_checks_with_a_failing_gate_refuses(self):
        failed_gate = job("checks / CI gate", runner="GitHub Actions 1", steps=6,
                          conclusion="failure")
        self.assertTrue(build_runs(self.build_condition(), "abandoned"))
        completed = self.run_gate(build_results("abandoned"), [failed_gate, LANDED, STARVED])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("Release blocked: {'checks': {'actual': 'abandoned'", completed.stderr)
        self.assertIn("the CI gate job settled failure", completed.stderr)

    def test_failed_checks_skips_the_build_and_refuses(self):
        self.assertFalse(build_runs(self.build_condition(), "failure"))
        completed = self.run_gate(build_results("failure", build="skipped"), [GATE])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("Release blocked: {'checks': 'failure', 'build': 'skipped'}",
                      completed.stderr)


if __name__ == "__main__":
    unittest.main()
