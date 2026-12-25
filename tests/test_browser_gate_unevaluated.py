"""The browser gate passes on a leg no runner was placed on, and says which.

`victron-venus/inverter-dashboard#476` merged with its browser gate red because one
selected leg, `Browser (macos-15-webkit-1-64-0)`, was cancelled with no runner
assigned and no step after the macOS pool starved, while the other four selected
legs passed. The `needs` context reports that as `abandoned`, the same word a leg
that ran and was cancelled reports, so the gate reads the run's own jobs and judges
each browser matrix job on its own.

These contracts drive the rendered step itself, as the workflow writes it, against a
local API serving job records: all legs passed, a starved leg named and counted, a
leg that ran and failed, a leg cancelled after steps, a runner assigned with no step,
a job that has not settled, no browser job at all, and evidence that could not be
read.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import yaml

from rendered_gate import RenderedGateCase, job

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.load(
    (ROOT / ".github/workflows/typescript-ci.yml").read_text(), Loader=yaml.BaseLoader
)
STEP = next(
    step for step in WORKFLOW["jobs"]["browser-gate"]["steps"]
    if step.get("name") == "Require selected browser checks and report omitted platforms"
)
SCRIPT = STEP["run"]

REPOSITORY = "victron-venus/inverter-dashboard"
RUN = "51796779797"
PREFIX = "check-0 / Embedded frontend browser acceptance / "
STARVED = "Browser (macos-15-webkit-1-64-0)"
PASSED = [
    "Browser (ubuntu-latest-chromium-1-64-0)",
    "Browser (ubuntu-latest-firefox-1-64-0)",
    "Browser (ubuntu-latest-webkit-1-64-0)",
    "Browser (windows-2022-chromium-1-64-0)",
]
COVERAGE = {
    "schema": 1,
    "selectedTargetIds": [
        "ubuntu-latest-chromium-1-64-0",
        "ubuntu-latest-firefox-1-64-0",
        "ubuntu-latest-webkit-1-64-0",
        "windows-2022-chromium-1-64-0",
        "macos-15-webkit-1-64-0",
    ],
    "skippedTargets": [],
    "hostedRunnersEnabled": True,
}


def passed(name):
    return job(PREFIX + name, runner="GitHub Actions 1", steps=32, conclusion="success")


def starved(name):
    return job(PREFIX + name, runner="", steps=0, conclusion="cancelled")


class BrowserGateUnevaluatedTests(RenderedGateCase):
    REPOSITORY = REPOSITORY
    RUN = RUN

    def run_gate(self, browser_result, jobs, api=None):
        return self.run_script(SCRIPT, jobs, {
            "FORCE_FULL": "true",
            "CHANGE_RESULT": "success",
            "CHANGE_RUN": "true",
            "CHANGE_REASON": "forced",
            "PLAN_RESULT": "success",
            "BROWSER_RESULT": browser_result,
            "BROWSER_COVERAGE": json.dumps(COVERAGE),
            "CI_HOSTED_RUNNERS_ENABLED": "true",
            "GH_TOKEN": "fixture-token",  # nosec B106 - a fixture, not a credential
        }, api=api)

    def output_value(self, name):
        lines = self.written(self.output).splitlines()
        values = dict(line.split("=", 1) for line in lines if "=" in line)
        return values.get(name, "")

    def test_all_legs_passed_behaves_as_before(self):
        completed = self.run_gate("success", [passed(name) for name in PASSED + [STARVED]])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("Status: selected-targets-passed", self.written(self.summary))
        self.assertEqual(json.loads(self.output_value("coverage"))["status"],
                         "selected-targets-passed")
        self.assertNotIn("unevaluated:", completed.stdout)

    def test_one_starved_leg_passes_and_is_named_and_counted(self):
        for result in ("cancelled", "abandoned", "timed_out"):
            with self.subTest(result=result):
                completed = self.run_gate(result, [passed(name) for name in PASSED] + [starved(STARVED)])
                self.assertEqual(completed.returncode, 0, completed.stderr)
                named = "unevaluated: 1 (" + REPOSITORY + "#browser:" + STARVED + ")"
                self.assertIn(named, completed.stdout)
                self.assertIn(named, self.written(self.summary))
                self.assertIn("unevaluated=" + named, self.written(self.output))
                self.assertIn("Status: selected-targets-unevaluated", self.written(self.summary))
                self.assertNotIn("selected-targets-passed", self.written(self.summary))
                self.assertEqual(json.loads(self.output_value("coverage"))["status"],
                                 "selected-targets-unevaluated")
                self.assertIn("not as passed", completed.stdout)

    def test_two_starved_legs_are_counted_and_named(self):
        second = "Browser (windows-2022-firefox-1-62-1)"
        completed = self.run_gate("abandoned", [passed(name) for name in PASSED] + [starved(STARVED), starved(second)])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        named = ("unevaluated: 2 (" + REPOSITORY + "#browser:" + STARVED + ", " +
                 REPOSITORY + "#browser:" + second + ")")
        self.assertIn(named, completed.stdout)
        self.assertIn(named, self.written(self.summary))

    def test_one_leg_ran_and_failed_fails(self):
        completed = self.run_gate("cancelled", [
            passed(PASSED[0]),
            job(PREFIX + STARVED, runner="GitHub Actions 1", steps=8, conclusion="failure"),
        ])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("it settled failure after 8 step(s) on GitHub Actions 1 as " + STARVED,
                      completed.stderr)

    def test_one_leg_cancelled_after_steps_fails(self):
        completed = self.run_gate("cancelled", [
            passed(PASSED[0]),
            job(PREFIX + STARVED, runner="GitHub Actions 1000196433", steps=8,
                conclusion="cancelled"),
        ])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("it settled cancelled after 8 step(s) on GitHub Actions 1000196433 as " + STARVED,
                      completed.stderr)

    def test_a_runner_assigned_with_no_step_is_not_exempt(self):
        completed = self.run_gate("cancelled", [
            job(PREFIX + STARVED, runner="GitHub Actions 1000196433", steps=0,
                conclusion="cancelled"),
        ])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("runner GitHub Actions 1000196433 was assigned and no step is recorded",
                      completed.stderr)

    def test_a_job_that_has_not_settled_is_not_exempt(self):
        completed = self.run_gate("cancelled", [
            job(PREFIX + STARVED, status="queued", conclusion=None),
        ])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("it has not settled", completed.stderr)

    def test_no_browser_job_of_this_run_fails(self):
        completed = self.run_gate("cancelled", [
            job(PREFIX + "Some other lane", runner="GitHub Actions 1", steps=8,
                conclusion="success"),
        ])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("no job of this run carries the browser matrix", completed.stderr)

    def test_an_abandoned_aggregate_with_every_leg_settled_fails(self):
        completed = self.run_gate("abandoned", [passed(name) for name in PASSED + [STARVED]])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("every job behind the browser matrix settled without a failure",
                      completed.stderr)

    def test_jobs_unreadable_fails_never_a_silent_pass(self):
        completed = self.run_gate("cancelled", None)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("this run's jobs could not be read", completed.stderr)
        unreachable = self.run_gate("cancelled", [starved(STARVED)], api="http://127.0.0.1:9")
        self.assertNotEqual(unreachable.returncode, 0)
        self.assertIn("this run's jobs could not be read", unreachable.stderr)

    def test_the_gate_reads_the_run_with_the_token_its_step_is_rendered_with(self):
        self.assertEqual(STEP["env"]["GH_TOKEN"], "${{ github.token }}")
        self.assertIn("GH_TOKEN", SCRIPT)


if __name__ == "__main__":
    unittest.main()
