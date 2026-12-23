"""The rendered gate passes on a leg no runner was placed on, and says which.

`4alvit/room-inventory-ios` has cost a required `CI gate` three commits to a macOS
leg that never got a runner: at `8ebcaab3…` the validator `check-0 / Core and iOS
tests` settled `completed/cancelled` with `runner_name: ""` and no step after 59
minutes in the queue, and the aggregate therefore concluded `failure` - while its
sibling `check-0 / Recovery journey`, cancelled *with* a runner and eight steps, is a
leg that ran. The rendered `quality-gate.yml` reads the run's own jobs so the two are
not the same fact, records the first as `unevaluated`, and names it with a count in
its output and in the run summary.

The judgement is per job, because a validator is a container of them:
`victron-venus/venus-os-ci-toolkit`'s `check-2` settled `abandoned` twice while
thirty-eight of its forty jobs were placed and passed.

These contracts drive the rendered step itself, as the workflow writes it, against a
local API serving job records: a starved leg promotes and is named, a failed leg
refuses, a cancelled leg that took a step refuses, an evidence the gate could not
read refuses, and a fully green run names nothing.

`test_release_gate_unevaluated` drives the release pipeline's own gate over the same
harness, because both gates answer the same question one level apart.
"""

from __future__ import annotations

import json
import unittest

from rendered_gate import RenderedGateCase, job

from scripts import install_release as render  # noqa: E402

REPOSITORY = "4alvit/room-inventory-ios"
RUN = "9"

# The validators the gate waits on. `gate` is composed after this table and is not in
# its own `needs` context, so it is not part of the renderer's payload here.
JOBS = {
    "scope": {"needs": []},
    "check-0": {"needs": ["scope"]},
    "check-1": {"needs": ["scope"]},
}


def results(check_0="success", check_1="success", run="true"):
    return {
        "scope": {"result": "success", "outputs": {"run": run}},
        "check-0": {"result": check_0},
        "check-1": {"result": check_1},
    }


class RenderedGateTests(RenderedGateCase):
    """The aggregate the renderer writes, run the way the workflow runs it."""

    REPOSITORY = REPOSITORY
    RUN = RUN

    def run_gate(self, payload, jobs, api=None):
        script = render.quality_gate_script(
            {name: dict(value) for name, value in JOBS.items()}, set())
        return self.run_script(script, jobs, {
            "RESULTS": json.dumps(payload),
            "GH_TOKEN": "fixture-token",  # nosec B106 - a fixture, not a credential
        }, api=api)

    def test_a_leg_no_runner_was_placed_on_passes_and_is_named(self):
        completed = self.run_gate(
            results(check_0="cancelled"),
            [job("check-0 / Core and iOS tests", runner="", steps=0),
             job("check-1 / Recovery journey", runner="GitHub Actions 1", steps=8,
                 conclusion="success")])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("unevaluated: 1 (" + REPOSITORY +
                      "#check-0:Core and iOS tests)", completed.stdout)
        self.assertIn("unevaluated leg: check-0 settled cancelled with no runner assigned "
                      "and no step run on Core and iOS tests", completed.stdout)
        self.assertIn("recorded as unevaluated above, not as passed", completed.stdout)
        self.assertIn("unevaluated: 1 (" + REPOSITORY +
                      "#check-0:Core and iOS tests)", self.written(self.summary))

    def test_the_word_the_needs_context_uses_is_abandoned_and_it_promotes_too(self):
        """`room-inventory-ios` recorded `abandoned`, not `cancelled`, for its leg.

        The aggregate at `8ebcaab3…` failed with `{'check-0': {'actual': 'abandoned',
        'expected': 'success'}}`, and the job behind that word settled
        `completed/cancelled` with `runner_name: ""` and no step after 59 minutes.
        """
        completed = self.run_gate(
            results(check_0="abandoned"),
            [job("check-0 / Core and iOS tests", runner="", steps=0)])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("unevaluated: 1 (" + REPOSITORY +
                      "#check-0:Core and iOS tests)", completed.stdout)

    def test_one_starved_worker_of_a_landed_validator_promotes_and_is_named(self):
        """`venus-os-ci-toolkit`'s `check-2` was `abandoned` with 38 of 40 jobs placed.

        Two hosted `macos-26` workers sat in the queue for fifteen minutes with
        `runner_name: ""` and no step, and the aggregate concluded `abandoned`. The
        gate judged the validator and refused the release; the absence belonged to two
        jobs, and those are the two it names.
        """
        completed = self.run_gate(
            results(check_0="abandoned"),
            [job("check-0 / Core and iOS tests", runner="GitHub Actions 1", steps=8,
                 conclusion="success"),
             job("check-0 / Secret recovery (macos-26, 3.14)", runner="", steps=0),
             job("check-0 / Secret recovery (macos-26, 3.12)", runner="", steps=0)])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("unevaluated: 2 (" + REPOSITORY +
                      "#check-0:Secret recovery (macos-26, 3.14), " + REPOSITORY +
                      "#check-0:Secret recovery (macos-26, 3.12))", completed.stdout)

    def test_a_worker_that_ran_and_failed_fails_its_validator_beside_a_starved_one(self):
        """`room-inventory-ios`: a sibling took eight steps before it was cancelled."""
        completed = self.run_gate(
            results(check_0="cancelled"),
            [job("check-0 / Core and iOS tests", runner="", steps=0),
             job("check-0 / Recovery journey", runner="GitHub Actions 1000196433",
                 steps=8, conclusion="cancelled")])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("'evidence': 'it settled cancelled after 8 step(s) on "
                      "GitHub Actions 1000196433 as Recovery journey'", completed.stderr)

    def test_a_leg_that_failed_still_refuses(self):
        completed = self.run_gate(
            results(check_1="failure"),
            [job("check-1 / Core and iOS tests", runner="GitHub Actions 1", steps=8,
                 conclusion="failure")])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("Validation did not pass: {'check-1': {'actual': 'failure'",
                      completed.stderr)
        self.assertIn("unevaluated: 0", completed.stdout)

    def test_a_cancelled_leg_that_took_a_step_refuses_with_its_evidence(self):
        completed = self.run_gate(
            results(check_1="cancelled"),
            [job("check-1 / Recovery journey", runner="GitHub Actions 1000196433",
                 steps=8, conclusion="cancelled")])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("'evidence': 'it settled cancelled after 8 step(s) on "
                      "GitHub Actions 1000196433 as Recovery journey'", completed.stderr)

    def test_a_runner_assigned_with_no_step_refuses_as_undistinguishable(self):
        completed = self.run_gate(
            results(check_1="cancelled"),
            [job("check-1 / Core and iOS tests", runner="GitHub Actions 1000196433",
                 steps=0)])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("runner GitHub Actions 1000196433 was assigned and no step is "
                      "recorded", completed.stderr)

    def test_a_leg_no_job_of_this_run_carries_refuses_rather_than_passing(self):
        completed = self.run_gate(results(check_0="cancelled"),
                                  [job("check-20 / Some other lane")])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("no job of this run is named check-0", completed.stderr)

    def test_a_run_whose_jobs_could_not_be_read_refuses(self):
        completed = self.run_gate(results(check_0="cancelled"), None,
                                  api="http://127.0.0.1:9")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("this run's jobs could not be read", completed.stderr)

    def test_a_fully_green_run_names_nothing(self):
        completed = self.run_gate(
            results(),
            [job("check-0 / Core and iOS tests", runner="GitHub Actions 1", steps=8,
                 conclusion="success")])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("unevaluated: 0\n", completed.stdout)
        self.assertNotIn("unevaluated: 0 (", completed.stdout)
        self.assertNotIn("unevaluated leg:", completed.stdout)
        self.assertIn("All validation workflows passed.", completed.stdout)
        self.assertIn("unevaluated: 0", self.written(self.summary))

    def test_a_queue_that_never_settled_is_still_refused(self):
        """A leg that has not settled is not the absence of a runner: it still waits."""
        completed = self.run_gate(results(check_1="cancelled"),
                                  [job("check-1 / Core and iOS tests", status="queued",
                                       conclusion=None)])
        self.assertNotEqual(completed.returncode, 0)

    def test_the_gate_reads_the_run_with_the_token_its_step_is_rendered_with(self):
        """The token is the containing workflow's, and no argument vector carries it."""
        workflow = render.quality({"repository": REPOSITORY, "visibility": "public",
                                   "validation_workflows": ["python-ci.yml"],
                                   "mode": "validation-only"})
        step = workflow["jobs"]["gate"]["steps"][0]
        self.assertEqual(step["env"]["GH_TOKEN"], render.GITHUB_TOKEN)
        self.assertIn("GH_TOKEN", step["run"])


if __name__ == "__main__":
    unittest.main()
