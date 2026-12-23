"""The rendered gate passes on a leg no runner was placed on, and says which.

`4alvit/room-inventory-ios` has cost a required `CI gate` three commits to a macOS
leg that never got a runner: at `8ebcaab3…` the validator `check-0 / Core and iOS
tests` settled `completed/cancelled` with `runner_name: ""` and no step after 59
minutes in the queue, and the aggregate therefore concluded `failure` - while its
sibling `check-0 / Recovery journey`, cancelled *with* a runner and eight steps, is a
leg that ran. The rendered `quality-gate.yml` reads the run's own jobs so the two are
not the same fact, records the first as `unevaluated`, and names it with a count in
its output and in the run summary.

These contracts drive the rendered step itself, as the workflow writes it, against a
local API serving job records: a starved leg promotes and is named, a failed leg
refuses, a cancelled leg that took a step refuses, an evidence the gate could not
read refuses, and a fully green run names nothing.
"""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import subprocess  # nosec B404: fixed argv, no shell built from input
import sys
import tempfile
import threading
import unittest
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import install_release as render  # noqa: E402

REPOSITORY = "4alvit/room-inventory-ios"
RUN = "9"
ATTEMPT = "1"
JOBS_PATH = f"/repos/{REPOSITORY}/actions/runs/{RUN}/attempts/{ATTEMPT}/jobs"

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


def job(name, runner="", steps=0, conclusion="cancelled", status="completed"):
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "runner_name": runner,
        "steps": [{"name": "step " + str(index)} for index in range(steps)],
    }


class JobApi(http.server.BaseHTTPRequestHandler):
    """The jobs of one run attempt, as the rendered gate reads them."""

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == JOBS_PATH and self.server.jobs is not None:
            payload, status = {"total_count": len(self.server.jobs),
                               "jobs": self.server.jobs}, 200
        else:
            payload, status = {"message": "not recorded: " + url.path}, 404
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        """Keep the suite's own output to its assertions."""


class RenderedGateTests(unittest.TestCase):
    """The aggregate the renderer writes, run the way the workflow runs it."""

    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), JobApi)
        self.server.jobs = []
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.summary = os.path.join(self.area.name, "summary")

    def run_gate(self, payload, jobs, api=None):
        self.server.jobs = jobs
        script = render.quality_gate_script(
            {name: dict(value) for name, value in JOBS.items()}, set())
        environment = dict(os.environ)
        environment.update(
            RESULTS=json.dumps(payload),
            GITHUB_REPOSITORY=REPOSITORY,
            GITHUB_RUN_ID=RUN,
            GITHUB_RUN_ATTEMPT=ATTEMPT,
            GITHUB_API_URL=api or f"http://127.0.0.1:{self.server.server_port}",
            GH_TOKEN="fixture-token",
            GITHUB_STEP_SUMMARY=self.summary,
        )
        return subprocess.run(  # nosec B603,B607: fixed argv, no shell built from input
            ["bash", "-e", "-o", "pipefail", "-c", script],
            cwd=ROOT, env=environment, capture_output=True, text=True, timeout=60)

    def summary_text(self):
        if not os.path.exists(self.summary):
            return ""
        with open(self.summary, encoding="utf-8") as handle:
            return handle.read()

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
                      "#check-0:Core and iOS tests)", self.summary_text())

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
        self.assertIn("unevaluated: 0", self.summary_text())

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
