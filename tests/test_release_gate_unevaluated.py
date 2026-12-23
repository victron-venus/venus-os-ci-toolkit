"""The release gate reads an abandoned checks call as its aggregate's verdict.

`victron-venus/venus-os-ci-toolkit` refused two consecutive betas at `089fb68d` with
`Release blocked: {'checks': 'abandoned'}` while the called gate itself had concluded
success and named the two hosted `macos-26` workers nobody placed. `needs` carries
the call's result alone and a cancelled call drops its outputs, so the release gate
had no way to tell an aggregate that passed over absent workers from a validation
that failed.

These contracts drive the rendered step itself, as the workflow writes it, against a
local API serving job records: a call abandoned over absent workers promotes and names
them, an abandoned call whose aggregate failed refuses, unreadable evidence refuses,
and a plain failure refuses as it did.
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
sys.path.insert(0, str(ROOT / "scripts"))

import install_release  # noqa: E402

REPOSITORY = "4alvit/travel-documents-ios"
RUN = "51290253638"
ATTEMPT = "1"
JOBS_PATH = f"/repos/{REPOSITORY}/actions/runs/{RUN}/attempts/{ATTEMPT}/jobs"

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


def job(name, runner="", steps=0, conclusion="cancelled", status="completed"):
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "runner_name": runner,
        "steps": [{"name": "step " + str(index)} for index in range(steps)],
    }


GATE = job("checks / CI gate", runner="GitHub Actions 1", steps=6, conclusion="success")
STARVED = job("checks / check-2 / python-action-contracts / Secret recovery (macos-26, 3.14)")
LANDED = job("checks / check-2 / python-action-contracts / Python action (ubuntu-latest, 3.12)",
             runner="GitHub Actions 2", steps=10, conclusion="success")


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


class RenderedReleaseGateTests(unittest.TestCase):
    """The step the release pipeline writes, run the way the workflow runs it."""

    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), JobApi)
        self.server.jobs = []
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.summary = os.path.join(self.area.name, "summary")
        self.output = os.path.join(self.area.name, "output")

    def gate_script(self):
        workflow = install_release.release(dict(POLICY))
        step = next(step for step in workflow["jobs"]["gate"]["steps"]
                    if "Release blocked" in str(step.get("run") or ""))
        return step["run"]

    def run_gate(self, payload=None, jobs=None, api=None):
        self.server.jobs = jobs
        environment = dict(os.environ)
        environment.update(
            RESULTS=json.dumps(payload if payload is not None else results("abandoned")),
            GITHUB_REPOSITORY=REPOSITORY,
            GITHUB_RUN_ID=RUN,
            GITHUB_RUN_ATTEMPT=ATTEMPT,
            GITHUB_API_URL=api or f"http://127.0.0.1:{self.server.server_port}",
            GH_TOKEN="fixture-token",  # nosec B106 - a fixture, not a credential
            GITHUB_STEP_SUMMARY=self.summary,
            GITHUB_OUTPUT=self.output,
            FUZZ_REQUIRED="false",
        )
        return subprocess.run(  # nosec B603,B607: fixed argv, no shell built from input
            ["bash", "-e", "-o", "pipefail", "-c", self.gate_script()],
            cwd=ROOT, env=environment, capture_output=True, text=True, timeout=60)

    def written(self, path):
        return Path(path).read_text(encoding="utf-8") if os.path.exists(path) else ""

    def test_an_abandoned_call_over_absent_workers_promotes_and_names_them(self):
        completed = self.run_gate(jobs=[GATE, LANDED, STARVED])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("unevaluated: 1 (" + REPOSITORY + "#check-2:Secret recovery "
                      "(macos-26, 3.14))", completed.stdout)
        self.assertIn("unevaluated: 1 (" + REPOSITORY + "#check-2:Secret recovery "
                      "(macos-26, 3.14))", self.written(self.summary))
        self.assertIn("unevaluated: 1 (" + REPOSITORY + "#check-2:Secret recovery "
                      "(macos-26, 3.14))", self.written(self.output))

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

    def test_the_step_reads_the_run_with_the_token_it_is_rendered_with(self):
        workflow = install_release.release(dict(POLICY))
        gate = workflow["jobs"]["gate"]
        step = next(step for step in gate["steps"]
                    if "Release blocked" in str(step.get("run") or ""))
        self.assertEqual(step["env"]["GH_TOKEN"], install_release.GITHUB_TOKEN)
        self.assertIn("actions", gate["permissions"])
        self.assertEqual(gate["outputs"],
                         {"unevaluated": "${{ steps.unevaluated.outputs.unevaluated }}"})
        fallback = next(step for step in gate["steps"] if step.get("id") == "unevaluated")
        self.assertIn("needs.checks.outputs.unevaluated || steps.profile.outputs.unevaluated",
                      fallback["env"]["LEGS"])


if __name__ == "__main__":
    unittest.main()
