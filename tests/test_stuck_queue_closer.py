"""Keep the stuck queue closer to closing starved jobs and nothing else.

The closer cancels real jobs of a real run, so the tests drive its script
against a stub GitHub API instead of asserting on the text of the workflow.
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CLOSER = ROOT / ".github/workflows/stuck-queue-closer.yml"
REPO = "owner/repo"
RUN_ID = "4242"
OWN_ID = "9001"
OWN_NAME = "Stuck queue closer"


def closer_script() -> str:
    """Return the embedded script with the heredoc framing removed."""
    workflow = yaml.safe_load(CLOSER.read_text())
    lines = workflow["jobs"]["closer"]["steps"][0]["run"].splitlines()
    if not lines[0].strip().startswith("python3 - <<'PY_CLOSER'"):
        raise AssertionError(lines[0])
    if lines[-1].strip() != "PY_CLOSER":
        raise AssertionError(lines[-1])
    return "\n".join(lines[1:-1]) + "\n"


def job(name, *, job_id, status="queued", runner="", attempt=1):
    return {
        "id": job_id,
        "name": name,
        "status": status,
        "runner_name": runner,
        "run_attempt": attempt,
        "started_at": "2026-01-01T00:00:00Z" if status == "in_progress" else None,
        "check_run_url": "https://api.github.com/repos/%s/check-runs/%s"
        % (REPO, OWN_ID if name == OWN_NAME else job_id),
    }


class StubAPI:
    """Serve the two reads and the one cancel the closer is allowed to make."""

    def __init__(self, jobs, *, run_status="in_progress"):
        self.jobs = jobs
        self.run_status = run_status
        self.closed = []
        self.run_cancels = []
        self.job_cancels = []
        self.lock = threading.Lock()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.server.server_address[1]

    def _handler(self):
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, payload, status=200):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                path = self.path.split("?")[0]
                with stub.lock:
                    if path == "/repos/%s/actions/runs/%s" % (REPO, RUN_ID):
                        self._send(
                            {
                                "status": stub.run_status,
                                "run_attempt": 1,
                                "run_started_at": "2026-01-01T00:00:00Z",
                                "created_at": "2026-01-01T00:00:00Z",
                            }
                        )
                        return
                    if path == "/repos/%s/actions/runs/%s/jobs" % (REPO, RUN_ID):
                        self._send({"jobs": stub.jobs})
                        return
                self._send({"message": "Not Found"}, 404)

            def do_POST(self):
                path = self.path.split("?")[0]
                with stub.lock:
                    if path == "/repos/%s/actions/runs/%s/force-cancel" % (REPO, RUN_ID):
                        stub.run_cancels.append(path)
                        stub.run_status = "completed"
                        for entry in stub.jobs:
                            if entry["status"] != "completed":
                                entry["status"] = "completed"
                        self._send({}, 202)
                        return
                    if path.startswith("/repos/%s/actions/jobs/" % REPO):
                        # GitHub has no job-level cancel: this is the 404 that
                        # made the old closer report a close that never happened.
                        stub.job_cancels.append(path)
                        self._send({"message": "Not Found"}, 404)
                        return
                self._send({"message": "Not Found"}, 404)

        return Handler

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


class StuckQueueCloserTests(unittest.TestCase):
    def setUp(self):
        self.script = closer_script()

    def run_closer(self, stub, **overrides):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            output.write_text("")
            environment = {
                **os.environ,
                "REPO": REPO,
                "RUN_ID": RUN_ID,
                "GITHUB_API_URL": stub.url,
                "GH_TOKEN": "test-token",
                "JOB_CHECK_RUN_ID": OWN_ID,
                "WATCH_JOBS": "^CI$",
                "GRACE_MINUTES": "0",
                "SETTLE_SECONDS": "0",
                "POLL_SECONDS": "0.05",
                "DRY_RUN": "false",
                "HARD_LIMIT_MINUTES": "0",
                "GITHUB_OUTPUT": str(output),
            }
            environment.update(overrides)
            completed = subprocess.run(  # nosec B603: fixed argv, no shell
                [sys.executable, "-c", self.script],
                env=environment,
                capture_output=True,
                text=True,
                timeout=120,
            )
            return completed, output.read_text()

    def test_a_starved_watched_job_closes_the_run_and_nothing_else_is_left(self):
        # GitHub has no job-level cancel - `/actions/jobs/{id}/force-cancel` is a
        # 404 - so a job no runner can reach is only endable with the run. It is
        # safe here because this job is the only one left and it is the watched one.
        jobs = [
            job(OWN_NAME, job_id=int(OWN_ID), status="in_progress"),
            job("CI", job_id=11),
        ]
        with StubAPI(jobs) as stub:
            completed, output = self.run_closer(stub)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            stub.run_cancels, ["/repos/%s/actions/runs/%s/force-cancel" % (REPO, RUN_ID)]
        )
        self.assertEqual(stub.job_cancels, [], "no job-level cancel exists to call")
        self.assertIn("verdict=closed", output)
        self.assertIn('closed=["CI"]', output)

    def test_an_unwatched_queued_job_keeps_the_run_open(self):
        # Closing the run is all or nothing, so a queued job the caller did not
        # name must stop the closer: it would otherwise end that job too.
        jobs = [
            job(OWN_NAME, job_id=int(OWN_ID), status="in_progress"),
            job("CI", job_id=17),
            job("deploy", job_id=18),
        ]
        with StubAPI(jobs) as stub:
            completed, output = self.run_closer(stub)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(stub.run_cancels, [])
        self.assertIn("Cannot close the queue safely", completed.stdout)
        self.assertIn("verdict=clear", output)

    def test_a_queued_job_outside_the_watch_set_is_left_queued(self):
        # A release or approval job may legitimately wait; only a declared name
        # is ever closed, so an unnamed queued job stays untouched.
        jobs = [
            job(OWN_NAME, job_id=int(OWN_ID), status="in_progress"),
            job("deploy", job_id=12),
        ]
        with StubAPI(jobs) as stub:
            completed, output = self.run_closer(stub)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(stub.run_cancels, [])
        self.assertIn("verdict=idle", output)

    def test_a_job_released_by_a_running_dependency_is_not_closed(self):
        # `CI` is queued because the suite still runs: that is a wait, not a
        # freeze, so the closer must reach its own limit without closing it.
        jobs = [
            job(OWN_NAME, job_id=int(OWN_ID), status="in_progress"),
            job("suite", job_id=13, status="in_progress"),
            job("CI", job_id=14),
        ]
        with StubAPI(jobs) as stub:
            completed, _output = self.run_closer(stub)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(stub.run_cancels, [])
        self.assertIn("Queue closer out of time", completed.stdout)

    def test_a_dry_run_reports_the_job_without_closing_it(self):
        jobs = [
            job(OWN_NAME, job_id=int(OWN_ID), status="in_progress"),
            job("CI", job_id=15),
        ]
        with StubAPI(jobs) as stub:
            completed, output = self.run_closer(stub, DRY_RUN="true")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(stub.run_cancels, [])
        self.assertEqual(stub.jobs[1]["status"], "queued")
        self.assertIn('closed=["CI"]', output)

    def test_a_superseded_attempt_is_not_judged(self):
        jobs = [
            job(OWN_NAME, job_id=int(OWN_ID), status="in_progress"),
            job("CI", job_id=16, attempt=2),
        ]
        with StubAPI(jobs) as stub:
            completed, output = self.run_closer(stub)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(stub.run_cancels, [])
        self.assertIn("verdict=idle", output)

    def test_a_finished_run_closes_nothing(self):
        jobs = [job(OWN_NAME, job_id=int(OWN_ID), status="completed")]
        with StubAPI(jobs, run_status="completed") as stub:
            completed, output = self.run_closer(stub)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(stub.run_cancels, [])
        self.assertIn("verdict=idle", output)


class CloserWorkflowContractTests(unittest.TestCase):
    def setUp(self):
        self.text = CLOSER.read_text()
        self.workflow = yaml.load(self.text, Loader=yaml.BaseLoader)

    def test_the_watch_pattern_defaults_to_matching_nothing(self):
        # A caller that forgets `watch-jobs` must change no run.
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["watch-jobs"]["default"], "^$")

    def test_the_job_is_bounded_and_never_required_by_itself(self):
        closer = self.workflow["jobs"]["closer"]
        self.assertEqual(closer["timeout-minutes"], "150")
        self.assertNotIn("needs", closer)

    def test_it_runs_on_the_one_pool_it_cannot_be_policing(self):
        # Preference order: an explicit closer pool, then the pool the ladder's
        # own gate uses, and only then the private pool a private repository has
        # no way around. The starved selection itself never decides where the
        # closer runs.
        runs_on = self.workflow["jobs"]["closer"]["runs-on"]
        self.assertLess(
            runs_on.index("CI_CLOSER_LABELS"), runs_on.index("CI_RUNNER_CLOUD_LABELS")
        )
        self.assertNotIn("CI_RUNNER_MODE", runs_on)
        self.assertGreater(
            runs_on.index('"ubuntu-latest"'), runs_on.index("CI_RUNNER_CLOUD_LABELS")
        )

    def test_a_private_repository_never_runs_the_closer_on_hosted(self):
        runs_on = self.workflow["jobs"]["closer"]["runs-on"]
        self.assertIn("github.event.repository.private", runs_on)
        self.assertIn("private-runner-not-configured", runs_on)

    def test_the_grace_covers_a_loaded_hosted_queue(self):
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["grace-minutes"]["default"], "30")

    def test_it_asks_only_for_the_permission_it_uses(self):
        self.assertEqual(
            self.workflow["permissions"], {"contents": "read", "actions": "write"}
        )

    def test_it_closes_the_run_and_makes_no_other_mutating_call(self):
        # GitHub exposes no job-level cancel, so run-level force-cancel is the
        # only mutating call this workflow may make, and it stays one call.
        self.assertIn('RUN_API + "/force-cancel"', self.text)
        self.assertNotIn("/actions/jobs/%s/force-cancel", self.text)
        self.assertNotIn("/runs/%s/cancel", self.text)
        self.assertEqual(self.text.count('method="POST"'), 1)

    def test_it_never_closes_work_the_caller_did_not_name(self):
        self.assertIn("collateral", self.text)
        self.assertIn("watch-jobs does not name", self.text)


if __name__ == "__main__":
    unittest.main()
