"""A local jobs API for the gates' own contracts, in one place.

Both the quality gate and the release gate read a run's jobs, because a job nobody
placed and a job that ran and failed are the same word in the `needs` context. Both
are therefore exercised the same way: the rendered step, run as the workflow runs it,
against a local API serving job records and a scratch summary and output file.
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


def job(name, runner="", steps=0, conclusion="cancelled", status="completed"):
    """One job of a run attempt, as the runs API records it."""
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "runner_name": runner,
        "steps": [{"name": "step " + str(index)} for index in range(steps)],
    }


class JobApi(http.server.BaseHTTPRequestHandler):
    """The jobs of one run attempt, as a rendered gate reads them."""

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        expected = f"/repos/{self.server.repository}/actions/runs/{self.server.run}/attempts/1/jobs"
        if url.path == expected and self.server.jobs is not None:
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


class RenderedGateCase(unittest.TestCase):
    """One rendered gate step, served its run's jobs from a local API."""

    REPOSITORY = ""
    RUN = ""

    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), JobApi)
        self.server.jobs = []
        self.server.repository = self.REPOSITORY
        self.server.run = self.RUN
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.summary = os.path.join(self.area.name, "summary")
        self.output = os.path.join(self.area.name, "output")

    def api(self):
        return f"http://127.0.0.1:{self.server.server_port}"

    def run_script(self, script, jobs, environment, api=None, cwd=None):
        """Run the step's own shell the way the workflow runs it."""
        self.server.jobs = jobs
        values = dict(os.environ)
        values.update(environment)
        # The step must see the fixture's run, not the workflow's own: a runner
        # exports these, and a harness that inherits them reads the real repository.
        values.update({
            "GITHUB_REPOSITORY": self.REPOSITORY,
            "GITHUB_RUN_ID": self.RUN,
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_API_URL": api or self.api(),
            "GITHUB_STEP_SUMMARY": self.summary,
            "GITHUB_OUTPUT": self.output,
        })
        return subprocess.run(  # nosec B603,B607: fixed argv, no shell built from input
            ["bash", "-e", "-o", "pipefail", "-c", script],
            cwd=cwd or ROOT, env=values, capture_output=True, text=True, timeout=120)

    def written(self, path):
        return Path(path).read_text(encoding="utf-8") if os.path.exists(path) else ""
