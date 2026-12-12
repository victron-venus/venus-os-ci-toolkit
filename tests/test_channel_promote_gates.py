"""A refused promotion must not disqualify the commit it was aimed at.

The success gate in `channel-promote.yml` reads check runs through `gh`. These contracts run
the shipped script itself with a `gh` shim that serves fixed payloads and applies the step's
own `--jq` filter, so the exclusion rule is exercised as written rather than restated here.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess  # nosec B404: fixed argv, no shell built from input, throwaway shim
import sys
import tempfile
import unittest
import shutil

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "channel-promote.yml"
STEP = "Refuse a commit whose checks are not all successful"
REVISION = "2ddc8e5e78bd3450038b1fc811fe8a5758de6cf5"

SHIM = '''#!/usr/bin/env python3
import json, os, subprocess, sys

arguments = sys.argv[1:]
filter_expression = ""
for index, argument in enumerate(arguments):
    if argument == "--jq" and index + 1 < len(arguments):
        filter_expression = arguments[index + 1]
path = ""
for argument in arguments:
    if argument.startswith("repos/"):
        path = argument
if path.endswith("check-runs?per_page=1"):
    payload = {"total_count": int(os.environ["FAKE_TOTAL"])}
elif "check-runs?" in path:
    payload = {"check_runs": json.loads(os.environ["FAKE_CHECK_RUNS"])}
elif "statuses?" in path:
    payload = json.loads(os.environ.get("FAKE_STATUSES", "[]"))
elif "channel-promote.yml/runs" in path:
    payload = {"workflow_runs": json.loads(os.environ["FAKE_RUNS"])}
else:
    sys.stderr.write("unexpected gh call: %r\\n" % (arguments,))
    raise SystemExit(97)
if not filter_expression:
    print(json.dumps(payload))
    raise SystemExit(0)
completed = subprocess.run(  # nosec B603: fixed argv, this shim's own filter
    ["jq", "-r", filter_expression],
    input=json.dumps(payload),
    text=True,
    capture_output=True,
)
sys.stdout.write(completed.stdout)
sys.stderr.write(completed.stderr)
raise SystemExit(completed.returncode)
'''


def step_script():
    """The shipped command, taken from the workflow rather than copied."""
    document = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    for step in document["jobs"]["promote"]["steps"]:
        if step.get("name") == STEP:
            return step["run"]
    raise AssertionError(f"{WORKFLOW} has no step named {STEP!r}")


def check_run(name, suite, status="completed", conclusion="success"):
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "check_suite": {"id": suite},
    }


@unittest.skipIf(sys.platform == "win32", "the gh shim is a POSIX executable")
@unittest.skipUnless(shutil.which("jq"), "the shim applies the step's filter with jq")
class PromotionSuccessGateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        shim = self.bin / "gh"
        shim.write_text(SHIM, encoding="utf-8")
        shim.chmod(0o755)
        self.script = step_script()

    def run_gate(self, check_runs, runs, statuses=None, total=None):
        environment = dict(os.environ)
        environment.update(
            PATH=f"{self.bin}{os.pathsep}{environment.get('PATH', '')}",
            GH_TOKEN="fixture-token",
            GITHUB_REPOSITORY="victron-venus/venus-os-ci-toolkit",
            CHANNEL="stable",
            REVISION=REVISION,
            FAKE_TOTAL=str(len(check_runs) if total is None else total),
            FAKE_CHECK_RUNS=json.dumps(check_runs),
            FAKE_RUNS=json.dumps(runs),
            FAKE_STATUSES=json.dumps(statuses or []),
        )
        return subprocess.run(  # nosec B603,B607: fixed argv, no shell built from input
            ["bash", "-e", "-o", "pipefail", "-c", self.script],
            cwd=self.root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_a_refused_promotion_on_the_same_commit_is_ignored(self):
        """One failed Promote stable run, everything else green: the commit stays promotable."""
        completed = self.run_gate(
            [
                check_run("Promote stable", 132516590034, conclusion="failure"),
                check_run("Quality gate", 111),
                check_run("candidate", 112),
                check_run("fuzz", 113, conclusion="skipped"),
                check_run("coverage", 114, conclusion="neutral"),
            ],
            [{"id": 49017947162, "check_suite_id": 132516590034}],
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("check runs: 5 at " + REVISION, completed.stdout)

    def test_the_running_promotion_does_not_count_against_itself(self):
        """The job's own check run is in progress while the gate reads the list."""
        completed = self.run_gate(
            [
                check_run("Promote stable", 999, status="in_progress", conclusion=None),
                check_run("Quality gate", 111),
            ],
            [{"id": 49018351011, "check_suite_id": 999}],
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("this workflow's own runs excluded", completed.stdout)

    def test_a_promotion_run_is_excluded_by_its_job_name_alone(self):
        """The exclusion does not depend on the run list answering."""
        completed = self.run_gate(
            [
                check_run("Promote stable", 424242, conclusion="cancelled"),
                check_run("Quality gate", 111),
            ],
            [],
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_a_genuinely_failing_code_check_is_still_refused(self):
        completed = self.run_gate(
            [
                check_run("Promote stable", 132516590034, conclusion="failure"),
                check_run("Quality gate", 111),
                check_run("Release gate", 115, conclusion="failure"),
            ],
            [{"id": 49017947162, "check_suite_id": 132516590034}],
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("1 check run(s) at", completed.stderr)

    def test_a_check_that_is_still_running_is_refused(self):
        completed = self.run_gate(
            [
                check_run("Promote stable", 999, status="in_progress", conclusion=None),
                check_run("Quality gate", 111, status="in_progress", conclusion=None),
            ],
            [{"id": 49018351011, "check_suite_id": 999}],
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("1 check run(s) at", completed.stderr)

    def test_a_failing_commit_status_is_still_refused(self):
        completed = self.run_gate(
            [check_run("Quality gate", 111)],
            [],
            statuses=[{"context": "some/check", "state": "failure"}],
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("1 commit status(es) at", completed.stderr)


if __name__ == "__main__":
    unittest.main()
