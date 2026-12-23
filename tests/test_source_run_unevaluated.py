"""A source run GitHub calls `failure` for a worker nobody placed is still a verdict.

`victron-venus/venus-os-ci-toolkit`'s rc `51379861497` published `v0.1.20-rc.1` with
its `Release gate`, `CI gate` and every payload job successful, and the stable
promotion refused it at `release-versioned: Source run has not completed successfully`
because two hosted `macos-26` workers were cancelled with `runner_name: ""` and no
step: GitHub concludes a run like that as `failure`.

The provenance check reads the truth behind that word - the run's own gate and the
jobs that ran - and states which jobs nobody was placed on. A job that took a step and
did not succeed is a verdict and refuses; evidence it cannot tell apart refuses with
what it could not distinguish. These contracts pin all four answers.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import release_control as rc  # noqa: E402
import release_versioned as versioned  # noqa: E402

REPOSITORY = "victron-venus/venus-os-ci-toolkit"
SOURCE_RUN = 51379861497


def job(name, runner="", steps=0, conclusion="cancelled", status="completed"):
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "runner_name": runner,
        "steps": [{"name": "step " + str(index)} for index in range(steps)],
    }


class StubGitHub:
    """Only the page read `unplaced_jobs` needs; nothing else is reached."""

    repo = REPOSITORY

    def __init__(self, jobs):
        self.jobs = jobs
        self.paths = []

    def pages(self, path, key):
        self.paths.append(path)
        return self.jobs


class UnplacedJobTests(unittest.TestCase):
    def test_a_run_whose_workers_were_never_placed_names_them(self):
        gh = StubGitHub([
            job("checks / CI gate", runner="GitHub Actions 1", steps=6, conclusion="success"),
            job("Release gate", runner="GitHub Actions 2", steps=7, conclusion="success"),
            job("candidate", runner="GitHub Actions 3", steps=17, conclusion="success"),
            job("checks / check-2 / Secret recovery (macos-26, 3.12)"),
            job("checks / check-2 / Secret recovery (macos-26, 3.14)"),
        ])
        self.assertEqual(rc.unplaced_jobs(gh, SOURCE_RUN, 1), (
            "checks / check-2 / Secret recovery (macos-26, 3.12)",
            "checks / check-2 / Secret recovery (macos-26, 3.14)",
        ))
        self.assertEqual(gh.paths,
                         [f"actions/runs/{SOURCE_RUN}/attempts/1/jobs"])

    def test_a_job_that_took_a_step_and_failed_is_a_verdict(self):
        gh = StubGitHub([
            job("Release gate", runner="GitHub Actions 2", steps=7, conclusion="success"),
            job("checks / check-2 / Source-bound OCI tools / Lock review state",
                runner="GitHub Actions 1000469175", steps=5, conclusion="failure"),
        ])
        with self.assertRaisesRegex(rc.ReleaseError, "settled failure after 5 step"):
            rc.unplaced_jobs(gh, SOURCE_RUN, 1)

    def test_a_runner_with_no_step_cannot_be_told_apart(self):
        gh = StubGitHub([job("candidate", runner="GitHub Actions 3", steps=0)])
        with self.assertRaisesRegex(rc.ReleaseError, "whether it evaluated cannot be told"):
            rc.unplaced_jobs(gh, SOURCE_RUN, 1)

    def test_a_job_that_has_not_settled_is_refused(self):
        gh = StubGitHub([job("candidate", status="in_progress", conclusion=None)])
        with self.assertRaisesRegex(rc.ReleaseError, "has not settled"):
            rc.unplaced_jobs(gh, SOURCE_RUN, 1)

    def test_a_run_with_no_recorded_jobs_refuses_rather_than_passing(self):
        with self.assertRaisesRegex(rc.ReleaseError, "recorded no jobs"):
            rc.unplaced_jobs(StubGitHub([]), SOURCE_RUN, 1)


class RecordedAbsenceTests(unittest.TestCase):
    def test_the_line_names_the_run_and_each_job_where_prepare_and_the_body_read_it(self):
        absent = ("checks / check-2 / Secret recovery (macos-26, 3.12)",
                  "checks / check-2 / Secret recovery (macos-26, 3.14)")
        with tempfile.TemporaryDirectory() as area:
            paths = {name: os.path.join(area, name)
                     for name in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT", "GITHUB_ENV")}
            with patch.dict(os.environ, paths):
                line = versioned.record_source_absences(SOURCE_RUN, absent)
            self.assertEqual(
                line,
                "source run 51379861497 published with 2 unevaluated job(s): "
                "checks / check-2 / Secret recovery (macos-26, 3.12), "
                "checks / check-2 / Secret recovery (macos-26, 3.14)")
            self.assertIn(line, Path(paths["GITHUB_STEP_SUMMARY"]).read_text())
            self.assertIn("source_unevaluated=" + line,
                          Path(paths["GITHUB_OUTPUT"]).read_text())
            self.assertIn("SOURCE_UNEVALUATED_JOBS=" + line,
                          Path(paths["GITHUB_ENV"]).read_text())

    def test_a_fully_evaluated_run_states_nothing(self):
        self.assertEqual(versioned.record_source_absences(SOURCE_RUN, ()), "")
        self.assertEqual(versioned.recorded_source_absences(), "")

    def test_the_promoted_chain_names_the_jobs_it_did_not_evaluate(self):
        line = ("source run 51379861497 published with 1 unevaluated job(s): "
                "checks / check-2 / Secret recovery (macos-26, 3.14)")
        with patch.dict(os.environ, {"SOURCE_UNEVALUATED_JOBS": line}):
            body = versioned.candidate_provenance(
                REPOSITORY, "stable", "a" * 40, SOURCE_RUN, "v0.1.20-rc.1")
        self.assertIn(line, body)
        self.assertIn("the promoted chain states which parts of it were not evaluated",
                      body)

    def test_a_chain_with_nothing_absent_states_nothing_extra(self):
        with patch.dict(os.environ, {"SOURCE_UNEVALUATED_JOBS": ""}):
            body = versioned.candidate_provenance(
                REPOSITORY, "stable", "a" * 40, SOURCE_RUN, "v0.1.20-rc.1")
        self.assertNotIn("unevaluated", body)

    def test_the_pipeline_carries_the_line_from_prepare_to_the_publisher(self):
        workflow = versioned_workflow()
        prepare = workflow["jobs"]["prepare"]
        self.assertEqual(prepare["outputs"]["source_unevaluated"],
                         "${{ steps.metadata.outputs.source_unevaluated }}")
        for name in ("candidate", "final"):
            step = next(item for item in workflow["jobs"][name]["steps"]
                        if "SOURCE_UNEVALUATED_JOBS" in (item.get("env") or {}))
            self.assertEqual(step["env"]["SOURCE_UNEVALUATED_JOBS"],
                             "${{ needs.prepare.outputs.source_unevaluated }}")


def versioned_workflow():
    import install_release
    return install_release.release({
        "repository": REPOSITORY,
        "mode": "release",
        "validation_workflows": ["ci.yml"],
        "versioning": {"schema": 1, "kind": "single"},
        "release_notes": "CHANGELOG.md",
    })


if __name__ == "__main__":
    unittest.main()
