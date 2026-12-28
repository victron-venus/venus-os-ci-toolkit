"""A promotion is decided by this commit's verification, not by a cancelled wave.

The success gate in `channel-promote.yml` calls `scripts/check_promotion_checks.py`.
These contracts run the shipped step itself against a local API serving the
payloads recorded from the commit a cancelled convergence run disqualified
(`462e1c61`, 2026-12-18), so the exclusion rule is exercised as written rather
than restated here. The unit contracts below drive the same decision directly and
pin the cases the recorded payload does not cover: a queued check, a failed check
from another workflow, a check published by an app that is not Actions.

The exclusion is a classification, not a list of workflows to ignore: every workflow
is a payload check unless the table says it observes the estate instead, and a
workflow the table does not name is a payload check the run names as unclassified.
The contracts below pin both directions - what an unsettled payload check does, what
an unsettled observation does not do, and that the commit's own workflow list is what
the gate reads.
"""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
from pathlib import Path
import re
import subprocess  # nosec B404: fixed argv, no shell built from input, throwaway server
import sys
import tempfile
import threading
import unittest
import urllib.parse

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import check_promotion_checks as gate  # noqa: E402

WORKFLOWS = ROOT / ".github" / "workflows"
WORKFLOW = WORKFLOWS / "channel-promote.yml"
STEP = "Refuse a commit whose checks are not all successful"
RECORDED = ROOT / "tests" / "fixtures" / "promotion-checks"
INCIDENT = "462e1c61b45b612233cd15238dba9d8b6d3131aa"
CONVERGE = ".github/workflows/toolkit-pin-converge.yml"
POST_RELEASE = ".github/workflows/post-release-version-bump.yml"
RELEASE = ".github/workflows/release-pipeline.yml"
RELEASE_BUILD = ".github/workflows/release-build.yml"
BUDGET = ".github/workflows/runner-budget.yml"
BEHIND = ".github/workflows/behind-head-updater.yml"
RED_AUDIT = ".github/workflows/red-audit.yml"
CACHE_PRUNE = ".github/workflows/cache-prune.yml"
RENOVATE = ".github/workflows/renovate.yml"
AUTO_MERGE = ".github/workflows/auto-merge.yml"
AUTO_MERGE_PRS = ".github/workflows/auto-merge-prs.yml"
UNCLASSIFIED = ".github/workflows/added-after-the-table-was-written.yml"


def carried_workflows():
    """The workflow files this repository carries, as the contents API lists them."""
    return [
        {"path": f".github/workflows/{path.name}", "name": path.name, "type": "file"}
        for path in sorted(WORKFLOWS.iterdir())
        if path.suffix in (".yml", ".yaml")
    ]

class RecordedApi(http.server.BaseHTTPRequestHandler):
    """The recorded payloads, served at the paths the gate reads.

    A bundle that sets `page_size` makes the check-run listing arrive in pages with
    a `Link` header, so the gate's own pagination is exercised rather than assumed.
    A path the bundle cannot answer is a 404, which the gate must report as a read
    it could not make.
    """

    def do_GET(self):
        bundle = self.server.bundle
        url = urllib.parse.urlsplit(self.path)
        page = int((urllib.parse.parse_qs(url.query).get("page") or ["1"])[0])
        run = re.fullmatch(r"/repos/[^/]+/[^/]+/actions/runs/(\d+)", url.path)
        link = ""
        if url.path.endswith("/check-runs") and bundle.get("unreadable"):
            payload, status = {"message": "unavailable for this test"}, 503
        elif url.path.endswith("/check-runs"):
            runs = bundle["check_runs"]
            size = bundle.get("page_size") or len(runs) or 1
            payload = {"total_count": bundle.get("total_count", len(runs)),
                       "check_runs": runs[(page - 1) * size: page * size]}
            if page * size < len(runs):
                link = (f'<http://{self.headers["Host"]}{url.path}'
                        f'?per_page=100&page={page + 1}>; rel="next"')
            status = 200
        elif url.path.endswith("/contents/.github/workflows"):
            listed = bundle.get("contents")
            payload = {"message": "not recorded: " + url.path} if listed is None else listed
            status = 404 if listed is None else 200
        elif url.path.endswith("/statuses"):
            payload, status = bundle["statuses"], 200
        elif run and bundle["runs"].get(run.group(1)) is not None:
            payload, status = bundle["runs"][run.group(1)], 200
        else:
            payload, status = {"message": "not recorded: " + url.path}, 404
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if link:
            self.send_header("Link", link)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        """Keep the suite's own output to its assertions."""


def step_script():
    """The shipped command, taken from the workflow rather than copied."""
    document = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    for step in document["jobs"]["promote"]["steps"]:
        if step.get("name") == STEP:
            return step["run"]
    raise AssertionError(f"{WORKFLOW} has no step named {STEP!r}")


def recorded(name):
    return json.loads((RECORDED / name).read_text(encoding="utf-8"))


def incident_bundle(**overrides):
    """The recorded payloads for the commit a cancelled convergence run blocked."""
    bundle = {
        "check_runs": recorded("checks-462e1c61.json")["check_runs"],
        "statuses": recorded("statuses-462e1c61.json")["statuses"],
        "runs": recorded("runs-462e1c61.json")["runs"],
        "contents": carried_workflows(),
    }
    bundle.update(overrides)
    return bundle


def check_run(name, status="completed", conclusion="success", run=50276805270,
              app="github-actions", repository="victron-venus/venus-os-ci-toolkit"):
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "app": {"slug": app},
        "details_url": (
            f"https://github.com/{repository}/actions/runs/{run}/job/1"
            if app == "github-actions" else "https://sonarcloud.io/dashboard?id=x"
        ),
        "check_suite": {"id": run},
    }


def provenance(runs):
    """Resolve a check run to its workflow the way the shipped gate does.

    A recorded run table is keyed by the run id as JSON spells it, and the URL a
    check run carries spells the same id as a number.
    """
    table = {int(key): record for key, record in runs.items()}

    def resolve(check):
        record = table.get(gate.actions_run_id(check))
        if isinstance(record, str):
            return record
        return record.get("path") if record else None

    return resolve


def verdict(check_runs, statuses=(), runs=None, own_job="Promote stable", jobs=None):
    return gate.decide(check_runs, list(statuses), provenance(runs or {}), own_job, jobs)


def rendered(check_runs, statuses=(), runs=None, own_job="Promote stable", workflows=None,
             jobs=None):
    """The gate's own output for a decision, so the test reads what a reader reads."""
    decision = verdict(check_runs, statuses, runs, own_job, jobs)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = gate.report(check_runs, len(check_runs), decision, INCIDENT,
                           "victron-venus/venus-os-ci-toolkit", workflows)
    return code, out.getvalue(), err.getvalue()


def job_record(runner="", steps=0, conclusion="cancelled", name="a job"):
    """The one job record the gate reads: a runner, and the step list it left behind."""
    return {
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "runner_name": runner,
        "steps": [{"name": "step " + str(index), "conclusion": "success"}
                  for index in range(steps)],
        "labels": ["macos-26"],
    }


class RecordedJobs:
    """The job API, answered from a table: `{job id: record}`."""

    def __init__(self, records):
        self.records = records
        self.read = []

    def __call__(self, check):
        job_id = gate.job_url_id(check)
        self.read.append(job_id)
        if job_id is None:
            return None, "its details_url names no Actions job"
        if job_id not in self.records:
            return None, "GET actions/jobs/" + str(job_id) + " answered HTTP 404"
        return self.records[job_id], ""


class PromotionDecisionTests(unittest.TestCase):
    def test_every_successful_check_passes(self):
        runs = {1: RELEASE}
        decision = verdict(
            [check_run("Quality gate", run=1), check_run("fuzz", conclusion="skipped", run=1)],
            runs=runs)
        self.assertEqual(
            (decision.refusals, decision.unevaluated, decision.exclusions,
             decision.statuses), ([], [], [], []))

    def test_a_failed_check_refuses_and_is_named(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1), check_run("Release gate", conclusion="failure", run=1)],
            runs={1: RELEASE})
        self.assertEqual(code, 1)
        self.assertIn("1 check run(s) at " + INCIDENT + " are not successful and completed", err)
        self.assertIn("Release gate: completed/failure", err)
        self.assertNotIn("Quality gate:", err)

    def test_a_queued_check_refuses(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1), check_run("Release gate", status="queued", conclusion=None, run=1)],
            runs={1: RELEASE})
        self.assertEqual(code, 1)
        self.assertIn("Release gate: queued", err)

    def test_a_cancelled_convergence_render_is_excluded(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Render 4alvit", conclusion="cancelled", run=2)],
            runs={1: RELEASE, 2: CONVERGE})
        self.assertEqual(code, 0, err)
        self.assertIn("excluded 1 check run(s) from 1 workflow(s)", out)
        self.assertIn("Render 4alvit: completed/cancelled", out)
        self.assertIn(CONVERGE, out)

    def test_an_excluded_workflows_failure_does_not_refuse(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Converge summary", conclusion="failure", run=2)],
            runs={1: RELEASE, 2: CONVERGE})
        self.assertEqual(code, 0, err)
        self.assertIn("Converge summary: completed/failure", out)

    def test_a_cancelled_check_from_any_other_workflow_still_refuses(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Estate drift", conclusion="cancelled", run=3)],
            runs={1: RELEASE, 3: ".github/workflows/toolkit-drift.yml"})
        self.assertEqual(code, 1)
        self.assertIn("Estate drift: completed/cancelled", err)

    def test_a_check_from_an_app_that_is_not_actions_still_refuses(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("SonarCloud Code Analysis", conclusion="failure", app="sonarqubecloud")],
            runs={1: RELEASE})
        self.assertEqual(code, 1)
        self.assertIn("SonarCloud Code Analysis: completed/failure", err)

    def test_an_unreadable_workflow_identity_still_refuses(self):
        """A provenance the gate cannot read is not an exclusion."""
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Render 4alvit", conclusion="cancelled", run=9)],
            runs={1: RELEASE})
        self.assertEqual(code, 1)
        self.assertIn("Render 4alvit: completed/cancelled", err)

    def test_the_promotion_does_not_count_against_itself(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Promote stable", status="in_progress", conclusion=None, run=4)],
            runs={1: RELEASE, 4: gate.OWN_WORKFLOW})
        self.assertEqual(code, 0, err)
        self.assertIn("Promote stable: in_progress", out)
        self.assertIn(gate.OWN_WORKFLOW, out)

    def test_the_promotion_is_excluded_by_name_when_its_own_run_cannot_be_read(self):
        """The safety net: the run doing the reading is the one that may not answer."""
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Promote stable", conclusion="failure", run=77)],
            runs={1: RELEASE})
        self.assertEqual(code, 0, err)
        self.assertIn("Promote stable: completed/failure", out)

    def test_a_job_another_workflow_named_like_the_promotion_still_refuses(self):
        """The exemption is this workflow's, not a string another workflow may adopt."""
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Promote stable", conclusion="failure", run=5)],
            runs={1: RELEASE, 5: ".github/workflows/toolkit-drift.yml"})
        self.assertEqual(code, 1)
        self.assertIn("Promote stable: completed/failure", err)

    def test_a_passing_commit_status_is_clean_and_a_failing_one_refuses(self):
        clean = verdict([check_run("Quality gate", run=1)],
                        statuses=[{"context": "some/check", "state": "success"}],
                        runs={1: RELEASE})
        self.assertEqual(
            (clean.refusals, clean.unevaluated, clean.exclusions, clean.statuses),
            ([], [], [], []))
        code, out, err = rendered(
            [check_run("Quality gate", run=1)],
            statuses=[{"context": "some/check", "state": "failure"}],
            runs={1: RELEASE})
        self.assertEqual(code, 1)
        self.assertIn("1 commit status(es) at", err)
        self.assertIn("some/check: failure", err)

    def test_a_pass_says_when_it_excluded_nothing(self):
        code, out, err = rendered([check_run("Quality gate", run=1)], runs={1: RELEASE})
        self.assertEqual(code, 0, err)
        self.assertIn("excluded: none", out)

    def test_the_step_decides_through_the_shipped_script(self):
        """The rule lives in the tested script, not in a second copy of it."""
        script = step_script()
        self.assertIn("scripts/check_promotion_checks.py", script)
        self.assertNotIn("gh api", script)


class PayloadClassificationTests(unittest.TestCase):
    """A check run is a condition only when it verifies the payload being promoted.

    A month-long measurement of the estate holds `Measure this month's allowance` in
    progress for as long as the month's job records take, and on 2026-12-18 it refused
    the promotion of the main commit it was attached to while `build / package`, which
    does verify that commit, was still running. The contracts below separate the two.
    """

    def test_an_unsettled_payload_check_refuses_and_is_named(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("build / package", status="in_progress", conclusion=None, run=2)],
            runs={1: RELEASE, 2: RELEASE_BUILD})
        self.assertEqual(code, 1, out)
        self.assertIn("build / package: in_progress", err)

    def test_an_unsettled_measurement_of_the_estate_is_excluded_and_does_not_refuse(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Measure this month's allowance", status="in_progress",
                       conclusion=None, run=2)],
            runs={1: RELEASE, 2: BUDGET})
        self.assertEqual(code, 0, err)
        self.assertIn("Measure this month's allowance: in_progress", out)
        self.assertIn(BUDGET, out)
        self.assertIn("excluded 1 check run(s) from 1 workflow(s)", out)

    def test_a_workflow_the_table_does_not_name_is_a_payload_check(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Something new", status="in_progress", conclusion=None, run=2)],
            runs={1: RELEASE, 2: UNCLASSIFIED})
        self.assertEqual(code, 1, out)
        self.assertIn("Something new: in_progress", err)

    def test_an_unsettled_dependency_update_is_excluded_and_does_not_refuse(self):
        """The updater reports what upstream offered, so its run cannot gate this commit.

        On 2026-12-21 promotion run 50918173786 refused `9b25982f` because the nightly
        `renovate` sweep was still in progress against it: the updater reads the
        estate's dependency manifests and resolves them against package indexes, so
        its outcome is a statement about those indexes, not about these bytes. The
        contract below is that payload, with the same check run in the same state.
        """
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("renovate", status="in_progress", conclusion=None, run=2)],
            runs={1: RELEASE, 2: RENOVATE})
        self.assertEqual(code, 0, err)
        self.assertIn("renovate: in_progress", out)
        self.assertIn(RENOVATE, out)
        self.assertIn("excluded 1 check run(s) from 1 workflow(s)", out)

    def test_the_same_unsettled_state_in_an_unknown_workflow_still_refuses(self):
        """One classification, not a relaxation: the job's name cannot excuse it."""
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("renovate", status="in_progress", conclusion=None, run=2)],
            runs={1: RELEASE, 2: UNCLASSIFIED})
        self.assertEqual(code, 1, out)
        self.assertIn("renovate: in_progress", err)

    def test_a_failure_in_an_observing_workflow_does_not_refuse(self):
        for workflow, name in ((BUDGET, "Measure this month's allowance"),
                               (BEHIND, "Advance stranded heads"),
                               (RED_AUDIT, "Read the open reds"),
                               (AUTO_MERGE, "Auto Merge"),
                               (AUTO_MERGE_PRS, "Auto Merge PRs"),
                               (CONVERGE, "Converge summary"),
                               (RENOVATE, "renovate")):
            with self.subTest(workflow=workflow):
                code, out, err = rendered(
                    [check_run("Quality gate", run=1),
                     check_run(name, conclusion="failure", run=2)],
                    runs={1: RELEASE, 2: workflow})
                self.assertEqual(code, 0, err)
                self.assertIn(f"{name}: completed/failure", out)

    def test_a_failure_in_a_payload_workflow_refuses_with_its_name(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("build / package", conclusion="failure", run=2)],
            runs={1: RELEASE, 2: RELEASE_BUILD})
        self.assertEqual(code, 1, out)
        self.assertIn("build / package: completed/failure", err)

    def test_a_refusal_counts_what_it_read_and_what_it_ignored(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("build / package", status="in_progress", conclusion=None, run=2),
             check_run("Measure this month's allowance", status="in_progress",
                       conclusion=None, run=3),
             check_run("Advance stranded heads", conclusion="failure", run=4)],
            runs={1: RELEASE, 2: RELEASE_BUILD, 3: BUDGET, 4: BEHIND})
        self.assertEqual(code, 1, out)
        self.assertIn("1 check run(s) refused, 2 excluded from 2 workflow(s)", err)
        self.assertIn("excluded 2 check run(s) from 2 workflow(s)", out)
        self.assertIn("Measure this month's allowance: in_progress", out)
        self.assertIn(BUDGET, out)
        self.assertIn(BEHIND, out)

    def test_a_pass_states_the_classification_it_read(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run("Advance stranded heads", conclusion="failure", run=2)],
            runs={1: RELEASE, 2: BEHIND},
            workflows=[RELEASE, BEHIND])
        self.assertEqual(code, 0, err)
        self.assertIn(
            f"workflows at {INCIDENT}: 2 (1 payload, 1 not payload, 0 unclassified)", out)

    def test_a_workflow_the_commit_carries_but_the_table_does_not_name_is_named(self):
        """An unknown workflow is never silently excluded, and the run says which."""
        code, out, err = rendered(
            [check_run("Quality gate", run=1)], runs={1: RELEASE},
            workflows=[RELEASE, UNCLASSIFIED])
        self.assertEqual(code, 0, err)
        self.assertIn("::warning::" + UNCLASSIFIED, out)
        self.assertIn("payload check by default", out)
        self.assertIn("1 payload, 0 not payload, 1 unclassified", out)

    def test_the_table_classifies_every_workflow_this_repository_carries(self):
        """The table is the remembered list, so the suite holds it to the directory."""
        carried = {entry["path"] for entry in carried_workflows()}
        self.assertEqual(set(gate.WORKFLOW_CLASSIFICATION), carried)
        for workflow, entry in gate.WORKFLOW_CLASSIFICATION.items():
            with self.subTest(workflow=workflow):
                self.assertIn(entry.kind, (gate.PAYLOAD, gate.NOT_PAYLOAD))
                self.assertGreater(len(entry.reason.split()), 4)

    def test_the_observing_workflows_are_the_ones_that_read_the_estate(self):
        observing = {workflow for workflow, entry in gate.WORKFLOW_CLASSIFICATION.items()
                     if entry.kind == gate.NOT_PAYLOAD}
        self.assertEqual(observing, {
            ".github/workflows/channel-promote.yml",
            ".github/workflows/renovate-ci-reconcile.yml",
            ".github/workflows/scanner-database-refresh.yml",
            CONVERGE, POST_RELEASE, BUDGET, BEHIND, RED_AUDIT, AUTO_MERGE, AUTO_MERGE_PRS,
            CACHE_PRUNE, RENOVATE,
        })
        for workflow in (RELEASE, RELEASE_BUILD, ".github/workflows/quality-gate.yml"):
            self.assertEqual(gate.WORKFLOW_CLASSIFICATION[workflow].kind, gate.PAYLOAD)


class NeverEvaluatedTests(unittest.TestCase):
    """A leg no runner was ever placed on says nothing about the commit, and says so.

    Both payloads are real. `check-2 / Secret recovery (macos-26, 3.12|3.14)` settled
    `cancelled` with `runner_name: ""` and an empty step list at `6de791aa…` and
    `69bd7648…` on 2026-12-23, and those two legs refused the toolkit's promotions
    while every leg that ran had passed. `check-0 / Recovery journey` in
    `4alvit/room-inventory-ios` settled `cancelled` after eight steps on a runner,
    and that one ran: counting it as unevaluated would publish a leg nobody finished
    as a leg nobody had to.
    """

    LEG = "check-2 / Secret recovery (macos-26, 3.12)"
    def starved(self, **overrides):
        records = {1: job_record(runner="", steps=0, name=self.LEG)}
        records.update(overrides)
        return RecordedJobs(records)

    def test_a_starved_leg_promotes_and_is_named_with_its_count(self):
        code, out, err = rendered(
            [check_run("Quality gate", run=1),
             check_run(self.LEG, conclusion="cancelled", run=1)],
            runs={1: RELEASE}, jobs=self.starved())
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertIn(
            "unevaluated: 1 (victron-venus/venus-os-ci-toolkit#" + self.LEG + ")", out)
        self.assertIn(self.LEG + ": completed/cancelled - no runner was assigned", out)
        self.assertIn("never evaluated: no runner was assigned and no step ran", out)

    def test_a_starved_leg_is_exported_for_the_tag_annotation(self):
        """The tag a promotion writes carries the count, so the channel records it."""
        with tempfile.TemporaryDirectory() as area:
            environment = os.path.join(area, "env")
            summary = os.path.join(area, "summary")
            previous = {name: os.environ.get(name) for name in ("GITHUB_ENV",
                                                                "GITHUB_STEP_SUMMARY")}
            os.environ["GITHUB_ENV"], os.environ["GITHUB_STEP_SUMMARY"] = environment, summary
            try:
                code, _out, err = rendered(
                    [check_run(self.LEG, conclusion="cancelled", run=1)],
                    runs={1: RELEASE}, jobs=self.starved())
            finally:
                for name, value in previous.items():
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value
            self.assertEqual(code, 0, err)
            with open(environment, encoding="utf-8") as exported:
                self.assertIn("PROMOTION_UNEVALUATED=unevaluated: 1 ("
                              "victron-venus/venus-os-ci-toolkit#" + self.LEG + ")",
                              exported.read())
            with open(summary, encoding="utf-8") as written:
                self.assertIn("unevaluated: 1", written.read())

    def test_a_failed_leg_refuses_even_beside_a_starved_one(self):
        """A failure is a verdict: it refuses, and it is never counted as unevaluated."""
        code, out, err = rendered(
            [check_run(self.LEG, conclusion="cancelled", run=1),
             check_run("check-2 / iOS tests", conclusion="failure", run=1)],
            runs={1: RELEASE}, jobs=self.starved())
        self.assertEqual(code, 1)
        self.assertIn("check-2 / iOS tests: completed/failure", err)
        self.assertNotIn("unevaluated: 1 (victron-venus/venus-os-ci-toolkit#"
                         "check-2 / iOS tests", out)
        self.assertIn("unevaluated: 1 (victron-venus/venus-os-ci-toolkit#" + self.LEG + ")",
                      out)

    def test_a_cancelled_leg_that_ran_steps_refuses_and_says_how_many(self):
        code, out, err = rendered(
            [check_run("check-0 / Recovery journey", conclusion="cancelled", run=1)],
            runs={1: RELEASE},
            jobs=RecordedJobs({1: job_record(runner="GitHub Actions 1000196433",
                                              steps=8)}))
        self.assertEqual(code, 1)
        self.assertIn("8 step(s) ran on GitHub Actions 1000196433", err)
        self.assertIn("unevaluated: 0", out)

    def test_a_runner_assigned_with_no_step_refuses_as_undistinguishable(self):
        """Neither a placed job nor an absent one: the evidence cannot tell them apart."""
        code, out, err = rendered(
            [check_run(self.LEG, conclusion="cancelled", run=1)],
            runs={1: RELEASE},
            jobs=RecordedJobs({1: job_record(runner="", steps=0) | {
                "runner_name": "GitHub Actions 1000000001"}}))
        self.assertEqual(code, 1)
        self.assertIn("was assigned and no step is recorded, so whether anything was "
                      "evaluated cannot be told", err)

    def test_a_job_the_api_would_not_answer_refuses_with_what_it_could_not_read(self):
        code, out, err = rendered(
            [check_run(self.LEG, conclusion="cancelled", run=1)],
            runs={1: RELEASE}, jobs=RecordedJobs({}))
        self.assertEqual(code, 1)
        self.assertIn("the job behind it could not be read: GET actions/jobs/1 "
                      "answered HTTP 404", err)

    def test_a_cancelled_check_from_another_app_refuses_for_lack_of_a_job(self):
        """SonarCloud's own cancellation is not the absence of a runner."""
        code, out, err = rendered(
            [check_run("SonarCloud Code Analysis", conclusion="cancelled",
                       app="sonarqubecloud")],
            runs={1: RELEASE}, jobs=RecordedJobs({}))
        self.assertEqual(code, 1)
        self.assertIn("names no Actions job", err)

    def test_a_timed_out_leg_before_any_step_is_unevaluated_too(self):
        code, out, err = rendered(
            [check_run(self.LEG, conclusion="timed_out", run=1)],
            runs={1: RELEASE},
            jobs=RecordedJobs({1: job_record(runner="", steps=0,
                                              conclusion="timed_out")}))
        self.assertEqual(code, 0, err)
        self.assertIn("unevaluated: 1 (victron-venus/venus-os-ci-toolkit#" + self.LEG + ")",
                      out)

    def test_a_fully_green_run_names_nothing(self):
        code, out, err = rendered([check_run("Quality gate", run=1), ],
                                  runs={1: RELEASE}, jobs=RecordedJobs({}))
        self.assertEqual(code, 0, err)
        self.assertIn("unevaluated: 0\n", out)
        self.assertNotIn("unevaluated: 0 (", out)

    def test_a_queue_with_no_runner_is_never_read_as_unevaluated(self):
        """A queued leg has not settled: it refuses, and the job record is not asked."""
        jobs = self.starved()
        code, out, err = rendered(
            [check_run(self.LEG, status="queued", conclusion=None, run=1)],
            runs={1: RELEASE}, jobs=jobs)
        self.assertEqual(code, 1)
        self.assertEqual(jobs.read, [])
        self.assertIn(self.LEG + ": queued", err)

    def test_the_tag_annotation_carries_the_count(self):
        """The step that writes the channel tag reads what the gate exported."""
        document = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        steps = document["jobs"]["promote"]["steps"]
        tag = next(step for step in steps if step.get("name") == "Move the annotated channel tag")
        self.assertIn("unevaluated=${PROMOTION_UNEVALUATED:-unevaluated: 0}", tag["run"])
        self.assertIn(r"\n%s\nReason:", tag["run"])


class RecordedIncidentTests(unittest.TestCase):
    """The recorded payload of the commit a cancelled convergence run blocked."""

    def test_the_incident_commit_is_promotable(self):
        bundle = incident_bundle()
        decision = verdict(
            bundle["check_runs"], bundle["statuses"], bundle["runs"])
        self.assertEqual(decision.refusals, [])
        self.assertEqual(decision.unevaluated, [])
        self.assertEqual(decision.statuses, [])
        self.assertEqual(
            sorted(check["name"] for check, _ in decision.exclusions),
            ["Converge summary", "Promote stable", "Render 4alvit", "Render ha-homelab",
             "Render open-ott-play", "Render victron-venus"])

    def test_a_convergence_run_that_is_not_the_only_red_still_refuses(self):
        bundle = incident_bundle()
        bundle["check_runs"] = bundle["check_runs"] + [
            check_run("checks / check-2 / Workflow contracts", status="in_progress",
                      conclusion=None, run=50276805270)]
        decision = verdict(
            bundle["check_runs"], bundle["statuses"], bundle["runs"])
        self.assertEqual([check["name"] for check, _ in decision.refusals],
                         ["checks / check-2 / Workflow contracts"])


class ApiPathValueTests(unittest.TestCase):
    """A value the gate interpolates into an API path is that component's shape, or refused.

    `gh api` takes its argument verbatim: a value carrying a space, a newline, a
    semicolon or another slash would change what the call means, and one that is not
    a path component at all is not a repository, revision or run id this gate can
    read. Each is refused by name before any call is made.
    """

    def test_a_repository_that_is_not_owner_slash_name_is_refused_by_name(self):
        for value in ("victron-venus", "victron-venus/", "/venus-os-ci-toolkit",
                      "victron-venus/venus/os", "victron-venus/venus os",
                      "victron-venus/venus;id", "victron-venus/venus-os-ci-toolkit\n",
                      "victron-venus/venus-os-ci-toolkit\nrepos/x/y", " victim", ""):
            with self.subTest(value=value):
                with self.assertRaises(gate.Refusal) as caught:
                    gate.checked_repository(value)
                self.assertIn("repository", str(caught.exception))
                self.assertIn(repr(value), str(caught.exception))

    def test_a_well_formed_repository_is_returned_unchanged(self):
        for value in ("victron-venus/venus-os-ci-toolkit", "4alvit/a.b_c-d", "o/r"):
            with self.subTest(value=value):
                self.assertEqual(gate.checked_repository(value), value)

    def test_a_revision_that_is_not_a_full_commit_sha_is_refused_by_name(self):
        good = INCIDENT
        for value in ("58267b5b", good.upper(), good + "\n", " " + good, "HEAD", "main",
                      good[:-1], good + "0", "z" * 40, ""):
            with self.subTest(value=value):
                with self.assertRaises(gate.Refusal) as caught:
                    gate.checked_revision(value)
                self.assertIn("revision", str(caught.exception))
                self.assertIn(repr(value), str(caught.exception))
        self.assertEqual(gate.checked_revision(good), good)

    def test_a_run_id_that_is_not_a_positive_integer_is_refused_by_name(self):
        for value in ("0", "-1", " 12", "12 ", "12a", "1.5", "0x10", ""):
            with self.subTest(value=value):
                with self.assertRaises(gate.Refusal) as caught:
                    gate.checked_run_id(value)
                self.assertIn("run id", str(caught.exception))
                self.assertIn(repr(value), str(caught.exception))
        self.assertEqual(gate.checked_run_id("50287016628"), 50287016628)

    def test_a_check_run_whose_url_carries_no_run_id_has_no_provenance(self):
        for url in ("https://github.com/o/r/actions/runs/0/job/1",
                    "https://github.com/o/r/actions/runs//job/1",
                    "https://sonarcloud.io/dashboard?id=x", "", None):
            with self.subTest(url=url):
                check = check_run("Quality gate")
                check["details_url"] = url
                self.assertIsNone(gate.actions_run_id(check))

    def test_a_refused_revision_never_builds_a_path(self):
        """The refusal happens before `gh` is asked, so no argv carries the value."""
        with self.assertRaises(gate.Refusal):
            gate.read("victron-venus/venus-os-ci-toolkit", "58267b5b")


@unittest.skipIf(sys.platform == "win32", "the step is a POSIX shell command")
class ShippedGateTests(unittest.TestCase):
    """The step as the workflow writes it, driven by the recorded payloads."""

    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RecordedApi)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.api = f"http://127.0.0.1:{self.server.server_port}"
        self.script = step_script()

    def run_gate(self, bundle, revision=INCIDENT, repository="victron-venus/venus-os-ci-toolkit",
                 token="fixture-token"):
        self.server.bundle = bundle
        environment = dict(os.environ)
        for name in gate.TOKEN_NAMES:
            environment.pop(name, None)
        if token:
            environment["GH_TOKEN"] = token
        environment.update(
            GITHUB_API_URL=self.api,
            GITHUB_REPOSITORY=repository,
            CHANNEL="stable",
            REVISION=revision,
        )
        return subprocess.run(  # nosec B603,B607: fixed argv, no shell built from input
            ["bash", "-e", "-o", "pipefail", "-c", self.script],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_the_incident_commit_clears_the_shipped_gate(self):
        completed = self.run_gate(incident_bundle())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(f"check runs: 66 at {INCIDENT}", completed.stdout)
        self.assertIn("excluded 6 check run(s) from 2 workflow(s)", completed.stdout)
        self.assertIn(CONVERGE, completed.stdout)
        self.assertIn("Render open-ott-play: completed/cancelled", completed.stdout)

    def test_a_genuinely_failing_check_is_refused_and_named(self):
        bundle = incident_bundle()
        bundle["check_runs"] = bundle["check_runs"] + [
            check_run("Release gate", conclusion="failure", run=50276805270)]
        completed = self.run_gate(bundle)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("1 check run(s) at " + INCIDENT, completed.stderr)
        self.assertIn("Release gate: completed/failure", completed.stderr)

    def test_a_running_promotion_does_not_count_against_itself(self):
        bundle = incident_bundle()
        bundle["check_runs"] = [run for run in bundle["check_runs"]
                                if run["name"] != "Promote stable"] + [
            check_run("Promote stable", status="in_progress", conclusion=None,
                      run=50279329162)]
        completed = self.run_gate(bundle)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(gate.OWN_WORKFLOW, completed.stdout)

    def test_a_failing_commit_status_is_still_refused(self):
        bundle = incident_bundle()
        bundle["statuses"] = [{"context": "some/check", "state": "failure"}]
        completed = self.run_gate(bundle)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("1 commit status(es) at", completed.stderr)
        self.assertIn("some/check: failure", completed.stderr)

    def test_the_gate_states_the_workflows_the_commit_carries(self):
        completed = self.run_gate(incident_bundle())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        carried = len(carried_workflows())
        self.assertIn(f"workflows at {INCIDENT}: {carried} (", completed.stdout)
        self.assertIn("0 unclassified", completed.stdout)
        self.assertNotIn("::warning::", completed.stdout)

    def test_a_workflow_the_commit_added_is_named_as_an_unclassified_payload_check(self):
        bundle = incident_bundle()
        bundle["contents"] = bundle["contents"] + [
            {"path": UNCLASSIFIED, "name": "added-after-the-table-was-written.yml",
             "type": "file"}]
        completed = self.run_gate(bundle)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("::warning::" + UNCLASSIFIED, completed.stdout)
        self.assertIn("1 unclassified", completed.stdout)

    def test_a_workflow_list_it_could_not_read_refuses(self):
        """A list this gate could not read is not a verdict, and not a silent skip."""
        bundle = incident_bundle()
        bundle["contents"] = None
        completed = self.run_gate(bundle)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(".github/workflows", completed.stderr)
        self.assertIn("404", completed.stderr)

    def test_a_malformed_repository_is_refused_by_name_before_any_call(self):
        completed = self.run_gate(incident_bundle(),
                                  repository="victron-venus/venus os")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("repository", completed.stderr)
        self.assertIn("victron-venus/venus os", completed.stderr)
        self.assertNotIn("answered HTTP", completed.stderr)

    def test_a_malformed_revision_is_refused_by_name_before_any_call(self):
        completed = self.run_gate(incident_bundle(), revision="58267b5b")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("revision", completed.stderr)
        self.assertNotIn("answered HTTP", completed.stderr)

    def test_a_repository_the_shipped_gate_could_not_read_is_refused_by_name(self):
        """An empty GITHUB_REPOSITORY is a refusal, not a call to `repos//commits/...`."""
        completed = self.run_gate(incident_bundle(), repository="")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("repository", completed.stderr)
        self.assertNotIn("answered HTTP", completed.stderr)

    def test_a_well_formed_set_decides_exactly_as_before(self):
        """The same recorded payload, through the same step, keeps its verdict and names."""
        completed = self.run_gate(incident_bundle())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(f"check runs: 66 at {INCIDENT}, commit statuses: clean\n",
                      completed.stdout)
        self.assertIn("excluded 6 check run(s) from 2 workflow(s)", completed.stdout)
        self.assertEqual(completed.stderr, "")

    def test_a_listing_that_arrives_in_pages_is_read_whole(self):
        bundle = incident_bundle()
        bundle["page_size"] = 20
        completed = self.run_gate(bundle)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(f"check runs: 66 at {INCIDENT}, commit statuses: clean", completed.stdout)

    def test_a_read_the_api_will_not_answer_refuses_the_promotion(self):
        completed = self.run_gate(dict(incident_bundle(), unreadable=True))
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("answered HTTP 503", completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)

    def test_a_missing_token_is_refused_by_name(self):
        completed = self.run_gate(incident_bundle(), token=None)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("GH_TOKEN or GITHUB_TOKEN is required", completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)

    def test_a_commit_without_check_runs_is_refused(self):
        completed = self.run_gate({"check_runs": [], "statuses": [], "runs": {}})
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("has no check runs", completed.stderr)

    def test_a_list_shorter_than_the_api_states_is_refused(self):
        bundle = incident_bundle()
        bundle["total_count"] = 66
        bundle["check_runs"] = bundle["check_runs"][:5]
        completed = self.run_gate(bundle)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("read 5 of 66 check run(s)", completed.stderr)


if __name__ == "__main__":
    unittest.main()
