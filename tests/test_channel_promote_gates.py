"""A promotion is decided by this commit's verification, not by a cancelled wave.

The success gate in `channel-promote.yml` calls `scripts/check_promotion_checks.py`.
These contracts run the shipped step itself against a local API serving the
payloads recorded from the commit a cancelled convergence run disqualified
(`462e1c61`, 2026-12-18), so the exclusion rule is exercised as written rather
than restated here. The unit contracts below drive the same decision directly and
pin the cases the recorded payload does not cover: a queued check, a failed check
from another workflow, a check published by an app that is not Actions.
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
import threading
import unittest
import urllib.parse

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import check_promotion_checks as gate  # noqa: E402

WORKFLOW = ROOT / ".github" / "workflows" / "channel-promote.yml"
STEP = "Refuse a commit whose checks are not all successful"
RECORDED = ROOT / "tests" / "fixtures" / "promotion-checks"
INCIDENT = "462e1c61b45b612233cd15238dba9d8b6d3131aa"
CONVERGE = ".github/workflows/toolkit-pin-converge.yml"
RELEASE = ".github/workflows/release-pipeline.yml"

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


def verdict(check_runs, statuses=(), runs=None, own_job="Promote stable"):
    refusals, exclusions, failing = gate.decide(
        check_runs, list(statuses), provenance(runs or {}), own_job)
    return refusals, exclusions, failing


def rendered(check_runs, statuses=(), runs=None, own_job="Promote stable"):
    """The gate's own output for a decision, so the test reads what a reader reads."""
    refusals, exclusions, failing = verdict(check_runs, statuses, runs, own_job)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = gate.report(check_runs, len(check_runs), refusals, exclusions, failing,
                           INCIDENT)
    return code, out.getvalue(), err.getvalue()


class PromotionDecisionTests(unittest.TestCase):
    def test_every_successful_check_passes(self):
        runs = {1: RELEASE}
        refusals, exclusions, statuses = verdict(
            [check_run("Quality gate", run=1), check_run("fuzz", conclusion="skipped", run=1)],
            runs=runs)
        self.assertEqual((refusals, exclusions, statuses), ([], [], []))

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
        self.assertEqual(verdict([check_run("Quality gate", run=1)],
                                 statuses=[{"context": "some/check", "state": "success"}],
                                 runs={1: RELEASE}),
                         ([], [], []))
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


class RecordedIncidentTests(unittest.TestCase):
    """The recorded payload of the commit a cancelled convergence run blocked."""

    def test_the_incident_commit_is_promotable(self):
        bundle = incident_bundle()
        refusals, exclusions, statuses = verdict(
            bundle["check_runs"], bundle["statuses"], bundle["runs"])
        self.assertEqual(refusals, [])
        self.assertEqual(statuses, [])
        self.assertEqual(
            sorted(check["name"] for check, _ in exclusions),
            ["Converge summary", "Promote stable", "Render 4alvit", "Render ha-homelab",
             "Render open-ott-play", "Render victron-venus"])

    def test_a_convergence_run_that_is_not_the_only_red_still_refuses(self):
        bundle = incident_bundle()
        bundle["check_runs"] = bundle["check_runs"] + [
            check_run("checks / check-2 / Workflow contracts", status="in_progress",
                      conclusion=None, run=50276805270)]
        refusals, exclusions, statuses = verdict(
            bundle["check_runs"], bundle["statuses"], bundle["runs"])
        self.assertEqual([check["name"] for check in refusals],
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
