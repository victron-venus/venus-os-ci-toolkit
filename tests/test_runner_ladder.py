"""Keep the shared runner ladder able to fail over inside one run."""

import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LADDER = ROOT / ".github/workflows/runner-ladder.yml"
sys.path.insert(0, str(ROOT / "scripts"))
import runner_capabilities as caps  # noqa: E402  pylint: disable=wrong-import-position
# Ladder order, first tier first: GitHub-hosted, the three managed free-allowance
# pools largest allowance first, then run.cloud, and the private pool last. The
# operator's rule of 2026-12-15 fixes this order, and the private pool stays the
# terminator tier.
TIERS = ["ladder-github-hosted", "ladder-blacksmith", "ladder-sengi",
         "ladder-ubicloud", "ladder-runcloud", "ladder-self-hosted"]
TIER_NAMES = {
    "ladder-github-hosted": "Runner ladder (github-hosted)",
    "ladder-blacksmith": "Runner ladder (blacksmith)",
    "ladder-sengi": "Runner ladder (sengi)",
    "ladder-ubicloud": "Runner ladder (ubicloud)",
    "ladder-runcloud": "Runner ladder (runcloud)",
    "ladder-self-hosted": "Runner ladder (self-hosted)",
}
# The spend lever each tier's own condition reads. A tier with no allowance of
# its own has none, and its condition is its label variable alone.
SPEND_LEVERS = {"ladder-github-hosted": "CI_RUNNER_HOSTED_BUDGET",
                "ladder-blacksmith": "CI_RUNNER_BLACKSMITH_BUDGET",
                "ladder-sengi": "CI_RUNNER_SENGI_BUDGET",
                "ladder-ubicloud": "CI_RUNNER_UBICLOUD_BUDGET",
                "ladder-runcloud": "CI_RUNNER_CLOUD_BUDGET",
                "ladder-self-hosted": ""}
INSTANT = "steps.priority.outputs.deferred != 'true'"


class IfTheProofCallsTheLadderTests(unittest.TestCase):
    """The proof workflow is the ladder's own instrument: it must call it validly."""

    def setUp(self):
        self.proof = yaml.load((ROOT / ".github/workflows/runner-tier-proof.yml").read_text(),
                               Loader=yaml.BaseLoader)
        self.ladder = yaml.load(LADDER.read_text(), Loader=yaml.BaseLoader)

    def test_every_number_input_is_passed_a_number(self):
        """A number-typed input given a string fails the call before any job exists.

        GitHub refuses the whole reusable-workflow call at plan time, so the
        symptom is a run that failed with only its unrelated jobs listed and no
        ladder job at all — the shape a dispatch with `platform-cores: '0'`
        produced on 2026-12-15 (run 49667531245). A dispatch input is always a
        string, so a number input has to be converted where it is passed.
        """
        declared = self.ladder["on"]["workflow_call"]["inputs"]
        passed = {key: value for key, value in self.proof["jobs"]["ladder"]["with"].items()
                  if key in declared}
        numbers = {key: value for key, value in passed.items()
                   if declared[key]["type"] == "number"}
        self.assertTrue(numbers, "the proof passes no number-typed input at all")
        for key, value in numbers.items():
            text = str(value).strip()
            numeric = text.replace(".", "", 1).isdigit()
            self.assertTrue(numeric or text.startswith("${{ fromJSON("),
                            "%s is a number input passed %r" % (key, value))

    def test_the_proof_refuses_the_job_before_the_suite(self):
        """A proved fall-through must be a provider refusal, never a failed suite.

        The ladder now treats a tier that ran its suite and failed as the verdict
        about the commit and stops walking, so a proof that refused by failing the
        suite would no longer prove the fall-through it exists for: the refusal has
        to land before the suite starts, which is what an exhausted allowance or a
        suspended account looks like.
        """
        with_inputs = self.proof["jobs"]["ladder"]["with"]
        self.assertIn("RUNNER_TIER", with_inputs["setup-command"])
        self.assertIn("exit 1", with_inputs["setup-command"])
        self.assertNotIn("exit 1", with_inputs["suite-command"])

    def test_every_input_it_passes_exists_on_the_ladder(self):
        declared = self.ladder["on"]["workflow_call"]["inputs"]
        unknown = sorted(set(self.proof["jobs"]["ladder"]["with"]) - set(declared))
        self.assertEqual(unknown, [])


class RunnerLadderTests(unittest.TestCase):
    def setUp(self):
        self.text = LADDER.read_text()
        self.workflow = yaml.load(self.text, Loader=yaml.BaseLoader)

    def test_every_tier_exists_and_never_fails_the_run_by_itself(self):
        jobs = self.workflow["jobs"]
        for tier in TIERS:
            self.assertIn(tier, jobs)
            self.assertEqual(jobs[tier].get("continue-on-error"), "true", tier)

    def test_tier_names_are_static(self):
        # A skipped job keeps the uninterpolated template, so a job name built
        # from inputs resolves differently per tier. The gate looks tiers up by
        # name and would wait forever on a name that never appears that way.
        for tier in TIERS + ["ladder-run-closer"]:
            name = self.workflow["jobs"][tier]["name"]
            self.assertNotIn("${{", name, tier)
            self.assertTrue(name.startswith("Runner ladder"), tier)

    def test_gate_binds_tiers_to_its_own_invocation(self):
        # A nested call prefixes the published name with the caller chain
        # ("CI / Runner ladder (github-hosted)"), and one run holds a ladder per
        # matrix leg and per validation entry. A suffix lookup therefore binds
        # to whichever ladder the API lists first, so the gate must resolve its
        # own caller chain from its own job before it reads any tier.
        for job in ("ladder-gate", "ladder-run-closer",
                    "ladder-self-hosted-admission", *TIERS[1:-1]):
            steps = self.workflow["jobs"][job]["steps"]
            script = "\n".join(step.get("run", "") for step in steps)
            envs = [step.get("env", {}) for step in steps if step.get("run")]
            self.assertTrue(
                any(env.get("JOB_CHECK_RUN_ID") == "${{ job.check_run_id }}" for env in envs),
                job)
            self.assertIn("check_run_url", script, job)
        steps = self.workflow["jobs"]["ladder-gate"]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        for tier in TIERS:
            name = self.workflow["jobs"][tier]["name"]
            self.assertIn('"%s"' % name, script, tier)
        self.assertIn('prefix + " / " + name', script)
        self.assertNotIn('jobs.get(name)', script)

    def test_gate_is_the_only_job_that_owns_the_check_name(self):
        jobs = self.workflow["jobs"]
        gate = jobs["ladder-gate"]
        self.assertEqual(gate["name"], "${{ inputs.gate-name }}")
        for tier in TIERS:
            self.assertNotEqual(jobs[tier]["name"], "${{ inputs.gate-name }}", tier)

    def test_no_tier_waits_on_a_tier_that_can_stay_queued(self):
        """No tier, and not the gate, may `needs` another tier.

        Every provider in this ladder can refuse a job before its first step and
        leave it queued forever: hosted on an exhausted allowance, run.cloud on a
        spent credit, a managed provider on a spent allowance, the private pool
        behind a job that never ends. `needs` on any of them turns one refusal
        into a hung run, and on the gate it turns it into a run with no verdict at
        all, so the wait is a bounded read of the job list instead.

        The preflight is not a tier: it stands on the control lane, which serves
        no work job and always starts, and it decides before a job exists at all.
        The admission coordinator is not a tier either: it stands on the same
        control lane, is bounded, and only reads the jobs ahead. The gate waits
        for it so the two control-lane jobs never queue behind each other on a
        single-worker lane.
        """
        jobs = self.workflow["jobs"]
        self.assertIsNone(jobs["ladder-preflight"].get("needs"))
        self.assertEqual(jobs["ladder-gate"]["needs"],
                         ["ladder-preflight", "ladder-self-hosted-admission"])
        for tier in TIERS[:-1]:
            self.assertEqual(jobs[tier]["needs"], ["ladder-preflight"], tier)
        # The private pool is the last resort: it waits for the admission job,
        # which stands on the control lane and is bounded, never for a work tier
        # that can stay queued forever.
        self.assertEqual(jobs["ladder-self-hosted"]["needs"],
                         ["ladder-preflight", "ladder-self-hosted-admission"])
        self.assertEqual(jobs["ladder-self-hosted-admission"]["needs"],
                         ["ladder-preflight"])
        admission_runner = str(jobs["ladder-self-hosted-admission"]["runs-on"])
        self.assertIn("CI_RUNNER_CONTROL_LABELS", admission_runner)
        self.assertNotIn("CI_RUNNER_LABELS", admission_runner)
        for tier in TIERS:
            condition = str(jobs[tier].get("if", ""))
            self.assertNotIn("needs.ladder-", condition.replace(
                "needs.ladder-preflight.", "").replace("needs.ladder-preflight ", "").replace(
                "needs.ladder-self-hosted-admission.", "").replace(
                "needs.ladder-self-hosted-admission ", ""), tier)
        self.assertNotIn("needs.ladder-gate", str(jobs["ladder-gate"].get("if", "")))
        for name in TIERS + ["ladder-gate", "ladder-self-hosted-admission"]:
            references = [other for other in TIERS
                          if other != name
                          and "needs.%s." % other in str(jobs[name].get("if", ""))]
            self.assertEqual(references, [], name)
        # The closer still follows the gate: a decided run has nothing to wait on.
        self.assertEqual(jobs["ladder-run-closer"]["needs"], ["ladder-gate"])

    def test_the_admission_job_only_coordinates_and_never_runs_the_suite(self):
        """The control-lane coordinator has no checkout and must not run a suite.

        Copying the runcloud suite steps into the admission job left it running
        the setup command without a repository and failing before it could
        publish its own verdict. It only waits for the tiers ahead.
        """
        admission = self.workflow["jobs"]["ladder-self-hosted-admission"]
        self.assertEqual([step.get("name") for step in admission["steps"]],
                         ["Wait for the tiers ahead"])
        self.assertEqual(admission["steps"][0].get("id"), "priority")
        body = " ".join(str(step.get("run", "")) for step in admission["steps"])
        self.assertNotIn("SUITE_COMMAND", body)
        self.assertNotIn("SETUP_COMMAND", body)

    def test_the_gate_capability_map_arrives_as_one_json_document(self):
        """The gate parses it as JSON, so a kept newline is a hard failure.

        A folded YAML scalar keeps its newlines when a continuation line is more
        indented than the first, which is exactly how run 49678159279 died:
        `json.decoder.JSONDecodeError: Extra data: line 2 column 2`.
        """
        env = self.workflow["jobs"]["ladder-gate"]["steps"][0]["env"]["CAPABILITY"]
        self.assertNotIn("\n", env)
        self.assertEqual(env.count('": ${{'), 6)
        import re
        stripped = re.sub(r"\$\{\{.*?\}\}", "true", env)
        self.assertEqual(len(json.loads(stripped)), 6)

    def test_the_gate_reads_the_same_capability_table_the_tiers_do(self):
        """The gate names a capability refusal, so its copy cannot drift.

        The gate lane has no checkout and cannot import the module, so the six
        expressions are repeated in its environment. They must stay the ones the
        tiers' own conditions carry, which is what scripts/runner_capabilities.py
        renders.
        """
        env = self.workflow["jobs"]["ladder-gate"]["steps"][0]["env"]["CAPABILITY"]
        for tier in ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud",
                     "self-hosted"):
            self.assertIn(caps.expression(tier), env, tier)

    def test_the_preflight_always_starts_and_never_holds_a_work_slot(self):
        """The preflight is what a tier may wait on, so it must always arrive.

        It stands on the control lane for the same reason the gate does — a job
        that waits while holding a work slot starves the tier it waits for — and
        it carries no condition beyond cancellation, so `needs` on it can never
        turn into a hung ladder.
        """
        preflight = self.workflow["jobs"]["ladder-preflight"]
        self.assertIn("CI_RUNNER_CONTROL_LABELS", preflight["runs-on"])
        self.assertEqual(" ".join(str(preflight["if"]).split()), "${{ !cancelled() }}")
        self.assertIn("timeout-minutes", preflight)

    def test_the_preflight_falls_back_to_the_repositorys_own_lane(self):
        """A preflight that cannot reach a control lane must not stop the ladder.

        Every tier waits on the preflight, so a lane it cannot reach is a lane
        that stops the whole pipeline on a repository whose own lane is healthy —
        measured on six private repositories on 2026-12-16, where the control lane
        was unset and hosted minutes were exhausted, and all six tiers skipped
        behind a job that died with no runner and no steps. The placement falls
        back from the control lane to the repository's ordinary lane, then to its
        automation lane, and only then to a hosted worker.
        """
        runs_on = " ".join(str(self.workflow["jobs"]["ladder-preflight"]["runs-on"]).split())
        for lane in ("CI_RUNNER_CONTROL_LABELS", "CI_RUNNER_LABELS",
                     "CI_RUNNER_AUTOMATION_LABELS"):
            self.assertIn(lane, runs_on)
        self.assertLess(runs_on.index("CI_RUNNER_CONTROL_LABELS"),
                        runs_on.index("CI_RUNNER_LABELS"))

    def test_the_preflight_prefers_hosted_compute_in_a_public_repository(self):
        """The one runner choice the rendered resolver cannot reach carries the rule.

        The preflight's `runs-on` is hand-written beside the resolver, and every
        tier in the ladder waits on it: `ha-homelab/scripts` resolved it onto
        `jit-control-scripts` for twelve seconds a run on the only machine that
        always answers, on a public repository whose standard runners are free and
        unlimited. A public repository therefore reaches its hosted labels first
        and the private lanes are behind the private-repository guard; a private
        repository keeps its lane order untouched.
        """
        runs_on = " ".join(str(self.workflow["jobs"]["ladder-preflight"]["runs-on"]).split())
        self.assertIn("github.event.repository.private != true", runs_on)
        self.assertLess(runs_on.index("github.event.repository.private != true"),
                        runs_on.index("CI_RUNNER_CONTROL_LABELS"))
        self.assertLess(runs_on.index("CI_RUNNER_CONTROL_LABELS"),
                        runs_on.index("CI_RUNNER_LABELS"))

    def test_a_repository_with_no_lane_reports_that_the_preflight_did_not_run(self):
        """No lane means no verdict, and the message says so instead of refusing.

        The tiers read `!= 'refused'`, so an empty verdict attempts the tier: the
        ladder then runs exactly as it would have without a preflight at all.
        """
        steps = self.workflow["jobs"]["ladder-preflight"]["steps"]
        lane = next(step for step in steps if step.get("id") == "lane")
        body = " ".join(str(lane.get("run", "")).split())
        self.assertIn("preflight not run: no control lane in this repository", body)
        self.assertIn("refused=", body)
        check = next(step for step in steps if step.get("id") == "check")
        self.assertEqual(" ".join(str(check["if"]).split()),
                         "${{ steps.lane.outputs.ran == 'true' }}")

    @staticmethod
    def _condition(job):
        return str(job.get("if", "")).strip().removeprefix("${{ ").strip()

    def test_the_file_documents_the_order_the_jobs_run_in(self):
        """The order is one fact, stated in prose and held in four places.

        A reorder that reaches the jobs but not the header, or the gate's tier
        list, is the regression this contract exists for: the file would document
        a ladder it does not run, and the gate would report a different tier than
        the one that passed. The operator's rule (2026-12-15) is GitHub-hosted
        first, then blacksmith, sengi, ubicloud and run.cloud, then the private
        pool.
        """
        header = "\n".join(self.text.splitlines()[:2])
        self.assertEqual(
            header,
            "# Reusable runner fallback ladder, in the operator's order:\n"
            "#   GitHub-hosted -> blacksmith -> sengi -> ubicloud -> runcloud -> "
            "self-hosted.")
        # The jobs are defined in that order, which is how a reader sees it.
        self.assertEqual(
            [key for key in self.workflow["jobs"] if key in TIER_NAMES], TIERS)
        # The gate reports the earliest tier that passed and the closer reads the
        # same four names, so both lists are published statements of the order.
        for job in ("ladder-gate", "ladder-run-closer"):
            script = "\n".join(step.get("run", "")
                               for step in self.workflow["jobs"][job]["steps"])
            positions = [script.index('"%s"' % TIER_NAMES[tier]) for tier in TIERS]
            self.assertEqual(positions, sorted(positions), job)

    def test_every_tier_names_the_tiers_ahead_in_ladder_order(self):
        """The order is held by each tier's own wait, so each must name it.

        A tier waits on every tier ahead of it, in the operator's order, and on
        nothing else: a missing name would let a later tier run the suite beside
        an earlier one, and an extra name would make it wait on a provider that
        is not in front of it. The first tier names nothing, which is what makes
        its queue harmless.
        """
        expected = {
            "ladder-blacksmith": ["ladder-github-hosted"],
            "ladder-sengi": ["ladder-github-hosted", "ladder-blacksmith"],
            "ladder-ubicloud": ["ladder-github-hosted", "ladder-blacksmith",
                                "ladder-sengi"],
            "ladder-runcloud": ["ladder-github-hosted", "ladder-blacksmith",
                                "ladder-sengi", "ladder-ubicloud"],
            "ladder-self-hosted-admission": ["ladder-github-hosted", "ladder-blacksmith",
                                             "ladder-sengi", "ladder-ubicloud",
                                             "ladder-runcloud"],
        }
        for tier, ahead in expected.items():
            step = self._priority_step(tier)
            names = [line.strip() for line in
                     step["env"]["AHEAD_NAMES"].strip().splitlines()]
            self.assertEqual(names, [TIER_NAMES[name] for name in ahead], tier)
        self.assertNotIn("priority", [step.get("id") for step in
                                      self.workflow["jobs"]["ladder-github-hosted"]["steps"]])
        # Self-hosted no longer reads the tiers itself: the admission job does.
        self.assertNotIn("priority", [step.get("id") for step in
                                      self.workflow["jobs"]["ladder-self-hosted"]["steps"]])

    def test_each_tier_still_starts_when_the_tier_ahead_was_skipped(self):
        """A skipped `needs` job silently skips the job behind it.

        Only a status function in the condition overrides that, so every tier
        keeps `!cancelled()` first: without it, a run with no run.cloud label
        never reaches Blacksmith, and a run with no provider at all never reaches
        the gate.
        """
        for tier in TIERS:
            self.assertTrue(self._condition(self.workflow["jobs"][tier]).startswith("!cancelled()"), tier)
        self.assertTrue(self._condition(self.workflow["jobs"]["ladder-gate"]).startswith("!cancelled()"))

    def _priority_step(self, tier):
        steps = [step for step in self.workflow["jobs"][tier]["steps"]
                 if step.get("name") == "Wait for the tiers ahead"]
        self.assertEqual(len(steps), 1, tier)
        self.assertEqual(steps[0]["id"], "priority", tier)
        return steps[0]

    @staticmethod
    def _embedded(step, marker):
        script = step["run"]
        opening = "<<'%s'\n" % marker
        return script[script.index(opening) + len(opening):].split(marker, 1)[0]

    def test_every_tier_behind_hosted_reads_the_tiers_ahead_itself(self):
        """A tier ahead is read from the job list, never waited on with `needs`.

        Each tier polls the tiers in front of it under the same two bounds the
        operator asked for: a queue grace for an attempt that never gets a
        runner, and a priority window for a running one. The body is one script;
        copies that drifted apart would give the tiers different rules, and a
        tier that trusted `needs` would hang on a refused provider.
        """
        bodies = {}
        for tier in [*TIERS[1:-1], "ladder-self-hosted-admission"]:
            step = self._priority_step(tier)
            env = step["env"]
            self.assertIn("AHEAD_NAMES", env, tier)
            expected_name = ("Runner ladder (self-hosted admission)"
                             if tier == "ladder-self-hosted-admission"
                             else TIER_NAMES[tier])
            self.assertEqual(env["OWN_NAME"], expected_name, tier)
            self.assertEqual(env["JOB_CHECK_RUN_ID"], "${{ job.check_run_id }}", tier)
            self.assertEqual(env["WAIT_MINUTES"], "${{ inputs.hosted-priority-minutes }}", tier)
            self.assertEqual(env["QUEUE_GRACE_MINUTES"], "10", tier)
            self.assertEqual(env["GH_TOKEN"], "${{ github.token }}", tier)
            bodies[tier] = self._embedded(step, "PY_PRIORITY")
            for bound in ('status == "missing" or (status == "queued" and not began)',
                          "if time.time() >= until:"):
                self.assertIn(bound, bodies[tier], tier)
            # An unreadable run must not dead-end the tier that holds the suite.
            self.assertIn("def read_listing", bodies[tier], tier)
            self.assertIn("check_run_url", bodies[tier], tier)
        self.assertEqual(len(set(bodies.values())), 1, "the stand-down script diverged")

    def test_a_post_suite_step_cannot_decide_the_tier_verdict(self):
        """The verdict comes from the suite, never from a step after it.

        The gate reads the tier's job conclusion, and the recorder is the only
        step that writes it, because the suite step carries continue-on-error and
        therefore cannot. A post-suite step that could fail the job — the artifact
        upload is the only one — would red a tier whose suite passed, and the gate
        would then call the chain broken on a tier that did its work.
        """
        for tier in TIERS:
            steps = self.workflow["jobs"][tier]["steps"]
            names = [step.get("name", "") for step in steps]
            suite = next(i for i, name in enumerate(names) if name.startswith("Run suite"))
            recorder = steps[-1]
            self.assertEqual(recorder.get("name"), "Record tier outcome", tier)
            for step in steps[suite + 1:-1]:
                self.assertEqual(
                    step.get("continue-on-error"), "true",
                    (tier, step.get("name"), "a post-suite step must not decide the verdict"))
            # The suite step masks its own outcome, so the recorder prints both.
            self.assertEqual(recorder["env"]["SUITE_OUTCOME"], "${{ steps.suite.outcome }}", tier)
            self.assertEqual(recorder["env"]["SUITE_CONCLUSION"], "${{ steps.suite.conclusion }}", tier)
            self.assertIn("step-conclusion=${SUITE_CONCLUSION:-none}", recorder["run"], tier)
            self.assertIn('"${SUITE_OUTCOME:-skipped}" != success', recorder["run"], tier)

    def test_a_deferred_tier_runs_nothing_and_publishes_nothing(self):
        for tier in TIERS[1:-1]:
            job = self.workflow["jobs"][tier]
            self.assertEqual(job["outputs"]["deferred"],
                             "${{ steps.priority.outputs.deferred }}", tier)
            for step in job["steps"]:
                name = step.get("name", "")
                reference = str(step.get("uses", ""))
                if step.get("id") == "priority":
                    continue
                if name.startswith("Harden the runner") or reference.startswith("actions/checkout@"):
                    # Both run before the wait and configure nothing.
                    self.assertNotIn(INSTANT, str(step.get("if", "")), (tier, name))
                    continue
                if name == "Record tier outcome":
                    self.assertEqual(step["env"]["DEFERRED"],
                                     "${{ steps.priority.outputs.deferred }}", tier)
                    self.assertIn("outcome=deferred", step["run"], tier)
                    continue
                self.assertIn(INSTANT, str(step.get("if", "")), (tier, name))

    def _run_record_step(self, tier, deferred, suite_outcome, suite_conclusion="",
                         deferred_reason=""):
        """Execute one tier's record step the way GitHub would, with its env."""
        import subprocess

        steps = self.workflow["jobs"][tier]["steps"]
        recorder = next(step for step in steps if step.get("name") == "Record tier outcome")
        return subprocess.run(
            ["bash", "-c", recorder["run"]], capture_output=True, text=True, timeout=60,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "DEFERRED": deferred,
                 "DEFERRED_REASON": deferred_reason,
                 "SUITE_OUTCOME": suite_outcome, "SUITE_CONCLUSION": suite_conclusion})

    def test_a_deferred_tier_records_deferred_and_stays_green(self):
        """A tier that stood aside has no verdict to give, and says so in green.

        The record step used to exit 1 on a deferral, so the check published a
        failure for a tier that correctly left the suite to the one that passed.
        That reddens the pull request for the pass that caused the stand-aside, on
        every repository where a higher tier is available. A deferral is its own
        outcome and it is green; the gate names the tier that ran the suite, so
        this green is never read as a pass.
        """
        for tier in TIERS[1:-1]:
            result = self._run_record_step(tier, "true", "")
            self.assertEqual(result.returncode, 0, (tier, result.stdout, result.stderr))
            self.assertIn("tier=%s outcome=deferred" % tier.replace("ladder-", ""),
                          result.stdout, tier)
            self.assertIn("did not run the suite", result.stdout, tier)

    def test_a_stand_down_on_a_decided_failure_says_so_and_stays_green(self):
        """The tier behind a failed suite stands down, and says which fact it read.

        A stand-down must never claim "an earlier tier already passed" here: no
        tier passed. It is green because it has no verdict of its own to publish,
        and the gate is red on the tier that ran the suite.
        """
        result = self._run_record_step("ladder-sengi", "true", "", "",
                                       deferred_reason="decided")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertIn("tier=sengi outcome=deferred", result.stdout)
        self.assertIn("a tier ahead ran the suite and it failed", result.stdout)
        self.assertNotIn("did not run the suite", result.stdout)

    def test_a_tier_that_ran_and_failed_still_fails_its_record(self):
        result = self._run_record_step("ladder-blacksmith", "false", "failure", "failure")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("blacksmith tier did not pass", result.stdout)

    def test_a_tier_whose_suite_never_ran_still_fails_its_record(self):
        """Only a stand-aside is green: a tier with no verdict of its own is red."""
        for outcome in ("skipped", "cancelled"):
            result = self._run_record_step("ladder-self-hosted", "false", outcome, outcome)
            self.assertEqual(result.returncode, 1, (outcome, result.stdout))
            self.assertIn("self-hosted tier did not pass", result.stdout)

    def test_a_tier_that_stood_down_is_read_as_passed_by_the_tier_behind(self):
        """A deferred tier leaves the suite to the one that passed, not to the
        next provider: the tier behind reads it as a success and stands down in
        turn, so a pass never costs a second machine."""
        result = self._watch(
            {"name": "Lint / " + TIER_NAMES["ladder-github-hosted"],
             "status": "completed", "conclusion": "success",
             "steps": [{"started_at": "2026-12-14T00:00:00Z"}]},
            own="ladder-blacksmith",
            AHEAD_NAMES="\n".join([TIER_NAMES["ladder-github-hosted"],
                                   TIER_NAMES["ladder-runcloud"]]))
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.outputs.get("deferred"), "true")

    def _watched_payload(self, hosted, own="ladder-runcloud"):
        return {"jobs": [
            {"name": "Lint / " + TIER_NAMES[own], "status": "in_progress",
             "conclusion": None, "steps": [],
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            hosted,
        ]}

    def _watch(self, watched, own="ladder-runcloud", **extra):
        environment = {"AHEAD_NAMES": TIER_NAMES["ladder-github-hosted"],
                       "OWN_NAME": TIER_NAMES[own], "WAIT_MINUTES": "1",
                       "QUEUE_GRACE_MINUTES": "1"}
        environment.update(extra)
        return self._run_embedded_script(
            own, "PY_PRIORITY", self._watched_payload(watched, own),
            extra_env=environment)

    def test_a_tier_stands_down_when_the_hosted_attempt_passed(self):
        result = self._watch({"name": "Lint / " + TIER_NAMES["ladder-github-hosted"],
                              "status": "completed", "conclusion": "success",
                              "steps": [{"started_at": "2026-12-14T00:00:00Z"}]})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.outputs.get("deferred"), "true")
        self.assertIn("leaving this tier idle", result.stdout)

    def test_a_tier_takes_over_when_the_hosted_attempt_never_started(self):
        # An exhausted allowance leaves the hosted job queued with no step ever
        # started, so the grace, not the priority window, is the bound that ends
        # the wait.
        result = self._watch({"name": "Lint / " + TIER_NAMES["ladder-github-hosted"],
                              "status": "queued", "conclusion": None, "steps": []},
                             QUEUE_GRACE_MINUTES="0")
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.outputs.get("deferred"), "false")
        self.assertIn("no runner picked up", result.stdout)

    def test_a_tier_stands_down_when_the_tier_ahead_ran_the_suite_and_failed(self):
        """A decided verdict is not an outage: no second runner on the same commit.

        Every failed tier ahead used to read as `open`, so a real
        `assert left == right` on the hosted tier was re-run on the Blacksmith
        tier, then on sengi, then on Ubicloud, then on run.cloud, then on the
        private pool — five machines asked the same question and got the same
        answer. The tier ahead publishes its suite step, and a completed one under
        a failed job is the verdict: this tier stands down and leaves the red to
        the gate.
        """
        result = self._watch({"name": "Lint / " + TIER_NAMES["ladder-github-hosted"],
                              "status": "completed", "conclusion": "failure",
                              "steps": [{"name": "Run suite (github-hosted)",
                                         "status": "completed", "conclusion": "failure"}]})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.outputs.get("deferred"), "true")
        self.assertEqual(result.outputs.get("reason"), "decided")
        self.assertIn("the verdict for this commit is decided", result.stdout)
        self.assertNotIn("asking the next tier ahead", result.stdout)

    def test_a_tier_takes_over_when_the_tier_ahead_failed_before_its_suite(self):
        """A provider failure has no verdict to inherit, so the ladder keeps walking.

        This is the reading the ladder exists for: a spent allowance, a dead
        runner or a refused provisioning step is not a statement about the commit,
        and the tier behind it must run the suite itself.
        """
        result = self._watch({"name": "Lint / " + TIER_NAMES["ladder-github-hosted"],
                              "status": "completed", "conclusion": "failure",
                              "steps": [{"name": "Prepare the suite environment (github-hosted)",
                                         "status": "completed", "conclusion": "failure"},
                                        {"name": "Run suite (github-hosted)",
                                         "status": "completed", "conclusion": "skipped"}]})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.outputs.get("deferred"), "false")
        self.assertIn("without running the suite", result.stdout)
        self.assertIn("asking the next tier ahead", result.stdout)

    def test_a_tier_takes_over_when_the_hosted_attempt_outlasts_the_window(self):
        result = self._watch({"name": "Lint / " + TIER_NAMES["ladder-github-hosted"],
                              "status": "in_progress", "conclusion": None,
                              "steps": [{"started_at": "2026-12-14T00:00:00Z"}]},
                             WAIT_MINUTES="0")
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.outputs.get("deferred"), "false")
        self.assertIn("outlasted its window", result.stdout)

    def test_a_refused_tier_is_passed_through_to_the_one_behind(self):
        """This is the hang the chain had: a refused provider must cost minutes.

        run.cloud refuses a job before its first step when its credit is spent,
        and a refused job stays `queued` forever. The self-hosted admission job
        waits out the grace and then admits the private pool as the last resort.
        """
        admission_name = "Runner ladder (self-hosted admission)"
        payload = {"jobs": [
            {"name": "Lint / " + admission_name, "status": "in_progress",
             "conclusion": None, "steps": [],
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            {"name": "Lint / " + TIER_NAMES["ladder-github-hosted"], "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "Lint / " + TIER_NAMES["ladder-runcloud"], "status": "queued",
             "conclusion": None, "steps": []},
        ]}
        result = self._run_embedded_script(
            "ladder-self-hosted-admission", "PY_PRIORITY", payload,
            extra_env={"AHEAD_NAMES": "\n".join([TIER_NAMES["ladder-github-hosted"],
                                                 TIER_NAMES["ladder-runcloud"]]),
                       "OWN_NAME": admission_name,
                       "WAIT_MINUTES": "1", "QUEUE_GRACE_MINUTES": "0"})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.outputs.get("deferred"), "false")
        self.assertIn("no runner picked up", result.stdout)
        self.assertIn(TIER_NAMES["ladder-runcloud"], result.stdout)

    def test_the_admission_job_withholds_self_hosted_when_a_tier_ahead_passed(self):
        """The broker must never create a private runner for a job hosted won."""
        admission_name = "Runner ladder (self-hosted admission)"
        payload = {"jobs": [
            {"name": "Lint / " + admission_name, "status": "in_progress",
             "conclusion": None, "steps": [],
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            {"name": "Lint / " + TIER_NAMES["ladder-github-hosted"], "status": "completed",
             "conclusion": "success",
             "steps": [{"name": "Run suite (github-hosted)", "conclusion": "success",
                        "started_at": "2026-12-14T00:00:00Z"}]},
        ]}
        result = self._run_embedded_script(
            "ladder-self-hosted-admission", "PY_PRIORITY", payload,
            extra_env={"AHEAD_NAMES": "\n".join([TIER_NAMES["ladder-github-hosted"],
                                                 TIER_NAMES["ladder-runcloud"]]),
                       "OWN_NAME": admission_name,
                       "WAIT_MINUTES": "1", "QUEUE_GRACE_MINUTES": "0"})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.outputs.get("deferred"), "true")
        self.assertIn("tier succeeded", result.stdout)

    def test_a_tier_takes_over_when_the_run_cannot_be_read(self):
        # The tier that holds the suite must never dead-end on an unreadable run.
        self.assertEqual(self._watch({"unreadable": True}).returncode, 0)
        result = self._watch({"unreadable": True})
        self.assertEqual(result.outputs.get("deferred"), "false")

    def test_the_watched_tier_binds_to_its_own_invocation(self):
        # A sibling ladder's hosted job must never win, or this tier would stand
        # down for work that is not its own. This invocation's own job names the
        # caller chain, and only that chain's hosted job is watched.
        sibling = {"name": "Repository validation / " + TIER_NAMES["ladder-github-hosted"],
                   "status": "completed", "conclusion": "success", "steps": []}
        own = {"name": "Lint / " + TIER_NAMES["ladder-github-hosted"],
               "status": "queued", "conclusion": None, "steps": []}
        payload = self._watched_payload(sibling, "ladder-blacksmith")
        payload["jobs"].append(own)
        result = self._run_embedded_script(
            "ladder-blacksmith", "PY_PRIORITY", payload,
            extra_env={"HOSTED_NAME": TIER_NAMES["ladder-github-hosted"],
                       "OWN_NAME": TIER_NAMES["ladder-blacksmith"],
                       "WAIT_MINUTES": "1", "QUEUE_GRACE_MINUTES": "0"})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        # Its own hosted attempt never started, so the tier runs the suite. The
        # sibling's success must not be borrowed.
        self.assertEqual(result.outputs.get("deferred"), "false")

    def test_gate_reads_tier_conclusions_from_the_api(self):
        steps = self.workflow["jobs"]["ladder-gate"]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        self.assertIn("actions/runs", script)
        self.assertIn("conclusion", script)
        self.assertIn("gate-name", self.text)

    def test_gate_and_closer_stand_on_the_control_lane(self):
        """A gate may not stand on a pool that serves work jobs.

        A gate mostly waits, so with the fleet's work ceiling reached a gate on
        the work pool and the self-hosted tier of its own run wait for each other
        forever: the tier needs a slot the gate is holding, and the gate needs the
        tier that slot can never start. Two runs stalled exactly that way
        (`4alvit/github-deploy-webhook` run 49587947342 and
        `4alvit/home-assistant-k3s` run 49587957232), each cancelled to free the
        fleet. So the gate and the closer name the control lane and nothing else:
        `CI_RUNNER_CONTROL_LABELS` when the repository sets one, hosted compute
        otherwise - a lane that serves no work job and always starts. Never the
        private pool, never another tier's labels, never a mode variable, and
        never an empty selection: a label list with nothing in it matches no
        runner, so the job queues forever and the run it owns publishes no
        verdict at all.
        """
        landings = {}
        for job in ("ladder-gate", "ladder-run-closer"):
            runner = self.workflow["jobs"][job]["runs-on"]
            self.assertTrue(runner.startswith("${{ fromJSON("), job)
            self.assertTrue(runner.endswith(") }}"), job)
            self.assertIn("vars.CI_RUNNER_CONTROL_LABELS", runner, job)
            # The control default: hosted compute, never the work pool.
            self.assertIn("""|| '["ubuntu-24.04"]'""", runner, job)
            for other in ("CI_RUNNER_LABELS", "CI_RUNNER_CLOUD_LABELS",
                          "CI_RUNNER_BLACKSMITH_LABELS", "CI_RUNNER_MODE"):
                self.assertNotIn("vars." + other, runner, job)
            self.assertNotIn("'[]'", runner, job)
            landings[job] = runner
        self.assertEqual(landings["ladder-gate"], landings["ladder-run-closer"])

    def test_the_gate_gives_up_after_sixty_minutes(self):
        """A bound on the wait, with the number the operator chose.

        The gate waits for a tier to settle, and a cycle has no timeout of its
        own, so this bound is what turns a deadlock into a reported outcome. The
        default lives in the input and the gate reads it rather than a literal,
        so one write at the call site moves the bound and the sentence it prints.
        """
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["queue-grace-minutes"]["default"], "60")
        env = self.workflow["jobs"]["ladder-gate"]["steps"][0]["env"]
        self.assertEqual(env["QUEUE_GRACE_MINUTES"], "${{ inputs.queue-grace-minutes }}")
        script = "\n".join(step.get("run", "")
                           for step in self.workflow["jobs"]["ladder-gate"]["steps"])
        self.assertIn("tier did not start within %s", script)

    def test_every_spend_bearing_tier_stands_down_on_its_own_lever(self):
        """A tier with a free allowance is skipped by its own condition when spent.

        Each allowance is finite and renews monthly, so a tier out of it must not
        create a job against a label set with no capacity. `exhausted` turns that
        into a skip the gate can name, and the tiers behind it still run. The
        lever never enables anything, so the tier's own label variable is still
        there.
        """
        for tier, lever in SPEND_LEVERS.items():
            if not lever:
                self.assertNotIn("BUDGET", self.workflow["jobs"][tier]["if"], tier)
                continue
            condition = self.workflow["jobs"][tier]["if"]
            self.assertIn("vars.%s != 'exhausted'" % lever, condition, tier)
            self.assertEqual(self.workflow["jobs"][tier]["continue-on-error"], "true", tier)
            if tier != "ladder-github-hosted":
                labels = lever.replace("_BUDGET", "_LABELS")
                self.assertIn("vars.%s != ''" % labels, condition, tier)

    def test_a_budget_never_enables_a_tier(self):
        """The allowance stands a tier down; the label variable is what names a pool.

        A tier whose lever says `available` and whose labels are unset stays
        absent, so an allowance cannot pull a provider into the ladder that the
        repository never pointed at.
        """
        for tier, lever in SPEND_LEVERS.items():
            if not lever or tier == "ladder-github-hosted":
                continue
            condition = self.workflow["jobs"][tier]["if"]
            labels = lever.replace("_BUDGET", "_LABELS")
            self.assertEqual(self.workflow["jobs"][tier]["runs-on"],
                             "${{ fromJSON(vars.%s) }}" % labels, tier)
            self.assertIn("vars.%s != ''" % labels, condition, tier)

    def test_the_hosted_tier_is_free_on_a_public_repository_and_bounded_on_a_private_one(self):
        """The one tier whose lever applies to half its callers.

        Standard runners are free and unlimited on a public repository, so a
        budget must never stand them down there. Every private repository minute
        is billed, so there the tier runs only while neither name of the hosted
        lever is exhausted.
        """
        hosted = self.workflow["jobs"]["ladder-github-hosted"]
        condition = " ".join(hosted["if"].split())
        for term in ("needs.ladder-preflight.outputs.github-hosted != 'refused'",
                     "(github.event.repository.private != true || "
                     "(vars.CI_RUNNER_HOSTED_BUDGET != 'exhausted' && "
                     "vars.CI_HOSTED_BUDGET != 'exhausted'))",
                     caps.expression("github-hosted")):
            self.assertIn(term, condition)
        # Nothing may stand the tier down for a *public* repository's budget. The
        # shape checked is the lever's own: a `private != true &&` that leads into
        # a budget variable. The hosted lane's capability term legitimately opens
        # with `private != true &&` about cores, which decides whether the machine
        # exists and never whether it is spent.
        self.assertNotIn("private != true && (vars.CI_RUNNER_HOSTED_BUDGET", condition)
        self.assertNotIn("private != true && vars.CI_RUNNER_HOSTED_BUDGET", condition)
        self.assertEqual(hosted["runs-on"], "ubuntu-24.04")

    def test_blacksmith_refuses_a_user_owned_repository(self):
        # Blacksmith provisions runners only inside an organisation, so a stray
        # label variable on a personal repository must not create a job nothing
        # can take.
        condition = " ".join(self.workflow["jobs"]["ladder-blacksmith"]["if"].split())
        self.assertIn("github.event.repository.owner.type == 'Organization'", condition)

    def test_every_budget_lever_reads_the_same_in_the_gate(self):
        # The gate publishes the verdict and names why a tier is absent, so it
        # has to branch on exactly what the tiers branch on.
        gate = self.workflow["jobs"]["ladder-gate"]["steps"][0]["env"]
        self.assertEqual(gate["HOSTED_BUDGET"], "${{ vars.CI_RUNNER_HOSTED_BUDGET }}")
        self.assertEqual(gate["HOSTED_LEGACY_BUDGET"], "${{ vars.CI_HOSTED_BUDGET }}")
        self.assertEqual(gate["OWNER_TYPE"], "${{ github.event.repository.owner.type }}")
        self.assertIn("github.event.repository.owner.type == 'Organization'",
                      gate["BLACKSMITH_TIER"])
        env_names = {"ladder-blacksmith": "BLACKSMITH_BUDGET", "ladder-sengi": "SENGI_BUDGET",
                     "ladder-ubicloud": "UBICLOUD_BUDGET", "ladder-runcloud": "CLOUD_BUDGET"}
        for tier, name in env_names.items():
            self.assertEqual(gate[name], "${{ vars.%s }}" % SPEND_LEVERS[tier], tier)

    def test_closer_ends_the_run_only_when_nothing_else_is_left(self):
        # GitHub exposes no job-level cancel: `/actions/jobs/{id}/force-cancel`
        # is a 404 on a queued job, so a tier no runner can reach is only endable
        # with the run. The run also holds every matrix leg and the caller's other
        # validation entries, so the closer pulls that lever only after proving
        # nothing else in the run is unfinished.
        steps = self.workflow["jobs"]["ladder-run-closer"]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        self.assertIn('run_api + "/force-cancel"', script)
        self.assertNotIn("/actions/jobs/%s/force-cancel", script)
        self.assertNotIn('"/cancel"', script)
        self.assertIn("left_open_by_others", script)

    @staticmethod
    def _starved_payload(extra=()):
        """This ladder published a verdict and left one tier without a runner."""
        return {"jobs": [
            # The closer's own job binds the caller chain onto the tier names.
            {"name": "CI / Runner ladder (run closer)", "status": "in_progress",
             "conclusion": None, "steps": [],
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            {"name": "CI / CI", "status": "completed", "conclusion": "failure",
             "steps": []},
            {"name": "CI / Runner ladder (runcloud)", "status": "completed",
             "conclusion": "failure", "steps": []},
            {"name": "CI / Runner ladder (github-hosted)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (blacksmith)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (self-hosted)", "status": "queued",
             "conclusion": None, "steps": []},
            *extra,
        ]}

    def test_closer_ends_a_run_left_with_only_the_starved_tier(self):
        result = self._run_embedded_script(
            "ladder-run-closer", "PY_CLOSER", self._starved_payload(),
            extra_env={"GATE": "failure"})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.posts, ["https://api.github.com/repos/o/r/actions/runs/1/force-cancel"])
        self.assertIn("Closing the run", result.stdout)
        self.assertIn("The run is closed.", result.stdout)

    def test_closer_refuses_to_end_a_run_that_still_holds_other_work(self):
        # A matrix leg or another validation entry is still computing its own
        # verdict; ending the run would turn that verdict into a cancellation.
        result = self._run_embedded_script(
            "ladder-run-closer", "PY_CLOSER",
            self._starved_payload([
                {"name": "CI / Docs", "status": "in_progress", "conclusion": None,
                 "steps": []},
            ]),
            extra_env={"GATE": "failure"})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.posts, [])
        self.assertIn("Run left open", result.stdout)

    def test_closer_ends_a_run_whose_other_ladder_is_starved_too(self):
        # A run holds one ladder per matrix leg and per validation entry, and
        # each ladder has its own closer. A tier queued on labels no runner
        # serves queues in every leg, so each closer used to see the sibling's
        # queued tier as work it did not observe and refuse - and neither closed,
        # which is the hang the closer exists for, reached from the other side.
        # Measured on `victron-venus/inverter-monitoring` run 50307627006: both
        # closers green, both sengi tiers queued, run `queued` for 2h20m.
        result = self._run_embedded_script(
            "ladder-run-closer", "PY_CLOSER",
            self._starved_payload([
                {"name": "security / Runner ladder (sengi)", "status": "queued",
                 "conclusion": None, "steps": []},
            ]),
            extra_env={"GATE": "failure"})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.posts, ["https://api.github.com/repos/o/r/actions/runs/1/force-cancel"])
        self.assertIn("Closing the run", result.stdout)

    def test_self_hosted_tier_is_always_available_as_the_last_resort(self):
        """The terminator rung is attempted even when CI_RUNNER_LABELS is unset.

        A private repository whose hosted budget and managed allowances are all
        spent must still reach a self-hosted runner. When the label variable
        names no pool, the rung asks for `["self-hosted","linux","x64"]`; no
        mode variable decides it.
        """
        job = self.workflow["jobs"]["ladder-self-hosted"]
        self.assertIn("CI_RUNNER_LABELS", job["runs-on"])
        self.assertIn("'[\"self-hosted\",\"linux\",\"x64\"]'", job["runs-on"])
        self.assertNotIn("private-runner-not-configured", job["runs-on"])
        self.assertNotIn("CI_RUNNER_MODE", job["if"])
        self.assertIn("!github.event.pull_request.head.repo.fork", job["if"])
        admission = self.workflow["jobs"]["ladder-self-hosted-admission"]
        self.assertNotIn("vars.CI_RUNNER_LABELS != ''", admission["if"])
        gate = self.workflow["jobs"]["ladder-gate"]
        env = gate["steps"][0]["env"]
        self.assertEqual(env["SELF_HOSTED_TIER"], "true")

    def test_optional_tiers_are_skipped_when_their_label_is_unset(self):
        jobs = self.workflow["jobs"]
        self.assertIn("CI_RUNNER_CLOUD_LABELS", jobs["ladder-runcloud"]["if"])
        self.assertIn("CI_RUNNER_BLACKSMITH_LABELS", jobs["ladder-blacksmith"]["if"])

    def test_suite_is_a_parameter_so_one_definition_serves_every_repository(self):
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["suite-command"]["required"], "true")
        body = "\n".join(line for line in self.text.splitlines()
                         if not line.lstrip().startswith("#"))
        self.assertNotIn("scripts/ci.sh", body)

    def test_declared_permissions_cover_what_callers_grant_and_the_gate_needs(self):
        # A caller passing a permission this workflow does not declare is
        # rejected before any job starts: `startup_failure` with no jobs, which
        # reads like a broken workflow and is invisible in the caller's logs.
        declared = self.workflow["permissions"]
        self.assertEqual(declared["contents"], "read")
        self.assertIn("actions", declared)
        self.assertEqual(declared["actions"], "write")

    def test_every_action_reference_is_pinned_to_a_full_commit(self):
        # Only job/step keys count: the header comment shows a calling example.
        used = [line.split("uses:", 1)[1].split()[0]
                for line in self.text.splitlines() if line.strip().startswith(("- uses:", "uses:"))]
        for reference in used:
            if reference.startswith("./"):
                continue
            self.assertRegex(reference, r"@[0-9a-f]{40}$", reference)

    def _run_embedded_script(self, job, marker, payload, extra_env=None):
        """Execute one embedded script against a fixture instead of the network."""
        import json as _json
        import pathlib
        import subprocess
        import sys
        import tempfile
        import textwrap

        steps = self.workflow["jobs"][job]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        opening = "<<'%s'\n" % marker
        body = script[script.index(opening) + len(opening):].split(marker, 1)[0]

        environment = {"PATH": "/usr/bin:/bin", "REPO": "o/r", "RUN_ID": "1",
                       "GH_TOKEN": "x", "GATE_NAME": "CI", "POLL_SECONDS": "0",
                       "HARD_LIMIT_MINUTES": "1", "QUEUE_GRACE_MINUTES": "1",
                       "SETTLE_SECONDS": "0", "GATE": "success",
                       "JOB_CHECK_RUN_ID": "4242"}
        environment.update(extra_env or {})
        driver = (
            "import json, sys, types\n"
            "payload = json.load(open(sys.argv[1]))\n"
            "mod = types.ModuleType('urllib.request')\n"
            "class R:\n"
            "    def __init__(self, d): self._d = d\n"
            "    headers = {}\n"
            "    def read(self, *a): return self._d\n"
            "    def __enter__(self): return self\n"
            "    def __exit__(self, *a): return False\n"
            "posts = []\n"
            "def _request(url, **k):\n"
            "    if k.get('method') == 'POST': posts.append(url)\n"
            "    call = types.SimpleNamespace(full_url=url)\n"
            "    return call\n"
            "mod.Request = _request\n"
            "def _open(call, *a, **k):\n"
            "    if isinstance(payload, dict) and payload.get('unreadable'):\n"
            "        raise OSError('api unavailable')\n"
            "    url = getattr(call, 'full_url', call)\n"
            "    if isinstance(url, str) and url.endswith('/actions/runs/1'):\n"
            "        state = 'completed' if posts else 'in_progress'\n"
            "        return R(json.dumps({'status': state}).encode())\n"
            "    return R(json.dumps(payload).encode())\n"
            "mod.urlopen = _open\n"
            "err = types.ModuleType('urllib.error')\n"
            "class HTTPError(Exception):\n"
            "    code = 500\n"
            "err.HTTPError = HTTPError\n"
            "urllib = types.ModuleType('urllib'); urllib.request = mod\n"
            "urllib.error = err; urllib.__path__ = []\n"
            "sys.modules['urllib'] = urllib; sys.modules['urllib.request'] = mod\n"
            "sys.modules['urllib.error'] = err\n"
            "try:\n"
            "    exec(compile(open(sys.argv[2]).read(), '<script>', 'exec'))\n"
            "finally:\n"
            "    print('POSTS=' + json.dumps(posts))\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            files = pathlib.Path(directory)
            environment["GITHUB_OUTPUT"] = str(files / "output.txt")
            (files / "output.txt").write_text("")
            (files / "payload.json").write_text(_json.dumps(payload))
            (files / "body.py").write_text(textwrap.dedent(body))
            (files / "driver.py").write_text(driver)
            completed = subprocess.run(
                [sys.executable, str(files / "driver.py"),
                 str(files / "payload.json"), str(files / "body.py")],
                env=environment, capture_output=True, text=True, timeout=60)
            published = (files / "output.txt").read_text()
        markers = [line[len("POSTS="):] for line in completed.stdout.splitlines()
                   if line.startswith("POSTS=")]
        completed.posts = _json.loads(markers[-1]) if markers else []
        completed.outputs = dict(line.split("=", 1) for line in published.splitlines() if "=" in line)
        return completed

    @staticmethod
    def _nested_payload():
        # A called workflow prefixes the caller chain onto every job name.
        return {"jobs": [
            {"name": "CI / CI", "status": "completed", "conclusion": "failure",
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            {"name": "CI / Runner ladder (github-hosted)", "status": "completed",
             "conclusion": "success",
             "steps": [{"name": "Run suite (github-hosted)", "conclusion": "success"}]},
        ] + [
            # Every tier of the ladder, so a tier list that grows again cannot
            # leave the gate looking for a job this payload never shows.
            {"name": "CI / %s" % TIER_NAMES[tier], "status": "completed",
             "conclusion": "skipped", "steps": []}
            for tier in TIERS[1:]
        ]}

    @staticmethod
    def _two_ladder_payload(own_conclusion):
        """One run holding a failing sibling ladder and this ladder's tiers."""
        def tier(name, status, conclusion):
            return {"name": name, "status": status, "conclusion": conclusion,
                    "steps": []}
        return {"jobs": [
            # The sibling ladder the API lists first. Its gate and its tiers are
            # the jobs a suffix lookup resolves instead of this ladder's own.
            {"name": "Repository validation / Repository validation",
             "status": "completed", "conclusion": "failure",
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/9999"},
            tier("Repository validation / " + TIER_NAMES["ladder-github-hosted"],
                 "completed", "failure"),
        ] + [
            # Every tier of the ladder, so a tier list that grows again cannot
            # leave the gate looking for a job this payload never shows.
            tier("Repository validation / " + TIER_NAMES[name], "completed", "skipped")
            for name in TIERS[1:]
        ] + [
            # This invocation: the gate job names its own caller chain.
            {"name": "Lint / Lint", "status": "in_progress", "conclusion": None,
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            tier("Lint / " + TIER_NAMES["ladder-github-hosted"], "completed", own_conclusion),
        ] + [
            tier("Lint / " + TIER_NAMES[name], "completed", "skipped")
            for name in TIERS[1:]
        ]}

    def test_gate_script_decides_a_nested_run(self):
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE", self._nested_payload())
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertIn("succeeded on github-hosted", result.stdout)

    @staticmethod
    def _spent_budget_payload(labels=(), runners=None):
        """The credit is spent: the shared tier stands down, the private one waits.

        `labels` is what the waiting tier asked for, as GitHub records it on the
        job, and `runners` is the repository's runner inventory: a list is what
        the inventory answered, and omitting it leaves the inventory unreadable,
        which is what a token without repository administration gets.
        """
        waiting = {"name": "CI / Runner ladder (self-hosted)", "status": "queued",
                   "conclusion": None, "steps": []}
        if labels:
            waiting["labels"] = list(labels)
        payload = {"jobs": [
            {"name": "CI / CI", "status": "in_progress", "conclusion": None,
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            {"name": "CI / Runner ladder (github-hosted)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (blacksmith)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (sengi)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (ubicloud)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (runcloud)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            waiting,
        ]}
        if runners is not None:
            payload["runners"] = runners
        return payload

    @staticmethod
    def _pool_runner(name, labels, status="online", busy=False):
        return {"id": 7, "name": name, "status": status, "busy": busy,
                "labels": [{"id": index, "name": label, "type": "custom"}
                           for index, label in enumerate(labels, start=1)]}

    @staticmethod
    def _account_line(stdout, tier):
        lines = [line for line in stdout.splitlines() if line.strip().startswith(tier + " ")]
        return " | ".join(lines)

    LABELS = ("self-hosted", "jit-ci-o-r")
    STARVED_ENV = {"HOSTED_TIER": "false", "CLOUD_TIER": "true",
                   "CLOUD_BUDGET": "exhausted", "BLACKSMITH_TIER": "false",
                   "SELF_HOSTED_TIER": "true", "QUEUE_GRACE_MINUTES": "0"}

    def test_gate_names_the_tier_that_never_got_a_runner(self):
        """A run left waiting must say which tier and why, not show an empty queue.

        This is the state the whole change exists for: the credit is spent, so
        the shared tier never ran, and the private pool has not been picked up.
        """
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE", self._spent_budget_payload(self.LABELS),
            extra_env=dict(self.STARVED_ENV))
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("tier account (ladder order)", result.stdout)
        self.assertIn("never got a runner", self._account_line(result.stdout, "self-hosted"))
        self.assertIn("CI_RUNNER_CLOUD_BUDGET=exhausted",
                      self._account_line(result.stdout, "runcloud"))
        self.assertIn("CI_RUNNER_BLACKSMITH_LABELS is unset",
                      self._account_line(result.stdout, "blacksmith"))
        self.assertIn("tier did not start within 0m", result.stdout)
        # The account is published before the run is called stuck, so it is
        # readable while the run is still waiting too.
        self.assertLess(result.stdout.index("tier account (ladder order)"),
                        result.stdout.index("tier did not start within"))

    def test_a_tier_no_runner_ever_joined_is_named_a_scheduling_defect(self):
        """Register-never: the labels exist and nothing ever joined them.

        A label set that no runner ever registers on is a scheduling defect, and
        the gate says so in those words with the labels in front of it. It is the
        half of the pair that sends the next person to the label or the broker's
        admission, not to its dispatcher.
        """
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE",
            self._spent_budget_payload(self.LABELS, runners=[]),
            extra_env=dict(self.STARVED_ENV))
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("tier did not start within 0m", result.stdout)
        self.assertIn("self-hosted waited on labels [self-hosted, jit-ci-o-r]", result.stdout)
        self.assertIn("no runner registered on those labels: scheduling defect",
                      result.stdout)
        self.assertNotIn("broker defect", result.stdout)

    def test_a_registered_runner_that_never_took_the_job_is_a_broker_defect(self):
        """Register-then-timeout: a runner joined the labels and stayed idle.

        The registration exists and the job is still queued, so the pool is not
        the problem: the dispatcher that would match the job to that registration
        did not. The gate names the runner it read rather than reporting a second
        kind of hang under the first kind's words.
        """
        runners = [self._pool_runner("jit-broker-152696999947-091f79", self.LABELS)]
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE",
            self._spent_budget_payload(self.LABELS, runners=runners),
            extra_env=dict(self.STARVED_ENV))
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("tier did not start within 0m", result.stdout)
        self.assertIn("a runner registered on those labels and never took the job: "
                      "broker defect", result.stdout)
        self.assertIn("jit-broker-152696999947-091f79 status=online busy=False",
                      result.stdout)
        self.assertNotIn("scheduling defect", result.stdout)

    def test_gate_does_not_read_a_green_stand_aside_as_the_tier_that_passed(self):
        """A deferred tier is green, and the gate still names the tier that ran.

        The record step of a stand-aside is green, so its job conclusion is a
        success like a tier that ran the suite. Reporting that green as "succeeded
        on <tier>" would credit a machine that never started the suite, so the
        account reads the tier's own suite step and the verdict names the earliest
        tier that ran one.
        """
        payload = {"jobs": [
            {"name": "CI / CI", "status": "in_progress", "conclusion": None,
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            {"name": "CI / Runner ladder (github-hosted)", "status": "completed",
             "conclusion": "success",
             "steps": [{"name": "Run suite (github-hosted)", "conclusion": "success"}]},
            {"name": "CI / Runner ladder (runcloud)", "status": "completed",
             "conclusion": "success",
             "steps": [{"name": "Run suite (runcloud)", "conclusion": "skipped"}]},
            {"name": "CI / Runner ladder (blacksmith)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (self-hosted)", "status": "completed",
             "conclusion": "skipped", "steps": []},
        ]}
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE", payload,
            extra_env={"HOSTED_TIER": "true", "CLOUD_TIER": "true",
                       "CLOUD_BUDGET": "available", "BLACKSMITH_TIER": "false",
                       "SELF_HOSTED_TIER": "true"})
        self.assertEqual(result.returncode, 0, result.stdout[-1500:])
        self.assertIn("succeeded on github-hosted", result.stdout)
        self.assertIn("stood down, an earlier tier already passed",
                      self._account_line(result.stdout, "runcloud"))
        self.assertNotIn("succeeded on runcloud", result.stdout)

    def test_gate_names_a_spent_blacksmith_month(self):
        """The account names the lever that stood the tier down, not a mystery skip.

        A skipped Blacksmith row is already not a failure; what was missing was
        the reason, so the same run reports `CI_RUNNER_BLACKSMITH_BUDGET=exhausted`
        instead of implying the tier was never configured.
        """
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE", self._spent_budget_payload(),
            extra_env={"HOSTED_TIER": "false", "CLOUD_TIER": "true",
                       "CLOUD_BUDGET": "exhausted", "BLACKSMITH_TIER": "true",
                       "BLACKSMITH_BUDGET": "exhausted", "SELF_HOSTED_TIER": "true",
                       "QUEUE_GRACE_MINUTES": "0"})
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("CI_RUNNER_BLACKSMITH_BUDGET=exhausted",
                      self._account_line(result.stdout, "blacksmith"))
        self.assertNotIn("CI_RUNNER_BLACKSMITH_LABELS is unset",
                         self._account_line(result.stdout, "blacksmith"))

    def test_gate_accounts_for_every_tier_on_a_pass(self):
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE", self._nested_payload(),
            extra_env={"HOSTED_TIER": "true", "CLOUD_TIER": "true",
                       "CLOUD_BUDGET": "available", "BLACKSMITH_TIER": "false",
                       "SELF_HOSTED_TIER": "true"})
        self.assertEqual(result.returncode, 0, result.stdout[-1500:])
        self.assertIn("succeeded on github-hosted", result.stdout)
        self.assertIn("ran the suite, passed",
                      self._account_line(result.stdout, "github-hosted"))
        # A tier that stood down for an earlier tier's verdict is not a failure.
        self.assertIn("an earlier tier already passed",
                      self._account_line(result.stdout, "runcloud"))
        self.assertIn("CI_RUNNER_BLACKSMITH_LABELS is unset",
                      self._account_line(result.stdout, "blacksmith"))

    def test_gate_ignores_a_failing_sibling_ladder(self):
        # Every ladder of the run shares one job list, so one real failure in
        # the Repository validation ladder used to red every sibling gate with
        # "every configured tier failed or was skipped" while its own tier had
        # already succeeded.
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE",
            self._two_ladder_payload("success"),
            extra_env={"GATE_NAME": "Lint"})
        self.assertEqual(result.returncode, 0, result.stdout[-1500:] + result.stderr[-1500:])
        self.assertIn("succeeded on github-hosted", result.stdout)

    def test_gate_does_not_borrow_a_sibling_ladder_success(self):
        # The same binding must not turn a real failure green.
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE",
            self._two_ladder_payload("failure"),
            extra_env={"GATE_NAME": "Lint"})
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("every configured tier failed or was skipped", result.stdout)

    @staticmethod
    def _ladder_payload(hosted_steps, hosted_conclusion, behind=("self-hosted", "success")):
        """One ladder: the hosted tier as given, one tier behind it, the rest absent."""
        behind_tier, behind_conclusion = behind
        steps = [{"name": "Run suite (%s)" % behind_tier, "status": "completed",
                  "conclusion": "success"}] if behind_conclusion == "success" else []
        payload = {"jobs": [
            {"name": "CI / CI", "status": "in_progress", "conclusion": None,
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            {"name": "CI / Runner ladder (github-hosted)", "status": "completed",
             "conclusion": hosted_conclusion, "steps": hosted_steps},
            {"name": "CI / Runner ladder (%s)" % behind_tier, "status": "completed",
             "conclusion": behind_conclusion, "steps": steps},
        ]}
        payload["jobs"] += [
            {"name": "CI / %s" % TIER_NAMES[tier], "status": "completed",
             "conclusion": "skipped", "steps": []}
            for tier in TIERS
            if tier not in ("ladder-github-hosted",
                            "ladder-%s" % behind_tier)]
        return payload

    MEASURED_ENV = {"HOSTED_TIER": "true", "CLOUD_TIER": "true",
                    "CLOUD_BUDGET": "available", "BLACKSMITH_TIER": "false",
                    "SELF_HOSTED_TIER": "true"}

    def test_gate_is_red_when_a_tier_ran_the_suite_and_failed(self):
        """A pass on another tier does not absorb a failure the suite reported.

        The ladder used to take the first success and exit green, so a run where
        `github-hosted` got a runner, ran the suite and returned `failure` while a
        tier behind it passed published a green check on the pull request: the
        account printed "ran the suite, failed" into the log and every reader of
        the checks page saw a pass. The tier behind cannot supply a better answer
        to the same commit, so the verdict is red and names the tier.
        """
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE",
            self._ladder_payload(
                [{"name": "Run suite (github-hosted)", "status": "completed",
                  "conclusion": "failure"}],
                "failure"),
            extra_env=dict(self.MEASURED_ENV))
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("github-hosted ran the suite and it failed", result.stdout)
        self.assertNotIn("succeeded on", result.stdout)
        self.assertIn("ran the suite, failed",
                      self._account_line(result.stdout, "github-hosted"))

    def test_gate_reads_a_masked_suite_step_as_a_verdict_too(self):
        """The suite step carries continue-on-error, so the API may call it green.

        The recorder is what fails the job, so the gate's reading must not depend
        on how the step's own conclusion is reported: a completed suite step under
        a failed tier is a verdict either way.
        """
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE",
            self._ladder_payload(
                [{"name": "Run suite (github-hosted)", "status": "completed",
                  "conclusion": "success"}],
                "failure"),
            extra_env=dict(self.MEASURED_ENV))
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("github-hosted ran the suite and it failed", result.stdout)

    def test_gate_stays_green_when_the_tier_failed_before_its_suite(self):
        """A provider failure is not a verdict, so the tier behind still answers.

        `victron-venus/.github` run 49399191296 is the shape: hosted ran the suite
        and passed, blacksmith never prepared and never ran its suite. Walking to
        the tier that can serve the job is the whole point of the ladder, and this
        reading must not turn it into a red.
        """
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE",
            self._ladder_payload(
                [{"name": "Prepare the suite environment (github-hosted)",
                  "status": "completed", "conclusion": "failure"},
                 {"name": "Run suite (github-hosted)", "status": "completed",
                  "conclusion": "skipped"}],
                "failure"),
            extra_env=dict(self.MEASURED_ENV))
        self.assertEqual(result.returncode, 0, result.stdout[-1500:])
        self.assertIn("succeeded on self-hosted", result.stdout)
        self.assertIn("failed without running the suite",
                      self._account_line(result.stdout, "github-hosted"))
        self.assertIn("ran the suite, passed",
                      self._account_line(result.stdout, "self-hosted"))

    def test_gate_names_a_tier_that_stood_down_on_an_earlier_failure(self):
        """A stand-down must not be reported as "an earlier tier already passed".

        Every tier behind a decided failure records `deferred` in green, and the
        account has to say which tier decided the verdict rather than credit the
        pass that never happened.
        """
        payload = self._ladder_payload(
            [{"name": "Run suite (github-hosted)", "status": "completed",
              "conclusion": "failure"}],
            "failure")
        for job in payload["jobs"]:
            if job["name"] == "CI / Runner ladder (self-hosted)":
                job["conclusion"] = "success"
                job["steps"] = [{"name": "Run suite (self-hosted)", "status": "completed",
                                 "conclusion": "skipped"}]
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE", payload, extra_env=dict(self.MEASURED_ENV))
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("stood down, github-hosted ran the suite and failed, which decided "
                      "the verdict", self._account_line(result.stdout, "self-hosted"))

    def test_gate_is_red_when_every_tier_was_skipped_or_refused(self):
        """Nothing passed and nothing was decided: red, with every reason named.

        The self-hosted tier carries no enable variable: it is always attempted,
        so its line names why it could not run instead of a missing label.
        """
        payload = {"jobs": [
            {"name": "CI / CI", "status": "in_progress", "conclusion": None,
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
        ] + [
            {"name": "CI / %s" % TIER_NAMES[tier], "status": "completed",
             "conclusion": "skipped", "steps": []}
            for tier in TIERS
        ]}
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE", payload,
            extra_env={"HOSTED_TIER": "true", "BLACKSMITH_TIER": "true",
                       "BLACKSMITH_BUDGET": "exhausted", "SENGI_TIER": "false",
                       "UBICLOUD_TIER": "false", "CLOUD_TIER": "true",
                       "CLOUD_BUDGET": "exhausted", "SELF_HOSTED_TIER": "true",
                       "PREFLIGHT_REFUSED":
                           "self-hosted: no runner registered on labels [\"jit-ci\"]"})
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("every configured tier failed or was skipped", result.stdout)
        self.assertIn("CI_RUNNER_BLACKSMITH_BUDGET=exhausted",
                      self._account_line(result.stdout, "blacksmith"))
        self.assertIn("CI_RUNNER_CLOUD_BUDGET=exhausted",
                      self._account_line(result.stdout, "runcloud"))
        self.assertIn("refused: no runner registered on labels",
                      self._account_line(result.stdout, "self-hosted"))
        self.assertNotIn("CI_RUNNER_LABELS",
                         self._account_line(result.stdout, "self-hosted"))
        self.assertIn("the run was cancelled",
                      self._account_line(result.stdout, "github-hosted"))

    def test_gate_names_the_fork_refusal_of_the_bare_self_hosted_rung(self):
        """A skipped self-hosted rung on a fork PR reports the fork guard.

        Without the reason the account would fall through to the capability
        text, which names a platform mismatch that does not exist.
        """
        payload = {"jobs": [
            {"name": "CI / CI", "status": "in_progress", "conclusion": None,
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
        ] + [
            {"name": "CI / %s" % TIER_NAMES[tier], "status": "completed",
             "conclusion": "skipped", "steps": []}
            for tier in TIERS
        ]}
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE", payload,
            extra_env={"HOSTED_TIER": "false", "BLACKSMITH_TIER": "false",
                       "SENGI_TIER": "false", "UBICLOUD_TIER": "false",
                       "CLOUD_TIER": "false", "SELF_HOSTED_TIER": "true",
                       "SELF_HOSTED_FORK_SKIPPED": "true"})
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("a fork pull request is not sent to a bare self-hosted pool",
                      self._account_line(result.stdout, "self-hosted"))

    def test_closer_script_reads_a_nested_run(self):
        # The closer reads the same job list; reading it as a mapping crashed it
        # after the gate had already decided the run.
        result = self._run_embedded_script(
            "ladder-run-closer", "PY_CLOSER", self._nested_payload())
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertIn("Every tier reached a terminal state", result.stdout)

    def test_every_tier_prepares_the_same_toolchain(self):
        # A repository's suite needs the interpreter the old ci.yml installed.
        # If one tier skipped that preparation, the same suite would pass on one
        # provider and fail on another instead of failing over cleanly.
        for tier in TIERS:
            steps = self.workflow["jobs"][tier]["steps"]
            names = [step.get("name", "") for step in steps]
            for toolchain in ("Set up Python", "Set up Node.js", "Set up Go", "Set up uv"):
                matching = [n for n in names if n.startswith(toolchain)]
                self.assertEqual(len(matching), 1, (tier, toolchain))

    def test_toolchain_steps_use_pinned_actions(self):
        # The suite depends on exact tool versions; installing them as shell
        # commands would drop the pin.
        for tier in TIERS:
            for step in self.workflow["jobs"][tier]["steps"]:
                if step.get("name", "").startswith(("Set up Python", "Set up Node.js", "Set up Go", "Set up uv")):
                    self.assertRegex(step["uses"], r"@[0-9a-f]{40}$", (tier, step["name"]))

    def test_toolchain_is_installed_before_the_suite(self):
        for tier in TIERS:
            names = [step.get("name", "") for step in self.workflow["jobs"][tier]["steps"]]
            suite = next(i for i, n in enumerate(names) if n.startswith("Run suite"))
            prepare = next(i for i, n in enumerate(names) if n.startswith("Prepare the suite environment"))
            python = next(i for i, n in enumerate(names) if n.startswith("Set up Python"))
            self.assertLess(python, prepare, tier)
            self.assertLess(prepare, suite, tier)

    def test_every_tier_audits_outbound_calls(self):
        # The repositories hardened every job with harden-runner. Replacing the
        # job body with one ladder call would silently drop that audit on all
        # four providers, so the ladder has to carry it.
        for tier in TIERS:
            steps = self.workflow["jobs"][tier]["steps"]
            hardened = [s for s in steps if str(s.get("uses", "")).startswith("step-security/harden-runner@")]
            self.assertEqual(len(hardened), 1, tier)
            self.assertEqual((hardened[0].get("with") or {}).get("egress-policy"), "audit")

    def test_every_tier_honours_the_requested_checkout_depth(self):
        # Some suites read history or tags; a hard-coded shallow clone would
        # fail them on every tier.
        # BaseLoader keeps every scalar as text, so the default reads as "0".
        self.assertEqual(self.workflow["on"]["workflow_call"]["inputs"]["fetch-depth"]["default"], "0")
        for tier in TIERS:
            checkouts = [s for s in self.workflow["jobs"][tier]["steps"]
                         if str(s.get("uses", "")).startswith("actions/checkout@")]
            self.assertEqual(len(checkouts), 1, tier)
            self.assertEqual((checkouts[0].get("with") or {}).get("fetch-depth"),
                             "${{ inputs.fetch-depth }}", tier)

    def test_checkout_depth_is_declared_before_use(self):
        declared = self.workflow["on"]["workflow_call"]["inputs"]
        for tier in TIERS:
            for step in self.workflow["jobs"][tier]["steps"]:
                for value in (step.get("with") or {}).values():
                    if isinstance(value, str) and "inputs.fetch-depth" in value:
                        self.assertIn("fetch-depth", declared)

    def test_every_tier_runs_the_same_security_scan(self):
        # Trivy is a gate, not a linter: if only the chosen provider scanned,
        # a retry elsewhere would pass a repository whose scan fails.
        for tier in TIERS:
            steps = self.workflow["jobs"][tier]["steps"]
            scans = [s for s in steps if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@")]
            self.assertEqual(len(scans), 1, tier)
            # Every tier behind hosted stands down on its verdict, and a tier
            # that runs nothing scans nothing.
            scan_if = scans[0].get("if")
            if tier in ("ladder-github-hosted", "ladder-self-hosted"):
                self.assertEqual(scan_if, "inputs.trivy-scan", tier)
            else:
                self.assertEqual(scan_if, "%s && inputs.trivy-scan" % INSTANT, tier)
            # BaseLoader already strips the quotes YAML used for the string.
            self.assertEqual((scans[0].get("with") or {}).get("exit-code"), "1", tier)
            self.assertEqual((scans[0].get("with") or {}).get("severity"), "HIGH,CRITICAL", tier)

    def test_the_security_scan_runs_before_the_suite(self):
        for tier in TIERS:
            names = [step.get("name", "") for step in self.workflow["jobs"][tier]["steps"]]
            scan = next(i for i, n in enumerate(names) if n.startswith("Block high and critical"))
            suite = next(i for i, n in enumerate(names) if n.startswith("Run suite"))
            self.assertLess(scan, suite, tier)


class RunnerLadderArtifactTests(unittest.TestCase):
    """A suite that writes a report keeps publishing it on every provider."""

    def setUp(self):
        self.text = LADDER.read_text()
        self.workflow = yaml.load(self.text, Loader=yaml.BaseLoader)

    def test_the_artifact_inputs_are_optional(self):
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["artifact-name"]["type"], "string")
        self.assertEqual(inputs["artifact-name"]["default"], "")
        self.assertEqual(inputs["artifact-path"]["default"], "")
        self.assertEqual(inputs["artifact-if-no-files-found"]["default"], "ignore")

    def test_every_tier_publishes_only_when_the_caller_names_an_artifact(self):
        for tier in TIERS:
            steps = self.workflow["jobs"][tier]["steps"]
            uploads = [s for s in steps
                       if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
            self.assertEqual(len(uploads), 1, tier)
            upload = uploads[0]
            # A tier that cannot start leaves the suite unrun; only the tier that
            # actually produced the files may publish them, and a failed suite
            # must still leave its diagnostics behind.
            self.assertIn("always()", upload["if"], tier)
            self.assertIn("inputs.artifact-name != ''", upload["if"], tier)
            self.assertEqual(
                upload["with"]["name"],
                "${{ inputs.artifact-name }}-${{ github.run_attempt }}",
                tier,
            )
            self.assertEqual(upload["with"]["path"], "${{ inputs.artifact-path }}", tier)
            # Two tiers can run in one ladder, so the later one replaces the
            # earlier name instead of failing the job on a duplicate.
            self.assertEqual(upload["with"]["overwrite"], "true", tier)

    def test_the_published_name_is_the_attempt_the_uploader_selects(self):
        """The export the ladder publishes is the one the coverage uploader resolves.

        `coverage-upload.yml` selects `coverage-<name>-<attempt>` and skips an
        unsuffixed name, so a caller that declares `artifact-name: coverage-python`
        is reachable only because the upload appends the attempt itself, exactly
        as `python-ci.yml` does with `coverage-artifact-name`.
        """
        names = {}
        for tier in TIERS:
            upload = next(
                step for step in self.workflow["jobs"][tier]["steps"]
                if str(step.get("uses", "")).startswith("actions/upload-artifact@")
            )
            names[tier] = upload["with"]["name"]
        self.assertEqual(len(set(names.values())), 1, names)

        published = (
            names[TIERS[0]]
            .replace("${{ inputs.artifact-name }}", "coverage-python")
            .replace("${{ github.run_attempt }}", "2")
        )
        self.assertEqual(published, "coverage-python-2")

        sys.path.insert(0, str(ROOT / "scripts"))
        import coverage_reports  # noqa: E402

        environment = {
            "COVERAGE_ARTIFACT": "coverage-python",
            "COVERAGE_FILE": "coverage.xml",
            "COVERAGE_FORMAT": "cobertura",
            "COVERAGE_FLAGS": "python",
            "COVERAGE_MODE": "oidc",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_RUN_ID": "12345",
            "GITHUB_REPOSITORY": "example/project",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REF": "refs/pull/42/merge",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_TOKEN": "synthetic-read-token",
        }
        event = {
            "repository": {"id": 100, "full_name": "example/project", "private": False},
            "pull_request": {
                "number": 42,
                "base": {"sha": "c" * 40, "repo": {"full_name": "example/project"}},
                "head": {"sha": "b" * 40, "repo": {"id": 100, "full_name": "example/project"}},
            },
        }
        producer = {
            "id": 1001,
            "name": published,
            "expired": False,
            "expires_at": "2099-01-01T00:00:00Z",
            "digest": "sha256:" + "d" * 64,
            "workflow_run": {
                "id": 12345,
                "repository_id": 100,
                "head_repository_id": 100,
                "head_sha": "b" * 40,
            },
        }
        selected = coverage_reports.select_artifact(
            environment, event, [producer], now=datetime(2026, 11, 14, tzinfo=timezone.utc)
        )
        self.assertEqual(
            (selected["artifact_id"], selected["producer_attempt"]), (1001, 2)
        )
        with self.assertRaisesRegex(ValueError, "No coverage artifact"):
            coverage_reports.select_artifact(
                environment,
                event,
                [producer | {"name": "coverage-python"}],
                now=datetime(2026, 11, 14, tzinfo=timezone.utc),
            )

    def test_the_artifact_is_published_after_the_suite(self):
        for tier in TIERS:
            names = [step.get("name", "") for step in self.workflow["jobs"][tier]["steps"]]
            suite = next(i for i, n in enumerate(names) if n.startswith("Run suite"))
            upload = next(i for i, n in enumerate(names) if n.startswith("Publish suite artifacts"))
            self.assertGreater(upload, suite, tier)


class RunnerLadderEmissionTests(unittest.TestCase):
    """The generator can emit the ladder call instead of leaving it to hand edits."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import install_release as generator  # noqa: E402

        self.generator = generator

    def policy(self, **overrides):
        policy = {
            "repository": "owner/repo",
            "single_entry_ci": True,
            "runner_ladder": {
                "toolkit_ref": "a" * 40,
                "suite": "bash scripts/ci.sh",
                "timeout": 30,
            },
        }
        policy.update(overrides)
        return policy

    def test_declared_suite_is_accepted(self):
        config = self.generator.runner_ladder_policy(self.policy())
        self.assertEqual(config["toolkit_ref"], "a" * 40)
        self.assertEqual(config["setup"], "")
        self.assertEqual(config["timeout"], 30)

    def test_absent_policy_keeps_the_gate_unchanged(self):
        self.assertIsNone(self.generator.runner_ladder_policy({"repository": "owner/repo"}))

    def test_mutable_pin_and_unknown_keys_are_rejected(self):
        for overrides in (
            {"toolkit_ref": "main"},
            {"suite": "   "},
            {"timeout": 0},
            {"timeout": 151},
            {"secrets": "BOT_PAT"},
        ):
            config = {"toolkit_ref": "a" * 40, "suite": "bash scripts/ci.sh", **overrides}
            with self.assertRaises(ValueError, msg=str(overrides)):
                self.generator.runner_ladder_policy(
                    {"repository": "owner/repo", "single_entry_ci": True, "runner_ladder": config}
                )

    def test_the_ladder_requires_one_owned_suite(self):
        with self.assertRaises(ValueError):
            self.generator.runner_ladder_policy(self.policy(single_entry_ci=False))


class MetadataRoutingTests(unittest.TestCase):
    """Metadata jobs ask for the control lane, then their own pools."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import runner_selection  # noqa: E402

        self.selection = runner_selection

    def test_hosted_comes_first_and_the_control_lane_before_every_other_lane(self):
        """A gate is measured by its queue, and the lane decides it.

        Hosted compute resolves first while the allowance lasts — the same job
        queued p50 0.1 min there against p50 11.0 on the control lane over 72 h —
        and the control lane follows for a private repository that has spent its
        minutes, ahead of the metadata variables. It stays ahead of them because a
        work slot held by a waiting gate starves the tier of its own run, which is
        how `alvit-meet` and `home-assistant-k3s` deadlocked the fleet.
        """
        expression = self.selection.metadata_labels()
        hosted = expression.index("vars.CI_HOSTED_RUNNERS_ENABLED")
        control = expression.index("vars.CI_RUNNER_CONTROL_LABELS")
        self.assertLess(hosted, control, "hosted is the first lane while it lasts")
        for later in ("vars.CI_METADATA_LABELS", "vars.CI_RUNNER_PIN_METADATA",
                      "vars.CI_RUNNER_METADATA_LABELS", "vars.CI_RUNNER_HOSTED_LABELS"):
            self.assertLess(control, expression.index(later), later)
        fallback = "'" + json.dumps(self.selection.runner_tiers.DEFAULT) + "'"
        self.assertIn(fallback, expression)
        self.assertTrue(expression.startswith("${{ fromJSON("))
        self.assertTrue(expression.endswith(") }}"))

    def test_metadata_jobs_honour_their_own_variables(self):
        expression = self.selection.metadata_labels()
        self.assertIn("vars.CI_METADATA_LABELS != ''", expression)
        self.assertIn("vars.CI_RUNNER_METADATA_LABELS", expression)
        # The pool that serves work jobs is not in this chain at all: a metadata
        # job that can fall back to it is a gate that can starve the fleet.
        self.assertNotIn("vars.CI_RUNNER_LABELS &&", expression)
        self.assertNotIn("CI_RUNNER_LABELS)", expression)
        self.assertNotIn("'[]'", expression)

    def test_the_metadata_role_is_not_eligible_for_the_work_pool(self):
        self.assertNotIn("vars.CI_RUNNER_LABELS",
                         self.selection.runner_tiers.chain("metadata"))


if __name__ == "__main__":
    unittest.main()
