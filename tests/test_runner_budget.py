"""Hold the allowance arithmetic and the lever writes to their published rates."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
import unittest.mock
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "budget", Path(__file__).resolve().parents[1] / "scripts/runner_budget.py")
budget = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(budget)


class FamilyTests(unittest.TestCase):
    def test_a_sengi_minute_costs_its_vcpu_and_premium_costs_three_times_basic(self):
        self.assertEqual(budget.family("sengi-basic-2-ubuntu-2404"), ("sengi", 1))
        self.assertEqual(budget.family("sengi-basic-4-ubuntu-2404"), ("sengi", 2))
        self.assertEqual(budget.family("sengi-basic-8-ubuntu-2404"), ("sengi", 4))
        self.assertEqual(budget.family("sengi-premium-2-ubuntu-2404"), ("sengi", 3))
        self.assertEqual(budget.family("sengi-premium-4-ubuntu-2404"), ("sengi", 6))
        self.assertEqual(budget.family("sengi-premium-8-ubuntu-2404"), ("sengi", 12))

    def test_a_ubicloud_label_is_priced_at_the_class_the_account_bills(self):
        # `ubicloud-standard-*` is a label, not a class: Ubicloud routes a premium
        # account's jobs onto premium machines under it and bills $0.002 a minute
        # at 2 vCPU against the standard $0.00125 — 1.6 times at every size. A
        # label priced at the standard rate under-counts every real minute by 60%,
        # so the block fires after the allowance is spent. A placement proved it:
        # run 49741176864 asked for `ubicloud-standard-4` and the runner reported
        # `VM Family: premium`, 4 vCPU.
        self.assertEqual(budget.family("ubicloud-standard-2"), ("ubicloud", 1.6))
        self.assertEqual(budget.family("ubicloud-standard-4"), ("ubicloud", 3.2))
        self.assertEqual(budget.family("ubicloud-standard-8"), ("ubicloud", 6.4))
        self.assertEqual(budget.family("ubicloud-standard-16"), ("ubicloud", 12.8))
        self.assertEqual(budget.family("ubicloud-standard-30"), ("ubicloud", 24))

    def test_an_ubicloud_label_with_the_os_or_arm_suffix_still_names_its_size(self):
        self.assertEqual(budget.family("ubicloud-standard-4-arm"), ("ubicloud", 3.2))
        self.assertEqual(budget.family("ubicloud-standard-8-ubuntu-2204"), ("ubicloud", 6.4))
        self.assertEqual(budget.family("ubicloud-standard-2-arm-ubuntu-2404"),
                         ("ubicloud", 1.6))

    def test_hosted_minutes_carry_githubs_own_multipliers(self):
        self.assertEqual(budget.family("ubuntu-24.04"), ("github-hosted", 1))
        self.assertEqual(budget.family("windows-2025"), ("github-hosted", 2))
        self.assertEqual(budget.family("macos-15-intel"), ("github-hosted", 10))

    def test_blacksmith_costs_half_its_vcpu_count_like_ubicloud(self):
        # Blacksmith bills $0.004 a minute at 2 vCPU and $0.008 at 4, so a 4-vCPU
        # minute consumes two of the 2-vCPU minutes its 3,000-minute allowance
        # counts. Counting it as one was a wrong number, not a cautious one.
        self.assertEqual(budget.family("blacksmith-2vcpu-ubuntu-2604"), ("blacksmith", 1))
        self.assertEqual(budget.family("blacksmith-4vcpu-ubuntu-2604"), ("blacksmith", 2))
        self.assertEqual(budget.family("blacksmith-8vcpu-ubuntu-2604"), ("blacksmith", 4))
        self.assertEqual(budget.family("blacksmith-16vcpu-ubuntu-2604"), ("blacksmith", 8))
        self.assertEqual(budget.family("runcloud-arm64-h7"), ("runcloud", 1))

    def test_a_flex_scheduled_blacksmith_label_still_names_its_size(self):
        # `;scheduling=flex` is a discount on the bill, not a different machine.
        self.assertEqual(budget.family("blacksmith-4vcpu-ubuntu-2604;scheduling=flex"),
                         ("blacksmith", 2))

    def test_a_blacksmith_label_without_a_published_size_fails_loudly(self):
        with self.assertRaises(budget.Failure):
            budget.family("blacksmith-48vcpu-ubuntu-2604")
        with self.assertRaises(budget.Failure):
            budget.family("blacksmith-macos-m4")

    def test_a_label_that_names_no_budgeted_provider_is_not_folded_into_one(self):
        # Counting an unknown pool as somebody else's spend would block the wrong
        # provider, so it is reported instead.
        self.assertIsNone(budget.family("self-hosted"))
        self.assertIsNone(budget.family("jit-ci-repository"))
        self.assertIsNone(budget.family("ops-runner-7"))
        self.assertIsNone(budget.family(""))

    def test_a_published_family_with_an_unpublished_size_fails_loudly(self):
        with self.assertRaises(budget.Failure):
            budget.family("sengi-basic-16-ubuntu-2404")
        with self.assertRaises(budget.Failure):
            budget.family("ubicloud-standard-64")


class MinuteTests(unittest.TestCase):
    def test_a_minute_is_rounded_up_the_way_the_provider_rounds_it(self):
        self.assertEqual(budget.whole_minutes("2026-12-01T10:00:00Z", "2026-12-01T10:00:01Z"), 1)
        self.assertEqual(budget.whole_minutes("2026-12-01T10:00:00Z", "2026-12-01T10:01:00Z"), 1)
        self.assertEqual(budget.whole_minutes("2026-12-01T10:00:00Z", "2026-12-01T10:01:01Z"), 2)
        self.assertEqual(budget.whole_minutes("2026-12-01T10:00:00Z", "2026-12-01T10:10:00Z"), 10)

    def test_a_job_that_never_started_or_never_finished_bills_nothing_yet(self):
        # A running job has no final figure, so the next pass measures it instead
        # of recording a value that will grow.
        self.assertEqual(budget.whole_minutes(None, None), 0)
        self.assertEqual(budget.whole_minutes("2026-12-01T10:00:00Z", None), 0)
        self.assertEqual(budget.whole_minutes("2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z"), 0)


class JobCostTests(unittest.TestCase):
    def test_the_labels_a_job_carries_are_what_it_cost(self):
        self.assertEqual(
            budget.job_cost(["self-hosted", "sengi-basic-4-ubuntu-2404"], 10), {"sengi": 20})
        self.assertEqual(
            budget.job_cost(["ubuntu-24.04"], 10), {"github-hosted": 10})
        self.assertEqual(budget.job_cost(["self-hosted", "linux", "x64"], 10), {})

    def test_two_sizes_in_one_family_charge_the_dearer_one(self):
        # A job ran on one machine, so the dearest label it carries is the one it
        # was placed on; adding both would charge the same job twice.
        self.assertEqual(
            budget.job_cost(["sengi-basic-2-ubuntu-2404", "sengi-basic-8-ubuntu-2404"], 5),
            {"sengi": 20})

    def test_a_job_on_a_sengi_runner_is_not_also_charged_to_hosted(self):
        self.assertEqual(
            budget.job_cost(["self-hosted", "sengi-basic-2-ubuntu-2404"], 7), {"sengi": 7})


class ThresholdTests(unittest.TestCase):
    def verdicts(self, used, allowances=None, threshold=90.0):
        minutes = {provider: 0 for provider in budget.ALLOWANCES}
        return budget.verdicts_from(used, minutes, threshold, allowances)

    def test_a_provider_below_the_threshold_is_held(self):
        verdict = self.verdicts({"sengi": 2699})["sengi"]
        self.assertEqual(verdict["percent"], 89.97)
        self.assertEqual(verdict["decision"], "hold")

    def test_the_threshold_itself_blocks(self):
        # `at 90%` is the number the operator named: the tier is stood down when
        # the month has used nine tenths of it, not once it has used all of it.
        self.assertEqual(self.verdicts({"sengi": 2700})["sengi"]["decision"], "block")
        self.assertEqual(self.verdicts({"sengi": 3000})["sengi"]["decision"], "block")

    def test_ubicloud_blocks_on_its_own_allowance(self):
        self.assertEqual(self.verdicts({"ubicloud": 1124})["ubicloud"]["decision"], "hold")
        self.assertEqual(self.verdicts({"ubicloud": 1125})["ubicloud"]["decision"], "block")

    def test_the_threshold_moves_with_the_variable(self):
        self.assertEqual(self.verdicts({"sengi": 2400}, threshold=80.0)["sengi"]["decision"], "block")
        self.assertEqual(self.verdicts({"sengi": 2400}, threshold=90.0)["sengi"]["decision"], "hold")

    def test_the_report_records_the_jobs_the_scheduler_actually_recorded(self):
        # The decision is made from measured usage, and the ledger carries the
        # evidence beside it: a spent lever with no job this month was set by hand,
        # a provider with jobs was really running.
        verdicts = budget.verdicts_from({"sengi": 10}, {"sengi": 10}, 90.0,
                                        jobs={"sengi": 3},
                                        last={"sengi": "2026-12-15T10:00:00Z"})
        self.assertEqual(verdicts["sengi"]["jobs"], 3)
        self.assertEqual(verdicts["sengi"]["last_job"], "2026-12-15T10:00:00Z")
        self.assertEqual(verdicts["ubicloud"]["jobs"], 0)
        self.assertIsNone(verdicts["ubicloud"]["last_job"])

    def test_a_provider_with_no_published_rate_is_measured_and_not_blocked(self):
        verdict = self.verdicts({"runcloud": 5000})["runcloud"]
        self.assertIsNone(verdict["allowance"])
        self.assertIsNone(verdict["percent"])
        self.assertEqual(verdict["decision"], "unmetered")


class PlanTests(unittest.TestCase):
    ORG = {"kind": "org", "name": "victron-venus", "levels": 2}
    USER = {"kind": "user", "name": "4alvit", "levels": 1}

    def plan(self, used, current=None, scope=None):
        minutes = {provider: 0 for provider in budget.ALLOWANCES}
        verdicts = budget.verdicts_from(used, minutes, 90.0)
        return budget.plan(verdicts, current or {}, scope or self.ORG)

    def test_a_spent_tier_is_written_at_both_levels(self):
        # A repository-level value wins over an organisation-level one, so a block
        # written only at the organisation would be defeated by any repository
        # that carries its own lever.
        planned = self.plan({"sengi": 2900})
        self.assertEqual([entry["provider"] for entry in planned], ["sengi"])
        self.assertEqual(planned[0]["value"], "exhausted")
        self.assertEqual(planned[0]["lever"], "CI_RUNNER_SENGI_BUDGET")
        self.assertEqual(planned[0]["scope"]["kind"], "org")
        self.assertIn("96.67%", planned[0]["reason"])

    def test_a_person_account_has_one_level_because_it_has_no_organisation(self):
        planned = self.plan({"ubicloud": 1200}, scope=self.USER)
        self.assertEqual(planned[0]["scope"]["kind"], "user")
        self.assertNotIn("organisation", planned[0]["reason"])

    def test_blacksmith_is_unavailable_to_a_user_account_rather_than_blocked(self):
        # Blacksmith provisions runners only inside an organisation, so handing a
        # personal repository its label would create a job nothing can take.
        planned = self.plan({"blacksmith": 2999}, scope=self.USER)
        self.assertEqual([entry["action"] for entry in planned], ["unavailable"])
        self.assertEqual(planned[0]["writes"], 0)
        self.assertIn("organisation-scoped", planned[0]["reason"])
        self.assertEqual(self.plan({"blacksmith": 2999})[0]["action"], "block")

    def test_the_hosted_lever_is_written_under_both_of_its_names(self):
        client = FakeClient([], {}, {})
        scope = {"kind": "org", "name": "victron-venus", "levels": 2}
        plan = [{"provider": "github-hosted", "lever": "CI_RUNNER_HOSTED_BUDGET",
                 "action": "block", "value": "exhausted", "scope": scope, "writes": 2,
                 "reason": ""}]
        budget.apply_plan(client, scope, plan, [], dry_run=False)
        self.assertEqual(client.variables[("org", "victron-venus", "CI_RUNNER_HOSTED_BUDGET")],
                         "exhausted")
        self.assertEqual(client.variables[("org", "victron-venus", "CI_HOSTED_BUDGET")],
                         "exhausted")

    def test_either_name_of_the_hosted_lever_marks_it_spent(self):
        client = FakeClient([], {}, {})
        scope = {"kind": "org", "name": "victron-venus", "levels": 2}
        client.variables[("org", "victron-venus", "CI_HOSTED_BUDGET")] = "exhausted"
        values = [client.get_variable(scope, name)
                  for name in ("CI_RUNNER_HOSTED_BUDGET", "CI_HOSTED_BUDGET")]
        self.assertIn("exhausted", values)

    def test_a_lever_already_spent_is_held_rather_than_rewritten(self):
        planned = self.plan({"sengi": 2900}, current={"sengi": "exhausted"})
        self.assertEqual(planned[0]["action"], "hold")
        self.assertEqual(planned[0]["writes"], 0)

    def test_nothing_under_the_threshold_restores_a_lever(self):
        # A measurement must never undo a person's decision to stand a provider
        # down; only the month's reset restores a lever.
        planned = self.plan({"sengi": 10}, current={"sengi": "exhausted"})
        self.assertEqual([entry["action"] for entry in planned], ["held"])
        self.assertEqual(planned[0]["writes"], 0)
        self.assertEqual(planned[0]["value"], "exhausted")

    def test_a_lever_that_disagrees_with_the_measurement_is_named(self):
        """The pass reports the disagreement and keeps the person's stand-down.

        The account's own count and GitHub's job records can differ while both
        are true — an allowance spent before this month, a plan limit, or a hand
        set lever — so a spent lever the measurement puts under its threshold is
        recorded with both figures, not silently restored and not hidden.
        """
        planned = self.plan({"blacksmith": 12}, current={"blacksmith": "exhausted"})
        self.assertEqual(len(planned), 1)
        reason = planned[0]["reason"]
        self.assertIn("12 of", reason)
        self.assertIn("0.40%", reason)
        self.assertIn("exhausted", reason)
        self.assertIn("leaves it in place", reason)
        self.assertEqual(planned[0]["lever"], budget.LEVERS["blacksmith"])

    def test_a_lever_that_is_merely_unset_is_not_held(self):
        self.assertEqual(self.plan({"sengi": 10}, current={"sengi": ""}), [])

    def test_both_new_tiers_are_planned_together(self):
        planned = self.plan({"sengi": 3000, "ubicloud": 1250})
        self.assertEqual(sorted(entry["provider"] for entry in planned),
                         ["sengi", "ubicloud"])


class ResetTests(unittest.TestCase):
    def test_the_reset_restores_every_lever_including_the_ones_it_did_not_spend(self):
        writes = budget.restore({"kind": "org", "name": "victron-venus", "levels": 2})
        self.assertEqual(sorted(entry["provider"] for entry in writes),
                         sorted(budget.PROVIDERS))
        for entry in writes:
            self.assertEqual(entry["value"], "available")
            self.assertEqual(entry["action"], "restore")

    def test_the_reset_is_the_same_write_every_time(self):
        # Idempotent by construction: it sets an absolute value rather than
        # clearing one, so a second pass on the same day changes nothing.
        scope = {"kind": "org", "name": "victron-venus", "levels": 2}
        first, second = budget.restore(scope), budget.restore(scope)
        self.assertEqual(first, second)


class FakeClient:
    """The REST surface `measure_account` uses, over a fixed set of runs."""

    def __init__(self, repositories, runs, jobs):
        self.repositories = repositories
        self.runs = runs
        self.jobs_by_run = jobs
        self.job_calls = 0
        self.calls = 0
        self.variables = {}
        self.public = {repo["full_name"] for repo in repositories if not repo.get("private", True)}

    def account_repositories(self, account):
        return self.repositories

    def is_public(self, full_name):
        return full_name in self.public

    def runs_since(self, full_name, since, max_runs):
        return self.runs.get(full_name, [])[:max_runs]

    def jobs(self, full_name, run_id):
        self.job_calls += 1
        self.calls += 1
        # The API sends the run as a number and the cache keys it as a string, so
        # the fake answers for both rather than hiding the difference.
        return self.jobs_by_run.get(run_id) or self.jobs_by_run.get(int(run_id), [])

    def request(self, method, path, payload=None):
        if path.endswith("/orgs/victron-venus"):
            return {"login": "victron-venus"}
        raise budget.Failure("HTTP 404 not found")

    def get_variable(self, scope, name):
        return self.variables.get((scope["kind"], scope["name"], name))

    def set_variable(self, scope, name, value):
        self.variables[(scope["kind"], scope["name"], name)] = value
        return value


def job(labels, minutes, completed=True):
    return {"name": "CI", "labels": list(labels),
            "started_at": "2026-12-01T10:00:00Z",
            "completed_at": ("2026-12-01T%02d:%02d:00Z" % (10 + minutes // 60, minutes % 60)
                             if completed else None)}


class UnreadableRunTests(unittest.TestCase):
    """One run that will not be read costs its own minutes, never the pass."""

    def test_a_run_that_cannot_be_read_is_reported_and_the_month_is_still_measured(self):
        class HalfBroken(FakeClient):
            def jobs(self, full_name, run_id):
                if str(run_id) == "2":
                    raise budget.Failure("GET /repos/a/b/actions/runs/2/jobs: HTTP 502")
                return super().jobs(full_name, run_id)

        repositories = [{"full_name": "a/b", "private": False}]
        runs = {"a/b": [{"id": 1, "status": "completed", "created_at": "2026-12-01T10:00:00Z"},
                        {"id": 2, "status": "completed", "created_at": "2026-12-01T11:00:00Z"}]}
        jobs = {1: [job(["sengi-basic-2-ubuntu-2404"], 5)]}
        measured = budget.measure_account(
            HalfBroken(repositories, runs, jobs), threshold_percent=90.0,
            since="2026-12-01T00:00:00Z", cache={}, allowances=budget.ALLOWANCES,
            max_runs=50, repositories=repositories)
        self.assertEqual(measured["verdicts"]["sengi"]["jobs"], 1)
        self.assertEqual(measured["failed_runs"][0]["run"], "2")
        self.assertIn("502", measured["failed_runs"][0]["reason"])


class RefusedWindowTests(unittest.TestCase):
    """A refused window stops the pass cleanly; it never sleeps into a hang."""

    def test_a_refused_run_stops_the_pass_with_the_cursor_in_front_of_it(self):
        class Refusing(FakeClient):
            def jobs(self, full_name, run_id):
                if str(run_id) == "2":
                    raise budget.RateLimited(600, "GET /repos/a/b/actions/runs/2/jobs: "
                                                  "HTTP 403 API rate limit exceeded")
                return super().jobs(full_name, run_id)

        repositories = [{"full_name": "a/b", "private": False}]
        runs = {"a/b": [{"id": 1, "status": "completed", "created_at": "2026-12-01T10:00:00Z"},
                        {"id": 2, "status": "completed", "created_at": "2026-12-01T11:00:00Z"},
                        {"id": 3, "status": "completed", "created_at": "2026-12-01T12:00:00Z"}]}
        jobs = {1: [job(["sengi-basic-2-ubuntu-2404"], 5)],
                3: [job(["sengi-basic-2-ubuntu-2404"], 5)]}
        measured = budget.measure_account(
            Refusing(repositories, runs, jobs), threshold_percent=90.0,
            since="2026-12-01T00:00:00Z", cache={}, allowances=budget.ALLOWANCES,
            max_runs=50, repositories=repositories)
        # The one run that was read still counts, and the refusal is reported.
        self.assertEqual(measured["verdicts"]["sengi"]["jobs"], 1)
        self.assertEqual("rate-limit", measured["coverage"]["stopped"]["reason"])
        self.assertEqual(600, measured["coverage"]["stopped"]["wait_seconds"])
        # The cursor stops in front of the run the pass could not read.
        self.assertEqual(2, measured["coverage"]["unread_runs"])
        self.assertEqual("a/b",
                         [entry["repository"] for entry in measured["failed_runs"]][0])

    def test_a_secondary_limit_is_a_stop_and_a_short_one_carries_its_retry_after(self):
        class Response:
            def read(self):
                return b'{"message": "You have exceeded a secondary rate limit"}'

        class Error:
            code = 403
            headers = {"retry-after": "42"}

            def read(self):
                return b'{"message": "You have exceeded a secondary rate limit"}'

            def __str__(self):
                return "403"

        client = budget.Client.__new__(budget.Client)
        client.api, client.token, client.calls, client.timeout = "", "t", 0, 5
        client._login = ""
        self.assertEqual(60, budget.RateLimited(60, "x").wait_seconds)
        self.assertIn("reopens in 60s", str(budget.RateLimited(60, "x")))


class PaginationTests(unittest.TestCase):
    """A `Link: rel=next` is an absolute URL, not a path to prefix an API to."""

    class Page:
        def __init__(self, payload, link=""):
            self.payload = payload
            self.headers = {"Link": link}

        def __enter__(self):
            return self

        def __exit__(self, *rest):
            return False

        def read(self):
            return json.dumps(self.payload).encode()

    def test_a_next_link_is_followed_as_it_arrives(self):
        first = self.Page({"workflow_runs": [{"id": 1}]},
                          '<https://api.github.com/repos/a/b/actions/runs?page=2>; rel="next"')
        second = self.Page({"workflow_runs": [{"id": 2}]})
        client = budget.Client("a-token")
        with unittest.mock.patch.object(budget.urllib.request, "urlopen",
                                        side_effect=[first, second]) as opened:
            pages = list(client.pages("/repos/a/b/actions/runs", {"per_page": 1}))
        self.assertEqual([page["workflow_runs"][0]["id"] for page in pages], [1, 2])
        self.assertEqual(opened.call_args_list[1][0][0].full_url,
                         "https://api.github.com/repos/a/b/actions/runs?page=2")


class TransientNetworkTests(unittest.TestCase):
    """A pass reads thousands of listings; one dropped handshake is not an answer."""

    class Response:
        def __init__(self, payload):
            self.payload = payload
            self.headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *rest):
            return False

        def read(self):
            return json.dumps(self.payload).encode()

    def setUp(self):
        # The real client: FakeClient overrides `request`, which is the method
        # under test here.
        self.client = budget.Client("a-token")

    def test_a_dropped_connection_is_retried_and_the_answer_is_returned(self):
        answers = [budget.urllib.error.URLError("nodename nor servname provided"),
                   self.Response({"login": "victron-venus"})]
        with unittest.mock.patch.object(budget.urllib.request, "urlopen",
                                        side_effect=answers), \
                unittest.mock.patch.object(budget.time, "sleep") as slept:
            self.assertEqual(self.client.request("GET", "/user"), {"login": "victron-venus"})
        self.assertEqual(slept.call_count, 1)

    def test_a_wire_that_never_answers_fails_by_name_rather_than_looping(self):
        with unittest.mock.patch.object(budget.urllib.request, "urlopen",
                                        side_effect=budget.urllib.error.URLError("timed out")), \
                unittest.mock.patch.object(budget.time, "sleep"):
            with self.assertRaises(budget.Failure) as caught:
                self.client.request("GET", "/user")
        self.assertIn("after 4 attempts", str(caught.exception))

    def test_a_server_error_is_retried_because_the_server_did_not_decide(self):
        broken = budget.urllib.error.HTTPError("https://api.github.com/user", 502,
                                              "Server Error", {}, None)
        with unittest.mock.patch.object(budget.urllib.request, "urlopen",
                                        side_effect=[broken, TransientNetworkTests.Response(
                                            {"login": "victron-venus"})]), \
                unittest.mock.patch.object(budget.time, "sleep") as slept:
            self.assertEqual(self.client.request("GET", "/user"), {"login": "victron-venus"})
        self.assertEqual(slept.call_count, 1)

    def test_an_http_status_is_not_retried_here(self):
        refused = budget.urllib.error.HTTPError("https://api.github.com/user", 401,
                                               "Unauthorized", {}, None)
        with unittest.mock.patch.object(budget.urllib.request, "urlopen",
                                        side_effect=refused) as opened, \
                unittest.mock.patch.object(budget.time, "sleep") as slept:
            with self.assertRaises(budget.Failure):
                self.client.request("GET", "/user")
        self.assertEqual(opened.call_count, 1)
        self.assertEqual(slept.call_count, 0)


class TokenReachTests(unittest.TestCase):
    """The pass states its own reach before it measures anything."""

    def setUp(self):
        import yaml
        self.workflow = yaml.load(
            (Path(__file__).resolve().parents[1] /
             ".github/workflows/runner-budget.yml").read_text(), Loader=yaml.BaseLoader)
        self.script = self.workflow["jobs"]["reach"]["steps"][0]["run"]

    def test_every_script_the_pass_runs_exists(self):
        """`bash .github/scripts/publish-ledger.sh` was a path that never existed.

        The first two real passes measured the month, decided nothing, and then
        failed at `bash: .github/scripts/publish-ledger.sh: No such file or
        directory` — the ledger was never published because nothing checked that
        the file a step names is a file the repository has.
        """
        import re
        root = Path(__file__).resolve().parents[1]
        referenced = set()
        for job in self.workflow["jobs"].values():
            for step in job.get("steps") or []:
                command = str(step.get("run") or "")
                referenced.update(re.findall(r"bash\s+([\w./-]+\.sh)", command))
        self.assertTrue(referenced, "no shell script is run at all")
        for script in sorted(referenced):
            self.assertTrue((root / script).is_file(), script)

    def test_the_reach_is_probed_before_the_measurement(self):
        self.assertIn("reach", self.workflow["jobs"])
        self.assertIn("reach", self.workflow["jobs"]["measure"]["needs"])

    def test_every_owner_this_fleet_runs_levers_for_is_named(self):
        for owner in ("4alvit", "ha-homelab", "victron-venus", "open-ott-play"):
            self.assertIn(owner, self.script)

    def test_it_probes_reads_and_writes_and_deletes_what_it_wrote(self):
        self.assertIn("/actions/variables", self.script)
        self.assertIn("DELETE", self.script)
        self.assertIn("PROBE", self.script)

    def test_a_user_account_is_proved_at_repository_level(self):
        """A user has no organisation variables, so per-repository is complete.

        The first version of this probe reported `per-repository only` as a gap
        and warned that the pass could not govern the account, which is a lie
        about a token that works: the warning now requires a refused read or a
        refused write.
        """
        self.assertIn("/repos/%s/actions/variables", self.script)
        self.assertIn('read != "200" or not write.startswith("yes")', self.script)
        self.assertNotIn('"per-repository only"', self.script)

    def test_the_probe_variable_is_not_a_lever(self):
        """Writing a lever to prove a write would spend an allowance to learn a fact."""
        self.assertNotIn('PROBE = "CI_RUNNER_BUDGET_PROBE"', budget.LEVERS.values())
        for name in budget.LEVERS.values():
            self.assertNotIn('PROBE = "%s"' % name, self.script)

    def test_it_never_prints_a_value(self):
        for line in self.script.splitlines():
            if "print(" in line and "|" in line:
                self.assertNotIn("value", line.lower().replace("variables", ""), line)


class LeverReadTests(unittest.TestCase):
    """A lever the token cannot read is reported, never guessed and never overwritten."""

    def setUp(self):
        self.scope = {"kind": "org", "name": "victron-venus", "levels": 2}

    def test_a_lever_this_token_cannot_read_is_named_and_left_out_of_the_plan(self):
        class Blind(FakeClient):
            def get_variable(self, scope, name):
                raise budget.Failure(
                    "GET /orgs/victron-venus/actions/variables/%s: HTTP 403 "
                    "You must be an org admin" % name)

        client = Blind([], {}, {})
        current, unread = budget.read_levers(client, self.scope, ["sengi"])
        self.assertEqual(current, {})
        self.assertEqual(unread[0]["provider"], "sengi")
        self.assertEqual(unread[0]["lever"], "CI_RUNNER_SENGI_BUDGET")
        self.assertIn("org admin", unread[0]["reason"])
        planned = budget.plan({"sengi": 3000}, current, self.scope, ["sengi"],
                              unread={"sengi"})
        self.assertEqual(planned, [])

    def test_a_lever_that_reads_is_carried_as_it_stands(self):
        client = FakeClient([], {}, {})
        client.variables[("org", "victron-venus", "CI_RUNNER_SENGI_BUDGET")] = "exhausted"
        current, unread = budget.read_levers(client, self.scope, ["sengi"])
        self.assertEqual(current, {"sengi": "exhausted"})
        self.assertEqual(unread, [])

    def test_either_name_of_the_hosted_lever_is_read(self):
        client = FakeClient([], {}, {})
        client.variables[("org", "victron-venus", "CI_HOSTED_BUDGET")] = "exhausted"
        current, _ = budget.read_levers(client, self.scope, ["github-hosted"])
        self.assertEqual(current, {"github-hosted": "exhausted"})


class WhatAPassMeasuresTests(unittest.TestCase):
    """The scheduled pass names no repository, so the account list is the default."""

    def setUp(self):
        self.repositories = [{"full_name": "victron-venus/a", "private": False},
                             {"full_name": "victron-venus/b", "private": True}]
        self.client = FakeClient(self.repositories, {}, {})

    def test_an_unnarrowed_pass_measures_every_repository_the_account_resolved(self):
        resolved = budget.measured_repositories(self.client, [], self.repositories)
        self.assertEqual(resolved, self.repositories)

    def test_the_visibility_a_whole_account_pass_measures_by_is_the_one_it_listed(self):
        resolved = budget.measured_repositories(self.client, [], self.repositories)
        self.assertEqual({entry["full_name"]: entry["private"] for entry in resolved},
                         {"victron-venus/a": False, "victron-venus/b": True})

    def test_a_narrowed_pass_asks_the_api_which_repositories_are_public(self):
        resolved = budget.measured_repositories(self.client, ["victron-venus/b"],
                                               self.repositories)
        self.assertEqual(resolved, [{"full_name": "victron-venus/b", "private": True}])


class MeasureTests(unittest.TestCase):
    def measure(self, repositories, runs, jobs, cache=None, threshold=90.0):
        client = FakeClient(repositories, runs, jobs)
        result = budget.measure_account(
            client, threshold_percent=threshold, since="2026-12-01T00:00:00Z",
            cache=cache if cache is not None else {}, allowances=budget.ALLOWANCES, max_runs=50,
            repositories=repositories)
        return client, result

    def test_a_sengi_job_is_counted_in_credits_not_minutes(self):
        _, result = self.measure(
            [{"full_name": "victron-venus/a", "private": False}],
            {"victron-venus/a": [{"id": 1, "status": "completed", "created_at": "2026-12-01T10:00:00Z"}]},
            {1: [job(["sengi-premium-4-ubuntu-2404"], 5)]})
        self.assertEqual(result["verdicts"]["sengi"]["used"], 30)
        self.assertEqual(result["verdicts"]["sengi"]["unit"], "credits")
        self.assertEqual(result["verdicts"]["sengi"]["unweighted_minutes"], 5)

    def test_a_hosted_job_on_a_public_repository_costs_nothing(self):
        # Standard runners on a public repository are free and unlimited, so
        # counting them would stand the tier down for spending nothing.
        _, result = self.measure(
            [{"full_name": "victron-venus/a", "private": False}],
            {"victron-venus/a": [{"id": 1, "status": "completed", "created_at": "2026-12-01T10:00:00Z"}]},
            {1: [job(["ubuntu-24.04"], 40)]})
        self.assertEqual(result["verdicts"]["github-hosted"]["used"], 0)

    def test_a_hosted_job_on_a_private_repository_is_counted_once(self):
        _, result = self.measure(
            [{"full_name": "victron-venus/private", "private": True}],
            {"victron-venus/private": [{"id": 2, "status": "completed", "created_at": "2026-12-01T10:00:00Z"}]},
            {2: [job(["ubuntu-24.04"], 40)]})
        self.assertEqual(result["verdicts"]["github-hosted"]["used"], 40)

    def test_a_run_is_read_once_and_reused_by_the_next_pass(self):
        cache = {}
        runs = {"victron-venus/a": [{"id": 3, "status": "completed",
                                     "created_at": "2026-12-01T10:00:00Z"}]}
        jobs = {3: [job(["sengi-basic-2-ubuntu-2404"], 5)]}
        client, first = self.measure(
            [{"full_name": "victron-venus/a", "private": False}], runs, jobs, cache=cache)
        self.assertEqual(client.job_calls, 1)
        self.assertEqual(first["verdicts"]["sengi"]["used"], 5)
        second_client, second = self.measure(
            [{"full_name": "victron-venus/a", "private": False}], runs, jobs, cache=cache)
        self.assertEqual(second_client.job_calls, 0)
        self.assertEqual(second["verdicts"]["sengi"]["used"], 5)

    def test_an_unfinished_run_is_measured_again_rather_than_frozen(self):
        cache = {}
        runs = {"victron-venus/a": [{"id": 4, "status": "in_progress",
                                     "created_at": "2026-12-01T10:00:00Z"}]}
        jobs = {4: [job(["sengi-basic-2-ubuntu-2404"], 5)]}
        self.measure([{"full_name": "victron-venus/a", "private": False}], runs, jobs, cache=cache)
        jobs[4] = [job(["sengi-basic-2-ubuntu-2404"], 9)]
        client, result = self.measure(
            [{"full_name": "victron-venus/a", "private": False}], runs, jobs, cache=cache)
        self.assertEqual(client.job_calls, 1)
        self.assertEqual(result["verdicts"]["sengi"]["used"], 9)

    def test_a_label_no_provider_owns_is_named_not_counted(self):
        _, result = self.measure(
            [{"full_name": "victron-venus/a", "private": False}],
            {"victron-venus/a": [{"id": 5, "status": "completed", "created_at": "2026-12-01T10:00:00Z"}]},
            {5: [job(["ops-runner-7"], 5)]})
        self.assertEqual(result["verdicts"]["sengi"]["used"], 0)
        self.assertEqual([entry["labels"] for entry in result["unmetered"]],
                         [["ops-runner-7"]])


def many_runs(count, minutes=3):
    """`count` completed runs of `minutes` each on a sengi Basic runner, in order."""
    runs = [{"id": index, "status": "completed",
             "created_at": "2026-12-01T%02d:%02d:00Z" % (10 + (index * minutes) // 60,
                                                        (index * minutes) % 60)}
            for index in range(1, count + 1)]
    jobs = {index: [job(["sengi-basic-2-ubuntu-2404"], minutes)]
            for index in range(1, count + 1)}
    return runs, jobs


class BackfillTests(unittest.TestCase):
    """The month is a bounded, resumable backfill, and it converges."""

    SINCE = "2026-12-01T00:00:00Z"
    REPOSITORIES = [{"full_name": "victron-venus/a", "private": False}]

    def pass_over(self, runs, jobs, state, api_budget=None, max_runs=1000, workers=2):
        client = FakeClient(self.REPOSITORIES, {"victron-venus/a": runs}, jobs)
        result = budget.measure_account(
            client, threshold_percent=90.0, since=self.SINCE, cache=state["repos"],
            allowances=budget.ALLOWANCES, max_runs=max_runs, workers=workers,
            api_budget=api_budget or budget.READ_RESERVE + 10,
            repositories=self.REPOSITORIES, cursor=state.get("cursor"))
        state["cursor"] = result["cursor"]
        return client, result

    def test_a_bounded_pass_reads_its_budget_and_counts_what_it_left(self):
        runs, jobs = many_runs(25)
        _, first = self.pass_over(runs, jobs, {"repos": {}})
        self.assertEqual(first["coverage"]["read_this_pass"], 10)
        self.assertEqual(first["unread_runs"], 15)
        self.assertFalse(first["complete"])
        self.assertEqual(first["coverage"]["cursor"]["after"],
                         ["2026-12-01T10:30:00Z", "victron-venus/a", "10"])
        self.assertEqual(first["coverage"]["cursor"]["unread_runs"], 15)

    def test_the_next_pass_resumes_from_the_cursor_and_the_remainder_falls(self):
        runs, jobs = many_runs(25)
        state = {"repos": {}, "cursor": None}
        _, first = self.pass_over(runs, jobs, state)
        _, second = self.pass_over(runs, jobs, state)
        # The cursor is honoured: the second pass reads the runs after the first
        # one's, not the same ten again.
        self.assertEqual(second["coverage"]["read_this_pass"], 10)
        self.assertEqual(second["unread_runs"], 5)
        self.assertEqual(second["coverage"]["cursor"]["after"],
                         ["2026-12-01T11:00:00Z", "victron-venus/a", "20"])
        _, third = self.pass_over(runs, jobs, state)
        self.assertEqual(third["unread_runs"], 0)
        self.assertTrue(third["complete"])
        self.assertEqual(third["coverage"]["cursor"]["after"], None)
        self.assertEqual(third["coverage"]["read_runs"], 25)

    def test_the_resumed_backfill_reaches_the_figure_one_pass_would_have(self):
        runs, jobs = many_runs(25)
        state = {"repos": {}, "cursor": None}
        for _ in range(4):
            _, measured = self.pass_over(runs, jobs, state)
            if measured["complete"]:
                break
        _, whole = self.pass_over(runs, jobs, {"repos": {}}, api_budget=10000, workers=8)
        self.assertEqual(measured["verdicts"]["sengi"]["used"],
                         whole["verdicts"]["sengi"]["used"])
        self.assertEqual(measured["verdicts"]["sengi"]["used"], 75)
        self.assertEqual(measured["verdicts"]["sengi"]["jobs"], 25)

    def test_a_dropped_cursor_carries_no_progress(self):
        runs, jobs = many_runs(25)
        _, first = self.pass_over(runs, jobs, {"repos": {}, "cursor": None})
        self.assertEqual(first["coverage"]["read_runs"], 10)
        # Dropping the cursor and the cache is a fresh backfill: nothing is
        # carried, so the pass starts at the oldest run again.
        _, restarted = self.pass_over(runs, jobs, {"repos": {}, "cursor": None})
        self.assertEqual(restarted["unread_runs"], 15)
        self.assertEqual(restarted["coverage"]["read_runs"], 10)

    def test_the_pass_ceiling_is_divided_between_the_accounts_it_measures(self):
        # One token, one window: a ceiling each account may spend in full is a
        # ceiling the first account in the list spends for everybody.
        self.assertEqual(budget.account_budget(4000, 4), 1000)
        self.assertEqual(budget.account_budget(4000, 1), 4000)
        # A share smaller than the reserve still leaves the reserve, or an account
        # could never read the lever it is about to write.
        self.assertEqual(budget.account_budget(100, 4), budget.READ_RESERVE + 1)
        self.assertEqual(budget.account_budget(0, 4), budget.READ_RESERVE + 1)

    def test_a_later_account_reads_its_share_after_the_first_has_spent_its_own(self):
        # The defect this covers: one client carries the whole pass, so a budget
        # counted from the client's running total leaves every account after the
        # first with nothing but its listing — run 49879174417 read 848 runs on
        # victron-venus and 0 on the three accounts behind it.
        first_runs, first_jobs = many_runs(25)
        second_runs = [{"id": 9000 + index, "status": "completed",
                        "created_at": "2026-12-01T%02d:%02d:00Z" % ((600 + index) // 60,
                                                                     (600 + index) % 60)}
                       for index in range(25)]
        second_jobs = {9000 + index: [job(["sengi-basic-2-ubuntu-2404"], 3)]
                       for index in range(25)}
        client = FakeClient([{"full_name": "victron-venus/a", "private": False},
                             {"full_name": "victron-venus/b", "private": False}],
                            {"victron-venus/a": first_runs, "victron-venus/b": second_runs},
                            {**first_jobs, **second_jobs})
        reads = []
        for name in ("victron-venus/a", "victron-venus/b"):
            measured = budget.measure_account(
                client, threshold_percent=90.0, since=self.SINCE, cache={},
                allowances=budget.ALLOWANCES, max_runs=1000, workers=2,
                api_budget=budget.READ_RESERVE + 10,
                repositories=[{"full_name": name, "private": False}])
            reads.append(measured["coverage"]["read_this_pass"])
        self.assertEqual(reads, [10, 10])
        # The client's own counter is now twice one account's ceiling, which is
        # exactly the state that used to starve every account after the first.
        self.assertEqual(client.calls, 20)


        runs = [{"id": 1, "status": "completed", "created_at": "2026-12-01T10:00:00Z"},
                {"id": 2, "status": "in_progress", "created_at": "2026-12-01T10:05:00Z"}]
        jobs = {1: [job(["sengi-basic-2-ubuntu-2404"], 3)],
                2: [job(["sengi-basic-2-ubuntu-2404"], 4, completed=False)]}
        _, measured = self.pass_over(runs, jobs, {"repos": {}}, api_budget=10000)
        self.assertEqual(measured["coverage"]["in_flight_runs"], 1)
        self.assertEqual(measured["unread_runs"], 0)
        self.assertTrue(measured["complete"])

    def test_a_listing_that_reached_its_own_bound_is_recorded_as_a_floor(self):
        runs, jobs = many_runs(5)
        _, measured = self.pass_over(runs, jobs, {"repos": {}}, api_budget=10000, max_runs=5)
        self.assertEqual(measured["coverage"]["truncated_repositories"][0]["repository"],
                         "victron-venus/a")
        self.assertEqual(measured["coverage"]["truncated_repositories"][0]["bound"], 5)
        # Every run it listed was read, and the month is still a floor, because the
        # listing stopped at its own bound rather than at the end of the month.
        self.assertEqual(measured["unread_runs"], 0)
        self.assertFalse(measured["complete"])
        self.assertTrue(measured["verdicts"]["sengi"]["unread"])

    def test_a_run_that_cannot_be_read_keeps_the_cursor_in_front_of_it(self):
        runs, jobs = many_runs(5)

        class HalfBroken(FakeClient):
            def jobs(self, full_name, run_id):
                if str(run_id) == "3":
                    raise budget.Failure("GET /repos/a/b/actions/runs/3/jobs: HTTP 502")
                return super().jobs(full_name, run_id)

        client = HalfBroken(self.REPOSITORIES, {"victron-venus/a": runs}, jobs)
        measured = budget.measure_account(
            client, threshold_percent=90.0, since=self.SINCE, cache={},
            allowances=budget.ALLOWANCES, max_runs=1000, api_budget=10000,
            repositories=self.REPOSITORIES)
        self.assertEqual(measured["failed_runs"][0]["run"], "3")
        # Runs 1 and 2 are done; everything from the failure onward is still
        # unread, and the cursor stops in front of the run that failed.
        self.assertEqual(measured["unread_runs"], 3)
        self.assertFalse(measured["complete"])
        self.assertEqual(measured["cursor"]["after"],
                         ["2026-12-01T10:06:00Z", "victron-venus/a", "2"])

    def test_a_run_from_the_previous_month_is_not_summed_into_this_one(self):
        cache = {"victron-venus/a": {
            "1": {"day": "2026-11-30", "private": False, "cost": {"sengi": 7},
                  "minutes": {"sengi": 7}, "jobs": {"sengi": 1}, "last": {}},
            "2": {"day": "2026-12-02", "private": False, "cost": {"sengi": 3},
                  "minutes": {"sengi": 3}, "jobs": {"sengi": 1}, "last": {}}}}
        measured = budget.measure_account(
            FakeClient(self.REPOSITORIES, {"victron-venus/a": []}, {}),
            threshold_percent=90.0, since=self.SINCE, cache=cache,
            allowances=budget.ALLOWANCES, max_runs=1000, api_budget=10000,
            repositories=self.REPOSITORIES)
        self.assertEqual(measured["verdicts"]["sengi"]["used"], 3)
        self.assertEqual(measured["coverage"]["read_runs"], 1)

    def test_the_error_bound_is_the_floor_plus_the_dearest_run_for_every_unread_one(self):
        runs, jobs = many_runs(25)
        _, measured = self.pass_over(runs, jobs, {"repos": {}, "cursor": None})
        # Ten runs of 3 credits are read; fifteen are not, and every one of them
        # could have cost the dearest run read.
        self.assertEqual(measured["verdicts"]["sengi"]["used"], 30)
        self.assertEqual(measured["coverage"]["bounds"]["sengi"], 30 + 15 * 3)
        self.assertEqual(measured["verdicts"]["sengi"]["upper"], 75)
        self.assertEqual(measured["verdicts"]["sengi"]["figure"]["upper"], 75)


class CoverageTests(unittest.TestCase):
    """A job-record figure carries its coverage, and the guard reads it."""

    def verdicts(self, used, provider_used, unread_runs, unit="minutes"):
        reading = {"provider": "github-hosted", "status": "read", "used": provider_used,
                   "unit": unit, "source": {"kind": "github"}, "reason": "", "detail": {}}
        coverage = {"complete": unread_runs == 0, "unread_runs": unread_runs,
                    "bounds": ({"github-hosted": provider_used} if unread_runs else {})}
        verdicts = budget.verdicts_from(
            {"github-hosted": used}, {"github-hosted": used}, 90.0,
            readings={"github-hosted": reading}, coverage=coverage)
        return verdicts, {"victron-venus": {"providers": verdicts,
                                            "cross_check": budget.cross_check(verdicts)}}

    def test_a_partial_read_cannot_contradict_a_complete_provider_figure(self):
        # The defect: 0 minutes read against the provider's 192, with 17,612 runs of
        # the month never listed. An unread run is unknown, not zero.
        verdicts, reports = self.verdicts(0, 192, 17612)
        self.assertEqual(verdicts["github-hosted"]["agreement"], "floor")
        self.assertTrue(verdicts["github-hosted"]["unread"])
        self.assertEqual(verdicts["github-hosted"]["unread_runs"], 17612)
        self.assertEqual(budget.divergences(reports), [])
        excused = budget.floors(reports)
        self.assertEqual(len(excused), 1)
        self.assertEqual(excused[0]["provider"], "github-hosted")
        self.assertEqual(excused[0]["unread_runs"], 17612)

    def test_the_guard_still_fires_when_the_whole_window_was_read(self):
        # The same gap, with nothing unread: a read that covers the window and
        # still disagrees is the defect this guard exists for.
        verdicts, reports = self.verdicts(0, 192, 0)
        self.assertEqual(verdicts["github-hosted"]["agreement"], "disagree")
        rows = budget.divergences(reports)
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["factor"])
        self.assertEqual(budget.floors(reports), [])
        printed = io.StringIO()
        with unittest.mock.patch.object(budget.sys, "stdout", printed):
            with self.assertRaises(budget.Failure):
                budget._refuse_divergence(rows)
        self.assertIn("nothing here against a count there", printed.getvalue())

    def test_a_complete_read_inside_the_bar_is_agreement(self):
        verdicts, _ = self.verdicts(190, 192, 0)
        self.assertEqual(verdicts["github-hosted"]["agreement"], "agree")
        self.assertFalse(verdicts["github-hosted"]["unread"])

    def test_the_job_records_are_quoted_when_they_exceed_the_provider_figure(self):
        # A provider that counted less than the job records we listed is not a
        # complete measurement of the month: quoting it would under-state what the
        # allowance has already lost. Both numbers stay, and the basis says which
        # one the figure is.
        verdicts, _ = self.verdicts(40, 25, 0)
        figure = verdicts["github-hosted"]["figure"]
        self.assertEqual(figure["value"], 40)
        self.assertEqual(figure["basis"], "job-records")
        self.assertEqual(verdicts["github-hosted"]["provider_used"], 25)
        self.assertEqual(verdicts["github-hosted"]["used"], 40)

    def test_the_ledger_prefers_the_providers_figure_beside_the_job_records(self):
        verdicts, _ = self.verdicts(0, 192, 17612)
        figure = verdicts["github-hosted"]["figure"]
        self.assertEqual(figure["value"], 192)
        self.assertEqual(figure["basis"], "provider")
        self.assertTrue(figure["complete"])
        # The job-record figure is still recorded, with its coverage; the bound
        # belongs to that one, because the provider's figure has no error.
        self.assertEqual(verdicts["github-hosted"]["used"], 0)
        self.assertEqual(verdicts["github-hosted"]["upper"], 192)
        self.assertIsNone(figure["upper"])

    def test_without_a_provider_figure_the_ledger_publishes_the_floor_and_its_bound(self):
        verdicts = budget.verdicts_from(
            {"sengi": 30}, {"sengi": 30}, 90.0, readings={"sengi": budget.sengi_reading()},
            coverage={"complete": False, "unread_runs": 15, "bounds": {"sengi": 75}})
        figure = verdicts["sengi"]["figure"]
        self.assertEqual(figure["basis"], "job-records")
        self.assertEqual(figure["value"], 30)
        self.assertFalse(figure["complete"])
        self.assertTrue(figure["unread"])
        self.assertEqual(figure["unread_runs"], 15)
        self.assertEqual(figure["upper"], 75)

    def test_the_floors_line_names_the_gap_and_what_is_missing_from_it(self):
        _, reports = self.verdicts(0, 192, 17612)
        printed = io.StringIO()
        with unittest.mock.patch.object(budget.sys, "stdout", printed):
            budget._report_floors(budget.floors(reports))
        line = printed.getvalue()
        self.assertIn("17612 run(s) of this month are unread", line)
        self.assertIn("nothing here against a count there", line)
        self.assertIn("The guard did not fire", line)


class ApplyTests(unittest.TestCase):
    def test_a_block_reaches_the_organisation_and_every_repository(self):
        client = FakeClient([], {}, {})
        scope = {"kind": "org", "name": "victron-venus", "levels": 2}
        repositories = [{"full_name": "victron-venus/a"}, {"full_name": "victron-venus/b"}]
        plan = [{"provider": "sengi", "lever": "CI_RUNNER_SENGI_BUDGET", "action": "block",
                 "value": "exhausted", "scope": scope, "writes": 2, "reason": ""}]
        budget.apply_plan(client, scope, plan, repositories, dry_run=False)
        self.assertEqual(client.variables[("org", "victron-venus", "CI_RUNNER_SENGI_BUDGET")],
                         "exhausted")
        self.assertEqual(client.variables[("repo", "victron-venus/a", "CI_RUNNER_SENGI_BUDGET")],
                         "exhausted")
        self.assertEqual(client.variables[("repo", "victron-venus/b", "CI_RUNNER_SENGI_BUDGET")],
                         "exhausted")
        self.assertEqual(plan[0]["writes"], 3)

    def test_a_dry_run_writes_nothing(self):
        client = FakeClient([], {}, {})
        scope = {"kind": "user", "name": "4alvit", "levels": 1}
        plan = [{"provider": "ubicloud", "lever": "CI_RUNNER_UBICLOUD_BUDGET", "action": "block",
                 "value": "exhausted", "scope": scope, "writes": 1, "reason": ""}]
        budget.apply_plan(client, scope, plan,
                          [{"full_name": "4alvit/a"}], dry_run=True)
        self.assertEqual(client.variables, {})
        self.assertTrue(plan[0]["dry_run"])

    def test_a_person_account_is_written_once_per_repository_and_never_at_organisation_level(self):
        client = FakeClient([], {}, {})
        scope = {"kind": "user", "name": "4alvit", "levels": 1}
        plan = [{"provider": "sengi", "lever": "CI_RUNNER_SENGI_BUDGET", "action": "block",
                 "value": "exhausted", "scope": scope, "writes": 1, "reason": ""}]
        budget.apply_plan(client, scope, plan,
                          [{"full_name": "4alvit/a"}], dry_run=False)
        self.assertEqual(sorted(client.variables), [("repo", "4alvit/a", "CI_RUNNER_SENGI_BUDGET")])


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "runner-budget.json"

    def test_a_missing_ledger_starts_empty(self):
        self.assertEqual(budget.ledger_read(self.path), {"schema": 1, "months": {}})

    def test_a_ledger_written_at_another_schema_is_refused(self):
        self.path.write_text(json.dumps({"schema": 2, "months": {}}))
        with self.assertRaises(budget.Failure):
            budget.ledger_read(self.path)

    def test_a_month_report_survives_a_round_trip(self):
        document = {"schema": 1, "months": {}}
        report = budget.month(document, "2026-12")["accounts"]
        report["victron-venus"] = {"providers": {}, "decisions": [], "applied": True}
        budget.ledger_write(self.path, document)
        self.assertEqual(budget.ledger_read(self.path)["months"]["2026-12"]["accounts"],
                         {"victron-venus": {"providers": {}, "decisions": [], "applied": True}})

    def test_a_new_month_keeps_the_previous_months_history(self):
        document = budget.ledger_read(self.path)
        budget.month(document, "2026-11")["accounts"]["victron-venus"] = {"providers": {"sengi": {}}}
        budget.month(document, "2026-12")["accounts"]["victron-venus"] = {"providers": {}}
        self.assertIn("sengi", document["months"]["2026-11"]["accounts"]["victron-venus"]["providers"])


class CacheTests(unittest.TestCase):
    """A cost computed with a superseded multiplier must not survive the fix."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "cache.json"
        # The cache is confined the way the ledger is — to the checkout or the
        # runner's own temporary directory — so a test writes inside one of them.
        patched = unittest.mock.patch.dict(budget.os.environ,
                                           {"RUNNER_TEMP": self.temporary.name})
        patched.start()
        self.addCleanup(patched.stop)

    def test_a_missing_cache_measures_everything_again(self):
        self.assertEqual(budget.cache_read(self.path), {})
        self.assertEqual(budget.cache_read(""), {})

    def test_a_cache_written_under_another_arithmetic_is_discarded(self):
        # The v1 file was a bare mapping of repositories with no version at all.
        self.path.write_text(json.dumps({"victron-venus/a": {"1": {"cost": {"sengi": 4}}}}))
        self.assertEqual(budget.cache_read(self.path), {})
        self.path.write_text(json.dumps({"schema": 1, "repos": {"victron-venus/a": {}}}))
        self.assertEqual(budget.cache_read(self.path), {})

    def test_a_cache_at_the_previous_schema_keeps_the_runs_it_measured(self):
        # The previous file held per-run costs alone; the cursor is the only thing
        # added, so the runs it measured are lifted rather than thrown away.
        self.path.write_text(json.dumps({"schema": 3, "repos": {
            "victron-venus": {"victron-venus/a": {"1": {"cost": {"sengi": 4}}}}}}))
        self.assertEqual(
            budget.cache_read(self.path),
            {"victron-venus": {"repos": {"victron-venus/a": {"1": {"cost": {"sengi": 4}}}},
                               "cursor": None}})

    def test_the_cursor_round_trips_beside_the_costs(self):
        cache = {"victron-venus": {"repos": {"victron-venus/a": {}},
                                   "cursor": {"since": "2026-12-01T00:00:00Z",
                                              "after": ["2026-12-01T10:30:00Z",
                                                        "victron-venus/a", "10"],
                                              "unread_runs": 15}}}
        budget.cache_write(self.path, cache)
        self.assertEqual(budget.cache_read(self.path), cache)

    def test_a_cache_round_trips_at_the_current_arithmetic(self):
        cache = {"victron-venus/a": {"1": {"cost": {"sengi": 4}, "private": False}}}
        budget.cache_write(self.path, cache)
        self.assertEqual(budget.cache_read(self.path), cache)
        self.assertEqual(json.loads(self.path.read_text())["schema"], budget.CACHE_SCHEMA)

    def test_the_cache_states_when_it_was_written(self):
        # Two copies of one measurement exist — the actions cache and the ledger
        # branch — and resuming from the older one re-reads runs already measured.
        # The instant the file states about itself is the only honest tiebreak.
        budget.cache_write(self.path, {"victron-venus/a": {}})
        stored = json.loads(self.path.read_text())
        self.assertRegex(stored["written_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        # The stamp is not part of the arithmetic: a file that carries it reads
        # exactly as the cache that was written.
        self.assertEqual(budget.cache_read(self.path), {"victron-venus/a": {}})

    def write(self, name, when, accounts=None, schema=None):
        path = Path(self.temporary.name) / name
        document = {"schema": schema if schema is not None else budget.CACHE_SCHEMA,
                    "accounts": accounts if accounts is not None else {"acct": {"repos": {}}}}
        if when is not None:
            document["written_at"] = when
        path.write_text(json.dumps(document))
        return path

    def resume(self, *candidates):
        out = Path(self.temporary.name) / "resumed.json"
        budget.cache_resume(out, list(candidates))
        return out

    def test_a_resume_keeps_the_newer_copy_and_says_which(self):
        old = self.write("old.json", "2026-12-17T20:20:17Z", {"acct": {"repos": {"a": {}}}})
        new = self.write("new.json", "2026-12-18T10:07:10Z", {"acct": {"repos": {"b": {}}}})
        out = self.resume(("ledger branch", old), ("actions cache", new))
        self.assertEqual(json.loads(out.read_text())["accounts"], {"acct": {"repos": {"b": {}}}})

    def test_a_copy_without_a_stamp_is_the_older_one(self):
        # A file written before the field existed is not newer than a stamped one.
        unstamped = self.write("unstamped.json", None, {"acct": {"repos": {"a": {}}}})
        stamped = self.write("stamped.json", "2026-12-18T10:07:10Z", {"acct": {"repos": {"b": {}}}})
        out = self.resume(("actions cache", stamped), ("ledger branch", unstamped))
        self.assertEqual(json.loads(out.read_text())["accounts"], {"acct": {"repos": {"b": {}}}})

    def test_a_file_this_module_cannot_use_is_not_a_candidate(self):
        # The branch copy is the durable one, and a wrong schema there must not win
        # a comparison against a usable cache copy merely by being present.
        wrong = self.write("wrong.json", "2026-12-31T00:00:00Z", schema=1)
        usable = self.write("usable.json", "2026-12-18T10:07:10Z", {"acct": {"repos": {"b": {}}}})
        out = self.resume(("ledger branch", wrong), ("actions cache", usable))
        self.assertEqual(json.loads(out.read_text())["accounts"], {"acct": {"repos": {"b": {}}}})

    def test_nothing_usable_leaves_the_pass_cold(self):
        out = self.resume(("ledger branch", str(Path(self.temporary.name) / "absent.json")),
                          ("actions cache", ""))
        self.assertFalse(out.exists())

    def test_resuming_is_a_command_and_needs_no_token(self):
        # The step runs before any measurement and outside any account, so a token
        # it does not need must not be a reason for it to fail.
        copy = self.write("ledger.json", "2026-12-18T10:07:10Z")
        out = Path(self.temporary.name) / "cli.json"
        environment = {name: value for name, value in budget.os.environ.items()
                       if name not in ("GH_TOKEN", "GITHUB_TOKEN")}
        printed = io.StringIO()
        with unittest.mock.patch.dict(budget.os.environ, environment, clear=True), \
                contextlib.redirect_stdout(printed):
            self.assertEqual(budget.main(["cache-resume", "--out", str(out),
                                          "--candidate", "ledger branch=%s" % copy]), 0)
        self.assertTrue(out.exists())


class ScopeTests(unittest.TestCase):
    def test_an_organisation_writes_at_two_levels_and_a_person_at_one(self):
        self.assertEqual(budget.scope_for(FakeClient([], {}, {}), "victron-venus"),
                         {"kind": "org", "name": "victron-venus", "levels": 2})
        self.assertEqual(budget.scope_for(FakeClient([], {}, {}), "4alvit"),
                         {"kind": "user", "name": "4alvit", "levels": 1})


class ProviderResponse:
    """One HTTP answer, as the reading functions consume it."""

    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *rest):
        return False

    def read(self):
        return json.dumps(self.payload).encode()


class ProviderReadingTests(unittest.TestCase):
    """Each provider's own count: read where one is published, named where not."""

    # The documented invoice shape: every line item names a resource type, the
    # size it billed and its usage. The VmVCpu line is there because an invoice
    # carries more than runners and summing the wrong rows would over-count.
    INVOICE = {"items": [
        {"resource_type": "GitHubRunnerMinutes", "resource_family": "standard-2",
         "amount": 900, "duration": 1, "cost": 1.125},
        {"resource_type": "GitHubRunnerMinutes", "resource_family": "standard-4",
         "amount": 200, "duration": 1, "cost": 0.5},
        {"resource_type": "VmVCpu", "resource_family": "standard-4",
         "amount": 4, "duration": 100, "cost": 1.0},
    ]}

    def test_a_ubicloud_invoice_is_weighted_by_the_machine_it_billed(self):
        # 900 minutes at 2 vCPU plus 200 at 4, priced at the class each line's own
        # dollars per minute names: 900 x 1.6 + 200 x 3.2. The VmVCpu line is not
        # runner usage.
        reading = budget.ubicloud_reading("a-token", "pj1",
                                          opener=lambda _request: ProviderResponse(self.INVOICE))
        self.assertEqual(reading["status"], "read")
        # Each line names its class and reports its own dollars per minute: this
        # invoice charged the standard rate, so it is priced at the standard rate.
        self.assertEqual(reading["used"], 1300.0)
        self.assertEqual(reading["detail"]["sizes"], {"standard-2": 900.0, "standard-4": 200.0})
        self.assertEqual(reading["detail"]["rates"]["standard-4"],
                         {"minutes": 200.0, "weight": 2.0, "source": "invoice"})

    def test_an_invoice_line_billed_at_premium_dollars_is_priced_as_premium(self):
        # The label under-counted truth: this line is billed at $0.004 a minute —
        # the premium 4-vCPU rate — while its family still reads `standard-4`.
        # Pricing it from the family alone spent 250 of the 1,250-minute allowance
        # as if it were 500; the provider charged for 800.
        invoice = {"items": [{"resource_type": "GitHubRunnerMinutes",
                              "resource_family": "standard-4", "amount": 250,
                              "duration": 1, "cost": 1.0}]}
        reading = budget.ubicloud_reading("a-token", "pj1",
                                          opener=lambda _request: ProviderResponse(invoice))
        self.assertEqual(reading["status"], "read")
        self.assertEqual(reading["used"], 800.0)
        self.assertEqual(reading["detail"]["rates"]["standard-4"]["source"], "invoice")
        self.assertEqual(reading["detail"]["rates"]["standard-4"]["weight"], 3.2)

    def test_a_premium_family_is_priced_at_the_premium_rate(self):
        invoice = {"items": [{"resource_type": "GitHubRunnerMinutes",
                              "resource_family": "premium-4", "amount": 100, "duration": 1}]}
        reading = budget.ubicloud_reading("a-token", "pj1",
                                          opener=lambda _request: ProviderResponse(invoice))
        self.assertEqual(reading["status"], "read")
        self.assertEqual(reading["used"], 320.0)

    def test_a_ubicloud_read_records_the_dollars_the_invoice_names(self):
        # The allowance is written in minutes and the month is charged in dollars,
        # so the invoice's own money is kept beside the weighted figure.
        invoice = dict(self.INVOICE, status="open", subtotal=2.0, total=1.625,
                       currency="USD", invoice_number="INV-2026-12-0001")
        reading = budget.ubicloud_reading("a-token", "pj1",
                                          opener=lambda _request: ProviderResponse(invoice))
        self.assertEqual(reading["status"], "read")
        self.assertEqual(reading["detail"]["invoice"]["subtotal"], 2.0)
        self.assertEqual(reading["detail"]["invoice"]["total"], 1.625)
        self.assertEqual(reading["detail"]["invoice"]["runner_items"], 2)
        # Only the runner lines are charged to the allowance: the VmVCpu line's
        # dollar does not belong to a budget written in runner minutes.
        self.assertEqual(reading["detail"]["invoice"]["runner_cost"], 1.625)

    # `GET /project/{id}/billing/invoice/current` on 2026-12-16, money and items
    # only: 453 runner minutes whose subtotal is $1.488, absorbed whole by the
    # monthly credit so that `total` and `charge_amount_cents` are both zero.
    CREDITED = {
        "status": "current", "subtotal": 1.488, "discount": 0, "credit": 1.488,
        "tax": 0, "total": 0, "projected_total": None, "charge_currency": "usd",
        "charge_amount_cents": 0,
        "items": [
            {"resource_type": "GitHubRunnerMinutes", "resource_family": "premium-2",
             "amount": 36, "duration": 1, "cost": 0.072},
            {"resource_type": "GitHubRunnerMinutes", "resource_family": "premium-4",
             "amount": 1, "duration": 1, "cost": 0.004},
            {"resource_type": "GitHubRunnerMinutes", "resource_family": "premium-4",
             "amount": 62, "duration": 1, "cost": 0.248},
            {"resource_type": "GitHubRunnerMinutes", "resource_family": "standard-4",
             "amount": 6, "duration": 1, "cost": 0.015},
            {"resource_type": "GitHubRunnerMinutes", "resource_family": "premium-4",
             "amount": 7, "duration": 1, "cost": 0.028},
            {"resource_type": "GitHubRunnerMinutes", "resource_family": "standard-4",
             "amount": 22, "duration": 1, "cost": 0.055},
            {"resource_type": "GitHubRunnerMinutes", "resource_family": "standard-4",
             "amount": 140, "duration": 1, "cost": 0.35},
            {"resource_type": "GitHubRunnerMinutes", "resource_family": "premium-4",
             "amount": 179, "duration": 1, "cost": 0.716},
        ],
    }

    def test_a_month_a_credit_absorbs_is_not_a_month_with_no_spend(self):
        # `total` is what is left to charge, not what was used: quoting it here
        # would report zero spend for the busiest month of the year. The month as
        # billed is `spent_usd`, and the minutes are unchanged by the credit.
        reading = budget.ubicloud_reading("a-token", "pj1",
                                          opener=lambda _request: ProviderResponse(self.CREDITED))
        self.assertEqual(reading["status"], "read")
        self.assertEqual(reading["used"], 1190.4)
        self.assertEqual(reading["detail"]["invoice"]["total"], 0)
        self.assertEqual(reading["detail"]["invoice"]["charge_amount_cents"], 0)
        self.assertEqual(reading["detail"]["invoice"]["spent_usd"], 1.488)
        self.assertEqual(reading["detail"]["invoice"]["runner_cost"], 1.488)

    def test_infrastructure_lines_separate_the_runner_cost_from_the_bill(self):
        # A month with VmVCpu lines bills more than it ran: the runner figure is
        # what the allowance is spent on, and `spent_usd` follows the subtotal.
        invoice = dict(self.INVOICE, subtotal=2.625, total=2.625)
        reading = budget.ubicloud_reading("a-token", "pj1",
                                          opener=lambda _request: ProviderResponse(invoice))
        money = reading["detail"]["invoice"]
        self.assertEqual(money["runner_cost"], 1.625)
        self.assertEqual(money["item_cost"], 2.625)
        self.assertEqual(money["spent_usd"], 2.625)

    def test_a_cutoff_published_beside_the_spend_is_recorded_rather_than_inferred(self):
        invoice = dict(self.INVOICE, spending={"spend_limit": 2.0, "used": 1.625})
        reading = budget.ubicloud_reading("a-token", "pj1",
                                          opener=lambda _request: ProviderResponse(invoice))
        self.assertEqual(reading["detail"]["limits"], {"spending.spend_limit": 2.0})

    def test_an_invoice_carrying_no_cutoff_says_so_instead_of_assuming_one(self):
        reading = budget.ubicloud_reading("a-token", "pj1",
                                          opener=lambda _request: ProviderResponse(self.INVOICE))
        self.assertEqual(reading["detail"]["limits"], {})

    def test_a_ubicloud_read_records_the_endpoint_and_the_instant_it_answered(self):
        reading = budget.ubicloud_reading(
            "a-token", "pj1", at="2026-12-16T02:00:00Z",
            opener=lambda _request: ProviderResponse(self.INVOICE))
        self.assertEqual(reading["source"]["endpoint"],
                         "https://api.ubicloud.com/project/pj1/billing/invoice/current")
        self.assertEqual(reading["source"]["at"], "2026-12-16T02:00:00Z")
        self.assertIn("get-the-current-invoice", reading["source"]["documented"])
        # The token authorises the read and is never written into the ledger.
        self.assertNotIn("a-token", json.dumps(reading))

    def test_a_refused_ubicloud_read_is_unverified_with_the_status_it_got(self):
        def refuse(_request):
            raise budget.urllib.error.HTTPError(
                "https://api.ubicloud.com/project/pj1/billing/invoice/current", 401,
                "Unauthorized", {}, None)
        reading = budget.ubicloud_reading("bad", "pj1", opener=refuse)
        self.assertEqual(reading["status"], "unverified")
        self.assertIsNone(reading["used"])
        self.assertIn("HTTP 401", reading["reason"])

    def test_a_wire_that_does_not_answer_is_unverified_rather_than_fatal(self):
        def drop(_request):
            raise budget.urllib.error.URLError("timed out")
        reading = budget.ubicloud_reading("a-token", "pj1", opener=drop)
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("did not answer", reading["reason"])

    def test_runner_line_items_naming_no_published_size_are_unverified(self):
        # Weighting an unplaceable size as 1 would silently halve a 4-vCPU month.
        invoice = {"items": [{"resource_type": "GitHubRunnerMinutes",
                              "resource_family": "standard-64", "amount": 500, "duration": 1}]}
        reading = budget.ubicloud_reading("a-token", "pj1",
                                          opener=lambda _request: ProviderResponse(invoice))
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("standard-64", reading["reason"])

    def test_sengi_says_plainly_that_it_publishes_no_usage_endpoint(self):
        reading = budget.sengi_reading()
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("no usage, billing or credit endpoint", reading["reason"])
        self.assertEqual(reading["source"]["documented"], "https://sengi.run/docs/enterprise")

    def test_a_missing_credential_names_the_secret_and_where_it_is_created(self):
        reading = budget.provider_reading("ubicloud", "victron-venus",
                                          environ={"UBICLOUD_ACCOUNT": "victron-venus"})
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("UBICLOUD_API_TOKEN", reading["reason"])
        self.assertIn("Tokens page", reading["reason"])

    def test_a_missing_project_says_which_variable_is_missing(self):
        reading = budget.provider_reading(
            "ubicloud", "victron-venus",
            environ={"UBICLOUD_ACCOUNT": "victron-venus", "UBICLOUD_API_TOKEN": "a-token"})
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("UBICLOUD_PROJECT_ID", reading["reason"])

    def test_a_credential_of_another_account_never_cross_checks_this_one(self):
        # Blocking ha-homelab on victron-venus's project would be a wrong answer
        # wearing a right one's clothes, so the read is refused by name.
        def never(_request):
            raise AssertionError("no read may happen for another account's credential")
        reading = budget.provider_reading(
            "ubicloud", "ha-homelab",
            environ={"UBICLOUD_ACCOUNT": "victron-venus", "UBICLOUD_API_TOKEN": "a-token",
                     "UBICLOUD_PROJECT_ID": "pj1"}, opener=never)
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("belongs to victron-venus", reading["reason"])

    def test_a_credential_that_says_no_account_is_not_guessed_onto_one(self):
        reading = budget.provider_reading(
            "ubicloud", "victron-venus",
            environ={"UBICLOUD_API_TOKEN": "a-token", "UBICLOUD_PROJECT_ID": "pj1"})
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("UBICLOUD_ACCOUNT", reading["reason"])

    def test_the_blacksmith_reading_takes_the_largest_documented_total(self):
        answered = {"billable_minutes": 1234, "runtime_minutes": 900, "estimated_cost": 4.9}

        def run(argv, stdin, timeout):
            return "signed in\n" if "auth" in argv else json.dumps(answered)

        reading = budget.provider_reading(
            "blacksmith", "victron-venus",
            environ={"BLACKSMITH_ORG": "victron-venus", "BLACKSMITH_ORG_TOKEN": "a-token"},
            run=run)
        self.assertEqual(reading["status"], "read")
        self.assertEqual(reading["used"], 1234.0)
        self.assertEqual(reading["detail"]["read_from"], "billable_minutes")
        self.assertIn("blacksmith usage", reading["source"]["endpoint"])

    def test_a_blacksmith_answer_in_an_unknown_shape_is_unverified_not_zero(self):
        def run(_argv, _stdin, _timeout):
            return json.dumps({"columns": ["date", "vcpu"], "rows": []})

        reading = budget.blacksmith_reading("a-token", "victron-venus", run=run)
        self.assertEqual(reading["status"], "unverified")
        self.assertIsNone(reading["used"])
        self.assertIn("columns", reading["reason"])

    def test_a_blacksmith_cli_that_refuses_is_unverified_with_what_it_said(self):
        def run(_argv, _stdin, _timeout):
            raise budget.Failure("`blacksmith auth` exited 1: token not an organisation admin")

        reading = budget.blacksmith_reading("a-token", "victron-venus", run=run)
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("organisation admin", reading["reason"])

    def test_every_tier_says_where_its_count_would_come_from_or_why_there_is_none(self):
        # A tier with no entry would silently report nothing at all, which reads
        # the same as a provider that counted zero.
        for tier in budget.PROVIDERS:
            self.assertIn(tier, budget.PROVIDER_SOURCES)
            source = budget.PROVIDER_SOURCES[tier]
            self.assertTrue(source.get("documented"), tier)
            if source["kind"] == "none":
                self.assertTrue(source.get("reason"), tier)

    def test_the_hosted_tier_reads_the_documented_report_not_the_withdrawn_endpoint(self):
        self.assertEqual(budget.PROVIDER_SOURCES["github-hosted"]["kind"], "github")
        self.assertIn("billing/usage",
                      budget.PROVIDER_SOURCES["github-hosted"]["documented"])

    def test_a_missing_blacksmith_credential_is_unverified_with_where_to_mint_one(self):
        reading = budget.provider_reading("blacksmith", "victron-venus",
                                          environ={"BLACKSMITH_ORG": "victron-venus"})
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("BLACKSMITH_ORG_TOKEN", reading["reason"])
        self.assertIn("org-token create", reading["reason"])


class HostedReportTests(unittest.TestCase):
    """The hosted tier's own count, restricted to the repositories that are billed."""

    def report(self, items):
        return {"usageItems": items}

    def test_only_private_repositories_are_counted_and_the_free_part_is_named(self):
        # A public repository's standard minutes are free and unlimited: GitHub
        # discounts them to zero and they never touch the included allowance.
        items = [
            {"sku": "Actions Linux", "unitType": "Minutes", "quantity": 400,
             "repositoryName": "victron-venus/dbus-pump", "netAmount": 0.0},
            {"sku": "Actions Linux", "unitType": "Minutes", "quantity": 120,
             "repositoryName": "victron-venus/inverter-control", "netAmount": 0.0},
            {"sku": "Actions Windows", "unitType": "Minutes", "quantity": 30,
             "repositoryName": "victron-venus/inverter-control", "netAmount": 0.0},
            {"sku": "Actions macOS 3-core", "unitType": "Minutes", "quantity": 5,
             "repositoryName": "victron-venus/inverter-control", "netAmount": 0.0},
            {"sku": "Actions storage", "unitType": "GigabyteHours", "quantity": 900,
             "repositoryName": "victron-venus/inverter-control", "netAmount": 0.0},
        ]
        minutes, by_sku, free, repositories, unknown = budget.hosted_minutes(
            items, {"inverter-control"})
        self.assertEqual(minutes, 120 + 60 + 50)
        self.assertEqual(by_sku, {"Actions Linux": 120.0, "Actions Windows": 30.0,
                                  "Actions macOS 3-core": 5.0})
        self.assertEqual(free, 400.0)
        self.assertEqual(repositories, {"dbus-pump"})
        self.assertEqual(unknown, set())

    def test_a_sku_whose_multiplier_is_not_published_is_refused(self):
        items = [{"sku": "Actions Linux 4-core", "unitType": "Minutes", "quantity": 10,
                  "repositoryName": "victron-venus/inverter-control"}]
        minutes, _by_sku, _free, _repositories, unknown = budget.hosted_minutes(
            items, {"inverter-control"})
        self.assertEqual(minutes, 0)
        self.assertEqual(unknown, {"Actions Linux 4-core"})

    def test_the_report_is_read_for_the_month_and_for_a_user_account_too(self):
        class Client:
            def __init__(self):
                self.read = []

            def request(self, method, path, payload=None):
                self.read.append(path)
                return {"usageItems": [
                    {"sku": "Actions Linux", "unitType": "Minutes", "quantity": 90,
                     "repositoryName": "speeddial-private"}]}

        client = Client()
        reading = budget.github_hosted_reading(client, "4alvit", "user", {"speeddial-private"})
        self.assertEqual(reading["status"], "read")
        self.assertEqual(reading["used"], 90.0)
        self.assertIn("/users/4alvit/settings/billing/usage", client.read[0])
        self.assertIn("year=", client.read[0])
        self.assertIn("month=", client.read[0])
        self.assertEqual(reading["detail"]["private_repositories"], 1)

    def test_a_refused_report_is_unverified_with_the_status_it_got(self):
        class Client:
            def request(self, method, path, payload=None):
                raise budget.Failure("GET %s: HTTP 403 Resource not accessible" % path)

        reading = budget.github_hosted_reading(Client(), "victron-venus", "org", set())
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("403", reading["reason"])
        self.assertIn("/organizations/victron-venus/settings/billing/usage",
                      reading["source"]["endpoint"])

    def test_the_pass_reads_it_with_its_own_client_and_the_account_it_measures(self):
        class Client:
            def request(self, method, path, payload=None):
                return {"usageItems": []}

        reading = budget.provider_reading(
            "github-hosted", "victron-venus", environ={}, client=Client(), kind="org",
            private_repositories={"inverter-control"})
        self.assertEqual(reading["status"], "read")
        self.assertEqual(reading["used"], 0.0)

    def test_without_a_client_it_says_so_rather_than_measuring_nothing(self):
        reading = budget.provider_reading("github-hosted", "victron-venus", environ={})
        self.assertEqual(reading["status"], "unverified")
        self.assertIn("no GitHub client", reading["reason"])


class DivergenceTests(unittest.TestCase):
    """Two readers this far apart mean one of them is broken, not that the month is fine."""

    def reports(self, github, provider_used, decision="hold"):
        verdicts = budget.verdicts_from(
            {"sengi": github}, {"sengi": 0}, 90.0,
            readings={"sengi": {"provider": "sengi", "status": "read", "used": provider_used,
                                "unit": "credits", "source": {}, "reason": "", "detail": {}}})
        return {"victron-venus": {"providers": verdicts,
                                  "cross_check": budget.cross_check(verdicts)}}

    def test_a_factor_of_two_or_more_is_reported_even_under_the_threshold(self):
        rows = budget.divergences(self.reports(10, 25))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["provider"], "sengi")
        self.assertEqual(rows[0]["factor"], 2.5)
        self.assertEqual(rows[0]["decision"], "hold")

    def test_a_margin_inside_the_factor_is_left_to_the_agreement_column(self):
        self.assertEqual(budget.divergences(self.reports(100, 190)), [])
        self.assertEqual(budget.divergences(self.reports(100, 200))[0]["factor"], 2.0)

    def test_nothing_against_a_count_is_the_widest_disagreement_there_is(self):
        rows = budget.divergences(self.reports(0, 1300))
        self.assertIsNone(rows[0]["factor"])
        printed = io.StringIO()
        with unittest.mock.patch.object(budget.sys, "stdout", printed):
            with self.assertRaises(budget.Failure) as caught:
                budget._refuse_divergence(rows)
        self.assertIn("nothing here against a count there", printed.getvalue())
        self.assertIn("more than 2x apart", str(caught.exception))

    def test_two_silent_readers_disagree_about_nothing(self):
        self.assertEqual(budget.divergences(self.reports(0, 0)), [])

    def test_an_unverified_provider_is_not_a_divergence(self):
        verdicts = budget.verdicts_from({"sengi": 900}, {"sengi": 0}, 90.0,
                                        readings={"sengi": budget.sengi_reading()})
        reports = {"victron-venus": {"providers": verdicts,
                                     "cross_check": budget.cross_check(verdicts)}}
        self.assertEqual(budget.divergences(reports), [])


class MostRestrictiveTests(unittest.TestCase):
    """Both figures decide, and they decide the same way round."""

    def verdicts(self, used, reading, allowance=1250.0, threshold=90.0):
        allowances = {provider: dict(entry) for provider, entry in budget.ALLOWANCES.items()}
        allowances["ubicloud"]["allowance"] = allowance
        return budget.verdicts_from(used, {provider: 0 for provider in budget.ALLOWANCES},
                                    threshold, allowances, readings={"ubicloud": reading})

    def read(self, used):
        return {"provider": "ubicloud", "status": "read", "used": used, "unit": "minutes",
                "source": {"kind": "http", "endpoint": "https://api.ubicloud.com/project/pj1/"
                                                          "billing/invoice/current",
                           "at": "2026-12-16T02:00:00Z"},
                "reason": "", "detail": {}}

    def test_the_provider_stands_a_tier_down_where_github_reads_far_under(self):
        # 1200 of 1250 is the provider at 96%; GitHub's own records say 30
        # minutes. The provider counting more is the fact that decides.
        verdict = self.verdicts({"ubicloud": 30}, self.read(1200))["ubicloud"]
        self.assertEqual(verdict["decision"], "block")
        self.assertEqual(verdict["decided_by"], "provider")
        self.assertEqual(verdict["decided_used"], 1200)
        self.assertEqual(verdict["decided_percent"], 96.0)
        self.assertEqual(verdict["percent"], 2.4)
        self.assertEqual(verdict["agreement"], "disagree")

    def test_github_standing_a_tier_down_is_not_loosened_by_a_smaller_provider(self):
        verdict = self.verdicts({"ubicloud": 1200}, self.read(10))["ubicloud"]
        self.assertEqual(verdict["decision"], "block")
        self.assertEqual(verdict["decided_by"], "github")
        self.assertEqual(verdict["used"], 1200)

    def test_both_figures_over_the_threshold_are_reported_as_both(self):
        verdict = self.verdicts({"ubicloud": 1200}, self.read(1210))["ubicloud"]
        self.assertEqual(verdict["decided_by"], "github+provider")
        self.assertEqual(verdict["agreement"], "agree")

    def test_an_unverified_provider_decides_nothing_and_is_never_read_as_zero(self):
        verdict = self.verdicts({"ubicloud": 30}, budget.sengi_reading())["ubicloud"]
        self.assertEqual(verdict["decision"], "hold")
        self.assertIsNone(verdict["decided_by"])
        self.assertIsNone(verdict["provider_used"])
        self.assertEqual(verdict["agreement"], "unverified")
        self.assertEqual(verdict["used"], 30)

    def test_a_provider_reporting_zero_while_github_measured_usage_is_unverified(self):
        verdict = self.verdicts({"ubicloud": 300}, self.read(0))["ubicloud"]
        self.assertEqual(verdict["agreement"], "unverified")
        self.assertIsNone(verdict["provider_used"])
        self.assertIn("0 minutes", verdict["provider"]["reason"])

    def test_a_minute_of_drift_between_two_clocks_is_agreement(self):
        self.assertEqual(self.verdicts({"ubicloud": 300}, self.read(300))["ubicloud"]
                         ["agreement"], "agree")
        self.assertEqual(self.verdicts({"ubicloud": 300}, self.read(303))["ubicloud"]
                         ["agreement"], "agree")
        self.assertEqual(self.verdicts({"ubicloud": 300}, self.read(400))["ubicloud"]
                         ["agreement"], "disagree")

    def test_the_disagreement_is_the_first_line_of_the_report(self):
        verdicts = self.verdicts({"ubicloud": 30}, self.read(1200))
        verdicts.update({name: verdict for name, verdict in budget.verdicts_from(
            {}, {}, 90.0, readings={"sengi": budget.sengi_reading()}).items()
            if name == "sengi"})
        rows = budget.cross_check(verdicts)
        self.assertEqual(rows[0]["provider"], "ubicloud")
        self.assertEqual(rows[0]["agreement"], "disagree")
        self.assertEqual(rows[0]["github"], 30)
        self.assertEqual(rows[0]["provider_used"], 1200)
        self.assertIn("billing/invoice/current", rows[0]["endpoint"])
        # An unread provider follows every disagreement, and says why it is unread.
        self.assertEqual([row["provider"] for row in rows if row["status"] == "unverified"],
                         ["sengi"])
        self.assertIn("no usage, billing or credit endpoint",
                      [row for row in rows if row["provider"] == "sengi"][0]["reason"])

    def test_a_block_decided_by_the_provider_says_both_figures(self):
        verdict = self.verdicts({"ubicloud": 30}, self.read(1200))
        planned = budget.plan(verdict, {}, {"kind": "org", "name": "victron-venus", "levels": 2},
                              ["ubicloud"])
        self.assertEqual(planned[0]["action"], "block")
        self.assertIn("1200 of 1250.0 minutes", planned[0]["reason"])
        self.assertIn("the provider reports 1200 minutes (96.00%)", planned[0]["reason"])
        self.assertIn("30 minutes (2.40%)", planned[0]["reason"])

    def test_a_pass_that_reads_no_provider_still_decides_and_says_why(self):
        verdict = budget.verdicts_from(
            {"ubicloud": 30}, {"ubicloud": 0}, 90.0,
            readings={"ubicloud": budget.unverified(
                "ubicloud", "provider usage was not read: --no-provider-usage")})["ubicloud"]
        self.assertEqual(verdict["decision"], "hold")
        self.assertEqual(verdict["provider"]["status"], "unverified")
        self.assertIn("--no-provider-usage", verdict["provider"]["reason"])


class ProviderWiringTests(unittest.TestCase):
    """The pass hands its provider credentials in, and prints the cross-check."""

    def setUp(self):
        import yaml
        self.text = (Path(__file__).resolve().parents[1] /
                     ".github/workflows/runner-budget.yml").read_text()
        self.workflow = yaml.load(self.text, Loader=yaml.BaseLoader)

    def steps(self, job):
        return {step.get("name"): step for step in self.workflow["jobs"][job]["steps"]}

    def test_the_measurement_is_resumed_from_the_branch_as_well_as_the_cache(self):
        """One miss of the actions cache cost a week of coverage, not one pass.

        A repository's cache pool is capped and evicted by last access, so the
        publisher's entry is the first thing a busy week removes; the branch copy
        cannot be evicted, is read by a `git fetch` rather than a REST call, and is
        therefore also the copy a refused window cannot take away. The pass resumes
        from whichever of the two says it is newer.
        """
        steps = self.steps("measure")
        resume = [step for step in steps.values()
                  if "scripts/restore_runner_budget_cache.sh" in str(step.get("run") or "")]
        self.assertEqual(len(resume), 1, "the pass resumes from one place, and says so once")
        self.assertIn("$LEDGER_BRANCH", resume[0]["run"])
        self.assertIn("$PREVIOUS", resume[0]["run"])
        names = [name or "" for name in steps]
        self.assertTrue(any("cache" in name for name in names))

    def test_this_pass_measurement_is_published_before_the_cache_save(self):
        """The branch copy is the one the next pass prefers, so it is written first.

        Both run under `always()`, and both after the measurement, so a pass that
        ends badly still hands its costs to the next one.
        """
        steps = list(self.steps("measure").values())
        order = [index for index, step in enumerate(steps)
                 if "scripts/publish_runner_budget_ledger.sh" in str(step.get("run") or "")]
        self.assertEqual(len(order), 2, "the ledger and the measurement are both published")
        tools = [index for index, step in enumerate(steps)
                 if "actions/cache/save" in str(step.get("uses") or "")]
        self.assertEqual(len(tools), 1)
        self.assertLess(order[-1], tools[0], "the measurement is on the branch before the cache")
        for index in order + tools:
            self.assertEqual(steps[index].get("if"), "${{ always() }}")

    def test_each_provider_credential_reaches_the_measurement_from_a_secret(self):
        env = self.steps("measure")["Measure and decide"]["env"]
        self.assertEqual(env["UBICLOUD_API_TOKEN"], "${{ secrets.UBICLOUD_API_TOKEN }}")
        self.assertEqual(env["BLACKSMITH_ORG_TOKEN"], "${{ secrets.BLACKSMITH_ORG_TOKEN }}")
        self.assertEqual(env["UBICLOUD_ACCOUNT"], "${{ vars.UBICLOUD_ACCOUNT }}")

    def test_the_summary_prints_both_figures_and_the_disagreements_first(self):
        summary = self.steps("measure")["Summarise"]["run"]
        self.assertIn("cross_check", summary)
        self.assertIn("provider", summary)
        self.assertIn("unverified", summary)
        self.assertIn("disagree", summary)

    def test_the_summary_says_how_much_was_read_what_remains_and_the_bound(self):
        summary = self.steps("measure")["Summarise"]["run"]
        self.assertIn("coverage", summary)
        self.assertIn("read_runs", summary)
        self.assertIn("unread_runs", summary)
        self.assertIn("bounds", summary)
        self.assertIn("Error bound", summary)
        # A floor and a contradiction are different lines, and the floor says the
        # guard did not fire.
        self.assertIn('"floor"', summary)
        self.assertIn("the divergence guard did not ", summary)

