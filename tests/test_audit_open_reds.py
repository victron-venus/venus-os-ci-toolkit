"""The red audit reads a red and says whose it is, and it can write nothing at all.

Three properties are load-bearing here. The first is that the four words are read from
the four objects that carry them - the branch's rules for the required contexts, the
run's jobs for a starved job, the base commit for an inherited failure, the head for an
absent producer - so a rollup can never stand in for a verdict. The second is that an
answer this pass did not get is `unread` or `rules-unreadable`, never green: on this
estate a private repository of a free account answers HTTP 403 to both the rules and the
branch-protection endpoints, and that is a gate nobody can state. The third is that the
client has no write path to test - the guardrail is that a non-GET call is not
expressible, which these tests assert against the recorded calls and against the source
itself.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import audit_open_reds as audit  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ORG = "victron-venus"
REPO = ORG + "/dbus-pump"
HEAD = "a" * 40
BASE = "b" * 40
CONTEXTS = ["CI gate", "CodeQL", "SonarCloud Code Analysis"]


def run(name: str, *, status: str = "completed", conclusion: str | None = "success",
        run_id: int = 501) -> dict:
    return {"name": name, "status": status, "conclusion": conclusion,
            "details_url": "https://github.com/" + REPO + "/actions/runs/" + str(run_id) +
                           "/job/1"}


def job(*, status: str = "queued", runner_name: str = "", steps: list | None = None) -> dict:
    return {"status": status, "runner_name": runner_name, "steps": steps or []}


def pull_request(number: int = 229, *, head: str = HEAD, base: str = BASE,
                 author: str = "4alvit") -> dict:
    return {"number": number, "head": {"sha": head}, "base": {"sha": base},
            "user": {"login": author}, "draft": False, "title": "bump"}


def green() -> list[dict]:
    return [run(name) for name in CONTEXTS]


class FakeApi(audit.Api):
    """A recorded estate: every answer these tests act on is a payload, not a network."""

    def __init__(self, *, rules: dict[str, object] | None = None,
                 pulls: dict[str, list[dict]] | None = None,
                 runs: dict[tuple[str, str], object] | None = None,
                 statuses: dict[tuple[str, str], list[dict]] | None = None,
                 jobs: dict[int, list[dict]] | None = None,
                 repositories: dict[str, str] | None = None,
                 login: str = "4alvit") -> None:
        super().__init__("test-token")
        self.repositories = repositories if repositories is not None else {REPO: "main"}
        self.rules = rules if rules is not None else {
            REPO: {"required_status_checks": CONTEXTS, "strict": True}}
        self.pulls = pulls if pulls is not None else {REPO: [pull_request()]}
        self.runs = runs if runs is not None else {(REPO, HEAD): green(),
                                                   (REPO, BASE): green()}
        self.statuses = statuses or {}
        self.jobs = jobs if jobs is not None else {}
        self.login = login
        self.calls: list[tuple[str, str]] = []

    def get(self, path: str):
        self.calls.append(("GET", path))
        if path == "/user":
            return 200, {"login": self.login}, {}
        if path.startswith("/orgs/") or path.startswith("/users/"):
            return 200, [{"full_name": name, "default_branch": branch}
                         for name, branch in self.repositories.items()], {}
        if path == "/user/repos?affiliation=owner":
            return 200, [], {}
        if path.startswith("/repos/") and "/rules/branches/" in path:
            name = path.split("/rules/branches/")[0][len("/repos/"):]
            answer = self.rules.get(name)
            if isinstance(answer, int):
                return answer, {"message": "Upgrade to GitHub Pro or make this repository"
                                           " public to enable this feature."}, {}
            if answer is None:
                return 200, [], {}
            return 200, [{"type": "required_status_checks",
                          "parameters": {"required_status_checks": [
                              {"context": context} for context in answer["required_status_checks"]],
                              "strict_required_status_checks_policy": answer["strict"]}}], {}
        if "/pulls?" in path:
            name = path[len("/repos/"):].split("/pulls?")[0]
            return 200, list(self.pulls.get(name, [])), {}
        if "/check-runs" in path:
            name = path[len("/repos/"):].split("/commits/")[0]
            sha = path.split("/commits/")[1].split("/")[0]
            answer = self.runs.get((name, sha), 200)
            if isinstance(answer, int):
                return answer, {"message": "Server Error"}, {}
            return 200, {"check_runs": answer}, {}
        if path.endswith("/status"):
            name = path[len("/repos/"):].split("/commits/")[0]
            sha = path.split("/commits/")[1].split("/")[0]
            return 200, {"statuses": self.statuses.get((name, sha), [])}, {}
        if "/actions/runs/" in path and "/jobs" in path:
            run_id = int(path.split("/actions/runs/")[1].split("/")[0])
            answer = self.jobs.get(run_id)
            if answer is None:
                return 404, {"message": "Not Found"}, {}
            return 200, {"jobs": answer}, {}
        return 404, {"message": "Not Found"}, {}

    def paged(self, path: str):
        status, body, _headers = self.get(path)
        return status, body if isinstance(body, list) else []

    def writes(self) -> list[tuple[str, str]]:
        return [call for call in self.calls if call[0] != "GET"]


def sweep(api: FakeApi, **overrides) -> dict:
    arguments = {"limit": 40, "only": None}
    arguments.update(overrides)
    return audit.sweep(api, (ORG,), arguments["limit"], arguments["only"])


def verdict_of(api: FakeApi) -> str:
    report = sweep(api)
    return report["repositories"][0]["pulls"][0]["verdict"]


class RequiredContextTests(unittest.TestCase):
    """The gate is the branch's own rules, and a rules read that fails is not a gate."""

    def test_the_required_contexts_and_strictness_are_read_from_the_rules(self):
        api = FakeApi()
        contexts, strict = audit.required_contexts(api, REPO, "main")
        self.assertEqual(contexts, CONTEXTS)
        self.assertTrue(strict)

    def test_a_gate_whose_rules_cannot_be_read_is_unreadable_never_no_gate(self):
        api = FakeApi(rules={REPO: 403})
        row = sweep(api)["repositories"][0]
        self.assertEqual(row["gate"], "unreadable")
        self.assertIn("Upgrade to GitHub Pro", row["reason"])
        self.assertNotIn(row["gate"], {"none", "green"})

    def test_a_branch_with_no_required_checks_is_no_gate_never_green(self):
        api = FakeApi(rules={REPO: None})
        self.assertEqual(verdict_of(api), "no-gate")
        self.assertEqual(sweep(api)["repositories"][0]["gate"], "none")

    def test_a_pull_request_is_never_judged_against_an_empty_gate(self):
        api = FakeApi(rules={REPO: None}, runs={(REPO, HEAD): []})
        self.assertNotEqual(verdict_of(api), "green")


class VerdictTests(unittest.TestCase):
    """Each of the four words is read from the object that carries it."""

    def test_a_context_that_fails_on_the_head_and_passes_at_the_base_is_this_trees(self):
        head = [run("CI gate"), run("CodeQL"), run("SonarCloud Code Analysis")]
        head[1] = run("CodeQL", conclusion="failure")
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()})
        pull = sweep(api)["repositories"][0]["pulls"][0]
        self.assertEqual(pull["verdict"], "own-red")
        self.assertEqual([f["context"] for f in pull["findings"] if f["blame"] == "tree"],
                         ["CodeQL"])

    def test_a_failure_identical_at_the_base_is_inherited_and_names_the_base(self):
        red = [run("CI gate"), run("CodeQL", conclusion="failure"),
               run("SonarCloud Code Analysis")]
        api = FakeApi(runs={(REPO, HEAD): red, (REPO, BASE): red})
        pull = sweep(api)["repositories"][0]["pulls"][0]
        self.assertEqual(pull["verdict"], "inherited")
        inherited = [f for f in pull["findings"] if f["state"] == "failed"]
        self.assertEqual(inherited[0]["blame"], "base")
        self.assertIn("default branch", inherited[0]["closes"])

    def test_a_queued_job_with_no_runner_and_no_steps_is_starved_not_red(self):
        head = [run("CI gate"), run("CodeQL", status="queued", conclusion=None, run_id=77),
                run("SonarCloud Code Analysis")]
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()},
                      jobs={77: [job(status="queued", runner_name="", steps=[])]})
        self.assertEqual(verdict_of(api), "starved")
        self.assertNotEqual(verdict_of(api), "own-red")

    def test_a_queued_job_that_has_a_runner_is_only_pending(self):
        head = [run("CI gate"), run("CodeQL", status="queued", conclusion=None, run_id=77),
                run("SonarCloud Code Analysis")]
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()},
                      jobs={77: [job(status="queued", runner_name="jit-broker-1",
                                     steps=[{"name": "Run"}])]})
        self.assertEqual(verdict_of(api), "pending")

    def test_a_job_read_that_fails_is_pending_and_never_claimed_starved(self):
        head = [run("CI gate"), run("CodeQL", status="queued", conclusion=None, run_id=77),
                run("SonarCloud Code Analysis")]
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()}, jobs={})
        self.assertEqual(verdict_of(api), "pending")

    def test_a_cancelled_context_is_not_a_verdict(self):
        head = [run("CI gate"), run("CodeQL", conclusion="cancelled"),
                run("SonarCloud Code Analysis")]
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()})
        self.assertEqual(verdict_of(api), "cancelled")
        self.assertNotEqual(verdict_of(api), "own-red")

    def test_a_required_context_with_no_producer_is_absent_and_never_green(self):
        head = [run("CI gate"), run("SonarCloud Code Analysis")]
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()})
        pull = sweep(api)["repositories"][0]["pulls"][0]
        self.assertEqual(pull["verdict"], "absent-context")
        absent = [f for f in pull["findings"] if f["state"] == "absent"]
        self.assertEqual(absent[0]["context"], "CodeQL")
        self.assertEqual(absent[0]["blame"], "gate")

    def test_an_absent_context_whose_producer_is_starved_is_gate_never_started(self):
        head = [run("CI gate"),
                run("check-0 / CI / Runner ladder (self-hosted)", status="queued",
                    conclusion=None, run_id=88)]
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()},
                      jobs={88: [job(status="queued", runner_name="", steps=[])]})
        pull = sweep(api)["repositories"][0]["pulls"][0]
        self.assertEqual(pull["verdict"], "gate-never-started")
        self.assertEqual(pull["blockedBy"],
                         ["check-0 / CI / Runner ladder (self-hosted)"])
        self.assertIn("waiting behind a stall", audit.summary(sweep(api)))

    def test_an_absent_context_whose_producer_is_only_running_is_absent_context(self):
        head = [run("CI gate"),
                run("check-0 / CI / Runner ladder (self-hosted)", status="queued",
                    conclusion=None, run_id=88)]
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()},
                      jobs={88: [job(status="queued", runner_name="jit-broker-77",
                                     steps=[{"name": "Run"}])]})
        pull = sweep(api)["repositories"][0]["pulls"][0]
        self.assertEqual(pull["verdict"], "absent-context")
        self.assertEqual(pull["blockedBy"], [])

    def test_a_commit_status_carries_a_required_context_a_check_run_does_not(self):
        head = [run("CI gate"), run("CodeQL")]
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()},
                      statuses={(REPO, HEAD): [{"context": "SonarCloud Code Analysis",
                                                "state": "success"}]})
        self.assertEqual(verdict_of(api), "green")

    def test_a_failed_commit_status_is_this_trees_when_the_base_passes(self):
        head = [run("CI gate"), run("CodeQL")]
        api = FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()},
                      statuses={(REPO, HEAD): [{"context": "SonarCloud Code Analysis",
                                                "state": "failure"}],
                                (REPO, BASE): [{"context": "SonarCloud Code Analysis",
                                                "state": "success"}]})
        self.assertEqual(verdict_of(api), "own-red")

    def test_everything_passing_is_green(self):
        self.assertEqual(verdict_of(FakeApi()), "green")


class UnreadTests(unittest.TestCase):
    """A read this pass did not get is never a verdict about the tree."""

    def test_a_check_run_read_that_answers_http_500_makes_the_pull_request_unread(self):
        api = FakeApi(runs={(REPO, HEAD): 500, (REPO, BASE): green()})
        pull = sweep(api)["repositories"][0]["pulls"][0]
        self.assertEqual(pull["verdict"], "unread")
        self.assertIn("500", pull["findings"][0]["closes"])

    def test_an_account_that_cannot_be_listed_is_reported_and_never_silently_skipped(self):
        api = FakeApi(repositories={})
        report = sweep(api)
        self.assertEqual(report["repositories"], [])
        self.assertEqual(len(report["unreadable"]), 1)
        self.assertIn("no repositories at all", report["unreadable"][0]["reason"])
        self.assertIn("could not list", audit.summary(report))

    def test_an_unread_pull_request_fails_the_run_by_itself(self):
        api = FakeApi(runs={(REPO, HEAD): 500, (REPO, BASE): green()})
        report = sweep(api)
        self.assertEqual(audit.tally(report).get("unread"), 1)


class GuardrailTests(unittest.TestCase):
    """The pass cannot write, and the held working tree is never read at all."""

    def test_no_call_this_pass_makes_is_anything_but_a_get(self):
        api = FakeApi()
        sweep(api)
        self.assertEqual(api.writes(), [])

    def test_the_module_holds_no_write_verb(self):
        source = (ROOT / "scripts/audit_open_reds.py").read_text(encoding="utf-8")
        for verb in ('"POST"', '"PUT"', '"PATCH"', '"DELETE"', "pr merge", "--admin",
                     "actions/variables"):
            self.assertNotIn(verb, source)

    def test_the_client_exposes_no_method_that_can_name_a_verb(self):
        self.assertFalse(hasattr(audit.Api, "call"))
        self.assertFalse(hasattr(audit.Api, "post"))

    def test_the_held_working_tree_is_never_read(self):
        name = "open-ott-play/example-held"
        api = FakeApi(repositories={name: "main", REPO: "main"})
        with patch.dict(audit.HELD, {name: "held for this test"}):
            report = audit.sweep(api, (ORG,), 40, None)
        self.assertEqual([row["repository"] for row in report["repositories"]], [REPO])
        self.assertEqual([call for call in api.calls if name in call[1]], [])

    def test_every_held_tree_is_named_with_a_reason(self):
        for name, reason in audit.HELD.items():
            self.assertRegex(name, r"^[^/]+/[^/]+$")
            self.assertTrue(reason)


class BudgetTests(unittest.TestCase):
    """A pass is bounded, and a pull request it did not read is counted, not dropped."""

    def test_the_read_limit_bounds_the_pass_and_counts_what_it_left(self):
        api = FakeApi(pulls={REPO: [pull_request(229), pull_request(230)]})
        report = sweep(api, limit=1)
        self.assertEqual(len(report["repositories"][0]["pulls"]), 1)
        self.assertEqual(report["notRead"], 1)
        self.assertIn("past the read limit", audit.summary(report))

    def test_a_partial_listing_is_refused_rather_than_called_a_sweep(self):
        api = FakeApi(pulls={REPO: [pull_request(number) for number in range(1, 101)]})
        row = sweep(api)["repositories"][0]
        self.assertEqual(row["gate"], "unreadable")
        self.assertIn("one page", row["reason"])

    def test_a_second_pass_reads_each_commit_once(self):
        api = FakeApi(pulls={REPO: [pull_request(1), pull_request(2)]})
        sweep(api)
        reads = [call for call in api.calls if "/commits/" + HEAD + "/check-runs" in call[1]]
        self.assertEqual(len(reads), 1)


class ReportPathTests(unittest.TestCase):
    """The one file this pass writes lands in the runner's temporary area, by name."""

    def test_a_plain_name_lands_in_the_temporary_area(self):
        import tempfile

        os.environ["RUNNER_TEMP"] = tempfile.mkdtemp()
        path = audit.report_path("red-report.json")
        self.assertEqual(path.parent.name, os.path.basename(os.environ["RUNNER_TEMP"]))
        self.assertEqual(path.name, "red-report.json")

    def test_a_name_that_traverses_is_refused(self):
        for name in ("../red.json", "sub/red.json", "/etc/red.json", "red.txt", "", ".json"):
            with self.subTest(name=name), self.assertRaises(audit.Refused):
                audit.report_path(name)


class MainTests(unittest.TestCase):
    """The pass states its own refusals instead of returning a green exit code."""

    def refusal(self, arguments):
        """Run the pass with its refusal contained, and return the annotation it wrote.

        A refusal is stated as a workflow command on stderr, and the runner parses
        those out of whatever the step wrote: a test that asserts a refusal must not
        hand the run a `::error::` annotation of its own fabrication.
        """
        printed = io.StringIO()
        with contextlib.redirect_stderr(printed), contextlib.redirect_stdout(printed):
            code = audit.main(arguments)
        return code, printed.getvalue()

    def test_no_token_is_a_named_refusal_not_a_pass(self):
        saved = {name: os.environ.pop(name, None) for name in audit.TOKEN_NAMES}
        try:
            code, printed = self.refusal(["--accounts", ORG])
        finally:
            for name, value in saved.items():
                if value is not None:
                    os.environ[name] = value
        self.assertEqual(code, 2)
        self.assertIn("::error title=No token::", printed)

    def test_no_account_is_a_named_refusal(self):
        code, printed = self.refusal(["--accounts", ","])
        self.assertEqual(code, 2)
        self.assertIn("::error title=No account::", printed)

    def test_a_malformed_only_value_is_a_named_refusal(self):
        code, printed = self.refusal(["--accounts", ORG, "--only", "not-a-repository"])
        self.assertEqual(code, 2)
        self.assertIn("::error title=Bad repository::", printed)

    def test_a_negative_limit_is_refused(self):
        printed = io.StringIO()
        with contextlib.redirect_stderr(printed), self.assertRaises(SystemExit):
            audit.main(["--accounts", ORG, "--limit", "-1"])
        self.assertIn("--limit cannot be negative", printed.getvalue())


class ReportTests(unittest.TestCase):
    """The report names each outstanding red with what would close it."""

    def test_the_summary_names_each_red_context_once(self):
        head = [run("CI gate"), run("CodeQL", conclusion="failure"),
                run("SonarCloud Code Analysis")]
        report = sweep(FakeApi(runs={(REPO, HEAD): head, (REPO, BASE): green()}))
        text = audit.summary(report)
        self.assertIn(REPO + "#229 [own-red]", text)
        self.assertIn("CodeQL (failed)", text)
        self.assertIn("the failure has to be fixed", text)

    def test_the_summary_says_a_no_gate_repository_is_not_a_pass(self):
        report = sweep(FakeApi(rules={REPO: None}))
        self.assertIn("not a pass", audit.summary(report))

    def test_the_tally_counts_every_word_it_read(self):
        report = sweep(FakeApi())
        self.assertEqual(audit.tally(report), {"green": 1})


class WorkflowTests(unittest.TestCase):
    """The scheduled pass exists, and carries no merge, ruleset or lever authority."""

    def workflow(self) -> dict:
        import yaml

        return yaml.safe_load((ROOT / ".github/workflows/red-audit.yml")
                              .read_text(encoding="utf-8"))

    def steps(self, workflow: dict) -> list[dict]:
        return [step for job in workflow["jobs"].values() for step in job.get("steps", [])]

    def test_the_workflow_runs_the_script_with_a_read_token(self):
        workflow = self.workflow()
        executed = [step.get("run", "") for step in self.steps(workflow)]
        self.assertTrue(any("scripts/audit_open_reds.py" in run for run in executed))
        self.assertTrue(any("secrets.BOT_PAT" in json.dumps(step.get("env") or {})
                            for step in self.steps(workflow)))

    def test_the_workflow_holds_read_only_permissions(self):
        workflow = self.workflow()
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        for job in workflow["jobs"].values():
            self.assertIn("permissions", job)
            self.assertEqual(job["permissions"], {"contents": "read"})

    def test_the_workflow_carries_no_merge_ruleset_or_lever_command(self):
        for step in self.steps(self.workflow()):
            text = (step.get("run", "") + " " + json.dumps(step.get("with") or {})
                    + " " + json.dumps(step.get("env") or {}))
            for forbidden in ("--admin", "pr merge", "/merge", "gh variable", "--method",
                              "gh api -X"):
                self.assertNotIn(forbidden, text)

    def test_the_workflow_is_driven_by_an_event_and_not_by_the_schedule(self):
        on = self.workflow()[True] if True in self.workflow() else self.workflow()["on"]
        self.assertIn("workflow_run", on)
        self.assertIn("Toolkit pin convergence", on["workflow_run"]["workflows"])
        self.assertIn("completed", on["workflow_run"]["types"])
        self.assertIn("push", on)
        self.assertIn("workflow_dispatch", on)

    def test_the_schedule_is_still_there_as_a_backstop(self):
        on = self.workflow()[True] if True in self.workflow() else self.workflow()["on"]
        self.assertIn("schedule", on)
        self.assertTrue(on["schedule"][0]["cron"].strip())

    def test_the_report_never_claims_a_merge_is_impossible(self):
        text = audit.summary(sweep(FakeApi()))
        self.assertIn("non-bypassing identity", text)

    def test_the_workflow_never_runs_on_a_pull_request(self):
        on = self.workflow()[True] if True in self.workflow() else self.workflow()["on"]
        self.assertNotIn("pull_request", on)
        self.assertNotIn("pull_request_target", on)


if __name__ == "__main__":
    unittest.main()
