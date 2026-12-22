"""The behind-head updater advances exactly the heads strict checks stranded.

Two properties are load-bearing here. The first is that a refusal is a decision the
program states, so every state that is not "a bot head, honestly behind, with a suite
that has settled green" is named and left alone - a conflict, a human's branch, an
unknown mergeability, a current head, a repository this token cannot write, a suite
still in flight. The second is that the one write this program makes is bounded and
raced against the head it read: an update carries `expected_head_sha`, and no path
here merges, approves or asks for an admin merge.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import update_behind_heads as updater  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
HEAD = "a" * 40
OTHER_HEAD = "b" * 40
ORG = "victron-venus"


def pull_request(number: int = 7, *, author: str = "californiantiramisu",
                 state: str = "BEHIND", mergeable: str = "MERGEABLE",
                 labels: tuple[str, ...] = ("automerge",), draft: bool = False,
                 base: str = "main", head: str = HEAD) -> dict:
    return {
        "number": number,
        "draft": draft,
        "user": {"login": author},
        "labels": [{"name": name} for name in labels],
        "base": {"ref": base},
        "head": {"sha": head},
        "mergeable": mergeable,
        "mergeStateStatus": state,
    }


class FakeApi(updater.Api):
    """A recorded estate: every answer these tests act on is a payload, not a network."""

    def __init__(self, *, repositories: dict[str, dict] | None = None,
                 pulls: dict[str, list[dict]] | None = None,
                 fresh: dict[tuple[str, int], dict] | None = None,
                 checks: dict[str, list[dict]] | None = None,
                 statuses: dict[str, list[dict]] | None = None,
                 update_status: int = 202,
                 update_body: dict | None = None,
                 repositories_status: int = 200) -> None:
        super().__init__("test-token")
        self.repositories = repositories if repositories is not None else {
            f"{ORG}/inverter-monitoring": {"full_name": f"{ORG}/inverter-monitoring",
                                           "default_branch": "main",
                                           "permissions": {"push": True}},
        }
        self.pulls = pulls if pulls is not None else {f"{ORG}/inverter-monitoring": [pull_request()]}
        self.fresh = fresh or {}
        self.checks = checks or {}
        self.statuses = statuses or {}
        self.update_status = update_status
        self.update_body = update_body or {"message": "Updating pull request branch."}
        self.repositories_status = repositories_status
        self.calls: list[tuple[str, str, dict | None]] = []

    def call(self, method: str, path: str, payload=None):
        self.calls.append((method, path, payload))
        if path.startswith("/orgs/"):
            if self.repositories_status != 200:
                return self.repositories_status, {"message": "Not Found"}, {}
            return 200, [{"full_name": name, "default_branch": row["default_branch"],
                          "permissions": row.get("permissions", {"push": True})}
                         for name, row in self.repositories.items()], {}
        for name, row in self.repositories.items():
            if path.startswith("/repos/" + name + "/pulls?"):
                return 200, list(self.pulls.get(name, [])), {}
            if path.startswith("/repos/" + name + "/commits/"):
                head = path.split("/commits/")[1].split("/")[0]
                if "/check-runs" in path:
                    return 200, {"check_runs": self.checks.get(head, [settled_run()])}, {}
                if path.endswith("/status"):
                    return 200, {"statuses": self.statuses.get(head, [])}, {}
            if path.endswith("/update-branch"):
                return self.update_status, self.update_body, {}
            if path.startswith("/repos/" + name + "/pulls/"):
                number = int(path.rsplit("/", 1)[1])
                answer = self.fresh.get((name, number))
                if answer is None:
                    answer = next(pr for pr in self.pulls.get(name, [])
                                  if pr["number"] == number)
                return 200, answer, {}
        return 404, {"message": "Not Found"}, {}

    def writes(self) -> list[tuple[str, str]]:
        return [(method, path) for method, path, _payload in self.calls if method != "GET"]

    def reads(self, fragment: str) -> list[str]:
        return [path for method, path, _payload in self.calls
                if method == "GET" and fragment in path]


def settled_run() -> dict:
    return {"status": "completed", "conclusion": "success"}


def sweep(api: FakeApi, **overrides) -> dict:
    arguments = {"limit": 10, "dry_run": False, "pause": 0.0}
    arguments.update(overrides)
    return updater.sweep(api, (ORG,), arguments["limit"], arguments["dry_run"],
                         arguments["pause"])


class RefusalTests(unittest.TestCase):
    """Every state that is not an honest bot head behind is refused, and never written."""

    def refuse(self, **kwargs) -> str:
        api = kwargs.pop("api", None) or FakeApi(**kwargs)
        report = sweep(api)
        self.assertEqual(api.writes(), [], "a refusal must not write")
        self.assertEqual(report["updated"], [])
        return report["refused"][0]["reason"] if report["refused"] else ""

    def test_a_conflicting_head_is_refused(self):
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request(mergeable="CONFLICTING")]},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("CONFLICTING", reason)

    def test_a_dirty_head_is_refused(self):
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request(mergeable="DIRTY")]},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("DIRTY", reason)

    def test_a_human_head_is_refused(self):
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request(author="4alvit")]},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("not a bot", reason)
        self.assertIn("4alvit", reason)

    def test_an_unknown_mergeable_state_is_refused(self):
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request(mergeable="UNKNOWN")]},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("UNKNOWN", reason)

    def test_a_head_that_is_already_current_is_refused(self):
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request(state="CLEAN")]},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("CLEAN", reason)

    def test_a_conflicting_head_reported_as_a_boolean_is_refused(self):
        listed = pull_request() | {"mergeable": False, "mergeable_state": "dirty"}
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request()]},
                             fresh={(f"{ORG}/repo", 7): listed},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("CONFLICTING", reason)

    def test_a_mergeability_of_unknown_from_the_deciding_read_is_refused(self):
        listed = pull_request() | {"mergeable": None, "mergeable_state": "unknown"}
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request()]},
                             fresh={(f"{ORG}/repo", 7): listed},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("UNKNOWN", reason)

    def test_a_listing_that_reports_unknown_never_decides_on_its_own(self):
        """A listing answers `unknown` for every head; only the pull request read decides."""
        listed = pull_request() | {"mergeable": None, "mergeable_state": "unknown"}
        api = FakeApi(pulls={f"{ORG}/repo": [listed]},
                      fresh={(f"{ORG}/repo", 7): pull_request()},
                      repositories={f"{ORG}/repo": {"default_branch": "main",
                                                    "permissions": {"push": True}}})
        report = updater.sweep(api, (ORG,), 10, False, 0.0)
        self.assertEqual(len(report["updated"]), 1)
        reads = [path for method, path, _payload in api.calls if method == "GET"]
        self.assertIn(f"/repos/{ORG}/repo/pulls/7", reads)

    def test_a_blocked_head_is_refused_even_while_behind_states_are_accepted(self):
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request(state="BLOCKED")]},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("BLOCKED", reason)

    def test_a_draft_is_refused(self):
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request(draft=True)]},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("draft", reason)

    def test_a_pull_request_without_the_opt_in_label_is_refused(self):
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request(labels=("dependencies",))]},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("automerge", reason)

    def test_a_head_targeting_another_branch_is_refused(self):
        reason = self.refuse(pulls={f"{ORG}/repo": [pull_request(base="release/1.x")]},
                             repositories={f"{ORG}/repo": {"default_branch": "main",
                                                           "permissions": {"push": True}}})
        self.assertIn("release/1.x", reason)

    def test_a_repository_this_token_cannot_write_is_refused(self):
        api = FakeApi(repositories={f"{ORG}/repo": {"default_branch": "main",
                                                     "permissions": {"push": False}}},
                      pulls={f"{ORG}/repo": [pull_request()]})
        report = sweep(api)
        self.assertEqual(api.writes(), [])
        self.assertIn("cannot push", report["refused"][0]["reason"])
        self.assertEqual(api.reads("/pulls"), [])

    def test_a_suite_still_running_is_left_for_a_later_pass(self):
        reason = self.refuse(checks={HEAD: [{"status": "in_progress", "conclusion": None}]})
        self.assertIn("still running", reason)

    def test_a_suite_that_settled_red_is_refused(self):
        reason = self.refuse(checks={HEAD: [{"status": "completed",
                                             "conclusion": "failure"}]})
        self.assertIn("settled red", reason)

    def test_a_commit_status_still_pending_keeps_the_head_out_of_this_pass(self):
        reason = self.refuse(statuses={HEAD: [{"state": "pending"}]})
        self.assertIn("still running", reason)

    def test_checks_that_cannot_be_read_are_a_refusal_not_a_write(self):
        api = FakeApi(checks={})
        api.call = _answer(api.call, "/check-runs", (403, {"message": "Forbidden"}, {}))
        report = sweep(api)
        self.assertEqual(api.writes(), [])
        self.assertIn("could not be read", report["refused"][0]["reason"])

    def test_the_held_repository_is_never_read_for_writing(self):
        name = "open-ott-play/example-held"
        api = FakeApi(
            repositories={name: {"default_branch": "main",
                                 "permissions": {"push": True}}},
            pulls={name: [pull_request()]})
        with patch.dict(updater.HELD, {name: "held for this test"}):
            report = updater.sweep(api, ("open-ott-play",), 10, False, 0.0)
        self.assertEqual(api.writes(), [])
        self.assertIn("held", report["refused"][0]["reason"])

    def test_a_head_that_moved_between_reads_is_not_updated(self):
        api = FakeApi(fresh={(f"{ORG}/inverter-monitoring", 7): pull_request(head=OTHER_HEAD)})
        report = sweep(api)
        self.assertEqual(api.writes(), [])
        self.assertIn("head moved", report["refused"][0]["reason"])

    def test_a_fresh_read_that_withdrew_the_head_stops_the_write(self):
        api = FakeApi(fresh={(f"{ORG}/inverter-monitoring", 7): pull_request(state="CLEAN")})
        report = sweep(api)
        self.assertEqual(api.writes(), [])
        self.assertIn("withdrew it", report["refused"][0]["reason"])

    def test_an_organisation_that_answers_no_repositories_is_refused(self):
        report = sweep(FakeApi(repositories={}))
        self.assertEqual(report["errors"][0]["repository"], ORG)
        self.assertIn("not an estate", report["errors"][0]["reason"])

    def test_a_listing_that_failed_is_an_error_and_not_an_empty_sweep(self):
        api = FakeApi(repositories_status=404)
        report = sweep(api)
        self.assertEqual(report["updated"], [])
        self.assertTrue(report["errors"])


def _answer(call, fragment: str, reply):
    def wrapper(method: str, path: str, payload=None):
        if fragment in path:
            return reply
        return call(method, path, payload)
    return wrapper


class UpdateTests(unittest.TestCase):
    """The one write is an update carrying the head it verified, and nothing else."""

    def test_a_verified_behind_head_is_updated_with_its_expected_head_sha(self):
        api = FakeApi()
        report = sweep(api)
        self.assertEqual(report["updated"], [{"repository": f"{ORG}/inverter-monitoring",
                                              "number": 7, "outcome": "updated", "head": HEAD}])
        self.assertEqual(api.writes(),
                         [("PUT", f"/repos/{ORG}/inverter-monitoring/pulls/7/update-branch")])
        payload = [entry[2] for entry in api.calls if entry[0] == "PUT"][0]
        self.assertEqual(payload, {"expected_head_sha": HEAD})

    def test_one_pass_advances_at_most_the_limit(self):
        pulls = [pull_request(1), pull_request(2, head=OTHER_HEAD)]
        api = FakeApi(pulls={f"{ORG}/inverter-monitoring": pulls})
        report = sweep(api, limit=1)
        self.assertEqual(len(report["updated"]), 1)
        self.assertEqual(len(api.writes()), 1)
        self.assertEqual(report["repositories"][0]["notSwept"], 1)

    def test_a_limit_of_zero_writes_nothing(self):
        api = FakeApi()
        report = sweep(api, limit=0)
        self.assertEqual(api.writes(), [])
        self.assertEqual(report["repositories"][0]["notSwept"], 1)

    def test_a_second_pass_over_the_state_it_advanced_changes_nothing(self):
        api = FakeApi()
        first = sweep(api)
        after = pull_request(state="BLOCKED")
        api.pulls[f"{ORG}/inverter-monitoring"] = [after]
        api.fresh[(f"{ORG}/inverter-monitoring", 7)] = after
        second = sweep(api)
        self.assertEqual(len(first["updated"]), 1)
        self.assertEqual(second["updated"], [])
        self.assertEqual(len(api.writes()), 1)

    def test_a_dry_run_reads_every_head_and_writes_nothing(self):
        api = FakeApi()
        report = sweep(api, dry_run=True)
        self.assertEqual(api.writes(), [])
        self.assertEqual(report["updated"][0]["outcome"], "would-update")

    def test_an_update_the_api_refuses_is_reported_and_not_retried(self):
        api = FakeApi(update_status=422, update_body={"message": "merge conflict between"
                                                                " base and head"})
        report = sweep(api)
        self.assertEqual(len(api.writes()), 1)
        self.assertIn("HTTP 422", report["refused"][0]["reason"])
        self.assertIn("merge conflict", report["refused"][0]["reason"])

    def test_the_program_has_no_merge_approval_or_admin_path(self):
        source = (ROOT / "scripts/update_behind_heads.py").read_text(encoding="utf-8")
        for forbidden in ("--admin", "/merge", "/reviews", "force-with-lease"):
            self.assertNotIn(forbidden, source)

    def test_the_report_names_every_head_it_advanced(self):
        api = FakeApi()
        text = updater.summary(sweep(api))
        self.assertIn("inverter-monitoring#7", text)


class ReportPathTests(unittest.TestCase):
    """A dispatch can name a report, and can never name where it goes."""

    def test_a_plain_name_is_written_into_the_temporary_area(self):
        import os
        import tempfile as temporary

        os.environ["RUNNER_TEMP"] = temporary.mkdtemp()
        path = updater.report_path("behind-report.json")
        self.assertEqual(path.parent.name, os.path.basename(os.environ["RUNNER_TEMP"]))
        self.assertEqual(path.name, "behind-report.json")

    def test_a_name_that_traverses_is_refused(self):
        for name in ("../behind.json", "sub/behind.json", "/etc/behind.json",
                     "behind.txt", "", ".json"):
            with self.subTest(name=name), self.assertRaises(updater.Refused):
                updater.report_path(name)


class WorkflowTests(unittest.TestCase):
    """The scheduled pass exists, and carries no merge authority of its own."""

    def workflow(self) -> dict:
        import yaml

        return yaml.safe_load((ROOT / ".github/workflows/behind-head-updater.yml")
                              .read_text(encoding="utf-8"))

    def steps(self, workflow: dict) -> list[dict]:
        return [step for job in workflow["jobs"].values() for step in job.get("steps", [])]

    def test_the_workflow_runs_the_script_with_the_bot_token(self):
        workflow = self.workflow()
        executed = [step.get("run", "") for step in self.steps(workflow)]
        self.assertTrue(any("scripts/update_behind_heads.py" in run for run in executed))
        self.assertTrue(any("secrets.BOT_PAT" in json.dumps(step.get("env") or {})
                            for step in self.steps(workflow)))

    def test_the_workflow_carries_no_merge_or_admin_command(self):
        for step in self.steps(self.workflow()):
            text = step.get("run", "") + " " + json.dumps(step.get("with") or {})
            for forbidden in ("--admin", "pr merge", "/merge"):
                self.assertNotIn(forbidden, text)

    def test_the_workflow_is_driven_by_events_and_not_by_the_schedule(self):
        """A pass that never fires advances no head, so the trigger is the subject.

        `*/10 * * * *` produced zero scheduled events in this workflow's entire history:
        the only run it ever had was a dispatch. The mechanism is now the two events
        this repository can actually observe - a wave completing, and its own main
        moving - and the schedule is a backstop that is asserted to exist and asserted
        not to be the mechanism.
        """
        on = self.workflow()[True] if True in self.workflow() else self.workflow()["on"]
        self.assertIn("workflow_run", on)
        self.assertIn("Toolkit pin convergence", on["workflow_run"]["workflows"])
        self.assertIn("completed", on["workflow_run"]["types"])
        self.assertEqual(on["push"], {"branches": ["main"]})
        self.assertIn("workflow_dispatch", on)

    def test_the_schedule_survives_only_as_a_backstop(self):
        on = self.workflow()[True] if True in self.workflow() else self.workflow()["on"]
        self.assertIn("schedule", on)
        self.assertTrue(on["schedule"][0]["cron"].strip())

    def test_the_workflow_never_runs_on_a_pull_request(self):
        on = self.workflow()[True] if True in self.workflow() else self.workflow()["on"]
        self.assertNotIn("pull_request", on)
        self.assertNotIn("pull_request_target", on)


if __name__ == "__main__":
    unittest.main()
