"""Exercise the reusable workflow's actual embedded implementation without GitHub calls."""

import ast
import contextlib
import copy
import io
import json
import os
import re
import tempfile
import subprocess
import time
import sys
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/auto-merge.yml"
SOURCE = yaml.safe_load(WORKFLOW.read_text())["jobs"]["auto-merge"]["steps"][1]["env"][
    "TOOLKIT_AUTO_MERGE_SOURCE"
]


def own_check():
    """Represent the currently registered merger waiting on other checks."""
    return {
        "name": "Auto Merge",
        "workflowName": "Auto Merge PRs",
        "status": "IN_PROGRESS",
        "startedAt": "2026-09-12T01:23:55Z",
        "detailsUrl": "https://github.com/example/repo/actions/runs/123/job/4",
    }


def pr(author="californiantiramisu", head="abc", state="SUCCESS"):
    """Create a PR response containing a genuine independent check."""
    return {
        "number": 7,
        "headRefName": "renovate/ci-workflows",
        "headRepository": {"id": "R_example", "nameWithOwner": "example/repo"},
        "state": "OPEN",
        "isDraft": False,
        "author": {"login": author},
        "baseRefName": "main",
        "baseRefOid": "base",
        "isCrossRepository": False,
        "labels": [{"name": "automerge"}],
        "headRefOid": head,
        "statusCheckRollup": [
            {"name": "CI", "status": "COMPLETED", "conclusion": state},
            own_check(),
        ],
    }


def attempt(name, workflow, run, started, conclusion):
    """Model the timestamped GitHub attempts observed on bootstrap PR 23."""
    return {
        "name": name,
        "workflowName": workflow,
        "detailsUrl": f"https://github.com/example/repo/actions/runs/{run}/job/4",
        "startedAt": f"2026-09-12T01:23:{started}Z",
        "status": "COMPLETED" if conclusion else "IN_PROGRESS",
        "conclusion": conclusion,
    }


class AutoMergeTests(unittest.TestCase):
    """Verify identity, real checks, and mutation race protections."""

    def setUp(self):
        """Load trusted workflow definitions; API transport is mocked before main runs."""
        self.code = {"__name__": "workflow_under_test"}
        # Load repository-owned definitions; main runs only after API mocks are installed.
        # pylint: disable-next=exec-used
        exec(compile(SOURCE, str(WORKFLOW), "exec"), self.code)  # noqa: S102
        # Existing decision/race cases mock this new account metadata boundary;
        # MergeAuthorIdentityTests separately execute the actual identity reader.
        self.real_merge_author_email = self.code["merge_author_email"]
        self.code["merge_author_email"] = unittest.mock.Mock(
            return_value="123456+merge-account@users.noreply.github.com"
        )
        self.real_request_native = self.code["request_native_with_cleanup"]
        # Existing decision tests isolate the new mutation/acknowledgement boundary.
        # NativeRequestReconciliationTests exercises the actual helper and transport.
        def native_transport_stub(repo, number, observed, _default, _authors, method, checked_state=None):
            self.code["gh"]("pr", "merge", number, "--repo", repo, "--auto", f"--{method}",
                            *self.code["merge_author_options"](native=True),
                            "--match-head-commit", observed["headRefOid"])
            # A request that was accepted, not a merge that happened.
            return "deferred"
        self.code["request_native_with_cleanup"] = native_transport_stub
        # Pacing is exercised directly; these cases assert on retry and backoff waits.
        self.environment = {
            "TOOLKIT_GH_PACE_SECONDS": "0",
            "GH_TOKEN": "test-token",
            "GITHUB_REPOSITORY": "example/repo",
            "PR_NUMBER": "7",
            "PR_AUTHORS": "4alvit,californiantiramisu",
            "MERGE_METHOD": "squash",
            "REQUIRED_CHECKS": "",
            "GITHUB_RUN_ID": "123",
            "GITHUB_ACTOR": "unrelated-event-actor",
        }

    def run_workflow(self, snapshots, environment=None):
        """Run the actual main function with only transport and clock replaced."""
        env = self.environment | (environment or {})
        with (
            patch.dict(os.environ, env),
            patch.dict(self.code),
            patch.dict(
                self.code,
                {
                    "snapshot": unittest.mock.Mock(side_effect=snapshots),
                    "gh": unittest.mock.Mock(side_effect=lambda *args: "true" if args[-1] == ".allow_auto_merge" else "main"),
                },
            ),
        ):
            transport = self.code["gh"]
            with patch("time.sleep"), patch("time.monotonic", return_value=0):
                self.code["main"]()
            return transport.call_args_list

    def test_actual_author_not_event_actor_controls_merge(self):
        """A trusted author may merge even when an unrelated actor triggers the event."""
        calls = self.run_workflow([pr(), pr(), pr()])
        self.assertIn("--auto", calls[-1].args)
        self.assertEqual(calls[-1].args[-2:], ("--match-head-commit", "abc"))
        self.assertNotIn("--admin", calls[-1].args)

    def test_untrusted_author_never_merges(self):
        """A trusted event actor cannot make an untrusted PR author eligible."""
        calls = self.run_workflow([pr("stranger")], {"GITHUB_ACTOR": "4alvit"})
        self.assertEqual(len(calls), 1)

    def test_draft_label_and_target_gate(self):
        """Drafts, wrong labels, wrong targets, and closed PRs never request merge."""
        for changes in (
            {"isDraft": True},
            {"labels": [{"name": "auto-merge"}]},
            {"baseRefName": "other"},
            {"state": "CLOSED"},
        ):
            with self.subTest(changes=changes):
                self.assertEqual(len(self.run_workflow([pr() | changes])), 1)

    def test_pending_waits_until_stable_success(self):
        """Pending checks require subsequent stable green observations."""
        pending = pr(state="")
        pending["statusCheckRollup"][0]["status"] = "IN_PROGRESS"
        calls = self.run_workflow([pending, pr(), pr(), pr()])
        self.assertEqual(calls[-1].args[0:2], ("pr", "merge"))

    def test_failed_check_blocks_mutation(self):
        """A published failure stops the workflow before a merge request."""
        for state in ["FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "ERROR"]:
            pull_request = pr(state=state)
            with (
                self.subTest(state=state),
                self.assertRaisesRegex(RuntimeError, "check failed"),
            ):
                self.run_workflow([pull_request])

    def test_cancelled_check_is_named_as_having_no_verdict(self):
        """A cancellation stops the merge and is never reported as a failure."""
        with self.assertRaisesRegex(RuntimeError, "no verdict") as raised:
            self.run_workflow([pr(state="CANCELLED")])
        self.assertNotRegex(str(raised.exception), "check failed")
        self.assertIn("CI", str(raised.exception))

    def test_changed_head_is_revalidated(self):
        """A concurrent push requires fresh validation and binds merge to the new head."""
        calls = self.run_workflow(
            [pr(), pr(), pr(head="new"), pr(head="new"), pr(head="new"), pr(head="new")]
        )
        self.assertEqual(calls[-1].args[-1], "new")

    def test_label_removed_before_mutation_stops_merge(self):
        """Removing authorization before the final read prevents merge."""
        changed = pr() | {"labels": []}
        self.assertFalse(any(call.args[:2] == ("pr", "merge") for call in self.run_workflow([pr(), pr(), changed, changed])))

    def test_missing_token_is_actionable(self):
        """An absent BOT_PAT raises a configuration error before API access."""
        with self.assertRaisesRegex(RuntimeError, "BOT_PAT is missing"):
            self.run_workflow([], {"GH_TOKEN": ""})

    def test_required_names_and_empty_checks_wait(self):
        """Missing explicit checks and empty rollups cannot qualify as green."""
        check = self.code["check_state"]
        self.assertFalse(check(pr(), {"other"}, "123")[0])
        self.assertTrue(check(pr(), {"CI"}, "123")[0])
        self.assertFalse(check(pr() | {"statusCheckRollup": []}, set(), "123")[0])

    def test_only_own_waiting_check_is_ignored(self):
        """Only the waiting job from this run is omitted from the check gate."""
        response = pr()
        own = {
            "name": "Auto Merge",
            "status": "IN_PROGRESS",
            "detailsUrl": "https://github.com/example/repo/actions/runs/123/job/4",
        }
        response["statusCheckRollup"].append(own)
        self.assertTrue(self.code["check_state"](response, set(), "123")[0])
        other = copy.deepcopy(response)
        other["statusCheckRollup"][-1]["detailsUrl"] = own["detailsUrl"].replace(
            "/123/", "/999/"
        )
        self.assertFalse(self.code["check_state"](other, set(), "123")[0])

    def test_legacy_status_context_and_neutral_checks(self):
        """Legacy statuses participate while neutral and skipped checks remain valid."""
        response = pr()
        response["statusCheckRollup"] = [
            own_check(),
            {"context": "external-status", "state": "SUCCESS"},
            {"name": "optional", "status": "COMPLETED", "conclusion": "NEUTRAL"},
            {"name": "filtered", "status": "COMPLETED", "conclusion": "SKIPPED"},
        ]
        self.assertTrue(
            self.code["check_state"](response, {"external-status"}, "123")[0]
        )
        response["statusCheckRollup"][1]["state"] = "PENDING"
        self.assertFalse(self.code["check_state"](response, set(), "123")[0])

    def test_wait_expires_with_actionable_error(self):
        """A long-running pending check eventually produces a visible timeout."""
        with (
            patch.dict(os.environ, self.environment),
            patch.dict(
                self.code,
                {
                    "gh": unittest.mock.Mock(side_effect=lambda *args: "true" if args[-1] == ".allow_auto_merge" else "main"),
                },
            ),
            patch("time.monotonic", side_effect=[0, 7201]),
            self.assertRaisesRegex(RuntimeError, "120 minutes"),
        ):
            self.code["main"]()

    def test_superseded_opened_attempts_do_not_poison_labeled_run(self):
        """PR 23's canceled opened jobs yield to the successful labeled attempts."""
        response = pr()
        response["statusCheckRollup"] = [
            attempt("auto-merge / Auto Merge", "Auto Merge PRs", 34664693259, "55", ""),
            attempt(
                "auto-approve / Auto Approve",
                "Auto Approve PRs",
                34664692972,
                "52",
                "CANCELLED",
            ),
            attempt(
                "auto-merge / Auto Merge",
                "Auto Merge PRs",
                34664692971,
                "52",
                "CANCELLED",
            ),
            attempt(
                "auto-approve / Auto Approve",
                "Auto Approve PRs",
                34664693242,
                "56",
                "SUCCESS",
            ),
            attempt("Workflow contracts", "CodeQL", 34664693056, "54", "SUCCESS"),
        ]
        self.assertTrue(self.code["check_state"](response, set(), "34664693259")[0])

    def test_newer_pending_attempt_does_not_inherit_old_result(self):
        """A newly queued run wins despite a missing start time and still blocks merge."""
        response = pr()
        response["statusCheckRollup"] += [
            attempt("Build", "Runtime CI", 100, "54", "FAILURE"),
            attempt("Build", "Runtime CI", 101, "54", ""),
        ]
        response["statusCheckRollup"][-1]["startedAt"] = ""
        response["statusCheckRollup"][-1]["status"] = "QUEUED"
        self.assertFalse(self.code["check_state"](response, set(), "123")[0])

    def test_waits_for_current_merger_context_registration(self):
        """An absent current context is a safe wait, never a merge or stale failure."""
        response = pr()
        response["statusCheckRollup"] = [
            attempt("auto-merge / Auto Merge", "Auto Merge PRs", 100, "52", "FAILURE"),
            attempt("CI", "Runtime CI", 101, "54", "SUCCESS"),
        ]
        self.assertFalse(self.code["check_state"](response, set(), "123")[0])
        response["statusCheckRollup"].append(
            attempt("auto-merge / Auto Merge", "Auto Merge PRs", 123, "55", "")
        )
        self.assertTrue(self.code["check_state"](response, set(), "123")[0])

    def test_newer_skipped_duplicate_event_preserves_registered_self(self):
        """The other event's skipped merger cannot hide this run's registered job."""
        response = pr()
        response["statusCheckRollup"].append(
            attempt("Auto Merge", "Auto Merge PRs", 124, "56", "SKIPPED")
        )
        self.assertTrue(self.code["check_state"](response, set(), "123")[0])
        response["statusCheckRollup"].append(
            attempt("Auto Merge", "Independent workflow", 125, "57", "FAILURE")
        )
        with self.assertRaisesRegex(RuntimeError, "Independent workflow / Auto Merge"):
            self.code["check_state"](response, set(), "123")

    def test_cannot_expand_trusted_author_allowlist(self):
        """Caller inputs cannot authorize an arbitrary additional account."""
        with self.assertRaisesRegex(RuntimeError, "trusted PR authors"):
            self.run_workflow([], {"PR_AUTHORS": "stranger"})

    def test_api_failure_is_not_silently_accepted(self):
        """API failures propagate instead of reporting successful automation."""
        failure = RuntimeError("API unavailable")
        with self.assertRaisesRegex(RuntimeError, "API unavailable"):
            self.run_workflow([failure])


def existing_request():
    """A pending request predating the label-removal event."""
    return {"enabledAt": "2026-10-31T12:00:00Z"}


def removal_event():
    """A GitHub webhook for removing this PR's automation opt-in."""
    return {
        "action": "unlabeled",
        "label": {"name": "automerge"},
        "repository": {"full_name": "example/repo"},
        "number": 7,
        "pull_request": {
            "head": {"sha": "abc", "ref": "renovate/ci-workflows",
                     "repo": {"full_name": "example/repo", "node_id": "R_example"}},
            "base": {"sha": "base", "ref": "main", "repo": {"full_name": "example/repo"}},
            "user": {"login": "californiantiramisu"},
            "updated_at": "2026-10-31T12:01:00Z",
        },
    }


@contextmanager
def event_environment(event):
    """Expose one synthetic local payload, without any network or credential use."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "event.json"
        path.write_text(json.dumps(event))
        yield {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(path)}


class WithdrawalTests(unittest.TestCase):
    """Execute targeted revocation using fresh metadata, without GitHub writes."""

    setUp = AutoMergeTests.setUp

    def run_workflow(self, snapshots, event=None):
        """Supply a real temporary webhook payload while keeping the API mocked."""
        with event_environment(
            removal_event() if event is None else event
        ) as environment:
            return AutoMergeTests.run_workflow(self, snapshots, environment)

    @staticmethod
    def withdrawn(**changes):
        """Represent an existing native request whose label was removed."""
        return pr() | {"labels": [], "autoMergeRequest": existing_request()} | changes

    def test_default_path_revokes_each_withdrawal_after_revalidation(self):
        """Labels, drafts and trusted same-repo base changes all revoke old intent."""
        for change in ({"labels": []}, {"isDraft": True}, {"baseRefName": "other"}):
            withdrawn = pr() | {"autoMergeRequest": existing_request()} | change
            with self.subTest(change=change):
                event = removal_event()
                event["pull_request"]["base"]["ref"] = withdrawn["baseRefName"]
                if change.get("isDraft"):
                    event["action"] = "converted_to_draft"
                elif change.get("baseRefName"):
                    event["action"] = "edited"
                    event["changes"] = {"base": {"ref": {"from": "main"}}}
                calls = self.run_workflow([withdrawn, copy.deepcopy(withdrawn)], event=event)
                self.assertEqual(
                    calls[-1].args,
                    ("pr", "merge", "7", "--repo", "example/repo", "--disable-auto"),
                )
                self.assertFalse(any("--auto" in call.args for call in calls))

    def test_withdrawal_at_final_observation_revokes_before_check_evaluation(self):
        """A failing or incomplete check cannot preserve an explicitly withdrawn request."""
        withdrawn = self.withdrawn(statusCheckRollup=[])
        opted_in = pr() | {"autoMergeRequest": existing_request()}
        calls = self.run_workflow(
            [opted_in, opted_in, withdrawn, copy.deepcopy(withdrawn)],
            event=removal_event() | {"action": "reopened"},
        )
        self.assertIn("--disable-auto", calls[-1].args)
        self.assertFalse(any("--auto" in call.args for call in calls))

    def test_surviving_positive_waiter_preserves_a_new_manual_request(self):
        """Unique cleanup groups leave old waiters alive; they cannot claim a new request."""
        for original in (None, existing_request()):
            for changes in ({"isDraft": True}, {"baseRefName": "other"}, {"labels": []}):
                opted_in = pr(state="PENDING") | {"autoMergeRequest": original}
                newer = pr() | changes | {"autoMergeRequest": {"enabledAt": "2026-10-31T12:02:00Z"}}
                with self.subTest(original=original, changes=changes):
                    calls = self.run_workflow([opted_in, newer, newer],
                                              event=removal_event() | {"action": "opened"})
                    self.assertFalse(any("merge" in call.args for call in calls))

    def test_queued_positive_event_does_not_claim_a_labelled_manual_request(self):
        """An old positive run may start only after a later explicit manual request."""
        for action in ("opened", "labeled", "reopened", "edited"):
            for changes in ({"isDraft": True}, {"baseRefName": "other"}):
                value = pr() | changes | {"autoMergeRequest": existing_request()}
                with self.subTest(action=action, changes=changes):
                    calls = self.run_workflow([value, value], event=removal_event() | {"action": action})
                    self.assertFalse(any("merge" in call.args for call in calls))

    def test_return_to_default_while_draft_preserves_later_manual_request(self):
        """A positive base-return event cannot revive a previous draft withdrawal."""
        value = pr() | {"isDraft": True, "autoMergeRequest": {"enabledAt": "2026-10-31T12:00:30Z"}}
        event = removal_event() | {"action": "edited", "changes": {"base": {"ref": {"from": "other"}}}}
        # Draft conversion was earlier; this new return-to-default event is not withdrawal.
        calls = self.run_workflow([value, value], event=event)
        self.assertFalse(any("merge" in call.args for call in calls))

    def test_surviving_waiter_can_still_cancel_its_same_observed_request(self):
        """Request ownership is retained despite a separate cleanup event queue."""
        opted_in = pr(state="PENDING") | {"autoMergeRequest": existing_request()}
        withdrawn = opted_in | {"isDraft": True}
        calls = self.run_workflow([opted_in, withdrawn, withdrawn],
                                  event=removal_event() | {"action": "opened"})
        self.assertIn("--disable-auto", calls[-1].args)

    def test_new_intent_or_changed_identity_is_never_cancelled(self):
        """A different source ref, base branch, author or request belongs to a later event."""
        withdrawn = self.withdrawn()
        for change in (
            {"labels": [{"name": "automerge"}]},
            {"headRefName": "different-branch"},
            {"baseRefOid": None},
            {"baseRefName": "other"},
            {"isCrossRepository": True},
            {"author": {"login": "4alvit"}},
            {"autoMergeRequest": {"enabledAt": "new"}},
            {"autoMergeRequest": None},
            {"state": "CLOSED"},
        ):
            with self.subTest(change=change):
                calls = self.run_workflow([withdrawn, withdrawn | change])
                self.assertFalse(any("merge" in call.args for call in calls))

    def test_no_request_or_untrusted_target_does_not_trigger_cleanup(self):
        """Revocation is not a sweep of unrelated manually enabled requests."""
        for value in (
            self.withdrawn(autoMergeRequest=None),
            self.withdrawn(author={"login": "stranger"}),
        ):
            with self.subTest(value=value):
                calls = self.run_workflow([value])
                self.assertEqual(len(calls), 1)

    def test_revocation_read_failure_aborts_without_mutation(self):
        """Unavailable fresh metadata cannot authorize cancellation."""
        withdrawn = self.withdrawn()
        unavailable = RuntimeError("metadata unavailable")
        with self.assertRaisesRegex(RuntimeError, "metadata unavailable"):
            self.run_workflow([withdrawn, unavailable])

    def test_unrelated_event_preserves_manual_native_request(self):
        """No automation opt-in means unrelated events cannot revoke manual intent."""
        for event in (
            removal_event() | {"action": "reopened"},
            removal_event() | {"action": "labeled", "label": {"name": "bug"}},
            removal_event() | {"label": {"name": "bug"}},
            removal_event() | {"repository": {"full_name": "other/repo"}},
            removal_event() | {"number": 8},
        ):
            with self.subTest(event=event):
                self.assertEqual(len(self.run_workflow([self.withdrawn()], event)), 1)

    def test_default_cleanup_accepts_base_advance_for_the_same_request(self):
        """The ordinary evaluator also keeps an unchanged withdrawal actionable."""
        value = self.withdrawn()
        advanced = value | {"baseRefOid": "advanced-base"}
        calls = self.run_workflow([value, advanced])
        self.assertEqual(calls[-1].args, (
            "pr", "merge", "7", "--repo", "example/repo", "--disable-auto",
        ))

    def test_default_cleanup_requires_complete_matching_event_identity(self):
        """Reject withdrawal payloads that describe a different PR identity."""
        value = self.withdrawn()
        for field, replacement in (
            ("base", {"sha": None, "ref": "main", "repo": {"full_name": "example/repo"}}),
            ("base", {"sha": "base", "ref": "other", "repo": {"full_name": "example/repo"}}),
            ("head", {"sha": "abc", "repo": {"full_name": "contributor/fork"}}),
            ("user", {"login": "4alvit"}),
        ):
            event = removal_event()
            event["pull_request"][field] = replacement
            with self.subTest(field=field, replacement=replacement):
                self.assertEqual(len(self.run_workflow([value], event)), 1)

    def test_stale_removal_cannot_cancel_newer_or_ambiguous_request(self):
        """Rerun webhooks and missing timestamps cannot claim a later manual request."""
        for enabled in (
            "2026-10-31T12:02:00Z",
            "2026-10-31T12:01:00Z",
            "2026-10-31T12:00:00",
            None,
            "invalid",
        ):
            with self.subTest(enabled=enabled):
                value = self.withdrawn(autoMergeRequest={"enabledAt": enabled})
                with patch("builtins.print") as output:
                    self.assertEqual(len(self.run_workflow([value])), 1)
                self.assertTrue(
                    any(
                        "Preserved pending auto-merge" in str(call)
                        for call in output.call_args_list
                    )
                )
        event = removal_event()
        event["pull_request"]["head"]["ref"] = "other-branch"
        self.assertEqual(len(self.run_workflow([self.withdrawn()], event)), 1)


class CallerWithdrawalTests(unittest.TestCase):
    """Evaluate the real caller guard against bounded event fixtures."""

    def test_callers_limit_token_writes_to_pull_request_jobs(self):
        """Match the called workflow without granting repository-content writes."""
        root = WORKFLOW.parents[2]
        reusable = yaml.safe_load(WORKFLOW.read_text())
        required = reusable["jobs"]["auto-merge"]["permissions"]
        self.assertEqual(required, {"contents": "read", "pull-requests": "write"})
        for name in ("docs/examples/auto-merge.yml", ".github/workflows/auto-merge-prs.yml"):
            caller = yaml.safe_load((root / name).read_text())
            with self.subTest(caller=name):
                self.assertEqual(caller["permissions"], {"contents": "read"})
                self.assertTrue(caller["jobs"])
                for job in caller["jobs"].values():
                    self.assertEqual(job["permissions"], required)
                    self.assertEqual(job["secrets"]["BOT_PAT"], "${{ secrets.BOT_PAT }}")

    def reachable(self, job="auto-merge", **changes):
        """Translate only this trusted expression's booleans and fixed metadata keys."""
        path = WORKFLOW.parents[2] / "docs/examples/auto-merge.yml"
        workflow = yaml.safe_load(path.read_text())
        values = {
            "github.event_name": "pull_request",
            "github.ref": "refs/heads/main",
            "github.event.label.name": "automerge",
            "github.event.action": "unlabeled",
            "github.event.changes.base": False,
            "github.event.pull_request.head.repo.full_name": "example/repo",
            "github.repository": "example/repo",
            "github.event.pull_request.user.login": "4alvit",
            "github.event.pull_request.base.ref": "main",
            "github.event.repository.default_branch": "main",
            "github.event.pull_request.labels.*.name": [],
            "github.event.pull_request.draft": False,
        } | changes
        expression = workflow["jobs"][job]["if"]
        expression = re.sub(
            r"github\.[A-Za-z_.*]+", lambda match: repr(values[match[0]]), expression
        )
        expression = (
            re.sub(r"!(?!=)", " not ", expression)
            .replace("&&", " and ")
            .replace("||", " or ")
        )

        def evaluate(node):
            """Evaluate only the supported expression nodes used by the caller guard."""
            if isinstance(node, ast.Constant):
                return node.value
            if isinstance(node, ast.List):
                return [evaluate(value) for value in node.elts]
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                return not evaluate(node.operand)
            if isinstance(node, ast.BoolOp):
                values = (evaluate(value) for value in node.values)
                return all(values) if isinstance(node.op, ast.And) else any(values)
            if isinstance(node, ast.Compare) and len(node.ops) == 1:
                left, right = evaluate(node.left), evaluate(node.comparators[0])
                if isinstance(node.ops[0], ast.Eq):
                    return left == right
                if isinstance(node.ops[0], ast.NotEq):
                    return left != right
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and not node.keywords
            ):
                args = [evaluate(value) for value in node.args]
                if node.func.id == "format" and args:
                    return args[0].format(*args[1:])
                if node.func.id == "fromJSON" and len(args) == 1:
                    return json.loads(args[0])
                if node.func.id == "contains" and len(args) == 2:
                    return args[1] in args[0]
            raise AssertionError(f"Unsupported caller expression: {ast.dump(node)}")

        return evaluate(ast.parse(" ".join(expression.split()), mode="eval").body)

    def test_withdrawals_use_only_the_target_cleanup_route(self):
        """Conflicts need no pull_request run; off-default forks use metadata only."""
        for author in ("4alvit", "dependabot[bot]", "californiantiramisu", "renovate[bot]"):
            for head_repo in ("example/repo", "contributor/fork"):
                for event in (
                    {},
                    {"github.event.action": "converted_to_draft", "github.event.pull_request.draft": True},
                    {"github.event.action": "edited", "github.event.changes.base": True,
                     "github.event.pull_request.base.ref": "other"},
                ):
                    values = {"github.event.pull_request.user.login": author,
                              "github.event.pull_request.head.repo.full_name": head_repo} | event
                    with self.subTest(values=values):
                        self.assertFalse(self.reachable(**values))
                        self.assertFalse(self.reachable("withdraw-auto-merge", **values))
                        values["github.event_name"] = "pull_request_target"
                        self.assertFalse(self.reachable(**values))
                        self.assertTrue(self.reachable("withdraw-auto-merge", **values))

    def test_positive_default_base_routing_and_return_are_preserved(self):
        """Retargeting back to default can enable again through the ordinary path."""
        for head_repo, author, event in (
            ("example/repo", "4alvit", "pull_request"),
            ("contributor/fork", "4alvit", "pull_request_target"),
            ("example/repo", "dependabot[bot]", "pull_request_target"),
        ):
            for action in ("opened", "edited"):
                values = {"github.event.action": action, "github.event.changes.base": True,
                          "github.event_name": event,
                          "github.event.pull_request.head.repo.full_name": head_repo,
                          "github.event.pull_request.user.login": author}
                with self.subTest(values=values):
                    self.assertTrue(self.reachable(**values))
                    # All base edits select cleanup; the real implementation
                    # rejects cancellation after a return to the default branch.
                    self.assertEqual(
                        self.reachable("withdraw-auto-merge", **values),
                        action == "edited" and event == "pull_request_target",
                    )
                    if event == "pull_request_target":
                        self.assertFalse(self.reachable(**(values | {"github.event.pull_request.base.ref": "other"})))

    def test_untrusted_authors_and_irrelevant_edits_remain_excluded(self):
        """No credentials or jobs for an untrusted author, ref or irrelevant edit."""
        for job in ("auto-merge", "withdraw-auto-merge"):
            self.assertFalse(self.reachable(job, **{"github.event.pull_request.user.login": "stranger"}))
            self.assertFalse(self.reachable(job, **{"github.event.action": "edited"}))
        self.assertFalse(self.reachable("withdraw-auto-merge", **{
            "github.event_name": "pull_request_target", "github.ref": "refs/heads/other"}))


class TargetWithdrawalTests(unittest.TestCase):
    """Run the real cancellation-only entry point with bounded webhook sequences."""

    setUp = AutoMergeTests.setUp

    @staticmethod
    def value(**changes):
        """Build a ready PR with an existing request and its opt-in label removed."""
        value = pr() | {"labels": [], "autoMergeRequest": existing_request()} | changes
        if value["isCrossRepository"]:
            value["headRepository"] = {"id": "R_fork", "nameWithOwner": "contributor/fork"}
        return value

    @staticmethod
    def event(value, action="unlabeled"):
        """Create a matching withdrawal webhook with an explicit event timestamp."""
        return {
            "action": action, "number": 7, "label": {"name": "automerge"},
            "repository": {"full_name": "example/repo"},
            "changes": {"base": {"ref": {"from": "main"}}},
            "pull_request": {
                "head": {"sha": value["headRefOid"], "ref": value["headRefName"],
                         "repo": {"full_name": value["headRepository"]["nameWithOwner"],
                                  "node_id": value["headRepository"]["id"]}},
                "base": {"sha": value["baseRefOid"], "ref": value["baseRefName"],
                         "repo": {"full_name": "example/repo"}},
                "user": {"login": value["author"]["login"]},
                "updated_at": "2026-10-31T12:01:00Z",
            },
        }

    def run_target(self, snapshots, event, **environment):
        """Execute the real target-only mode with mocked transport and event data."""
        with event_environment(event) as env:
            return AutoMergeTests.run_workflow(self, snapshots, env | {
                "WITHDRAWAL_ONLY": "true", "GITHUB_EVENT_NAME": "pull_request_target",
                "GITHUB_REF": "refs/heads/main",
            } | environment)

    def test_conflicted_and_off_default_prs_cancel_without_positive_evaluation(self):
        """Revoke matching requests without relying on a pull-request workflow run."""
        for fork in (False, True):
            for action, changes in (
                ("unlabeled", {}),
                ("converted_to_draft", {"labels": [{"name": "automerge"}], "isDraft": True}),
                ("edited", {"labels": [{"name": "automerge"}], "baseRefName": "other"}),
            ):
                value = self.value(isCrossRepository=fork, **changes)
                with self.subTest(fork=fork, action=action):
                    calls = self.run_target([value, copy.deepcopy(value)], self.event(value, action))
                    self.assertEqual(calls[-1].args, ("pr", "merge", "7", "--repo", "example/repo", "--disable-auto"))
                    self.assertEqual(len(calls), 2)

    def test_input_rejects_merge_modes_and_untrusted_execution_context(self):
        """Reject conflicting modes and execution outside the trusted default context."""
        value = self.value()
        event = self.event(value)
        for env in (
            {"NATIVE_AUTO_MERGE": "true"}, {"REVIEWED_MERGE": "true"},
            {"REVIEWED_SINGLE_PASS": "true"}, {"ALLOW_DEPENDABOT_ACTIONS_REVIEW": "true"},
            {"ALLOW_OWNED_BOT_ACTIONS_REVIEW": "true"},
            {"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_REF": "refs/heads/other"},
        ):
            with self.subTest(env=env), self.assertRaises(RuntimeError):
                self.run_target([], event, **env)

    def test_eligible_pr_never_enables_or_merges_even_with_successful_checks(self):
        """Keep the cancellation-only path inert when current eligibility is restored."""
        value = self.value(labels=[{"name": "automerge"}])
        calls = self.run_target([value], self.event(value))
        self.assertEqual(len(calls), 1)

    def test_stale_draft_and_retarget_preserve_manual_and_ambiguous_requests(self):
        """Preserve newer requests and requests whose ordering cannot be proven."""
        for action, change in (("converted_to_draft", {"isDraft": True}), ("edited", {"baseRefName": "other"})):
            value = self.value(labels=[{"name": "automerge"}], **change)
            event = self.event(value, action)
            for request in (None, {"enabledAt": "2026-10-31T12:02:00Z"},
                            {"enabledAt": "2026-10-31T12:01:00Z"}, {"enabledAt": None}):
                with self.subTest(action=action, request=request):
                    current = value | {"autoMergeRequest": request}
                    self.assertEqual(len(self.run_target([current], event)), 1)

    def test_webhook_and_fresh_snapshot_identity_must_both_match(self):
        """Require both webhook identity and the final metadata observation to agree."""
        value = self.value()
        event = self.event(value)
        changes = (
            {"headRefName": "different-branch"}, {"baseRefOid": None},
            {"baseRefName": "other"}, {"isCrossRepository": True},
            {"author": {"login": "4alvit"}}, {"labels": [{"name": "automerge"}]},
        )
        for change in changes:
            with self.subTest(change=change):
                self.assertEqual(len(self.run_target([value | change], event)), 1)
                self.assertEqual(len(self.run_target([value, value | change], event)), 1)
        for field in ("head", "base", "user"):
            malformed = copy.deepcopy(event)
            malformed["pull_request"].pop(field)
            with self.subTest(missing=field):
                self.assertEqual(len(self.run_target([value], malformed)), 1)
        for change in ({"number": 8}, {"repository": {"full_name": "other/repo"}},
                       {"action": "labeled", "label": {"name": "bug"}}):
            self.assertEqual(len(self.run_target([], event | change)), 1)

    def test_base_advances_do_not_strand_the_same_withdrawn_request(self):
        """The base commit may move before either read without replacing the request."""
        for fork in (False, True):
            for action, changes in (
                ("unlabeled", {}),
                ("converted_to_draft", {"labels": [{"name": "automerge"}], "isDraft": True}),
                ("edited", {"labels": [{"name": "automerge"}], "baseRefName": "other"}),
            ):
                value = self.value(isCrossRepository=fork, **changes)
                event = self.event(value, action)
                advanced = value | {"baseRefOid": "advanced-base"}
                later = value | {"baseRefOid": "later-base"}
                for snapshots in ([advanced, advanced], [value, advanced], [advanced, later]):
                    with self.subTest(fork=fork, action=action, snapshots=snapshots):
                        calls = self.run_target(snapshots, event)
                        self.assertEqual(calls[-1].args, (
                            "pr", "merge", "7", "--repo", "example/repo", "--disable-auto",
                        ))
                        self.assertEqual(len(calls), 2)

    def test_base_advance_never_owns_a_newer_or_replaced_request(self):
        """Base movement cannot authorize cancellation of a later manual request."""
        value = self.value()
        event = self.event(value)
        advanced = value | {"baseRefOid": "advanced-base"}
        for request in (None, {"enabledAt": "2026-10-31T12:01:00Z"},
                        {"enabledAt": "2026-10-31T12:02:00Z"}, {"enabledAt": None}):
            with self.subTest(request=request):
                replaced = advanced | {"autoMergeRequest": request}
                self.assertEqual(len(self.run_target([replaced], event)), 1)
                self.assertEqual(len(self.run_target([advanced, replaced], event)), 1)

    def test_base_advance_preserves_identity_and_renewed_eligibility_guards(self):
        """A moving base never permits a different source ref, author, branch or opt-in."""
        value = self.value()
        event = self.event(value)
        advanced = value | {"baseRefOid": "advanced-base"}
        for change in ({"headRefName": "different-branch"}, {"baseRefName": "other"},
                       {"isCrossRepository": True}, {"author": {"login": "outsider"}},
                       {"labels": [{"name": "automerge"}]}, {"baseRefOid": None}):
            with self.subTest(change=change):
                changed = advanced | change
                self.assertEqual(len(self.run_target([changed], event)), 1)
                self.assertEqual(len(self.run_target([advanced, changed], event)), 1)

    def test_new_manual_request_after_first_read_is_preserved(self):
        """Do not revoke a replacement request created between metadata reads."""
        value = self.value()
        newer = value | {"autoMergeRequest": {"enabledAt": "2026-10-31T12:02:00Z"}}
        self.assertEqual(len(self.run_target([value, newer], self.event(value))), 1)

    def test_metadata_only_implementation_and_bounded_runtime(self):
        """Keep withdrawal execution bounded and free of PR-code checkout."""
        workflow = yaml.safe_load(WORKFLOW.read_text())
        job = workflow["jobs"]["auto-merge"]
        self.assertIn("inputs.withdrawal-only", job["timeout-minutes"])
        self.assertEqual(len(job["steps"]), 2)
        self.assertTrue(job["steps"][0]["uses"].startswith("step-security/harden-runner@"))
        self.assertNotIn("checkout", str(job["steps"]))
        self.assertNotIn("gh pr checkout", SOURCE)


class CheckAttemptOrderingTests(unittest.TestCase):
    """Model concurrent GitHub runs whose numeric IDs differ from execution order."""

    setUp = AutoMergeTests.setUp
    run_workflow = AutoMergeTests.run_workflow

    @staticmethod
    def approval_attempts(state="SUCCESS"):
        """Reproduce the actual approval attempts from dbus-evcharger PR 24."""
        canceled = attempt(
            "auto-approve / Auto Approve",
            "Auto Approve PRs",
            34672797328,
            "42",
            "CANCELLED",
        )
        canceled.update(
            detailsUrl="https://github.com/example/repo/actions/runs/34672797328/job/103497240819",
            startedAt="2026-09-12T04:21:42Z",
            completedAt="2026-09-12T04:21:43Z",
        )
        replacement = attempt(
            "auto-approve / Auto Approve", "Auto Approve PRs", 34672797312, "45", state
        )
        replacement.update(
            detailsUrl="https://github.com/example/repo/actions/runs/34672797312/job/103497242907",
            startedAt="2026-09-12T04:21:45Z",
            completedAt="2026-09-12T04:21:52Z" if state else "",
        )
        return canceled, replacement

    def test_later_success_can_have_a_lower_run_id(self):
        """A canceled higher run ID cannot hide the subsequently executed approval."""
        response = pr()
        response["statusCheckRollup"].extend(self.approval_attempts())
        calls = self.run_workflow([response, response, response])
        self.assertIn("--auto", calls[-1].args)

    def test_lower_id_pending_replacement_must_finish(self):
        """The active replacement blocks merge even before its start time is available."""
        pending = pr()
        canceled, replacement = self.approval_attempts("")
        replacement.update(status="QUEUED", startedAt="")
        pending["statusCheckRollup"].extend([canceled, replacement])
        passed = pr()
        passed["statusCheckRollup"].extend(self.approval_attempts())
        calls = self.run_workflow([pending, passed, passed, passed])
        self.assertIn("--auto", calls[-1].args)

    def test_later_failure_is_not_hidden_by_older_success(self):
        """Execution order also preserves a real failing replacement with a lower ID."""
        response = pr()
        older, newer = self.approval_attempts("FAILURE")
        older["conclusion"] = "SUCCESS"
        response["statusCheckRollup"].extend([older, newer])
        with self.assertRaisesRegex(RuntimeError, "Auto Approve.*FAILURE"):
            self.run_workflow([response, response, response])


class BotAuthorTests(unittest.TestCase):
    """Exercise GitHub App identity normalization using the workflow harness."""

    setUp = AutoMergeTests.setUp
    run_workflow = AutoMergeTests.run_workflow

    def test_known_graphql_bots_use_canonical_allowlist(self):
        """Verified app identities match their configured REST bot names."""
        for bot in ("dependabot", "renovate"):
            with self.subTest(bot=bot):
                response = pr() | {"author": {"login": f"app/{bot}", "is_bot": True}}
                calls = self.run_workflow(
                    [response, response, response],
                    {"PR_AUTHORS": f"{bot}[bot]"},
                )
                self.assertIn("--auto", calls[-1].args)

    def test_app_alias_requires_verified_bot_identity(self):
        """Missing, false, or truthy non-boolean bot markers never normalize."""
        for bot in ("dependabot", "renovate"):
            for marker in (None, False, "true", 1):
                with self.subTest(bot=bot, marker=marker):
                    author = {"login": f"app/{bot}"}
                    if marker is not None:
                        author["is_bot"] = marker
                    calls = self.run_workflow(
                        [pr() | {"author": author}],
                        {"PR_AUTHORS": f"{bot}[bot]"},
                    )
                    self.assertEqual(len(calls), 1)

    def test_bot_alias_does_not_expand_configured_subset(self):
        """Canonical bots still require the caller's explicit allowed subset."""
        for login in ("app/dependabot", "app/renovate", "app/other"):
            with self.subTest(login=login):
                response = pr() | {"author": {"login": login, "is_bot": True}}
                self.assertEqual(len(self.run_workflow([response])), 1)


class NativeRequestReconciliationTests(unittest.TestCase):
    """Run both real entry points and actual JSON transport with bounded interleavings."""

    setUp = AutoMergeTests.setUp

    @staticmethod
    def request(login="californiantiramisu", stamp="2026-11-08T12:20:01Z"):
        return {"enabledAt": stamp, "enabledBy": {"id": "U_bot", "login": login},
                "mergeMethod": "SQUASH", "authorEmail": None,
                "commitHeadline": "dependency update", "commitBody": ""}

    def run_case(self, *, explicit=True, withdrawal=None, status="BLOCKED", queued=False,
                 preexisting=False, before=None, after=None, final=None,
                 ack=None, error=False, account=None, account_error=False,
                 states=None, between_states=None, state_error=None, expires_on_wait=False):
        self.current = pr() | {"id": "PR_fixture", "autoMergeRequest": None,
                               "mergeStateStatus": status, "isMergeQueueEnabled": queued}
        if preexisting:
            self.current["autoMergeRequest"] = self.request("manual-author")
        self.commands, self.snapshots = [], []
        self.enables = self.disables = self.direct = self.state_reads = 0
        self.retry_sleeps = []
        self.deadline_expired = False
        self.withdrawal_finished_before_enable = False

        def snapshot(*_args, **_kwargs):
            if before and not self.enables:
                before(self.current)
            if final and self.enables and sum(bool(x.get("autoMergeRequest")) for x in self.snapshots):
                final(self.current)
            result = copy.deepcopy(self.current)
            self.snapshots.append(result)
            return result

        def transport(command, **kwargs):
            self.assertIs(kwargs.get("text"), True)
            self.assertEqual(command[0], "gh")
            self.commands.append(command)
            args = command[1:]
            if args[:2] == ["api", "user"]:
                if account_error:
                    raise self.code["subprocess"].CalledProcessError(1, command)
                return json.dumps(account if account is not None else
                                  {"id": 319626568, "login": "californiantiramisu", "type": "User"})
            if args[-1] == ".default_branch":
                return "main"
            if args[-1] == ".allow_auto_merge":
                return "true"
            if args[:2] == ["api", "repos/example/repo/rules/branches/main"]:
                return json.dumps([{"type": "required_status_checks", "parameters": {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": [{"context": "CI gate"}],
                }}])
            if args[:2] == ["pr", "merge"]:
                if "--disable-auto" in args:
                    self.disables += 1
                    self.current["autoMergeRequest"] = None
                else:
                    self.direct += 1
                    self.assertNotIn("--auto", args)
                    self.assertEqual(args[-2:], ["--match-head-commit", "abc"])
                    self.assertIn("--author-email", args)
                return ""
            if args[:2] == ["api", "graphql"]:
                fields = dict(item.split("=", 1) for item in args if "=" in item)
                if fields["query"].startswith("query("):
                    self.state_reads += 1
                    if state_error == "transport":
                        raise self.code["subprocess"].CalledProcessError(1, command)
                    if states:
                        self.current["mergeStateStatus"] = states[min(self.state_reads - 1, len(states) - 1)]
                    response = {"data": {"node": {k: self.current[k] for k in (
                        "id", "headRefOid", "baseRefName", "mergeStateStatus", "isMergeQueueEnabled")}}}
                    if state_error == "graphql":
                        response["errors"] = [{"message": "synthetic read error"}]
                    return json.dumps(response)
                self.assertIn("enablePullRequestAutoMerge", fields["query"])
                self.assertIn("expectedHeadOid:$head", fields["query"])
                self.assertNotIn("authorEmail:", fields["query"])
                self.assertEqual((fields["id"], fields["head"], fields["method"]),
                                 ("PR_fixture", "abc", "SQUASH"))
                self.enables += 1
                if error:
                    raise self.code["subprocess"].CalledProcessError(1, command)
                if withdrawal:
                    if withdrawal == "unlabeled":
                        self.current["labels"] = []
                    elif withdrawal == "converted_to_draft":
                        self.current["isDraft"] = True
                    else:
                        self.current["baseRefName"] = "release"
                    event = {"number": 7, "repository": {"full_name": "example/repo"},
                             "action": withdrawal, "pull_request": {
                                 "updated_at": "2026-11-08T12:20:00Z",
                                 "user": {"login": "californiantiramisu"},
                                 "head": {"sha": "abc", "ref": "renovate/ci-workflows", "repo": {
                                     "node_id": "R_example", "full_name": "example/repo"}},
                                 "base": {"sha": "base", "ref": self.current["baseRefName"],
                                          "repo": {"full_name": "example/repo"}}}}
                    if withdrawal == "unlabeled":
                        event["label"] = {"name": "automerge"}
                    elif withdrawal == "edited_base":
                        event.update(action="edited", changes={"base": {"ref": {"from": "main"}}})
                    with tempfile.TemporaryDirectory() as directory:
                        path = Path(directory) / "event.json"
                        path.write_text(json.dumps(event))
                        with patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request_target",
                                        GITHUB_REF="refs/heads/main", GITHUB_EVENT_PATH=str(path)):
                            self.code["cancel_from_target_event"]("example/repo", "7", "main",
                                                                  {"californiantiramisu"})
                    self.assertIsNone(self.current["autoMergeRequest"])
                    self.withdrawal_finished_before_enable = True
                self.current["autoMergeRequest"] = self.request()
                payload = {"clientMutationId": fields["client"], "actor": {
                    "id": "U_bot", "login": "californiantiramisu", "databaseId": 319626568}, "pullRequest": {
                        "id": "PR_fixture", "number": 7, "state": "OPEN", "headRefOid": "abc",
                        "autoMergeRequest": copy.deepcopy(self.current["autoMergeRequest"])}}
                if ack:
                    ack(payload)
                if after:
                    after(self.current)
                return json.dumps({"data": {"enablePullRequestAutoMerge": payload}})
            self.fail(f"Unexpected command: {args}")

        def sleep(seconds):
            if seconds == 4:
                self.retry_sleeps.append(seconds)
                self.deadline_expired = expires_on_wait
                if between_states:
                    between_states(self.current)

        self.settle = unittest.mock.Mock()
        with patch.dict(os.environ, self.environment | {"NATIVE_AUTO_MERGE": str(explicit).lower()}, clear=True), patch.dict(
            self.code, {"snapshot": snapshot, "request_native_with_cleanup": self.real_request_native,
                        "merge_author_email": self.real_merge_author_email,
                        "await_native_merge": self.settle}
        ), patch("subprocess.check_output", side_effect=transport), patch("time.sleep", side_effect=sleep), patch(
            "time.monotonic", side_effect=lambda: 7201 if self.deadline_expired else 0
        ):
            self.code["main"]()

    def test_six_withdrawal_interleavings_cleanup_after_enable(self):
        for explicit in (False, True):
            for withdrawal in ("unlabeled", "converted_to_draft", "edited_base"):
                with self.subTest(explicit=explicit, withdrawal=withdrawal):
                    self.run_case(explicit=explicit, withdrawal=withdrawal)
                    self.assertTrue(self.withdrawal_finished_before_enable)
                    self.assertEqual((self.enables, self.disables, self.direct), (1, 1, 0))
                    self.assertIsNone(self.current["autoMergeRequest"])

    def test_eligible_request_is_retained(self):
        for explicit in (False, True):
            self.run_case(explicit=explicit)
            self.assertEqual((self.enables, self.disables), (1, 0))
            self.assertIsNotNone(self.current["autoMergeRequest"])

    def test_preexisting_manual_request_is_not_replaced_or_cancelled(self):
        for explicit in (False, True):
            self.run_case(explicit=explicit, preexisting=True)
            self.assertEqual((self.enables, self.disables, self.direct), (0, 0, 0))
            self.assertEqual(self.current["autoMergeRequest"]["enabledBy"]["login"], "manual-author")

    def test_replaced_request_settings_or_creator_are_preserved(self):
        for key, value in (("enabledAt", "2026-11-08T12:20:02Z"), ("mergeMethod", "REBASE"),
                           ("authorEmail", "other@example.invalid"), ("commitHeadline", "new"),
                           ("commitBody", "new"), ("enabledBy", {"id": "U_other", "login": "other"})):
            with self.subTest(key=key):
                self.run_case(withdrawal="unlabeled", after=lambda p: p["autoMergeRequest"].update({key: value}))
                self.assertEqual(self.disables, 0)

    def test_restored_intent_before_cleanup_is_preserved(self):
        self.run_case(withdrawal="unlabeled", after=lambda p: p.update(labels=[{"name": "automerge"}]))
        self.assertEqual(self.disables, 0)

    def test_restored_intent_at_final_read_is_preserved(self):
        self.run_case(withdrawal="unlabeled", final=lambda p: p.update(labels=[{"name": "automerge"}]))
        self.assertEqual(self.disables, 0)

    def test_replacement_at_final_read_is_preserved(self):
        self.run_case(withdrawal="unlabeled", final=lambda p: p.update(autoMergeRequest=self.request(stamp="2026-11-08T12:22:00Z")))
        self.assertEqual(self.disables, 0)

    def test_stable_branch_head_advance_still_cleans_acknowledged_request(self):
        self.run_case(withdrawal="unlabeled", after=lambda p: p.update(headRefOid="new-head", baseRefOid="new-base"))
        self.assertEqual(self.disables, 1)

    def test_foreign_pr_or_branch_after_ack_is_preserved(self):
        for change in ({"id": "PR_other"}, {"headRefName": "other"}, {"author": {"login": "4alvit"}},
                       {"headRepository": {"id": "R_other", "nameWithOwner": "other/repo"}}):
            with self.subTest(change=change):
                self.run_case(withdrawal="unlabeled", after=lambda p: p.update(change))
                self.assertEqual(self.disables, 0)

    def test_missing_or_mismatched_ack_never_cancels_or_retries(self):
        changes = [lambda a: a.update(clientMutationId="other"), lambda a: a["actor"].update(databaseId=12),
                   lambda a: a["pullRequest"].update(id="PR_other"), lambda a: a["pullRequest"].update(autoMergeRequest=None),
                   lambda a: a["pullRequest"]["autoMergeRequest"].update(enabledAt="invalid"),
                   lambda a: a["pullRequest"]["autoMergeRequest"]["enabledBy"].update(login="other")]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.run_case(withdrawal="unlabeled", ack=change)
            self.assertEqual((self.enables, self.disables, self.direct), (1, 0, 0))

    def test_ambiguous_enable_transport_failure_is_never_replayed(self):
        for explicit in (False, True):
            with self.subTest(explicit=explicit), self.assertRaises(self.code["ApiError"]):
                self.run_case(explicit=explicit, error=True)
            self.assertEqual((self.enables, self.disables, self.direct), (1, 0, 0))

    def test_closed_or_already_merged_after_ack_never_disables(self):
        for state in ("CLOSED", "MERGED"):
            self.run_case(withdrawal="unlabeled", after=lambda p: p.update(state=state))
            self.assertEqual(self.disables, 0)

    def test_immediately_merged_response_reports_no_pending_cleanup(self):
        self.run_case(ack=lambda a: a["pullRequest"].update(state="MERGED", autoMergeRequest=None))
        self.assertEqual((self.enables, self.disables), (1, 0))

    def test_actual_native_enable_omits_rejected_author_email(self):
        for explicit in (False, True):
            self.run_case(explicit=explicit)
            mutation = [c for c in self.commands if c[1:3] == ["api", "graphql"]
                        and any(x.startswith("query=mutation") for x in c)]
            self.assertEqual(len(mutation), 1)
            self.assertNotIn("authorEmail:", next(x for x in mutation[0] if x.startswith("query=")))
            self.assertEqual(sum(c[1:3] == ["api", "user"] for c in self.commands), 1)

    def test_account_read_failure_or_invalid_shape_blocks_mutations(self):
        for explicit in (False, True):
            with self.assertRaises(self.code["ApiError"]):
                self.run_case(explicit=explicit, account_error=True)
            self.assertEqual((self.enables, self.disables, self.direct), (0, 0, 0))
            for value in ({}, {"id": 319626568, "login": "californiantiramisu", "type": "Bot"}):
                with self.assertRaisesRegex(RuntimeError, "authenticated merge author"):
                    self.run_case(explicit=explicit, account=value)
                self.assertEqual((self.enables, self.disables, self.direct), (0, 0, 0))

    def test_gh287_immediate_states_keep_exact_protected_direct_merge(self):
        for explicit in (False, True):
            for state in ("CLEAN", "HAS_HOOKS", "UNSTABLE"):
                with self.subTest(explicit=explicit, state=state):
                    self.run_case(explicit=explicit, status=state)
                    self.assertEqual((self.enables, self.disables, self.direct), (0, 0, 1))

    def test_merge_queue_uses_enable_even_when_clean(self):
        self.run_case(status="CLEAN", queued=True)
        self.assertEqual((self.enables, self.direct), (1, 0))

    def test_missing_unknown_state_or_queue_metadata_fails_closed(self):
        for status, queued in ((None, False), ("UNKNOWN", False), ("NEW_STATE", False), ("BLOCKED", None)):
            with self.subTest(status=status, queued=queued), self.assertRaisesRegex(RuntimeError, "metadata is unavailable"):
                self.run_case(status=status, queued=queued)
            self.assertEqual((self.enables, self.disables, self.direct), (0, 0, 0))

    def test_unknown_then_known_native_or_direct_uses_only_bounded_read_retry(self):
        for explicit in (False, True):
            for known in ("BLOCKED", "CLEAN"):
                with self.subTest(explicit=explicit, known=known):
                    self.run_case(explicit=explicit, states=["UNKNOWN", known])
                    self.assertEqual(self.state_reads, 2)
                    self.assertEqual(self.retry_sleeps, [4])
                    self.assertEqual((1, 0) if known == "BLOCKED" else (0, 1), (self.enables, self.direct))

    def test_unknown_exhaustion_never_mutates_and_wait_is_twelve_seconds(self):
        for explicit in (False, True):
            with self.subTest(explicit=explicit), self.assertRaisesRegex(RuntimeError, "bounded UNKNOWN"):
                self.run_case(explicit=explicit, status="UNKNOWN")
            self.assertEqual(self.state_reads, 4)
            self.assertEqual(self.retry_sleeps, [4, 4, 4])
            self.assertEqual((self.enables, self.direct, self.disables), (0, 0, 0))

    def test_unknown_wait_rechecks_withdrawal_and_full_identity(self):
        changes = ({"labels": []}, {"isDraft": True}, {"state": "CLOSED"},
                   {"headRefOid": "new-head"}, {"baseRefName": "release"}, {"baseRefOid": "new-base"},
                   {"id": "PR_other"}, {"number": 8}, {"headRefName": "other"},
                   {"author": {"login": "4alvit"}},
                   {"headRepository": {"id": "R_other", "nameWithOwner": "other/repo"}})
        for explicit in (False, True):
            for change in changes:
                with self.subTest(explicit=explicit, change=change):
                    self.run_case(explicit=explicit, states=["UNKNOWN", "BLOCKED"],
                                  between_states=lambda p, c=change: p.update(c))
                    self.assertEqual(self.state_reads, 1)
                    self.assertEqual((self.enables, self.direct, self.disables), (0, 0, 0))

    def test_unknown_wait_preserves_new_or_replacement_request(self):
        for explicit in (False, True):
            for login in ("manual-author", "californiantiramisu"):
                with self.subTest(explicit=explicit, login=login):
                    self.run_case(explicit=explicit, states=["UNKNOWN", "BLOCKED"],
                                  between_states=lambda p, name=login: p.update(autoMergeRequest=self.request(name)))
                    self.assertEqual(self.state_reads, 1)
                    self.assertEqual((self.enables, self.direct, self.disables), (0, 0, 0))
                    self.assertEqual(self.current["autoMergeRequest"]["enabledBy"]["login"], login)

    def test_legacy_unknown_wait_rechecks_exact_original_check_fingerprint(self):
        for state in ("FAILURE", "", "SUCCESS"):
            def change(p, outcome=state):
                p["statusCheckRollup"][0].update(conclusion=outcome, name="changed-check")
            with self.subTest(state=state):
                if state == "FAILURE":
                    with self.assertRaises(self.code["CheckFailure"]):
                        self.run_case(explicit=False, states=["UNKNOWN", "BLOCKED"], between_states=change)
                else:
                    self.run_case(explicit=False, states=["UNKNOWN", "BLOCKED"], between_states=change)
                self.assertEqual(self.state_reads, 1)
                self.assertEqual((self.enables, self.direct, self.disables), (0, 0, 0))
        self.run_case(states=["UNKNOWN", "BLOCKED"],
                      between_states=lambda p: p["statusCheckRollup"][0].update(status="IN_PROGRESS", conclusion=None))
        self.assertEqual((self.state_reads, self.enables), (2, 1))

    def test_unknown_does_not_retry_graphql_transport_missing_or_invalid_metadata(self):
        for failure in ("graphql", "transport"):
            expected = RuntimeError if failure == "graphql" else self.code["ApiError"]
            with self.subTest(failure=failure), self.assertRaises(expected):
                self.run_case(status="UNKNOWN", state_error=failure)
            self.assertEqual((self.state_reads, self.retry_sleeps, self.enables, self.direct), (1, [], 0, 0))
        for status, queued in ((None, False), (True, False), ([], False), ({}, False),
                               ("NEW_STATE", False), ("UNKNOWN", None)):
            with self.subTest(status=status, queued=queued), self.assertRaisesRegex(RuntimeError, "metadata is unavailable"):
                self.run_case(status=status, queued=queued)
            self.assertEqual((self.state_reads, self.retry_sleeps, self.enables, self.direct), (1, [], 0, 0))

    def test_legacy_unknown_wait_cannot_extend_original_checked_deadline(self):
        with self.assertRaisesRegex(RuntimeError, "Legacy checked deadline expired"):
            self.run_case(explicit=False, states=["UNKNOWN", "BLOCKED"], expires_on_wait=True)
        self.assertEqual((self.state_reads, self.enables, self.direct, self.disables), (1, 0, 0, 0))
        self.assertEqual(self.retry_sleeps, [4])

    def test_unknown_resolution_never_retries_an_ambiguous_enable(self):
        for explicit in (False, True):
            with self.subTest(explicit=explicit), self.assertRaises(self.code["ApiError"]):
                self.run_case(explicit=explicit, states=["UNKNOWN", "BLOCKED"], error=True)
            self.assertEqual(self.retry_sleeps, [4])
            self.assertEqual((self.state_reads, self.enables, self.disables, self.direct), (2, 1, 0, 0))

    def test_toolkit_caller_keeps_withdrawals_independent_without_aborting_cleanup(self):
        for name in (".github/workflows/auto-merge-prs.yml", "docs/examples/auto-merge.yml"):
            caller = yaml.safe_load((WORKFLOW.parents[2] / name).read_text())
            self.assertIs(caller["concurrency"]["cancel-in-progress"], False)
            self.assertIn("github.run_id", caller["concurrency"]["group"])



STEP = yaml.safe_load(WORKFLOW.read_text())["jobs"]["auto-merge"]["steps"][1]
KEY = "TOOLKIT_AUTO_MERGE_SOURCE"
SOURCE = STEP["env"][KEY]
PREFIX = "python3 -I - <<'PY'\n"
assert STEP["run"].startswith(PREFIX)
assert STEP["run"].endswith("\nPY\n")
WRAPPER = STEP["run"][len(PREFIX) : -3]


class SourceTransportTests(unittest.TestCase):
    """Check real interpreter entry semantics and fail-closed transport boundaries."""

    def run_payload(self, payload=None):
        # No credentials or arbitrary inherited process environment enter this child.
        env = {"PATH": os.defpath, "TRANSPORT_SENTINEL": "preserved"}
        if payload is not None:
            env[KEY] = payload
        return subprocess.run(
            [sys.executable, "-I", "-"],
            input=WRAPPER,
            text=True,
            capture_output=True,
            env=env,
            timeout=5,
            check=False,
        )

    def test_original_source_loads_after_environment_is_removed(self):
        namespace = {"__name__": "workflow_under_test", "__file__": "<stdin>"}
        with patch.dict(os.environ, {KEY: SOURCE}):
            # pylint: disable-next=exec-used
            exec(compile(WRAPPER, "<stdin>", "exec"), namespace)  # noqa: S102
            self.assertNotIn(KEY, os.environ)
        self.assertTrue(callable(namespace["main"]))
        self.assertEqual(namespace["main"].__code__.co_filename, "<stdin>")
        self.assertEqual(namespace["__name__"], "workflow_under_test")

    def test_real_stdin_entry_runs_once_and_does_not_leak_source_to_child(self):
        payload = """import json, os, subprocess, sys
if __name__ == '__main__':
    child = subprocess.check_output([sys.executable, '-I', '-c',
        "import os; print(os.environ.get('TOOLKIT_AUTO_MERGE_SOURCE', 'absent'))"], text=True)
    print(json.dumps({'name': __name__, 'file': __file__, 'argv': sys.argv,
        'isolated': sys.flags.isolated, 'source_present': 'TOOLKIT_AUTO_MERGE_SOURCE' in os.environ,
        'child': child.strip(), 'sentinel': os.environ.get('TRANSPORT_SENTINEL')}))
"""
        # Exercise the environment transport with the same size as the real payload.
        payload += "#" + "x" * (len(SOURCE.encode()) - len(payload.encode()) - 2) + "\n"
        self.assertEqual(len(payload.encode()), len(SOURCE.encode()))
        result = self.run_payload(payload)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertEqual(json.loads(result.stdout), {
            "name": "__main__", "file": "<stdin>", "argv": ["-"],
            "isolated": 1, "source_present": False, "child": "absent", "sentinel": "preserved",
        })

    def test_missing_payload_fails_without_executing_code(self):
        result = self.run_payload()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("KeyError", result.stderr)

    def test_malformed_payload_compiles_before_any_statement_executes(self):
        result = self.run_payload("print('UNEXPECTED_EXECUTION')\nif:\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("SyntaxError", result.stderr)

    def test_runtime_failure_propagates_without_replay(self):
        result = self.run_payload("print('ONCE', flush=True)\nraise RuntimeError('fixed-test-error')\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "ONCE\n")
        self.assertIn("RuntimeError", result.stderr)



if __name__ == "__main__":
    unittest.main()


class NativeAutoMergeTests(AutoMergeTests):
    """The optional native mode delegates waiting only to verified branch rules."""

    def run_native(self, snapshots, rules=None, environment=None):
        """Run native mode with effective branch rules provided by the API fixture."""
        if rules is None:
            rules = [
                {
                    "type": "required_status_checks",
                    "parameters": {
                        "strict_required_status_checks_policy": True,
                        "required_status_checks": [{"context": "CI gate"}],
                    },
                }
            ]
        import json  # pylint: disable=import-outside-toplevel

        transport = unittest.mock.Mock(
            side_effect=lambda *args: (
                json.dumps(rules) if "/rules/branches/" in args[1] else "true" if args[-1] == ".allow_auto_merge" else "main"
            )
        )
        # A request that stands is not a merge: it is handed to the bounded wait,
        # which owns the merge and the verdict. NativeSettlementTests executes it.
        self.settle = unittest.mock.Mock()
        with (
            patch.dict(
                os.environ,
                self.environment | {"NATIVE_AUTO_MERGE": "true"} | (environment or {}),
            ),
            patch.dict(
                self.code,
                {
                    "snapshot": unittest.mock.Mock(side_effect=snapshots),
                    "gh": transport,
                    "await_native_merge": self.settle,
                },
            ),
            patch("time.sleep"),
            patch("time.monotonic", return_value=0),
        ):
            self.code["main"]()
        return transport.call_args_list

    def test_a_pending_gate_is_named_and_never_reported_as_done(self):
        """A standing request is handed to the wait, not reported as a merge.

        Native mode delegates the merge to GitHub, and a green `Auto Merge` is
        read everywhere as "merged". So the request is the end of this function,
        never the end of the run: `await_native_merge` owns the outcome and
        names whatever still blocks the head.
        """
        calls = self.run_native([pr(state="PENDING"), pr(state="PENDING")])
        self.assertIn("--auto", calls[-1].args)
        self.assertEqual(calls[-1].args[-2:], ("--match-head-commit", "abc"))
        self.assertNotIn("--admin", calls[-1].args)
        self.settle.assert_called_once()
        self.assertIn("CI gate", self.settle.call_args.args[-1])

    def test_missing_or_relaxed_protection_fails_closed(self):
        """A native request requires strict protected status checks."""
        snapshot = pr()
        for parameters in (
            {},
            {"strict_required_status_checks_policy": True},
            {
                "strict_required_status_checks_policy": False,
                "required_status_checks": [{"context": "CI gate"}],
            },
        ):
            with (
                self.subTest(parameters=parameters),
                self.assertRaisesRegex(RuntimeError, "strict protected"),
            ):
                self.run_native(
                    [snapshot],
                    [{"type": "required_status_checks", "parameters": parameters}],
                )

    def test_additional_check_must_be_protected(self):
        """Explicit external requirements cannot remain unprotected."""
        snapshots = [pr()]
        with self.assertRaisesRegex(RuntimeError, "every required check"):
            self.run_native(snapshots, environment={"REQUIRED_CHECKS": "Extra review"})

    def test_head_race_does_not_merge(self):
        """A concurrent commit prevents a stale native request."""
        calls = self.run_native([pr(), pr(head="new")])
        self.assertFalse(any("merge" in call.args for call in calls))

    def test_label_removal_disables_pending_request(self):
        """Withdraw authorization when the opt-in label is removed."""
        withdrawn = pr() | {"labels": [], "autoMergeRequest": existing_request()}
        opted_in = pr() | {"autoMergeRequest": existing_request()}
        for snapshots in ([withdrawn, withdrawn], [opted_in, withdrawn, withdrawn]):
            with event_environment(removal_event()) as environment:
                calls = self.run_native(snapshots, environment=environment)
                self.assertIn("--disable-auto", calls[-1].args)
                self.assertFalse(any("--auto" in call.args for call in calls))

    def test_native_revalidation_does_not_cancel_a_replaced_request(self):
        """Bind native-mode cancellation to the earlier eligible request observation."""
        for original in (None, existing_request()):
            opted_in = pr() | {"autoMergeRequest": original}
            newer = pr() | {"isDraft": True, "autoMergeRequest": {"enabledAt": "2026-10-31T12:02:00Z"}}
            with self.subTest(original=original), event_environment(removal_event()) as environment:
                calls = self.run_native([opted_in, newer, newer], environment=environment)
                self.assertFalse(any("merge" in call.args for call in calls))

    def test_native_initial_ineligible_stale_positive_event_preserves_manual_request(self):
        """Prevent a stale positive wakeup from claiming a later manual request."""
        for action in ("opened", "labeled", "edited"):
            for change in ({"isDraft": True}, {"baseRefName": "other"}):
                value = pr() | change | {"autoMergeRequest": {"enabledAt": "2026-10-31T12:02:00Z"}}
                event = removal_event() | {"action": action}
                event["pull_request"]["base"]["ref"] = value["baseRefName"]
                with self.subTest(action=action, change=change), event_environment(event) as environment:
                    calls = self.run_native([value, value], environment=environment)
                    self.assertFalse(any("merge" in call.args for call in calls))

    def test_untrusted_author_never_enables_native_merge(self):
        """Native mode retains the shared trusted-author boundary."""
        calls = self.run_native([pr("stranger")])
        self.assertFalse(any("merge" in call.args for call in calls))


class NativeSettlementTests(unittest.TestCase):
    """A native request is the merge's beginning, never a merge that happened.

    The reusable workflow's native mode asks GitHub to merge a head and then
    returns. Its conclusion used to be success at that point, so a green
    `Auto Merge` stood for "a request was accepted" - the reading every later
    operator takes as "this merged". On 2026-12-18 that reading hid nine pull
    requests whose required gate could never start: their control lane's tiers
    queued forever behind a spent provider, and each one carried a green
    `Auto Merge` beside a blocked head.
    """

    setUp = AutoMergeTests.setUp

    def settle(self, snapshots, environment=None, jobs=None):
        """Run the wait with a transport that answers job reads and mutations."""
        jobs = jobs or {}
        def answer(*args):
            if args[:2] == ("api", "user"):
                return json.dumps({"id": 123456, "login": "merge-account", "type": "User"})
            if args[:1] == ("api",) and args[1] in jobs:
                return jobs[args[1]]
            return ""

        transport = unittest.mock.Mock(side_effect=answer)
        self.snapshots = unittest.mock.Mock(side_effect=list(snapshots))
        sleeps = []
        with (
            patch.dict(os.environ, self.environment | (environment or {})),
            patch.dict(self.code, {"gh": transport, "snapshot": self.snapshots,
                                   "merge_author_email": self.real_merge_author_email}),
            patch("time.sleep", side_effect=lambda seconds: sleeps.append(seconds)),
            patch("time.monotonic", return_value=0),
        ):
            return self.code["await_native_merge"]("example/repo", 7, "main",
                                                   {"californiantiramisu"}, "squash",
                                                   {"CI gate"}), transport, sleeps

    @staticmethod
    def blocked(check_name="CI", conclusion="PENDING", job=None):
        """A head whose merge state is held by one check."""
        value = pr() | {"mergeStateStatus": "BLOCKED"}
        check = value["statusCheckRollup"][0]
        check.update(name=check_name)
        if conclusion == "PENDING":
            check.pop("conclusion", None)
            check["status"] = "IN_PROGRESS"
        else:
            check.update(status="COMPLETED", conclusion=conclusion)
        if job:
            check["detailsUrl"] = "https://github.com/example/repo/actions/runs/123/job/9"
        return value

    def test_a_merge_github_performed_ends_the_run_green(self):
        """Success is the observation of the merge, not of the request."""
        _, transport, sleeps = self.settle([pr() | {"state": "MERGED"}])
        self.assertEqual([call.args[:2] for call in transport.call_args_list
                          if call.args[:2] == ("pr", "merge")], [])
        self.assertEqual(sleeps, [])

    def test_a_queued_check_with_no_runner_fails_at_once_and_is_named(self):
        """A check that cannot start will never turn green; waiting is the lie."""
        starved = {"status": "queued", "runner_name": "",
                   "started_at": "2026-12-18T00:00:00Z"}
        jobs = {"repos/example/repo/actions/jobs/9": json.dumps(starved)}
        with self.assertRaisesRegex(RuntimeError, "no runner"):
            self.settle([self.blocked(job=True)], jobs=jobs)
        self.assertEqual(self.snapshots.call_count, 1)

    def test_the_deadline_names_every_check_that_still_holds_the_head(self):
        """A bounded wait ends with the checks it was waiting for, not a hang."""
        running = {"status": "in_progress", "runner_name": "GitHub Actions 42",
                   "started_at": "2026-12-18T00:00:00Z"}
        jobs = {"repos/example/repo/actions/jobs/9": json.dumps(running)}
        with self.assertRaisesRegex(RuntimeError, "CI gate"):
            self.settle([self.blocked(job=True)], environment={"NATIVE_SETTLE_MINUTES": "0"},
                        jobs=jobs)

    def test_a_missing_required_check_is_named_even_when_every_observed_check_ran(self):
        """A gate that never appeared is the estate's usual block, so say so."""
        value = self.blocked(conclusion="SUCCESS")
        with self.assertRaisesRegex(RuntimeError, "CI gate"):
            self.settle([value], environment={"NATIVE_SETTLE_MINUTES": "0"})

    def test_a_head_behind_the_default_branch_is_named_as_the_reason(self):
        """Strict required checks need an up-to-date head, and no merge advances it."""
        behind = self.blocked(conclusion="SUCCESS") | {"mergeStateStatus": "BEHIND"}
        with self.assertRaisesRegex(RuntimeError, "behind the default branch"):
            self.settle([behind], environment={"NATIVE_SETTLE_MINUTES": "0"})

    def test_the_head_is_merged_directly_once_the_merge_state_allows_it(self):
        """Waiting ends the moment the protections stop holding the head."""
        values = [self.blocked(), pr() | {"mergeStateStatus": "CLEAN"}]
        _, transport, _ = self.settle(values, environment={"NATIVE_SETTLE_MINUTES": "15"})
        merges = [call.args for call in transport.call_args_list
                  if call.args[:2] == ("pr", "merge")]
        self.assertEqual(len(merges), 1)
        self.assertEqual(merges[0][-2:], ("--match-head-commit", "abc"))
        self.assertNotIn("--admin", merges[0])


class ReviewedMergeTests(unittest.TestCase):
    """Opt-in merging requires independent current-head review and exact green checks."""

    def setUp(self):
        """Load the same workflow while declaring the dynamically populated namespace."""
        self.code = {}
        AutoMergeTests.setUp(self)

    run_workflow = AutoMergeTests.run_workflow

    @staticmethod
    def reviewed(head="abc", state="SUCCESS"):
        """Include the paginated REST review metadata used by the strict mode."""
        return pr(author="4alvit", head=head, state=state) | {
            "isCrossRepository": False,
            "reviewHistory": [
                {
                    "id": 1,
                    "user": {"login": "californiantiramisu"},
                    "state": "APPROVED",
                    "commit_id": head,
                }
            ],
        }

    def run_reviewed(self, snapshots, **environment):
        """Run the shared workflow in explicitly opted-in reviewed mode."""
        return self.run_workflow(
            snapshots,
            {"REVIEWED_MERGE": "true", "REQUIRED_CHECKS": "CI", **environment},
        )

    def test_green_reviewed_head_merges_without_queued_request(self):
        """The immutable head is guarded and no unprotected auto request is left behind."""
        ready = self.reviewed()
        calls = self.run_reviewed([ready, ready, ready])
        self.assertEqual(calls[-1].args[:2], ("pr", "merge"))
        self.assertEqual(calls[-1].args[-2:], ("--match-head-commit", "abc"))
        self.assertNotIn("--auto", calls[-1].args)
        self.assertNotIn("--admin", calls[-1].args)

    def test_required_checks_must_succeed_never_skip_or_neutral(self):
        """A skipped mandatory job cannot masquerade as completed validation."""
        check = self.code["checked_snapshot"]
        for state in ("SKIPPED", "NEUTRAL", "PENDING"):
            with self.subTest(state=state):
                self.assertFalse(
                    check(self.reviewed(state=state), {"CI"}, "123", True)[0]
                )
        self.assertFalse(check(self.reviewed(), {"Missing"}, "123", True)[0])
        duplicated = self.reviewed()
        duplicated["statusCheckRollup"].append(
            attempt("CI", "Other validation", 125, "59", "SKIPPED")
        )
        self.assertFalse(check(duplicated, {"CI"}, "123", True)[0])

    def test_only_independent_trusted_current_head_approval_qualifies(self):
        """Self, stranger, dismissed, missing and stale approvals never qualify."""
        ready = self.reviewed()
        original = ready["reviewHistory"][0]
        for patching in (
            {"user": {"login": "4alvit"}},
            {"user": {"login": "stranger"}},
            {"user": None},
            {"state": "DISMISSED"},
            {"state": "COMMENTED"},
            {"commit_id": "old"},
        ):
            with self.subTest(patching=patching):
                response = ready | {"reviewHistory": [original | patching]}
                self.assertFalse(self.code["review_state"](response)[0])
        self.assertFalse(self.code["review_state"](ready | {"reviewHistory": []})[0])

    def test_changes_requested_blocks_even_with_another_approval(self):
        """Comments do not erase an outstanding changes request or approval."""
        ready = self.reviewed()
        blocked = ready | {
            "reviewHistory": ready["reviewHistory"]
            + [
                {
                    "id": 2,
                    "user": {"login": "reviewer"},
                    "state": "CHANGES_REQUESTED",
                    "commit_id": "old",
                },
                {
                    "id": 3,
                    "user": {"login": "reviewer"},
                    "state": "COMMENTED",
                    "commit_id": "abc",
                },
            ]
        }
        self.assertFalse(self.code["review_state"](blocked)[0])
        blocked["reviewHistory"].append(
            {
                "id": 4,
                "user": {"login": "reviewer"},
                "state": "DISMISSED",
                "commit_id": "abc",
            }
        )
        self.assertTrue(self.code["review_state"](blocked)[0])

    def test_approval_removal_in_final_refresh_cannot_merge(self):
        """Review state participates in both stability and the final refresh."""
        ready = self.reviewed()
        withdrawn = ready | {"reviewHistory": []}
        closed = withdrawn | {"state": "CLOSED"}
        calls = self.run_reviewed([ready, ready, withdrawn, closed])
        self.assertFalse(any(call.args[:2] == ("pr", "merge") for call in calls))

    def test_changed_head_requires_new_approval_and_stability(self):
        """A new commit with an old approval waits until an independent new review."""
        old = self.reviewed()
        stale_review = old | {"headRefOid": "new"}
        ready = self.reviewed(head="new")
        calls = self.run_reviewed([old, old, stale_review, ready, ready, ready])
        self.assertEqual(calls[-1].args[-1], "new")

    def test_forks_and_unknown_repository_identity_never_merge(self):
        """The shared helper also enforces the caller's no-forks boundary."""
        for cross in (True, None):
            calls = self.run_reviewed([self.reviewed() | {"isCrossRepository": cross}])
            self.assertEqual(len(calls), 1)

    def test_requires_checks_and_disallows_conflicting_native_mode(self):
        """There is no strict mode with an empty validation contract."""
        for environment in ({"REQUIRED_CHECKS": ""}, {"NATIVE_AUTO_MERGE": "true"}):
            with self.assertRaisesRegex(RuntimeError, "explicit checks"):
                self.run_reviewed([], **environment)

    def test_reviews_are_loaded_from_every_page_without_repository_checkout(self):
        """An old changes request on another API page is not silently truncated."""
        import json  # pylint: disable=import-outside-toplevel

        first = self.reviewed()["reviewHistory"][0]
        old = {
            "id": 0,
            "user": {"login": "reviewer"},
            "state": "CHANGES_REQUESTED",
            "commit_id": "old",
        }
        transport = unittest.mock.Mock(
            side_effect=[json.dumps(pr()), json.dumps([[old], [first]])]
        )
        with patch.dict(self.code, {"gh": transport}):
            result = self.code["snapshot"]("example/repo", "7", reviewed=True)
        self.assertEqual(result["reviewHistory"], [old, first])
        self.assertFalse(self.code["review_state"](result)[0])
        self.assertIn("--paginate", transport.call_args_list[-1].args)
        self.assertIn("--slurp", transport.call_args_list[-1].args)


class SinglePassReviewedTests(unittest.TestCase):
    """Exercise wakeups, API identities and races without occupying a runner."""

    setUp = ReviewedMergeTests.setUp
    HEAD = "a" * 40
    BASE = "b" * 40

    @classmethod
    def ready(cls):
        """A same-repository, current-base branch with a current-head approval."""
        value = ReviewedMergeTests.reviewed(head=cls.HEAD)
        value["baseRefOid"] = cls.BASE
        value["mergeStateStatus"] = "CLEAN"
        value["statusCheckRollup"][1]["__typename"] = "CheckRun"
        return value

    @staticmethod
    def candidate(number=7):
        """REST candidate discovery is separate from authoritative snapshots."""
        return {
            "number": number,
            "draft": False,
            "base": {"ref": "main"},
            "head": {"repo": {"full_name": "example/repo"}},
            "user": {"login": "4alvit"},
            "labels": [{"name": "automerge"}],
        }

    def run_once(
        self,
        snapshots,
        *,
        pages=None,
        event=None,
        environment=None,
        runs=None,
        jobs=None,
        check_runs=None,
        compare=None,
        base_refs=None,
        failure=None,
        failure_after_merge=False,
        rejected_merges=(),
        author_read_failure=False,
        missing=(),
    ):
        """Mock only metadata transport; execute the actual main and merge decision."""
        import json  # pylint: disable=import-outside-toplevel

        current = {}
        rejected_write_seen = False
        values = (
            {number: iter(items) for number, items in snapshots.items()}
            if isinstance(snapshots, dict)
            else iter(snapshots)
        )
        branch_refs = iter(base_refs) if base_refs is not None else None

        def read_snapshot(*_args, **_kwargs):
            current.clear()
            sequence = values[int(_args[1])] if isinstance(values, dict) else values
            current.update(copy.deepcopy(next(sequence)))
            return copy.deepcopy(current)

        def transport(*args):
            nonlocal rejected_write_seen
            if args == ("api", "repos/example/repo", "--jq", ".default_branch"):
                return "main"
            if args[:2] == ("api", "rate_limit"):
                return json.dumps({"limit": 5000, "remaining": 4999, "reset": 0})
            if args[:2] == ("run", "rerun"):
                return ""
            if args[:2] == ("pr", "merge"):
                if int(args[2]) in rejected_merges:
                    rejected_write_seen = True
                    raise self.code["ApiError"](
                        f"gh {' '.join(args)} failed: HTTP 405: Pull Request is not mergeable", 405)
                return ""
            if args[:2] == ("api", "user") and author_read_failure:
                raise self.code["ApiError"](
                    f"gh {' '.join(args)} failed: HTTP 500: Server Error", 500)
            endpoint = next(item for item in args if item.startswith("repos/"))
            if any(item in endpoint for item in missing):
                raise self.code["ApiError"](
                    f"gh api {endpoint} failed: HTTP 404: Not Found", 404)
            if failure and failure in endpoint and (
                not failure_after_merge or rejected_write_seen
            ):
                raise RuntimeError("API/authentication failed")
            if endpoint == "repos/example/repo/git/ref/heads/main":
                return next(branch_refs) if branch_refs is not None else self.BASE
            if "/actions/runs/" in endpoint:
                number = int(endpoint.rsplit("/", 1)[1])
                return json.dumps(
                    (runs or {}).get(
                        number,
                        {
                            "id": number,
                            "workflow_id": 10,
                            "repository": {"full_name": "example/repo"},
                        },
                    )
                )
            if "/actions/jobs/" in endpoint:
                number = int(endpoint.rsplit("/", 1)[1])
                return json.dumps(
                    (jobs or {}).get(
                        number,
                        {
                            "id": number,
                            "run_id": 123,
                            "name": "Auto Merge",
                            "check_run_url": "https://api.github.com/repos/example/repo/check-runs/42",
                        },
                    )
                )
            if "/check-runs?" in endpoint:
                checks = (
                    check_runs
                    if check_runs is not None
                    else [
                        {
                            "name": "Auto Merge",
                            "app": {"slug": "github-actions"},
                            "details_url": own_check()["detailsUrl"],
                            "head_sha": current["headRefOid"],
                            "url": "https://api.github.com/repos/example/repo/check-runs/42",
                        }
                    ]
                )
                return json.dumps([{"check_runs": checks}])
            if "/compare/" in endpoint:
                return compare if compare is not None else current["baseRefOid"]
            if endpoint.endswith("/pulls?state=open&per_page=100"):
                return json.dumps(pages if pages is not None else [[self.candidate()]])
            raise AssertionError(f"Unexpected API call: {args}")

        env = (
            self.environment
            | {
                "PR_NUMBER": "",
                "REVIEWED_MERGE": "true",
                "REVIEWED_SINGLE_PASS": "true",
                "REQUIRED_CHECKS": "CI",
                "GITHUB_EVENT_NAME": "workflow_run",
                "GITHUB_EVENT_PATH": "/test/event.json",
                "GITHUB_SERVER_URL": "https://github.com",
            }
            | (environment or {})
        )
        payload = (
            event
            if event is not None
            else {"repository": {"full_name": "example/repo"}}
        )
        mocked = unittest.mock.Mock(side_effect=transport)
        with (
            patch.dict(os.environ, env, clear=True),
            patch.dict(self.code, {"snapshot": read_snapshot, "gh": mocked}),
            patch(
                "builtins.open", unittest.mock.mock_open(read_data=json.dumps(payload))
            ),
            patch("time.sleep") as sleep,
        ):
            try:
                self.code["main"]()
            finally:
                self.last_calls = mocked.call_args_list
                sleep.assert_not_called()
        return mocked.call_args_list

    @staticmethod
    def merges(calls):
        """Select only actual merge mutations from read-only API calls."""
        return [call.args for call in calls if call.args[:2] == ("pr", "merge")]

    def test_default_branch_wakeups_need_no_own_check_or_pr_number(self):
        """Completion/cron events evaluate current state even for an old event head."""
        ready = self.ready()
        ready["statusCheckRollup"] = ready["statusCheckRollup"][:1]
        for event_name in ("workflow_run", "schedule", "status", "pull_request_review"):
            with self.subTest(event=event_name):
                calls = self.run_once(
                    [ready] * 3,
                    environment={"GITHUB_EVENT_NAME": event_name},
                    event={
                        "repository": {"full_name": "example/repo"},
                        "workflow_run": {"head_sha": "old", "pull_requests": []},
                    },
                )
                self.assertEqual(len(self.merges(calls)), 1)
                self.assertEqual(
                    self.merges(calls)[0][-2:], ("--match-head-commit", self.HEAD)
                )
                self.assertNotIn("--admin", self.merges(calls)[0])
                self.assertNotIn("--auto", self.merges(calls)[0])

    def test_main_wires_separate_official_reviewer_options(self):
        """The two flags allow only their configured author through the full gate."""
        for author, flag in (
            ("dependabot[bot]", "ALLOW_DEPENDABOT_ACTIONS_REVIEW"),
            ("californiantiramisu", "ALLOW_OWNED_BOT_ACTIONS_REVIEW"),
        ):
            with self.subTest(author=author):
                value = self.ready()
                value["author"] = {"login": author, "is_bot": True}
                value["reviewHistory"][0]["user"] = {
                    "login": "github-actions[bot]",
                    "type": "Bot",
                }
                pages = [[self.candidate() | {"user": {"login": author}}]]
                env = {"PR_AUTHORS": author}
                self.assertFalse(
                    self.merges(self.run_once([value], pages=pages, environment=env))
                )
                self.assertEqual(
                    len(
                        self.merges(
                            self.run_once(
                                [value] * 3,
                                pages=pages,
                                environment=env | {flag: "true"},
                            )
                        )
                    ),
                    1,
                )

    def test_purged_run_or_job_is_not_our_check(self):
        """A deleted run leaves a stale check URL; it must not fail the whole run."""
        value = self.ready()
        value["statusCheckRollup"][1].update(
            status="COMPLETED",
            conclusion="SUCCESS",
            detailsUrl="https://github.com/example/repo/actions/runs/456/job/4",
        )
        for missing in ("/actions/runs/456", "/actions/jobs/4"):
            with self.subTest(missing=missing):
                calls = self.run_once([value] * 3, missing={missing})
                self.assertEqual(len(self.merges(calls)), 1)

    def test_cancelled_same_workflow_job_is_excluded_by_verified_identity(self):
        """An earlier cancelled orchestration job cannot deadlock future wakeups."""
        ready = self.ready()
        ready["statusCheckRollup"][1].update(status="COMPLETED", conclusion="CANCELLED")
        self.assertEqual(len(self.merges(self.run_once([ready] * 3))), 1)

    def test_pending_failed_and_skipped_checks_defer_without_sleep(self):
        """Incomplete and failed validation frees the sole metadata runner normally."""
        for state in ("PENDING", "FAILURE", "SKIPPED", "NEUTRAL"):
            with self.subTest(state=state):
                value = self.ready()
                value["statusCheckRollup"][0]["conclusion"] = state
                self.assertFalse(self.merges(self.run_once([value])))

    def test_cancelled_only_red_does_not_hold_the_merge_and_is_never_a_pass(self):
        """terraform-synology-alvit#61: the absence is named, and the green decides.

        Alvit's rule: a check that never evaluated must not hold a merge. It is
        still never counted as a pass - it is carried as an absence, so the merge
        is the other checks' verdict, not this check's.
        """
        value = self.ready()
        value["statusCheckRollup"] = [dict(SONAR_CANCELLED)] + value["statusCheckRollup"]
        calls = self.run_once([value] * 3)
        self.assertEqual(len(self.merges(calls)), 1)
        self.assertNotIn("check failed", str(calls))
        ready, _checks, absent = self.code["check_state"](value, {"CI"}, "123", "example/repo")
        self.assertTrue(ready)
        self.assertEqual(
            {identity[1] for identity in absent}, {"SonarCloud Code Analysis"})

    def test_rerequested_cancellation_is_asked_for_the_record_and_not_counted(self):
        """A starved run is asked to run again; its absence never stands in for a verdict.

        The request still goes out, so the record eventually carries a verdict;
        the merge rests on the checks that did report.
        """
        value = self.ready()
        value["statusCheckRollup"] = [dict(STARVED_TIER_CANCELLED)] + value[
            "statusCheckRollup"
        ]
        calls = self.run_once(
            [value] * 3,
            runs={STARVED_TIER_RUN: STARVED_TIER_RUN_RECORD},
            jobs={STARVED_TIER_JOB: STARVED_TIER_JOB_RECORD},
        )
        self.assertIn(
            ("run", "rerun", str(STARVED_TIER_RUN), "--failed"),
            [call.args for call in calls],
        )
        self.assertEqual(len(self.merges(calls)), 1)

    def test_cancelled_and_missing_checks_are_named_instead_of_silently_deferred(self):
        """Neither a cancellation nor an absent producer may end a pass quietly green."""
        cancelled = self.ready()
        cancelled["statusCheckRollup"][0]["conclusion"] = "CANCELLED"
        with self.assertRaisesRegex(RuntimeError, "no verdict"):
            self.run_once([cancelled])
        self.assertEqual(self.merges(self.last_calls), [])
        with self.assertRaisesRegex(RuntimeError, "validation context is missing"):
            self.run_once(
                [self.ready()],
                environment={
                    "REQUIRED_CHECKS": "Missing",
                    "TOOLKIT_MISSING_CONTEXT_GRACE_SECONDS": "0",
                },
            )
        self.assertEqual(self.merges(self.last_calls), [])

    def test_every_candidate_page_is_processed_after_an_unready_pr(self):
        """Events coalesce safely because one failed PR cannot hide a later ready PR."""
        failed = self.ready()
        failed["statusCheckRollup"][0]["conclusion"] = "FAILURE"
        calls = self.run_once(
            [failed, self.ready(), self.ready(), self.ready()],
            pages=[[self.candidate()], [self.candidate(8)]],
        )
        self.assertEqual(self.merges(calls)[0][2], "8")
        listing = next(call for call in calls if "/pulls?" in " ".join(call.args))
        self.assertIn("--paginate", listing.args)
        self.assertIn("--slurp", listing.args)

    def test_rejected_merge_does_not_starve_later_pr_but_still_fails_the_run(self):
        """An unexplained CLEAN rejection remains red after later candidates are checked."""
        snapshots = [self.ready()] * 7
        pages = [[self.candidate(), self.candidate(8)]]
        with self.assertRaisesRegex(RuntimeError, r"#7 \(gh pr merge .* HTTP 405: Pull Request is not mergeable\)"):
            self.run_once(snapshots, pages=pages, rejected_merges=(7,))
        self.assertEqual([call[2] for call in self.merges(self.last_calls)], ["7", "8"])
        self.assertEqual(
            sum("/compare/" in " ".join(call.args) for call in self.last_calls), 7
        )

    def test_protected_merge_states_wait_and_do_not_starve_a_ready_pr(self):
        """Known non-CLEAN GitHub states defer a PR while later candidates remain usable."""
        blocked = self.ready() | {"mergeStateStatus": "BLOCKED"}
        ready = self.ready()
        calls = self.run_once(
            {7: [blocked, blocked, blocked], 8: [ready, ready, ready]},
            pages=[[self.candidate(), self.candidate(8)]],
        )
        self.assertEqual([call[2] for call in self.merges(calls)], ["8"])
        for state in (
            "BLOCKED", "BEHIND", "DIRTY", "UNKNOWN", "DRAFT"
        ):
            with self.subTest(state=state):
                value = self.ready() | {"mergeStateStatus": state}
                self.assertFalse(self.merges(self.run_once([value] * 3)))

    def test_missing_or_unrecognized_merge_state_fails_closed(self):
        """The reviewer must not merge if GitHub omitted or changed the state field."""
        for value in (
            self.ready() | {"mergeStateStatus": None},
            self.ready() | {"mergeStateStatus": "FUTURE_STATE"},
            {key: item for key, item in self.ready().items() if key != "mergeStateStatus"},
        ):
            with self.subTest(state=value.get("mergeStateStatus")):
                with self.assertRaisesRegex(RuntimeError, "merge-state metadata"):
                    self.run_once([value] * 3)
                self.assertFalse(self.merges(self.last_calls))

    def test_clean_hooks_and_unstable_states_allow_only_the_verified_check_gate(self):
        """CLEAN/HAS_HOOKS/UNSTABLE are eligible only after the real check and review gate."""
        for state in ("CLEAN", "HAS_HOOKS", "UNSTABLE"):
            with self.subTest(state=state):
                ready = self.ready() | {"mergeStateStatus": state}
                self.assertEqual(len(self.merges(self.run_once([ready] * 3))), 1)
        failing = self.ready() | {"mergeStateStatus": "UNSTABLE"}
        failing["statusCheckRollup"][0]["conclusion"] = "FAILURE"
        self.assertFalse(self.merges(self.run_once([failing] * 3)))

    def test_protection_race_after_rejected_write_defers_then_processes_next_pr(self):
        """A fresh blocked state defers one rejected write without retrying or starving peers."""
        initial = self.ready()
        blocked = initial | {"mergeStateStatus": "BLOCKED"}
        ready = self.ready()
        calls = self.run_once(
            {7: [initial, initial, initial, blocked], 8: [ready, ready, ready]},
            pages=[[self.candidate(), self.candidate(8)]],
            rejected_merges=(7,),
        )
        self.assertEqual([call[2] for call in self.merges(calls)], ["7", "8"])
        self.assertEqual(sum(call[2] == "7" for call in self.merges(calls)), 1)

    def test_reconciliation_read_failure_after_rejected_write_still_fails(self):
        """Auth/read failures after a write error are not converted to queue deferrals."""
        snapshots = [self.ready()] * 4
        with self.assertRaisesRegex(RuntimeError, "API/authentication"):
            self.run_once(
                snapshots,
                rejected_merges=(7,),
                failure="/compare/",
                failure_after_merge=True,
            )
        self.assertEqual(len(self.merges(self.last_calls)), 1)

    def test_author_identity_read_failure_is_not_reconciled_as_policy_change(self):
        """A failed account read stays red even if the next snapshot would be blocked."""
        blocked = self.ready() | {"mergeStateStatus": "BLOCKED"}
        with patch.dict(self.code, {"merge_author_email": self.real_merge_author_email}):
            snapshots = {7: [self.ready(), self.ready(), self.ready(), blocked]}
            with self.assertRaises(self.code["ApiError"]):
                self.run_once(snapshots, author_read_failure=True)
        self.assertFalse(self.merges(self.last_calls))
        self.assertEqual(sum("/compare/" in " ".join(call.args) for call in self.last_calls), 3)

    def test_historical_pr_base_does_not_hide_a_behind_candidate(self):
        """A green reviewed PR must include actual main, not only its old PR base."""
        behind = self.ready() | {"mergeStateStatus": "BEHIND"}
        calls = self.run_once(
            [behind] * 3,
            base_refs=["c" * 40],
            compare=self.BASE,
        )
        self.assertFalse(self.merges(calls))
        comparison = next(call for call in calls if "/compare/" in " ".join(call.args))
        self.assertIn(f"/compare/{'c' * 40}...{self.HEAD}", comparison.args[1])

    def test_behind_candidate_does_not_fail_or_starve_the_ready_candidate(self):
        """Expected outdated ancestry is skipped while a later page still merges."""
        behind = self.ready() | {"mergeStateStatus": "BEHIND"}
        ready = self.ready() | {"baseRefOid": "c" * 40}
        calls = self.run_once(
            {7: [behind] * 3, 8: [ready] * 3},
            pages=[[self.candidate()], [self.candidate(8)]],
            base_refs=["c" * 40] * 4,
        )
        self.assertEqual([call[2] for call in self.merges(calls)], ["8"])

    def test_actual_base_advances_before_final_read_without_changing_pr_base(self):
        """Three stable PR-base values cannot mask a new default branch commit."""
        calls = self.run_once(
            [self.ready()] * 3,
            base_refs=[self.BASE, self.BASE, "c" * 40],
        )
        self.assertFalse(self.merges(calls))

    def test_unstable_own_failed_orchestration_check_does_not_block_ready_source(self):
        """Provider UNSTABLE is not a substitute for verified product-check state."""
        ready = self.ready() | {"mergeStateStatus": "UNSTABLE"}
        ready["statusCheckRollup"][1].update(status="COMPLETED", conclusion="FAILURE")
        self.assertEqual(len(self.merges(self.run_once([ready] * 3))), 1)

    def test_missing_or_malformed_actual_branch_identity_fails_closed(self):
        """A denied or incomplete branch-ref response cannot authorize a merge."""
        for value in ("", "null", "main", "c" * 39):
            with self.subTest(value=value):
                snapshots = [self.ready()] * 3
                with self.assertRaisesRegex(RuntimeError, "default branch identity"):
                    self.run_once(snapshots, base_refs=[value])
                self.assertFalse(self.merges(self.last_calls))

    def test_read_failure_aborts_before_attempting_any_candidate_merge(self):
        """Continuing after write rejection never hides a read or authentication error."""
        snapshots = [self.ready()] * 6
        pages = [[self.candidate(), self.candidate(8)]]
        with self.assertRaisesRegex(RuntimeError, "API/authentication"):
            self.run_once(snapshots, pages=pages, failure="/compare/")
        self.assertFalse(self.merges(self.last_calls))
        self.assertEqual(
            sum("/compare/" in " ".join(call.args) for call in self.last_calls), 1
        )

    def test_current_base_is_required_before_first_observation_and_merge(self):
        """A stable but outdated branch must be updated and revalidated first."""
        self.assertFalse(self.merges(self.run_once([self.ready()], compare="c" * 40)))
        calls = self.run_once([self.ready()] * 3)
        self.assertEqual(sum("/compare/" in " ".join(call.args) for call in calls), 3)

    def test_final_state_changes_never_merge(self):
        """Current base, head, decisions and eligibility are checked at the last read."""
        ready = self.ready()
        for change in (
            {"baseRefOid": "c" * 40},
            {"headRefOid": "d" * 40},
            {"reviewHistory": []},
            {"reviewHistory": [ready["reviewHistory"][0] | {"id": 2}]},
            {
                "headRefOid": "d" * 40,
                "reviewHistory": [ready["reviewHistory"][0] | {"commit_id": "d" * 40}],
            },
            {"isCrossRepository": True},
            {"state": "CLOSED"},
            {"isDraft": True},
            {"author": {"login": "stranger"}},
            {"labels": []},
            {"baseRefName": "other"},
            {"statusCheckRollup": [{"name": "CI", "status": "IN_PROGRESS"}]},
        ):
            with self.subTest(change=change):
                self.assertFalse(
                    self.merges(self.run_once([ready, ready, ready | change]))
                )

    def test_fork_draft_untrusted_and_unlabelled_candidates_are_not_read(self):
        """The paginated discovery prefilter never authorizes an ineligible PR."""
        for change in (
            {"draft": True},
            {"base": {"ref": "dev"}},
            {"labels": []},
            {"user": {"login": "stranger"}},
            {"head": {"repo": {"full_name": "fork/repo"}}},
        ):
            self.assertFalse(
                self.merges(self.run_once([], pages=[[self.candidate() | change]]))
            )

    def test_malformed_or_foreign_events_and_run_identity_fail_closed(self):
        """Neither an unrelated repository nor an unverified run can authorize merge."""
        for kwargs in (
            {"event": {"repository": {"full_name": "foreign/repo"}}},
            {"environment": {"GITHUB_EVENT_NAME": "push"}},
            {"environment": {"GITHUB_RUN_ID": "bad"}},
            {
                "runs": {
                    123: {
                        "id": 123,
                        "workflow_id": 0,
                        "repository": {"full_name": "example/repo"},
                    }
                }
            },
            {
                "runs": {
                    123: {
                        "id": 1,
                        "workflow_id": 10,
                        "repository": {"full_name": "example/repo"},
                    }
                }
            },
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(RuntimeError):
                self.run_once([], **kwargs)

    def test_api_errors_never_become_normal_not_ready(self):
        """Auth and incomplete API results fail the workflow so recovery is visible."""
        for failure in (
            "/pulls?",
            "/actions/runs/",
            "/compare/",
            "/git/ref/heads/",
            "/actions/jobs/",
            "/check-runs?",
        ):
            snapshots = [self.ready()]
            with (
                self.subTest(failure=failure),
                self.assertRaisesRegex(RuntimeError, "API/authentication"),
            ):
                self.run_once(snapshots, failure=failure)

    def test_foreign_workflow_job_and_spoofed_check_are_never_excluded(self):
        """A name or URL alone does not prove an orchestration check belongs to us."""
        base_run = {
            "id": 122,
            "workflow_id": 99,
            "repository": {"full_name": "example/repo"},
        }
        variants = [
            {
                "detailsUrl": "https://foreign.example/example/repo/actions/runs/123/job/4"
            },
            {"detailsUrl": "https://github.com/foreign/repo/actions/runs/123/job/4"},
            {"detailsUrl": own_check()["detailsUrl"] + "?forged=1"},
            {"detailsUrl": own_check()["detailsUrl"] + "/extra"},
            {"detailsUrl": own_check()["detailsUrl"].replace("/123/", "/122/")},
            {"__typename": "StatusContext"},
            {"name": "Actual validator"},
        ]
        for change in variants:
            with self.subTest(change=change):
                value = self.ready()
                value["statusCheckRollup"][1].update(change)
                self.assertFalse(
                    self.merges(self.run_once([value], runs={122: base_run}))
                )
        for job in (
            {"id": 4, "run_id": 999, "name": "Auto Merge"},
            {"id": 4, "run_id": 123, "name": "Actual validator"},
        ):
            self.assertFalse(self.merges(self.run_once([self.ready()], jobs={4: job})))
        self.assertFalse(self.merges(self.run_once([self.ready()], check_runs=[])))
        legitimate = {
            "name": "Auto Merge",
            "app": {"slug": "github-actions"},
            "head_sha": self.HEAD,
            "details_url": own_check()["detailsUrl"],
            "url": "https://api.github.com/repos/example/repo/check-runs/42",
        }
        for checks in (
            [legitimate | {"app": {"slug": "foreign-app"}}],
            [
                legitimate
                | {"url": "https://api.github.com/repos/example/repo/check-runs/99"}
            ],
            [legitimate, legitimate | {"app": {"slug": "foreign-app"}}],
        ):
            self.assertFalse(
                self.merges(self.run_once([self.ready()], check_runs=checks))
            )


class OfficialActionsReviewTests(unittest.TestCase):
    """The optional Actions reviewer is scoped to two explicitly allowed authors."""

    setUp = ReviewedMergeTests.setUp

    @staticmethod
    def response(author="dependabot[bot]", bot=True):
        """Represent REST reviewer type independently of the GraphQL PR author."""
        value = ReviewedMergeTests.reviewed()
        value["author"] = {"login": author, "is_bot": bot}
        value["reviewHistory"][0]["user"] = {
            "login": "github-actions[bot]",
            "type": "Bot",
        }
        return value

    def test_each_official_path_requires_its_own_explicit_option(self):
        """Legacy defaults and the other author's flag cannot enable this reviewer."""
        for author in ("dependabot[bot]", "californiantiramisu"):
            response = self.response(author)
            self.assertFalse(self.code["review_state"](response)[0])
            self.assertTrue(self.code["review_state"](response, {author})[0])
            other = {"dependabot[bot]", "californiantiramisu"} - {author}
            self.assertFalse(self.code["review_state"](response, other)[0])
        self.assertTrue(
            self.code["review_state"](
                self.response("app/dependabot"), {"dependabot[bot]"}
            )[0]
        )

    def test_human_and_other_bot_authors_never_gain_actions_review(self):
        """Even both flags cannot substitute Actions for the existing human PR policy."""
        for author, bot in (
            ("4alvit", False),
            ("renovate[bot]", True),
            ("dependabot[bot]", False),
            ("app/dependabot", False),
            ("stranger", False),
        ):
            self.assertFalse(
                self.code["review_state"](
                    self.response(author, bot),
                    {"dependabot[bot]", "californiantiramisu"},
                )[0]
            )

    def test_forks_stale_or_nonbot_reviews_never_qualify(self):
        """An exact reviewer login is insufficient without Bot type and current head."""
        ready = self.response()
        for cross in (True, None):
            self.assertFalse(
                self.code["review_state"](
                    ready | {"isCrossRepository": cross}, {"dependabot[bot]"}
                )[0]
            )
        for change in (
            {"user": {"login": "github-actions[bot]", "type": "User"}},
            {"user": {"login": "other[bot]", "type": "Bot"}},
            {"commit_id": "old"},
            {"state": "DISMISSED"},
            {"state": "COMMENTED"},
        ):
            value = ready | {"reviewHistory": [ready["reviewHistory"][0] | change]}
            self.assertFalse(self.code["review_state"](value, {"dependabot[bot]"})[0])

    def test_later_dismissal_and_changes_requested_still_block(self):
        """Opting in does not erase reviewer decisions or accept a dismissed review."""
        ready = self.response()
        for change in (
            {"state": "DISMISSED"},
            {"state": "CHANGES_REQUESTED", "user": {"login": "someone"}},
        ):
            value = ready | {
                "reviewHistory": ready["reviewHistory"]
                + [ready["reviewHistory"][0] | change | {"id": 2}]
            }
            self.assertFalse(self.code["review_state"](value, {"dependabot[bot]"})[0])

    def test_main_requires_reviewed_mode_for_all_new_options(self):
        """Neither new mode nor reviewer flags affect legacy or native consumers."""
        for flag in (
            "REVIEWED_SINGLE_PASS",
            "ALLOW_DEPENDABOT_ACTIONS_REVIEW",
            "ALLOW_OWNED_BOT_ACTIONS_REVIEW",
        ):
            with (
                self.subTest(flag=flag),
                self.assertRaisesRegex(RuntimeError, "require reviewed"),
            ):
                AutoMergeTests.run_workflow(self, [], {flag: "true"})


class DisabledNativeCapabilityTests(unittest.TestCase):
    """Execute the checked fallback without relaxing protected merge requirements."""

    setUp = AutoMergeTests.setUp

    def run_capability(
        self, snapshots, capability="false", environment=None, merge_error=None
    ):
        """Keep real main/check/review code and replace only API transport and time."""
        env = self.environment | (environment or {})

        def transport(*args):
            if args == ("api", "repos/example/repo", "--jq", ".allow_auto_merge"):
                if isinstance(capability, Exception):
                    raise capability
                return capability
            if args[:2] == ("pr", "merge") and merge_error:
                raise merge_error
            return "main"

        self.transport = unittest.mock.Mock(side_effect=transport)
        self.snapshots = unittest.mock.Mock(side_effect=snapshots)
        with (
            patch.dict(os.environ, env),
            patch.dict(self.code, {"gh": self.transport, "snapshot": self.snapshots}),
            patch("time.sleep"),
            patch("time.monotonic", return_value=0),
        ):
            self.code["main"]()
        return self.transport.call_args_list

    def merge_calls(self):
        """Return only mutations, independent of how many metadata reads occur."""
        return [
            call
            for call in self.transport.call_args_list
            if call.args[:2] == ("pr", "merge")
        ]

    def test_enabled_capability_keeps_native_request(self):
        """The default enabled path still submits one exact-head native request."""
        self.run_capability([pr(), pr(), pr()], capability="true")
        self.assertEqual(len(self.merge_calls()), 1)
        self.assertIn("--auto", self.merge_calls()[0].args)
        self.assertNotIn("--admin", self.merge_calls()[0].args)
        self.assertEqual(
            self.merge_calls()[0].args[-2:], ("--match-head-commit", "abc")
        )

    def test_disabled_capability_requires_new_reviewed_observations(self):
        """Three fresh reviewed snapshots follow the discarded initial read."""
        ready = ReviewedMergeTests.reviewed()
        self.run_capability([pr(), ready, ready, ready])
        self.assertEqual(len(self.merge_calls()), 1)
        args = self.merge_calls()[0].args
        self.assertEqual(args[-2:], ("--match-head-commit", "abc"))
        self.assertNotIn("--auto", args)
        self.assertNotIn("--admin", args)
        self.assertEqual(self.snapshots.call_args_list[0].kwargs, {})
        self.assertTrue(
            all(
                call.kwargs == {"reviewed": True}
                for call in self.snapshots.call_args_list[1:]
            )
        )

    def test_unusable_capability_never_authorizes_fallback(self):
        """Missing, malformed, non-boolean and denied metadata never mutates."""
        for capability in (
            "null",
            "0",
            "1",
            '"false"',
            "{}",
            "[]",
            "",
            "false trailing",
            RuntimeError("Forbidden"),
        ):
            pull_requests = [pr()]
            with (
                self.subTest(capability=capability),
                self.assertRaises((RuntimeError, ValueError)),
            ):
                self.run_capability(pull_requests, capability=capability)
            self.assertEqual(self.merge_calls(), [])

    def test_ineligible_pr_does_not_read_capability_or_mutate(self):
        """Closed, draft, wrong author/target and unlabeled PRs remain ineligible."""
        for changes in (
            {"state": "CLOSED"},
            {"isDraft": True},
            {"author": {"login": "stranger"}},
            {"baseRefName": "other"},
            {"labels": []},
        ):
            with self.subTest(changes=changes):
                self.run_capability(
                    [pr() | changes], capability=RuntimeError("must not query")
                )
                self.assertEqual(self.merge_calls(), [])
                self.assertEqual(len(self.transport.call_args_list), 1)

    def test_absent_stale_or_retracted_review_never_merges(self):
        """The fallback does not inherit old-head, self, dismissed or blocked approval."""
        ready = ReviewedMergeTests.reviewed()
        review = ready["reviewHistory"][0]
        histories = [
            [],
            [review | {"commit_id": "old"}],
            [review | {"user": {"login": "4alvit"}}],
            [review | {"state": "DISMISSED"}],
            [
                review,
                review
                | {"id": 2, "state": "CHANGES_REQUESTED", "user": {"login": "other"}},
            ],
        ]
        for history in histories:
            with self.subTest(history=history):
                self.run_capability(
                    [
                        pr(),
                        ready | {"reviewHistory": history},
                        ready | {"state": "CLOSED"},
                    ]
                )
                self.assertEqual(self.merge_calls(), [])

    def test_pending_empty_and_nonpassing_named_checks_never_merge(self):
        """An approved PR still requires actual success and every configured gate."""
        ready = ReviewedMergeTests.reviewed()
        for changes, required in (
            ({"statusCheckRollup": []}, ""),
            ({"statusCheckRollup": [own_check()]}, ""),
            (
                {
                    "statusCheckRollup": [
                        {"name": "CI", "status": "IN_PROGRESS"},
                        own_check(),
                    ]
                },
                "",
            ),
            (
                {
                    "statusCheckRollup": [
                        {"name": "CI", "status": "COMPLETED", "conclusion": "SKIPPED"},
                        own_check(),
                    ]
                },
                "",
            ),
            (
                {
                    "statusCheckRollup": [
                        {"name": "CI", "status": "COMPLETED", "conclusion": "NEUTRAL"},
                        own_check(),
                    ]
                },
                "CI",
            ),
        ):
            with self.subTest(changes=changes, required=required):
                self.run_capability(
                    [pr(), ready | changes, ready | {"state": "CLOSED"}],
                    environment={"REQUIRED_CHECKS": required},
                )
                self.assertEqual(self.merge_calls(), [])

    def test_required_name_no_check_produces_is_named_not_waited_out(self):
        """A required context with no producer never becomes green, so it is named."""
        with self.assertRaisesRegex(RuntimeError, "validation context is missing") as raised:
            self.run_capability(
                [pr(), ReviewedMergeTests.reviewed(), ReviewedMergeTests.reviewed()],
                environment={
                    "REQUIRED_CHECKS": "Missing",
                    "TOOLKIT_MISSING_CONTEXT_GRACE_SECONDS": "0",
                },
            )
        self.assertIn("'Missing'", str(raised.exception))
        self.assertIn("'CI'", str(raised.exception))
        self.assertEqual(self.merge_calls(), [])

    def test_failed_or_cancelled_check_stops_fallback(self):
        """Neither a failure nor a cancellation hides behind an approved review."""
        for state in ("FAILURE", "TIMED_OUT", "ERROR"):
            pull_requests = [pr(), ReviewedMergeTests.reviewed(state=state)]
            with (
                self.subTest(state=state),
                self.assertRaisesRegex(RuntimeError, "check failed"),
            ):
                self.run_capability(pull_requests)
            self.assertEqual(self.merge_calls(), [])
        with self.assertRaisesRegex(RuntimeError, "no verdict") as raised:
            self.run_capability([pr(), ReviewedMergeTests.reviewed(state="CANCELLED")])
        self.assertNotRegex(str(raised.exception), "check failed")
        self.assertEqual(self.merge_calls(), [])

    def test_fork_and_unknown_identity_stop_fallback(self):
        """Only same-repository PRs have a direct-merge fallback."""
        for cross in (True, None):
            with self.subTest(cross=cross):
                self.run_capability(
                    [pr(), ReviewedMergeTests.reviewed() | {"isCrossRepository": cross}]
                )
                self.assertEqual(self.merge_calls(), [])

    def test_missing_base_identity_fails_closed(self):
        """A missing base cannot qualify as a stable base across observations."""
        pull_requests = [pr(), ReviewedMergeTests.reviewed() | {"baseRefOid": None}]
        with self.assertRaisesRegex(RuntimeError, "current base"):
            self.run_capability(pull_requests)
        self.assertEqual(self.merge_calls(), [])

    def test_changed_base_or_head_requires_new_stable_observations(self):
        """A final refresh race invalidates the old green fingerprint."""
        ready = ReviewedMergeTests.reviewed()
        for changed in (
            ready | {"baseRefOid": "new-base"},
            ReviewedMergeTests.reviewed(head="new-head"),
        ):
            with self.subTest(changed=changed):
                self.run_capability(
                    [pr(), ready, ready, changed, changed, changed, changed]
                )
                self.assertEqual(self.snapshots.call_count, 7)
                self.assertEqual(len(self.merge_calls()), 1)
                self.assertEqual(self.merge_calls()[0].args[-1], changed["headRefOid"])

    def test_withdrawn_final_snapshot_never_merges(self):
        """Final loss of label, draft eligibility or review stops the mutation."""
        ready = ReviewedMergeTests.reviewed()
        for changes in (
            {"labels": []},
            {"isDraft": True},
            {"reviewHistory": []},
            {"baseRefName": "other"},
        ):
            with self.subTest(changes=changes):
                self.run_capability(
                    [pr(), ready, ready, ready | changes, ready | {"state": "CLOSED"}]
                )
                self.assertEqual(self.merge_calls(), [])

    def test_explicit_native_mode_rejects_disabled_capability(self):
        """Explicit native callers receive a diagnostic, never a silent mode switch."""
        pull_requests = [pr()]
        with self.assertRaisesRegex(RuntimeError, "Native auto-merge is disabled"):
            self.run_capability(pull_requests, environment={"NATIVE_AUTO_MERGE": "true"})
        self.assertEqual(self.merge_calls(), [])

    def test_ambiguous_merge_error_is_not_replayed(self):
        """A mutation response error propagates after exactly one protected attempt."""
        ready = ReviewedMergeTests.reviewed()
        pull_requests = [pr(), ready, ready, ready]
        merge_error = RuntimeError("ambiguous response")
        with self.assertRaisesRegex(RuntimeError, "ambiguous response"):
            self.run_capability(pull_requests, merge_error=merge_error)
        self.assertEqual(len(self.merge_calls()), 1)


class MergeAuthorIdentityTests(unittest.TestCase):
    """Authenticate the account and select native or explicit merge email options."""

    setUp = AutoMergeTests.setUp

    def test_authenticated_account_not_public_email_or_event_actor(self):
        account = {"id": 123456, "login": "merge-account", "type": "User",
                   "email": "private@example.invalid"}
        transport = unittest.mock.Mock(return_value=json.dumps(account))
        with patch.dict(self.code, {"gh": transport}):
            self.assertEqual(self.real_merge_author_email(),
                             "123456+merge-account@users.noreply.github.com")
        transport.assert_called_once_with("api", "user", "--jq", "{id,login,type}")

    def test_missing_malformed_or_nonuser_identity_fails_closed(self):
        for value in [None, [], {}, {"id": True, "login": "actor", "type": "User"},
                      {"id": 0, "login": "actor", "type": "User"},
                      {"id": "12", "login": "actor", "type": "User"},
                      {"id": 12, "login": "actor", "type": "Bot"},
                      {"id": 12, "login": "--actor", "type": "User"},
                      {"id": 12, "login": "actor@invalid", "type": "User"},
                      {"id": 12, "login": "actor\n", "type": "User"}]:
            with self.subTest(value=value), patch.dict(
                self.code, {"gh": unittest.mock.Mock(return_value=json.dumps(value))}
            ), self.assertRaisesRegex(RuntimeError, "authenticated merge author"):
                self.real_merge_author_email()

    def test_unavailable_account_never_reaches_merge(self):
        def transport(*args):
            if args[:2] == ("api", "user"):
                raise self.code["ApiError"]("gh api user failed: HTTP 500: Server Error", 500)
            return "true" if args[-1] == ".allow_auto_merge" else "main"
        mocked = unittest.mock.Mock(side_effect=transport)
        with patch.dict(os.environ, self.environment), patch.dict(self.code, {
            "gh": mocked, "snapshot": unittest.mock.Mock(side_effect=[pr(), pr(), pr()]),
            "merge_author_email": self.real_merge_author_email,
        }), patch("time.sleep"), patch("time.monotonic", return_value=0), self.assertRaises(
            self.code["ApiError"]
        ):
            self.code["main"]()
        self.assertFalse(any(c.args[:2] == ("pr", "merge") for c in mocked.call_args_list))

    def test_email_rejection_never_retries_with_personal_default(self):
        def transport(*args):
            if args[:2] == ("api", "user"):
                return json.dumps({"id": 123456, "login": "merge-account", "type": "User"})
            if args[:2] == ("pr", "merge"):
                raise self.code["ApiError"]("gh pr merge failed: HTTP 405: Pull Request is not mergeable")
            return "true" if args[-1] == ".allow_auto_merge" else "main"
        mocked = unittest.mock.Mock(side_effect=transport)
        with patch.dict(os.environ, self.environment | {"REVIEWED_MERGE": "true", "REQUIRED_CHECKS": "CI"}), patch.dict(self.code, {
            "gh": mocked, "snapshot": unittest.mock.Mock(return_value=ReviewedMergeTests.reviewed()),
            "merge_author_email": self.real_merge_author_email,
        }), patch("time.sleep"), patch("time.monotonic", return_value=0), self.assertRaises(
            self.code["ApiError"]
        ):
            self.code["main"]()
        merges = [c.args for c in mocked.call_args_list if c.args[:2] == ("pr", "merge")]
        self.assertEqual(len(merges), 1)
        self.assertIn("--author-email", merges[0])
        self.assertIn("123456+merge-account@users.noreply.github.com", merges[0])
        self.assertEqual(merges[0][-2:], ("--match-head-commit", "abc"))

    def test_every_positive_actuator_binds_author_and_head_but_withdrawal_does_not(self):
        calls = [node for node in ast.walk(ast.parse(SOURCE))
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                 and node.func.id == "gh" and len(node.args) >= 2
                 and all(isinstance(node.args[i], ast.Constant)
                         and node.args[i].value == value for i, value in enumerate(("pr", "merge")))]
        positive = []
        for call in calls:
            strings = [a.value for a in call.args if isinstance(a, ast.Constant)]
            if "--disable-auto" in strings:
                self.assertNotIn("--author-email", strings)
            else:
                positive.append(call)
                self.assertIn("--match-head-commit", strings)
                self.assertNotIn("--admin", strings)
                author_calls = [a.value if isinstance(a, ast.Starred) else a for a in call.args]
                directly_bound = any(
                    isinstance(a, ast.Call)
                    and isinstance(a.func, ast.Name)
                    and a.func.id in {"merge_author_email", "merge_author_options"}
                    for a in author_calls
                )
                if not directly_bound:
                    self.assertTrue(any(
                        isinstance(a, ast.Name) and a.id == "author_email"
                        for a in author_calls
                    ))
                    self.assertTrue(any(
                        isinstance(node, ast.Assign)
                        and any(isinstance(target, ast.Name) and target.id == "author_email"
                                for target in node.targets)
                        and isinstance(node.value, ast.Call)
                        and isinstance(node.value.func, ast.Name)
                        and node.value.func.id == "merge_author_email"
                        for node in ast.walk(ast.parse(SOURCE))
                    ))
        self.assertEqual(len(positive), 4)

    def test_real_modes_use_native_default_or_direct_explicit_author(self):
        ordinary = AutoMergeTests()
        ordinary.setUp()
        native = NativeAutoMergeTests()
        native.setUp()
        reviewed = ReviewedMergeTests()
        reviewed.setUp()
        single = SinglePassReviewedTests()
        single.setUp()
        ready = reviewed.reviewed()
        ready_single = single.ready()
        cases = [ordinary.run_workflow([pr(), pr(), pr()]),
                 native.run_native([pr(), pr()]),
                 reviewed.run_reviewed([ready, ready, ready]),
                 single.run_once([ready_single, ready_single, ready_single])]
        for calls in cases:
            merges = [c.args for c in calls if c.args[:2] == ("pr", "merge")]
            self.assertEqual(len(merges), 1)
            if "--auto" in merges[0]:
                self.assertNotIn("--author-email", merges[0])
                self.assertNotIn("123456+merge-account@users.noreply.github.com", merges[0])
            else:
                self.assertIn("--author-email", merges[0])
                self.assertIn("123456+merge-account@users.noreply.github.com", merges[0])
            self.assertEqual(merges[0][-2], "--match-head-commit")




class WithdrawalHeadAdvanceTests(unittest.TestCase):
    """Execute the actual cancellation paths across commits, never live mutations."""

    setUp = AutoMergeTests.setUp
    run_target = TargetWithdrawalTests.run_target
    run_native = NativeAutoMergeTests.run_native
    run_workflow = WithdrawalTests.run_workflow

    @staticmethod
    def value(head="abc", **changes):
        return pr(head=head) | {"labels": [], "autoMergeRequest": existing_request()} | changes

    def assert_cancel_only(self, calls):
        mutations = [call.args for call in calls if call.args[:2] == ("pr", "merge")]
        self.assertEqual(mutations, [("pr", "merge", "7", "--repo", "example/repo", "--disable-auto")])

    def test_original_event_survives_head_changes_before_and_between_reads(self):
        """The original unlabel event owns the same request on the same branch."""
        for values in ([self.value("new"), self.value("new")],
                       [self.value(), self.value("new")],
                       [self.value("new"), self.value("newer")]):
            with self.subTest(heads=[value["headRefOid"] for value in values]):
                self.assert_cancel_only(self.run_target(values, removal_event()))
                self.assert_cancel_only(self.run_workflow(values))
                with event_environment(removal_event()) as environment:
                    self.assert_cancel_only(self.run_native(values, environment=environment))

    def test_surviving_waiter_owns_same_request_after_push_at_both_observations(self):
        """A prior eligible observation binds the request without freezing its commit."""
        for changes in ({"labels": []}, {"isDraft": True}, {"baseRefName": "other"}):
            opted = pr(state="PENDING") | {"autoMergeRequest": existing_request()}
            withdrawn = pr(head="new") | {"autoMergeRequest": existing_request()} | changes
            with self.subTest(changes=changes):
                self.assert_cancel_only(self.run_workflow(
                    [opted, withdrawn, withdrawn], removal_event() | {"action": "opened"}))
                ready = opted | {"statusCheckRollup": pr()["statusCheckRollup"]}
                self.assert_cancel_only(self.run_workflow(
                    [ready, ready, withdrawn, withdrawn], removal_event() | {"action": "opened"}))
                with event_environment(removal_event() | {"action": "opened"}) as environment:
                    self.assert_cancel_only(self.run_native([opted, withdrawn, withdrawn], environment=environment))

    def test_synchronize_alone_cannot_claim_unobserved_manual_request(self):
        """The replacement event is not a substitute for surviving withdrawal routing."""
        event = removal_event() | {"action": "synchronize"}
        event["pull_request"]["head"]["sha"] = "new"
        values = [self.value("new"), self.value("new")]
        self.assertFalse(any("--disable-auto" in call.args for call in self.run_target(values, event)))
        self.assertFalse(any("--disable-auto" in call.args for call in self.run_workflow(values, event)))

    def test_changed_stable_identity_and_missing_fields_refuse_cancellation(self):
        """A known request cannot cross PRs, repository nodes, refs, authors or unknown metadata."""
        for changes in ({"number": 8}, {"number": None}, {"headRefName": "other"},
                        {"headRefName": None}, {"headRefOid": None}, {"baseRefOid": None},
                        {"baseRefName": "other"}, {"author": {"login": "4alvit"}},
                        {"headRepository": {"id": "R_recreated", "nameWithOwner": "example/repo"}},
                        {"headRepository": {"id": "R_example", "nameWithOwner": "other/repo"}},
                        {"headRepository": None}, {"isCrossRepository": None}):
            with self.subTest(changes=changes):
                changed = self.value("new", **changes)
                for values in ([changed], [self.value(), changed]):
                    self.assertFalse(any("--disable-auto" in call.args for call in self.run_target(values, removal_event())))

    def test_renewed_event_intent_is_preserved_even_if_other_reason_is_ineligible(self):
        """Restoring the event's withdrawn condition cannot transfer ownership to another reason."""
        restored = self.value("new", labels=[{"name": "automerge"}], isDraft=True)
        self.assertFalse(any("--disable-auto" in call.args for call in self.run_target([restored], removal_event())))
        for action, initial, changed in (
            ("unlabeled", self.value(), restored),
            ("converted_to_draft", self.value(labels=[{"name": "automerge"}], isDraft=True),
             self.value("new", labels=[{"name": "automerge"}], isDraft=False, baseRefName="other")),
            ("edited", self.value(labels=[{"name": "automerge"}], baseRefName="other"),
             self.value("new", labels=[{"name": "automerge"}], baseRefName="main", isDraft=True)),
        ):
            with self.subTest(action=action):
                event = TargetWithdrawalTests.event(initial, action)
                self.assertFalse(any("--disable-auto" in call.args for call in self.run_target([initial, changed], event)))
        original_draft = self.value(labels=[{"name": "automerge"}], isDraft=True)
        restored_draft = self.value("new", labels=[{"name": "automerge"}], isDraft=False)
        self.assertFalse(any("--disable-auto" in call.args for call in self.run_target(
            [restored_draft], TargetWithdrawalTests.event(original_draft, "converted_to_draft"))))

    def test_replacement_and_ambiguous_time_survive_commit_advancement(self):
        """Neither an event nor an observed request can claim a replacement or unknown time."""
        for request in (None, {"enabledAt": "2026-10-31T12:01:00Z"},
                        {"enabledAt": "2026-10-31T12:02:00Z"}, {"enabledAt": None},
                        {"enabledAt": "2026-10-31T12:00:00"},
                        existing_request() | {"enabledBy": {"login": "manual-replacement"}}):
            current = self.value("new", autoMergeRequest=request)
            with self.subTest(request=request):
                # A fresh replacement between reads always stays untouched.
                self.assertFalse(any("--disable-auto" in call.args for call in self.run_target(
                    [self.value(), current], removal_event())))
                opted = pr(state="PENDING") | {"autoMergeRequest": existing_request()}
                self.assertFalse(any("--disable-auto" in call.args for call in self.run_workflow(
                    [opted, current], removal_event() | {"action": "opened"})))

    def test_missing_event_ref_repository_node_author_or_time_refuses(self):
        """Commit advancement does not make partial old webhook identity trustworthy."""
        for path in (("head", "ref"), ("head", "repo", "node_id"),
                     ("head", "repo", "full_name"), ("user", "login"), ("updated_at",)):
            event = removal_event()
            parent = event["pull_request"]
            for key in path[:-1]:
                parent = parent[key]
            parent.pop(path[-1])
            with self.subTest(path=path):
                self.assertFalse(any("--disable-auto" in call.args for call in self.run_target(
                    [self.value("new")], event)))

    def test_positive_native_head_race_still_refuses_and_current_head_stays_bound(self):
        """Cancellation's branch identity never weakens positive exact-head admission."""
        calls = self.run_native([pr(), pr(head="new")])
        self.assertFalse(any(call.args[:2] == ("pr", "merge") for call in calls))
        calls = self.run_native([pr(head="new"), pr(head="new")])
        self.assertEqual(calls[-1].args[-2:], ("--match-head-commit", "new"))
        self.assertNotIn("--author-email", calls[-1].args)


class SnapshotHeadRepositoryTests(unittest.TestCase):
    """Normalize supported CLI repository projections before identity validation."""

    def setUp(self):
        self.code = {"__name__": "snapshot_under_test"}
        exec(compile(SOURCE, str(WORKFLOW), "exec"), self.code)  # noqa: S102

    def snapshot(self, value, reviewed=False):
        transport = unittest.mock.Mock(side_effect=[json.dumps(value), "[[{\"id\": 10}]]"])
        with patch.dict(self.code, {"gh": transport}):
            result = self.code["snapshot"]("example/repo", "7", reviewed=reviewed)
        self.assertIn("headRepositoryOwner", transport.call_args_list[0].args[-1].split(","))
        self.assertIn("mergeStateStatus", transport.call_args_list[0].args[-1].split(","))
        return result

    def legacy(self):
        value = pr()
        value["headRepository"] = {"id": "R_example", "name": "repo", "nameWithOwner": ""}
        value["headRepositoryOwner"] = {"login": "example"}
        return value

    def test_legacy_projection_derives_exact_name(self):
        value = self.snapshot(self.legacy())
        self.assertEqual(value["headRepository"]["nameWithOwner"], "example/repo")
        self.assertIsNotNone(self.code["cancellation_identity"](value))

    def test_modern_projection_is_preserved(self):
        value = self.legacy()
        value["headRepository"]["nameWithOwner"] = "example/repo"
        value.pop("headRepositoryOwner")
        self.assertEqual(self.snapshot(value), value)

    def test_missing_identity_components_remain_unavailable(self):
        for owner in [None, {}, {"login": ""}, {"login": 1}]:
            with self.subTest(owner=owner):
                value = self.legacy()
                value["headRepositoryOwner"] = owner
                observed = self.snapshot(value)
                self.assertFalse(observed["headRepository"]["nameWithOwner"])
                self.assertIsNone(self.code["cancellation_identity"](observed))
        for name in [None, "", 1]:
            with self.subTest(name=name):
                value = self.legacy()
                value["headRepository"]["name"] = name
                self.assertIsNone(self.code["cancellation_identity"](self.snapshot(value)))
        value = self.legacy()
        value["headRepository"] = None
        self.assertIsNone(self.code["cancellation_identity"](self.snapshot(value)))

    def test_missing_node_id_is_not_reconstructed(self):
        value = self.legacy()
        value["headRepository"].pop("id")
        observed = self.snapshot(value)
        self.assertEqual(observed["headRepository"]["nameWithOwner"], "example/repo")
        self.assertIsNone(self.code["cancellation_identity"](observed))

    def test_review_history_is_preserved(self):
        observed = self.snapshot(self.legacy(), reviewed=True)
        self.assertEqual(observed["reviewHistory"], [{"id": 10}])
        self.assertEqual(observed["headRepository"]["nameWithOwner"], "example/repo")

    def test_real_legacy_snapshots_cancel_only_observed_request(self):
        original = self.legacy()
        original["autoMergeRequest"] = {
            "enabledAt": "2026-11-08T06:00:00Z",
            "enabledBy": {"login": "californiantiramisu"},
            "mergeMethod": "SQUASH",
        }
        observed = self.snapshot(original)
        current = copy.deepcopy(original)
        current["labels"] = []
        current["headRefOid"] = "advanced"
        transport = unittest.mock.Mock(return_value=json.dumps(current))
        with patch.dict(self.code, {"gh": transport}):
            value = self.code["snapshot"]("example/repo", "7")
            self.code["cancel_withdrawn_request"](
                "example/repo", "7", value, "main", {"californiantiramisu"}, observed
            )
        self.assertEqual(transport.call_args_list[-1].args,
                         ("pr", "merge", "7", "--repo", "example/repo", "--disable-auto"))
        self.assertEqual(sum(call.args[:2] == ("pr", "merge") for call in transport.call_args_list), 1)


class NativeActorSchemaTests(unittest.TestCase):
    """Bind creator selections to the real GitHub Actor/User schema contract."""

    setUp = AutoMergeTests.setUp
    request = staticmethod(NativeRequestReconciliationTests.request)
    run_case = NativeRequestReconciliationTests.run_case
    # Captured by read-only GitHub introspection. No credentials or identity values.
    SCHEMA = json.loads(r'''{
    "observed_at": "2026-11-08T13:31:58.820988+00:00",
    "introspection_sha256": "6f88f879f4bf0c82b21de6bcae8e585978c88d608300fbb98fd4097d7ffd8c7a",
    "scope": "Exact Actor/User field contract; complete documents additionally validated offline against full live schema and through read-only API selections.",
    "types": {
        "Actor": {
            "fields": {
                "avatarUrl": "URI",
                "login": "String",
                "resourcePath": "URI",
                "url": "URI"
            },
            "possible_types": [
                "Bot",
                "EnterpriseUserAccount",
                "Mannequin",
                "Organization",
                "User"
            ],
            "interfaces": []
        },
        "User": {
            "fields": {
                "databaseId": "Int",
                "id": "ID",
                "login": "String",
                "name": "String"
            },
            "possible_types": [],
            "interfaces": [
                "Actor",
                "Agentic",
                "Node",
                "PackageOwner",
                "ProfileOwner",
                "ProjectOwner",
                "ProjectV2Owner",
                "ProjectV2Recent",
                "RepositoryDiscussionAuthor",
                "RepositoryDiscussionCommentAuthor",
                "RepositoryOwner",
                "Sponsorable",
                "UniformResourceLocatable"
            ]
        }
    }
}''')

    @classmethod
    def validate_creator_selection(cls, document):
        """Check only the creator selection; full-document validation is separate."""
        tokens = re.findall(r"\.\.\.|[A-Za-z_][A-Za-z_0-9]*|[{}]", document)
        position = tokens.index("enabledBy") + 1

        def selection(index, parent):
            if tokens[index] != "{":
                raise ValueError("Expected creator selection")
            index += 1
            while tokens[index] != "}":
                field = tokens[index]
                index += 1
                if field == "...":
                    if tokens[index] != "on":
                        raise ValueError("Unsupported creator fragment")
                    subtype = tokens[index + 1]
                    index += 2
                    if subtype not in cls.SCHEMA["types"][parent]["possible_types"]:
                        raise ValueError("Invalid creator fragment type")
                    index = selection(index, subtype)
                elif field not in cls.SCHEMA["types"][parent]["fields"]:
                    raise ValueError(f"{parent}.{field} is absent from actual schema")
            return index + 1

        selection(position, "Actor")

    @staticmethod
    def mutation():
        return next(node.value for node in ast.walk(ast.parse(SOURCE))
                    if isinstance(node, ast.Constant) and isinstance(node.value, str)
                    and node.value.startswith("mutation("))

    def test_actual_actor_contract_requires_typed_user_id(self):
        actor, user = (self.SCHEMA["types"][name] for name in ("Actor", "User"))
        self.assertNotIn("id", actor["fields"])
        self.assertEqual(actor["fields"]["login"], "String")
        self.assertIn("User", actor["possible_types"])
        self.assertIn("Actor", user["interfaces"])
        self.assertIn("Node", user["interfaces"])
        self.assertEqual(user["fields"]["id"], "ID")
        self.validate_creator_selection(self.mutation())

    def test_original_untyped_actor_selection_is_rejected(self):
        original = self.mutation().replace(
            "enabledBy{login ... on User{id}}", "enabledBy{id login}"
        )
        self.assertNotEqual(original, self.mutation())
        with self.assertRaisesRegex(ValueError, "Actor.id"):
            self.validate_creator_selection(original)

    def test_both_actual_native_entrypoints_emit_schema_valid_creator_selection(self):
        for explicit in (True, False):
            with self.subTest(explicit=explicit):
                self.run_case(explicit=explicit)
                documents = [item.split("=", 1)[1] for command in self.commands
                             for item in command if item.startswith("query=mutation(")]
                self.assertEqual(len(documents), 1)
                self.validate_creator_selection(documents[0])
                self.assertEqual(self.enables, 1)
                self.assertEqual(self.disables, 0)

    def test_gh_user_projection_matches_ack_but_missing_node_id_is_unavailable(self):
        request = self.request()
        projected = copy.deepcopy(request)
        # gh2.87 projects the same User fragment into its Author JSON structure.
        projected["enabledBy"].update(name="Display only", is_bot=False)
        identity = self.code["native_request_identity"]
        self.assertEqual(identity(projected), identity(request))
        for creator in ({"login": "californiantiramisu"},
                        {"id": None, "login": "californiantiramisu"},
                        {"id": "U_bot", "login": None}):
            with self.subTest(creator=creator):
                self.assertIsNone(identity(request | {"enabledBy": creator}))


class ApiTransportTests(unittest.TestCase):
    """Pace reads, retry a throttled one within a budget, and report what the API said."""

    setUp = AutoMergeTests.setUp

    THROTTLED = ("gh: API rate limit exceeded for user ID 319626568. For more on scraping "
                 "GitHub contact support and how it may affect your rights (HTTP 403)")

    def failure(self, stderr=None):
        error = subprocess.CalledProcessError(1, ["gh", "api"])
        error.stderr = stderr or self.THROTTLED
        return error

    def run_gh(self, answers, calls, command=("api", "repos/example/repo/pulls?state=open"),
               pace=0.0, reset=None, budget=120):
        """Run the real transport with only the process and clock replaced."""
        self.code["PACE_SECONDS"] = pace if pace is not None else self.code["PACE_SECONDS"]
        self.code["RETRY_BUDGET_SECONDS"] = budget
        self.code["PACING"]["last"] = None
        probes = []
        self.probes = probes

        def transport(argv, **_kwargs):
            self.assertEqual(argv[:1], ["gh"])
            if "rate_limit" in argv:
                probes.append(argv)
                if reset is None:
                    raise subprocess.CalledProcessError(1, argv)
                return json.dumps({"limit": 5000, "remaining": 0, "reset": reset})
            calls.append(list(argv))
            answer = answers[min(len(calls), len(answers)) - 1]
            if isinstance(answer, Exception):
                raise answer
            return answer

        with patch.object(self.code["subprocess"], "check_output", side_effect=transport), \
                patch("time.sleep") as sleep:
            try:
                result = self.code["gh"](*command)
            finally:
                self.sleeps = [call.args[0] for call in sleep.call_args_list]
        self.probes = probes
        return result

    def test_a_throttled_read_is_retried_with_backoff(self):
        calls = []
        self.assertEqual(self.run_gh([self.failure(), self.failure(), "[]"], calls), "[]")
        self.assertEqual(len(calls), 3)
        self.assertEqual(self.sleeps, [1.0, 2.0])

    def test_retries_stop_at_the_attempt_bound_and_name_the_api_answer(self):
        calls = []
        with self.assertRaises(self.code["ApiError"]) as raised:
            self.run_gh([self.failure()] * 9, calls)
        self.assertEqual(len(calls), 5)
        self.assertEqual(raised.exception.status, 403)
        message = str(raised.exception)
        for expected in ("HTTP 403", "API rate limit exceeded for user ID 319626568",
                         "after 4 retries"):
            self.assertIn(expected, message)
        self.assertNotIn("exit status", message)

    def test_a_primary_limit_is_waited_through_only_when_the_reset_fits(self):
        calls = []
        reset = int(time.time()) + 30
        self.assertEqual(self.run_gh([self.failure(), "[]"], calls, reset=reset), "[]")
        self.assertEqual(len(self.sleeps), 1)
        self.assertAlmostEqual(self.sleeps[0], 32, delta=2)
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(self.probes), 1)

    def test_a_reset_beyond_the_budget_is_reported_instead_of_waited_for(self):
        calls = []
        with self.assertRaises(self.code["ApiError"]) as raised:
            self.run_gh([self.failure()], calls, reset=int(time.time()) + 3600)
        self.assertEqual(self.sleeps, [])
        self.assertIn("more than the 120s this run may wait", str(raised.exception))
        self.assertIn("API rate limit exceeded", str(raised.exception))

    def test_a_refusal_that_is_not_a_throttle_is_not_retried(self):
        calls = []
        with self.assertRaises(self.code["ApiError"]) as raised:
            self.run_gh([self.failure("gh: Resource not accessible by integration (HTTP 403)")],
                        calls)
        self.assertEqual((len(calls), self.sleeps, self.probes), (1, [], []))
        self.assertEqual(raised.exception.status, 403)
        self.assertIn("Resource not accessible by integration", str(raised.exception))

    def test_a_server_error_is_retried(self):
        calls = []
        self.assertEqual(
            self.run_gh([self.failure("gh: Server Error (HTTP 502)"), "[]"], calls), "[]")
        self.assertEqual((len(calls), self.sleeps), (2, [1.0]))

    def test_a_write_is_never_replayed(self):
        for command in (("pr", "merge", "7", "--repo", "example/repo", "--squash",
                         "--match-head-commit", "a" * 40),
                        ("api", "graphql", "-f", "query=mutation($id:ID!){x}"),
                        ("api", "repos/example/repo/pulls/7", "--method", "PATCH")):
            with self.subTest(command=command[:2]):
                calls = []
                with self.assertRaises(self.code["ApiError"]):
                    self.run_gh([self.failure()], calls, command=command)
                self.assertEqual((len(calls), self.sleeps), (1, []))

    def test_pacing_spaces_successive_calls(self):
        self.code["PACE_SECONDS"] = 0.05
        self.code["PACING"]["last"] = None
        transport = unittest.mock.Mock(return_value="ok")
        with patch.object(self.code["subprocess"], "check_output", side_effect=transport), \
                patch("time.sleep") as sleep:
            self.code["gh"]("api", "repos/example/repo")
            self.code["gh"]("api", "repos/example/repo")
        self.assertEqual(transport.call_count, 2)
        waits = [call.args[0] for call in sleep.call_args_list]
        self.assertEqual(len(waits), 1)
        self.assertGreater(waits[0], 0)
        self.assertLessEqual(waits[0], 0.05)

    def test_an_exhausted_budget_names_the_reset_instead_of_spending_it(self):
        def transport(argv, **_kwargs):
            self.assertEqual(argv[1:3], ["api", "rate_limit"])
            return json.dumps({"limit": 5000, "remaining": 40, "reset": 1797885546})

        with patch.object(self.code["subprocess"], "check_output", side_effect=transport), \
                self.assertRaisesRegex(RuntimeError, r"holds 40 of 5000 requests and this pass "
                                                    r"needs about 52; GitHub restores its budget at "
                                                    r"2\d{3}-\d\d-\d\dT"):
            self.code["require_budget"](1)

    def test_an_ample_budget_lets_the_pass_read(self):
        transport = unittest.mock.Mock(return_value=json.dumps(
            {"limit": 5000, "remaining": 4900, "reset": 0}))
        with patch.object(self.code["subprocess"], "check_output", side_effect=transport):
            self.code["require_budget"](1)
        transport.assert_called_once()

    def test_only_reads_are_counted_as_the_receipt(self):
        self.code["RETRIES"].update(reads=0, waited=0.0)
        self.code["PACE_SECONDS"] = 0.0
        transport = unittest.mock.Mock(return_value="ok")
        with patch.object(self.code["subprocess"], "check_output", side_effect=transport):
            self.code["gh"]("api", "repos/example/repo")
            self.code["gh"]("pr", "merge", "7", "--repo", "example/repo", "--squash")
        self.assertEqual(self.code["RETRIES"]["reads"], 1)


# The commit statuses behind the defects this guards, read from the GitHub API on
# 2026-12-22. `4alvit/terraform-synology-alvit#61` was refused for a third-party
# check that cancelled itself twelve seconds in; `4alvit/k3s-self-healing#826` for
# a tier job cancelled with no runner; `open-ott-play/ottplay-roku#98` for three
# required names the gate only ever reports with a `check-N /` prefix.
SONAR_CANCELLED = {
    "__typename": "CheckRun",
    "name": "SonarCloud Code Analysis",
    "status": "COMPLETED",
    "conclusion": "CANCELLED",
    "startedAt": "2026-12-22T01:32:17Z",
    "completedAt": "2026-12-22T01:32:29Z",
    "detailsUrl": "https://sonarcloud.io/dashboard?id=4alvit_terraform-synology-alvit&pullRequest=61",
}

STARVED_TIER_RUN = 50894862706
STARVED_TIER_JOB = 157100169726
STARVED_TIER_CANCELLED = {
    "__typename": "CheckRun",
    "name": "Dependency validation",
    "workflowName": "Dependency validation",
    "status": "COMPLETED",
    "conclusion": "CANCELLED",
    "startedAt": "2026-12-21T20:44:09Z",
    "completedAt": "2026-12-21T20:46:52Z",
    "detailsUrl": f"https://github.com/4alvit/k3s-self-healing/actions/runs/{STARVED_TIER_RUN}/job/{STARVED_TIER_JOB}",
}
STARVED_TIER_RUN_RECORD = {
    "id": STARVED_TIER_RUN,
    "workflow_id": 410513315,
    "run_attempt": 1,
    "status": "completed",
    "conclusion": "cancelled",
    "head_sha": "98ca9320b36f1c54656dad4b819eb030baae3c93",
    "triggering_actor": {"login": "4alvit"},
}
STARVED_TIER_JOB_RECORD = {
    "id": STARVED_TIER_JOB,
    "run_id": STARVED_TIER_RUN,
    "name": "Dependency validation",
    "status": "completed",
    "conclusion": "cancelled",
    "runner_name": "",
    "steps": [],
    "started_at": "2026-12-21T20:44:09Z",
    "completed_at": "2026-12-21T20:46:52Z",
}

ROKU_REQUIRED = {
    "BrightScript and package / Node 22.23.4",
    "scan / CodeQL Analysis",
    "BrightScript and package / Node 24.22.1",
}
ROKU_OBSERVED = [
    {
        "__typename": "CheckRun",
        "name": "check-0 / BrightScript and package / Node 22.23.4",
        "workflowName": "Quality gate",
        "status": "COMPLETED",
        "conclusion": "SUCCESS",
        "startedAt": "2026-12-22T01:13:11Z",
        "completedAt": "2026-12-22T01:13:28Z",
        "detailsUrl": "https://github.com/open-ott-play/ottplay-roku/actions/runs/50942379274/job/157261748145",
    },
    {
        "__typename": "CheckRun",
        "name": "check-0 / BrightScript and package / Node 24.22.1",
        "workflowName": "Quality gate",
        "status": "COMPLETED",
        "conclusion": "SUCCESS",
        "startedAt": "2026-12-22T01:13:14Z",
        "completedAt": "2026-12-22T01:13:31Z",
        "detailsUrl": "https://github.com/open-ott-play/ottplay-roku/actions/runs/50942379274/job/157261748254",
    },
    {
        "__typename": "CheckRun",
        "name": "check-1 / scan / CodeQL Analysis",
        "workflowName": "Quality gate",
        "status": "COMPLETED",
        "conclusion": "SUCCESS",
        "startedAt": "2026-12-22T01:13:22Z",
        "completedAt": "2026-12-22T01:15:25Z",
        "detailsUrl": "https://github.com/open-ott-play/ottplay-roku/actions/runs/50942379274/job/157261879600",
    },
]


class CancelledCheckTests(unittest.TestCase):
    """A cancellation is the absence of a verdict: re-requested, then named, never green."""

    setUp = AutoMergeTests.setUp

    def rollup(self, *checks):
        """A head whose repository checks are green beside the check under test."""
        value = pr()
        value["statusCheckRollup"] = list(checks) + [own_check()]
        return value

    def test_real_provider_cancellation_never_reads_as_success_or_failure(self):
        """terraform-synology-alvit#61: Sonar's own cancellation is not a verdict.

        It published nothing about this head, so it is neither a pass nor a
        failure and does not hold the merge: the green beside it decides, and the
        absence is carried by name.
        """
        value = self.rollup(dict(SONAR_CANCELLED), pr()["statusCheckRollup"][0])
        ready, checks, absent = self.code["check_state"](value, set(), "123")
        self.assertTrue(ready)
        sonar = ("", "SonarCloud Code Analysis", SONAR_CANCELLED["detailsUrl"])
        self.assertIn(sonar, absent)
        self.assertNotIn(sonar, [identity for identity, _ in checks if _ in {"SUCCESS"}])
        message = io.StringIO()
        with contextlib.redirect_stdout(message):
            self.assertFalse(self.code["settle_unevaluated"]("example/repo", value, "123"))
        self.assertNotIn("check failed", message.getvalue())
        self.assertIn("SonarCloud Code Analysis evaluated nothing", message.getvalue())

    def test_a_cancellation_that_ran_steps_still_has_no_verdict(self):
        """A job that ran and then closed cancelled evaluated something: it is named.

        The distinction the merger draws is the job's own record, never the
        conclusion alone, so a check with steps behind it keeps the old path.
        """
        ran = dict(STARVED_TIER_CANCELLED)
        value = self.rollup(ran, pr()["statusCheckRollup"][0])
        record = dict(STARVED_TIER_JOB_RECORD, steps=[{"name": "Install", "conclusion": "success"}],
                      runner_name="jit-broker-7")
        run = dict(STARVED_TIER_RUN_RECORD, run_attempt=3)

        def transport(*args):
            if args[:1] == ("api",) and "actions/runs/" in args[1]:
                return json.dumps(run)
            if args[:1] == ("api",) and "actions/jobs/" in args[1]:
                return json.dumps(record)
            if args[:2] == ("run", "rerun"):
                return ""
            raise AssertionError(f"Unexpected call: {args}")

        with patch.dict(self.code, {"gh": unittest.mock.Mock(side_effect=transport)}):
            with self.assertRaisesRegex(RuntimeError, "no verdict") as raised:
                self.code["settle_unevaluated"]("example/repo", value, "123")
        self.assertIn("2 time(s)", str(raised.exception))
        self.assertNotIn("check failed", str(raised.exception))

    def test_real_starved_tier_job_is_rerequested_and_never_holds_the_head(self):
        """A tier job cancelled with no runner is asked to run again, and is an absence.

        k3s-self-healing's starved lane: the job was queued, no runner took it,
        no step ran. It is re-requested for the record's sake, at most
        `RERUN_ATTEMPTS` times and never twice inside the backoff, and it never
        becomes the reason this head does not merge.
        """
        value = self.rollup(dict(STARVED_TIER_CANCELLED), pr()["statusCheckRollup"][0])
        run = dict(STARVED_TIER_RUN_RECORD)
        calls = []

        def transport(*args):
            calls.append(args)
            if args[:1] == ("api",) and "actions/runs/" in args[1]:
                return json.dumps(run)
            if args[:1] == ("api",) and "actions/jobs/" in args[1]:
                return json.dumps(STARVED_TIER_JOB_RECORD)
            if args[:2] == ("run", "rerun"):
                return ""
            raise AssertionError(f"Unexpected call: {args}")

        with patch.dict(self.code, {"gh": unittest.mock.Mock(side_effect=transport)}):
            message = io.StringIO()
            with contextlib.redirect_stdout(message):
                self.assertFalse(
                    self.code["settle_unevaluated"]("example/repo", value, "123"),
                    "an absence is never a wait: nothing it reports can become a verdict",
                )
            self.assertIn(
                ("run", "rerun", str(STARVED_TIER_RUN), "--failed"),
                [call for call in calls],
            )
            # Inside the backoff window the same run is not asked a second time.
            self.assertFalse(self.code["settle_unevaluated"]("example/repo", value, "123"))
            self.assertEqual(
                sum(1 for call in calls if call[:2] == ("run", "rerun")), 1
            )
            # Past the bound nothing more is asked, and still nothing is raised.
            run["run_attempt"] = 3
            self.assertFalse(self.code["settle_unevaluated"]("example/repo", value, "123"))
        self.assertIn("Dependency validation evaluated nothing", message.getvalue())
        self.assertNotIn("check failed", message.getvalue())

    def test_rerun_request_is_never_a_check_failure(self):
        """A refused re-request is not a failed check, and an absence still cannot block.

        The twin adds the green the absence is standing beside, so the head is
        mergeable while the refusal is reported: `--failed` is refused when the
        cancelled attempt recorded no failed job, and the whole run is asked
        instead before a refusal is believed.
        """
        value = self.rollup(dict(STARVED_TIER_CANCELLED), pr()["statusCheckRollup"][0])
        asked = []

        def transport(*args):
            asked.append(args)
            if args[:1] == ("api",) and "actions/runs/" in args[1]:
                return json.dumps(STARVED_TIER_RUN_RECORD)
            if args[:1] == ("api",) and "actions/jobs/" in args[1]:
                return json.dumps(STARVED_TIER_JOB_RECORD)
            if args[:2] == ("run", "rerun"):
                raise self.code["ApiError"](
                    "gh run rerun failed: HTTP 403: Resource not accessible by "
                    "integration", 403)
            raise AssertionError(f"Unexpected call: {args}")

        message = io.StringIO()
        with patch.dict(self.code, {"gh": unittest.mock.Mock(side_effect=transport)}):
            with contextlib.redirect_stdout(message):
                self.assertFalse(self.code["settle_unevaluated"]("example/repo", value, "123"))
        reruns = [call for call in asked if call[:2] == ("run", "rerun")]
        self.assertEqual(
            reruns,
            [("run", "rerun", str(STARVED_TIER_RUN), "--failed"),
             ("run", "rerun", str(STARVED_TIER_RUN))],
            "a refused --failed must fall back to asking the whole run, once",
        )
        self.assertNotIn("check failed", message.getvalue())

    def test_a_head_carrying_only_absences_never_merges(self):
        """Eighteen red defaults are one absence; a head made only of them is not ready."""
        value = self.rollup(dict(STARVED_TIER_CANCELLED))

        def transport(*args):
            if args[:1] == ("api",) and "actions/runs/" in args[1]:
                return json.dumps(STARVED_TIER_RUN_RECORD)
            if args[:1] == ("api",) and "actions/jobs/" in args[1]:
                return json.dumps(STARVED_TIER_JOB_RECORD)
            if args[:2] == ("run", "rerun"):
                return ""
            raise AssertionError(f"Unexpected call: {args}")

        with patch.dict(self.code, {"gh": unittest.mock.Mock(side_effect=transport)}):
            with self.assertRaisesRegex(RuntimeError, "no verdict") as raised:
                self.code["settle_unevaluated"]("example/repo", value, "123")
        self.assertIn("Every check on this head is an absence", str(raised.exception))
        self.assertNotIn("check failed", str(raised.exception))

    def test_own_orchestration_job_is_never_a_verdict(self):
        """This workflow's own cancelled bookkeeping is not a check on the code."""
        own = dict(STARVED_TIER_CANCELLED) | {"workflowName": "Auto Merge PRs"}
        value = self.rollup(own, pr()["statusCheckRollup"][0])
        with patch.dict(os.environ, {"GITHUB_WORKFLOW": "Auto Merge PRs"}):
            self.assertFalse(
                self.code["settle_unevaluated"]("example/repo", value, "123")
            )


class MissingContextTests(unittest.TestCase):
    """A required name no check produces is named with both lists, never waited out."""

    setUp = AutoMergeTests.setUp

    def test_real_prefixed_gate_names_are_reported_as_missing_context(self):
        """ottplay-roku#98: the caller's names lost the gate's `check-N /` prefix."""
        value = pr()
        value["statusCheckRollup"] = [dict(check) for check in ROKU_OBSERVED] + [own_check()]
        self.assertFalse(self.code["check_state"](value, ROKU_REQUIRED, "123")[0])
        with self.assertRaisesRegex(RuntimeError, "validation context is missing") as raised:
            self.code["name_context_gap"]("example/repo", "98", ROKU_REQUIRED, "123", value)
        message = str(raised.exception)
        self.assertIn("'scan / CodeQL Analysis'", message)
        self.assertIn("'check-1 / scan / CodeQL Analysis'", message)
        self.assertIn("'BrightScript and package / Node 22.23.4'", message)
        self.assertIn("no check will ever carry the required name", message)

    def test_absent_name_waits_while_a_check_could_still_report_it(self):
        """A run still in progress is a wait, never a premature blocker."""
        value = pr()
        value["statusCheckRollup"] = [
            {"name": "CI", "status": "IN_PROGRESS"},
            own_check(),
        ]
        self.assertFalse(
            self.code["name_context_gap"]("example/repo", "98", {"CI gate"}, "123", value)
        )

    def test_absent_name_is_named_after_one_confirmation_read(self):
        """A name that is still absent a read later is reported, not slept on."""
        value = pr()
        value["statusCheckRollup"] = [dict(check) for check in ROKU_OBSERVED] + [own_check()]
        snapshot = unittest.mock.Mock(return_value=value)
        with patch.dict(os.environ, {"TOOLKIT_MISSING_CONTEXT_GRACE_SECONDS": "5"}), patch(
            "time.sleep"
        ), patch.dict(self.code, {"snapshot": snapshot}):
            with self.assertRaisesRegex(RuntimeError, "validation context is missing"):
                self.code["name_context_gap"]("example/repo", "98", {"CI gate"}, "123", value)
        snapshot.assert_called_once()
