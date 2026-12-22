"""Every rendered validator answers the branch, not only the change it arrived with.

"Is this change acceptable" and "is what is on the branch right now acceptable"
are different questions. A validator that only runs on `pull_request` answers the
first and never asks the second, so a pin render, a re-record or a bot push can
put a default branch out of step with its own tree while it reads green - the
green is an absence of asks, not a result.

The list of validators below is derived from what each rendered workflow does,
never from a list of names: a name list is the hand patch it is meant to replace,
and this estate has already paid twice for a hand patch that quietly covered less
than the rule it stood for. A validator is a workflow whose steps read the tree
and report (and a gate that composes such workflows), as opposed to one whose
steps publish, merge or approve - those are the estate's bot and release lanes
and are out of scope by what they do, not by what they are called.

The rendering side is the authority: `install_release.py` writes the gate, the
release pipeline and the standalone drift check, so this test asserts on those
renders and cannot be satisfied by editing one consumer.
"""

import copy
import importlib.util
import re
import unittest
from pathlib import Path

import yaml

from test_change_aware_workflows import job_runs

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "default_branch_installer", ROOT / "scripts/install_release.py"
)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

GATE = "quality-gate.yml"
PROFILE = "release-quality-gate.yml"
PIPELINE = "release-pipeline.yml"
DRIFT = "toolkit-drift.yml"
ADAPTER = """name: CI
on: {workflow_call: {}}
permissions: {contents: read}
jobs:
  tests:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: python3 -m pytest
"""

# What a step that reports on a tree runs, and what a step that changes the
# world outside the run does. Both are read off the rendered text, because a
# workflow that publishes is a caller of validators rather than one of them.
REPORTS = re.compile(
    r"(?:--check\b|--vendored-check|pytest|unittest|actionlint|scripts/ci\.sh"
    r"|\b(?:check|drift|compare|validate|verify)[\w-]*)"
)
MUTATES = re.compile(
    r"(?:gh release (?:create|upload)|gh pr merge|gh pr review|gh api [^\n]*merge"
    r"|create-pull-request|twine upload|docker push|npm publish|cargo publish"
    r"|kubectl apply|terraform apply|helm (?:upgrade|install)|git push"
    r"|gh variable set|release_control\.py|release\.py (?:collect|publish)"
    r"|publish_verified|stage_release_assets)"
)
LOCAL_CALL = re.compile(r"\./\.github/workflows/([\w.-]+\.ya?ml)")
# The release decision, which is the one answer that must never stand in for the
# branch answer: preparation says whether a release is due, and a closed cycle
# says no.
RELEASE_DECISION = ("prepare", "proven")


def push_of(workflow, branch):
    """Whether this workflow's own triggers fire on a push to the branch."""
    on = workflow.get("on", workflow.get(True))
    if isinstance(on, str):
        on = {on: None}
    elif isinstance(on, list):
        on = {name: None for name in on}
    if not isinstance(on, dict) or "push" not in on:
        return False
    push = on["push"]
    if not isinstance(push, dict):
        return True
    branches = push.get("branches")
    return branches is None or branch in branches


def calls(workflow):
    """The rendered workflow files this one calls from a job."""
    found = []
    for job in (workflow.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        match = LOCAL_CALL.search(str(job.get("uses") or ""))
        if match:
            found.append(Path(match.group(1)).name)
    return found


def runs_check(workflow):
    """Whether any step reads the tree and reports on it."""
    for job in (workflow.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if isinstance(step, dict) and REPORTS.search(str(step.get("run") or "")):
                return True
    return False


def mutates(workflow):
    """Whether any step changes something outside the checkout."""
    for job in (workflow.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if isinstance(step, dict) and MUTATES.search(str(step.get("run") or "")):
                return True
    return False


def gate_ready(wrapper):
    """A documented verdict script is a check even when it names no command."""
    for job in (wrapper.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            text = str(step.get("run") or "")
            if "Release blocked" in text or "results" in text and "SystemExit" in text:
                return True
    return False


def validators(workflows):
    """Derive the reporting workflows from what they do, never from their names."""
    found = set()
    for name, workflow in workflows.items():
        if mutates(workflow):
            continue
        callees = calls(workflow)
        if runs_check(workflow) or gate_ready(workflow) or len(callees) >= 2:
            found.add(name)
    return found


def push_context(policy, branch):
    """A push is a beta run: the renderer freezes the channel as beta on push."""
    return {
        "github": {
            "event_name": "push",
            "ref": "refs/heads/" + branch,
            "repository": policy["repository"],
        },
        "inputs": {"channel": "beta"},
    }


def runs_on_closed_push(job, policy, branch):
    """Run the job's own condition for a push that ends in no release at all.

    Preparation answers "is a release due", and a closed cycle answers no, which
    is the state a merged tree sits in for most of a night. The job's needs carry
    their most pessimistic release decision: nothing to build, no status.
    """
    needs = {"prepare": {"result": "success", "outputs": {}},
             "proven": {"result": "success", "outputs": {"proven": "false"}}}
    for name in job.get("needs", []) if isinstance(job.get("needs"), list) else [job.get("needs")]:
        if name and name not in needs:
            needs[name] = {"result": "success", "outputs": {"run": "true"}}
    return job_runs(job, needs, **push_context(policy, branch))


def answers_push(name, workflows, policy, branch, seen=frozenset()):
    """Whether this rendered workflow runs for a push that releases nothing."""
    if name in seen or name not in workflows:
        return False
    workflow = workflows[name]
    if push_of(workflow, branch):
        return True
    # A gate reports what the checks it composes report: a channel profile that
    # runs the tree's own validators answers the branch through them, even when
    # this file's own check name is produced only on a pull request.
    composed = set(calls(workflow)) & set(workflows)
    if composed and all(
        answers_push(child, workflows, policy, branch, seen | {name}) for child in composed
    ):
        return True
    for caller, calling in workflows.items():
        for key, job in (calling.get("jobs") or {}).items():
            if not isinstance(job, dict) or name not in calls({"jobs": {key: job}}):
                continue
            if not runs_on_closed_push(job, policy, branch):
                continue
            if answers_push(caller, workflows, policy, branch, seen | {name}):
                return True
    return False


def audit(workflows, policy):
    """The rendered validators that a default-branch push cannot reach."""
    branch = policy.get("default_branch", "main")
    return sorted(
        name
        for name in validators(workflows)
        if not answers_push(name, workflows, policy, branch)
    )


VERSIONING = {
    "schema": 1,
    "promotion": "promote-bytes",
    "files": [
        {
            "path": "VERSION",
            "format": "text",
            "field": "",
            "package": "pkg",
            "value": "package",
            "ecosystem": "pep440",
        }
    ],
    "artifacts": [],
    "toolkit_revision": "a" * 40,
    "required_build_receipts": [],
}


class RenderedTrees(unittest.TestCase):
    """Render one tree per mode the toolkit writes, and read it as the estate does."""

    def tree(self, policy):
        """The workflows the renderer writes for this policy, as the tree gets them."""
        workflows = {}
        local = policy.get("ci_execution") in {"local", "self-hosted"}
        if not local:
            workflows[GATE] = yaml.safe_load(installer.dump(installer.quality(policy)))
        if policy.get("mode", "release") == "release":
            workflows[PIPELINE] = yaml.safe_load(installer.dump(installer.release(policy)))
        if DRIFT in (policy.get("validation_workflows") or []):
            workflows[DRIFT] = yaml.safe_load(
                installer.drift_workflow(policy, standalone=policy.get("ci_execution") == "self-hosted")
            )
        return workflows

    def release_policy(self, **overrides):
        return {
            "repository": "owner/repo",
            "mode": "release",
            "default_branch": "main",
            "visibility": "public",
            "single_entry_ci": True,
            "validation_workflows": ["ci.yml", DRIFT],
            "change_scope": {"always_validate_workflows": ["ci.yml"]},
            "versioning": VERSIONING,
        } | overrides

    def test_a_release_tree_answers_a_push_that_releases_nothing(self):
        policy = self.release_policy()
        workflows = self.tree(policy)
        self.assertIn(GATE, workflows)
        self.assertIn(PIPELINE, workflows)
        checks = workflows[PIPELINE]["jobs"]["checks"]
        self.assertIn("github.event_name == 'push'", checks["if"], "a push asks the tree question")
        self.assertIn("needs.proven.outputs.proven", checks["if"], "the recorded proof still stands it down")
        self.assertEqual(audit(workflows, policy), [])

    def test_a_validation_only_tree_answers_a_push_directly(self):
        policy = self.release_policy(mode="validation-only")
        workflows = self.tree(policy)
        self.assertEqual(audit(workflows, policy), [])
        self.assertTrue(push_of(workflows[GATE], "main"), "the gate is its own push entry")

    def test_a_self_hosted_tree_answers_a_push_without_a_gate(self):
        policy = self.release_policy(
            mode="validation-only", ci_execution="self-hosted", local_checks=["scripts/ci.sh"]
        )
        workflows = self.tree(policy)
        self.assertNotIn(GATE, workflows, "self-hosted mode renders no gate to call it")
        self.assertEqual(audit(workflows, policy), [])
        self.assertTrue(push_of(workflows[DRIFT], "main"))

    def test_the_derived_set_is_the_reporting_workflows_and_not_everything(self):
        policy = self.release_policy()
        workflows = self.tree(policy)
        derived = validators(workflows)
        self.assertIn(GATE, derived, "a gate composes validators; it reports, it does not publish")
        self.assertIn(DRIFT, derived)
        self.assertNotIn(PIPELINE, derived, "a publisher is a caller of validators, not one")

    def test_a_channel_profile_asks_the_default_checks_on_every_channel(self):
        """Beta adds validators; it may not stand the tree's own checks down."""
        policy = self.release_policy(
            channel_validation_workflows={"beta": ["beta-checks.yml"]}
        )
        workflows = self.tree(policy)
        workflows[PROFILE] = yaml.safe_load(installer.dump(installer.release_quality(policy)))
        for name, text in (("ci.yml", ADAPTER), ("beta-checks.yml", ADAPTER)):
            workflows[name] = yaml.safe_load(text)
        profile = workflows[PROFILE]
        self.assertTrue(push_of(workflows[PIPELINE], "main"))
        for job_name, job in profile["jobs"].items():
            if job_name.startswith(("check-", "coverage-")):
                self.assertNotIn(
                    "inputs.channel", str(job.get("if")),
                    "a release profile must not switch a default check off",
                )
        self.assertTrue(any(name.startswith("beta-check-") for name in profile["jobs"]))
        self.assertEqual(audit(workflows, policy), [])

    def test_a_drift_check_that_skips_the_branch_is_caught(self):
        """The defect this rule replaces, re-rendered: the audit must bite."""
        policy = self.release_policy(
            mode="validation-only", ci_execution="self-hosted", local_checks=["scripts/ci.sh"]
        )
        workflows = self.tree(policy)
        broken = copy.deepcopy(workflows[DRIFT])
        on = broken.get("on", broken.get(True))
        self.assertIn("push", on, "the render is what puts it there")
        del on["push"]
        workflows[DRIFT] = broken
        self.assertEqual(audit(workflows, policy), [DRIFT])

    def test_a_gate_that_waits_for_a_release_decision_is_caught(self):
        """A merge between cycles published no verdict at all; so must redden here."""
        policy = self.release_policy()
        workflows = self.tree(policy)
        checks = workflows[PIPELINE]["jobs"]["checks"]
        self.assertIn(" || github.event_name == 'push'", checks["if"])
        checks["if"] = checks["if"].replace(" || github.event_name == 'push'", "")
        self.assertEqual(
            audit(workflows, policy),
            [GATE, DRIFT],
            "the gate cannot answer, and the drift check it calls cannot either",
        )


class ShippedPipelines(unittest.TestCase):
    """The condition the renderer writes is the one the proof adapter rewrites."""

    def test_a_closed_release_cycle_cannot_skip_the_validators(self):
        policy = RenderedTrees("test_a_release_tree_answers_a_push_that_releases_nothing").release_policy()
        workflow = yaml.safe_load(installer.dump(installer.release(policy)))
        checks = workflow["jobs"]["checks"]
        self.assertIn(installer.RELEASE_CHECKS_DUE, checks["if"])
        self.assertTrue(
            runs_on_closed_push(checks, policy, "main"),
            "a push that lands while a cycle is closed still runs the validators",
        )
