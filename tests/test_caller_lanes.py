"""Refuse a bot lane that cannot start in the repository it is rendered for.

A lane that never starts is worse than a red check: a skipped job and a
`startup_failure` run both publish no verdict, so a repository whose approval and
merge never happened reads exactly like one that did not need them. These tests
pin the two shapes that produced that state — a job `if:` that requires
`github.event.repository.private`, and a `runner-labels` input that ends on the
`private-runner-not-configured` label whatever the repository is — and the one
place the profile is allowed to come from, which is the repository's own
visibility and not a copy of it in `.release-policy.json`.
"""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("caller_installer", ROOT / "scripts/install_release.py")
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

sys.path.insert(0, str(ROOT / "scripts"))
import converge_toolkit_pins as converge  # noqa: E402  pylint: disable=wrong-import-position

REF = "a" * 40
POLICY = {
    "repository": "owner/repo",
    "mode": "validation-only",
    "visibility": "public",
    "single_entry_ci": True,
    "validation_workflows": ["ci.yml"],
}
CI = """name: CI
on: {workflow_call: {}}
permissions: {contents: read}
jobs:
  tests:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: pytest
"""
# The caller the private trees carried into a public repository.
PRIVATE_GATE = """name: Auto Approve PRs
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  auto-approve:
    if: >-
      github.event.repository.private &&
      !github.event.pull_request.draft
    permissions:
      contents: read
      pull-requests: write
    uses: ./.github/workflows/toolkit-auto-approve-reusable-""" + REF + """.yml
    with:
      runner-labels: ${{ (vars.CI_RUNNER_MODE == 'self-hosted' || vars.CI_RUNNER_MODE == 'k3s') && (vars.CI_RUNNER_AUTOMATION_LABELS || '["private-runner-not-configured"]') || '["private-runner-not-configured"]' }}
"""
# The caller a public tree is rendered with: no visibility assumption in the
# gate, and a runner term that reads the one GitHub reports to the run.
PUBLIC_CALLER = """name: Auto Approve PRs
on:
  pull_request:
  pull_request_target:
permissions:
  contents: read
jobs:
  auto-approve:
    if: >-
      github.event.pull_request.head.repo.full_name == github.repository
    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/auto-approve-reusable.yml@""" + REF + """
    with:
      runner-labels: ${{ github.event.repository.private && (vars.CI_RUNNER_MODE == 'self-hosted' && (vars.CI_RUNNER_AUTOMATION_LABELS || '["private-runner-not-configured"]')) || '["ubuntu-24.04"]' }}
"""


class Consumer(unittest.TestCase):
    """A minimal consumer the renderer accepts, with the callers it is given."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write(".github/workflows/ci.yml", CI)
        self.policy = dict(POLICY)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def render(self, visibility="public", **workflows):
        self.policy["visibility"] = visibility
        self.write(".release-policy.json", json.dumps(self.policy))
        for name, content in workflows.items():
            self.write(".github/workflows/" + name.replace("_", "-") + ".yml", content)
        return installer.render(self.root)

    def cli(self, *arguments):
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts/install_release.py"), str(self.root), *arguments],
            capture_output=True, text=True, check=False,
        )


class CallerLaneTests(Consumer):
    """The private assumptions, the profiles they belong to, and the render's answer."""

    def test_a_private_gate_in_a_public_tree_names_the_lane_and_the_reason(self):
        self.write(".github/workflows/auto-approve.yml", PRIVATE_GATE)
        problems = installer.caller_lane_problems(self.root, "public")
        self.assertEqual(len(problems), 2)
        self.assertIn("auto-approve.yml:auto-approve", problems[0])
        self.assertIn("github.event.repository.private", problems[0])
        self.assertIn("'private-runner-not-configured'", problems[1])

    def test_the_refusal_reaches_the_render_and_the_check(self):
        with self.assertRaises(ValueError) as caught:
            self.render(visibility="public", auto_approve=PRIVATE_GATE)
        self.assertIn("Bot lane cannot start in a public repository", str(caught.exception))
        # A check that only names drift would report this tree green: the lane
        # never ran, so no rendered file is stale. The CLI must exit non-zero.
        checked = self.cli("--check")
        self.assertEqual(checked.returncode, 1, checked.stderr)
        self.assertIn("Bot lane cannot start", checked.stderr)

    def test_a_private_repository_may_carry_its_private_lane(self):
        files = self.render(visibility="private", auto_approve=PRIVATE_GATE)
        self.assertTrue(files)
        self.assertEqual(installer.caller_lane_problems(self.root, "private"), [])

    def test_a_public_repository_may_carry_the_public_caller(self):
        self.render(visibility="public", auto_approve=PUBLIC_CALLER)
        self.assertEqual(installer.caller_lane_problems(self.root, "public"), [])

    def test_a_label_guarded_by_the_repositorys_own_visibility_is_not_private_only(self):
        guarded = PUBLIC_CALLER.replace(
            "${{ github.event.repository.private &&",
            "${{ github.event.repository.private &&")
        self.render(visibility="public", auto_approve=guarded)
        self.assertEqual(installer.caller_lane_problems(self.root, "public"), [])

    def test_a_public_lane_says_which_platform_setting_it_depends_on(self):
        self.render(visibility="public", auto_approve=PUBLIC_CALLER)
        notes = installer.caller_lane_notes(self.root, {"visibility": "public"})
        self.assertEqual(len(notes), 1)
        self.assertIn("pull_request_target", notes[0])
        self.assertIn("Actions event policy", notes[0])
        self.render(visibility="private", auto_approve=PRIVATE_GATE)
        self.assertEqual(installer.caller_lane_notes(self.root, {"visibility": "private"}), [])

    def test_a_tree_with_no_caller_is_not_refused(self):
        self.assertTrue(self.render(visibility="public"))
        self.assertEqual(installer.caller_lane_problems(self.root, "public"), [])


class ProfileFromVisibilityTests(unittest.TestCase):
    """The writer reads the repository, so the profile cannot go stale in a copy."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write_policy("private")

    def write_policy(self, visibility):
        (self.root / ".release-policy.json").write_text(
            json.dumps({"repository": "owner/repo", "visibility": visibility}) + "\n",
            encoding="utf-8")

    def test_a_public_repository_renders_the_public_profile(self):
        reconciled = converge.reconcile_visibility(self.root, {"private": False})
        self.assertIn("private -> public", reconciled)
        self.assertIn('"visibility": "public"',
                      (self.root / ".release-policy.json").read_text(encoding="utf-8"))

    def test_a_policy_that_already_agrees_is_left_alone(self):
        self.assertIsNone(converge.reconcile_visibility(self.root, {"private": True}))
        self.assertIn('"visibility": "private"',
                      (self.root / ".release-policy.json").read_text(encoding="utf-8"))

    def test_a_reading_this_pass_did_not_take_changes_nothing(self):
        self.assertIsNone(converge.reconcile_visibility(self.root, None))
        self.assertIn('"visibility": "private"',
                      (self.root / ".release-policy.json").read_text(encoding="utf-8"))

    def test_a_private_repository_with_no_declared_profile_is_refused(self):
        (self.root / ".release-policy.json").write_text(
            json.dumps({"repository": "owner/repo"}) + "\n", encoding="utf-8")
        with self.assertRaises(converge.Refused) as caught:
            converge.reconcile_visibility(self.root, {"private": True})
        self.assertIn("names no visibility", str(caught.exception))

    def test_a_public_repository_with_no_declared_profile_keeps_the_default(self):
        (self.root / ".release-policy.json").write_text(
            json.dumps({"repository": "owner/repo"}) + "\n", encoding="utf-8")
        self.assertIsNone(converge.reconcile_visibility(self.root, {"private": False}))


class FakeApi:
    """The two calls an event policy needs, recorded in order."""

    def __init__(self, policies=None, status=200):
        self.policies = {"total_count": len(policies or []), "policies": policies or []}
        self.status = status
        self.calls = []

    def call(self, method, path, payload=None, version="2022-11-28"):
        self.calls.append((method, path, payload, version))
        if self.status != 200:
            return self.status, {"message": "Resource not accessible by integration"}, {}
        if method == "GET":
            return 200, self.policies, {}
        if method == "PATCH":
            return 200, dict(payload or {}, id=int(path.rsplit("/", 1)[-1])), {}
        return 201, dict(payload or {}, id=4242), {}


class EventPolicyTests(unittest.TestCase):
    """A default is not a record: the wave declares the allowance or says it exists."""

    CALLERS = ["auto-approve.yml", "auto-merge.yml"]

    def test_a_tree_with_no_policy_gets_one_declared(self):
        api = FakeApi()
        note, lane = converge.ensure_event_policy(api, "owner/repo", self.CALLERS, True)
        self.assertIn("Declared Actions event policy 4242", note)
        self.assertIsNone(lane)
        self.assertIn("pull_request_target", note)
        posted = [call for call in api.calls if call[0] == "POST"]
        self.assertEqual(len(posted), 1)
        payload = posted[0][2]
        self.assertEqual(payload["enforcement"], "active")
        self.assertEqual(payload["conditions"]["workflow_path"]["include"], self.CALLERS)
        self.assertEqual(payload["rules"][0]["parameters"]["allowed_events"],
                         ["pull_request_target"])
        self.assertEqual(posted[0][3], converge.POLICY_API_VERSION)

    def test_a_policy_that_already_covers_every_caller_changes_nothing(self):
        api = FakeApi(policies=[{"id": 1, "enforcement": "active", "conditions": {
            "workflow_path": {"include": self.CALLERS}}, "rules": [{
                "type": "restrict_action_events",
                "parameters": {"allowed_events": ["pull_request_target"]}}]}])
        self.assertEqual(
            converge.ensure_event_policy(api, "owner/repo", self.CALLERS, True), (None, None))
        self.assertEqual([call[0] for call in api.calls], ["GET"])

    def test_a_policy_missing_a_caller_is_extended_and_keeps_its_other_paths(self):
        api = FakeApi(policies=[{"id": 7, "name": "Existing", "enforcement": "active",
                                 "conditions": {"workflow_path": {
                                     "include": ["./auto-approve.yml", "./other.yml"]}},
                                 "rules": [{"type": "restrict_action_events",
                                            "parameters": {"allowed_events": ["pull_request_target"]}}]}])
        note, lane = converge.ensure_event_policy(api, "owner/repo", self.CALLERS, True)
        self.assertIn("Extended Actions event policy 7", note)
        self.assertIsNone(lane)
        patched = [call for call in api.calls if call[0] == "PATCH"]
        self.assertEqual(len(patched), 1)
        self.assertEqual(patched[0][1], "/repos/owner/repo/actions/policies/7")
        self.assertEqual(patched[0][2]["conditions"]["workflow_path"]["include"],
                         ["auto-approve.yml", "auto-merge.yml", "other.yml"])
        self.assertEqual(patched[0][2]["name"], "Existing")

    def test_a_policy_that_allows_another_event_does_not_answer_this_one(self):
        api = FakeApi(policies=[{"id": 9, "enforcement": "active", "conditions": {
            "workflow_path": {"include": self.CALLERS}}, "rules": [{
                "type": "restrict_action_events",
                "parameters": {"allowed_events": ["workflow_run"]}}]}])
        note, lane = converge.ensure_event_policy(api, "owner/repo", self.CALLERS, True)
        self.assertIn("Declared Actions event policy", note)
        self.assertIsNone(lane)

    def test_a_dry_run_names_what_it_would_declare_and_writes_nothing(self):
        api = FakeApi()
        note, lane = converge.ensure_event_policy(api, "owner/repo", self.CALLERS, False)
        self.assertIn("Would declare", note)
        self.assertIsNone(lane)
        self.assertEqual([call[0] for call in api.calls], ["GET"])

    def test_a_tree_with_no_caller_declares_nothing(self):
        api = FakeApi()
        self.assertEqual(converge.ensure_event_policy(api, "owner/repo", [], True), (None, None))
        self.assertEqual(api.calls, [])

    def test_a_refused_call_names_the_repository_and_the_status(self):
        api = FakeApi(status=403)
        with self.assertRaises(converge.Refused) as caught:
            converge.ensure_event_policy(api, "owner/repo", self.CALLERS, True)
        self.assertIn("owner/repo", str(caught.exception))
        self.assertIn("403", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
