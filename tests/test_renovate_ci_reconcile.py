"""Guard the Renovate Codecov reconciliation workflow and document its activation limit."""

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/renovate-ci-reconcile.yml"
DOCUMENTATION = ROOT / "docs/DEPENDENCY_UPDATES.md"
AUTOMATION_ACCOUNT = "californiantiramisu"


class RenovateCIReconcileTests(unittest.TestCase):
    def setUp(self):
        self.source = WORKFLOW.read_text()
        self.workflow = yaml.load(self.source, Loader=yaml.BaseLoader)
        self.job = next(iter(self.workflow["jobs"].values()))
        self.guard = " ".join(str(self.job["if"]).split())

    def test_only_the_automation_account_can_trigger_the_push(self):
        self.assertIn(
            "github.event.pull_request.user.login == '" + AUTOMATION_ACCOUNT + "'",
            self.guard,
        )
        self.assertIn(
            "github.event.pull_request.head.ref == 'renovate/ci-workflows'",
            self.guard,
        )
        self.assertIn(
            "github.event.pull_request.head.repo.full_name == github.repository",
            self.guard,
        )
        self.assertIn("github.event_name == 'workflow_dispatch'", self.guard)
        self.assertNotIn("github.actor", self.guard)
        self.assertNotIn("github.triggering_actor", self.guard)
        self.assertNotIn("github.event.sender.login", self.guard)
        actor_step = next(
            step for step in self.job["steps"] if step.get("name") == "Verify the dispatch actor"
        )
        self.assertEqual(actor_step["env"]["TRIGGERING_ACTOR"], "${{ github.triggering_actor }}")
        self.assertIn("$TRIGGERING_ACTOR\" != '" + AUTOMATION_ACCOUNT + "'", actor_step["run"])
        self.assertIn("exit 1", actor_step["run"])

    def test_post_merge_limitation_is_explicit_and_not_worked_around_with_pr_head_code(self):
        # pull_request_target and workflow_dispatch read the workflow definition from
        # the default branch. A PR-head trigger would execute untrusted branch code
        # with the push token; the workflow must not add one to run before merge.
        triggers = set(self.workflow["on"])
        self.assertEqual(triggers, {"pull_request_target", "workflow_dispatch"})
        self.assertNotIn("pull_request", triggers)
        self.assertNotIn("push", triggers)
        for text, name in ((self.source, "workflow"), (DOCUMENTATION.read_text(), "docs")):
            lowered = text.lower()
            self.assertIn("pull_request_target", lowered, name)
            self.assertRegex(lowered, r"default branch|merged? (to|into) `?main", name)
            self.assertIn("before", lowered, name)
            self.assertIn("merge", lowered, name)

    def test_trusted_scripts_run_from_default_branch_against_pr_data(self):
        steps = self.job["steps"]
        checkouts = [step for step in steps if step.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(len(checkouts), 2)
        trusted, workspace = checkouts
        self.assertEqual(trusted["with"]["path"], "trusted")
        self.assertIn("default_branch", trusted["with"]["ref"])
        self.assertEqual(workspace["with"]["path"], "workspace")
        self.assertIn("head.sha", workspace["with"]["ref"])
        script = next(step["run"] for step in steps if "reconcile_codecov_pin.py" in step.get("run", ""))
        self.assertIn("python3 trusted/scripts/reconcile_codecov_pin.py", script)
        self.assertIn("--root workspace", script)
        self.assertIn("--push", script)


if __name__ == "__main__":
    unittest.main()
