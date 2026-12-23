"""Verify local-only private CI without GitHub or paid runner dependencies."""

import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load(name):
    """Load an executable module without invoking its command-line entrypoint."""
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


local = load("local_ci")
installer = load("install_release")

# What a local or self-hosted consumer render emits: the client, the runbook, the
# Sonar settings and the record of the bytes the render delivered. Named rather
# than counted, so a file nobody reviewed cannot arrive unnoticed.
# A local-mode render delivers no gate, so the message rule arrives as the hook it
# shares with every other mode: the two hooks, their installer and the list they
# judge against, beside the release engine.
LOCAL_RENDER = {
    ".github/toolkit-render.json",
    ".sonarcloud.properties",
    ".gitignore",
    ".githooks/commit-msg",
    ".githooks/pre-commit",
    "docs/release-workflow.md",
    "scripts/agent-config-paths.txt",
    "scripts/attribution-allowlist.txt",
    "scripts/check_agent_config.py",
    "scripts/install-hooks.sh",
    "scripts/release.py",
}
# A `self-hosted` tree declares `toolkit-drift.yml`, and the render carries the
# agent-configuration job inside that file rather than as one of its own: a new
# automatic workflow would have to be declared before the render would pass.
SELF_HOSTED_RENDER = LOCAL_RENDER


class LocalCITests(unittest.TestCase):
    """Exercise real local commands, failure propagation and workflow removal."""

    def setUp(self):
        """Create an isolated policy whose commands cannot touch a real repository."""
        self.temp = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "scripts").mkdir()
        (self.root / "scripts/ci.sh").write_text("exit 0\n")
        self.policy = {
            "repository": "owner/private",
            "visibility": "private",
            "mode": "validation-only",
            "ci_execution": "local",
            "validation_workflows": [],
            "local_checks": ["printf first > result"],
        }
        self.enterContext(mock.patch.object(local, "ROOT", self.root))

    def save(self):
        """Write the complete checked-in policy used by one scenario."""
        (self.root / ".release-policy.json").write_text(json.dumps(self.policy))

    def test_checks_execute_in_order_and_stop_on_failure(self):
        """A failed security command cannot be hidden by a later successful command."""
        self.policy["local_checks"] += ["exit 7", "printf bypass >> result"]
        self.save()
        with mock.patch("sys.argv", ["release.py", "check"]):
            self.assertEqual(local.main(), 1)
        self.assertEqual((self.root / "result").read_text(), "first")

    def test_status_and_doctor_never_launch_processes(self):
        """Configuration display requires neither a GitHub token nor a runner."""
        self.save()
        for command in ("status", "doctor"):
            with (
                mock.patch("sys.argv", ["release.py", command]),
                mock.patch.object(subprocess, "run") as run,
            ):
                self.assertEqual(local.main(), 0)
            run.assert_not_called()

    def test_invalid_policy_is_rejected_before_any_command(self):
        """An invalid trailing command fails before the valid first command starts."""
        self.policy["local_checks"].append(None)
        self.save()
        with mock.patch("sys.argv", ["release.py", "check"]):
            self.assertEqual(local.main(), 1)
        self.assertFalse((self.root / "result").exists())

    def test_self_hosted_policy_runs_the_same_local_commands(self):
        """Private-pool dependency validation must not disable the local gate."""
        self.policy["ci_execution"] = "self-hosted"
        self.policy["validation_workflows"] = ["dependency-validation.yml"]
        self.save()
        with mock.patch("sys.argv", ["release.py", "check"]):
            self.assertEqual(local.main(), 0)
        self.assertEqual((self.root / "result").read_text(), "first")

    def test_unknown_execution_mode_is_refused_before_any_command(self):
        """An unsupported mode fails instead of silently running a partial gate."""
        self.policy["ci_execution"] = "hosted-only"
        self.save()
        with mock.patch("sys.argv", ["release.py", "check"]):
            self.assertEqual(local.main(), 1)
        self.assertFalse((self.root / "result").exists())

    def test_status_reports_the_declared_execution_mode(self):
        """Status must not hardcode a mode the policy does not declare."""
        self.policy["ci_execution"] = "self-hosted"
        self.save()
        with (
            mock.patch("sys.argv", ["release.py", "status"]),
            mock.patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            self.assertEqual(local.main(), 0)
        self.assertEqual(json.loads(output.getvalue())["ci_execution"], "self-hosted")

    def workflow(self, name, text):
        """Write one reviewed workflow file into the fixture repository."""
        path = self.root / ".github/workflows" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def self_hosted(self, declared=("dependency-validation.yml",)):
        """Declare the private pool validators and write the declared files."""
        self.policy["ci_execution"] = "self-hosted"
        self.policy["validation_workflows"] = list(declared)
        for name in declared:
            self.workflow(
                name,
                "on:\n  pull_request:\npermissions:\n  contents: read\n"
                "jobs:\n  validate:\n    runs-on: [self-hosted, ci]\n    steps:\n"
                "      - run: true\n",
            )
        self.save()

    def test_self_hosted_render_keeps_the_local_client_and_runbook(self):
        """Rendering for the private pool writes the same local files."""
        self.self_hosted()
        files = installer.render(self.root)
        self.assertEqual(
            set(files),
            SELF_HOSTED_RENDER,
        )
        self.assertIn("sonar.organization=owner", files[".sonarcloud.properties"])
        self.assertIn('"self-hosted"', files["scripts/release.py"])
        self.assertIn(
            "dependency validation on the isolated private CI pool",
            files["docs/release-workflow.md"],
        )

    def test_self_hosted_accepts_declared_validators_and_manual_workflows(self):
        """A declared validator and a manual self-hosted job are both allowed."""
        self.self_hosted()
        self.workflow(
            "runner-smoke.yml",
            "on:\n  workflow_dispatch:\npermissions:\n  contents: read\n"
            "jobs:\n  smoke:\n    runs-on: >-\n"
            "      ${{ (vars.CI_RUNNER_MODE == 'self-hosted') && fromJSON(vars.CI_RUNNER_LABELS) }}\n"
            "    steps:\n      - run: true\n",
        )
        self.assertEqual(set(installer.render(self.root)), SELF_HOSTED_RENDER)

    def test_the_awkward_local_shape_renders_end_to_end(self):
        """One fixture for every rule the local shape touches, run through render().

        A declared validator, a manual smoke test that calls the bundle this
        repository vendors, and an undeclared-but-live automatic workflow all
        exercise different checks in the same tree. Rendering it once says
        whether the shape is admitted everywhere at once, instead of surfacing
        one enforcement point per fix.
        """
        self.self_hosted()
        bundle = "toolkit-runner-smoke-" + "a" * 40 + ".yml"
        (self.root / ".github/ci-toolkit-workflows.lock.json").write_text(
            json.dumps({"schema": 1, "files": {f".github/workflows/{bundle}": {}}})
        )
        self.workflow(
            bundle,
            "on:\n  workflow_call:\njobs:\n  smoke:\n    runs-on: [self-hosted, ci]\n",
        )
        self.workflow(
            "runner-smoke.yml",
            "on:\n  workflow_dispatch:\njobs:\n  smoke:\n"
            f"    uses: ./.github/workflows/{bundle}\n",
        )
        rendered = installer.render(self.root)
        # The declared validator and the manual caller are already in the tree:
        # the render must admit both rather than generate anything for them.
        self.assertTrue((self.root / ".github/workflows/dependency-validation.yml").is_file())
        self.assertTrue((self.root / ".github/workflows/runner-smoke.yml").is_file())
        self.assertNotIn("runner-smoke.yml", " ".join(rendered))
        # The same tree, with one automatic workflow nobody declared: refused,
        # and by name, so a reader knows which list to review.
        self.workflow(
            "release-bot.yml",
            "on:\n  schedule:\njobs:\n  bot:\n    runs-on: [self-hosted, ci]\n",
        )
        with self.assertRaisesRegex(ValueError, "release-bot.yml"):
            installer.render(self.root)

    def test_self_hosted_refuses_an_undeclared_automatic_workflow(self):
        """A new automatic workflow needs a reviewed policy declaration."""
        self.self_hosted()
        self.workflow(
            "auto-merge.yml",
            "on:\n  pull_request_target:\njobs:\n  merge:\n    uses: owner/repo/.github/workflows/merge.yml@main\n",
        )
        with self.assertRaisesRegex(ValueError, "validation_workflows"):
            installer.render(self.root)

    def test_self_hosted_refuses_a_missing_declared_workflow(self):
        """The declaration cannot name a file the repository does not have."""
        self.policy["ci_execution"] = "self-hosted"
        self.policy["validation_workflows"] = ["dependency-validation.yml"]
        self.save()
        with self.assertRaisesRegex(ValueError, "Declared workflow is missing"):
            installer.render(self.root)

    def test_a_manual_workflow_may_call_a_bundle_this_repository_vendors(self):
        """A smoke test must exercise the bundle that ships, not a copy of it."""
        self.self_hosted()
        bundle = ".github/workflows/toolkit-runner-smoke-" + "a" * 40 + ".yml"
        (self.root / ".github/ci-toolkit-workflows.lock.json").write_text(
            json.dumps({"schema": 1, "files": {bundle: {"source_sha": "a" * 40}}})
        )
        self.workflow(
            "runner-smoke.yml",
            "on:\n  workflow_dispatch:\njobs:\n  smoke:\n"
            f"    uses: ./{bundle}\n    with:\n      profile: ci\n",
        )
        self.assertEqual(set(installer.render(self.root)), SELF_HOSTED_RENDER)

    def test_a_manual_workflow_still_refuses_a_remote_it_does_not_carry(self):
        """Vendored code is the exception; a remote pin is what the rule forbids."""
        self.self_hosted()
        (self.root / ".github/ci-toolkit-workflows.lock.json").write_text(
            json.dumps({"schema": 1, "files": {}})
        )
        self.workflow(
            "runner-smoke.yml",
            "on:\n  workflow_dispatch:\njobs:\n  smoke:\n"
            "    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/"
            "runner-smoke.yml@" + "b" * 40 + "\n",
        )
        with self.assertRaisesRegex(ValueError, "does not carry"):
            installer.render(self.root)

    def test_a_manual_workflow_refuses_a_local_file_the_lock_does_not_record(self):
        """A hand copy beside the vendored bundles is still uncarried code."""
        self.self_hosted()
        (self.root / ".github/ci-toolkit-workflows.lock.json").write_text(
            json.dumps({"schema": 1, "files": {}})
        )
        self.workflow("bespoke.yml", "on:\n  workflow_call: {}\njobs:\n  work:\n    runs-on: [self-hosted, ci]\n")
        self.workflow(
            "runner-smoke.yml",
            "on:\n  workflow_dispatch:\njobs:\n  smoke:\n"
            "    uses: ./.github/workflows/bespoke.yml\n",
        )
        with self.assertRaisesRegex(ValueError, "does not carry"):
            installer.render(self.root)

    def test_self_hosted_refuses_a_hosted_manual_workflow(self):
        """A manual job on a hosted runner still leaves the private pool."""
        self.self_hosted()
        self.workflow(
            "runner-smoke.yml",
            "on:\n  workflow_dispatch:\njobs:\n  smoke:\n    runs-on: ubuntu-24.04\n"
            "    steps:\n      - run: true\n",
        )
        with self.assertRaisesRegex(ValueError, "hosted workflow"):
            installer.render(self.root)

    def test_a_manual_workflow_makes_a_vendored_bundle_reachable(self):
        """The smoke test that calls the shipped bundle keeps it reached."""
        self.self_hosted()
        bundle = "toolkit-runner-smoke-" + "a" * 40 + ".yml"
        (self.root / ".github/ci-toolkit-workflows.lock.json").write_text(
            json.dumps({"schema": 1, "files": {f".github/workflows/{bundle}": {}}})
        )
        self.workflow(
            bundle,
            "on:\n  workflow_call:\njobs:\n  smoke:\n    runs-on: [self-hosted, ci]\n",
        )
        self.workflow(
            "runner-smoke.yml",
            "on:\n  workflow_dispatch:\njobs:\n  smoke:\n"
            f"    uses: ./.github/workflows/{bundle}\n",
        )
        self.assertEqual(set(installer.render(self.root)), SELF_HOSTED_RENDER)

    def test_self_hosted_requires_a_caller_for_a_reusable_workflow(self):
        """A reusable workflow no file calls at all is still refused."""
        self.self_hosted()
        self.workflow("reusable.yml", "on:\n  workflow_call:\njobs:\n  work:\n    runs-on: [self-hosted, ci]\n")
        with self.assertRaisesRegex(ValueError, "not called by any workflow"):
            installer.render(self.root)
        self.workflow(
            "auto-approve.yml",
            "on:\n  pull_request_target:\njobs:\n  approve:\n"
            "    uses: ./.github/workflows/reusable.yml\n",
        )
        self.policy["validation_workflows"].append("auto-approve.yml")
        self.save()
        self.assertEqual(set(installer.render(self.root)), SELF_HOSTED_RENDER)

    def test_self_hosted_render_refuses_a_hosted_quality_gate(self):
        """A leftover hosted gate would claim a status this policy does not have."""
        self.policy["ci_execution"] = "self-hosted"
        self.save()
        gate = self.root / ".github/workflows/quality-gate.yml"
        gate.parent.mkdir(parents=True)
        gate.write_text("name: gate\n")
        with self.assertRaisesRegex(ValueError, "quality-gate"):
            installer.render(self.root)

    def test_render_has_no_hosted_workflow_and_preserves_publication_boundary(self):
        """Local rendering emits only the nonpublishing client, runbook and settings."""
        self.save()
        files = installer.render(self.root)
        self.assertEqual(
            set(files),
            LOCAL_RENDER,
        )
        self.assertIn("sonar.organization=owner", files[".sonarcloud.properties"])
        self.assertIn(
            'choices=["check", "status", "doctor"]', files["scripts/release.py"]
        )
        self.assertNotIn('"gh"', files["scripts/release.py"])
        workflow = self.root / ".github/workflows/quality-gate.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("name: old hosted workflow\n")
        with self.assertRaisesRegex(ValueError, "Archive"):
            installer.render(self.root)

    def test_only_manual_self_hosted_jobs_can_remain(self):
        """A manual deploy must not hide a hosted prerequisite or an automatic trigger."""
        self.save()
        workflow = self.root / ".github/workflows/deploy.yml"
        workflow.parent.mkdir(parents=True)
        manual = "on: {workflow_dispatch: {}}\njobs:\n  deploy:\n    runs-on: [self-hosted, LAN]\n"
        workflow.write_text(manual)
        installer.render(self.root)
        for unavailable in (
            manual + "  select:\n    runs-on: ubuntu-latest\n",
            manual
            + "  validate:\n    uses: owner/repo/.github/workflows/ci.yml@main\n",
            manual.replace("workflow_dispatch", "push"),
        ):
            workflow.write_text(unavailable)
            with self.assertRaisesRegex(ValueError, "Archive"):
                installer.render(self.root)


if __name__ == "__main__":
    unittest.main()
