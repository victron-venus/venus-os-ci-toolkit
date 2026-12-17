"""A bot's toolkit upgrade is completed as one pin move, or refused."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "renovate_toolkit_pin", ROOT / "scripts/renovate_toolkit_pin.py"
)
pin = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pin)

PIN = "2cdf603f9933740252f038af4218c2a2547aa6a3"
OTHER = "32127949eec3b9b6505d25c8674c9aeefd927a63"
CALLER = """name: CI
on: {workflow_call: {}}
permissions: {contents: read}
jobs:
  check:
    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/runner-ladder.yml@%s
"""


class RefusalTests(unittest.TestCase):
    """Every shape this task cannot make whole fails instead of publishing."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.consumer = Path(temporary.name)
        self.write(".github/workflows/ci.yml", CALLER % PIN)

    def write(self, name, content):
        path = self.consumer / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def policy(self, **fields):
        base = {
            "repository": "owner/repo",
            "mode": "validation-only",
            "visibility": "public",
            "single_entry_ci": True,
            "validation_workflows": ["ci.yml"],
        }
        base.update(fields)
        self.write(".release-policy.json", json.dumps(base, indent=2) + "\n")

    def test_a_tree_naming_two_revisions_is_refused(self):
        self.write(".github/workflows/other.yml", CALLER % OTHER)
        with self.assertRaises(pin.Refused) as caught:
            pin.proposed_revision(self.consumer)
        self.assertIn(PIN, str(caught.exception))
        self.assertIn(OTHER, str(caught.exception))

    def test_a_tree_naming_no_revision_has_nothing_to_complete(self):
        self.consumer.joinpath(".github/workflows/ci.yml").unlink()
        self.assertIsNone(pin.proposed_revision(self.consumer))
        self.assertEqual(pin.complete(self.consumer), [])

    def test_a_repository_without_a_policy_is_not_edited(self):
        self.assertEqual(pin.complete(self.consumer), [])
        self.assertFalse((self.consumer / ".release-policy.json").exists())

    def test_the_toolkit_own_policy_is_not_touched(self):
        self.policy(repository="victron-venus/venus-os-ci-toolkit")
        self.assertEqual(pin.complete(self.consumer), [])

    def test_a_renderer_that_is_not_the_proposed_revision_is_refused(self):
        self.policy()
        original = pin.source_revision.current
        self.addCleanup(setattr, pin.source_revision, "current", original)
        pin.source_revision.current = lambda root: OTHER
        with self.assertRaises(pin.Refused) as caught:
            pin.complete(self.consumer)
        self.assertIn(OTHER, str(caught.exception))
        self.assertIn(PIN, str(caught.exception))
        # Nothing is written when the renderer cannot prove it is the record.
        self.assertNotIn("provenance", json.loads((self.consumer / ".release-policy.json").read_text()))
        self.assertEqual((self.consumer / ".github/workflows/ci.yml").read_text(), CALLER % PIN)


class SnapshotTests(unittest.TestCase):
    """A refused task returns the checkout to the state the bot left behind."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.root = root
        for name, content in (("kept.txt", "untouched\n"), ("bot.yml", "pinned: old\n")):
            (root / name).write_text(content)
        self.git("init", "-b", "main")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-m", "fixture")
        self.git("remote", "add", "origin", str(root))
        # The bot's own edit is already in the working tree when the task starts.
        (root / "bot.yml").write_text("pinned: new\n")

    def git(self, *arguments):
        import subprocess
        completed = subprocess.run(["git", "-C", str(self.root), *arguments],
                                   capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_restore_keeps_the_bots_edit_and_removes_this_tasks_writes(self):
        saved = pin.snapshot(self.root)
        self.assertEqual(saved, {"bot.yml": (b"pinned: new\n", (self.root / "bot.yml").stat().st_mode)})
        (self.root / "bot.yml").write_text("pinned: half-moved\n")
        (self.root / "generated.yml").write_text("rendered\n")
        (self.root / "kept.txt").write_text("touched by the render\n")
        restored = pin.restore(self.root, saved)
        self.assertEqual((self.root / "bot.yml").read_text(), "pinned: new\n")
        self.assertEqual((self.root / "kept.txt").read_text(), "untouched\n")
        self.assertFalse((self.root / "generated.yml").exists())
        self.assertEqual(sorted(restored), ["bot.yml", "generated.yml", "kept.txt"])
        self.assertEqual(pin.dirty_paths(self.root), ["bot.yml"])


class PresetTests(unittest.TestCase):
    """The bot proposes no toolkit pin, because the render is its only writer."""

    def test_the_ci_preset_disables_the_toolkit_package_and_runs_no_task(self):
        preset = json.loads((ROOT / "renovate-ci.json").read_text())
        self.assertEqual([rule for rule in preset["packageRules"] if "postUpgradeTasks" in rule], [])
        toolkit = [
            rule for rule in preset["packageRules"]
            if rule.get("matchPackageNames") in (
                ["victron-venus/venus-os-ci-toolkit",
                 "https://github.com/victron-venus/venus-os-ci-toolkit"],
            )
        ]
        self.assertEqual(len(toolkit), 1)
        rule = toolkit[0]
        # Disabled, so no manager can propose it: a rule that merely restricts
        # where the pin moves still leaves a bot writing part of the tree.
        self.assertIs(rule["enabled"], False)
        self.assertNotIn("matchManagers", rule)
        # Last, so nothing after it can re-enable what it disables.
        self.assertIs(preset["packageRules"][-1], rule)

    def test_the_runner_offers_no_command_that_renders_a_pin(self):
        import subprocess
        runner = (ROOT / "renovate-runner.cjs").read_text()
        self.assertNotIn("/toolkit/", runner)
        # The reviewed generators are still exact literals, and still refuse a
        # command with anything appended to it.
        script = r"""
const assert = require('node:assert/strict');
const config = require(process.argv[1]);
const command = 'uv export --locked --offline --no-build --no-dev --no-emit-project --format requirements-txt --output-file .renovate-constraints.txt';
assert(config.allowedCommands.some((pattern) => new RegExp(pattern).test(command)));
for (const candidate of [command + ' --force', 'python3 /toolkit/scripts/renovate_toolkit_pin.py .',
  'sh -c "' + command + '"'])
  assert(!config.allowedCommands.some((pattern) => new RegExp(pattern).test(candidate)));
"""
        completed = subprocess.run(["node", "-e", script, str(ROOT / "renovate-runner.cjs")],
                                   capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        # And the sweep no longer mounts this checkout to run a task in.
        workflow = (ROOT / ".github/workflows/renovate.yml").read_text()
        self.assertNotIn(":/toolkit", workflow)


if __name__ == "__main__":
    unittest.main()
