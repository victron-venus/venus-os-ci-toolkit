"""The caches a repository keeps, and the ones it must not keep twice.

A cache is scoped to the ref that saved it, so a key `main` already holds is still a
miss inside `refs/pull/<n>/merge` — and every go job on a pull request saved a second
copy of the same module tree. Measured on 2026-12-18 in `venus-os-ci-toolkit`: two
merged pull requests held 1 386 MB + 830 MB each, verbatim copies of what `main`
carried, and five closed pull requests together held 5 683 MB of a pool capped at
10 GB. Eviction deletes by last access, so the smallest entry in the repository — the
runner-budget measurement, 0.7 MB — was the first thing a full pool took.
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "actions" / "setup-go" / "action.yml"
KEY = ROOT / "actions" / "setup-go" / "cache-key.sh"
PRUNE = ROOT / "scripts" / "prune_pull_request_caches.sh"
PRUNE_WORKFLOW = ROOT / ".github" / "workflows" / "cache-prune.yml"


class CacheKeyTests(unittest.TestCase):
    """The key moves when a module file moves, and not otherwise."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def fingerprint(self, version="1.27.5"):
        output = self.root / "out.txt"
        output.write_text("")
        environment = dict(os.environ, GITHUB_OUTPUT=str(output), GO_VERSION_INPUT=version)
        subprocess.run(["bash", str(KEY)], cwd=self.root, env=environment, check=True)
        values = dict(line.split("=", 1) for line in output.read_text().splitlines() if "=" in line)
        return values

    def write(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def test_the_same_module_files_give_the_same_key(self):
        self.write("go.sum", "module a\n")
        self.write("tools/b/go.sum", "module b\n")
        first = self.fingerprint()
        self.assertEqual(first["hash"], self.fingerprint()["hash"])
        self.assertRegex(first["hash"], r"^[0-9a-f]{32}$")
        self.assertEqual(first["files"], "2")

    def test_a_changed_module_file_changes_the_key(self):
        self.write("go.sum", "module a\n")
        before = self.fingerprint()["hash"]
        self.write("go.sum", "module a\nmodule b v1.0.0\n")
        self.assertNotEqual(before, self.fingerprint()["hash"], "a cache must not outlive go.sum")

    def test_a_module_file_that_moves_changes_the_key(self):
        # Same bytes, different path: the key names the file as well as its content,
        # because the path says which module set this is.
        self.write("one/go.sum", "module a\n")
        before = self.fingerprint()["hash"]
        (self.root / "one" / "go.sum").unlink()
        self.write("two/go.sum", "module a\n")
        self.assertNotEqual(before, self.fingerprint()["hash"])

    def test_the_go_version_is_part_of_the_key(self):
        self.write("go.sum", "module a\n")
        self.assertNotEqual(self.fingerprint("1.26.12")["hash"], self.fingerprint("1.27.5")["hash"])

    def test_vendored_module_files_are_ignored(self):
        # A vendored tree already stands in for the module cache; hashing it as well
        # would churn the key on every vendored update for no benefit.
        self.write("go.sum", "module a\n")
        self.write("vendor/x/go.sum", "module z\n")
        self.assertEqual(self.fingerprint()["files"], "1")


class WrapperTests(unittest.TestCase):
    """The shared setup action restores everywhere and saves where a save is unique."""

    def setUp(self):
        self.action = yaml.load(WRAPPER.read_text(), Loader=yaml.BaseLoader)
        self.steps = {step.get("name"): step for step in self.action["runs"]["steps"]}

    def test_the_module_caches_are_restored_on_every_run(self):
        restore = self.steps["Restore the Go module and build caches"]
        self.assertIn("actions/cache/restore", restore["uses"])
        self.assertIsNone(restore.get("if"), "a restore gate would cost every pull request its cache")

    def test_the_save_is_gated_off_a_pull_request_and_off_an_exact_hit(self):
        save = self.steps["Save the Go module and build caches"]
        condition = str(save["if"])
        self.assertIn("github.event_name != 'pull_request'", condition)
        self.assertIn("steps.go-cache.outputs.cache-hit != 'true'", condition)

    def test_the_restore_and_the_save_share_one_key(self):
        restore = self.steps["Restore the Go module and build caches"]["with"]
        save = self.steps["Save the Go module and build caches"]["with"]
        self.assertEqual(restore["key"], save["key"])
        self.assertEqual(restore["path"], save["path"])

    def test_the_key_comes_from_the_repository_owned_fingerprint(self):
        for name in ("Restore the Go module and build caches", "Save the Go module and build caches"):
            self.assertIn("steps.key.outputs.hash", self.steps[name]["with"]["key"])
            self.assertNotIn("hashFiles", self.steps[name]["with"]["key"])

    def test_the_setup_action_keeps_no_cache_of_its_own(self):
        # Its own cache is the one that duplicates: a pull request's exact key is
        # still a miss inside its merge ref, so it saves a second copy regardless.
        setups = [step for name, step in self.steps.items() if name.startswith("Setup Go")]
        self.assertEqual(len(setups), 2, "one step per way of naming the version")
        for step in setups:
            self.assertEqual(step["with"]["cache"], "false")

    def test_the_tools_are_optional_so_a_lean_job_stays_lean(self):
        self.assertIn("if", self.steps["Install common tools"])
        self.assertIn("tools", self.action["inputs"])


class PruneGuardTests(unittest.TestCase):
    """The prune touches one ref, and refuses everything else before it deletes."""

    def run_prune(self, *arguments, environment=None):
        return subprocess.run(["bash", str(PRUNE), *arguments], capture_output=True, text=True,
                              env=dict(os.environ, GITHUB_REPOSITORY="owner/repo",
                                       **(environment or {})), check=False)

    def test_a_number_that_is_not_a_pull_request_is_refused(self):
        result = self.run_prune("refs/heads/main")
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not a pull request number", result.stdout)

    def test_an_empty_number_is_refused(self):
        result = self.run_prune("")
        self.assertEqual(result.returncode, 1)

    def test_the_script_only_ever_names_a_pull_request_merge_ref(self):
        text = PRUNE.read_text()
        self.assertIn('ref="refs/pull/$pr/merge"', text)
        # The ref is checked as a value after it is built, not assumed from the event.
        self.assertIn("refs/pull/*/merge)", text)

    def test_a_pull_request_that_is_not_closed_keeps_its_caches(self):
        # The event says `closed`, and a dispatch can say anything; the state is read
        # from the API, and anything but `closed` leaves the cache alone.
        text = PRUNE.read_text()
        self.assertIn('if [[ "$state" != "closed" ]]', text)
        self.assertLess(text.index('if [[ "$state" != "closed" ]]'), text.index("DELETE"))


class PruneWorkflowTests(unittest.TestCase):
    """The reclaim runs when a pull request closes, and nowhere near a work pool."""

    def setUp(self):
        self.workflow = yaml.load(PRUNE_WORKFLOW.read_text(), Loader=yaml.BaseLoader)

    def test_it_runs_when_a_pull_request_closes(self):
        self.assertEqual(self.workflow["on"]["pull_request"]["types"], ["closed"])
        self.assertIn("workflow_dispatch", self.workflow["on"])

    def test_it_may_delete_caches_and_nothing_else(self):
        self.assertEqual(self.workflow["permissions"], {"contents": "read", "actions": "write"})

    def test_it_cleans_up_somewhere_other_than_the_work_pool(self):
        runner = self.workflow["jobs"]["prune"]["runs-on"]
        self.assertIn("CI_RUNNER_CONTROL_LABELS", runner)
        self.assertIn("ubuntu-24.04", runner)

    def test_it_names_the_script_that_holds_the_rules(self):
        steps = self.workflow["jobs"]["prune"]["steps"]
        runs = [str(step.get("run") or "") for step in steps]
        self.assertTrue(any("scripts/prune_pull_request_caches.sh" in run for run in runs))


if __name__ == "__main__":
    unittest.main()
