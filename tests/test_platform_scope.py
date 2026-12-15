"""The second verdict: did this diff reach the surface a platform leg observes?

The legs exist to observe something concrete — the composite action and the smoke
fixture that exercises it. A diff that provably touches none of it cannot change
what those legs would report; everything this cannot parse must run them.
"""

import importlib.util
import json
import os
# Subprocesses use explicit argv and never a shell.
import subprocess  # nosec B404
import tempfile
import unittest
from pathlib import Path

import yaml

SCRIPT = Path(__file__).parents[1] / "scripts/change_scope.py"
SPEC = importlib.util.spec_from_file_location("change_scope", SCRIPT)
scope = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scope)

WAYPOINT = "tests/test_platform_scope.py"


class PlatformScopeTests(unittest.TestCase):
    """Git supplies the complete diff; the verdict is only ever about its paths."""

    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.directory = Path(directory).resolve()
        self.repo = self.directory / "project"
        self.repo.mkdir()
        self.git("init", "--initial-branch=main")
        self.git("config", "user.name", "Platform tests")
        self.git("config", "user.email", "platform@example.invalid")
        self.git("config", "core.filemode", "true")
        self.write("actions/setup-python/action.yml", "name: Setup Python\n")
        self.write("actions/setup-python/requirements.txt", "locked\n")
        self.write("actions/setup-python-extra/action.yml", "name: Decoy\n")
        self.write("tests/fixtures/python_action_smoke/test_calculator.py", "assert 1\n")
        self.write(".github/workflows/python-action-tests.yml", "name: Python action\n")
        self.write("src/main.py", "print('application')\n")
        self.write("docs/guide.md", "Documentation\n")
        self.base = self.commit()

    def git(self, *arguments):
        """Never invoke the workstation's signing key or repository hooks."""
        return subprocess.check_output(  # nosec B603, B607
            [
                "git",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-C",
                str(self.repo),
                *arguments,
            ],
            stderr=subprocess.PIPE,
            text=True,
        ).strip()

    def write(self, name, content="Updated\n"):
        target = self.repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-m", "Fixture update")
        return self.git("rev-parse", "HEAD")

    def event(self, base=None):
        return {
            "before": self.base if base is None else base,
            "after": self.git("rev-parse", "HEAD"),
        }

    def verdict(self, surface, **options):
        return scope.scope(
            self.repo, "push", self.event(), platform_paths=surface, **options
        )

    SURFACE = ("actions/setup-python/", "tests/fixtures/python_action_smoke/",
               ".github/workflows/python-action-tests.yml")

    def test_a_change_to_the_action_requires_the_platform_legs(self):
        self.write("actions/setup-python/action.yml", "name: Setup Python, changed\n")
        self.commit()
        result = self.verdict(self.SURFACE)
        self.assertTrue(result["platform"])
        self.assertEqual(result["platform_reason"], "platform-surface-change")

    def test_a_change_to_the_smoke_fixture_requires_the_platform_legs(self):
        self.write("tests/fixtures/python_action_smoke/test_calculator.py", "assert 2\n")
        self.commit()
        self.assertTrue(self.verdict(self.SURFACE)["platform"])

    def test_a_change_to_the_workflow_itself_requires_the_platform_legs(self):
        self.write(".github/workflows/python-action-tests.yml", "name: Renamed\n")
        self.commit()
        self.assertTrue(self.verdict(self.SURFACE)["platform"])

    def test_a_change_to_neither_the_action_nor_its_inputs_skips_them(self):
        self.write("src/main.py", "print('rewritten application')\n")
        self.write("docs/guide.md", "Rewritten documentation\n")
        self.commit()
        result = self.verdict(self.SURFACE)
        self.assertFalse(result["platform"])
        self.assertEqual(result["platform_reason"], "outside-platform-surface")
        # The first verdict is unaffected: this is still a code change.
        self.assertTrue(result["run"])

    def test_a_neighbouring_directory_is_not_the_surface(self):
        self.write("actions/setup-python-extra/action.yml", "name: Decoy, changed\n")
        self.commit()
        self.assertFalse(self.verdict(self.SURFACE)["platform"])

    def test_an_exact_file_entry_matches_only_that_file(self):
        self.write("actions/setup-python/requirements.txt", "relocked\n")
        self.commit()
        self.assertTrue(self.verdict(("actions/setup-python/requirements.txt",))["platform"])

    def test_a_deletion_inside_the_surface_still_requires_the_legs(self):
        (self.repo / "actions/setup-python/requirements.txt").unlink()
        self.commit()
        self.assertTrue(self.verdict(self.SURFACE)["platform"])

    def test_a_deletion_outside_the_surface_skips_them(self):
        (self.repo / "docs/guide.md").unlink()
        self.commit()
        self.assertFalse(self.verdict(self.SURFACE)["platform"])

    def test_a_mode_change_anywhere_requests_the_legs(self):
        path = self.repo / "src/main.py"
        path.chmod(0o755)
        self.commit()
        self.assertTrue(self.verdict(self.SURFACE)["platform"])

    def test_a_symlink_anywhere_requests_the_legs(self):
        target = self.repo / "docs/guide.md"
        target.unlink()
        target.symlink_to("../src/main.py")
        self.commit()
        self.assertTrue(self.verdict(self.SURFACE)["platform"])

    def test_an_undeclared_surface_always_requests_the_legs(self):
        self.write("src/main.py", "print('rewritten')\n")
        self.commit()
        result = self.verdict(())
        self.assertTrue(result["platform"])
        self.assertEqual(result["platform_reason"], "no-platform-surface")

    def test_malformed_surface_entries_request_the_legs(self):
        self.write("src/main.py", "print('rewritten')\n")
        self.commit()
        for entry in ("actions/*", "../actions/", "/etc/passwd", "actions/../src",
                      "tests//x"):
            with self.subTest(entry=entry):
                result = self.verdict((entry,))
                self.assertTrue(result["platform"])
                self.assertEqual(result["platform_reason"], "invalid-platform-paths")

    def test_duplicate_surface_entries_request_the_legs(self):
        self.assertTrue(
            self.verdict(("src/main.py", "src/main.py"))["platform"]
        )

    def test_a_forced_run_requests_both(self):
        self.write("src/main.py", "print('rewritten')\n")
        self.commit()
        result = self.verdict(self.SURFACE, force=True)
        self.assertTrue(result["run"])
        self.assertTrue(result["platform"])
        self.assertEqual(result["platform_reason"], "forced")

    def test_a_shallow_checkout_requests_the_legs(self):
        self.write("src/main.py", "print('rewritten')\n")
        self.commit()
        shallow = self.directory / "shallow"
        subprocess.run(  # nosec B603, B607
            ["git", "clone", "--depth", "1", f"file://{self.repo}", str(shallow)],
            check=True, capture_output=True, timeout=60,
        )
        self.assertTrue(
            scope.scope(
                shallow, "push", self.event(), platform_paths=self.SURFACE
            )["platform"]
        )

    def test_one_read_answers_both_questions(self):
        self.write("src/main.py", "print('rewritten')\n")
        self.commit()
        result = self.verdict(self.SURFACE)
        self.assertEqual(
            set(result), {"run", "reason", "platform", "platform_reason"}
        )

    def test_the_original_verdict_keeps_its_shape(self):
        self.write("src/main.py", "print('rewritten')\n")
        first = self.commit()
        self.assertEqual(
            scope.classify(self.repo, "push", {"before": self.base, "after": first}),
            {"run": True, "reason": "non-documentation-change"},
        )
        self.write("docs/guide.md", "Rewritten documentation\n")
        second = self.commit()
        self.assertEqual(
            scope.classify(self.repo, "push", {"before": first, "after": second}),
            {"run": False, "reason": "documentation-only"},
        )

    def test_the_cli_publishes_both_verdicts(self):
        self.write("src/main.py", "print('rewritten')\n")
        self.commit()
        event_path = self.directory / "event.json"
        event_path.write_text(json.dumps(self.event()))
        output_path = self.directory / "output"
        output_path.write_text("existing=value\n")
        environment = dict(
            os.environ,
            GITHUB_EVENT_PATH=str(event_path),
            GITHUB_EVENT_NAME="push",
            GITHUB_OUTPUT=str(output_path),
        )
        result = subprocess.run(  # nosec B603, B607
            [
                "python3",
                str(SCRIPT),
                "--repo",
                str(self.repo),
                "--platform-paths-json",
                json.dumps(list(self.SURFACE)),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=environment,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        printed = json.loads(result.stdout)
        self.assertEqual((printed["run"], printed["platform"]), (True, False))
        self.assertEqual(
            output_path.read_text(),
            "existing=value\nrun=true\nreason=non-documentation-change\n"
            "platform=false\nplatform_reason=outside-platform-surface\n",
        )


class ShippedPlatformGateTests(unittest.TestCase):
    """The legs that only native runners can run are the ones this governs."""

    WORKFLOW = Path(".github/workflows/python-action-tests.yml")

    def workflow(self):
        return yaml.safe_load(self.WORKFLOW.read_text())

    def test_every_native_platform_job_is_gated_on_the_verdict(self):
        jobs = self.workflow()["jobs"]
        native = {
            name: job
            for name, job in jobs.items()
            if any(
                str(system).startswith(("macos", "windows"))
                for system in job.get("strategy", {}).get("matrix", {}).get("os", [])
            )
        }
        self.assertEqual(set(native), set(jobs) - {"platform-scope"})
        for name, job in native.items():
            with self.subTest(job=name):
                self.assertEqual(job["needs"], "platform-scope")
                # Only a successful, explicit "false" stands the legs down: a red
                # or missing classifier would otherwise hide a platform regression.
                self.assertEqual(
                    job["if"],
                    "${{ !cancelled() && (needs.platform-scope.result != 'success' "
                    "|| needs.platform-scope.outputs.platform != 'false') }}",
                )

    def test_the_declared_surface_is_what_these_legs_observe(self):
        declared = json.loads(
            self.workflow()["jobs"]["platform-scope"]["with"]["platform-paths"]
        )
        self.assertEqual(
            sorted(declared),
            sorted(
                [
                    "actions/setup-python/",
                    "tests/fixtures/",
                    "tests/conftest.py",
                    "tools/secret_control/",
                    "scripts/install-age-for-tests.py",
                    "deploy/secret-bootstrap/",
                    ".github/workflows/python-action-tests.yml",
                    ".github/action-pins.json",
                ]
                + sorted(
                    str(path)
                    for path in Path("tests").glob("test_secret_*.py")
                )
            ),
        )

    def test_every_secret_test_the_leg_discovers_is_inside_the_surface(self):
        """`discover -p test_secret_*.py` can only run files this surface covers."""
        declared = json.loads(
            self.workflow()["jobs"]["platform-scope"]["with"]["platform-paths"]
        )
        for path in Path("tests").glob("test_secret_*.py"):
            with self.subTest(path=str(path)):
                self.assertTrue(
                    any(str(path) == entry for entry in declared), str(path)
                )

    def test_the_scope_job_uses_the_generated_classifier(self):
        job = self.workflow()["jobs"]["platform-scope"]
        self.assertEqual(job["uses"], "./.github/workflows/change-scope.yml")
        self.assertNotIn("continue-on-error", job)
        self.assertNotIn("if", job)


if __name__ == "__main__":
    unittest.main()
