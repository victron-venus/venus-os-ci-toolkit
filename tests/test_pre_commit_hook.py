"""The rendered commit hooks refuse what a push rejects, and say what they skipped.

A hook nobody has watched refuse something is an intention. These tests run the
rendered scripts against real message files and a real index, so the property they
hold is the one that matters at commit time: the refusal happens, it names the
cause, and a check that could not run says so instead of passing for it.

The second property is the estate's recurring defect. A hook that grows its own
copy of a contract agrees with that contract only until the contract moves, so
these tests also pin the invocation: every check names the checker the tree
already owns, and the message hook is the only place a message rule lives.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import install_release  # noqa: E402  pylint: disable=wrong-import-position

HOOKS = (install_release.PRE_COMMIT_PATH, install_release.COMMIT_MSG_PATH,
         install_release.INSTALL_HOOKS_PATH)


class RenderedHookTests(unittest.TestCase):
    def test_the_render_delivers_both_hooks_and_their_installer_verbatim(self):
        files = install_release.render(ROOT)
        for relative, template in install_release.HOOK_TEMPLATES.items():
            self.assertIn(relative, files, f"the render must deliver {relative}")
            self.assertEqual(files[relative], (ROOT / template).read_text())

    def test_the_render_writes_the_hooks_executable_and_refuses_a_drifted_one(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        files = install_release.hook_files()
        install_release.compare_or_write(directory, files, check=False)
        for relative in HOOKS:
            mode = (directory / relative).stat().st_mode
            self.assertTrue(mode & 0o111, f"{relative} must be executable, not {oct(mode)}")
        self.assertEqual(install_release.compare_or_write(directory, files, check=True), [])
        (directory / install_release.PRE_COMMIT_PATH).write_text("#!/bin/sh\nexit 0\n")
        self.assertEqual(
            install_release.compare_or_write(directory, files, check=True),
            [install_release.PRE_COMMIT_PATH],
        )

    def test_every_check_names_the_checker_the_tree_already_owns(self):
        """Removing an invocation to "speed up" the hook has to fail a test."""
        hook = (ROOT / install_release.HOOK_TEMPLATES[install_release.PRE_COMMIT_PATH]).read_text()
        for checker in ("scripts/workflow_contracts.py", "scripts/actionlint_compat.py",
                        "scripts/check_locked_dependencies.py", "scripts/install_release.py"):
            self.assertIn(checker, hook, f"the hook must invoke {checker}, not copy it")
        self.assertIn("cargo metadata --locked", hook)
        self.assertIn("terraform fmt -check", hook)
        self.assertIn("gofmt -l", hook)
        self.assertNotIn("ruff --select", hook)

    def test_the_installer_points_the_clone_at_the_rendered_hooks(self):
        installer = (ROOT / install_release.HOOK_TEMPLATES[install_release.INSTALL_HOOKS_PATH]).read_text()
        self.assertIn("git config --local core.hooksPath .githooks", installer)
        self.assertIn('chmod +x ".githooks/$hook"', installer)


class MessageHookTests(unittest.TestCase):
    """The message hook, in the tree it asserts about rather than the one it runs in.

    The hook reads the co-author list from the root of the repository it is invoked
    in, so a test that borrows whatever checkout pytest was started from says
    nothing about the package: extracted from the source archive there is no `.git`
    at all, the hook cannot find its root, and every case here fails on a missing
    list instead of on the rule it asserts. So the fixture builds the tree the hook
    expects - the hook and the list beside it - and runs it from there.
    """

    def run_hook(self, message):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        subprocess.run(["git", "init", "-q"], cwd=directory, check=True)
        (directory / ".githooks").mkdir()
        (directory / ".githooks/commit-msg").write_text(
            (ROOT / install_release.HOOK_TEMPLATES[
                install_release.COMMIT_MSG_PATH]).read_text())
        (directory / "scripts").mkdir()
        (directory / "scripts/attribution-allowlist.txt").write_text(
            (ROOT / install_release.HOOK_TEMPLATES[
                install_release.ATTRIBUTION_ALLOWLIST_PATH]).read_text())
        path = directory / "COMMIT_EDITMSG"
        path.write_text(message)
        return subprocess.run(
            ["bash", ".githooks/commit-msg", str(path)],
            cwd=directory, capture_output=True, text=True, check=False,
        )

    def test_a_co_author_outside_the_estate_is_refused_and_named(self):
        result = self.run_hook(
            "ci: render the pin\n\nRendered at 231c9f82.\n\n"
            "Co-authored-by: freebuff-team <noreply@freebuff.dev>\n"
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("freebuff-team", result.stderr)
        self.assertIn("identity this estate does not know", result.stderr)

    def test_the_estates_own_agent_may_be_a_co_author(self):
        """Capy's own commits pass: the allowlist is not a ban on automation."""
        result = self.run_hook(
            "ci: render the pin\n\nRendered at 231c9f82.\n\n"
            "Co-authored-by: capy-ai[bot] <230910855+capy-ai[bot]@users.noreply.github.com>\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_dependency_automation_may_be_a_co_author(self):
        result = self.run_hook(
            "deps: move ruff to 0.17.8\n\n"
            "Co-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>\n"
            "Co-authored-by: Renovate CI <272257197+4alvit@users.noreply.github.com>\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_copilot_co_author_trailer_is_allowed(self):
        result = self.run_hook(
            "fix: keep the lock in sync\n\n"
            "Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_name_merely_containing_copilot_is_still_refused(self):
        result = self.run_hook(
            "fix: keep the lock in sync\n\n"
            "Co-authored-by: Copilot Agent <agent@example.invalid>\n"
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Copilot Agent", result.stderr)

    def test_an_allowed_co_author_is_not_a_licence_for_an_attribution_line(self):
        result = self.run_hook(
            "ci: render the pin\n\n"
            "Co-authored-by: capy-ai[bot] <230910855+capy-ai[bot]@users.noreply.github.com>\n"
            "\nGenerated with Tool 1.2\n"
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Generated with Tool 1.2", result.stderr)

    def test_a_generated_with_line_is_refused(self):
        result = self.run_hook("fix: keep the lock in sync\n\nGenerated with Tool 1.2\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Generated with Tool 1.2", result.stderr)

    def test_a_tool_session_line_is_refused(self):
        result = self.run_hook("fix: keep the lock in sync\n\nClaude-Session: 0b1c\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Claude-Session", result.stderr)

    def test_a_message_that_discusses_a_trailer_is_allowed(self):
        """The commit that removes a trailer quotes one; a prose rule would block it."""
        result = self.run_hook(
            "chore: drop the co-authored-by trailer\n\n"
            "The hook now refuses a `Co-authored-by:` line, so this message must pass.\n"
            "Signed-off-by: Alvit <alvit@example.invalid>\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_comment_line_beside_the_message_is_not_judged(self):
        result = self.run_hook("fix: keep\n# Co-authored-by: Tool <bot@example.invalid>\n")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_an_empty_message_is_left_to_git(self):
        self.assertEqual(self.run_hook("").returncode, 0)


class AllowlistTests(unittest.TestCase):
    def test_the_documented_allowlist_is_the_one_the_hook_reads(self):
        """One list, two readers: the document states what the data file delivers."""
        entries = [
            line.strip().lower()
            for line in (ROOT / install_release.HOOK_TEMPLATES[
                install_release.ATTRIBUTION_ALLOWLIST_PATH]).read_text().splitlines()
            if line.strip() and not line.startswith("#")
        ]
        documented = (ROOT / "docs/PRE_COMMIT.md").read_text().lower()
        for entry in entries:
            self.assertIn(entry, documented, f"{entry} is accepted but not documented")

    def test_the_allowlist_is_rendered_as_data_the_hook_can_read(self):
        files = install_release.render(ROOT)
        self.assertIn(install_release.ATTRIBUTION_ALLOWLIST_PATH, files)
        self.assertEqual(
            files[install_release.ATTRIBUTION_ALLOWLIST_PATH],
            (ROOT / install_release.HOOK_TEMPLATES[
                install_release.ATTRIBUTION_ALLOWLIST_PATH]).read_text())


class PreCommitHookTests(unittest.TestCase):
    def repository(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        subprocess.run(["git", "init", "-q"], cwd=directory, check=True)
        subprocess.run(["git", "config", "user.email", "hook@example.invalid"],
                       cwd=directory, check=True)
        subprocess.run(["git", "config", "user.name", "Hook test"], cwd=directory, check=True)
        hooks = directory / ".githooks"
        hooks.mkdir()
        (hooks / "pre-commit").write_text(
            (ROOT / install_release.HOOK_TEMPLATES[install_release.PRE_COMMIT_PATH]).read_text())
        return directory

    def run_hook(self, directory):
        return subprocess.run(["bash", ".githooks/pre-commit"], cwd=directory,
                              capture_output=True, text=True, check=False)

    def test_an_unparseable_lock_is_refused_by_the_trees_own_checker(self):
        directory = self.repository()
        (directory / "scripts").mkdir()
        (directory / "scripts/check_locked_dependencies.py").write_text(
            (ROOT / "scripts/check_locked_dependencies.py").read_text())
        (directory / "pyproject.toml").write_text(
            '[project]\nname = "hook"\nversion = "1.0.0"\n'
            'dependencies = ["requests==2.32.4"]\n')
        (directory / "uv.lock").write_text(
            "version = 1\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n"
            'source = { registry = "https://pypi.org/simple" }\n')
        subprocess.run(["git", "add", "pyproject.toml", "uv.lock"], cwd=directory, check=True)
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("pre-commit: refused", result.stderr)
        self.assertIn("check_locked_dependencies.py", result.stderr)

    def test_a_tree_with_nothing_to_check_says_nothing(self):
        directory = self.repository()
        # A rendered tree always carries the agent-name list, and a hook without it
        # names the check it could not run - which is the point of the test below.
        (directory / "scripts").mkdir()
        (directory / "scripts/agent-config-paths.txt").write_text(
            (ROOT / install_release.HOOK_TEMPLATES[
                install_release.AGENT_CONFIG_PATHS_PATH]).read_text())
        (directory / "notes.md").write_text("a change with no checker behind it\n")
        subprocess.run(["git", "add", "notes.md"], cwd=directory, check=True)
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")

    def test_a_checker_that_is_absent_is_named_rather_than_passed_for(self):
        """A green exit must not stand for a check the hook never ran."""
        directory = self.repository()
        (directory / "module.py").write_text("VALUE = 1\n")
        subprocess.run(["git", "add", "module.py"], cwd=directory, check=True)
        result = subprocess.run(
            ["bash", ".githooks/pre-commit"], cwd=directory, capture_output=True,
            text=True, check=False, env={"PATH": "/usr/bin:/bin", "HOME": os.environ["HOME"]},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("not run", result.stderr)
        self.assertIn("no ruff", result.stderr)

    def test_an_empty_index_does_not_run_anything(self):
        result = self.run_hook(self.repository())
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")

    def inventory_repository(self, declared, tracked):
        """A tree whose inventory declares some of its files and not others."""
        directory = self.repository()
        (directory / "source-files.json").write_text(json.dumps(sorted(declared)) + "\n")
        for name in tracked:
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("VALUE = 1\n")
        subprocess.run(["git", "add", "-A"], cwd=directory, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "baseline"], cwd=directory, check=True)
        return directory

    def test_a_new_file_beside_declared_siblings_must_be_declared(self):
        """A directory that ships wholesale is the part of the contract a commit decides."""
        directory = self.inventory_repository(
            declared=["shipped/one.py", "shipped/two.py"],
            tracked=["shipped/one.py", "shipped/two.py"])
        (directory / "shipped/three.py").write_text("VALUE = 2\n")
        subprocess.run(["git", "add", "shipped/three.py"], cwd=directory, check=True)
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("shipped/three.py sits in shipped/", result.stderr)
        self.assertIn("does not list it", result.stderr)

    def test_a_directory_with_a_mixed_inventory_is_named_rather_than_judged(self):
        directory = self.inventory_repository(
            declared=["mixed/one.py"], tracked=["mixed/one.py", "mixed/kept-out.py"])
        (directory / "mixed/two.py").write_text("VALUE = 2\n")
        subprocess.run(["git", "add", "mixed/two.py"], cwd=directory, check=True)
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mixed/two.py", result.stderr)
        self.assertIn("inventory is mixed", result.stderr)

    def test_a_tree_without_a_policy_still_asks_the_contract_reader(self):
        """`workflow_contracts.py` is invoked, not re-implemented, policy or not."""
        directory = self.repository()
        (directory / "scripts").mkdir()
        (directory / "scripts/workflow_contracts.py").write_text(
            (ROOT / "scripts/workflow_contracts.py").read_text())
        (directory / ".github/workflows").mkdir(parents=True)
        # A sequence item sharing its key's column is the shape a strict
        # configuration reader refuses while actionlint and a YAML loader stay
        # silent.
        workflow = directory / ".github/workflows/ci.yml"
        workflow.write_text(
            "name: CI\non:\n  pull_request:\njobs:\n  build:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "    - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
            " # v7.0.1\n")
        subprocess.run(["git", "add", ".github/workflows/ci.yml"], cwd=directory, check=True)
        result = self.run_hook(directory)
        if "check(s) not run" in result.stderr:
            self.skipTest("this interpreter has no PyYAML to run the contract reader")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("pre-commit: refused", result.stderr)
        self.assertIn("sequence item shares its key's column", result.stderr)


if __name__ == "__main__":
    unittest.main()
