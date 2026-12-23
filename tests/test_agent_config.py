"""The agent-configuration rule refuses a committed instruction file on every surface.

Two directions have to hold, and a check that holds only one is worse than none.

*Refused:* a file named one of the list, tracked in a tree - added by this change,
inherited from before it, or left behind after its own exception expired. The
refusal names the file and the commit, and it reads the tree the change results in
rather than the lines the change moves: a file that was already tracked and that no
pull request touched is still a file the repository publishes.

*Allowed:* a document about these names, a changelog entry, a test fixture that
lists them, this list itself, and the deletion of one. The rule is about paths and
never about text, so nothing that merely says `AGENTS.md` is a name is refused.

The hooks are run as scripts against a real index, and the checker against a real
repository, because the property that matters is what git does with them.
"""

import contextlib
import datetime
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_agent_config  # noqa: E402  pylint: disable=wrong-import-position
import install_release  # noqa: E402  pylint: disable=wrong-import-position

LIST = ROOT / install_release.HOOK_TEMPLATES[install_release.AGENT_CONFIG_PATHS_PATH]
PRE_COMMIT = ROOT / install_release.HOOK_TEMPLATES[install_release.PRE_COMMIT_PATH]


def git(directory, *arguments):
    """Run one git command in a test repository and return its stdout."""
    return subprocess.run(
        ["git", *arguments], cwd=directory, check=True, capture_output=True, text=True
    ).stdout.strip()


class TreeTests(unittest.TestCase):
    """The checker, against a repository it can read the way CI does."""

    def repository(self, files, message="baseline"):
        """Commit one set of files and return (directory, head, parent)."""
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        git(directory, "init", "-q")
        git(directory, "config", "user.email", "check@example.invalid")
        git(directory, "config", "user.name", "Check test")
        git(directory, "commit", "-q", "--allow-empty", "-m", "baseline")
        parent = git(directory, "rev-parse", "HEAD")
        for name, text in files.items():
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        # -f because a developer machine's global excludes file already hides these
        # names, and a test that means to commit one has to force it - which is
        # exactly the commit an agent makes when it bypasses the trap.
        git(directory, "add", "-f", "-A")
        git(directory, "commit", "-q", "-m", message)
        return directory, git(directory, "rev-parse", "HEAD"), parent

    def judge(self, directory, head, parent, today=None):
        """Judge the tree as a push of `head` over `parent` and return (code, result)."""
        event = {"before": parent, "after": head}
        result = check_agent_config.check(
            str(directory), "push", event, check_agent_config.names(LIST), today=today
        )
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
            code = check_agent_config.report(result)
        return code, result, captured.getvalue()

    def test_a_tracked_agent_file_is_refused_and_names_file_and_commit(self):
        directory, head, parent = self.repository({"AGENTS.md": "private rules\n"})
        code, result, output = self.judge(directory, head, parent)
        self.assertEqual(code, 1)
        self.assertIn("AGENTS.md", output)
        self.assertIn(head[:12], output)
        self.assertEqual(
            [entry["path"] for entry in result["violations"]], ["AGENTS.md"]
        )

    def test_the_name_is_refused_at_any_depth(self):
        directory, head, parent = self.repository({"services/api/CLAUDE.md": "rules\n"})
        code, result, _ = self.judge(directory, head, parent)
        self.assertEqual(code, 1)
        self.assertEqual(
            [entry["path"] for entry in result["violations"]],
            ["services/api/CLAUDE.md"],
        )

    def test_the_case_a_filesystem_ignores_is_folded(self):
        directory, head, parent = self.repository({"Agents.md": "rules\n"})
        code, _, output = self.judge(directory, head, parent)
        self.assertEqual(code, 1)
        self.assertIn("Agents.md", output)

    def test_a_full_path_entry_matches_only_that_path(self):
        directory, head, parent = self.repository(
            {
                "docs/copilot-instructions.md": "about the editor\n",
                ".github/copilot-instructions.md": "private rules\n",
            }
        )
        code, result, _ = self.judge(directory, head, parent)
        self.assertEqual(code, 1)
        self.assertEqual(
            [entry["path"] for entry in result["violations"]],
            [".github/copilot-instructions.md"],
        )

    def test_a_file_already_tracked_is_refused_when_the_change_does_not_touch_it(self):
        """The tree is judged, not the diff: an untouched inherited file still ships."""
        directory, first, baseline = self.repository({"AGENTS.md": "rules\n"})
        (directory / "notes.md").write_text("an unrelated change\n")
        git(directory, "add", "-A")
        git(directory, "commit", "-q", "-m", "unrelated")
        head = git(directory, "rev-parse", "HEAD")
        code, result, output = self.judge(
            directory, head, first, today=datetime.date(2027, 6, 1)
        )
        self.assertEqual(code, 1)
        self.assertEqual(result["violations"][0]["rule"], "inherited")
        self.assertIn("AGENTS.md", output)

    def test_an_inherited_name_is_a_warning_while_the_repair_is_in_flight(self):
        directory, first, baseline = self.repository({"AGENTS.md": "rules\n"})
        (directory / "notes.md").write_text("an unrelated change\n")
        git(directory, "add", "-A")
        git(directory, "commit", "-q", "-m", "unrelated")
        head = git(directory, "rev-parse", "HEAD")
        code, result, output = self.judge(directory, head, first)
        self.assertEqual(code, 0, output)
        self.assertEqual(len(result["warnings"]), 1)
        self.assertEqual(result["violations"], [])
        self.assertIn("warning", output)

    def test_a_change_that_introduces_one_is_refused_inside_the_grace(self):
        directory, head, parent = self.repository({"docs/AGENT.md": "rules\n"})
        code, result, _ = self.judge(directory, head, parent)
        self.assertEqual(code, 1)
        self.assertEqual(result["violations"][0]["rule"], "added")

    def test_a_document_about_the_names_and_a_fixture_listing_them_pass(self):
        directory, head, parent = self.repository(
            {
                "docs/agent-configuration.md": (
                    "Never commit AGENTS.md, CLAUDE.md, AGENT.md, GEMINI.md, QWEN.md, "
                    "CODEX.md, CONVENTIONS.md, .cursorrules, .windsurfrules, .clinerules "
                    "or .github/copilot-instructions.md.\n"
                ),
                "tests/fixtures/agent-config-names.txt": "AGENTS.md\nCLAUDE.md\n",
                "changelog.d/agent-configuration.md": "the check now refuses AGENTS.md\n",
            }
        )
        code, result, output = self.judge(directory, head, parent)
        self.assertEqual(code, 0, output)
        self.assertEqual(result["violations"], [])

    def test_deleting_one_is_left_alone(self):
        directory, first, baseline = self.repository({"AGENTS.md": "rules\n"})
        (directory / "AGENTS.md").unlink()
        git(directory, "add", "-A")
        git(directory, "commit", "-q", "-m", "remove the instruction file")
        head = git(directory, "rev-parse", "HEAD")
        code, result, output = self.judge(directory, head, first)
        self.assertEqual(code, 0, output)
        self.assertEqual(result["violations"], [])

    def test_a_declared_copy_is_covered_by_its_exception(self):
        directory, head, parent = self.repository(
            {
                "vendor/librqbit/webui/CLAUDE.md": "upstream rules\n",
                ".github/agent-config-exceptions.txt": (
                    "# one path, one reason\n"
                    "vendor/librqbit/webui/CLAUDE.md\tvendored release: a file inside a vendored "
                    "release is the release\n"
                ),
            }
        )
        code, result, output = self.judge(
            directory, head, parent, today=datetime.date(2027, 6, 1)
        )
        self.assertEqual(code, 0, output)
        self.assertEqual(result["violations"], [])
        self.assertEqual(len(result["excepted"]), 1)

    def test_a_directory_exception_covers_what_is_under_it_and_nothing_else(self):
        directory, head, parent = self.repository(
            {
                "vendor/librqbit/webui/CLAUDE.md": "upstream rules\n",
                "app/AGENTS.md": "private rules\n",
                ".github/agent-config-exceptions.txt": (
                    "vendor/\tvendored release: a file inside a vendored release is the release\n"
                ),
            }
        )
        code, result, output = self.judge(
            directory, head, parent, today=datetime.date(2027, 6, 1)
        )
        self.assertEqual(code, 1)
        self.assertEqual(
            [entry["path"] for entry in result["violations"]], ["app/AGENTS.md"]
        )
        self.assertEqual(len(result["excepted"]), 1)

    def test_an_exception_that_would_cover_the_whole_tree_is_refused(self):
        for line in ("*\ta catch-all\n", "/\ta catch-all\n", ".\ta catch-all\n"):
            with self.subTest(line=line):
                directory, head, parent = self.repository(
                    {
                        "app/AGENTS.md": "private rules\n",
                        ".github/agent-config-exceptions.txt": line,
                    }
                )
                with self.assertRaises(ValueError) as raised:
                    check_agent_config.check(
                        str(directory),
                        "push",
                        {"before": parent, "after": head},
                        check_agent_config.names(LIST),
                    )
                self.assertIn("whole tree", str(raised.exception))

    def test_a_reason_that_is_a_date_or_a_ticket_is_not_a_reason(self):
        for line in (
            "app/AGENTS.md\t2027-06-30\n",
            "app/AGENTS.md\tuntil=2027-06-30\n",
            "app/AGENTS.md\tHOME-237\n",
            "app/AGENTS.md\t1234\n",
        ):
            with self.subTest(line=line):
                directory, head, parent = self.repository(
                    {
                        "app/AGENTS.md": "private rules\n",
                        ".github/agent-config-exceptions.txt": line,
                    }
                )
                with self.assertRaises(ValueError) as raised:
                    check_agent_config.check(
                        str(directory),
                        "push",
                        {"before": parent, "after": head},
                        check_agent_config.names(LIST),
                    )
                self.assertIn("why this tree cannot act", str(raised.exception))

    def test_an_exception_that_outlived_its_file_is_refused(self):
        directory, head, parent = self.repository(
            {
                "notes.md": "no instruction file here\n",
                ".github/agent-config-exceptions.txt": "AGENTS.md\tcaptured inventory: the snapshot is the record\n",
            }
        )
        code, result, output = self.judge(
            directory, head, parent, today=datetime.date(2027, 6, 1)
        )
        self.assertEqual(code, 1)
        self.assertEqual(result["violations"][0]["rule"], "exception-stale")
        self.assertIn("delete the line", output)

    def test_an_exception_without_a_reason_cannot_be_read(self):
        directory, head, parent = self.repository(
            {
                "notes.md": "nothing\n",
                ".github/agent-config-exceptions.txt": "AGENTS.md\n",
            }
        )
        with self.assertRaises(ValueError) as raised:
            check_agent_config.check(
                str(directory),
                "push",
                {"before": parent, "after": head},
                check_agent_config.names(LIST),
            )
        self.assertIn("path<TAB>reason", str(raised.exception))

    def test_the_list_is_required_rather_than_assumed_empty(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with self.assertRaises(ValueError):
            check_agent_config.names(directory / "absent.txt")


class HookTests(unittest.TestCase):
    """The rendered hook, in front of a real index."""

    def repository(self, tracked=None):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        git(directory, "init", "-q")
        git(directory, "config", "user.email", "hook@example.invalid")
        git(directory, "config", "user.name", "Hook test")
        (directory / ".githooks").mkdir()
        (directory / ".githooks/pre-commit").write_text(PRE_COMMIT.read_text())
        (directory / "scripts").mkdir()
        (directory / "scripts/agent-config-paths.txt").write_text(LIST.read_text())
        git(directory, "add", "-A")
        git(directory, "commit", "-q", "-m", "baseline")
        for name, text in (tracked or {}).items():
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        if tracked:
            git(directory, "add", "-f", "-A")
            git(directory, "commit", "-q", "-m", "tracked")
        return directory

    def run_hook(self, directory):
        return subprocess.run(
            ["bash", ".githooks/pre-commit"],
            cwd=directory,
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": os.environ["PATH"], "HOME": os.environ["HOME"]},
        )

    def test_a_new_agent_file_is_refused_with_its_name_and_the_global_ignore(self):
        directory = self.repository()
        (directory / "CLAUDE.md").write_text("private rules\n")
        git(directory, "add", "-f", "CLAUDE.md")
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("CLAUDE.md", result.stderr)
        self.assertIn("agent configuration", result.stderr)
        self.assertIn("excludesFile", result.stderr)

    def test_a_nested_agent_file_is_refused_too(self):
        directory = self.repository()
        (directory / "services/api/GEMINI.md").parent.mkdir(parents=True)
        (directory / "services/api/GEMINI.md").write_text("rules\n")
        git(directory, "add", "-f", "services/api/GEMINI.md")
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("services/api/GEMINI.md", result.stderr)

    def test_a_document_about_the_names_is_committed(self):
        directory = self.repository()
        (directory / "docs").mkdir()
        (directory / "docs/agent-configuration.md").write_text(
            "AGENTS.md and CLAUDE.md are never committed here.\n"
        )
        git(directory, "add", "docs/agent-configuration.md")
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("agent configuration", result.stderr)

    def test_an_inherited_file_is_named_rather_than_refused(self):
        directory = self.repository(tracked={"AGENTS.md": "rules\n"})
        (directory / "AGENTS.md").write_text("rules, edited\n")
        git(directory, "add", "-f", "AGENTS.md")
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("notice", result.stderr)
        self.assertIn("already tracks", result.stderr)

    def test_removing_one_is_not_blocked(self):
        directory = self.repository(tracked={"AGENTS.md": "rules\n"})
        git(directory, "rm", "-q", "--cached", "AGENTS.md")
        (directory / "AGENTS.md").unlink()
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_tree_without_the_list_says_so_instead_of_passing_quietly(self):
        directory = self.repository()
        (directory / "scripts/agent-config-paths.txt").unlink()
        (directory / "CLAUDE.md").write_text("rules\n")
        git(directory, "add", "-f", "CLAUDE.md")
        result = self.run_hook(directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("agent configuration: this tree ships no", result.stderr)


class RenderTests(unittest.TestCase):
    """The render is the only place the rule is stated, so it has to state all of it."""

    def test_the_render_delivers_the_checker_the_list_and_an_ignore_block(self):
        files = install_release.render(ROOT)
        self.assertIn(install_release.AGENT_CONFIG_PATH, files)
        self.assertIn(install_release.AGENT_CONFIG_PATHS_PATH, files)
        block = files[install_release.GITIGNORE_PATH]
        self.assertIn(install_release.AGENT_CONFIG_IGNORE_BEGIN, block)
        names = [
            line.split("#", 1)[0].strip()
            for line in files[install_release.AGENT_CONFIG_PATHS_PATH].splitlines()
        ]
        for name in [value for value in names if value]:
            self.assertIn(
                "\n" + name + "\n", block, f"{name} must be in the ignore block"
            )

    def test_the_ignore_block_is_idempotent(self):
        files = install_release.render(ROOT)
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / ".gitignore").write_text(files[install_release.GITIGNORE_PATH])
        self.assertEqual(
            install_release.agent_config_ignore(directory),
            files[install_release.GITIGNORE_PATH],
        )

    def test_the_ignore_merge_keeps_what_the_tree_wrote(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / ".gitignore").write_text("node_modules/\n*.log\n")
        merged = install_release.agent_config_ignore(directory)
        self.assertTrue(merged.startswith("node_modules/\n*.log\n"))
        (directory / ".gitignore").write_text(merged)
        self.assertEqual(install_release.agent_config_ignore(directory), merged)

    def test_an_unbalanced_block_is_refused_rather_than_rewritten(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / ".gitignore").write_text(
            "node_modules/\n"
            + install_release.AGENT_CONFIG_IGNORE_BEGIN
            + "\nAGENTS.md\n"
        )
        with self.assertRaises(ValueError):
            install_release.agent_config_ignore(directory)

    def test_the_guard_set_is_exactly_what_a_policy_render_writes_for_it(self):
        # Two entry points into one file set: the policy render and the policy-less
        # render. A test that compares them is what stops the second one drifting from
        # the first - the guard is the same bytes wherever it lands, or it is a
        # different rule in a tree that publishes nothing.
        guard = install_release.agent_guard_files(ROOT)
        rendered = install_release.render(ROOT)
        self.assertEqual({path: rendered[path] for path in guard}, guard)
        self.assertEqual(
            set(guard),
            {
                install_release.PRE_COMMIT_PATH,
                install_release.COMMIT_MSG_PATH,
                install_release.INSTALL_HOOKS_PATH,
                install_release.ATTRIBUTION_ALLOWLIST_PATH,
                install_release.AGENT_CONFIG_PATHS_PATH,
                install_release.AGENT_CONFIG_PATH,
                install_release.GITIGNORE_PATH,
            },
        )

    def test_a_tree_without_a_policy_renders_the_guard_and_nothing_else(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        subprocess.run(["git", "init", "-q", str(directory)], check=True,
                       capture_output=True)
        with contextlib.redirect_stdout(io.StringIO()):
            files = install_release.render_agent_guard(directory)
        self.assertEqual(files, install_release.agent_guard_files(directory))
        # No gate, no release client, no record: there is no policy for them to
        # describe, and a workflow rendered into a tree no policy declares is the
        # rule the renderer refuses everywhere else.
        self.assertFalse([path for path in files if path.startswith(".github/workflows/")])
        self.assertFalse([path for path in files if path.endswith(".release-policy.json")])
        self.assertNotIn(install_release.RENDER_RECORD_PATH, files)

    def test_a_commit_hook_the_tree_wrote_itself_is_withheld_and_named(self):
        # The toolkit's hook does not run gitleaks, and a tree whose own hook does is
        # not made safer by deleting its gate to install this one.
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        subprocess.run(["git", "init", "-q", str(directory)], check=True,
                       capture_output=True)
        # A runner has no global git identity, and a commit that needs one is a test
        # that passes on a developer machine and fails in CI.
        git(directory, "config", "user.email", "render@example.invalid")
        git(directory, "config", "user.name", "Render test")
        (directory / ".githooks").mkdir()
        (directory / ".githooks/pre-commit").write_text(
            "#!/bin/sh\ngitleaks git --pre-commit --staged\n")
        git(directory, "add", "-A")
        git(directory, "commit", "-q", "-m", "the tree's own hook")
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            files = install_release.render_agent_guard(directory)
        self.assertNotIn(install_release.PRE_COMMIT_PATH, files)
        # The rest of the guard still arrives, so the tree loses no surface but the one
        # it already covers.
        for path in (install_release.COMMIT_MSG_PATH, install_release.INSTALL_HOOKS_PATH,
                     install_release.AGENT_CONFIG_PATH,
                     install_release.AGENT_CONFIG_PATHS_PATH,
                     install_release.GITIGNORE_PATH):
            self.assertIn(path, files)
        self.assertIn(".githooks/pre-commit", captured.getvalue())
        self.assertIn("wrote itself", captured.getvalue())

    def test_the_vendored_check_judges_the_guard_in_a_tree_without_a_policy(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        subprocess.run(["git", "init", "-q", str(directory)], check=True,
                       capture_output=True)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            files = install_release.check_vendored(directory)
        self.assertEqual(files, install_release.agent_guard_files(directory))
        self.assertIn("agent guard", captured.getvalue())
        # A check that reported nothing to compare would read as a pass while the tree
        # carries no hook at all.
        install_release.compare_or_write(directory, files, check=False)
        self.assertEqual(install_release.compare_or_write(directory, files, check=True), [])
        (directory / install_release.PRE_COMMIT_PATH).unlink()
        self.assertEqual(
            install_release.compare_or_write(directory, files, check=True),
            [install_release.PRE_COMMIT_PATH],
        )

    def test_the_gate_runs_the_check_even_for_a_documentation_only_change(self):
        policy = json.loads((ROOT / install_release.POLICY_FILE).read_text())
        gate = install_release.quality(policy, ROOT)
        self.assertIn("agent-config", gate["jobs"])
        self.assertIn("check_agent_config.py", json.dumps(gate["jobs"]["agent-config"]))
        self.assertIn("'agent-config'", gate["jobs"]["gate"]["steps"][-1]["run"])

    def test_a_mode_that_renders_no_gate_still_ships_the_check(self):
        """A self-hosted tree's drift run carries the job, so nothing has to be declared."""
        source = (
            install_release.ROOT / install_release.TOOLKIT_DRIFT_SOURCE
        ).read_text()
        workflow = install_release.standalone_drift_workflow(
            source, {"default_branch": "trunk", "repository": "4alvit/example"}
        )
        parsed = yaml.load(workflow, Loader=install_release.WorkflowLoader)
        self.assertEqual(set(parsed["jobs"]), {"release-distribution", "agent-config"})
        self.assertEqual(parsed["on"]["push"]["branches"], ["trunk"])
        self.assertIn("check_agent_config.py", workflow)


if __name__ == "__main__":
    unittest.main()
