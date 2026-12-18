"""A repository that versions nothing still records the revision it runs."""

import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "provenance_installer", ROOT / "scripts/install_release.py"
)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)

PIN = "2cdf603f9933740252f038af4218c2a2547aa6a3"
OTHER = "32127949eec3b9b6505d25c8674c9aeefd927a63"
CALLER = """name: CI
on: {workflow_call: {}}
permissions: {contents: read}
jobs:
  check:
    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/runner-ladder.yml@%s
    permissions:
      contents: read
      actions: write
"""


class ProvenanceRecordTests(unittest.TestCase):
    """No versioning block, no invented version file, one derived record."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write(".github/workflows/ci.yml", CALLER % PIN)
        self.stub_git(("rev-parse", "--is-inside-work-tree"), "true", 0)
        self.stub_git(("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"),
                      "refs/remotes/origin/main", 0)
        self.stub_git(("rev-parse", "--verify", "--quiet", "refs/remotes/origin/main^{commit}"),
                      PIN, 0)
        self.stub_git(("cat-file", "-e", PIN + "^{commit}"), "", 0)
        self.stub_git(("merge-base", "--is-ancestor", PIN, "refs/remotes/origin/main"), "", 0)

    def stub_git(self, arguments, stdout, returncode):
        """Answer one git query the way the checkout would, and record the call."""
        real = installer._git  # type: ignore[attr-defined]
        self.addCleanup(setattr, installer, "_git", real)
        calls = getattr(self, "git_calls", [])
        previous = getattr(installer, "_git")  # type: ignore[attr-defined]

        def answer(directory, *given):
            if tuple(given) == tuple(arguments):
                calls.append(tuple(given))
                return subprocess.CompletedProcess(["git", *given], returncode, stdout, "")
            return previous(directory, *given)

        installer._git = answer  # type: ignore[attr-defined]
        self.git_calls = calls

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def policy(self, **fields):
        base = {
            "repository": "owner/repo",
            "mode": "validation-only",
            "visibility": "public",
            "single_entry_ci": True,
            "validation_workflows": ["ci.yml"],
        }
        base.update(fields)
        text = json.dumps(base, indent=2) + "\n"
        self.write(".release-policy.json", text)
        return text

    def test_a_policy_without_versioning_records_its_provenance(self):
        self.policy()
        written = installer.record_revision(self.root)  # type: ignore[attr-defined]
        text = written[".release-policy.json"]
        self.assertEqual(json.loads(text)["provenance"]["toolkit_revision"], PIN)
        self.assertNotIn("versioning", json.loads(text))
        self.write(".release-policy.json", text)
        self.assertEqual(installer.recorded_revision(self.root), PIN)

    def test_the_rest_of_the_policy_is_byte_for_byte_unchanged(self):
        original = self.policy()
        text = installer.record_revision(self.root)  # type: ignore[attr-defined]
        rewritten = text[".release-policy.json"]
        removed = re.sub(r'\n  "provenance": \{\n    "toolkit_revision": "[0-9a-f]{40}"\n  \},', "", rewritten)
        self.assertEqual(removed, original)

    def test_a_stale_provenance_fails_naming_both_revisions(self):
        self.policy(provenance={"toolkit_revision": OTHER})
        with self.assertRaises(ValueError) as caught:
            installer.require_record_matches_workflows(self.root)
        message = str(caught.exception)
        self.assertIn(OTHER, message)
        self.assertIn(PIN, message)

    def test_the_legacy_top_level_revision_stays_equal(self):
        original = self.policy(toolkit_revision=OTHER)
        text = installer.record_revision(self.root)  # type: ignore[attr-defined]
        policy = json.loads(text[".release-policy.json"])
        self.assertEqual(policy["provenance"]["toolkit_revision"], PIN)
        self.assertEqual(policy["toolkit_revision"], PIN)
        self.assertEqual(
            original.replace(OTHER, PIN),
            re.sub(r'\n  "provenance": \{\n    "toolkit_revision": "[0-9a-f]{40}"\n  \},', "",
                   text[".release-policy.json"]),
        )

    def test_versioning_and_the_legacy_field_never_disagree(self):
        self.policy(
            versioning={"schema": 1, "promotion": "promote-bytes",
                        "files": [{"path": "VERSION", "format": "plain"}],
                        "toolkit_revision": OTHER},
            toolkit_revision=OTHER,
        )
        text = installer.record_revision(self.root)  # type: ignore[attr-defined]
        policy = json.loads(text[".release-policy.json"])
        self.assertEqual(policy["versioning"]["toolkit_revision"], PIN)
        self.assertEqual(policy["toolkit_revision"], PIN)

    def test_a_pin_that_is_not_on_the_default_branch_is_refused(self):
        self.policy()
        self.stub_git(("merge-base", "--is-ancestor", PIN, "refs/remotes/origin/main"), "", 1)
        self.stub_git(("rev-parse", "--verify", "--quiet", "refs/remotes/origin/main^{commit}"),
                      OTHER, 0)
        with self.assertRaises(ValueError) as caught:
            installer.record_revision(self.root)  # type: ignore[attr-defined]
        message = str(caught.exception)
        self.assertIn(PIN, message)
        self.assertIn(OTHER, message)
        self.assertIn("this commit is not on main; record the merge commit after it lands", message)
        self.assertNotIn("provenance", json.loads((self.root / ".release-policy.json").read_text()))

    def test_a_pin_missing_from_the_checkout_is_refused(self):
        self.policy()
        self.stub_git(("cat-file", "-e", PIN + "^{commit}"), "", 1)
        with self.assertRaises(ValueError) as caught:
            installer.record_revision(self.root)  # type: ignore[attr-defined]
        message = str(caught.exception)
        self.assertIn(PIN, message)
        self.assertIn("this commit is not on main; record the merge commit after it lands", message)

    def test_a_pin_outside_a_git_checkout_is_refused(self):
        self.policy()
        self.stub_git(("rev-parse", "--is-inside-work-tree"), "", 127)
        with self.assertRaises(ValueError) as caught:
            installer.record_revision(self.root)  # type: ignore[attr-defined]
        self.assertIn("not a git checkout", str(caught.exception))

    def test_the_live_checkout_accepts_its_default_branch_head(self):
        live = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", "refs/remotes/origin/main"],
            capture_output=True, text=True, check=False,
        )
        if live.returncode != 0:
            self.skipTest("this checkout carries no origin/main")
        ref, head = installer.default_branch_revision(ROOT)  # type: ignore[attr-defined]
        self.assertTrue(ref)
        installer.require_revision_on_default(head, ROOT)  # type: ignore[attr-defined]
        with self.assertRaises(ValueError) as caught:
            installer.require_revision_on_default("0" * 40, ROOT)  # type: ignore[attr-defined]
        self.assertIn("does not exist in this checkout", str(caught.exception))

    def test_two_pins_are_refused_before_anything_is_written(self):
        self.policy()
        self.write(".github/workflows/other.yml", CALLER % OTHER)
        with self.assertRaises(ValueError) as caught:
            installer.record_revision(self.root)  # type: ignore[attr-defined]
        self.assertIn("more than one toolkit revision", str(caught.exception))
        self.assertNotIn("provenance", json.loads((self.root / ".release-policy.json").read_text()))

    def test_the_pin_is_proved_in_the_toolkit_checkout_not_the_consumers(self):
        # A consumer holds no other repository's commits, so asking its own history
        # whether the pin is on main answers no for every pin that has ever worked.
        self.policy()
        asked = []

        def answer(directory, *given):
            asked.append((Path(directory).resolve(), given))
            if Path(directory).resolve() == self.root.resolve():
                return subprocess.CompletedProcess(["git", *given], 1, "", "not a git repository")
            if given[:1] == ("symbolic-ref",):
                return subprocess.CompletedProcess(["git", *given], 0, "refs/remotes/origin/main", "")
            if given[:1] == ("rev-parse",) and "HEAD" not in given:
                return subprocess.CompletedProcess(["git", *given], 0, PIN, "")
            return subprocess.CompletedProcess(["git", *given], 0, "", "")

        real = installer._git  # type: ignore[attr-defined]
        self.addCleanup(setattr, installer, "_git", real)
        installer._git = answer  # type: ignore[attr-defined]
        text = installer.record_revision(self.root)  # type: ignore[attr-defined]
        self.assertEqual(json.loads(text[".release-policy.json"])["provenance"]["toolkit_revision"], PIN)
        self.assertTrue(asked)
        self.assertEqual(
            [directory for directory, _ in asked if directory == self.root.resolve()], [],
            "the consumer's own history must not be asked about the toolkit's commits",
        )

    def test_an_unanswerable_ancestry_check_exits_three_rather_than_one(self):
        # The run's verdict has to carry the third answer: a caller that reads only
        # "failed" cannot tell a pin that is wrong from a checkout that cannot see.
        self.policy()
        with (
            patch.object(installer, "record_revision",
                         side_effect=installer.UnprovenRevision("cannot tell")),
            patch.object(sys, "argv", ["install_release.py", str(self.root), "--record-revision"]),
            patch.object(sys, "stderr", new_callable=io.StringIO),
        ):
            self.assertEqual(installer.main(), installer.UNPROVEN_EXIT)

    def test_a_versioning_policy_keeps_the_canonical_gate(self):
        canonical = (ROOT / "docs/examples/toolkit-drift.yml").read_text()
        policy = {"repository": "owner/repo", "versioning": {"schema": 1}}
        self.assertEqual(installer.drift_workflow(policy), canonical)

    def test_a_provenance_policy_gets_a_gate_that_reads_it(self):
        policy = {"repository": "owner/repo"}
        gate = installer.drift_workflow(policy)
        self.assertIn('record.get("provenance")', gate)
        self.assertNotIn('["versioning"]["toolkit_revision"]', gate)
        self.assertEqual(
            gate.count("toolkit-drift"), (ROOT / "docs/examples/toolkit-drift.yml").read_text().count("toolkit-drift")
        )


class Repository:
    """A real upstream repository, and the clones a workflow makes of it.

    The states the ancestry check has to tell apart are states of a checkout, so
    they are built with git rather than described: a complete clone, a clone whose
    history stops at depth 1 with the pinned commit fetched alone - which is the
    state the convergence wave renders from - and a commit on a branch main does
    not contain.
    """

    def __init__(self, root: Path):
        self.root = root
        self.upstream = root / "upstream"
        self.upstream.mkdir()
        self.git(self.upstream, "init", "--quiet", "--initial-branch=main", ".")
        self.git(self.upstream, "config", "user.name", "Ancestry fixture")
        self.git(self.upstream, "config", "user.email", "ancestry@example.invalid")
        self.git(self.upstream, "config", "commit.gpgsign", "false")
        self.base = self.commit(self.upstream, "base")
        self.middle = self.commit(self.upstream, "middle")
        self.tip = self.commit(self.upstream, "tip")

    def git(self, directory, *arguments):
        completed = subprocess.run(["git", "-C", str(directory), *arguments],
                                   capture_output=True, text=True, check=False)
        if completed.returncode != 0:
            raise AssertionError("git " + " ".join(arguments) + " refused: " + completed.stderr)
        return completed

    def commit(self, directory, message):
        (directory / (message + ".txt")).write_text(message + "\n")
        self.git(directory, "add", "--all")
        self.git(directory, "commit", "--quiet", "-m", message)
        return self.git(directory, "rev-parse", "HEAD").stdout.strip()

    def clone(self, name, depth=0):
        destination = self.root / name
        arguments = ["clone", "--quiet", "--no-tags"]
        if depth:
            arguments += ["--depth", str(depth)]
        arguments += [self.upstream.as_uri(), str(destination)]
        completed = subprocess.run(["git", *arguments], capture_output=True, text=True,
                                   check=False)
        if completed.returncode != 0:
            raise AssertionError("git clone refused: " + completed.stderr)
        return destination

    def side_commit(self, name="side"):
        self.git(self.upstream, "checkout", "--quiet", "-b", name)
        revision = self.commit(self.upstream, name)
        self.git(self.upstream, "checkout", "--quiet", "main")
        return revision


class ShallowAncestryTests(unittest.TestCase):
    """What the ancestry check may say, on checkouts that really are in those states."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repository = Repository(Path(temporary.name))

    def wave_checkout(self):
        """A clone as the convergence wave renders from it: main at depth 1, pin fetched alone."""
        clone = self.repository.clone("shallow", depth=1)
        self.repository.git(clone, "fetch", "--quiet", "--depth=1", "origin",
                            self.repository.base)
        self.assertTrue(installer.is_shallow(clone))  # type: ignore[attr-defined]
        return clone

    def test_an_ancestor_in_a_complete_clone_passes(self):
        clone = self.repository.clone("complete")
        self.assertFalse(installer.is_shallow(clone))  # type: ignore[attr-defined]
        installer.require_revision_on_default(self.repository.base, clone)  # type: ignore[attr-defined]

    def test_an_ancestor_at_depth_one_passes_once_the_history_is_completed(self):
        clone = self.wave_checkout()
        # The check that refused 76 trees: the history cannot walk to the parent,
        # so git answers "no" about a commit that is a direct ancestor of main.
        self.assertIs(  # type: ignore[attr-defined]
            installer.ancestry_answer(clone, self.repository.base, "refs/remotes/origin/main"),
            False)
        installer.require_revision_on_default(self.repository.base, clone)  # type: ignore[attr-defined]
        self.assertFalse(installer.is_shallow(clone))  # type: ignore[attr-defined]
        self.assertIs(  # type: ignore[attr-defined]
            installer.ancestry_answer(clone, self.repository.base, "refs/remotes/origin/main"),
            True)

    def test_an_ancestor_is_answered_by_the_compare_api_when_git_cannot_walk(self):
        clone = self.wave_checkout()
        with (
            patch.object(installer, "complete_history", return_value=False),
            patch.object(installer, "compare_on_default", return_value=True) as compare,
        ):
            installer.require_revision_on_default(self.repository.base, clone)  # type: ignore[attr-defined]
        compare.assert_called_once_with(clone, self.repository.base, self.repository.tip)

    def test_a_revision_main_does_not_contain_is_refused_in_those_words(self):
        side = self.repository.side_commit()
        clone = self.repository.clone("complete")
        self.repository.git(clone, "fetch", "--quiet", "origin",
                            "side:refs/remotes/origin/side")
        with self.assertRaises(ValueError) as caught:
            installer.require_revision_on_default(side, clone)  # type: ignore[attr-defined]
        self.assertNotIsInstance(caught.exception, installer.UnprovenRevision)  # type: ignore[attr-defined]
        message = str(caught.exception)
        self.assertIn(side, message)
        self.assertIn("is not an ancestor of refs/remotes/origin/main", message)
        self.assertIn("this commit is not on main", message)

    def test_a_shallow_checkout_still_refuses_a_revision_main_does_not_contain(self):
        side = self.repository.side_commit()
        clone = self.wave_checkout()
        self.repository.git(clone, "fetch", "--quiet", "--depth=1", "origin", side)
        with self.assertRaises(ValueError) as caught:
            installer.require_revision_on_default(side, clone)  # type: ignore[attr-defined]
        self.assertNotIsInstance(caught.exception, installer.UnprovenRevision)  # type: ignore[attr-defined]
        self.assertIn("is not an ancestor", str(caught.exception))

    def test_an_unreadable_compare_is_unknown_and_never_a_refusal(self):
        clone = self.wave_checkout()
        with (
            patch.object(installer, "complete_history", return_value=False),
            patch.object(installer, "compare_on_default", return_value=None),
        ):
            with self.assertRaises(installer.UnprovenRevision) as caught:  # type: ignore[attr-defined]
                installer.require_revision_on_default(self.repository.base, clone)  # type: ignore[attr-defined]
        message = str(caught.exception)
        self.assertIn(self.repository.base, message)
        self.assertIn("unknown rather than a refusal", message)
        self.assertNotIn("is not an ancestor", message)
        self.assertNotIn("this commit is not on main", message)

    def test_a_compare_that_says_the_branch_lacks_the_revision_is_still_a_refusal(self):
        clone = self.wave_checkout()
        with (
            patch.object(installer, "complete_history", return_value=False),
            patch.object(installer, "compare_on_default", return_value=False),
        ):
            with self.assertRaises(ValueError) as caught:
                installer.require_revision_on_default(self.repository.base, clone)  # type: ignore[attr-defined]
        self.assertNotIsInstance(caught.exception, installer.UnprovenRevision)  # type: ignore[attr-defined]
        self.assertIn("is not an ancestor", str(caught.exception))

    def test_a_commit_no_checkout_holds_is_unknown_when_shallow_and_a_refusal_when_not(self):
        # 128 is "that object is not in this repository": a fact about a complete
        # checkout, and a fact about the fetch in a truncated one.
        absent = "f" * 40
        clone = self.wave_checkout()
        with patch.object(installer, "complete_history", return_value=False):
            with self.assertRaises(installer.UnprovenRevision) as caught:  # type: ignore[attr-defined]
                installer.require_revision_on_default(absent, clone)  # type: ignore[attr-defined]
        self.assertIn("is not in this checkout", str(caught.exception))
        self.assertIn("unknown, not a refusal", str(caught.exception))
        complete = self.repository.clone("complete")
        with self.assertRaises(ValueError) as caught:
            installer.require_revision_on_default(absent, complete)  # type: ignore[attr-defined]
        self.assertNotIsInstance(caught.exception, installer.UnprovenRevision)  # type: ignore[attr-defined]
        self.assertIn("does not exist in this checkout", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
