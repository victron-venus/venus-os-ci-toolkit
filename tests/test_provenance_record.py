"""A repository that versions nothing still records the revision it runs."""

import importlib.util
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
