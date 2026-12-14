"""A repository that versions nothing still records the revision it runs."""

import importlib.util
import json
import re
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

    def test_two_pins_are_refused_before_anything_is_written(self):
        self.policy()
        self.write(".github/workflows/other.yml", CALLER % OTHER)
        with self.assertRaises(ValueError) as caught:
            installer.record_revision(self.root)  # type: ignore[attr-defined]
        self.assertIn("more than one toolkit revision", str(caught.exception))
        self.assertNotIn("provenance", json.loads((self.root / ".release-policy.json").read_text()))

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
