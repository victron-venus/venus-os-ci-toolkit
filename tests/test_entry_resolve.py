"""The entry point's verification matrix: what the allow-list accepts and what it rejects.

Every case builds a throwaway toolkit repository with a real annotated channel tag and
a real `main`, then runs the verifier the workflows run. A rejection is asserted by its
exit code as well as its message, because the codes are the failure-mode table.
"""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404: fixed argv, no shell, throwaway fixture repositories
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "entry" / "resolve.py"
sys.path.insert(0, str(ROOT / "entry"))

import resolve  # noqa: E402


def git(directory: Path, *arguments: str) -> str:
    completed = subprocess.run(  # nosec B603,B607: fixed argv, no shell, throwaway fixture
        ["git", "-C", str(directory), *arguments],
        text=True,
        capture_output=True,
        check=True,
    )
    return completed.stdout.strip()


class Fixture:
    """A toolkit repository with main, an annotated channel tag and a consumer policy."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.toolkit = root / "toolkit"
        self.consumer = root / "consumer"
        self.toolkit.mkdir()
        self.consumer.mkdir()
        git(self.toolkit, "init", "--quiet", "--initial-branch", "main")
        (self.toolkit / "SOURCE_VERSION").write_text("0.1.18\n")
        (self.toolkit / "entry").mkdir()
        (self.toolkit / "entry" / "resolve.py").write_text("# payload\n")
        git(self.toolkit, "add", ".")
        git(self.toolkit, "commit", "--quiet", "-m", "payload")
        git(self.toolkit, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.revision = git(self.toolkit, "rev-parse", "HEAD")
        self.tagger = git(self.toolkit, "config", "user.name") or "alvit"
        (self.consumer / ".github" / "workflows").mkdir(parents=True)
        (self.consumer / ".github" / "workflows" / "ci.yml").write_text(
            "jobs:\n  gate:\n    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/entry.yml@"
            + self.revision
            + "\n"
        )

    def tag(self, name: str = "channel/stable", *, annotated: bool = True, target: str | None = None) -> None:
        arguments = ["tag", "-a", name, "-m", f"promote {name}"] if annotated else ["tag", name]
        git(self.toolkit, *arguments, target or self.revision)

    def policy(self, **overrides: object) -> dict:
        block = {
            "entry": "victron-venus/venus-os-ci-toolkit/.github/workflows/entry.yml",
            "entry_revision": self.revision,
            "channel": "stable",
            "allowed_channels": ["stable"],
            "allowed_revisions": [],
            "require_annotated_tag": True,
            "require_main_ancestry": True,
            "trusted_taggers": [self.tagger],
        }
        block.update(overrides)
        document = {"repository": "example/consumer", "toolkit": block}
        (self.consumer / ".release-policy.json").write_text(json.dumps(document))
        return document

    def run(self, *arguments: str, environment: dict | None = None) -> tuple[int, str]:
        completed = subprocess.run(  # nosec B603,B607: fixed argv, no shell, fixture paths
            [sys.executable, str(ENTRY), "--consumer", str(self.consumer), "--toolkit", str(self.toolkit), *arguments],
            text=True,
            capture_output=True,
            check=False,
            env={**os.environ, **(environment or {})},
        )
        return completed.returncode, completed.stdout + completed.stderr


class Accepts(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.fixture = Fixture(Path(self.temporary.name))
        self.fixture.tag()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_channel_allow_list_accepts_the_tagged_revision(self) -> None:
        self.fixture.policy()
        code, output = self.fixture.run()
        self.assertEqual(code, 0, output)
        self.assertIn(f"stable -> {self.fixture.revision}", output)

    def test_revision_list_accepts_the_named_revision(self) -> None:
        self.fixture.policy(allowed_revisions=[self.fixture.revision], require_main_ancestry=False)
        code, output = self.fixture.run()
        self.assertEqual(code, 0, output)

    def test_outputs_and_summary_carry_the_verified_revision(self) -> None:
        self.fixture.policy()
        output_file = Path(self.temporary.name) / "out"
        summary_file = Path(self.temporary.name) / "summary"
        environment = {"GITHUB_OUTPUT": str(output_file), "GITHUB_STEP_SUMMARY": str(summary_file)}
        code, output = self.fixture.run("--json", environment=environment)
        self.assertEqual(code, 0, output)
        self.assertIn(f"revision={self.fixture.revision}", output_file.read_text())
        self.assertIn("Payload revision", summary_file.read_text())
        self.assertIn("Accepted by", summary_file.read_text())
        self.assertEqual(json.loads(output)["revision"], self.fixture.revision)


class Rejects(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.fixture = Fixture(Path(self.temporary.name))

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def assertRejected(self, code: int, expected: str) -> None:
        actual, output = self.fixture.run()
        self.assertEqual(actual, code, output)
        self.assertIn(expected, output)

    def test_missing_policy_fails_closed(self) -> None:
        self.fixture.tag()
        self.assertRejected(resolve.EXIT_POLICY, ".release-policy.json is missing")

    def test_policy_without_a_toolkit_block_fails_closed(self) -> None:
        self.fixture.tag()
        (self.fixture.consumer / ".release-policy.json").write_text('{"repository": "example/consumer"}')
        self.assertRejected(resolve.EXIT_POLICY, "declares no toolkit block")

    def test_unknown_policy_key_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(allowed_revision=self.fixture.revision)
        self.assertRejected(resolve.EXIT_POLICY, "unknown keys: allowed_revision")

    def test_ancestry_off_without_a_revision_list_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(require_main_ancestry=False)
        self.assertRejected(resolve.EXIT_POLICY, "only valid together with allowed_revisions")

    def test_missing_channel_tag_is_rejected(self) -> None:
        self.fixture.policy()
        self.assertRejected(resolve.EXIT_TAG, "does not exist in the toolkit checkout")

    def test_lightweight_tag_is_rejected(self) -> None:
        self.fixture.tag(annotated=False)
        self.fixture.policy()
        self.assertRejected(resolve.EXIT_TAG, "is a lightweight tag")

    def test_lightweight_tag_is_accepted_when_the_policy_asks_for_no_tagger(self) -> None:
        self.fixture.tag(annotated=False)
        self.fixture.policy(require_annotated_tag=False, trusted_taggers=[])
        code, output = self.fixture.run()
        self.assertEqual(code, 0, output)

    def test_lightweight_tag_cannot_satisfy_trusted_taggers(self) -> None:
        self.fixture.tag(annotated=False)
        self.fixture.policy(require_annotated_tag=False)
        self.assertRejected(resolve.EXIT_TAG, "tagged by an unknown identity")

    def test_untrusted_tagger_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(trusted_taggers=["someone-else"])
        self.assertRejected(resolve.EXIT_TAG, "outside trusted_taggers")

    def test_revision_outside_the_allow_list_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(allowed_revisions=["0" * 40])
        self.assertRejected(resolve.EXIT_ALLOW_LIST, "not in toolkit.allowed_revisions")

    def test_channel_outside_the_allow_list_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(allowed_channels=["beta"])
        self.assertRejected(resolve.EXIT_ALLOW_LIST, "not in toolkit.allowed_channels")

    def test_channel_mismatch_between_call_and_policy_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy()
        code, output = self.fixture.run("--channel", "beta")
        self.assertEqual(code, resolve.EXIT_POLICY, output)
        self.assertIn("toolkit.channel is stable", output)

    def test_a_tag_that_is_not_on_main_is_rejected(self) -> None:
        (self.fixture.toolkit / "unmerged").write_text("x\n")
        git(self.fixture.toolkit, "add", ".")
        git(self.fixture.toolkit, "commit", "--quiet", "-m", "unmerged")
        unmerged = git(self.fixture.toolkit, "rev-parse", "HEAD")
        self.fixture.tag(target=unmerged)
        self.fixture.policy()
        self.assertRejected(resolve.EXIT_ANCESTRY, "not on the toolkit main branch")

    def test_a_caller_pinned_to_another_revision_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy()
        (self.fixture.consumer / ".github" / "workflows" / "ci.yml").write_text(
            "jobs:\n  gate:\n    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/entry.yml@"
            + "1" * 40
            + "\n"
        )
        self.assertRejected(resolve.EXIT_POLICY, "calls the entry point at")

    def test_a_consumer_with_no_entry_caller_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy()
        (self.fixture.consumer / ".github" / "workflows" / "ci.yml").write_text("jobs: {}\n")
        self.assertRejected(resolve.EXIT_POLICY, "no workflow calls")

    def test_a_manifest_naming_another_version_is_rejected(self) -> None:
        (self.fixture.toolkit / "channels").mkdir()
        (self.fixture.toolkit / "channels" / "stable.json").write_text(
            json.dumps({"channel": "stable", "version": "9.9.9"})
        )
        git(self.fixture.toolkit, "add", ".")
        git(self.fixture.toolkit, "commit", "--quiet", "-m", "manifest")
        git(self.fixture.toolkit, "update-ref", "refs/remotes/origin/main", "HEAD")
        revision = git(self.fixture.toolkit, "rev-parse", "HEAD")
        self.fixture.tag(target=revision)
        self.fixture.policy(entry_revision=revision)
        (self.fixture.consumer / ".github" / "workflows" / "ci.yml").write_text(
            "jobs:\n  gate:\n    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/entry.yml@"
            + revision
            + "\n"
        )
        self.assertRejected(resolve.EXIT_TAG, "but the tagged tree carries")


if __name__ == "__main__":
    unittest.main()
