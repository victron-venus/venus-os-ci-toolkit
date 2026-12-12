"""The entry point's verification matrix: what the allow-list accepts and what it rejects.

Every case builds a throwaway toolkit repository with a real annotated channel tag, a
`channels/<channel>.json` manifest, a `SOURCE_VERSION`, a real `main` and a real origin
remote, then runs the verifier the workflows run. A rejection is asserted by its exit code
as well as its message, because the codes are the failure-mode table.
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

REPOSITORY = "victron-venus/venus-os-ci-toolkit"
TAGGER = "Entry Fixture"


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
        git(self.toolkit, "config", "user.name", TAGGER)
        git(self.toolkit, "config", "user.email", "entry-fixture@example.invalid")
        git(self.toolkit, "remote", "add", "origin", f"git@github.com:{REPOSITORY}.git")
        self.write_toolkit()
        self.revision = self.commit("payload")
        git(self.toolkit, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.tagger = TAGGER
        (self.consumer / ".github" / "workflows").mkdir(parents=True)
        self.caller(self.revision)

    def write_toolkit(self, *, version: str | None = "0.1.18", manifest: dict | None = None) -> None:
        if version is not None:
            (self.toolkit / "SOURCE_VERSION").write_text(f"{version}\n")
        else:
            (self.toolkit / "SOURCE_VERSION").unlink(missing_ok=True)
        (self.toolkit / "channels").mkdir(exist_ok=True)
        record = self.toolkit / "channels" / "stable.json"
        if manifest is not None:
            record.write_text(json.dumps(manifest))
        else:
            record.unlink(missing_ok=True)
        (self.toolkit / "entry").mkdir(exist_ok=True)
        (self.toolkit / "entry" / "resolve.py").write_text("# payload\n")

    def commit(self, message: str) -> str:
        git(self.toolkit, "add", "-A")
        git(self.toolkit, "commit", "--quiet", "-m", message)
        return git(self.toolkit, "rev-parse", "HEAD")

    def caller(self, revision: str, *, name: str = "ci.yml", quoted: bool = False) -> None:
        value = f"{REPOSITORY}/.github/workflows/entry.yml@{revision}"
        line = f'"{value}"' if quoted else value
        (self.consumer / ".github" / "workflows" / name).write_text(
            f"jobs:\n  gate:\n    uses: {line}\n"
        )

    def action_caller(self, revision: str) -> None:
        (self.consumer / ".github" / "workflows" / "toolkit.yml").write_text(
            "jobs:\n  verify:\n    steps:\n"
            f"      - uses: {REPOSITORY}/actions/toolkit-entry@{revision}\n"
        )

    def tag(self, name: str = "channel/stable", *, annotated: bool = True, target: str | None = None) -> None:
        arguments = ["tag", "-f", "-a", name, "-m", f"promote {name}"] if annotated else ["tag", "-f", name]
        git(self.toolkit, *arguments, target or self.revision)

    def policy(self, **overrides: object) -> dict:
        block = {
            "entry": f"{REPOSITORY}/.github/workflows/entry.yml",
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
        self.fixture.write_toolkit(manifest={"channel": "stable", "version": "0.1.18"})
        self.fixture.revision = self.fixture.commit("manifest")
        git(self.fixture.toolkit, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.fixture.caller(self.fixture.revision)
        self.fixture.policy()
        self.fixture.tag()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_channel_allow_list_accepts_the_tagged_revision(self) -> None:
        code, output = self.fixture.run()
        self.assertEqual(code, 0, output)
        self.assertIn(f"stable -> {self.fixture.revision}", output)

    def test_revision_list_accepts_the_named_revision(self) -> None:
        self.fixture.policy(allowed_revisions=[self.fixture.revision], require_main_ancestry=False)
        code, output = self.fixture.run()
        self.assertEqual(code, 0, output)

    def test_the_composite_action_alone_is_a_caller(self) -> None:
        self.fixture.policy()
        (self.fixture.consumer / ".github" / "workflows" / "ci.yml").unlink()
        self.fixture.action_caller(self.fixture.revision)
        code, output = self.fixture.run()
        self.assertEqual(code, 0, output)

    def test_outputs_and_summary_carry_the_verified_revision(self) -> None:
        output_file = Path(self.temporary.name) / "out"
        summary_file = Path(self.temporary.name) / "summary"
        environment = {"GITHUB_OUTPUT": str(output_file), "GITHUB_STEP_SUMMARY": str(summary_file)}
        code, output = self.fixture.run("--json", environment=environment)
        self.assertEqual(code, 0, output)
        self.assertIn(f"revision={self.fixture.revision}", output_file.read_text())
        self.assertIn("Payload revision", summary_file.read_text())
        self.assertIn("Policy source", summary_file.read_text())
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

    def retag(self, **kwargs: object) -> None:
        self.fixture.write_toolkit(manifest={"channel": "stable", "version": "0.1.18"})
        self.fixture.revision = self.fixture.commit("manifest")
        git(self.fixture.toolkit, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.fixture.caller(self.fixture.revision)
        self.fixture.policy()
        self.fixture.tag(**kwargs)

    def test_missing_policy_fails_closed(self) -> None:
        self.fixture.tag()
        self.assertRejected(resolve.EXIT_POLICY, "no .release-policy.json to read")

    def test_policy_without_a_toolkit_block_fails_closed(self) -> None:
        self.fixture.tag()
        (self.fixture.consumer / ".release-policy.json").write_text('{"repository": "example/consumer"}')
        self.assertRejected(resolve.EXIT_POLICY, "declares no toolkit block")

    def test_a_policy_that_is_not_an_object_is_rejected(self) -> None:
        self.fixture.tag()
        (self.fixture.consumer / ".release-policy.json").write_text("[]")
        self.assertRejected(resolve.EXIT_POLICY, "must be a JSON object")

    def test_unknown_policy_key_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(allowed_revision=self.fixture.revision)
        self.assertRejected(resolve.EXIT_POLICY, "unknown keys: allowed_revision")

    def test_empty_trusted_taggers_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(trusted_taggers=[])
        self.assertRejected(resolve.EXIT_POLICY, "an empty list would accept any tagger")

    def test_ancestry_off_without_a_revision_list_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(require_main_ancestry=False)
        self.assertRejected(resolve.EXIT_POLICY, "only valid together with allowed_revisions")

    def test_an_entry_path_outside_the_exact_workflow_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(entry=f"{REPOSITORY}/.github/workflows/entry.yml/../../x.yml")
        self.assertRejected(resolve.EXIT_POLICY, "must be exactly")

    def test_missing_channel_tag_is_rejected(self) -> None:
        self.fixture.policy()
        self.assertRejected(resolve.EXIT_TAG, "does not exist in the toolkit checkout")

    def test_lightweight_tag_is_rejected(self) -> None:
        self.fixture.tag(annotated=False)
        self.fixture.policy()
        self.assertRejected(resolve.EXIT_TAG, "is a lightweight tag")

    def test_untrusted_tagger_is_rejected(self) -> None:
        self.fixture.tag()
        self.fixture.policy(trusted_taggers=["someone-else"])
        self.assertRejected(resolve.EXIT_TAG, "outside trusted_taggers")

    def test_a_tag_without_a_manifest_is_rejected(self) -> None:
        self.retag()
        self.fixture.write_toolkit(manifest=None)
        self.fixture.revision = self.fixture.commit("no manifest")
        git(self.fixture.toolkit, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.fixture.caller(self.fixture.revision)
        self.fixture.policy()
        self.fixture.tag()
        self.assertRejected(resolve.EXIT_TAG, "carries no channels/stable.json")

    def test_a_tag_without_a_source_version_is_rejected(self) -> None:
        self.fixture.write_toolkit(version=None, manifest={"channel": "stable", "version": "0.1.18"})
        self.fixture.revision = self.fixture.commit("no version")
        git(self.fixture.toolkit, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.fixture.caller(self.fixture.revision)
        self.fixture.policy()
        self.fixture.tag()
        self.assertRejected(resolve.EXIT_TAG, "carries no SOURCE_VERSION")

    def test_a_checkout_from_another_repository_is_rejected(self) -> None:
        self.retag()
        git(self.fixture.toolkit, "remote", "set-url", "origin", "git@github.com:someone/fork.git")
        self.assertRejected(resolve.EXIT_POLICY, "which is not victron-venus/venus-os-ci-toolkit")

    def test_revision_outside_the_allow_list_is_rejected(self) -> None:
        self.retag()
        self.fixture.policy(allowed_revisions=["0" * 40])
        self.assertRejected(resolve.EXIT_ALLOW_LIST, "not in toolkit.allowed_revisions")

    def test_channel_outside_the_allow_list_is_rejected(self) -> None:
        self.retag()
        self.fixture.policy(allowed_channels=["beta"])
        self.assertRejected(resolve.EXIT_ALLOW_LIST, "not in toolkit.allowed_channels")

    def test_channel_mismatch_between_call_and_policy_is_rejected(self) -> None:
        self.retag()
        code, output = self.fixture.run("--channel", "beta")
        self.assertEqual(code, resolve.EXIT_POLICY, output)
        self.assertIn("toolkit.channel is stable", output)

    def test_a_tag_that_is_not_on_main_is_rejected(self) -> None:
        self.retag()
        (self.fixture.toolkit / "unmerged").write_text("x\n")
        unmerged = self.fixture.commit("unmerged")
        self.fixture.tag(target=unmerged)
        self.assertRejected(resolve.EXIT_ANCESTRY, "not on the toolkit main branch")

    def test_a_caller_pinned_to_another_revision_is_rejected(self) -> None:
        self.retag()
        self.fixture.caller("1" * 40, name="other.yml")
        self.assertRejected(resolve.EXIT_POLICY, "calls the entry point at")

    def test_a_quoted_caller_pinned_to_another_revision_is_rejected(self) -> None:
        self.retag()
        self.fixture.caller("1" * 40, name="other.yml", quoted=True)
        self.assertRejected(resolve.EXIT_POLICY, "calls the entry point at")

    def test_an_action_caller_pinned_to_another_revision_is_rejected(self) -> None:
        self.retag()
        self.fixture.action_caller("1" * 40)
        self.assertRejected(resolve.EXIT_POLICY, "calls the toolkit action at")

    def test_a_consumer_with_no_caller_is_rejected(self) -> None:
        self.retag()
        (self.fixture.consumer / ".github" / "workflows" / "ci.yml").write_text("jobs: {}\n")
        self.assertRejected(resolve.EXIT_POLICY, "no workflow calls")

    def test_a_manifest_naming_another_version_is_rejected(self) -> None:
        self.fixture.write_toolkit(manifest={"channel": "stable", "version": "9.9.9"})
        self.fixture.revision = self.fixture.commit("wrong manifest")
        git(self.fixture.toolkit, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.fixture.caller(self.fixture.revision)
        self.fixture.policy()
        self.fixture.tag()
        self.assertRejected(resolve.EXIT_TAG, "but the tagged tree carries")

    def test_a_manifest_naming_another_channel_is_rejected(self) -> None:
        self.fixture.write_toolkit(manifest={"channel": "beta", "version": "0.1.18"})
        self.fixture.revision = self.fixture.commit("wrong channel")
        git(self.fixture.toolkit, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.fixture.caller(self.fixture.revision)
        self.fixture.policy()
        self.fixture.tag()
        self.assertRejected(resolve.EXIT_TAG, "names channel 'beta'")

    def test_a_missing_trusted_policy_fails_closed_without_the_bootstrap_fallback(self) -> None:
        self.retag()
        code, output = self.fixture.run("--policy", str(self.fixture.root / "absent.json"))
        self.assertEqual(code, resolve.EXIT_POLICY, output)
        self.assertIn("missing from the trusted checkout", output)

    def test_the_bootstrap_fallback_reads_the_consumer_tree_and_says_so(self) -> None:
        self.retag()
        code, output = self.fixture.run("--policy", str(self.fixture.root / "absent.json"), "--policy-fallback", "head", "--json")
        self.assertEqual(code, 0, output)
        self.assertIn("bootstrap", json.loads(output)["policy_source"])


if __name__ == "__main__":
    unittest.main()
