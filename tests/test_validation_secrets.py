"""Exercise explicit secret forwarding to generated reusable workflow calls."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "install_release", ROOT / "scripts/install_release.py"
)
assert SPEC is not None
assert SPEC.loader is not None
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


class ValidationSecretsTests(unittest.TestCase):
    """A scanner token reaches only the validator that declares it."""

    def setUp(self):
        """Build a token-consuming validator and an unrelated read-only job."""
        temporary = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workflows = self.root / ".github/workflows"
        self.workflows.mkdir(parents=True)
        self.policy = {
            "repository": "owner/repo",
            "mode": "release",
            "validation_workflows": ["go-ci.yml", "lint.yml"],
            "validation_secrets": {"go-ci.yml": ["SONAR_TOKEN"]},
        }
        validator = {
            "on": {"workflow_call": {"secrets": {"SONAR_TOKEN": {"required": True}}}},
            "permissions": {"contents": "read"},
            "jobs": {"scan": {"runs-on": "ubuntu-latest", "steps": [{"run": "true"}]}},
        }
        self.write("go-ci.yml", validator)
        readonly = {
            "on": {"workflow_call": {}},
            "permissions": {"contents": "read"},
            "jobs": {"run": {"runs-on": "ubuntu-latest", "steps": [{"run": "true"}]}},
        }
        self.write("lint.yml", readonly)
        self.write("release-build.yml", readonly)

    def write(self, name, value):
        """Persist only a temporary test fixture, preserving YAML string keys."""
        (self.workflows / name).write_text(yaml.safe_dump(value))

    def test_quality_forwards_only_the_selected_validator(self):
        """The token is mapped once, on the caller job of the declared validator."""
        workflow = installer.quality(self.policy, self.root)
        forwarded = {
            name: job["secrets"]
            for name, job in workflow["jobs"].items()
            if "secrets" in job
        }
        self.assertEqual(
            forwarded, {"check-0": {"SONAR_TOKEN": "${{ secrets.SONAR_TOKEN }}"}}
        )
        self.assertNotIn("secrets", workflow["permissions"])

    def test_gate_declares_the_forwarded_secret(self):
        """A caller's secret is dropped unless the gate itself declares it."""
        workflow = installer.quality(self.policy, self.root)
        self.assertEqual(
            workflow["on"]["workflow_call"]["secrets"],
            {"SONAR_TOKEN": {"required": False}},
        )

    def test_release_forwards_the_union_to_the_gate(self):
        """The release caller is the only path into the gate and keeps the token."""
        self.write("quality-gate.yml", installer.quality(self.policy, self.root))
        workflow = installer.release(self.policy)
        self.assertEqual(
            workflow["jobs"]["checks"]["secrets"],
            {"SONAR_TOKEN": "${{ secrets.SONAR_TOKEN }}"},
        )
        installer.validate_local_calls(self.root, workflow)

    def test_omitted_and_empty_policy_keep_existing_output(self):
        """Existing consumers gain no new key and no generated-file difference."""
        baseline = {
            k: v for k, v in self.policy.items() if k != "validation_secrets"
        }
        empty = baseline | {"validation_secrets": {}}
        for render in (installer.quality, installer.release):
            self.assertEqual(render(baseline), render(empty))
            self.assertNotIn("secrets.", json.dumps(render(empty)))

    def test_undeclared_secret_is_rejected(self):
        """A token the validator does not declare is never written silently."""
        with self.assertRaisesRegex(ValueError, "undeclared workflow_call secrets"):
            installer.quality(
                self.policy | {"validation_secrets": {"lint.yml": ["SONAR_TOKEN"]}},
                self.root,
            )

    def test_invalid_selections_fail_before_rendering(self):
        """Reject malformed, duplicate, unknown, and platform-reserved names."""
        invalid = (
            None,
            True,
            [],
            {"go-ci.yml": "SONAR_TOKEN"},
            {"go-ci.yml": []},
            {"unknown.yml": ["SONAR_TOKEN"]},
            {"quality-gate.yml": ["SONAR_TOKEN"]},
            {"release-pipeline.yml": ["SONAR_TOKEN"]},
            {"go-ci.yml": ["sonar_token"]},
            {"go-ci.yml": ["SONAR-TOKEN"]},
            {"go-ci.yml": ["GITHUB_TOKEN"]},
            {"go-ci.yml": ["SONAR_TOKEN", "SONAR_TOKEN"]},
            {"go-ci.yml": [1]},
        )
        for selected in invalid:
            for render in (installer.quality, installer.release):
                with (
                    self.subTest(selected=selected, render=render.__name__),
                    self.assertRaisesRegex(ValueError, "validation_secrets"),
                ):
                    render(self.policy | {"validation_secrets": selected})

    def test_current_toolkit_policy_does_not_forward_secrets(self):
        """The canonical repository does not delegate any secret to validators."""
        policy = json.loads((ROOT / ".release-policy.json").read_text())
        self.assertEqual(installer.validation_secrets(policy), {})


if __name__ == "__main__":
    unittest.main()
