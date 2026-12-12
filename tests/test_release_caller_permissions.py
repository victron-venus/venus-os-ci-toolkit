"""A rendered release caller must be able to grant what its callees declare."""
from pathlib import Path
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import install_release  # noqa: E402


CALLER = {
    "name": "Release pipeline",
    "permissions": {"contents": "read"},
    "jobs": {
        "checks": {
            "uses": "./.github/workflows/quality-gate.yml",
            "permissions": {"contents": "read"},
        },
        "build": {
            "uses": "./.github/workflows/release-build.yml",
            "permissions": {"contents": "read"},
        },
        "build-write": {
            "uses": "./.github/workflows/release-build.yml",
            "permissions": {"contents": "read", "id-token": "write"},
        },
    },
}


class WidenLocalCallPermissionsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        (self.root / ".github/workflows").mkdir(parents=True)
        (self.root / ".github/workflows/release-build.yml").write_text(textwrap.dedent(
            """
            name: Release build
            on:
              workflow_call:
            permissions:
              contents: read
            jobs:
              package:
                permissions:
                  contents: read
                  actions: read
              sign:
                permissions:
                  contents: read
                  actions: read
                  id-token: write
            """
        ))
        (self.root / ".github/workflows/quality-gate.yml").write_text(textwrap.dedent(
            """
            name: Quality gate
            on:
              workflow_call:
            permissions:
              contents: read
              actions: write
            jobs:
              gate:
                permissions:
                  contents: read
            """
        ))

    def tearDown(self):
        self.directory.cleanup()

    def build(self):
        import copy
        return copy.deepcopy(CALLER)

    def test_widens_to_the_scopes_a_callee_declares(self):
        workflow = self.build()
        install_release.widen_local_call_permissions(self.root, workflow)
        self.assertEqual(
            workflow["jobs"]["build"]["permissions"],
            {"contents": "read", "actions": "read", "id-token": "write"},
        )
        self.assertEqual(
            workflow["jobs"]["checks"]["permissions"],
            {"contents": "read", "actions": "write"},
        )

    def test_keeps_an_existing_higher_grant(self):
        workflow = self.build()
        install_release.widen_local_call_permissions(self.root, workflow)
        self.assertEqual(
            workflow["jobs"]["build-write"]["permissions"],
            {"contents": "read", "id-token": "write", "actions": "read"},
        )

    def test_rejects_a_caller_that_still_omits_a_scope(self):
        workflow = self.build()
        with self.assertRaises(ValueError):
            install_release.require_callee_permissions(
                self.root, workflow, "release-pipeline.yml"
            )
        install_release.widen_local_call_permissions(self.root, workflow)
        install_release.require_callee_permissions(
            self.root, workflow, "release-pipeline.yml"
        )


if __name__ == "__main__":
    unittest.main()
