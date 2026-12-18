"""The consumer fuzz contract is rendered, so a toolkit change cannot leave it stale."""

import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

from scripts import install_release

ROOT = Path(__file__).resolve().parents[1]


def policy():
    return {
        "mode": "release",
        "repository": "owner/repo",
        "visibility": "public",
        "versioning": {"example": True},
        "fuzzing": {"toolkit_ref": "a" * 40},
    }


def consumer_tree(root: Path) -> None:
    """A tree already carrying the generated fuzz surfaces, as an adopter has."""
    for name in (
        ".github/fuzz.json",
        ".github/requirements-fuzz.txt",
        ".github/workflows/quality-gate.yml",
        ".github/workflows/release-pipeline.yml",
    ):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text((ROOT / name).read_text())
    adopted = json.loads((ROOT / ".release-policy.json").read_text())
    adopted["repository"] = "owner/consumer"
    (root / ".release-policy.json").write_text(json.dumps(adopted))


class FuzzContractRenderingTests(unittest.TestCase):
    def test_rendered_contract_passes_against_the_rendered_runner(self):
        """The template is executed as a consumer runs it, so it cannot rot unnoticed."""
        path = ROOT / install_release.FUZZ_CONTRACT_PATH
        module = types.ModuleType("fuzz_contract")
        module.__file__ = str(path)
        exec(  # noqa: S102 - rendered toolkit source, not untrusted input
            compile(install_release.fuzz_contract_source(), str(path), "exec"),
            module.__dict__,
        )
        suite = unittest.TestLoader().loadTestsFromModule(module)
        stream = io.StringIO()
        result = unittest.TextTestRunner(stream=stream, verbosity=0).run(suite)
        self.assertGreater(result.testsRun, 0)
        self.assertTrue(
            result.wasSuccessful(),
            [name for name, _ in result.failures + result.errors] + [stream.getvalue()],
        )

    def test_only_a_tree_that_adopted_the_contract_has_it_rendered(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            files = install_release.runtime_release_files(directory, policy())
            self.assertNotIn(install_release.FUZZ_CONTRACT_PATH, files)
            adopted = directory / install_release.FUZZ_CONTRACT_PATH
            adopted.parent.mkdir(parents=True)
            adopted.write_text("stale copy\n")
            files = install_release.runtime_release_files(directory, policy())
        self.assertEqual(files[install_release.FUZZ_CONTRACT_PATH], install_release.fuzz_contract_source())
        self.assertIn(install_release.FUZZ_CONTRACT_CONSUMER_ROOT, files[install_release.FUZZ_CONTRACT_PATH])

    def test_a_fuzz_only_render_refreshes_an_adopted_contract(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            consumer_tree(root)
            adopted = root / install_release.FUZZ_CONTRACT_PATH
            adopted.parent.mkdir(parents=True)
            adopted.write_text("stale copy\n")
            files = install_release.render_fuzz(root)
        self.assertIn(install_release.fuzz_contract_source(), files[install_release.FUZZ_CONTRACT_PATH])
        self.assertNotIn("stale copy", files[install_release.FUZZ_CONTRACT_PATH])


if __name__ == "__main__":
    sys.exit(unittest.main())
