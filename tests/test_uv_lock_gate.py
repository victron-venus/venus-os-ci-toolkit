"""A tree that ships a uv lock must get the pair gate; one that does not stays inert."""

import importlib
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
installer = importlib.import_module("install_release")

STEP = "Verify uv.lock records every pinned requirement"
COMMAND = "python3 scripts/check_locked_dependencies.py"


def runs(job: dict) -> list[str]:
    return [str(step.get("run", "")) for step in job["steps"]]


class UvLockGateTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "pyproject.toml").write_text(
            '[project]\nname = "example"\nversion = "0.1.0"\n', encoding="utf-8"
        )

    def contract_job(self) -> dict:
        return installer.workflow_contract_job(self.root, {"visibility": "public"})

    def test_a_tree_with_a_lock_gets_the_gate(self) -> None:
        (self.root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        job = self.contract_job()
        names = [step.get("name") for step in job["steps"]]
        self.assertIn(STEP, names)
        self.assertIn(COMMAND, runs(job))

    def test_the_gate_runs_after_the_contract_requirements_are_installed(self) -> None:
        (self.root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        steps = runs(self.contract_job())
        install = next(i for i, run in enumerate(steps) if "pip install" in run)
        self.assertGreater(steps.index(COMMAND), install)

    def test_a_tree_without_a_lock_is_unchanged(self) -> None:
        self.assertNotIn(COMMAND, runs(self.contract_job()))

    def test_a_lock_without_a_project_gets_no_gate(self) -> None:
        (self.root / "pyproject.toml").unlink()
        (self.root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        self.assertNotIn(COMMAND, runs(self.contract_job()))

    def test_the_script_ships_to_every_consumer(self) -> None:
        files: dict[str, str] = {}
        installer.versioned_release_files(files, {})
        self.assertIn("scripts/check_locked_dependencies.py", files)

    def test_the_gate_needs_no_package_beyond_the_standard_library(self) -> None:
        source = (ROOT / "scripts/check_locked_dependencies.py").read_text(encoding="utf-8")
        imports = {
            line.split()[1].split(".")[0]
            for line in source.splitlines()
            if line.startswith(("import ", "from "))
        }
        self.assertLessEqual(imports - {"__future__"}, {"re", "sys", "tomllib", "pathlib"})


if __name__ == "__main__":
    unittest.main()
