"""Every module a rendered script imports is rendered next to it."""

import ast
import importlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
installer = importlib.import_module("install_release")

# Toolkit-only driver modules: they orchestrate a render or a check and are
# never part of the runtime a consumer receives.
TOOLKIT_ONLY = {
    "install_release",
    "local_ci",
    "release",
    "check_path_guard_inventory",
    "workflow_contracts",
}


def render_map() -> dict[str, str]:
    """Return the versioned consumer runtime the renderer assembles."""
    policy = {
        "mode": "release",
        "repository": "owner/repo",
        "visibility": "public",
        "sign_releases": True,
        "fuzzing": {"toolkit_ref": "a" * 40},
        "versioning": {
            "schema": 1,
            "promotion": "promote-bytes",
            "files": [{"path": "VERSION", "format": "text", "value": "base"}],
        },
    }
    files: dict[str, str] = {}
    installer.release_control_file(files, policy)  # type: ignore[attr-defined]
    if installer.release_signing_workflow.enabled(policy):  # type: ignore[attr-defined]
        installer.signed_release_files(files, policy)  # type: ignore[attr-defined]
    installer.versioned_release_files(files, policy)  # type: ignore[attr-defined]
    files.update(installer.runtime_release_files(ROOT, policy))  # type: ignore[attr-defined]
    return files


def local_imports(source: str) -> set[str]:
    """Return the module names a rendered script imports from its own directory."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


class RenderImportClosureTests(unittest.TestCase):
    """A consumer must receive every module its scripts import."""

    def test_every_imported_module_is_rendered(self):
        files = render_map()
        toolkit_modules = {path.stem for path in (ROOT / "scripts").glob("*.py")}
        rendered = {Path(path).stem for path in files if path.startswith("scripts/")}
        rendered.update(Path(path).stem for path in files if path.endswith(".py"))
        missing = {}
        for path, source in files.items():
            if not path.endswith(".py") or not path.startswith(("scripts/", ".github/")):
                continue
            needed = local_imports(source) & toolkit_modules
            absent = sorted(needed - rendered - TOOLKIT_ONLY)
            if absent:
                missing[path] = absent
        self.assertEqual(missing, {}, f"Rendered files import modules the renderer does not ship: {missing}")

    def test_the_contracts_bring_their_imports(self):
        """`workflow_contracts.validate()` imports the proof validator."""
        files = {
            "scripts/workflow_contracts.py": (ROOT / "scripts/workflow_contracts.py").read_text()
        }
        installer.deliver_contract_modules(files)  # type: ignore[attr-defined]
        self.assertIn("scripts/release_proven_head.py", files)
        self.assertIn("scripts/async_process.py", files)

    def test_a_render_without_the_contracts_stays_alone(self):
        files = {"scripts/example.py": "print('hi')\n"}
        installer.deliver_contract_modules(files)  # type: ignore[attr-defined]
        self.assertEqual(sorted(files), ["scripts/example.py"])

    def test_the_state_module_is_part_of_the_render(self):
        files = render_map()
        self.assertIn("scripts/version_state.py", files)
        self.assertIn("scripts/prepare_version.py", files)


if __name__ == "__main__":
    unittest.main()
