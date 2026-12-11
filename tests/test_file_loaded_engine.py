"""The release engine finds its sibling when a consumer test loads it by path."""

# Subprocess calls below use argument vectors with shell=False.
import subprocess  # nosec B404
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class FileLoadedEngineTests(unittest.TestCase):
    """A consumer backport test loads the engine by path, without scripts/ on sys.path."""

    def test_engine_finds_its_sibling_module_by_path(self):
        engine = ROOT / "scripts/release_control.py"
        program = (
            "import importlib.util\n"
            f"spec = importlib.util.spec_from_file_location('release_control_backport', {str(engine)!r})\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            "print(module.run_process.__module__)\n"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-c", program], capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "async_process")
