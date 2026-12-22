"""Exercise the reusable workflow's type-check steps in isolated environments."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
import venv
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


class PythonTypeCheckContract(unittest.TestCase):
    """Run the actual workflow commands with and without the optional check."""

    def setUp(self):
        # enterContext closes this context after each test, including failures.
        # pylint: disable-next=consider-using-with
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        environment = self.directory / "venv"
        venv.create(environment, with_pip=True)
        self.environment = dict(
            os.environ, PATH=f"{environment / 'bin'}:{os.environ['PATH']}",
            # This also covers install-dependencies=false/use-uv-lock=true:
            # the opt-in is ignored and the legacy tool bootstrap still applies.
            LOCKED_DEPENDENCIES="false",
        )
        self.python = environment / "bin" / "python"
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/python-ci.yml").read_text()
        )
        declared = [
            step
            for step in workflow["jobs"]["ci"]["steps"]
            if "MyPy" in step.get("name", "")
        ]
        self.assertEqual(len(declared), 2)
        install, check = declared
        # The install is a composite action: the workflow declares the call, and the
        # action owns the shell and the lock the shell reads. Both are exercised here,
        # and the gate asserted for each step is the workflow's own declaration.
        self.gates = [install["if"], check["if"]]
        reference = install["uses"].split("@")[-1]
        self.assertRegex(reference, r"^[0-9a-f]{40}$")
        self.assertTrue(install["uses"].startswith(
            "victron-venus/venus-os-ci-toolkit/actions/install-mypy@"))
        self.action = ROOT / "actions/install-mypy"
        self.action_path = self.directory / "install-mypy"
        shutil.copytree(self.action, self.action_path)
        self.environment["GITHUB_ACTION_PATH"] = str(self.action_path)
        self.steps = [
            yaml.safe_load((self.action / "action.yml").read_text())["runs"]["steps"][0],
            check,
        ]
        self.project = self.directory / "project"
        self.project.mkdir()
        self.assertNotEqual(self.run_python("-m", "mypy", "--version").returncode, 0)

    def run_python(self, *arguments):
        """Invoke the isolated interpreter without depending on runner packages."""
        return subprocess.run(
            [str(self.python), *arguments], capture_output=True, text=True, check=False
        )

    def run_steps(self, enabled):
        """Apply the exact boolean input condition and execute the workflow shell."""
        results = []
        for gate, step in zip(self.gates, self.steps):
            self.assertEqual(gate, "inputs.run-type-check")
            self.assertEqual(step["shell"], "bash")
            if enabled:
                result = subprocess.run(
                    ["bash", "-e", "-c", step["run"]],
                    cwd=self.project,
                    env=self.environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                results.append(result)
                if result.returncode:
                    break
        return results

    def test_enabled_installs_mypy_and_rejects_annotation_error(self):
        """A fresh consumer must reject a real annotation error, then accept a fix."""
        source = ROOT / "tests/fixtures/python-type-error/example.py"
        target = self.project / "example.py"
        shutil.copyfile(source, target)
        results = self.run_steps(True)
        self.assertEqual(len(results), 2, results[0].stdout + results[0].stderr)
        self.assertEqual(results[0].returncode, 0)
        self.assertNotEqual(results[1].returncode, 0)
        self.assertIn("Incompatible return value type", results[1].stdout)
        target.write_text(source.read_text().replace("-> str:", "-> int:"))
        results = self.run_steps(True)
        self.assertTrue(all(result.returncode == 0 for result in results), results)

    def test_disabled_skips_install_and_invalid_source(self):
        """Opting out must neither install MyPy nor inspect the invalid fixture."""
        shutil.copyfile(
            ROOT / "tests/fixtures/python-type-error/example.py",
            self.project / "example.py",
        )
        self.assertEqual(self.run_steps(False), [])
        self.assertNotEqual(self.run_python("-m", "mypy", "--version").returncode, 0)

    def test_existing_consumer_tool_is_preserved_without_network_install(self):
        """An installed consumer checker must not be replaced by the fallback."""
        checker = self.project / "mypy.py"
        checker.write_text('print("consumer-selected-checker")\n')
        self.environment["PIP_NO_INDEX"] = "1"
        results = self.run_steps(True)
        self.assertEqual(len(results), 2)
        for result in results:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("consumer-selected-checker", result.stdout)
        self.assertEqual(checker.read_text(), 'print("consumer-selected-checker")\n')

    def test_fallback_rejects_tampered_wheel_hashes(self):
        """Pip must enforce the committed checksums during the real bootstrap."""
        requirements = self.action_path / "requirements.txt"
        tampered = re.sub(r"sha256:[0-9a-f]{64}", "sha256:" + "0" * 64,
                          requirements.read_text())
        self.assertNotEqual(tampered, requirements.read_text())
        requirements.write_text(tampered)
        self.environment["PIP_NO_CACHE_DIR"] = "1"
        results = self.run_steps(True)
        self.assertEqual(len(results), 1)
        self.assertNotEqual(results[0].returncode, 0)
        self.assertIn("DO NOT MATCH THE HASHES", results[0].stderr)
