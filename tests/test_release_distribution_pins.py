"""Fast preflight that reports stale compact-distribution pins in one run."""
from contextlib import redirect_stderr, redirect_stdout
import importlib
import io
import json
import sys
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
checker = importlib.import_module("check_release_distribution_pins")
migration = importlib.import_module("release_distribution_migration")


class ReleaseDistributionPinsTests(unittest.TestCase):
    """Exercise the preflight without a consumer fixture."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "scripts").mkdir()
        (self.root / "docs").mkdir()
        (self.root / "scripts/release_control.py").write_text("VALUE = 'old'\n")
        self.delta = self.root / "delta.json"
        for patcher in (
            patch.object(checker, "ROOT", self.root),
            patch.object(migration, "ROOT", self.root),
            patch.object(migration, "DELTA", self.delta),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def write_delta(self, entry, name="scripts/release_control.py"):
        self.delta.write_text(json.dumps({"schema": 1, "files": {name: entry}}))

    def run_main(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = checker.main()
        return code, out.getvalue(), err.getvalue()

    def pinned_entry(self):
        source = (self.root / "scripts/release_control.py").read_bytes()
        return {
            "before_sha256": "a" * 64,
            "canonical_source": "scripts/release_control.py",
            "canonical_source_sha256": migration.digest(source),
            "after_sha256": "b" * 64,
            "hunks": [{"before": "VALUE = 'old'", "after": "VALUE = 'new'"}],
        }

    def test_current_delta_is_clean(self):
        result = subprocess.run(
            [sys.executable, "scripts/check_release_distribution_pins.py"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, "release pins: clean\n")

    def test_stale_source_pin_names_expected_and_actual(self):
        entry = self.pinned_entry()
        (self.root / "scripts/release_control.py").write_text("VALUE = 'edited'\n")
        self.write_delta(entry)
        code, out, err = self.run_main()
        self.assertEqual((code, err), (1, ""))
        self.assertIn("scripts/release_control.py", out)
        self.assertIn(entry["canonical_source_sha256"], out)
        self.assertIn(migration.digest(b"VALUE = 'edited'\n"), out)
        self.assertIn("add a successor layer", out)

    def test_changed_addition_source_is_reported(self):
        source = "scripts/release_state.py"
        (self.root / source).write_text("SCHEMA = 1\n")
        entry = {
            "before_sha256": None,
            "source": source,
            "source_sha256": migration.digest((self.root / source).read_bytes()),
            "after_sha256": "0" * 64,
        }
        self.write_delta(entry, name=source)
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn(source, out)
        self.assertIn("expected " + "0" * 64, out)
        self.assertIn("add a successor layer", out)

    def test_malformed_delta_reports_a_clean_error(self):
        self.delta.write_text(json.dumps({"schema": 1, "files": {}}))
        code, out, err = self.run_main()
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Invalid compact migration inventory", err)
        self.assertNotIn("Traceback", err)

    def test_every_stale_file_is_reported_in_one_run(self):
        entry = self.pinned_entry()
        (self.root / "docs/VERSIONING.md").write_text("v1\n")
        docs = {
            "before_sha256": "c" * 64,
            "canonical_source": "docs/VERSIONING.md",
            "canonical_source_sha256": migration.digest(b"v2\n"),
            "after_sha256": "d" * 64,
            "hunks": [{"before": "v1", "after": "v2"}],
        }
        self.delta.write_text(json.dumps({
            "schema": 1,
            "files": {"scripts/release_control.py": entry, "docs/VERSIONING.md": docs},
        }))
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("scripts/release_control.py", out)
        self.assertIn("docs/VERSIONING.md", out)


if __name__ == "__main__":
    unittest.main()
