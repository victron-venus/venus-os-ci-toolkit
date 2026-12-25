"""Exercise Codecov pin reconciliation without network access."""

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location(
    "reconcile_codecov_pin", ROOT / "scripts/reconcile_codecov_pin.py"
)
reconcile = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reconcile)

DIGEST = "b" * 40
OLD_DIGEST = "a" * 40
VERSION = "v9.9.9"
WRAPPER = b"#!/bin/sh\necho fixture\n"
LICENSE = b"MIT\n"


class ReconcileCodecovPinTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / ".github/workflows").mkdir(parents=True)
        (self.root / "scripts").mkdir()
        (self.root / "tests/fixtures/codecov-v1.0.0").mkdir(parents=True)
        (self.root / "scripts/coverage_reports.py").write_text(
            (ROOT / "scripts/coverage_reports.py").read_text()
        )
        pins = [
            {"packageName": "actions/download-artifact", "version": "v1", "digest": "c" * 40},
            {"packageName": "actions/checkout", "version": "v1", "digest": "d" * 40},
            {"packageName": "step-security/harden-runner", "version": "v1", "digest": "e" * 40},
            {"packageName": "codecov/codecov-action", "version": VERSION, "digest": DIGEST},
        ]
        (self.root / ".github/action-pins.json").write_text(json.dumps(pins, indent=2))
        (self.root / "tests/fixtures/codecov-v1.0.0/codecov.sh").write_text("old\n")
        (self.root / "tests/fixtures/codecov-v1.0.0/LICENSE").write_text("old\n")
        (self.root / "tests/fixtures/codecov-v1.0.0/README.md").write_text("old\n")
        (self.root / "source-files.json").write_text(
            json.dumps(
                sorted(
                    [
                        "scripts/coverage_reports.py",
                        "tests/fixtures/codecov-v1.0.0/LICENSE",
                        "tests/fixtures/codecov-v1.0.0/README.md",
                        "tests/fixtures/codecov-v1.0.0/codecov.sh",
                    ]
                ),
                indent=2,
            )
            + "\n"
        )
        (self.root / "tests/test_coverage_integrity.py").write_text(
            'FIXTURE = ROOT / "tests/fixtures/codecov-v1.0.0/codecov.sh"\n'
            'ACTION = "codecov/codecov-action@' + OLD_DIGEST + '"\n'
            'WRAPPER_SHA256 = "' + "f" * 64 + '"\n'
        )
        (self.root / ".sonarcloud.properties").write_text(
            "# tests/fixtures/codecov-v1.0.0/codecov.sh is from\n"
            "# codecov/codecov-action@" + OLD_DIGEST + "\n"
            "# (v1.0.0), the action our workflows pin\n"
            "# SHA256 (" + "f" * 64 + ")\n"
            "sonar.exclusions=tests/fixtures/codecov-v1.0.0/codecov.sh\n"
        )

    def fetch(self, url):
        if url.endswith("/dist/codecov.sh"):
            return WRAPPER
        if url.endswith("/LICENSE"):
            return LICENSE
        raise AssertionError("Unexpected URL " + url)

    def test_reconcile_updates_every_derivative_and_is_idempotent(self):
        changed = reconcile.reconcile(self.root, fetch=self.fetch)
        self.assertIn(".github/workflows/coverage-upload.yml", changed)
        self.assertNotIn("tests/fixtures/codecov-v0.0.0", changed)
        workflow = (self.root / ".github/workflows/coverage-upload.yml").read_text()
        self.assertIn("codecov/codecov-action@" + DIGEST + " # " + VERSION, workflow)
        wrapper = self.root / "tests/fixtures/codecov-v9.9.9/codecov.sh"
        self.assertEqual(wrapper.read_bytes(), WRAPPER)
        digest = hashlib.sha256(WRAPPER).hexdigest()
        integrity = (self.root / "tests/test_coverage_integrity.py").read_text()
        self.assertIn('tests/fixtures/codecov-v9.9.9/codecov.sh', integrity)
        self.assertIn('ACTION = "codecov/codecov-action@' + DIGEST + '"', integrity)
        self.assertIn('WRAPPER_SHA256 = "' + digest + '"', integrity)
        sonar = (self.root / ".sonarcloud.properties").read_text()
        self.assertIn("sonar.exclusions=tests/fixtures/codecov-v9.9.9/codecov.sh", sonar)
        self.assertIn("codecov/codecov-action@" + DIGEST, sonar)
        self.assertIn("(v9.9.9), the action our workflows pin", sonar)
        self.assertIn("SHA256 (" + digest + ")", sonar)
        self.assertFalse((self.root / "tests/fixtures/codecov-v1.0.0").exists())
        inventory = json.loads((self.root / "source-files.json").read_text())
        self.assertEqual(
            inventory,
            sorted(
                [
                    "scripts/coverage_reports.py",
                    "tests/fixtures/codecov-v9.9.9/LICENSE",
                    "tests/fixtures/codecov-v9.9.9/README.md",
                    "tests/fixtures/codecov-v9.9.9/codecov.sh",
                ]
            ),
        )
        self.assertEqual(reconcile.reconcile(self.root, fetch=self.fetch), [])

    def test_check_reports_drift_without_writing(self):
        before = (self.root / "tests/test_coverage_integrity.py").read_text()
        changed = reconcile.reconcile(self.root, fetch=self.fetch, write=False)
        self.assertTrue(changed)
        self.assertEqual((self.root / "tests/test_coverage_integrity.py").read_text(), before)
        self.assertFalse((self.root / "tests/fixtures/codecov-v9.9.9").exists())

    def test_lowercase_hex_digest_matches_pin_and_derivative_patterns(self):
        digest = "84b928902c8a96b3233d9019a0c1384c2a593d32"
        self.assertIsNotNone(reconcile.DIGEST_PATTERN.fullmatch(digest))
        pins = json.loads((self.root / ".github/action-pins.json").read_text())
        for pin in pins:
            if pin["packageName"] == "codecov/codecov-action":
                pin["digest"] = digest
        (self.root / ".github/action-pins.json").write_text(json.dumps(pins, indent=2))
        changed = reconcile.reconcile(self.root, fetch=self.fetch)
        self.assertIn("tests/test_coverage_integrity.py", changed)
        workflow = (self.root / ".github/workflows/coverage-upload.yml").read_text()
        self.assertIn("codecov/codecov-action@" + digest, workflow)
        integrity = (self.root / "tests/test_coverage_integrity.py").read_text()
        self.assertIn('ACTION = "codecov/codecov-action@' + digest + '"', integrity)
        sonar = (self.root / ".sonarcloud.properties").read_text()
        self.assertIn("codecov/codecov-action@" + digest, sonar)

    def test_unsafe_manifest_reference_is_refused(self):
        pins = json.loads((self.root / ".github/action-pins.json").read_text())
        for pin in pins:
            if pin["packageName"] == "codecov/codecov-action":
                pin["version"] = "../../escape"
        (self.root / ".github/action-pins.json").write_text(json.dumps(pins))
        with self.assertRaises(reconcile.Refused):
            reconcile.reconcile(self.root, fetch=self.fetch)


if __name__ == "__main__":
    unittest.main()
