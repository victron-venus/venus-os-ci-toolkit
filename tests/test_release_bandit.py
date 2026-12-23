"""Keep vendored subprocess reviews compatible with strict consumer Bandit gates."""

import importlib.util
import json
from pathlib import Path
import re
# The contract invokes only the local interpreter's Bandit module.
import subprocess  # nosec B404
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "scripts/actionlint_compat.py",
    "scripts/async_process.py",
    "scripts/build_release_signer.py",
    "scripts/release_fuzz.py",
    "scripts/release_push_scope.py",
    "scripts/assemble_native_container.py",
    "scripts/publish_verified.py",
    "scripts/verified_images.py",
    "tests/test_assemble_native_container.py",
    "tests/test_change_scope.py",
    "tests/test_release_create.py",
    "tests/test_release_push_scope.py",
    "tests/test_merge_oci_archives.py",
    "tests/test_verified_publication.py",
    "tests/test_version_state.py",
)
# A consumer's zero-findings gate is repo-local, so it sees whatever the
# renderer writes into scripts/ and .github/release-tests/.
CONSUMER_POLICY = {
    "repository": "owner/repo",
    "validation_workflows": ["ci.yml", "codeql.yml"],
    "single_entry_ci": True,
    "versioning": {
        "schema": 1,
        "promotion": "promote-bytes",
        "files": [{"path": "VERSION", "format": "text"}],
    },
    "container_assets": {"app.oci.tar": "ghcr.io/owner/app"},
}
RELEASE_ADAPTER = """on:
  workflow_call:
    inputs:
      release_plan_artifact:
        type: string
        required: true
jobs: {}
"""
# The renderer's only precondition for delivering the merger's transport double.
MERGER_CALLER = """on:
  workflow_call: {}
jobs: {}
"""
BANDIT_CONFIG = """assert_used:
  skips:
    - './tests/test_*.py'
    - './.github/release-tests/test_*.py'
exclude_dirs:
  - './.git/'
"""
EXEMPTION = re.compile(r"#\s*nosec\b(.*)$")


def module(name):
    """Load a toolkit script directly without executing its command entry point."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


class ReleaseBanditTests(unittest.TestCase):
    def scan(self, paths, *options):
        # Fixed local interpreter and scanner; arguments are test-owned source paths.
        result = subprocess.run(  # nosec B603
            [sys.executable, "-m", "bandit", "-q", "-f", "json", *options, *paths],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertIn(result.returncode, (0, 1), result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["errors"], [])
        return report["results"]

    def test_vendored_subprocess_sites_have_no_unreviewed_findings(self):
        self.assertEqual(self.scan(FILES), [])

    def test_subprocess_rules_remain_active(self):
        findings = self.scan(("scripts/release_fuzz.py",), "--ignore-nosec")
        self.assertLessEqual({"B404", "B603", "B607"}, {item["test_id"] for item in findings})

    def test_rendered_consumer_bundle_has_no_findings(self):
        """Every file a consumer receives must pass that consumer's own gate."""
        installer = module("install_release")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            for name in CONSUMER_POLICY["validation_workflows"]:
                (workflows / name).write_text("on: {workflow_call: {}}\njobs: {}\n")
            (workflows / "release-build.yml").write_text(RELEASE_ADAPTER)
            # A tree that renders the merger also receives the transport double
            # that proves it answers every call the merger makes, and that double
            # is the one rendered file whose directory no other gate here reads.
            (workflows / "auto-merge.yml").write_text(MERGER_CALLER)
            (root / installer.POLICY_FILE).write_text(json.dumps(CONSUMER_POLICY))
            rendered = installer.render(root)
            sources = {
                name: source
                for name, source in rendered.items()
                if name.endswith(".py")
            }
            self.assertIn("scripts/actionlint_compat.py", sources)
            self.assertIn(installer.CONSUMER_MERGER_PAIRING_PATH, sources)
            for name, source in sources.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source)
            self.assertGreater(len(self.assert_clean_scan(root)["metrics"]), 20)

    def test_rendered_fuzz_contract_passes_a_consumer_bandit_gate(self):
        """The contract is a consumer file too, and only an adopting tree receives it.

        The bundle above renders a tree that never adopted the contract, so the
        template was the one rendered file no gate in this repository scanned -
        and it arrived without the two exemptions a hand-forked copy carried until
        `victron-venus/dbus-virtual-battery`'s Bandit gate read it.
        """
        installer = module("install_release")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / installer.FUZZ_CONTRACT_PATH
            target.parent.mkdir(parents=True)
            target.write_text(
                installer.consumer_python(installer.fuzz_contract_source())
            )
            scanned = self.assert_clean_scan(root)
            self.assertTrue(
                [
                    name for name in scanned["metrics"]
                    if name.endswith(installer.FUZZ_CONTRACT_PATH)
                ],
                scanned["metrics"],
            )

    def assert_clean_scan(self, root):
        """Run a consumer's zero-findings Bandit gate over the rendered tree."""
        with tempfile.TemporaryDirectory() as temporary:
            (root / ".github").mkdir(exist_ok=True)
            (root / ".github/bandit.yml").write_text(BANDIT_CONFIG)
            report = Path(temporary) / "bandit-results.json"
            # Fixed local interpreter; the bundle is the test's own temp tree.
            result = subprocess.run(  # nosec B603
                [
                    sys.executable,
                    "-m",
                    "bandit",
                    "-q",
                    "--ini",
                    "/dev/null",
                    "-c",
                    ".github/bandit.yml",
                    "--exclude",
                    "",
                    "-r",
                    ".",
                    "-f",
                    "json",
                    "-o",
                    str(report),
                ],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
                timeout=300,
            )
            self.assertIn(result.returncode, (0, 1), result.stderr)
            scanned = json.loads(report.read_text())
            self.assertEqual(scanned["errors"], [])
            self.assertEqual(
                [(item["test_id"], item["filename"], item["line_number"])
                 for item in scanned["results"]],
                [],
            )
            return scanned

    def test_every_exemption_names_the_rule_it_suppresses(self):
        """A bare `# nosec` would silence every rule at that line, not one."""
        installer = module("install_release")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            for name in CONSUMER_POLICY["validation_workflows"]:
                (workflows / name).write_text("on: {workflow_call: {}}\njobs: {}\n")
            (workflows / "release-build.yml").write_text(RELEASE_ADAPTER)
            (root / installer.POLICY_FILE).write_text(json.dumps(CONSUMER_POLICY))
            rendered = installer.render(root)
        unnamed = []
        for name, source in rendered.items():
            if not name.endswith(".py"):
                continue
            for number, line in enumerate(source.splitlines(), 1):
                matched = EXEMPTION.search(line)
                if matched and not re.match(r"\s*B\d{3}\b", matched.group(1)):
                    unnamed.append(f"{name}:{number}")
        self.assertEqual(unnamed, [])
