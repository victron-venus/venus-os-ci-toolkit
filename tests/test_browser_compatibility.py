"""Execute the shipped browser admission/evidence scripts without network access."""

import copy
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.load(
    (ROOT / ".github/workflows/typescript-ci.yml").read_text(), Loader=yaml.BaseLoader
)


def script(job, name):
    """Run the actual reusable-workflow body, not a second implementation."""
    step = next(step for step in WORKFLOW["jobs"][job]["steps"] if step.get("name") == name)
    return step["run"].split("node <<'NODE'\n", 1)[1].removesuffix("NODE\n")


TARGET = {
    "id": "chromium-current-linux", "os": "ubuntu-latest", "engine": "chromium",
    "playwright": "1.64.0", "browser_version": "156.0.8078.4",
    "toolchain": "tools/browser-current", "tier": "required",
}


class BrowserCompatibilityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {
            **os.environ, "GITHUB_OUTPUT": str(self.root / "output"),
            "GITHUB_ENV": str(self.root / "env"), "RUNNER_TEMP": str(self.root),
            "BROWSER_MATRIX_FILE": "", "BROWSER_EXTENDED": "false",
            "BROWSER_PLATFORM_SCOPE": "all", "CI_HOSTED_RUNNERS_ENABLED": "",
            "BROWSER_RELEASE_CHANNEL": "",
            "BROWSER_EVIDENCE_PREFIX": "browser-compatibility",
            "BROWSER_COMMAND": "node scripts/application-acceptance.cjs",
        }

    def test_browser_scope_gate_allows_cold_node_tool_cache_setup(self):
        self.assertGreaterEqual(
            int(WORKFLOW["jobs"]["browser-gate"]["timeout-minutes"]), 10
        )

    def execute(self, job, name, **env):
        return subprocess.run(
            ["node", "-e", script(job, name)], cwd=self.root,
            env=self.env | env, capture_output=True, text=True, check=False,
        )

    def prepare_recovery(self):
        self.env.update({
            "BROWSER_EVIDENCE_DIRECTORY": ".compatibility/chromium-current-linux",
            "BROWSER_EVIDENCE_SNAPSHOT": str(self.root / "browser-evidence-chromium-current-linux.json"),
            "BROWSER_EVIDENCE_READBACK": str(self.root / "browser-evidence-readback-chromium-current-linux"),
            "BROWSER_EVIDENCE_TARGET_ID": "chromium-current-linux",
            "BROWSER_EVIDENCE_HELPER": str(self.root / "browser-evidence-recovery-chromium-current-linux.cjs"),
            "GITHUB_WORKSPACE": str(self.root),
        })
        self.env["RUNNER_TEMP"] = str(self.root)
        result = subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", next(
                step["run"] for step in WORKFLOW["jobs"]["browser"]["steps"]
                if step.get("name") == "Prepare bounded browser evidence recovery helper"
            )],
            cwd=self.root, env=self.env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        evidence = self.root / self.env["BROWSER_EVIDENCE_DIRECTORY"]
        evidence.mkdir(parents=True)
        (evidence / "runtime.json").write_text('{"target":"linux"}\n')
        (evidence / ".hidden").write_bytes(b"hidden")
        nested = evidence / "trace"
        nested.mkdir()
        (nested / "one.bin").write_bytes(bytes(range(32)))
        return evidence

    def run_recovery(self, command):
        return subprocess.run(
            ["node", self.env["BROWSER_EVIDENCE_HELPER"], command],
            cwd=self.root, env=self.env, capture_output=True, text=True, check=False,
        )

    def run_final_evidence_check(self, outcome, upload_outcome="success", upload_retry_outcome="success"):
        step = next(
            step for step in WORKFLOW["jobs"]["browser"]["steps"]
            if step.get("name") == "Require exact browser evidence read-back"
        )
        env = self.env.copy()
        for name, value in step["env"].items():
            if value == "${{ steps.evidence_upload.outcome }}":
                env[name] = upload_outcome
            elif value == "${{ steps.evidence_upload_retry.outcome }}":
                env[name] = upload_retry_outcome
            elif value == "${{ steps.evidence_readback.outcome }}":
                env[name] = outcome
            elif value == "${{ steps.evidence_readback_retry.outcome }}":
                env[name] = "skipped"
            elif value == "${{ github.workspace }}":
                env[name] = str(self.root)
            elif value == ".compatibility/${{ matrix.id }}":
                env[name] = ".compatibility/chromium-current-linux"
            elif value.startswith("${{ runner.temp }}/"):
                suffix = value.removeprefix("${{ runner.temp }}/").replace(
                    "${{ matrix.id }}", "chromium-current-linux"
                )
                env[name] = str(self.root / suffix)
            elif value == "${{ matrix.id }}":
                env[name] = "chromium-current-linux"
            else:
                self.fail(f"Unexpected recovery verifier environment binding: {name}={value}")
        return subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", step["run"]], cwd=self.root,
            env=env, capture_output=True, text=True, check=False,
        )

    def output(self, name="matrix"):
        return json.loads(dict(line.split("=", 1) for line in (self.root / "output").read_text().splitlines())[name])

    def plan(self, targets, **env):
        return self.execute(
            "browser-plan", "Validate and select the explicit compatibility inventory",
            BROWSER_MATRIX=json.dumps(targets), **env,
        )

    def test_required_subset_and_extended_versions_are_distinct(self):
        old = TARGET | {"id": "chromium-previous-windows", "os": "windows-2022",
                        "playwright": "1.63.0", "tier": "extended"}
        result = self.plan([TARGET, old])
        self.assertEqual(result.returncode, 0, result.stderr)
        data = self.output()
        self.assertEqual([row["id"] for row in data["include"]], [TARGET["id"]])
        (self.root / "output").unlink()
        result = self.plan([TARGET, old], BROWSER_EXTENDED="true")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = self.output()
        self.assertEqual(len(data["include"]), 2)

    def reserve_env(self):
        return {"CI_HOSTED_RUNNERS_ENABLED": "false", "CI_RUNNER_MODE": "self-hosted",
                "CI_RUNNER_LABELS": '["reviewed-ci"]', "RUNNER_ENVIRONMENT": "self-hosted"}

    def test_disabled_hosted_selects_real_linux_and_reports_omitted_targets(self):
        rows = self.release_targets()
        for extended, count, omitted in ((False, 3, 2), (True, 13, 22)):
            (self.root / "output").unlink(missing_ok=True)
            result = self.plan(rows, BROWSER_EXTENDED=str(extended).lower(), **self.reserve_env())
            self.assertEqual(result.returncode, 0, result.stderr)
            selected, coverage = self.output()["include"], self.output("coverage")
            self.assertEqual(len(selected), count)
            self.assertTrue(all(row["os"] == "ubuntu-latest" for row in selected))
            self.assertEqual(len(coverage["skippedTargets"]), omitted)
            self.assertTrue(all(row["reason"] == "hosted-runners-disabled" for row in coverage["skippedTargets"]))
            self.assertEqual(coverage["selectedTargetIds"], [row["id"] for row in selected])
            self.assertFalse(coverage["hostedRunnersEnabled"])

    def test_disabled_hosted_requires_configured_real_reserve(self):
        for override in ({"CI_RUNNER_MODE": "github"}, {"CI_RUNNER_LABELS": "[]"},
                         {"CI_RUNNER_LABELS": "invalid"}, {"CI_RUNNER_LABELS": '[""]'},
                         {"RUNNER_ENVIRONMENT": "github-hosted"}, {"CI_HOSTED_RUNNERS_ENABLED": "False"}):
            with self.subTest(override=override):
                result = self.plan([TARGET], **(self.reserve_env() | override))
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "output").exists())

    def test_disabled_hosted_release_tests_preserve_inventory_but_report_reduced_scope(self):
        for channel in ("nightly", "beta", "rc", "stable"):
            (self.root / "output").unlink(missing_ok=True)
            result = self.plan(self.release_targets(), BROWSER_RELEASE_CHANNEL=channel,
                               BROWSER_EXTENDED=str(channel in ("rc", "stable")).lower(),
                               **self.reserve_env())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.output("coverage")["releaseChannel"], channel)

    def test_selected_scope_gate_rejects_failed_skipped_and_missing_results(self):
        result = self.plan([TARGET], **self.reserve_env())
        self.assertEqual(result.returncode, 0, result.stderr)
        coverage = self.output("coverage")
        env = self.reserve_env() | {"CHANGE_RESULT": "success", "CHANGE_RUN": "true",
            "CHANGE_REASON": "forced", "PLAN_RESULT": "success", "BROWSER_RESULT": "success",
            "BROWSER_COVERAGE": json.dumps(coverage), "GITHUB_STEP_SUMMARY": str(self.root / "summary"),
            "GITHUB_REPOSITORY": "fixture/repo", "GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_API_URL": "http://127.0.0.1:9", "GH_TOKEN": "fixture-token"}
        for state in ("failure", "skipped", "cancelled", ""):
            for name in ("CHANGE_RESULT", "PLAN_RESULT", "BROWSER_RESULT"):
                with self.subTest(name=name, state=state):
                    result = self.execute("browser-gate", "Require selected browser checks and report omitted platforms", **(env | {name: state}))
                    self.assertNotEqual(result.returncode, 0)
        result = self.execute("browser-gate", "Require selected browser checks and report omitted platforms", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output("coverage")["status"], "selected-targets-passed")

    def test_malformed_targets_fail_before_any_runner_is_selected(self):
        for changed in (
            {"os": "private-production"}, {"playwright": "latest"},
            {"playwright": "1.64.0;echo injected"}, {"toolchain": "../outside"},
            {"browser_version": "latest"}, {"engine": "safari"},
            {"tier": "optional"}, {"channel": "firefox"},
            {"channel": "chrome", "engine": "firefox"}, {"command": "echo ignored"},
        ):
            with self.subTest(changed=changed):
                self.assertNotEqual(self.plan([TARGET | changed]).returncode, 0)
        self.assertNotEqual(self.plan([TARGET, TARGET]).returncode, 0)
        self.assertNotEqual(self.plan([TARGET], BROWSER_COMMAND=" ").returncode, 0)
        self.assertNotEqual(self.plan([TARGET | {"tier": "extended"}]).returncode, 0)
        self.assertFalse((self.root / "output").exists())

    def release_targets(self):
        spec = importlib.util.spec_from_file_location("release_browser_generator", ROOT / "scripts/prepare_browser_compatibility.py")
        generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generator)
        return json.loads(generator.render()[".github/browser-compatibility.json"])

    def test_release_channels_cannot_downgrade_rc_or_expand_beta(self):
        rows = self.release_targets()
        for channel in ("nightly", "beta", "rc", "stable"):
            extended = channel in ("rc", "stable")
            with self.subTest(channel=channel):
                result = self.plan(rows, BROWSER_RELEASE_CHANNEL=channel,
                                   BROWSER_EXTENDED=str(extended).lower())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotEqual(self.plan(rows, BROWSER_RELEASE_CHANNEL=channel,
                                              BROWSER_EXTENDED=str(not extended).lower()).returncode, 0)
        self.assertNotEqual(self.plan(rows, BROWSER_RELEASE_CHANNEL="release-candidate").returncode, 0)
        self.assertNotEqual(self.plan(rows[:-1], BROWSER_RELEASE_CHANNEL="beta").returncode, 0)
        duplicate_identity = copy.deepcopy(rows)
        duplicate_identity[-1] = duplicate_identity[-2] | {"id": rows[-1]["id"]}
        self.assertNotEqual(self.plan(duplicate_identity, BROWSER_RELEASE_CHANNEL="rc",
                                     BROWSER_EXTENDED="true").returncode, 0)

    def regression_targets(self):
        rows = self.release_targets()
        regression = next(row for row in rows if row["os"] == "windows-2022"
                          and row["engine"] == "firefox" and row["playwright"] == "1.62.1")
        regression["tier"] = "required"
        return rows

    def test_required_profile_is_declared_and_bound_to_both_actual_scripts(self):
        declaration = WORKFLOW["on"]["workflow_call"]["inputs"]["browser-required-profile"]
        self.assertEqual(declaration["default"], "baseline")
        for job, name in (("browser-plan", "Validate and select the explicit compatibility inventory"),
                          ("browser-verdict", "Verify the exact release target set and evidence identity")):
            step = next(row for row in WORKFLOW["jobs"][job]["steps"] if row.get("name") == name)
            self.assertEqual(step["env"]["BROWSER_REQUIRED_PROFILE"], "${{ inputs.browser-required-profile }}")

    def test_windows_scope_preserves_inventory_and_reports_only_actual_windows_coverage(self):
        import shutil
        for profile in ("baseline", "windows-firefox-1.62.1"):
            for channel in ("beta", "rc", "stable"):
                with self.subTest(profile=profile, channel=channel):
                    shutil.rmtree(self.root / "evidence", ignore_errors=True)
                    (self.root / "output").unlink(missing_ok=True)
                    full = channel in ("rc", "stable")
                    inventory = self.regression_targets() if profile != "baseline" else self.release_targets()
                    result = self.plan(inventory, BROWSER_PLATFORM_SCOPE="windows", BROWSER_REQUIRED_PROFILE=profile,
                                       BROWSER_RELEASE_CHANNEL=channel, BROWSER_EXTENDED=str(full).lower())
                    self.assertEqual(result.returncode, 0, result.stderr)
                    coverage = self.output("coverage")
                    selected = self.output()["include"]
                    self.assertEqual(len(selected), 11 if full else 2 if profile != "baseline" else 1)
                    self.assertTrue(all(row["os"] == "windows-2022" for row in selected))
                    self.assertEqual(len(coverage["skippedTargets"]), 24 if full else 4)
                    rows, directory = self.release_evidence(channel, selected)
                    env = {"BROWSER_PLATFORM_SCOPE": "windows", "BROWSER_REQUIRED_PROFILE": profile,
                           "BROWSER_COVERAGE": json.dumps(coverage)}
                    result = self.verdict(rows, directory, channel=channel, **env)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    receipt = json.loads((self.root / "verdict.json").read_text())
                    self.assertEqual(receipt["platformCoverage"], "windows-only")
                    self.assertFalse(receipt["fullPlatformQualified"])
                    self.assertEqual(len(receipt["targets"]), len(selected))
                    self.assertNotEqual(self.verdict(rows, directory, channel=channel).returncode, 0)

    def test_windows_scope_rejects_incomplete_inventory_unknown_scope_and_linux_fallback(self):
        rows = self.release_targets()
        for changed in (rows[:-1], rows[:-1] + [rows[0]]):
            self.assertNotEqual(self.plan(changed, BROWSER_PLATFORM_SCOPE="windows", BROWSER_RELEASE_CHANNEL="rc",
                                          BROWSER_EXTENDED="true").returncode, 0)
        for scope in ("Windows", "windows-only", "", "linux"):
            self.assertNotEqual(self.plan(rows, BROWSER_PLATFORM_SCOPE=scope, BROWSER_RELEASE_CHANNEL="rc",
                                          BROWSER_EXTENDED="true").returncode, 0)
        self.assertNotEqual(self.plan(rows, BROWSER_PLATFORM_SCOPE="windows", BROWSER_RELEASE_CHANNEL="rc",
                                      BROWSER_EXTENDED="true", **self.reserve_env()).returncode, 0)

    def test_windows_verdict_rejects_forged_coverage_and_stale_or_failed_results(self):
        result = self.plan(self.release_targets(), BROWSER_PLATFORM_SCOPE="windows", BROWSER_RELEASE_CHANNEL="rc",
                           BROWSER_EXTENDED="true")
        self.assertEqual(result.returncode, 0, result.stderr)
        coverage = self.output("coverage")
        rows, directory = self.release_evidence(rows=self.output()["include"])
        env = {"BROWSER_PLATFORM_SCOPE": "windows", "BROWSER_COVERAGE": json.dumps(coverage)}
        for changed in ({}, coverage | {"platformScope": "all"}, coverage | {"requestedScope": "all"},
                        coverage | {"hostedRunnersEnabled": False}, coverage | {"skippedTargets": []},
                        coverage | {"selectedTargetIds": list(reversed(coverage["selectedTargetIds"]))}):
            self.assertNotEqual(self.verdict(rows, directory, **(env | {"BROWSER_COVERAGE": json.dumps(changed)})).returncode, 0)
        self.assertNotEqual(self.verdict(rows, directory, **(env | {"CI_HOSTED_RUNNERS_ENABLED": "false"})).returncode, 0)
        self.assertNotEqual(self.verdict(rows[:-1], directory, **env).returncode, 0)
        mixed = copy.deepcopy(rows)
        mixed[0]["os"] = "ubuntu-latest"
        self.assertNotEqual(self.verdict(mixed, directory, **env).returncode, 0)
        file = directory / f"browser-release-{rows[0]['id']}-evidence" / "result.json"
        original = json.loads(file.read_text())
        for changed in ({"sourceSha": "b" * 40}, {"runAttempt": "3"}, {"testsFailed": 1}):
            file.write_text(json.dumps(original | changed))
            self.assertNotEqual(self.verdict(rows, directory, **env).returncode, 0)
        file.write_text(json.dumps(original))
        self.assertEqual(self.verdict(rows, directory, **env).returncode, 0)

    def singleton_evidence(self):
        import shutil
        result = self.plan(self.release_targets(), BROWSER_PLATFORM_SCOPE="windows",
                           BROWSER_RELEASE_CHANNEL="beta", BROWSER_EXTENDED="false")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows, directory = self.release_evidence("beta", self.output()["include"])
        folder = directory / f"browser-release-{rows[0]['id']}-evidence"
        exact = self.root / "exact-singleton"
        shutil.copytree(folder, exact)
        # download-artifact@9000827 extracts a single pattern match directly here.
        for file in folder.iterdir():
            file.rename(directory / file.name)
        folder.rmdir()
        return rows, directory, exact, {
            "BROWSER_PLATFORM_SCOPE": "windows", "BROWSER_COVERAGE": json.dumps(self.output("coverage")),
            "BROWSER_SINGLETON_EVIDENCE_DIRECTORY": str(exact),
        }

    def test_singleton_pattern_download_is_normalized_only_after_exact_named_readback(self):
        import hashlib
        rows, directory, exact, env = self.singleton_evidence()
        digest = hashlib.sha256((directory / "result.json").read_bytes()).hexdigest()
        result = self.verdict(rows, directory, channel="beta", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads((self.root / "verdict.json").read_text())
        self.assertEqual(receipt["targets"][0]["evidenceSha256"], digest)
        self.assertEqual(receipt["sourceSha"], "a" * 40)
        self.assertEqual(receipt["runId"], "123")
        self.assertEqual(receipt["runAttempt"], "2")
        self.assertEqual(receipt["candidateArtifactId"], "456")
        self.assertEqual(sorted(path.name for path in directory.iterdir()), [f"browser-release-{rows[0]['id']}-evidence"])
        self.assertTrue((exact / "result.json").is_file())

    def test_singleton_requires_exact_named_download_and_rejects_extra_or_mixed_payloads(self):
        import shutil
        rows, directory, exact, env = self.singleton_evidence()
        wrong_name = self.root / "wrong-artifact-name"
        exact.rename(wrong_name)
        # A matching payload under a wrong artifact name cannot replace the absent exact-name download.
        self.assertNotEqual(self.verdict(rows, directory, channel="beta", **env).returncode, 0)
        wrong_name.rename(exact)
        multiple = self.root / "two-matches"
        multiple.mkdir()
        shutil.copytree(exact, multiple / f"browser-release-{rows[0]['id']}-evidence")
        shutil.copytree(exact, multiple / "browser-release-unexpected-evidence")
        self.assertNotEqual(self.verdict(rows, multiple, channel="beta", **env).returncode, 0)
        for extra in ("unexpected.json", f"browser-release-{rows[0]['id']}-evidence"):
            path = directory / extra
            if extra.endswith(".json"):
                path.write_text("{}")
            else:
                shutil.copytree(exact, path)
            self.assertNotEqual(self.verdict(rows, directory, channel="beta", **env).returncode, 0)
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
        original = (exact / "result.json").read_bytes()
        (exact / "result.json").write_bytes(original + b" ")
        self.assertNotEqual(self.verdict(rows, directory, channel="beta", **env).returncode, 0)
        self.assertTrue((directory / "result.json").is_file(), "Failed normalization must not move the evidence")

    def test_singleton_rejects_links_and_out_of_bound_evidence(self):
        rows, directory, exact, env = self.singleton_evidence()
        link = directory / "linked.json"
        link.symlink_to(exact / "result.json")
        self.assertNotEqual(self.verdict(rows, directory, channel="beta", **env).returncode, 0)
        link.unlink()
        for root in (directory, exact):
            with (root / "oversize.bin").open("wb") as stream:
                stream.truncate(512 * 1024 * 1024 + 1)
        self.assertNotEqual(self.verdict(rows, directory, channel="beta", **env).returncode, 0)

    def test_singleton_identical_downloads_do_not_bypass_release_identity_or_results(self):
        import shutil
        rows, directory, exact, env = self.singleton_evidence()
        original = json.loads((directory / "result.json").read_text())
        for changed in ({"runAttempt": "3"}, {"runId": "122"}, {"sourceSha": "b" * 40},
                        {"candidateArtifactId": "455"}, {"target": "wrong"}, {"testsFailed": 1}):
            with self.subTest(changed=changed):
                sample = self.root / "sample"
                shutil.copytree(exact, sample)
                for root in (sample, exact):
                    (root / "result.json").write_text(json.dumps(original | changed))
                self.assertNotEqual(self.verdict(rows, sample, channel="beta", **env).returncode, 0)
                shutil.rmtree(sample)
        (exact / "result.json").write_text(json.dumps(original))

    def test_singleton_transport_uses_exact_name_and_same_run_without_new_permissions(self):
        steps = WORKFLOW["jobs"]["browser-verdict"]["steps"]
        broad = next(step for step in steps if step.get("name") == "Download qualification evidence from this run")
        exact = next(step for step in steps if step.get("name") == "Bind a singleton download to its exact artifact name")
        self.assertEqual(exact["uses"], broad["uses"])
        self.assertEqual(exact["if"], "${{ fromJSON(needs.browser-plan.outputs.matrix).include[1] == null }}")
        self.assertEqual(exact["with"], {
            "name": "${{ format('{0}-{1}-evidence', inputs.browser-evidence-prefix, fromJSON(needs.browser-plan.outputs.matrix).include[0].id) }}",
            "path": "${{ runner.temp }}/browser-release-singleton",
            "digest-mismatch": "error",
        })
        self.assertNotIn("continue-on-error", exact)
        self.assertEqual(broad["with"]["merge-multiple"], "false")
        self.assertEqual(broad["with"]["pattern"], "${{ inputs.browser-evidence-prefix }}-*-evidence")

    def test_historical_profile_preserves_all_baseline_targets_and_full_release_inventory(self):
        rows = self.regression_targets()
        for channel in ("", "nightly", "beta", "rc", "stable"):
            with self.subTest(channel=channel):
                (self.root / "output").unlink(missing_ok=True)
                full = channel in ("rc", "stable")
                result = self.plan(rows, BROWSER_REQUIRED_PROFILE="windows-firefox-1.62.1",
                                   BROWSER_RELEASE_CHANNEL=channel, BROWSER_EXTENDED=str(full).lower())
                self.assertEqual(result.returncode, 0, result.stderr)
                selected = self.output()["include"]
                self.assertEqual(len(selected), 35 if full else 6)
                baseline = {row["id"] for row in self.release_targets() if row["tier"] == "required"}
                self.assertTrue(baseline.issubset({row["id"] for row in selected if row["tier"] == "required"}))
                self.assertEqual(selected, [row | {"channel": row.get("channel", "")} for row in rows
                                            if full or row["tier"] == "required"])

    def test_required_profile_rejects_unknown_missing_swapped_or_undeclared_regression(self):
        for profile, rows in (("unknown", self.regression_targets()), ("", self.regression_targets()),
                              ("windows-firefox-1.62.1", self.release_targets()),
                              ("baseline", self.regression_targets())):
            result = self.plan(rows, BROWSER_REQUIRED_PROFILE=profile, BROWSER_RELEASE_CHANNEL="rc",
                               BROWSER_EXTENDED="true")
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((self.root / "output").exists())
        for changed in ({"playwright": "1.63.0"}, {"engine": "webkit"}, {"os": "ubuntu-latest"},
                        {"tier": "extended"}):
            rows = self.regression_targets()
            target = next(row for row in rows if row["os"] == "windows-2022" and row["engine"] == "firefox"
                          and row["playwright"] == "1.62.1")
            target.update(changed)
            self.assertNotEqual(self.plan(rows, BROWSER_REQUIRED_PROFILE="windows-firefox-1.62.1",
                                          BROWSER_RELEASE_CHANNEL="rc", BROWSER_EXTENDED="true").returncode, 0)
        rows = self.regression_targets()
        # Keep the count at six while removing a mandatory current target.
        baseline = next(row for row in rows if row["tier"] == "required" and row["os"] == "ubuntu-latest")
        other = next(row for row in rows if row["tier"] == "extended")
        baseline["tier"], other["tier"] = "extended", "required"
        self.assertNotEqual(self.plan(rows, BROWSER_REQUIRED_PROFILE="windows-firefox-1.62.1",
                                      BROWSER_RELEASE_CHANNEL="rc", BROWSER_EXTENDED="true").returncode, 0)

    def test_historical_profile_verdict_requires_exact_sixth_result_and_attempt(self):
        for channel in ("beta", "rc"):
            with self.subTest(channel=channel):
                import shutil
                shutil.rmtree(self.root / "evidence", ignore_errors=True)
                rows, directory = self.release_evidence(channel, self.regression_targets())
                env = {"BROWSER_REQUIRED_PROFILE": "windows-firefox-1.62.1"}
                result = self.verdict(rows, directory, channel=channel, **env)
                self.assertEqual(result.returncode, 0, result.stderr)
                receipt = json.loads((self.root / "verdict.json").read_text())
                self.assertEqual(receipt["requiredProfile"], "windows-firefox-1.62.1")
                self.assertEqual(len(receipt["targets"]), 6 if channel == "beta" else 35)
                self.assertNotEqual(self.verdict(rows, directory, channel=channel).returncode, 0)
                self.assertNotEqual(self.verdict(rows, directory, channel=channel,
                                                BROWSER_REQUIRED_PROFILE="unknown").returncode, 0)
                target = next(row for row in rows if row["os"] == "windows-2022" and row["engine"] == "firefox"
                              and row["playwright"] == "1.62.1")
                file = directory / f"browser-release-{target['id']}-evidence" / "result.json"
                data = json.loads(file.read_text())
                file.write_text(json.dumps(data | {"runAttempt": "3"}))
                self.assertNotEqual(self.verdict(rows, directory, channel=channel, **env).returncode, 0)
                file.write_text(json.dumps(data))
                swapped = copy.deepcopy(rows)
                next(row for row in swapped if row["id"] == target["id"])["engine"] = "webkit"
                self.assertNotEqual(self.verdict(swapped, directory, channel=channel, **env).returncode, 0)

    def test_historical_profile_reduced_scope_never_claims_windows_qualification(self):
        rows = self.regression_targets()
        env = {"BROWSER_REQUIRED_PROFILE": "windows-firefox-1.62.1"}
        result = self.plan(rows, BROWSER_RELEASE_CHANNEL="beta", **(self.reserve_env() | env))
        self.assertEqual(result.returncode, 0, result.stderr)
        coverage = self.output("coverage")
        self.assertEqual(len(coverage["skippedTargets"]), 3)
        rows, directory = self.release_evidence("beta", self.output()["include"])
        result = self.verdict(rows, directory, channel="beta", **(env | {
            "CI_HOSTED_RUNNERS_ENABLED": "false", "BROWSER_COVERAGE": json.dumps(coverage)}))
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads((self.root / "verdict.json").read_text())
        self.assertFalse(receipt["fullPlatformQualified"])
        self.assertEqual(len(receipt["targets"]), 3)
        self.assertEqual(len(receipt["skippedTargets"]), 3)

    def test_linux_scope_preserves_every_selected_linux_target(self):
        rows = self.release_targets()
        for extended in (False, True):
            for scope in ("all", "linux"):
                with self.subTest(scope=scope, extended=extended):
                    (self.root / "output").unlink(missing_ok=True)
                    result = self.plan(rows, BROWSER_PLATFORM_SCOPE=scope,
                                       BROWSER_EXTENDED=str(extended).lower())
                    self.assertEqual(result.returncode, 0, result.stderr)
                    selected = self.output()["include"]
                    expected = [row | {"channel": row.get("channel", "")} for row in rows
                                if (extended or row["tier"] == "required")
                                and (scope == "all" or row["os"] == "ubuntu-latest")]
                    self.assertEqual(selected, expected)
                    self.assertEqual(len(selected), (35 if extended else 5) if scope == "all"
                                     else (13 if extended else 3))
                    self.assertEqual(json.loads(result.stdout), {
                        "platformScope": scope, "selectedTargetIds": [row["id"] for row in expected],
                    })

    def test_linux_scope_requires_required_linux_and_validates_excluded_targets(self):
        windows = TARGET | {"id": "windows", "os": "windows-2022"}
        for rows, scope in (
            ([TARGET], ""), ([TARGET], "windows"), ([TARGET], "ALL"),
            ([windows], "linux"),
            ([windows, TARGET | {"tier": "extended"}], "linux"),
            ([TARGET, windows | {"playwright": "latest"}], "linux"),
        ):
            with self.subTest(rows=rows, scope=scope):
                self.assertNotEqual(self.plan(rows, BROWSER_PLATFORM_SCOPE=scope,
                                             BROWSER_EXTENDED="true").returncode, 0)
                self.assertFalse((self.root / "output").exists())

    def test_linux_scope_cannot_claim_any_release_qualification(self):
        for channel in ("nightly", "beta", "rc", "stable"):
            with self.subTest(channel=channel):
                result = self.plan(self.release_targets(), BROWSER_PLATFORM_SCOPE="linux",
                                   BROWSER_RELEASE_CHANNEL=channel,
                                   BROWSER_EXTENDED=str(channel in ("rc", "stable")).lower())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Release inventory selection requires all platforms", result.stderr)
                self.assertFalse((self.root / "output").exists())

    def test_linux_scope_excludes_fixed_hosted_ubuntu_without_relabelling(self):
        fixed = [TARGET | {"id": os_name.replace(".", "-"), "os": os_name}
                 for os_name in ("ubuntu-24.04", "ubuntu-26.04")]
        for extended in ("false", "true"):
            for scope in ("all", "linux"):
                with self.subTest(scope=scope, extended=extended):
                    (self.root / "output").unlink(missing_ok=True)
                    result = self.plan([TARGET, *fixed], BROWSER_PLATFORM_SCOPE=scope,
                                       BROWSER_EXTENDED=extended)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    selected = self.output()["include"]
                    expected = [TARGET, *fixed] if scope == "all" else [TARGET]
                    self.assertEqual(selected, [row | {"channel": ""} for row in expected])
        (self.root / "output").unlink(missing_ok=True)
        self.assertNotEqual(self.plan(fixed, BROWSER_PLATFORM_SCOPE="linux",
                                     BROWSER_EXTENDED="true").returncode, 0)
        self.assertFalse((self.root / "output").exists())

    def release_evidence(self, channel="rc", rows=None):
        rows = self.release_targets() if rows is None else rows
        if channel in ("nightly", "beta"):
            rows = [row for row in rows if row["tier"] == "required"]
        directory = self.root / "evidence"
        directory.mkdir(exist_ok=True)
        binding = {"schema": 1, "sourceSha": "a" * 40, "runId": "123",
                   "runAttempt": "2", "releaseChannel": channel, "candidateArtifactId": "456"}
        for row in rows:
            folder = directory / f"browser-release-{row['id']}-evidence"
            folder.mkdir()
            platform = "linux" if row["os"].startswith("ubuntu-") else "win32" if row["os"].startswith("windows-") else "darwin"
            runtime = binding | {"target": row["id"], "engine": row["engine"],
                                 "channel": row.get("channel", ""), "playwrightVersion": row["playwright"],
                                 "platform": platform, "browserVersion": "156.0.1.2" if row.get("channel") else row["browser_version"]}
            if row["os"] == "ubuntu-26.04":
                runtime.update(runnerArchitecture="x64", runnerOsId="ubuntu", runnerOsVersion="26.04")
            row.setdefault("channel", "")
            for name, data in (("target", row), ("runtime", runtime),
                               ("result", runtime | {"testsPassed": 2, "testsFailed": 0, "scenarios": ["sign in", "refresh state"]})):
                (folder / f"{name}.json").write_text(json.dumps(data))
        return rows, directory

    def test_release_inventory_preserves_full_topology_not_only_target_counts(self):
        original = self.release_targets()
        changes = [
            (0, {"os": "ubuntu-24.04"}),
            (0, {"playwright": "1.65.0"}),
            (0, {"browser_version": "155.0.0.1"}),
            (next(index for index, row in enumerate(original) if row.get("channel") == "chrome"),
             {"playwright": "1.63.0"}),
        ]
        for index, changed in changes:
            rows = copy.deepcopy(original)
            rows[index].update(changed)
            with self.subTest(changed=changed):
                self.assertNotEqual(self.plan(rows, BROWSER_RELEASE_CHANNEL="rc",
                                             BROWSER_EXTENDED="true").returncode, 0)
        rows = copy.deepcopy(original)
        required = next(row for row in rows if row["tier"] == "required")
        extended = next(row for row in rows if row["tier"] == "extended")
        required["tier"], extended["tier"] = "extended", "required"
        self.assertNotEqual(self.plan(rows, BROWSER_RELEASE_CHANNEL="rc",
                                     BROWSER_EXTENDED="true").returncode, 0)
        rows = copy.deepcopy(original)
        for row in rows:
            if row["engine"] == "firefox":
                row["engine"], row["channel"], row["browser_version"] = "chromium", "chrome-beta", "installed"
        self.assertNotEqual(self.plan(rows, BROWSER_RELEASE_CHANNEL="rc",
                                     BROWSER_EXTENDED="true").returncode, 0)

    def test_release_inventory_accepts_reviewed_intel_macos_targets_without_rewriting_runners(self):
        for all_macos in (False, True):
            rows = self.release_targets()
            for row in rows:
                if row["os"] == "macos-15" and (all_macos or (
                    row["engine"] == "webkit" and row["playwright"] != "1.64.0"
                )):
                    row["os"] = "macos-15-intel"
                    row["id"] = row["id"].replace("macos-15-", "macos-15-intel-")
            for channel in ("nightly", "beta", "rc", "stable"):
                with self.subTest(all_macos=all_macos, channel=channel):
                    full = channel in ("rc", "stable")
                    output = self.root / "output"
                    output.unlink(missing_ok=True)
                    result = self.plan(rows, BROWSER_RELEASE_CHANNEL=channel,
                                       BROWSER_EXTENDED=str(full).lower())
                    self.assertEqual(result.returncode, 0, result.stderr)
                    selected = self.output()["include"]
                    expected = [row | {"channel": row.get("channel", "")}
                                for row in rows if full or row["tier"] == "required"]
                    self.assertEqual(selected, expected)
                    self.assertEqual(len(selected), 35 if full else 5)

    def test_release_inventory_rejects_intel_alias_duplicates_and_missing_os_coverage(self):
        rows = self.release_targets()
        mac = next(row for row in rows if row["os"] == "macos-15" and row["engine"] == "webkit")
        windows_index = next(index for index, row in enumerate(rows)
                             if row["os"] == "windows-2022" and row["engine"] == mac["engine"]
                             and row["playwright"] == mac["playwright"])
        rows[windows_index] = mac | {"id": "intel-alias", "os": "macos-15-intel",
                                     "tier": rows[windows_index]["tier"]}
        result = self.plan(rows, BROWSER_RELEASE_CHANNEL="rc", BROWSER_EXTENDED="true")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must not repeat", result.stderr)
        self.assertFalse((self.root / "output").exists())

        rows = self.release_targets()
        mac = next(row for row in rows if row["os"] == "macos-15"
                   and row["engine"] == "chromium" and row.get("channel") == "chrome")
        windows_index = next(index for index, row in enumerate(rows)
                             if row["os"] == "windows-2022" and row["engine"] == "chromium"
                             and not row.get("channel") and row["playwright"] != mac["playwright"])
        rows[windows_index] = mac | {
            "id": "intel-distinct", "os": "macos-15-intel",
            "playwright": rows[windows_index]["playwright"], "tier": rows[windows_index]["tier"],
        }
        result = self.plan(rows, BROWSER_RELEASE_CHANNEL="rc", BROWSER_EXTENDED="true")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("complete three-OS", result.stderr)
        self.assertFalse((self.root / "output").exists())

    def linux26_targets(self):
        rows = self.release_targets()
        for row in rows:
            if row["os"] == "ubuntu-latest" and row["engine"] == "webkit":
                row["os"] = "ubuntu-26.04"
                row["id"] = row["id"].replace("ubuntu-latest", "ubuntu-26-04")
        return rows

    def test_explicit_linux26_preserves_runner_and_release_breadth(self):
        rows = self.linux26_targets()
        for channel in ("nightly", "beta", "rc", "stable"):
            full = channel in ("rc", "stable")
            with self.subTest(channel=channel):
                (self.root / "output").unlink(missing_ok=True)
                result = self.plan(rows, BROWSER_RELEASE_CHANNEL=channel,
                                   BROWSER_EXTENDED=str(full).lower())
                self.assertEqual(result.returncode, 0, result.stderr)
                selected = self.output()["include"]
                self.assertEqual(selected, [row | {"channel": row.get("channel", "")}
                                            for row in rows if full or row["tier"] == "required"])
                self.assertEqual(len(selected), 35 if full else 5)
                self.assertEqual(sum(row["os"] == "ubuntu-26.04" for row in selected), 3 if full else 1)

    def test_linux26_alias_cannot_duplicate_linux_or_replace_other_os(self):
        for duplicate in (True, False):
            rows = self.release_targets()
            linux = next(row for row in rows if row["os"] == "ubuntu-latest"
                         and (row["engine"] == "webkit" if duplicate else row.get("channel") == "chrome"))
            index = next(index for index, row in enumerate(rows)
                         if row["os"] == "windows-2022" and row["engine"] == linux["engine"]
                         and not row.get("channel") and (row["playwright"] == linux["playwright"] if duplicate
                                                          else row["playwright"] != linux["playwright"]))
            rows[index] = linux | {"id": "linux26-alias", "os": "ubuntu-26.04",
                                   "playwright": rows[index]["playwright"], "tier": rows[index]["tier"]}
            result = self.plan(rows, BROWSER_RELEASE_CHANNEL="rc", BROWSER_EXTENDED="true")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must not repeat" if duplicate else "complete three-OS", result.stderr)
            self.assertFalse((self.root / "output").exists())

    def test_linux26_verdict_requires_distribution_and_architecture_identity(self):
        rows, directory = self.release_evidence(rows=self.linux26_targets())
        result = self.verdict(rows, directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        row = next(row for row in rows if row["os"] == "ubuntu-26.04")
        folder = directory / f"browser-release-{row['id']}-evidence"
        for name in ("runtime", "result"):
            path = folder / f"{name}.json"
            original = json.loads(path.read_text())
            for key, value in (("runnerOsVersion", "24.04"), ("runnerOsId", "debian"),
                               ("runnerArchitecture", "arm64"), ("runnerOsVersion", None)):
                path.write_text(json.dumps(original | {key: value}))
                self.assertNotEqual(self.verdict(rows, directory).returncode, 0)
            path.write_text(json.dumps(original))


    def verdict(self, rows, directory, channel="rc", **env):
        return self.execute("browser-verdict", "Verify the exact release target set and evidence identity",
                            BROWSER_MATRIX=json.dumps({"include": rows}),
                            BROWSER_RELEASE_CHANNEL=channel, BROWSER_ARTIFACT_ID="456",
                            BROWSER_EVIDENCE_PREFIX="browser-release", BROWSER_EVIDENCE_DIRECTORY=str(directory),
                            BROWSER_VERDICT_FILE=str(self.root / "verdict.json"), GITHUB_SHA="a" * 40,
                            GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2", **env)

    def test_release_verdict_binds_every_real_result_to_the_exact_plan(self):
        rows, directory = self.release_evidence()
        result = self.verdict(rows, directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads((self.root / "verdict.json").read_text())
        self.assertEqual(len(receipt["targets"]), 35)
        self.assertEqual(receipt["candidateArtifactId"], "456")
        self.assertTrue(all(len(target["evidenceSha256"]) == 64 for target in receipt["targets"]))
        self.assertNotEqual(self.verdict(rows[:-1], directory).returncode, 0)
        self.assertNotEqual(self.verdict(rows[:-1] + [rows[0]], directory).returncode, 0)
        self.assertNotEqual(self.verdict(rows, directory, channel="beta").returncode, 0)
        self.assertNotEqual(self.verdict(rows, directory, channel="invalid").returncode, 0)

    def test_beta_verdict_accepts_only_the_five_required_targets(self):
        rows, directory = self.release_evidence("beta")
        result = self.verdict(rows, directory, channel="beta")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.verdict(rows, directory, channel="rc").returncode, 0)
        rows[0]["tier"] = "extended"
        self.assertNotEqual(self.verdict(rows, directory, channel="beta").returncode, 0)

    def test_reduced_release_verdict_is_explicit_and_still_requires_every_selected_result(self):
        result = self.plan(self.release_targets(), BROWSER_RELEASE_CHANNEL="rc",
                           BROWSER_EXTENDED="true", **self.reserve_env())
        self.assertEqual(result.returncode, 0, result.stderr)
        coverage = self.output("coverage")
        rows, directory = self.release_evidence(rows=self.output()["include"])
        env = {"CI_HOSTED_RUNNERS_ENABLED": "false", "BROWSER_COVERAGE": json.dumps(coverage)}
        result = self.verdict(rows, directory, **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads((self.root / "verdict.json").read_text())
        self.assertFalse(receipt["fullPlatformQualified"])
        self.assertEqual(receipt["platformCoverage"], "reduced-linux")
        self.assertEqual(len(receipt["targets"]), 13)
        self.assertEqual(len(receipt["skippedTargets"]), 22)
        self.assertNotEqual(self.verdict(rows, directory).returncode, 0)
        self.assertNotEqual(self.verdict(rows[:-1], directory, **env).returncode, 0)
        self.assertNotEqual(self.verdict(rows, directory, **(env | {"BROWSER_COVERAGE": "{}"})).returncode, 0)

    def test_release_verdict_rejects_missing_or_unexpected_artifacts(self):
        rows, directory = self.release_evidence("beta")
        folder = next(directory.iterdir())
        missing = directory / "unrelated-extra"
        folder.rename(missing)
        self.assertNotEqual(self.verdict(rows, directory, channel="beta").returncode, 0)
        missing.rename(folder)
        (directory / "duplicate-evidence").mkdir()
        self.assertNotEqual(self.verdict(rows, directory, channel="beta").returncode, 0)
        (directory / "duplicate-evidence").rmdir()
        (folder / "runtime.json").unlink()
        self.assertNotEqual(self.verdict(rows, directory, channel="beta").returncode, 0)

    def test_release_verdict_rejects_stale_mismatched_and_failed_receipts(self):
        rows, directory = self.release_evidence("beta")
        folder = next(directory.iterdir())
        for name in ("runtime", "result"):
            file = folder / f"{name}.json"
            original = json.loads(file.read_text())
            for changed in ({"runAttempt": "3"}, {"runId": "122"}, {"sourceSha": "b" * 40},
                            {"releaseChannel": "rc"}, {"candidateArtifactId": "455"},
                            {"target": "other"}, {"engine": "other"}, {"platform": "other"},
                            {"playwrightVersion": "1.0.0"}, {"browserVersion": "155.0.0.1"}):
                with self.subTest(name=name, changed=changed):
                    file.write_text(json.dumps(original | changed))
                    self.assertNotEqual(self.verdict(rows, directory, channel="beta").returncode, 0)
            file.write_text(json.dumps(original))
        file = folder / "result.json"
        original = json.loads(file.read_text())
        for changed in ({"testsPassed": 0}, {"testsFailed": 1}, {"scenarios": ["same", "same"]}):
            file.write_text(json.dumps(original | changed))
            self.assertNotEqual(self.verdict(rows, directory, channel="beta").returncode, 0)

    def test_verdict_accepts_evidence_from_an_earlier_attempt_of_the_same_run(self):
        # `rerun --failed` re-executes only the failed legs: carried-over legs keep
        # the artifacts they uploaded in the attempt that ran them. The verdict
        # binds the run, not one attempt, and records each target's producing
        # attempt for provenance.
        rows, directory = self.release_evidence("beta")
        for folder in directory.iterdir():
            for name in ("runtime", "result"):
                path = folder / f"{name}.json"
                path.write_text(json.dumps(json.loads(path.read_text()) | {"runAttempt": "1"}))
        result = self.verdict(rows, directory, channel="beta")
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads((self.root / "verdict.json").read_text())
        self.assertEqual(receipt["runAttempt"], "2")
        self.assertTrue(all(target["evidenceRunAttempt"] == "1" for target in receipt["targets"]))
        # Mixed attempts across targets are equally admissible.
        folder = next(directory.iterdir())
        for name in ("runtime", "result"):
            path = folder / f"{name}.json"
            path.write_text(json.dumps(json.loads(path.read_text()) | {"runAttempt": "2"}))
        self.assertEqual(self.verdict(rows, directory, channel="beta").returncode, 0)
        # One document from a different attempt than its sibling is not.
        path = folder / "result.json"
        path.write_text(json.dumps(json.loads(path.read_text()) | {"runAttempt": "1"}))
        self.assertNotEqual(self.verdict(rows, directory, channel="beta").returncode, 0)
        path.write_text(json.dumps(json.loads(path.read_text()) | {"runAttempt": "2"}))
        # An attempt beyond the current one, or a non-attempt value, is refused.
        for bad in ("0", "3", "x", ""):
            path.write_text(json.dumps(json.loads(path.read_text()) | {"runAttempt": bad}))
            self.assertNotEqual(self.verdict(rows, directory, channel="beta").returncode, 0)

    def test_verdict_is_required_for_release_and_does_not_accept_skipped_jobs(self):
        job = WORKFLOW["jobs"]["browser-verdict"]
        self.assertEqual(job["needs"], ["browser-plan", "browser"])
        self.assertEqual(job["if"], "${{ !cancelled() && inputs.browser-release-channel != '' }}")
        require = next(step for step in job["steps"] if step.get("name") == "Require all browser jobs to succeed")
        for result in ("success", "skipped", "failure", "cancelled", ""):
            status = subprocess.run(["bash", "-c", require["run"]], env=os.environ | {
                "PLAN_RESULT": "success", "BROWSER_RESULT": result}, check=False)
            self.assertEqual(status.returncode == 0, result == "success")
        download = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/download-artifact@"))
        self.assertNotIn("run-id", download["with"])
        self.assertEqual(download["with"]["merge-multiple"], "false")

    def test_branded_channel_records_installed_version_without_claiming_a_pin(self):
        target = TARGET | {"channel": "msedge", "browser_version": "installed"}
        result = self.plan([target])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_candidate_artifact_is_one_exact_id_and_a_relative_destination(self):
        result = self.plan([TARGET], BROWSER_ARTIFACT_ID="12345", BROWSER_ARTIFACT_PATH="shared-core/dist")
        self.assertEqual(result.returncode, 0, result.stderr)
        for artifact_id, destination in (
            ("latest", "shared-core/dist"), ("123,456", "shared-core/dist"),
            ("0", "shared-core/dist"), ("123", "../outside"),
            ("123", "/absolute"), ("123", ""), ("", "shared-core/dist"),
        ):
            with self.subTest(artifact_id=artifact_id, destination=destination):
                self.assertNotEqual(self.plan([TARGET], BROWSER_ARTIFACT_ID=artifact_id,
                                             BROWSER_ARTIFACT_PATH=destination).returncode, 0)
        step = next(step for step in WORKFLOW["jobs"]["browser"]["steps"]
                    if step.get("name") == "Download the exact candidate artifact from this workflow run")
        self.assertEqual(step["with"]["artifact-ids"], "${{ inputs.browser-artifact-id }}")
        self.assertNotIn("run-id", step["with"])
        self.assertNotIn("name", step["with"])

    def test_artifact_destination_rejects_existing_symlinks_and_files_on_actual_runner(self):
        def verify(destination):
            return self.execute("browser", "Validate candidate artifact destination",
                                GITHUB_WORKSPACE=str(self.root), BROWSER_ARTIFACT_PATH=destination)

        self.assertEqual(verify("build/dist").returncode, 0)
        (self.root / "build").mkdir()
        self.assertEqual(verify("build/dist").returncode, 0)
        (self.root / "outside").symlink_to(ROOT, target_is_directory=True)
        self.assertNotEqual(verify("outside/dist").returncode, 0)
        (self.root / "build/link").symlink_to(self.root / "missing", target_is_directory=True)
        self.assertNotEqual(verify("build/link/dist").returncode, 0)
        (self.root / "plain").write_text("not a directory")
        self.assertNotEqual(verify("plain/dist").returncode, 0)

    def test_prepared_reserve_does_not_install_system_packages(self):
        steps = WORKFLOW["jobs"]["browser"]["steps"]
        installers = [step for step in steps if "cli.js\" install" in step.get("run", "")]
        self.assertEqual(len(installers), 5)
        hosted = next(step for step in installers if step.get("name") == "Install selected browser and hosted system dependencies")
        reserve = next(step for step in installers if "self-hosted" in step["if"])
        linux_webkit = [step for step in installers if "Linux WebKit" in step.get("name", "")]
        self.assertEqual(hosted["if"], "${{ runner.environment == 'github-hosted' && !(runner.os == 'Linux' && matrix.engine == 'webkit' && matrix.channel == '') }}")
        self.assertEqual(len(linux_webkit), 2)
        self.assertTrue(all(step["if"] == "${{ runner.environment == 'github-hosted' && runner.os == 'Linux' && matrix.engine == 'webkit' && matrix.channel == '' }}" for step in linux_webkit))
        self.assertEqual(reserve["if"], "${{ runner.environment == 'self-hosted' && matrix.channel == '' }}")
        self.assertNotIn("sudo", reserve["run"])
        self.assertNotIn("--with-deps", reserve["run"])

    def test_windows_webkit_installs_only_locked_media_dependencies_and_propagates_failure(self):
        steps = WORKFLOW["jobs"]["browser"]["steps"]
        step = next(step for step in steps if step.get("name") == "Install Windows WebKit media dependencies")
        self.assertEqual(step["if"], "${{ runner.environment == 'github-hosted' && runner.os == 'Windows' && matrix.engine == 'webkit' }}")
        names = [step.get("name") for step in steps]
        self.assertLess(names.index("Install exact locked browser toolchain"), names.index(step["name"]))
        self.assertLess(names.index(step["name"]), names.index("Install selected browser and hosted system dependencies"))
        self.assertNotIn("continue-on-error", step)
        module = self.root / "locked toolchain/node_modules/playwright"
        module.mkdir(parents=True)
        (module / "cli.js").write_text(
            "require('node:fs').writeFileSync(process.env.ARGUMENTS_FILE, JSON.stringify(process.argv.slice(2)));"
            "process.exit(Number(process.env.INSTALL_EXIT));"
        )
        arguments = self.root / "arguments.json"
        for code in (0, 23):
            result = subprocess.run(
                ["bash", "-e", "-o", "pipefail", "-c", step["run"]], cwd=self.root,
                env=self.env | {"CI_PLAYWRIGHT_MODULE": str(module), "ARGUMENTS_FILE": str(arguments),
                                "INSTALL_EXIT": str(code)}, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(json.loads(arguments.read_text()), ["install-deps", "chromium"])

    def test_distinct_calls_can_namespace_artifacts_without_changing_inventory(self):
        self.assertEqual(self.plan([TARGET], BROWSER_EVIDENCE_PREFIX="browser-release").returncode, 0)
        for prefix in ("", "../escape", "two words", "x" * 65):
            self.assertNotEqual(self.plan([TARGET], BROWSER_EVIDENCE_PREFIX=prefix).returncode, 0)
        upload = next(step for step in WORKFLOW["jobs"]["browser"]["steps"]
                      if step.get("uses", "").startswith("actions/upload-artifact@"))
        self.assertEqual(upload["with"]["name"],
                         "${{ inputs.browser-evidence-prefix }}-${{ matrix.id }}-evidence")

    def test_upload_recovery_is_opt_in_same_run_and_non_overwriting(self):
        inputs = WORKFLOW["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["browser-evidence-upload-retry"]["type"], "boolean")
        self.assertEqual(inputs["browser-evidence-upload-retry"]["default"], "false")
        steps = WORKFLOW["jobs"]["browser"]["steps"]
        uploads = [step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")]
        self.assertEqual(len(uploads), 2)
        primary, retry = uploads
        self.assertEqual(primary["id"], "evidence_upload")
        self.assertEqual(primary["continue-on-error"], "${{ inputs.browser-evidence-upload-retry }}")
        self.assertEqual(primary["timeout-minutes"], "${{ inputs.browser-evidence-upload-retry && 3 || 35 }}")
        self.assertIn("steps.evidence_upload.outcome == 'failure'", retry["if"])
        self.assertEqual(retry["continue-on-error"], "true")
        self.assertEqual(retry["timeout-minutes"], "3")
        self.assertEqual(primary["with"], retry["with"])
        self.assertEqual(primary["with"]["overwrite"], "true")
        self.assertEqual(primary["with"]["name"],
                         "${{ inputs.browser-evidence-prefix }}-${{ matrix.id }}-evidence")
        self.assertEqual(primary["with"]["path"], "${{ inputs.working-directory }}/.compatibility/${{ matrix.id }}/")
        self.assertEqual(primary["with"]["include-hidden-files"], "true")
        self.assertEqual(primary["with"]["if-no-files-found"], "error")

        recovery = next(step for step in steps if step.get("id") == "evidence_readback")
        self.assertEqual(recovery["uses"].split()[0], "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333")
        self.assertEqual(recovery["with"]["name"], primary["with"]["name"])
        self.assertEqual(recovery["with"]["path"], "${{ runner.temp }}/browser-evidence-readback-${{ matrix.id }}")
        self.assertNotIn("run-id", recovery["with"])
        self.assertNotIn("github-token", recovery["with"])
        self.assertEqual(recovery["timeout-minutes"], "3")
        self.assertEqual(recovery["continue-on-error"], "true")
        self.assertEqual(recovery["if"], "${{ always() && inputs.browser-evidence-upload-retry && steps.evidence_snapshot.outcome == 'success' && steps.lock.outcome == 'success' }}")

    def test_upload_recovery_waits_for_artifact_indexing_before_named_readback(self):
        """An immediate read-back can outrun artifact indexing after upload.

        The wait must not list artifacts over REST: that needs "actions: read",
        which reusable-workflow callers are not required to grant.
        """
        steps = WORKFLOW["jobs"]["browser"]["steps"]
        ids = [step.get("id") for step in steps]
        self.assertNotIn("evidence_visibility", ids)
        self.assertLess(ids.index("evidence_readback"), ids.index("evidence_readback_wait"))
        self.assertLess(ids.index("evidence_readback_wait"), ids.index("evidence_readback_retry"))
        wait = next(step for step in steps if step.get("id") == "evidence_readback_wait")
        self.assertEqual(wait["timeout-minutes"], "1")
        self.assertIn("steps.evidence_readback.outcome == 'failure'", wait["if"])
        self.assertIn("sleep 30", wait["run"])
        retry = next(step for step in steps if step.get("id") == "evidence_readback_retry")
        self.assertEqual(retry["uses"].split()[0], "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333")
        self.assertEqual(retry["with"]["name"],
                         "${{ inputs.browser-evidence-prefix }}-${{ matrix.id }}-evidence")
        self.assertEqual(retry["with"]["path"], "${{ runner.temp }}/browser-evidence-readback-${{ matrix.id }}")
        recovery = next(step for step in steps if step.get("id") == "evidence_readback")
        self.assertEqual(recovery["with"], retry["with"])
        for step in (recovery, retry):
            self.assertEqual(step["continue-on-error"], "true")
            self.assertNotIn("github-token", step["with"])
            self.assertNotIn("run-id", step["with"])
        self.assertEqual(WORKFLOW["permissions"], {"contents": "read"})
        for job in WORKFLOW["jobs"].values():
            self.assertNotIn("actions", job.get("permissions", {}))
        self.assertFalse([step for step in steps if "gh api" in step.get("run", "")])

    def test_upload_recovery_snapshots_and_reads_back_the_exact_hidden_tree(self):
        evidence = self.prepare_recovery()
        result = self.run_recovery("snapshot")
        self.assertEqual(result.returncode, 0, result.stderr)
        readback = Path(self.env["BROWSER_EVIDENCE_READBACK"])
        (readback / "runtime.json").write_text((evidence / "runtime.json").read_text())
        (readback / ".hidden").write_bytes((evidence / ".hidden").read_bytes())
        (readback / "trace").mkdir()
        (readback / "trace/one.bin").write_bytes((evidence / "trace/one.bin").read_bytes())
        result = self.run_final_evidence_check("success")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Verified exact browser evidence artifact", result.stdout)

    def test_upload_recovery_fails_closed_for_source_or_artifact_drift(self):
        cases = ("missing", "extra", "different", "source-changed")
        for case in cases:
            with self.subTest(case=case):
                temporary = tempfile.TemporaryDirectory()
                self.addCleanup(temporary.cleanup)
                old_root = self.root
                old_env = self.env
                self.root = Path(temporary.name)
                self.env = {**old_env, "RUNNER_TEMP": self.root.as_posix()}
                evidence = self.prepare_recovery()
                self.assertEqual(self.run_recovery("snapshot").returncode, 0)
                readback = Path(self.env["BROWSER_EVIDENCE_READBACK"])
                for source in evidence.rglob("*"):
                    relative = source.relative_to(evidence)
                    target = readback / relative
                    if source.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        if case != "missing" or relative.as_posix() != ".hidden":
                            target.write_bytes(source.read_bytes())
                if case == "extra":
                    (readback / "unexpected").write_bytes(b"extra")
                elif case == "different":
                    (readback / ".hidden").write_bytes(b"modified")
                elif case == "source-changed":
                    (evidence / "runtime.json").write_text("changed")
                result = self.run_final_evidence_check("success")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("does not exactly match", result.stderr) if case != "source-changed" else self.assertIn("original evidence changed", result.stderr)
                self.root = old_root
                self.env = old_env

    def test_upload_recovery_rejects_symlinks_and_empty_evidence(self):
        evidence = self.prepare_recovery()
        (evidence / "runtime.json").unlink()
        (evidence / "trace/one.bin").unlink()
        (evidence / ".hidden").unlink()
        (evidence / "linked").symlink_to(evidence / "trace", target_is_directory=True)
        result = self.run_recovery("snapshot")
        self.assertNotEqual(result.returncode, 0)
        (evidence / "linked").unlink()
        result = self.run_recovery("snapshot")
        self.assertNotEqual(result.returncode, 0)

    def test_upload_recovery_rejects_symlinked_checkout_ancestors(self):
        evidence = self.prepare_recovery()
        compatibility = evidence.parent
        outside = self.root / "outside"
        compatibility.rename(outside)
        compatibility.symlink_to(outside, target_is_directory=True)
        result = self.run_recovery("snapshot")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlinked evidence paths", result.stderr)

    def test_upload_recovery_helper_never_overwrites_an_existing_temp_file(self):
        helper_path = self.root / "browser-evidence-recovery-chromium-current-linux.cjs"
        helper_path.write_text("preserve this file\n")
        self.env.update({
            "RUNNER_TEMP": str(self.root),
            "BROWSER_EVIDENCE_HELPER": str(helper_path),
            "BROWSER_EVIDENCE_TARGET_ID": "chromium-current-linux",
            "GITHUB_WORKSPACE": str(self.root),
        })
        step = next(
            step for step in WORKFLOW["jobs"]["browser"]["steps"]
            if step.get("name") == "Prepare bounded browser evidence recovery helper"
        )
        result = subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
            cwd=self.root, env=self.env, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(helper_path.read_text(), "preserve this file\n")

    def test_upload_recovery_manifest_must_be_regular_and_bounded(self):
        self.prepare_recovery()
        self.assertEqual(self.run_recovery("snapshot").returncode, 0)
        snapshot = Path(self.env["BROWSER_EVIDENCE_SNAPSHOT"])
        valid = snapshot.read_bytes()
        snapshot.unlink()
        target = self.root / "manifest-target.json"
        target.write_bytes(valid)
        snapshot.symlink_to(target)
        result = self.run_final_evidence_check("success")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest file is unsafe", result.stderr)

        snapshot.unlink()
        with snapshot.open("wb") as stream:
            stream.truncate(4 * 1024 * 1024 + 1)
        result = self.run_final_evidence_check("success")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest file is unsafe", result.stderr)

    def test_upload_recovery_enforces_file_byte_and_depth_limits(self):
        evidence = self.prepare_recovery()
        for index in range(4096):
            (evidence / f"extra-{index:04}.txt").touch()
        result = self.run_recovery("snapshot")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("file or byte limits", result.stderr)

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        old_root, old_env = self.root, self.env
        self.root = Path(temporary.name)
        self.env = {**old_env, "RUNNER_TEMP": self.root.as_posix()}
        evidence = self.prepare_recovery()
        oversized = evidence / "oversized.bin"
        with oversized.open("wb") as stream:
            stream.truncate(512 * 1024 * 1024 + 1)
        result = self.run_recovery("snapshot")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("file or byte limits", result.stderr)

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {**old_env, "RUNNER_TEMP": self.root.as_posix()}
        evidence = self.prepare_recovery()
        deep = evidence
        for index in range(33):
            deep = deep / f"d{index}"
        deep.mkdir(parents=True)
        (deep / "file").write_text("depth")
        result = self.run_recovery("snapshot")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("depth exceeds", result.stderr)
        self.root, self.env = old_root, old_env

    def test_upload_recovery_readback_failure_remains_a_required_failure(self):
        self.prepare_recovery()
        self.assertEqual(self.run_recovery("snapshot").returncode, 0)
        result = self.run_final_evidence_check("failure")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not be read back", result.stderr)

    def test_upload_recovery_preserves_evidence_when_the_snapshot_fails(self):
        """A permanent snapshot failure must not cancel a safe evidence upload."""
        steps = WORKFLOW["jobs"]["browser"]["steps"]
        by_id = {step.get("id"): step for step in steps}
        self.assertEqual(
            by_id["evidence_upload"]["if"],
            "${{ always() && steps.lock.outcome == 'success' && (inputs.browser-evidence-upload-retry != true || steps.evidence_snapshot.outcome == 'success' || steps.evidence_tree_check.outcome == 'success') }}",
        )
        self.assertEqual(by_id["evidence_upload_retry"]["if"],
                         "${{ always() && inputs.browser-evidence-upload-retry && steps.lock.outcome == 'success' && steps.evidence_upload.outcome == 'failure' }}")
        for name in ("evidence_readback", "evidence_readback_wait", "evidence_readback_retry"):
            self.assertIn("steps.evidence_snapshot.outcome == 'success'", by_id[name]["if"])

        order = [step.get("id") for step in steps if step.get("id")]
        self.assertLess(order.index("evidence_snapshot"), order.index("evidence_tree_check"))
        self.assertLess(order.index("evidence_tree_check"), order.index("evidence_upload"))
        self.assertLess(order.index("evidence_upload_retry"), order.index("evidence_snapshot_failure"))
        recheck = by_id["evidence_tree_check"]
        self.assertEqual(recheck["continue-on-error"], "true")
        self.assertEqual(recheck["timeout-minutes"], "1")
        self.assertEqual(recheck["run"], 'node "$BROWSER_EVIDENCE_HELPER" check')
        failure = by_id["evidence_snapshot_failure"]
        self.assertEqual(failure["timeout-minutes"], "1")
        self.assertEqual(
            failure["if"],
            "${{ always() && inputs.browser-evidence-upload-retry && steps.lock.outcome == 'success' && steps.evidence_snapshot.outcome != 'success' }}",
        )

        def run(tree, upload, retry):
            return subprocess.run(
                ["bash", "-e", "-o", "pipefail", "-c", failure["run"]],
                env=self.env | {"EVIDENCE_SNAPSHOT_OUTCOME": "failure",
                                "EVIDENCE_TREE_CHECK_OUTCOME": tree,
                                "EVIDENCE_UPLOAD_OUTCOME": upload,
                                "EVIDENCE_UPLOAD_RETRY_OUTCOME": retry},
                capture_output=True, text=True, check=False,
            )

        preserved = run("success", "success", "skipped")
        self.assertEqual(preserved.returncode, 1)
        self.assertIn("recovery snapshot did not succeed (failure)", preserved.stderr)
        self.assertIn("preserved without exact verification", preserved.stderr)
        lost = run("success", "failure", "failure")
        self.assertEqual(lost.returncode, 1)
        self.assertIn("no artifact was preserved", lost.stderr)
        rejected = run("failure", "skipped", "skipped")
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("did not pass the link and bounds check", rejected.stderr)

    def test_upload_recovery_tree_recheck_keeps_link_rejection_before_upload(self):
        """The upload action follows directory symlinks, so the recheck must run."""
        evidence = self.prepare_recovery()
        result = self.run_recovery("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Evidence tree is uploadable", result.stdout)
        (evidence / "escape").symlink_to(self.root / "outside.json")
        result = self.run_recovery("check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symbolic links are not permitted", result.stderr)

    def test_upload_recovery_reports_the_actual_failure_cause(self):
        self.prepare_recovery()
        self.assertEqual(self.run_recovery("snapshot").returncode, 0)
        upload_failed = self.run_final_evidence_check(
            "failure", upload_outcome="failure", upload_retry_outcome="failure"
        )
        self.assertNotEqual(upload_failed.returncode, 0)
        self.assertIn("Both browser evidence upload attempts reported failure", upload_failed.stderr)
        readback_failed = self.run_final_evidence_check("failure")
        self.assertNotEqual(readback_failed.returncode, 0)
        self.assertIn("could not be read back by its exact name", readback_failed.stderr)

        evidence = self.root / ".compatibility/chromium-current-linux"
        readback = Path(self.env["BROWSER_EVIDENCE_READBACK"])
        for source in evidence.rglob("*"):
            target = readback / source.relative_to(evidence)
            if source.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes())
        committed = self.run_final_evidence_check(
            "success", upload_outcome="failure", upload_retry_outcome="failure"
        )
        self.assertEqual(committed.returncode, 0, committed.stderr)
        self.assertIn("Verified exact browser evidence artifact", committed.stdout)

    def test_upload_recovery_summary_lists_outcomes_and_the_cause(self):
        step = next(step for step in WORKFLOW["jobs"]["browser"]["steps"]
                    if step.get("id") == "evidence_recovery_summary")
        self.assertEqual(
            step["if"],
            "${{ always() && inputs.browser-evidence-upload-retry && steps.lock.outcome == 'success' }}",
        )
        self.assertEqual(step["timeout-minutes"], "1")
        cases = (
            ({"EVIDENCE_SNAPSHOT_OUTCOME": "failure", "EVIDENCE_TREE_CHECK_OUTCOME": "failure",
              "EVIDENCE_UPLOAD_OUTCOME": "skipped", "EVIDENCE_UPLOAD_RETRY_OUTCOME": "skipped",
              "EVIDENCE_READBACK_OUTCOME": "skipped", "EVIDENCE_READBACK_RETRY_OUTCOME": "skipped",
              "EVIDENCE_VERIFIED": ""},
             "the recovery snapshot was unavailable (failure) and the evidence tree did not pass the link and bounds check, so nothing was uploaded"),
            ({"EVIDENCE_SNAPSHOT_OUTCOME": "failure", "EVIDENCE_TREE_CHECK_OUTCOME": "success",
              "EVIDENCE_UPLOAD_OUTCOME": "success", "EVIDENCE_UPLOAD_RETRY_OUTCOME": "skipped",
              "EVIDENCE_READBACK_OUTCOME": "skipped", "EVIDENCE_READBACK_RETRY_OUTCOME": "skipped",
              "EVIDENCE_VERIFIED": ""},
             "the recovery snapshot was unavailable (failure); evidence preservation depended on the upload alone"),
            ({"EVIDENCE_SNAPSHOT_OUTCOME": "success", "EVIDENCE_TREE_CHECK_OUTCOME": "skipped",
              "EVIDENCE_UPLOAD_OUTCOME": "failure", "EVIDENCE_UPLOAD_RETRY_OUTCOME": "failure",
              "EVIDENCE_READBACK_OUTCOME": "failure", "EVIDENCE_READBACK_RETRY_OUTCOME": "failure",
              "EVIDENCE_VERIFIED": ""},
             "the uploaded artifact could not be read back by its exact name after the indexing pause"),
            ({"EVIDENCE_SNAPSHOT_OUTCOME": "success", "EVIDENCE_TREE_CHECK_OUTCOME": "skipped",
              "EVIDENCE_UPLOAD_OUTCOME": "success", "EVIDENCE_UPLOAD_RETRY_OUTCOME": "skipped",
              "EVIDENCE_READBACK_OUTCOME": "success", "EVIDENCE_READBACK_RETRY_OUTCOME": "skipped",
              "EVIDENCE_VERIFIED": ""},
             "the downloaded artifact did not match the snapshotted evidence"),
            ({"EVIDENCE_SNAPSHOT_OUTCOME": "success", "EVIDENCE_TREE_CHECK_OUTCOME": "skipped",
              "EVIDENCE_UPLOAD_OUTCOME": "success", "EVIDENCE_UPLOAD_RETRY_OUTCOME": "skipped",
              "EVIDENCE_READBACK_OUTCOME": "success", "EVIDENCE_READBACK_RETRY_OUTCOME": "skipped",
              "EVIDENCE_VERIFIED": "true"},
             "the exact evidence read-back verified"),
        )
        for outcomes, cause in cases:
            with self.subTest(cause=cause):
                summary = self.root / "recovery-summary.md"
                summary.write_text("")
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
                    env=self.env | outcomes | {"GITHUB_STEP_SUMMARY": str(summary)},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(cause, result.stdout)
                text = summary.read_text()
                for row in ("| Snapshot |", "| Upload |", "| Upload retry |",
                            "| Read-back |", "| Read-back retry |"):
                    self.assertIn(row, text)
                self.assertIn(f"Cause: {cause}", text)

    def test_successful_report_retention_is_bounded_before_browser_jobs(self):
        definition = WORKFLOW["on"]["workflow_call"]["inputs"]["browser-success-report-retention-days"]
        self.assertEqual(definition["type"], "number")
        self.assertEqual(definition["default"], "14")
        for value in ("1", "7", "14"):
            with self.subTest(value=value):
                result = self.plan([TARGET], BROWSER_SUCCESS_REPORT_RETENTION_DAYS=value)
                self.assertEqual(result.returncode, 0, result.stderr)
        for value in ("", "0", "-1", "15", "1.5", "NaN", "Infinity", "one"):
            with self.subTest(value=value):
                (self.root / "output").unlink(missing_ok=True)
                result = self.plan([TARGET], BROWSER_SUCCESS_REPORT_RETENTION_DAYS=value)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "output").exists())

    def test_ordinary_reports_use_bounded_retention_regardless_of_status(self):
        upload = next(step for step in WORKFLOW["jobs"]["browser"]["steps"]
                      if step.get("uses", "").startswith("actions/upload-artifact@"))
        expression = upload["with"]["retention-days"]
        self.assertTrue(expression.startswith("${{ ") and expression.endswith(" }}"))
        # A failed or cancelled target must not outlive its caller's ordinary
        # retention: failure evidence is sized for triage, not for weeks of quota.
        self.assertNotIn("job.status", expression)
        expression = expression[4:-3]
        # Execute the workflow's actual scalar expression; these operators have
        # the same short-circuit behavior for our string and positive-number inputs.
        expression = expression.replace("job.status", "status").replace(
            "inputs.browser-release-channel", "channel").replace(
            "inputs.browser-success-report-retention-days", "days")
        cases = [[status, channel, days]
                 for status in ("success", "failure", "cancelled")
                 for channel in ("", "nightly", "beta", "rc", "stable")
                 for days in (1, 14)]
        program = ("const cases = " + json.dumps(cases) + "; console.log(JSON.stringify("
                   "cases.map(([status, channel, days]) => (" + expression + "))));")
        result = subprocess.run(["node", "-e", program], capture_output=True,
                                text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [
            days if channel == "" else 14
            for status, channel, days in cases])
        self.assertEqual(upload["if"], "${{ always() && steps.lock.outcome == 'success' && (inputs.browser-evidence-upload-retry != true || steps.evidence_snapshot.outcome == 'success' || steps.evidence_tree_check.outcome == 'success') }}")
        verdict = next(step for step in WORKFLOW["jobs"]["browser-verdict"]["steps"]
                       if step.get("uses", "").startswith("actions/upload-artifact@"))
        self.assertEqual(verdict["with"]["retention-days"], "14")

    def test_matrix_file_cannot_escape_checkout(self):
        matrix = self.root / "targets.json"
        matrix.write_text(json.dumps([TARGET]))
        result = self.plan([], BROWSER_MATRIX_FILE="targets.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.plan([TARGET], BROWSER_MATRIX_FILE="targets.json")
        self.assertNotEqual(result.returncode, 0)
        (self.root / "outside").symlink_to(ROOT / "README.md")
        self.assertNotEqual(self.plan([], BROWSER_MATRIX_FILE="outside").returncode, 0)

    def make_lock(self):
        directory = self.root / TARGET["toolchain"]
        directory.mkdir(parents=True)
        package = {"private": True, "dependencies": {"playwright": TARGET["playwright"]}}
        packages = {"": {"dependencies": package["dependencies"]}}
        for name in ("playwright", "playwright-core"):
            packages["node_modules/" + name] = {
                "version": TARGET["playwright"], "integrity": "sha512-test==",
                "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{TARGET['playwright']}.tgz",
            }
        lock = {"lockfileVersion": 3, "packages": packages}
        (directory / "package.json").write_text(json.dumps(package))
        (directory / "package-lock.json").write_text(json.dumps(lock))
        return directory, lock

    def lock(self, **target):
        os_name = "windows-2022" if sys.platform == "win32" else "macos-15" if sys.platform == "darwin" else "ubuntu-latest"
        return self.execute(
            "browser", "Validate the isolated lock and actual runner platform",
            CI_BROWSER_TARGET=json.dumps(TARGET | {"os": os_name} | target),
        )

    def test_lock_integrity_and_runner_platform_are_mandatory(self):
        directory, original = self.make_lock()
        result = self.lock()
        self.assertEqual(result.returncode, 0, result.stderr)
        for changed in ("integrity", "version", "resolved"):
            lock = copy.deepcopy(original)
            lock["packages"]["node_modules/playwright"][changed] = "wrong"
            (directory / "package-lock.json").write_text(json.dumps(lock))
            self.assertNotEqual(self.lock().returncode, 0)
        (directory / "package-lock.json").write_text(json.dumps(original))
        self.assertNotEqual(self.lock(os="windows-2022" if sys.platform != "win32" else "macos-15").returncode, 0)

    def test_intel_macos_lock_admission_requires_actual_x64_platform(self):
        self.make_lock()
        body = script("browser", "Validate the isolated lock and actual runner platform")
        for platform, architecture, accepted in (
            ("darwin", "x64", True), ("darwin", "arm64", False),
            ("darwin", "ia32", False), ("linux", "x64", False),
        ):
            with self.subTest(platform=platform, architecture=architecture):
                prelude = (
                    "Object.defineProperty(process, 'platform', {value: " + json.dumps(platform) + "});"
                    "Object.defineProperty(process, 'arch', {value: " + json.dumps(architecture) + "});"
                )
                result = subprocess.run(
                    ["node", "-e", prelude + body], cwd=self.root,
                    env=self.env | {"CI_BROWSER_TARGET": json.dumps(TARGET | {"os": "macos-15-intel"})},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_linux26_lock_admission_checks_actual_distribution_and_architecture(self):
        self.make_lock()
        body = script("browser", "Validate the isolated lock and actual runner platform")
        for platform, architecture, release, accepted in (
            ("linux", "x64", 'ID=ubuntu\nVERSION_ID="26.04"\n', True),
            ("linux", "x64", 'ID="ubuntu"\nVERSION_ID=26.04\n', True),
            ("linux", "arm64", 'ID=ubuntu\nVERSION_ID="26.04"\n', False),
            ("linux", "x64", 'ID=ubuntu\nVERSION_ID="24.04"\n', False),
            ("linux", "x64", 'ID=debian\nVERSION_ID="26.04"\n', False),
            ("darwin", "x64", 'ID=ubuntu\nVERSION_ID="26.04"\n', False),
        ):
            with self.subTest(platform=platform, architecture=architecture, release=release):
                prelude = (
                    "Object.defineProperty(process, 'platform', {value: " + json.dumps(platform) + "});"
                    "Object.defineProperty(process, 'arch', {value: " + json.dumps(architecture) + "});"
                    "const testFs = require('node:fs'); const originalRead = testFs.readFileSync;"
                    "testFs.readFileSync = (file, ...args) => file === '/etc/os-release' ? "
                    + json.dumps(release) + " : originalRead(file, ...args);"
                )
                result = subprocess.run(
                    ["node", "-e", prelude + body], cwd=self.root,
                    env=self.env | {"CI_BROWSER_TARGET": json.dumps(TARGET | {"os": "ubuntu-26.04"})},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                if accepted:
                    receipt = json.loads((self.root / ".compatibility" / TARGET["id"] / "runner-platform.json").read_text())
                    self.assertEqual(receipt, {"runnerArchitecture": "x64", "runnerOsId": "ubuntu", "runnerOsVersion": "26.04"})

    def test_generator_inventory_keeps_three_real_generations_and_five_required_rows(self):
        spec = importlib.util.spec_from_file_location("browser_generator", ROOT / "scripts/prepare_browser_compatibility.py")
        generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generator)
        files = generator.render()
        rows = json.loads(files[".github/browser-compatibility.json"])
        self.assertEqual(len(rows), 35)
        self.assertEqual(len([row for row in rows if row["tier"] == "required"]), 5)
        self.assertEqual(len({row["playwright"] for row in rows}), 3)
        self.assertEqual({row["os"] for row in rows}, {"ubuntu-latest", "windows-2022", "macos-15"})
        for engine in ("chromium", "firefox", "webkit"):
            self.assertEqual(len({row["browser_version"] for row in rows if row["engine"] == engine and not row.get("channel")}), 3)
        result = self.plan(rows, BROWSER_EXTENDED="true")
        self.assertEqual(result.returncode, 0, result.stderr)
        for relative, content in files.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        for row in rows:
            self.assertEqual(self.lock(**{key: value for key, value in row.items() if key != "os"}).returncode, 0)
        command = [sys.executable, str(ROOT / "scripts/prepare_browser_compatibility.py"), str(self.root), "--check"]
        self.assertEqual(subprocess.run(command, capture_output=True, check=False).returncode, 0)
        (self.root / ".github/browser-compatibility.json").write_text("[]")
        self.assertNotEqual(subprocess.run(command, capture_output=True, check=False).returncode, 0)
        self.assertEqual((self.root / ".github/browser-compatibility.json").read_text(), "[]")

    def test_runtime_probe_rejects_wrong_binary_and_closes_the_browser(self):
        module = self.root / "node_modules/playwright"
        core = self.root / "node_modules/playwright-core"
        module.mkdir(parents=True)
        core.mkdir(parents=True)
        (module / "package.json").write_text(json.dumps({"version": "1.64.0", "main": "index.js"}))
        (core / "package.json").write_text(json.dumps({"version": "1.64.0"}))
        for actual in ("156.0.8078.4", "155.0.1.2"):
            (module / "index.js").write_text(
                "exports.chromium = {launch: async () => ({version: () => " + json.dumps(actual) +
                ", close: async () => require('node:fs').writeFileSync('closed', 'yes')})};"
            )
            result = self.execute(
                "browser", "Check installed runtime identity", CI_PLAYWRIGHT_MODULE=str(module),
                CI_PLAYWRIGHT_VERSION="1.64.0", CI_BROWSER_ENGINE="chromium", CI_BROWSER_CHANNEL="",
                CI_BROWSER_EXPECTED_VERSION="156.0.8078.4", CI_BROWSER_TARGET_ID="fixture",
                CI_BROWSER_DIAGNOSTICS=str(self.root), GITHUB_SHA="a" * 40,
                GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2",
            )
            self.assertEqual(result.returncode == 0, actual == "156.0.8078.4", result.stderr)
            self.assertEqual((self.root / "closed").read_text(), "yes")
            (self.root / "closed").unlink()

    def test_linux26_runtime_receipt_carries_only_qualified_platform_identity(self):
        module = self.root / "node_modules/playwright"
        core = self.root / "node_modules/playwright-core"
        module.mkdir(parents=True)
        core.mkdir(parents=True)
        (module / "package.json").write_text(json.dumps({"version": "1.64.0", "main": "index.js"}))
        (core / "package.json").write_text(json.dumps({"version": "1.64.0"}))
        (module / "index.js").write_text(
            "exports.chromium = {launch: async () => ({version: () => '156.0.8078.4',"
            "close: async () => require('node:fs').writeFileSync('closed', 'yes')})};"
        )
        for version in ("26.04", "24.04"):
            platform = {"runnerArchitecture": "x64", "runnerOsId": "ubuntu", "runnerOsVersion": version}
            (self.root / "runner-platform.json").write_text(json.dumps(platform))
            (self.root / "runtime.json").unlink(missing_ok=True)
            result = self.execute(
                "browser", "Check installed runtime identity", CI_PLAYWRIGHT_MODULE=str(module),
                CI_PLAYWRIGHT_VERSION="1.64.0", CI_BROWSER_ENGINE="chromium", CI_BROWSER_CHANNEL="",
                CI_BROWSER_EXPECTED_VERSION="156.0.8078.4", CI_BROWSER_TARGET_ID="fixture",
                CI_BROWSER_TARGET=json.dumps(TARGET | {"os": "ubuntu-26.04"}),
                CI_BROWSER_DIAGNOSTICS=str(self.root), GITHUB_SHA="a" * 40,
                GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2",
            )
            self.assertEqual(result.returncode == 0, version == "26.04", result.stderr)
            self.assertEqual((self.root / "closed").read_text(), "yes")
            if version == "26.04":
                runtime = json.loads((self.root / "runtime.json").read_text())
                self.assertTrue(all(runtime[key] == value for key, value in platform.items()))
            else:
                self.assertFalse((self.root / "runtime.json").exists())

    def test_evidence_binds_actual_browser_source_attempt_and_scenarios(self):
        runtime = {"schema": 1, "target": TARGET["id"], "engine": "chromium", "channel": "",
                   "playwrightVersion": "1.64.0", "browserVersion": "156.0.8078.4",
                   "platform": "linux", "sourceSha": "a" * 40, "runId": "123", "runAttempt": "2"}
        (self.root / "runtime.json").write_text(json.dumps(runtime))
        evidence = self.root / "result.json"
        valid = runtime | {"testsPassed": 2, "testsFailed": 0, "scenarios": ["login refresh", "render device state"]}

        def verify(data):
            evidence.write_text(json.dumps(data))
            return self.execute(
                "browser", "Require actual application test evidence",
                CI_BROWSER_DIAGNOSTICS=str(self.root), CI_BROWSER_EVIDENCE=str(evidence),
            )

        result = verify(valid)
        self.assertEqual(result.returncode, 0, result.stderr)
        for changed in (
            {"browserVersion": "old"}, {"sourceSha": "b" * 40}, {"runAttempt": "3"},
            {"engine": "webkit"}, {"testsPassed": 0}, {"testsPassed": 1.5},
            {"testsFailed": 1}, {"scenarios": ["same", "same"]}, {"scenarios": []},
        ):
            with self.subTest(changed=changed):
                self.assertNotEqual(verify(valid | changed).returncode, 0)


class HostedUbuntuMirrorTests(unittest.TestCase):
    STEP_NAME = "Prefer the provisioned Ubuntu archive fallback"
    AZURE = "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"
    REGIONAL = "http://us-east-2.ec2.archive.ubuntu.com/ubuntu/\tpriority:1\n"
    FALLBACK = "https://archive.ubuntu.com/ubuntu/\tpriority:2\n"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.mirrors = self.root / "apt-mirrors.txt"
        self.step = next(step for step in WORKFLOW["jobs"]["browser"]["steps"]
                         if step.get("name") == self.STEP_NAME)
        # Execute the shipped Node body against a fixture; never write host APT files.
        body = self.step["run"].split("<<'NODE'\n", 1)[1].removesuffix("NODE\n")
        self.assertEqual(body.count("'/etc/apt/apt-mirrors.txt'"), 1)
        self.body = body.replace("'/etc/apt/apt-mirrors.txt'", json.dumps(str(self.mirrors)))

    def execute(self, **env):
        return subprocess.run(
            ["node", "-e", self.body], cwd=self.root,
            env=os.environ | {"RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Linux"} | env,
            capture_output=True, text=True, check=False,
        )

    def test_only_exact_azure_line_removed_and_other_bytes_and_mode_preserved(self):
        others = ("# Mirrors provisioned by the runner image\n\n" + self.FALLBACK +
                  "https://security.ubuntu.com/ubuntu/\tpriority:3\n" +
                  "https://example.invalid/ubuntu/ priority:8 arch:amd64 type:deb # keep options\n")
        original = "# Keep this header\n" + self.AZURE + others
        expected = "# Keep this header\n" + others
        self.mirrors.write_bytes(original.encode())
        self.mirrors.chmod(0o640)
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mirrors.read_bytes(), expected.encode())
        self.assertEqual(self.mirrors.stat().st_mode & 0o777, 0o640)
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mirrors.read_bytes(), expected.encode())
        self.assertIn("leaving APT unchanged", result.stdout)

    def test_only_exact_regional_ec2_line_removed_and_other_bytes_and_mode_preserved(self):
        others = ("# Mirrors provisioned by the runner image\n" + self.FALLBACK +
                  "https://security.ubuntu.com/ubuntu/\tpriority:3\n")
        original = "# Keep this header\n" + self.REGIONAL + others
        expected = "# Keep this header\n" + others
        self.mirrors.write_bytes(original.encode())
        self.mirrors.chmod(0o640)
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mirrors.read_bytes(), expected.encode())
        self.assertEqual(self.mirrors.stat().st_mode & 0o777, 0o640)
        self.assertIn("us-east-2.ec2.archive.ubuntu.com", result.stdout)
        self.assertEqual(self.execute().returncode, 0)
        self.assertEqual(self.mirrors.read_bytes(), expected.encode())

    def test_any_regional_ec2_archive_endpoint_is_removed(self):
        # The image provisions whichever region it runs in, so no single region
        # may be the only recognized one.
        for endpoint in (
            "http://us-east-2.ec2.archive.ubuntu.com/ubuntu/",
            "http://eu-west-1.ec2.archive.ubuntu.com/ubuntu/",
            "http://ap-southeast-3.ec2.archive.ubuntu.com/ubuntu/",
            "http://us-gov-west-1.ec2.archive.ubuntu.com/ubuntu/",
        ):
            with self.subTest(endpoint=endpoint):
                preferred = endpoint + "\tpriority:1\n"
                others = ("# Mirrors provisioned by the runner image\n" + self.FALLBACK +
                          "https://security.ubuntu.com/ubuntu/\tpriority:3\n")
                expected = "# Keep this header\n" + others
                self.mirrors.write_bytes(("# Keep this header\n" + preferred + others).encode())
                result = self.execute()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.mirrors.read_bytes(), expected.encode())
                self.assertIn("Removed the recognized preferred Ubuntu mirror", result.stdout)
                self.assertIn(endpoint, result.stdout)

    def test_whitespace_and_crlf_preserved(self):
        azure = " \t" + self.AZURE.rstrip("\n") + "  \r\n"
        fallback = "  " + self.FALLBACK.rstrip("\n") + " \r\n"
        expected = "# untouched\r\n" + fallback + "# final comment without newline"
        self.mirrors.write_bytes((azure + expected).encode())
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mirrors.read_bytes(), expected.encode())

    def test_lookalike_archive_uris_are_untouched(self):
        for lookalike in (
            "http://azure.archive.ubuntu.com/ubuntu-other/ priority:1\n",
            "http://azure.archive.ubuntu.com.example.invalid/ubuntu/ priority:1\n",
            "http://us-east-2.ec2.archive.ubuntu.com.example.invalid/ubuntu/ priority:1\n",
            "http://us-east-2.ec2.archive.ubuntu.com/ubuntu-other/ priority:1\n",
            "https://us-east-2.ec2.archive.ubuntu.com/ubuntu/ priority:1\n",
            "https://azure.archive.ubuntu.com/ubuntu/ priority:1\n",
            "http://ec2.archive.ubuntu.com/ubuntu/ priority:1\n",
            "http://a.b.ec2.archive.ubuntu.com/ubuntu/ priority:1\n",
            "http://us_east_2.ec2.archive.ubuntu.com/ubuntu/ priority:1\n",
            "http://us-east-2.ec2.archive.ubuntu.com./ubuntu/ priority:1\n",
        ):
            with self.subTest(lookalike=lookalike):
                original = "# untouched header\n" + lookalike + self.FALLBACK
                self.mirrors.write_bytes(original.encode())
                result = self.execute()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.mirrors.read_bytes(), original.encode())
                self.assertIn("No recognized slow Ubuntu mirror is configured", result.stdout)

    def test_unrecognized_source_shapes_warn_without_any_write(self):
        for original in (
            self.AZURE, self.REGIONAL, self.AZURE + self.FALLBACK.replace("https:", "http:"),
            self.REGIONAL + self.FALLBACK.replace("https:", "http:"),
            self.AZURE + self.FALLBACK.replace("priority:2", "priority:1"),
            self.REGIONAL + self.FALLBACK.replace("priority:2", "priority:1"),
            self.AZURE.replace("priority:1", "priority:2") + self.FALLBACK,
            self.REGIONAL.replace("priority:1", "priority:2") + self.FALLBACK,
            self.AZURE + self.FALLBACK.replace("priority:2", "priority:2 arch:amd64"),
            self.REGIONAL + self.FALLBACK.replace("priority:2", "priority:2 arch:amd64"),
            self.AZURE.replace("priority:1", "priority:1 arch:amd64") + self.FALLBACK,
            self.REGIONAL.replace("priority:1", "priority:1 arch:amd64") + self.FALLBACK,
            self.AZURE * 2 + self.FALLBACK, self.AZURE + self.FALLBACK * 2,
            self.REGIONAL * 2 + self.FALLBACK, self.REGIONAL + self.FALLBACK * 2,
            self.AZURE + self.REGIONAL + self.FALLBACK, self.REGIONAL + self.AZURE + self.FALLBACK,
            self.AZURE.replace("priority:1", "priority:2") + self.FALLBACK.replace("priority:2", "priority:1"),
            self.AZURE + self.FALLBACK.rstrip("\n") + " # official fallback\n",
        ):
            with self.subTest(original=original):
                self.mirrors.write_bytes(original.encode())
                result = self.execute()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("::warning::Unrecognized Ubuntu mirror configuration; leaving APT unchanged",
                              result.stdout)
                self.assertEqual(self.mirrors.read_bytes(), original.encode())

    def test_invalid_encoding_and_non_regular_files_fail_unchanged(self):
        original = (self.AZURE + self.FALLBACK).encode() + b"\xff"
        self.mirrors.write_bytes(original)
        self.assertNotEqual(self.execute().returncode, 0)
        self.assertEqual(self.mirrors.read_bytes(), original)
        self.mirrors.unlink()
        target = self.root / "target"
        target.write_text(self.AZURE + self.FALLBACK)
        self.mirrors.symlink_to(target)
        self.assertNotEqual(self.execute().returncode, 0)
        self.assertTrue(self.mirrors.is_symlink())
        self.assertEqual(target.read_text(), self.AZURE + self.FALLBACK)
        self.mirrors.unlink()
        self.mirrors.mkdir()
        self.assertNotEqual(self.execute().returncode, 0)
        self.assertTrue(self.mirrors.is_dir())

    def test_missing_image_mirror_list_is_an_explicit_noop(self):
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No image-provisioned Ubuntu mirror list", result.stdout)
        self.assertFalse(self.mirrors.exists())

    def test_self_hosted_and_non_linux_do_not_access_mirror_list(self):
        # A directory would fail if the guarded body attempted to inspect it.
        self.mirrors.mkdir()
        for environment, operating_system in (
            ("self-hosted", "Linux"), ("github-hosted", "Windows"),
            ("github-hosted", "macOS"), ("", "Linux"), ("github-hosted", ""),
        ):
            with self.subTest(environment=environment, operating_system=operating_system):
                result = self.execute(RUNNER_ENVIRONMENT=environment, RUNNER_OS=operating_system)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("does not apply", result.stdout)
                self.assertTrue(self.mirrors.is_dir())

    def test_step_scope_order_and_exact_browser_install_preserved(self):
        self.assertEqual(self.step["if"],
                         "${{ runner.environment == 'github-hosted' && runner.os == 'Linux' }}")
        self.assertNotIn("continue-on-error", self.step)
        self.assertTrue(self.step["run"].startswith(
            'sudo env RUNNER_ENVIRONMENT="$RUNNER_ENVIRONMENT" RUNNER_OS="$RUNNER_OS" '
            '"$(command -v node)"'))
        steps = WORKFLOW["jobs"]["browser"]["steps"]
        install = next(step for step in steps
                       if step.get("name") == "Install selected browser and hosted system dependencies")
        self.assertLess(steps.index(self.step), steps.index(install))
        self.assertEqual(install["run"],
                         'node "$CI_PLAYWRIGHT_MODULE/cli.js" install --with-deps '
                         '"${CI_BROWSER_CHANNEL:-$CI_BROWSER_ENGINE}"')
        steps = WORKFLOW["jobs"]["browser"]["steps"]
        linux_webkit_deps = next(step for step in steps
                                 if step.get("name") == "Install hosted Linux WebKit system dependencies")
        linux_webkit_browser = next(step for step in steps
                                    if step.get("name") == "Install hosted Linux WebKit browser")
        self.assertEqual(linux_webkit_deps["timeout-minutes"], "20")
        self.assertEqual(linux_webkit_deps["run"], 'node "$CI_PLAYWRIGHT_MODULE/cli.js" install-deps webkit')
        self.assertEqual(linux_webkit_browser["timeout-minutes"], "5")
        self.assertEqual(linux_webkit_browser["run"], 'node "$CI_PLAYWRIGHT_MODULE/cli.js" install webkit')
        self.assertLess(steps.index(self.step), steps.index(linux_webkit_deps))
        self.assertLess(steps.index(linux_webkit_deps), steps.index(linux_webkit_browser))
        self.assertLess(steps.index(linux_webkit_browser), steps.index(install))
        for step in (linux_webkit_deps, linux_webkit_browser, install):
            self.assertNotIn("continue-on-error", step)
        self.assertEqual(WORKFLOW["jobs"]["browser"]["timeout-minutes"], "35")

    def assert_native_install_gate(self, condition):
        """Assert what the install gate means, not one spelling of it.

        The gate has to keep two facts: the native packages stay behind the
        `native-dependencies` input, so a caller that does not opt in never installs
        them, and they stay Linux-only. Any further term is evaluated as met, so
        adding a condition to the same gate is not a red — pinning the literal
        expression made a second copy of the contract that went stale in #954.
        """
        self.assertIn("inputs.native-dependencies", condition)
        self.assertIn("runner.os == 'Linux'", condition)

        def runs(native, linux):
            expression = condition.replace("inputs.native-dependencies", repr(native))
            expression = expression.replace("runner.os == 'Linux'", repr(linux))
            expression = re.sub(r"vars\.[A-Za-z0-9_]+", "''", expression)
            expression = expression.replace("&&", " and ").replace("||", " or ")
            expression = re.sub(r"!(?!=)", " not ", expression)
            # Repository-owned workflow constant; no caller-supplied source.
            # pylint: disable-next=eval-used
            return bool(eval(expression, {"__builtins__": {}}))

        self.assertFalse(runs(native=False, linux=True))
        self.assertFalse(runs(native=True, linux=False))
        self.assertTrue(runs(native=True, linux=True))

    def test_python_ci_does_not_force_the_browser_mirror_workaround(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/python-ci.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        steps = workflow["jobs"]["ci"]["steps"]
        matches = [step for step in steps if step.get("name") == self.STEP_NAME]
        self.assertEqual(matches, [])
        install = next(step for step in steps
                       if step.get("name") == "Install system dependencies")
        self.assertNotIn("continue-on-error", install)
        self.assert_native_install_gate(install["if"])


if __name__ == "__main__":
    unittest.main()



class HostedUbuntuIndexTests(unittest.TestCase):
    STEP_NAME = "Ensure hosted Ubuntu package indexes"
    APT = """#!/bin/sh
set -eu
root="$FAKE_ROOT"
echo "$*" >> "$root/apt.log"
if [ "$1" = "update" ]; then
  if [ -f "$root/etc/apt/sources.list.d/microsoft-prod.sources" ]; then
    echo "E: Failed to fetch third-party source" >&2
    exit 100
  fi
  if grep -rqs "archive.ubuntu.com" "$root/etc/apt/sources.list.d"; then
    mkdir -p "$root/var/lib/apt/lists"
    : > "$root/var/lib/apt/lists/archive_Packages"
  fi
fi
exit 0
"""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ("etc/apt/sources.list.d", "var/lib/apt/lists", "bin", "usr/share/keyrings"):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        (self.root / "bin/apt-get").write_text(self.APT)
        (self.root / "bin/apt-get").chmod(0o755)
        (self.root / "usr/share/keyrings/ubuntu-archive-keyring.gpg").write_bytes(b"keyring")
        self.step = next(step for step in WORKFLOW["jobs"]["browser"]["steps"]
                         if step.get("name") == self.STEP_NAME)
        body = self.step["run"].split("<<'NODE'\n", 1)[1].removesuffix("NODE\n")
        self.assertEqual(body.count("const ROOT = '/';"), 1)
        self.body = body.replace("const ROOT = '/';", f"const ROOT = {json.dumps(str(self.root))};")

    def execute(self):
        return subprocess.run(
            ["node", "-e", self.body], cwd=self.root,
            env=os.environ | {
                "PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}",
                "FAKE_ROOT": str(self.root),
                "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Linux",
            },
            capture_output=True, text=True, check=False,
        )

    def sources(self, name, text):
        (self.root / "etc/apt/sources.list.d" / name).write_text(text)

    def os_release(self, text):
        (self.root / "etc/os-release").write_text(text)

    def test_healthy_image_is_left_alone(self):
        self.os_release('ID=ubuntu\nVERSION_CODENAME=resolute\n')
        self.sources("ubuntu.sources", "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu/\n")
        (self.root / "var/lib/apt/lists/archive_Packages").write_text("")
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(self.root.joinpath("etc/apt/sources.list.d").iterdir()),
                         sorted([self.root / "etc/apt/sources.list.d/ubuntu.sources"]))
        self.assertNotIn("Added an explicit Ubuntu archive source", result.stdout)

    def test_missing_archive_source_is_replaced_with_the_explicit_https_one(self):
        self.os_release('ID=ubuntu\nVERSION_CODENAME=resolute\n')
        self.sources("microsoft-prod.sources",
                     "Types: deb\nURIs: https://packages.microsoft.com/ubuntu/26.04/prod\n")
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        fallback = self.root / "etc/apt/sources.list.d/ubuntu-toolkit-archive.sources"
        body = fallback.read_text()
        self.assertIn("https://archive.ubuntu.com/ubuntu/", body)
        self.assertIn("resolute resolute-updates resolute-security resolute-backports", body)
        self.assertTrue((self.root / "var/lib/apt/lists/archive_Packages").exists())
        self.assertIn("Added an explicit Ubuntu archive source for resolute", result.stdout)

    def test_unreachable_third_party_source_is_disabled_before_retrying(self):
        self.os_release('ID=ubuntu\nVERSION_CODENAME=resolute\n')
        self.sources("ubuntu.sources", "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu/\n")
        self.sources("microsoft-prod.sources",
                     "Types: deb\nURIs: https://packages.microsoft.com/ubuntu/26.04/prod\n")
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.root / "etc/apt/sources.list.d/microsoft-prod.sources").exists())
        self.assertTrue((self.root / "etc/apt/sources.list.d/microsoft-prod.sources.disabled").exists())
        self.assertIn("Disabled an unreachable third-party APT source", result.stdout)
        self.assertTrue((self.root / "var/lib/apt/lists/archive_Packages").exists())

    def test_wrong_base_image_is_reported_instead_of_masked(self):
        self.os_release('ID=debian\nVERSION_CODENAME=bookworm\n')
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Ubuntu package indexes remain unavailable", result.stderr)


if __name__ == "__main__":
    unittest.main()
