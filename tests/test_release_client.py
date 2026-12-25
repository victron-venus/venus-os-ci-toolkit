"""Exercise local release commands and generated workflow safety contracts offline."""

import ast
import importlib.util
from importlib import import_module
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import chdir
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def module(name):
    """Load a toolkit script directly without executing its command entry point."""
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


installer = module("install_release")


class GeneratorTest(unittest.TestCase):
    """Verify generated validation and publication dependencies fail closed."""

    def setUp(self):
        """Provide a minimal policy with two real callable validators."""
        self.policy = {
            "repository": "owner/repo",
            "validation_workflows": ["ci.yml", "codeql.yml"],
        }

    def consumer(self, raw):
        """Write a minimal consumer whose validator declares workflow_call inputs."""
        root = Path(raw)
        workflows = root / ".github/workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_text(
            "on:\n  workflow_call:\n    inputs:\n      run-heavy-tests:\n"
            "        type: boolean\n        default: true\njobs: {}\n"
        )
        (workflows / "codeql.yml").write_text("on: {workflow_call: {}}\njobs: {}\n")
        (workflows / "release-build.yml").write_text(
            "on:\n  workflow_call:\n    inputs:\n      release_plan_artifact:\n"
            "        type: string\n        required: true\njobs: {}\n"
        )
        return root

    def test_declared_validator_inputs_survive_every_render(self):
        """A caller input the renderer owns has to come from policy, not a hand edit."""
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary)
            policy = dict(
                self.policy,
                validation_inputs={
                    "ci.yml": {
                        "run-heavy-tests": "${{ needs.scope.outputs.run == 'true' }}"
                    }
                },
            )
            (root / installer.POLICY_FILE).write_text(json.dumps(policy))
            policy_source = (root / installer.POLICY_FILE).read_text()
            rendered = installer.render(root)
            quality = installer.yaml.load(
                rendered[".github/workflows/quality-gate.yml"],
                Loader=installer.WorkflowLoader,
            )
            self.assertEqual(
                quality["jobs"]["check-0"]["with"],
                {"run-heavy-tests": "${{ needs.scope.outputs.run == 'true' }}"},
            )
            self.assertNotIn("with", quality["jobs"]["check-1"])
            self.assertEqual(
                quality["jobs"]["check-0"]["permissions"],
                {"contents": "read", "actions": "write"},
            )
            again = installer.render(root)
            self.assertEqual(
                again[".github/workflows/quality-gate.yml"],
                rendered[".github/workflows/quality-gate.yml"],
            )
            self.assertEqual((root / installer.POLICY_FILE).read_text(), policy_source)

    def test_vendored_marker_is_written_once_per_file(self):
        """A re-rendered source must not accumulate marker blocks."""
        source = '#!/usr/bin/env python3\n"""Doc."""\n'
        once = installer.consumer_python(source)
        self.assertEqual(once.count("Vendored release toolkit"), 1)
        self.assertEqual(installer.consumer_python(once), once)
        self.assertEqual(installer.consumer_python(once * 1).count("# fmt: off"), 1)
        plain = '"""Doc."""\n'
        self.assertTrue(
            installer.consumer_python(plain).startswith("# Vendored release toolkit")
        )

    def test_unversioned_policy_does_not_ship_the_versioned_suite(self):
        """A consumer must never import a module the renderer did not write."""
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary)
            (root / installer.POLICY_FILE).write_text(json.dumps(self.policy))
            files = installer.render(root)
            self.assertNotIn(".github/release-tests/test_versioned_release.py", files)
            self.assertIn(".github/release-tests/test_release_control.py", files)
            for name, source in files.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source)
            result = subprocess.run(
                [sys.executable, "-m", "unittest", "discover",
                 "-s", ".github/release-tests", "-p", "test_release_control.py"],
                cwd=root, capture_output=True, text=True, check=False, timeout=600,
            )
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            self.assertIn("skipped", result.stderr)
            (root / ".release-policy.json").write_text(
                json.dumps(
                    dict(
                        self.policy,
                        versioning={
                            "schema": 1,
                            "promotion": "promote-bytes",
                            "files": [{"path": "VERSION", "format": "text"}],
                        },
                    )
                )
            )
            versioned = installer.render(root)
            self.assertIn(".github/release-tests/test_versioned_release.py", versioned)
            self.assertIn(
                "this policy renders no versioned release suite",
                versioned[".github/release-tests/test_release_control.py"],
            )

    def test_undeclared_validator_input_is_rejected(self):
        """An input the callee does not declare is dropped silently by GitHub."""
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary)
            policy = dict(
                self.policy,
                validation_inputs={"ci.yml": {"run-heavy": "${{ needs.scope.outputs.run }}"}},
            )
            (root / installer.POLICY_FILE).write_text(json.dumps(policy))
            with self.assertRaisesRegex(ValueError, "undeclared workflow_call inputs"):
                installer.render(root)

    def test_validator_inputs_must_name_a_configured_validator(self):
        """A typo in the key would otherwise render nothing and quietly pass."""
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary)
            for invalid in (
                {"missing.yml": {"run-heavy-tests": "true"}},
                {"ci.yml": {}},
                {"ci.yml": {"run-heavy-tests": ""}},
                {"ci.yml": {"run-heavy-tests": ["true"]}},
                [],
            ):
                with self.subTest(invalid=invalid):
                    policy = dict(self.policy, validation_inputs=invalid)
                    (root / installer.POLICY_FILE).write_text(json.dumps(policy))
                    with self.assertRaises(ValueError):
                        installer.render(root)

    def test_release_triggers_share_a_non_cancelling_queue(self):
        """A scheduled release must not replace a waiting manual release."""
        for promotion in (None, "final-build", "promote-bytes"):
            with self.subTest(promotion=promotion):
                policy = dict(self.policy)
                if promotion is not None:
                    policy["versioning"] = {
                        "schema": 1,
                        "promotion": promotion,
                        "files": [{"path": "version", "format": "text"}],
                    }
                workflow = installer.release(policy)
                self.assertEqual(
                    set(workflow["on"]), {"push", "schedule", "workflow_dispatch"}
                )
                self.assertEqual(
                    workflow["concurrency"],
                    {
                        "group": "release-${{ github.repository }}",
                        "cancel-in-progress": False,
                        "queue": "max",
                    },
                )

    def test_declared_single_queue_omits_only_the_unsupported_key(self):
        """A linter that rejects `queue` gets the reviewed block without it."""
        policy = dict(self.policy, release_concurrency={"queue": "single"})
        self.assertEqual(
            installer.release(policy)["concurrency"],
            {
                "group": "release-${{ github.repository }}",
                "cancel-in-progress": False,
            },
        )
        for invalid in ("max ", "none", {"queue": "max", "group": "release"}, []):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    installer.release_concurrency({"release_concurrency": invalid})

    def test_rendered_release_queue_preserves_pr_cancellation(self):
        """Consumer YAML queues releases without changing superseded PR handling."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            for name in (*self.policy["validation_workflows"], "release-build.yml"):
                (workflows / name).write_text("on: {workflow_call: {}}\njobs: {}\n")
            for single_entry in (False, True):
                with self.subTest(single_entry=single_entry):
                    policy = dict(self.policy, single_entry_ci=single_entry)
                    (root / installer.POLICY_FILE).write_text(json.dumps(policy))
                    files = installer.render(root)
                    release = installer.yaml.load(
                        files[".github/workflows/release-pipeline.yml"],
                        Loader=installer.WorkflowLoader,
                    )
                    quality = installer.yaml.load(
                        files[".github/workflows/quality-gate.yml"],
                        Loader=installer.WorkflowLoader,
                    )
                    self.assertEqual(release["concurrency"]["queue"], "max")
                    self.assertIs(release["concurrency"]["cancel-in-progress"], False)
                    self.assertEqual(
                        release["concurrency"]["group"],
                        "release-${{ github.repository }}",
                    )
                    self.assertEqual(
                        quality["concurrency"]["cancel-in-progress"],
                        "${{ github.event_name == 'pull_request' }}",
                    )
                    self.assertNotIn("queue", quality["concurrency"])

    def test_rendered_contract_jobs_install_shipped_hash_locked_dependencies(self):
        """Legacy and single-entry release jobs install dependencies before tests."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            for name in (*self.policy["validation_workflows"], "release-build.yml"):
                (workflows / name).write_text("on: {workflow_call: {}}\njobs: {}\n")
            for mode in (None, "release", "validation-only"):
                for single_entry in (False, True):
                    with self.subTest(mode=mode, single_entry=single_entry):
                        policy = dict(self.policy, single_entry_ci=single_entry)
                        if mode is not None:
                            policy["mode"] = mode
                        (root / installer.POLICY_FILE).write_text(json.dumps(policy))
                        files = installer.render(root)
                        needs_dependencies = single_entry or mode != "validation-only"
                        self.assertEqual(
                            installer.CONTRACT_REQUIREMENTS in files, needs_dependencies
                        )
                        if needs_dependencies:
                            self.assertEqual(
                                files[installer.CONTRACT_REQUIREMENTS],
                                (installer.ROOT / installer.CONTRACT_REQUIREMENTS).read_text(),
                            )
                        workflow = installer.yaml.load(
                            files[".github/workflows/quality-gate.yml"],
                            Loader=installer.WorkflowLoader,
                        )
                        self.assertEqual(
                            "release-contracts" in workflow["jobs"],
                            mode != "validation-only",
                        )
                        for name in ("release-contracts", "workflow-contracts"):
                            if name not in workflow["jobs"]:
                                continue
                            commands = [
                                step["run"]
                                for step in workflow["jobs"][name]["steps"]
                                if "run" in step
                            ]
                            self.assertEqual(
                                commands[0],
                                "python3 -m pip install --require-hashes "
                                "--only-binary=:all: "
                                f"-r {installer.CONTRACT_REQUIREMENTS}",
                            )
                            self.assertTrue(
                                any("unittest discover" in command for command in commands[1:])
                            )

    def test_bounded_download_contract_runs_from_vendored_bundle(self):
        """A generated consumer receives the compatible engine and stream tests."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            adapter = root / ".github/workflows/release-build.yml"
            adapter.parent.mkdir(parents=True)
            adapter.write_text("on: {workflow_call: {}}\njobs: {}\n")
            files = installer.release_files(root, self.policy)
            contract = ".github/release-tests/test_release_download.py"
            self.assertIn(contract, files)
            for name, content in files.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
            result = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s", ".github/release-tests",
                 "-p", "test_release_download.py"],
                cwd=root, capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Ran 35 tests", result.stderr)

    def test_runner_preflight_is_vendored_without_rewriting_build_adapter(self):
        """Consumers get the helper/tests; owned packaging integration stays explicit."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            adapter = root / ".github/workflows/release-build.yml"
            adapter.parent.mkdir(parents=True)
            adapter.write_text("on: {workflow_call: {}}\njobs: {}\n", encoding="utf-8")
            policy = dict(
                self.policy,
                versioning={
                    "schema": 1,
                    "promotion": "final-build",
                    "files": [{"path": "version", "format": "text"}],
                },
            )
            files = installer.release_files(root, policy)
            self.assertEqual(
                files["scripts/runner_preflight.py"],
                (SCRIPTS / "runner_preflight.py").read_text(),
            )
            self.assertIn(".github/release-tests/test_runner_preflight.py", files)
            self.assertIn("docs/runner-preflight.md", files)
            self.assertNotIn(".github/workflows/release-build.yml", files)
            self.assertNotIn(
                "scripts/runner_preflight.py",
                installer.release_files(root, self.policy),
            )

    def test_native_oci_tools_and_tests_follow_versioned_container_policy(self):
        """Versioned validation needs provenance imports; native builders remain opt-in."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            adapter = root / ".github/workflows/release-build.yml"
            adapter.parent.mkdir(parents=True)
            adapter.write_text("on: {workflow_call: {}}\njobs: {}\n")
            for container, versioned in (
                (False, False),
                (False, True),
                (True, False),
                (True, True),
            ):
                policy = dict(self.policy)
                if container:
                    policy["container_assets"] = {"app.oci.tar": "ghcr.io/owner/app"}
                if versioned:
                    policy["versioning"] = {
                        "schema": 1,
                        "promotion": "promote-bytes",
                        "files": [{"path": "VERSION", "format": "text"}],
                    }
                files = installer.release_files(root, policy)
                for name in ("merge_oci_archives", "assemble_native_container"):
                    self.assertEqual(
                        f"scripts/{name}.py" in files,
                        versioned if name == "merge_oci_archives" else container and versioned,
                    )
                    self.assertEqual(
                        f".github/release-tests/test_{name}.py" in files,
                        container and versioned,
                    )
                self.assertEqual("scripts/release_provenance.py" in files, versioned)

    def test_asset_restrictions_are_rendered_as_current_static_policy(self):
        """Older RC promotion uses the current retirement policy without rereading files."""
        restrictions = [
            {
                "suffixes": [".apk", ".aab"],
                "reason": "Android APK/AAB publication moved to the team's native repository",
            }
        ]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            adapter = root / ".github/workflows/release-build.yml"
            adapter.parent.mkdir(parents=True)
            adapter.write_text("on: {workflow_call: {}}\njobs: {}\n", encoding="utf-8")
            for policy, expected in (
                (self.policy, ()),
                (
                    dict(self.policy, asset_restrictions=restrictions),
                    tuple(restrictions),
                ),
            ):
                files = installer.release_files(root, policy)
                self.assertEqual(
                    files[".github/release-tests/test_asset_streaming.py"],
                    (SCRIPTS.parent / "tests/test_asset_streaming.py").read_text(),
                )
                source = files["scripts/release_control.py"]
                assignments = [
                    item
                    for item in ast.parse(source).body
                    if isinstance(item, ast.Assign)
                    and any(
                        isinstance(target, ast.Name)
                        and target.id == "ASSET_RESTRICTIONS"
                        for target in item.targets
                    )
                ]
                self.assertEqual(len(assignments), 1)
                self.assertEqual(ast.literal_eval(assignments[0].value), expected)

    def test_asset_restrictions_reject_ambiguous_or_unsafe_policy(self):
        """Require explicit literal suffixes and printable, bounded rejection reasons."""
        valid = {"suffixes": [".apk"], "reason": "Retired package"}
        invalid = (
            None,
            {},
            [None],
            [{}],
            [{**valid, "extra": True}],
            [{**valid, "suffixes": ".apk"}],
            [{**valid, "suffixes": []}],
            [{**valid, "suffixes": [".APK"]}],
            [{**valid, "suffixes": ["*.apk"]}],
            [{**valid, "suffixes": ["../apk"]}],
            [{**valid, "suffixes": [".apk", ".apk"]}],
            [valid, valid],
            [{**valid, "reason": ""}],
            [{**valid, "reason": " leading space"}],
            [{**valid, "reason": "first\nsecond"}],
            [{**valid, "reason": "nul\0byte"}],
            [{**valid, "reason": "x" * 501}],
        )
        with tempfile.TemporaryDirectory() as temp:
            for restrictions in invalid:
                with (
                    self.subTest(restrictions=restrictions),
                    self.assertRaises(ValueError),
                ):
                    installer.validate_policy(
                        Path(temp), dict(self.policy, asset_restrictions=restrictions)
                    )

    def test_legacy_prepare_emits_closed_cycle_and_rejects_api_failures(self):
        """Execute the generated preflight before any packaging job can start."""
        controller = module("release_control")
        script = installer.release(self.policy)["jobs"]["prepare"]["steps"][-1]["run"]
        source = script.split("\n", 1)[1].rsplit("\nPY", 1)[0]
        with tempfile.TemporaryDirectory() as temp, chdir(temp):
            root = Path(temp)
            (root / ".release-policy.json").write_text(json.dumps(self.policy))
            event = root / "event.json"
            event.write_text(json.dumps({"repository": {"default_branch": "main"}}))
            output = root / "outputs"
            gh = mock.Mock()
            gh.api.return_value = {
                "ref": "refs/tags/v1.2.3",
                "object": {"type": "commit", "sha": "a" * 40},
            }
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "GITHUB_EVENT_PATH": str(event),
                        "GITHUB_REF": "refs/heads/main",
                        "GITHUB_EVENT_NAME": "push",
                        "GITHUB_REPOSITORY": "example/project",
                        "GITHUB_OUTPUT": str(output),
                    },
                ),
                mock.patch.dict(sys.modules, {"release_control": controller}),
                mock.patch.object(sys, "path", sys.path.copy()),
                mock.patch.object(controller, "GitHub", return_value=gh),
                mock.patch.object(subprocess, "check_output", return_value="1.2.3\n"),
            ):
                compiled = compile(source, "generated-prepare", "exec")
                with self.assertRaises(SystemExit) as stopped:
                    exec(compiled, {})  # noqa: S102 - trusted generator under test
                self.assertEqual(stopped.exception.code, 0)
                self.assertIn("status=version-required", output.read_text())
                self.assertIn("build=false", output.read_text())
                output.unlink()
                gh.api.side_effect = controller.GitHubError("HTTP 403")
                with self.assertRaisesRegex(controller.GitHubError, "HTTP 403"):
                    exec(compiled, {})  # noqa: S102 - trusted generator under test
                self.assertFalse(output.exists())

    def test_release_publication_depends_on_build_and_checks(self):
        """Require completed validation and packaging before candidate publication."""
        jobs = installer.release(self.policy)["jobs"]
        self.assertEqual(jobs["gate"]["needs"], ["prepare", "checks", "build"])
        self.assertIn("gate", jobs["candidate"]["needs"])
        self.assertEqual(jobs["stable"]["environment"], "release")
        self.assertEqual(jobs["build"]["permissions"], {"contents": "read"})
        self.assertNotIn("secrets", jobs["build"])
        self.assertIn(
            "dict.fromkeys(('prepare', 'checks', 'build'), 'success')",
            next(step["run"] for step in jobs["gate"]["steps"] if "run" in step),
        )

    def release_policies(self):
        """Exercise legacy and both versioned publication paths."""
        yield self.policy
        for promotion in ("promote-bytes", "final-build"):
            yield dict(
                self.policy,
                versioning={
                    "schema": 1,
                    "promotion": promotion,
                    "files": [{"path": "version", "format": "text"}],
                },
            )

    def test_secretless_build_can_overlap_checks_after_preparation(self):
        """Avoid serial latency while keeping failed preparation a build blocker."""
        for policy in self.release_policies():
            for secrets in ({}, {"build_secrets": []}):
                with self.subTest(policy=policy, secrets=secrets):
                    jobs = installer.release(dict(policy, **secrets))["jobs"]
                    self.assertEqual(jobs["build"]["needs"], ["prepare"])
                    # Only the versioned pipeline can be answered by a proof.
                    expected = ["prepare", "proven"] if "proven" in jobs else "prepare"
                    self.assertEqual(jobs["checks"]["needs"], expected)
                    self.assertNotIn("always()", jobs["build"]["if"])
                    self.assertNotIn("secrets", jobs["build"])
                    self.assertTrue(
                        all(
                            value == "read"
                            for value in jobs["build"]["permissions"].values()
                        )
                    )

    def test_secretful_build_still_waits_for_checks(self):
        """Signing credentials remain unavailable until validators succeed."""
        for policy in self.release_policies():
            with self.subTest(policy=policy):
                jobs = installer.release(dict(policy, build_secrets=["SIGNING_KEY"]))[
                    "jobs"
                ]
                expected = ["prepare", "checks"]
                if "proven" in jobs:
                    expected.append("proven")
                self.assertEqual(jobs["build"]["needs"], expected)
                self.assertEqual(
                    jobs["build"]["secrets"],
                    {"SIGNING_KEY": "${{ secrets.SIGNING_KEY }}"},
                )

    def test_release_gate_rejects_unsuccessful_parallel_dependencies(self):
        """A failed, cancelled or skipped validator/build cannot publish assets."""
        for policy in self.release_policies():
            jobs = installer.release(policy)["jobs"]
            gate = jobs["gate"]
            expected = ["prepare", "checks", "build"]
            if "proven" in jobs:
                expected.append("proven")
            self.assertEqual(gate["needs"], expected)
            self.assertIn("always()", gate["if"])
            for publication in ("candidate", "final"):
                if publication in jobs:
                    self.assertIn("gate", jobs[publication]["needs"])
                    self.assertIn("!cancelled()", jobs[publication]["if"])
                    self.assertIn("needs.gate.result == 'success'", jobs[publication]["if"])
            for dependency in gate["needs"]:
                for result in ("success", "failure", "cancelled", "skipped"):
                    with self.subTest(
                        policy=policy, dependency=dependency, result=result
                    ):
                        results = {
                            name: {"result": "success"} for name in gate["needs"]
                        }
                        results[dependency]["result"] = result
                        checked = subprocess.run(
                            ["bash", "-e", "-c", next(step["run"] for step in gate["steps"] if "run" in step)],
                            env=dict(os.environ, RESULTS=json.dumps(results)),
                            check=False,
                            capture_output=True,
                            text=True,
                        )
                        self.assertEqual(checked.returncode == 0, result == "success")

    def test_publication_secret_is_confined_to_gated_publishing_steps(self):
        """The extra credential cannot reach preparation, builds or validators."""
        for versioned in (False, True):
            policy = dict(self.policy, publication_token_secret="BOT_PAT")
            if versioned:
                policy["versioning"] = {
                    "schema": 1,
                    "promotion": "final-build",
                    "files": [{"path": "version", "format": "text"}],
                }
            workflow = installer.release(policy)
            selected = []
            for name, job in workflow["jobs"].items():
                for step in job.get("steps", []):
                    if "secrets.BOT_PAT" in json.dumps(step):
                        selected.append(name)
                        self.assertIn(name, {"candidate", "stable", "final"})
                        self.assertEqual(
                            step["env"]["RELEASE_REQUIRE_WORKFLOW_SCOPE"], "true"
                        )
                        self.assertIn("release_", step["run"])
                if name not in {"candidate", "stable", "final"}:
                    self.assertNotIn("secrets.BOT_PAT", json.dumps(job))
            self.assertEqual(
                set(selected),
                (
                    {"candidate", "stable", "final"}
                    if versioned
                    else {"candidate", "stable"}
                ),
            )
            self.assertEqual(workflow["jobs"]["stable"]["environment"], "release")

    def test_only_explicit_no_publication_skips_required_promotion_evidence(self):
        """Missing publisher output must still require real evidence, never skip it."""
        for versioned in (False, True):
            policy = dict(self.policy)
            if versioned:
                policy["versioning"] = {
                    "schema": 1,
                    "promotion": "final-build",
                    "files": [{"path": "version", "format": "text"}],
                }
            jobs = installer.release(policy)["jobs"]
            for name in ["candidate", "final"] if versioned else ["candidate"]:
                steps = jobs[name]["steps"]
                publication = next(
                    step for step in steps if step.get("id") == "publication"
                )
                self.assertIn("release_", publication["run"])
                evidence = steps[-1]
                self.assertEqual(
                    evidence["if"],
                    (
                        "${{ steps.publication.outputs.status != 'superseded' && "
                        "steps.publication.outputs.status != 'reused' }}"
                        if versioned
                        else "${{ steps.publication.outputs.status != 'superseded' }}"
                    ),
                )
                self.assertEqual(evidence["with"]["if-no-files-found"], "error")
                self.assertEqual(
                    evidence["with"]["path"], ".release-evidence/release-manifest.json"
                )

    def test_publication_secret_requires_explicit_safe_policy_opt_in(self):
        """Reject expression injection, missing names and GitHub-reserved secrets."""
        default = installer.release(self.policy)
        self.assertNotIn("RELEASE_REQUIRE_WORKFLOW_SCOPE", json.dumps(default))
        for name in (None, "", "GITHUB_TOKEN", "BAD-NAME", "BOT_PAT }}", ["BOT_PAT"]):
            with self.subTest(name=name), self.assertRaises(ValueError):
                installer.release(dict(self.policy, publication_token_secret=name))
        with self.assertRaises(ValueError):
            installer.publication_token_env(
                {"mode": "validation-only", "publication_token_secret": "BOT_PAT"}
            )

    def test_build_secrets_are_explicit_and_validated(self):
        """Never inherit unrelated deployment or operator credentials."""
        policy = dict(self.policy, build_secrets=["SIGNING_KEY"])
        self.assertEqual(
            installer.release(policy)["jobs"]["build"]["secrets"],
            {"SIGNING_KEY": "${{ secrets.SIGNING_KEY }}"},
        )
        for names in ("inherit", ["BAD-NAME"], ["A", "A"], [None], ["GITHUB_TOKEN"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                installer.release(dict(self.policy, build_secrets=names))

    def test_build_secrets_must_match_the_callee(self):
        """Changing signing inputs requires updating both ends of the contract."""
        workflow = """'on':
  workflow_call:
    secrets:
      SIGNING_KEY:
        required: false
jobs:
  build:
    steps:
      - env:
          SIGNING_KEY: ${{ secrets.SIGNING_KEY }}
        run: echo build
"""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / ".github/workflows/release-build.yml"
            path.parent.mkdir(parents=True)
            path.write_text(workflow)
            policy = dict(self.policy, build_secrets=["SIGNING_KEY"])
            installer.validate_build_secrets(root, policy)
            for names in ([], ["SIGNING_KEY", "UNUSED"]):
                with self.subTest(names=names), self.assertRaises(ValueError):
                    installer.validate_build_secrets(
                        root, dict(policy, build_secrets=names)
                    )
            path.write_text(
                workflow.replace("secrets.SIGNING_KEY", "secrets['SIGNING_KEY']")
            )
            with self.assertRaises(ValueError):
                installer.validate_build_secrets(root, policy)

    def test_pr_and_queue_have_aggregate_gate(self):
        """Keep the required aggregate executable after dependency cancellation."""
        result = installer.quality(self.policy)
        self.assertIn("pull_request", result["on"])
        self.assertIn("merge_group", result["on"])
        self.assertEqual(result["jobs"]["gate"]["name"], "CI gate")
        self.assertEqual(result["jobs"]["gate"]["if"], "${{ always() }}")

    def test_toolkit_self_release_keeps_generated_queue(self):
        """The checked-in publisher must retain the generated bounded queue."""
        policy = json.loads((installer.ROOT / installer.POLICY_FILE).read_text())
        workflow = installer.yaml.load(
            (installer.ROOT / ".github/workflows/release-pipeline.yml").read_text(),
            Loader=installer.WorkflowLoader,
        )
        self.assertEqual(workflow["concurrency"], installer.release(policy)["concurrency"])

    def test_toolkit_self_release_uses_original_tests_without_exported_copies(self):
        """Self qualification keeps full tests and dependencies without duplication."""
        files = installer.render(installer.ROOT)
        self.assertFalse(any(name.startswith(".github/release-tests/") for name in files))
        workflow = installer.yaml.load(files[".github/workflows/quality-gate.yml"], Loader=installer.yaml.BaseLoader)
        commands = [step.get("run", "") for step in workflow["jobs"]["release-contracts"]["steps"]]
        self.assertIn("python3 -m unittest discover -s tests -p 'test_*.py' -v", commands)
        self.assertTrue(any("--require-hashes --only-binary=:all: -r .github/requirements-generator.txt" in command
                            for command in commands))
        self.assertTrue(any("-r tools/secret_control/requirements-github-lock.txt" in command
                            for command in commands))
        setup_uv = [step for step in workflow["jobs"]["release-contracts"]["steps"]
                    if step.get("uses", "").startswith("astral-sh/setup-uv@")]
        self.assertEqual(len(setup_uv), 1)
        self.assertEqual(setup_uv[0]["uses"], installer.ACTION_REFS["astral-sh/setup-uv"])
        self.assertEqual(setup_uv[0]["with"], {"version": "0.13.4"})
        consumer = installer.release_contract_job(self.policy, None)
        self.assertFalse(any(step.get("uses", "").startswith("astral-sh/setup-uv@")
                             for step in consumer["steps"]))
        commands = [step.get("run", "") for step in consumer["steps"]]
        self.assertIn("python3 -m unittest discover -s .github/release-tests -p 'test_*.py' -v", commands)
        self.assertTrue(any(installer.CONTRACT_REQUIREMENTS in command for command in commands))
        self.assertFalse(any("requirements-github-lock.txt" in command for command in commands))

    def test_toolkit_quality_runs_python_discovery_once_and_keeps_ruff(self):
        files = installer.render(installer.ROOT)
        quality = installer.yaml.load(files[".github/workflows/quality-gate.yml"], Loader=installer.WorkflowLoader)
        adapter_path = ".github/workflows/contract-tests.yml"
        adapter = installer.yaml.load((installer.ROOT / adapter_path).read_text(), Loader=installer.WorkflowLoader)
        contracts = next(job for job in quality["jobs"].values() if job.get("uses") == f"./{adapter_path}")
        release = quality["jobs"]["release-contracts"]
        self.assertEqual(contracts["if"], release["if"])
        self.assertIn("release-contracts", quality["jobs"]["gate"]["needs"])
        lint = adapter["jobs"]["python-typecheck-contract"]
        self.assertEqual(lint["name"], "Workflow contracts")
        self.assertIn("python3 -m ruff check --config ruff.toml .", [step.get("run") for step in lint["steps"]])
        suite = "unittest discover -s tests -p 'test_*.py'"
        self.assertEqual(sum(suite in step.get("run", "") for job in (release, lint) for step in job["steps"]), 1)

    def test_exported_workflow_tests_run_without_the_generator(self):
        """A consumer's mandatory regression suite is self-contained after rendering."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shutil.copytree(installer.ROOT / ".github/workflows", root / ".github/workflows")
            policy = json.loads((installer.ROOT / ".release-policy.json").read_bytes())
            policy["repository"] = "owner/consumer"
            (root / ".release-policy.json").write_text(json.dumps(policy), encoding="utf-8")
            shutil.copyfile(installer.ROOT / ".github/fuzz.json", root / ".github/fuzz.json")
            files = installer.render(root)
            for name in ("test_release_control.py", "test_github_missing_status.py",
                         "test_version_plan.py", "test_versioned_release.py",
                         "test_release_create.py"):
                self.assertIn(".github/release-tests/" + name, tuple(files))
            pagination_test = ".github/release-tests/test_github_missing_status.py"
            rendered = subprocess.run(
                [sys.executable, str(installer.ROOT / "scripts/install_release.py"),
                 str(root)],
                cwd=installer.ROOT,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(rendered.returncode, 0, rendered.stdout + rendered.stderr)
            self.assertEqual(
                (root / pagination_test).read_bytes(),
                files[pagination_test].encode("utf-8"),
            )
            self.assertEqual(
                files[pagination_test],
                installer.consumer_python(
                    (installer.ROOT / "tests/test_github_http_transport.py").read_text()
                ),
            )
            run = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s",
                 ".github/workflow-tests", "-p", "test_*.py", "-v"],
                cwd=root, capture_output=True, text=True, check=False,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            # Assert that the exported safety contracts actually ran without
            # tying self-containment to the suite's evolving test count.
            self.assertIn("test_duplicate_top_level_and_nested_keys_are_rejected", run.stderr)
            self.assertIn("test_docker_actions_require_full_content_digest", run.stderr)
            # Exercise the new transport tests with only the generated consumer
            # bundle on sys.path, including its adapted lifecycle dependencies.
            check = subprocess.run(
                [sys.executable, str(installer.ROOT / "scripts/install_release.py"),
                 str(root), "--check"],
                cwd=installer.ROOT,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            generated_pagination = root / pagination_test
            original_bytes = generated_pagination.read_bytes()
            crlf_bytes = original_bytes.replace(b"\n", b"\r\n")
            self.assertNotEqual(original_bytes, crlf_bytes)
            generated_pagination.write_bytes(crlf_bytes)
            newline_checkout = subprocess.run(
                [sys.executable, str(installer.ROOT / "scripts/install_release.py"),
                 str(root), "--check"],
                cwd=installer.ROOT,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                newline_checkout.returncode, 0,
                newline_checkout.stdout + newline_checkout.stderr,
            )
            generated_pagination.write_bytes(original_bytes)
            generated_pagination.write_text(
                generated_pagination.read_text().replace("paged_wire", "page_wire", 1)
            )
            drift = subprocess.run(
                [sys.executable, str(installer.ROOT / "scripts/install_release.py"),
                 str(root), "--check"],
                cwd=installer.ROOT,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(drift.returncode, 0)
            self.assertIn(pagination_test, drift.stderr)
            created = subprocess.run(
                [sys.executable, "-B", "-m", "unittest", "discover", "-s",
                 ".github/release-tests", "-p", "test_release_create.py", "-v"],
                cwd=root, capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(created.returncode, 0, created.stdout + created.stderr)
            self.assertIn("test_only_typed_ambiguous_responses", created.stderr)
            self.assertIn("test_full_page_without_link_requires_an_extra_page", created.stderr)
            self.assertIn("test_fresh_nonce_strict_current_attempt_and_consumed_ledger", created.stderr)
        steps = installer.quality(dict(self.policy, single_entry_ci=True))[
            "jobs"
        ]["workflow-contracts"]["steps"]
        self.assertTrue(any(".github/workflow-tests" in step.get("run", "")
                            for step in steps))

    def test_versioned_renderer_fixes_plan_before_build_and_protects_final_acceptance(
        self,
    ):
        """Freeze the release identity before compilation and gate final publication."""
        policy = dict(
            self.policy,
            mode="release",
            versioning={
                "schema": 1,
                "promotion": "final-build",
                "files": [{"path": "version", "format": "text"}],
            },
        )
        workflow = installer.release(policy)
        jobs = workflow["jobs"]
        self.assertEqual(
            jobs["prepare"]["permissions"], {"contents": "write", "actions": "read"}
        )
        self.assertIn(
            "release_versioned.py prepare", jobs["prepare"]["steps"][-2]["run"]
        )
        upload = jobs["prepare"]["steps"][-1]
        self.assertEqual(upload["with"]["path"], ".release-plan.json")
        self.assertTrue(upload["with"]["include-hidden-files"])
        self.assertEqual(
            jobs["build"]["with"]["release_plan_artifact"],
            "${{ needs.prepare.outputs.plan_artifact }}",
        )
        self.assertIn("gate", jobs["final"]["needs"])
        self.assertEqual(jobs["final"]["environment"], "release")
        self.assertIn("build == 'true'", jobs["final"]["if"])
        self.assertIn("build == 'false'", jobs["stable"]["if"])
        setup_python = next(
            step for step in jobs["stable"]["steps"]
            if step.get("uses", "").startswith("actions/setup-python@")
        )
        self.assertEqual(setup_python["with"]["python-version"], "3.13")
        self.assertNotIn("environment", jobs["candidate"])
        self.assertTrue(
            any(
                "release_versioned.py publish" in step.get("run", "")
                for step in jobs["final"]["steps"]
            )
        )

    def test_legacy_renderer_does_not_gain_version_mutation_or_final_rebuild(self):
        """Preserve the existing byte-promotion workflow for legacy policies."""
        workflow = installer.release(self.policy)
        self.assertNotIn("final", workflow["jobs"])
        self.assertNotIn("permissions", workflow["jobs"]["prepare"])
        self.assertNotIn("release_plan_artifact", workflow["jobs"]["build"]["with"])
        self.assertTrue(
            any(
                "release_control.py promote" in step.get("run", "")
                for step in workflow["jobs"]["stable"]["steps"]
            )
        )
        setup_python = next(
            step for step in workflow["jobs"]["stable"]["steps"]
            if step.get("uses", "").startswith("actions/setup-python@")
        )
        self.assertEqual(setup_python["with"]["python-version"], "3.13")
        self.assertFalse(
            any(
                "version_plan" in step.get("run", "")
                for job in workflow["jobs"].values()
                for step in job.get("steps", [])
            )
        )

    def test_versioned_build_adapter_requires_saved_plan_input(self):
        """Reject an incompatible reusable API before generating an invalid workflow."""
        policy = dict(
            self.policy,
            mode="release",
            versioning={
                "schema": 1,
                "promotion": "final-build",
                "files": [{"path": "version", "format": "text"}],
            },
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            for name in self.policy["validation_workflows"]:
                (workflows / name).write_text(
                    installer.dump({"on": {"workflow_call": {}}, "jobs": {}}),
                    encoding="utf-8",
                )
            for declaration in (
                None,
                {},
                {"type": "string"},
                {"type": "string", "required": False},
                {"type": "boolean", "required": True},
                {"type": "number", "required": True},
            ):
                with self.subTest(declaration=declaration):
                    inputs = {
                        "version": {"type": "string"},
                        "channel": {"type": "string"},
                    }
                    if declaration is not None:
                        inputs["release_plan_artifact"] = declaration
                    (workflows / "release-build.yml").write_text(
                        installer.dump(
                            {"on": {"workflow_call": {"inputs": inputs}}, "jobs": {}}
                        ),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(ValueError, "required string"):
                        installer.validate_workflow_adapters(root, policy)
                    installer.validate_workflow_adapters(root, self.policy)
            (workflows / "release-build.yml").write_text(
                installer.dump(
                    {
                        "on": {
                            "workflow_call": {
                                "inputs": {
                                    "release_plan_artifact": {
                                        "type": "string",
                                        "required": True,
                                    }
                                }
                            }
                        },
                        "jobs": {},
                    }
                ),
                encoding="utf-8",
            )
            installer.validate_workflow_adapters(root, policy)

    def test_committed_source_version_gate_is_only_added_for_opted_in_policies(self):
        """Only opted-in policies promise consistent declared source versions."""
        versioned = dict(
            self.policy,
            mode="release",
            versioning={
                "schema": 1,
                "promotion": "promote-bytes",
                "files": [{"path": "version", "format": "text"}],
            },
        )
        steps = installer.quality(versioned)["jobs"]["release-contracts"]["steps"]
        self.assertTrue(
            any(
                step.get("run") == "python3 scripts/version_plan.py check-base"
                for step in steps
            )
        )
        plain_steps = installer.quality(self.policy)["jobs"]["release-contracts"][
            "steps"
        ]
        self.assertFalse(
            any("version_plan" in step.get("run", "") for step in plain_steps)
        )

    def test_private_validation_uses_free_permissions_and_opt_in_nightly(self):
        """Private checks require no Code Security write scope or paid environment."""
        workflow = installer.quality(
            dict(self.policy, mode="validation-only", visibility="private")
        )
        for job in workflow["jobs"].values():
            self.assertNotIn("environment", job)
            self.assertNotIn("security-events", job.get("permissions", {}))
            self.assertIn("github.event_name != 'schedule'", job["if"])
            self.assertIn("NIGHTLY_CHECKS_ENABLED", job["if"])
        self.assertIn("always()", workflow["jobs"]["gate"]["if"])
        self.assertIn("workflow_dispatch", workflow["on"])

    def test_private_release_cannot_inherit_public_paid_environment_adapter(self):
        """A future private application needs an explicit supported approval adapter."""
        with self.assertRaisesRegex(ValueError, "manual approval adapter"):
            installer.validate_policy(
                Path("."), dict(self.policy, visibility="private")
            )

    def test_recursion_and_empty_checks_rejected(self):
        """Reject missing validators and unsafe recursive workflow references."""
        for workflows in [[], ["quality-gate.yml"], ["../ci.yml"]]:
            with self.assertRaises(ValueError):
                installer.quality(dict(self.policy, validation_workflows=workflows))

    def test_nightly_is_staggered_and_retained_evidence(self):
        """Retain hidden provenance artifacts and stagger scheduled fleet builds."""
        workflow = installer.release(self.policy)
        self.assertNotEqual(workflow["on"]["schedule"][0]["cron"].split()[0], "0")
        upload = workflow["jobs"]["candidate"]["steps"][-1]["with"]
        self.assertTrue(upload["include-hidden-files"])
        self.assertEqual(upload["name"], "release-evidence")
        self.assertEqual(upload["retention-days"], 90)

    def test_reviewed_daily_schedule_is_preserved_during_rollout(self):
        """Updating generated CI must not move an explicitly retained nightly slot."""
        policy = dict(self.policy, nightly_cron="52 5 * * *")
        self.assertEqual(
            installer.release(policy)["on"]["schedule"], [{"cron": "52 5 * * *"}]
        )
        validation = dict(policy, mode="validation-only")
        self.assertEqual(
            installer.quality(validation)["on"]["schedule"], [{"cron": "52 5 * * *"}]
        )
        for value in (
            None,
            "",
            "60 5 * * *",
            "52 24 * * *",
            "0 0 * * 1",
            "* * * * *",
            "0 0 * * *\n",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                installer.schedule(dict(self.policy, nightly_cron=value))

    def test_validation_only_rejects_stale_release_pipeline(self):
        """Reject a leftover publication workflow when the policy forbids releases."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".release-policy.json").write_text(
                json.dumps(dict(self.policy, mode="validation-only"))
            )
            workflow = root / ".github/workflows/release-pipeline.yml"
            workflow.parent.mkdir(parents=True)
            workflow.write_text("name: leftover publisher\n")
            with self.assertRaisesRegex(ValueError, "stale release-pipeline"):
                installer.render(root)

    def test_stale_pipeline_cannot_run_after_policy_disables_releases(self):
        """Stop a stale nightly workflow before it emits publication metadata."""
        script = installer.release(self.policy)["jobs"]["prepare"]["steps"][-1]["run"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            event = root / "event.json"
            event.write_text(
                json.dumps(
                    {
                        "repository": {"default_branch": "main"},
                        "inputs": {"channel": "nightly"},
                    }
                )
            )
            (root / ".release-policy.json").write_text(
                json.dumps(dict(self.policy, mode="validation-only"))
            )
            output = root / "output"
            result = subprocess.run(
                ["bash", "-e", "-c", script],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
                env=dict(
                    os.environ,
                    GITHUB_EVENT_PATH=str(event),
                    GITHUB_REF="refs/heads/main",
                    GITHUB_EVENT_NAME="workflow_dispatch",
                    GITHUB_OUTPUT=str(output),
                ),
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not permit releases", result.stderr)
            self.assertFalse(output.exists())


class StatedBaseTest(unittest.TestCase):
    """A stated base is taken only when this tree's own version file corroborates it."""

    def setUp(self):
        root = str(SCRIPTS.parent)
        if root not in sys.path:
            sys.path.insert(0, root)
        self.release = import_module("scripts.release")
        self.config = {"version_file": "SOURCE_VERSION"}
        self.committed = (SCRIPTS.parent / "SOURCE_VERSION").read_text().strip()

    def test_a_corroborated_statement_is_taken(self):
        with mock.patch.dict(os.environ, {"TOOLKIT_RELEASE_BASE": self.committed}):
            self.assertEqual(self.release.stated_base(self.config), self.committed)

    def test_a_statement_this_tree_does_not_corroborate_is_refused(self):
        with mock.patch.dict(os.environ, {"TOOLKIT_RELEASE_BASE": "9.9.9"}):
            self.assertIsNone(self.release.stated_base(self.config))

    def test_no_statement_and_no_version_file_state_nothing(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(self.release.stated_base(self.config))
        with mock.patch.dict(os.environ, {"TOOLKIT_RELEASE_BASE": self.committed}):
            self.assertIsNone(self.release.stated_base({}))


if __name__ == "__main__":
    unittest.main()
