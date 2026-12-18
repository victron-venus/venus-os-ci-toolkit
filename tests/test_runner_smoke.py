"""Smoke must prove the pool the repository is pointed at, not one node fact."""

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
DETECTOR = importlib.util.spec_from_file_location(
    "runner_smoke", ROOT / "scripts/runner_smoke.py"
)
smoke = importlib.util.module_from_spec(DETECTOR)
DETECTOR.loader.exec_module(smoke)

RENDERER = importlib.util.spec_from_file_location(
    "render_runner_smoke", ROOT / "scripts/render_runner_smoke.py"
)
renderer = importlib.util.module_from_spec(RENDERER)
RENDERER.loader.exec_module(renderer)

DIGEST = "d" * 64
BOUNDED = {
    "NanoCpus": 250000000,
    "Memory": 33554432,
    "PidsLimit": 32,
    "NetworkMode": "none",
    "ReadonlyRootfs": True,
    "CapDrop": ["ALL"],
    "SecurityOpt": ["no-new-privileges"],
}


def worker(fingerprint=DIGEST, missing=()):
    """The accepted worker image payload as a healthy job reports it."""
    return {
        path: {
            "present": path not in missing,
            # The guard CA is a certificate; only the entry points are executable.
            "executable": path not in missing and path != smoke.GUARD_CA,
            **({"sha256": fingerprint, "bytes": 64} if path not in missing else {}),
        }
        for path in smoke.WORKER_FILES
    }


def facts(pool, **overrides):
    """Facts one pool reports from inside a job."""
    base = {
        "system": "Linux",
        "architecture": "x86_64",
        "kernel": "5.15.0-203-generic",
        "uid": 1001,
        "hostname": "runner-1",
        "runner_name": "runner-1",
        "runner_environment": "self-hosted",
        "service_account_token": False,
        "docker": None,
        "docker_error": "no docker executable on PATH",
        "worker": worker(),
    }
    if pool == "github-hosted":
        base.update(runner_environment="github-hosted", runner_name="GitHub Actions 2",
                    hostname="fv-az123", docker={"OSType": "linux",
                                                 "Architecture": "x86_64",
                                                 "ServerVersion": "28.0.0"})
    elif pool == "arc":
        base.update(kernel="4.4.0-gvisor", runner_name="private-55cb765af2cd-merged-runner-ab1cd",
                    hostname="private-55cb765af2cd-merged-runner-ab1cd",
                    docker={"OSType": "linux", "Architecture": "x86_64",
                            "ServerVersion": "28.0.0"})
    elif pool == "broker":
        base.update(runner_name="jit-broker-42", hostname="jit-4242",
                    service_account_token=False, worker=worker())
    elif pool == "cloud":
        base.update(runner_name="runcloud-01", hostname="runcloud-01",
                    docker={"OSType": "linux", "Architecture": "x86_64",
                            "ServerVersion": "28.0.0"})
    base.update(overrides)
    return base


class FakeDocker:
    """Answer the bounded-container probes without a daemon."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout=120):
        self.calls.append(list(argv))
        if argv[:2] == ["docker", "create"]:
            return ""
        if argv[:2] == ["docker", "inspect"] and "--format" not in argv:
            return json.dumps([{"HostConfig": BOUNDED}])
        if argv[:2] == ["docker", "inspect"]:
            return "0"
        if argv[:2] == ["docker", "start"]:
            return "x86_64"
        if argv[:2] == ["docker", "rm"]:
            return ""
        raise AssertionError("Unexpected Docker call: " + " ".join(argv))


class NativeDocker(FakeDocker):
    """Answer the bounded-container probes on a native arm64 pool."""

    def __call__(self, argv, timeout=120):
        if argv[:2] == ["docker", "start"]:
            self.calls.append(list(argv))
            return "aarch64"
        return super().__call__(argv, timeout)


class DeclaredPoolTests(unittest.TestCase):
    """The dispatch labels are the pool declaration."""

    def test_each_pool_own_label_shape_is_recognized(self):
        for labels, pool in (
            (["ubuntu-latest"], "github-hosted"),
            (["private-55cb765af2cd-ci"], "arc"),
            (["self-hosted", "jit-automation-house-fiber-atlas"], "broker"),
            (["self-hosted", "runcloud-standard-4"], "cloud"),
        ):
            with self.subTest(pool=pool):
                declared, _ = smoke.declared_pool(labels)
                self.assertEqual(declared, pool)

    def test_a_label_that_names_no_pool_is_a_refusal_not_a_default(self):
        for labels in ([], ["self-hosted"], ["private-runner-not-configured"]):
            with self.subTest(labels=labels):
                declared, reason = smoke.declared_pool(labels)
                self.assertIsNone(declared)
                self.assertTrue(reason)

    def test_labels_naming_two_pools_are_refused(self):
        declared, reason = smoke.declared_pool(["private-55cb765af2cd-ci", "jit-pilot-ci"])
        self.assertIsNone(declared)
        self.assertIn("more than one pool", reason)


class ObservedPoolTests(unittest.TestCase):
    """Facts from inside the job name the pool that answered."""

    def test_each_pool_is_observed_from_its_own_evidence(self):
        for pool in ("github-hosted", "arc", "broker", "cloud"):
            with self.subTest(pool=pool):
                observed, _ = smoke.observed_pool(facts(pool))
                self.assertEqual(observed, pool)

    def test_a_cloud_class_name_is_observed_without_a_docker_daemon(self):
        # The homelab and OCI lanes say what they are in the scale-set name and
        # publish no daemon; the class is identity, not Docker.
        observed, reason = smoke.observed_pool(
            facts("cloud", runner_name="runcloud-arm64-h7-runner-k9x2p",
                  hostname="runcloud-arm64-h7-runner-k9x2p", docker=None,
                  docker_error="no daemon"))
        self.assertEqual(observed, "cloud")
        self.assertIn("cloud-class scale-set name", reason)

    def test_an_unsandboxed_lane_is_not_read_as_a_sandbox(self):
        evidence = smoke.evaluate(
            ["self-hosted", "runcloud-arm64-h7"],
            facts("cloud", runner_name="runcloud-arm64-h7-runner-k9x2p",
                  hostname="runcloud-arm64-h7-runner-k9x2p", kernel="5.15.0-1081-oracle",
                  architecture="aarch64", docker=None, docker_error="no daemon"),
            profile="arm64", requires_docker=False,
        )
        self.assertTrue(evidence["passed"], evidence.get("error"))
        self.assertEqual(evidence["observed_pool"], "cloud")

    def test_an_unknown_host_names_no_pool(self):
        observed, reason = smoke.observed_pool(
            facts("cloud", runner_name="ops-runner-7", hostname="ops-7",
                  docker=None, docker_error="no daemon"))
        self.assertIsNone(observed)
        self.assertIn("neither", reason)

    def test_an_unrecognized_runner_environment_is_refused(self):
        observed, reason = smoke.observed_pool(facts("cloud", runner_environment=""))
        self.assertIsNone(observed)
        self.assertIn("neither github-hosted nor self-hosted", reason)


class VerdictTests(unittest.TestCase):
    """A pool must both match its declaration and satisfy its contract."""

    def test_broker_pool_proves_identity_and_image_without_docker(self):
        evidence = smoke.evaluate(
            ["self-hosted", "jit-automation-house-fiber-atlas"], facts("broker"),
            requires_docker=False, run=FakeDocker(), run_id="1",
        )
        self.assertTrue(evidence["passed"], evidence.get("error"))
        self.assertEqual(evidence["observed_pool"], "broker")
        names = [item["name"] for item in evidence["checks"]]
        self.assertIn("runner is registered by the broker (jit- runner prefix)", names)
        self.assertIn("accepted worker image payload is present", names)
        self.assertIn("broker pool publishes no Docker daemon", names)

    def test_a_docker_dependent_repository_cannot_move_to_the_broker(self):
        evidence = smoke.evaluate(
            ["jit-automation-house-fiber-atlas"], facts("broker"),
            requires_docker=True, run=FakeDocker(),
        )
        self.assertFalse(evidence["passed"])
        self.assertIn("needs Docker; the broker pool publishes no Docker", evidence["error"])

    def test_the_sandboxed_pool_must_still_be_a_gvisor_sandbox(self):
        evidence = smoke.evaluate(
            ["private-55cb765af2cd-ci"], facts("arc"), run=FakeDocker(),
        )
        self.assertTrue(evidence["passed"], evidence.get("error"))
        self.assertIn("bounded Docker command completed natively",
                      [item["name"] for item in evidence["checks"]])

    def test_the_arm64_arc_profile_is_proved_by_its_own_naming_and_native_kernel(self):
        evidence = smoke.evaluate(
            ["private-9f95fd05bbfc-arm64"],
            facts("arc", architecture="aarch64", kernel="5.15.0-1081-oracle",
                  runner_name="private-9f95fd05bbfc-arm64-runner-k9x2p",
                  hostname="private-9f95fd05bbfc-arm64-runner-k9x2p",
                  docker={"OSType": "linux", "Architecture": "aarch64",
                          "ServerVersion": "28.0.0"}),
            profile="arm64", run=NativeDocker(), requires_docker=True,
        )
        self.assertTrue(evidence["passed"], evidence.get("error"))
        self.assertEqual(evidence["observed_pool"], "arc")
        self.assertIn("arm64 pool runs its native kernel, not a gVisor sandbox",
                      [item["name"] for item in evidence["checks"]])

    def test_labels_pointing_at_one_pool_and_arriving_at_another_fail_first(self):
        evidence = smoke.evaluate(
            ["private-55cb765af2cd-ci"], facts("broker"), requires_docker=False,
            run=FakeDocker(),
        )
        self.assertFalse(evidence["passed"])
        self.assertEqual(evidence["declared_pool"], "arc")
        self.assertEqual(evidence["observed_pool"], "broker")
        self.assertIn("observed pool is the pool the dispatch asked for", evidence["error"])

    def test_an_arc_pool_that_lost_its_sandbox_is_not_a_pass(self):
        evidence = smoke.evaluate(
            ["private-55cb765af2cd-ci"],
            facts("arc", kernel="5.15.0-203-generic"), run=FakeDocker(),
        )
        self.assertFalse(evidence["passed"])

    def test_a_worker_image_entry_point_that_is_not_executable_fails(self):
        evidence = smoke.evaluate(
            ["jit-pilot-ci"],
            facts("broker", worker=worker(missing=()) | {
                smoke.WORKER_FILES[1]: {"present": True, "executable": False}}),
            requires_docker=False, run=FakeDocker(),
        )
        self.assertFalse(evidence["passed"])
        self.assertIn("accepted worker image entry points are executable",
                      evidence["error"])

    def test_a_worker_image_without_its_guard_ca_fails(self):
        evidence = smoke.evaluate(
            ["jit-pilot-ci"], facts("broker", worker=worker(missing=(smoke.GUARD_CA,))),
            requires_docker=False, run=FakeDocker(),
        )
        self.assertFalse(evidence["passed"])
        self.assertIn("accepted worker image payload is present", evidence["error"])

    def test_an_unrecognized_label_shape_needs_an_explicit_pool_declaration(self):
        refused = smoke.evaluate(["ops-runner-7"], facts("cloud"), run=FakeDocker())
        declared = smoke.evaluate(
            ["ops-runner-7"], facts("cloud"), pool_override="cloud", run=FakeDocker(),
        )
        self.assertFalse(refused["passed"])
        self.assertTrue(declared["passed"], declared.get("error"))

    def test_an_unknown_pool_override_is_rejected(self):
        observed = facts("broker")
        with self.assertRaises(ValueError):
            smoke.evaluate(["jit-pilot-ci"], observed, pool_override="metal")

    def test_a_public_hosted_runner_passes_without_a_private_pool(self):
        evidence = smoke.evaluate(["ubuntu-latest"], facts("github-hosted"),
                                  run=FakeDocker())
        self.assertTrue(evidence["passed"], evidence.get("error"))


class EvidenceTests(unittest.TestCase):
    """The evidence file and the run summary must survive a failed run."""

    def test_main_writes_evidence_and_fails_when_the_pool_does_not_match(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / smoke.EVIDENCE
            summary = Path(directory) / "summary.md"
            environment = {
                "SMOKE_REQUESTED_LABELS": '["private-55cb765af2cd-ci"]',
                "SMOKE_PROFILE": "ci",
                "GITHUB_STEP_SUMMARY": str(summary),
                "GITHUB_RUN_ID": "1234",
                "GITHUB_RUN_ATTEMPT": "1",
            }
            printed = io.StringIO()
            with (
                patch.dict(os.environ, environment, clear=False),
                patch.object(smoke, "observe", return_value=facts("broker")),
                patch.object(smoke, "EVIDENCE", str(output)),
                # The detector states its failure as a workflow command on stdout, and
                # the runner parses those out of whatever the step wrote: a test that
                # asserts the failure must not hand the run a `::error::` annotation of
                # its own fabrication, so the detector's output is read here instead.
                contextlib.redirect_stdout(printed),
            ):
                code = smoke.main([])
            evidence = json.loads(output.read_text())
            self.assertEqual(code, 1)
            self.assertFalse(evidence["passed"])
            self.assertEqual(evidence["run_id"], "1234")
            self.assertIn("observed pool is the pool the dispatch asked for",
                          evidence["error"])
            self.assertIn("Verdict | failed", summary.read_text())
            self.assertIn("::error::observed pool is the pool the dispatch asked for",
                          printed.getvalue())

    def test_a_configuration_error_still_publishes_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / smoke.EVIDENCE
            printed = io.StringIO()
            with (
                patch.dict(os.environ, {"SMOKE_PROFILE": "s390x"}, clear=False),
                patch.object(smoke, "EVIDENCE", str(output)),
                contextlib.redirect_stdout(printed),
            ):
                code = smoke.main([])
            evidence = json.loads(output.read_text())
            self.assertEqual(code, 1)
            self.assertFalse(evidence["passed"])
            self.assertIn("Unsupported smoke profile", evidence["error"])
            self.assertIn("::error::Unsupported smoke profile: s390x", printed.getvalue())


class RenderedWorkflowTests(unittest.TestCase):
    """The checked-in workflow is the detector, routed by the reviewed selection."""

    def workflow(self):
        return yaml.load(renderer.TARGET.read_text(), Loader=yaml.BaseLoader)

    def test_checked_in_workflow_matches_the_generator(self):
        self.assertEqual(renderer.TARGET.read_text(),
                         renderer.render(renderer.SOURCE.read_text()))

    def test_embedded_detector_is_byte_identical_to_the_source(self):
        document = yaml.load(renderer.TARGET.read_text(), Loader=yaml.SafeLoader)
        lines = document["jobs"]["smoke"]["steps"][1]["run"].splitlines()
        start = lines.index(
            "cat > \"$RUNNER_TEMP/runner_smoke.py\" <<'" + renderer.DELIMITER + "'")
        end = lines.index(renderer.DELIMITER)
        self.assertEqual("\n".join(lines[start + 1:end]) + "\n",
                         renderer.SOURCE.read_text())
        compile("\n".join(lines[start + 1:end]) + "\n", "runner_smoke.py", "exec")

    def test_runs_on_is_the_reviewed_selection_over_the_explicit_input(self):
        job = self.workflow()["jobs"]["smoke"]
        self.assertEqual(job["runs-on"],
                         "${{ fromJSON(" + renderer.selection() + ") }}")
        self.assertEqual(job["steps"][1]["env"]["SMOKE_REQUESTED_LABELS"],
                         "${{ " + renderer.selection() + " }}")

    def test_the_declaration_is_required_by_the_contract_inputs(self):
        document = self.workflow()
        inputs = document["on"]["workflow_call"]["inputs"]
        self.assertEqual(sorted(inputs),
                         ["pool", "profile", "requires-docker", "runner-labels"])
        self.assertEqual(inputs["requires-docker"]["default"], "true")
        self.assertEqual(document["jobs"]["smoke"]["steps"][-1]["if"],
                         "${{ always() }}")


if __name__ == "__main__":
    unittest.main()
