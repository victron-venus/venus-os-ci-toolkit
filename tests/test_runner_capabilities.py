"""Hold the ladder to the capability table, and the table to what was verified."""

import importlib.util
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


caps = load("runner_capabilities", "scripts/runner_capabilities.py")
LADDER = ROOT / ".github/workflows/runner-ladder.yml"


class TableTests(unittest.TestCase):
    def test_every_tier_declares_the_four_facts(self):
        self.assertEqual(sorted(caps.CAPABILITIES), sorted(caps.TIERS))
        for tier, capability in caps.CAPABILITIES.items():
            self.assertIn("os", capability, tier)
            self.assertIn("arches", capability, tier)
            self.assertIn("docker", capability, tier)
            self.assertTrue(capability["os"], tier)
            self.assertTrue(capability["arches"], tier)

    def test_no_tier_claims_a_platform_the_fleet_never_ran_on_it(self):
        # These are measured facts, not provider catalogues: a macOS claim on a
        # tier the fleet has only ever run Linux on would offer a macOS job to a
        # runner image that does not exist.
        for tier, capability in caps.CAPABILITIES.items():
            self.assertEqual(capability["os"], ("linux",), tier)

    def test_the_declared_arches_are_the_ones_the_fleet_runs(self):
        self.assertEqual(caps.CAPABILITIES["sengi"]["arches"], ("x64",))
        self.assertEqual(caps.CAPABILITIES["ubicloud"]["arches"], ("x64", "arm64"))
        self.assertEqual(caps.CAPABILITIES["runcloud"]["arches"], ("x64", "arm64"))
        self.assertEqual(caps.CAPABILITIES["self-hosted"]["arches"], ("x64",))

    def test_the_private_pool_is_the_one_tier_without_a_docker_daemon(self):
        self.assertFalse(caps.CAPABILITIES["self-hosted"]["docker"])
        for tier in ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud"):
            self.assertTrue(caps.CAPABILITIES[tier]["docker"], tier)

    def test_a_size_ceiling_is_declared_the_size_the_allowance_was_written_at(self):
        # sengi's labels stop at 8 vCPU and 32 GB; Ubicloud publishes up to 30 and
        # 120. A ceiling nobody published would refuse a job that would have run.
        self.assertEqual(caps.CAPABILITIES["sengi"]["cores"], 8)
        self.assertEqual(caps.CAPABILITIES["sengi"]["memory_gb"], 32)
        self.assertEqual(caps.CAPABILITIES["ubicloud"]["cores"], 30)
        self.assertEqual(caps.CAPABILITIES["ubicloud"]["memory_gb"], 120)


class AllowsTests(unittest.TestCase):
    def test_a_macos_job_is_never_offered_to_a_linux_only_tier(self):
        needed = caps.requirement("macos", "arm64")
        for tier in caps.TIERS:
            self.assertFalse(caps.allows(tier, needed), tier)
            self.assertIn("serves linux", caps.refuses(tier, needed), tier)

    def test_an_arm64_job_passes_the_tiers_that_publish_arm64(self):
        needed = caps.requirement("linux", "arm64")
        self.assertTrue(caps.allows("ubicloud", needed))
        self.assertTrue(caps.allows("runcloud", needed))
        self.assertFalse(caps.allows("sengi", needed))
        self.assertFalse(caps.allows("self-hosted", needed))

    def test_a_job_that_asks_for_more_cores_passes_the_smaller_tiers(self):
        needed = caps.requirement("linux", "x64", cores=16)
        self.assertFalse(caps.allows("blacksmith", needed))
        self.assertFalse(caps.allows("sengi", needed))
        self.assertFalse(caps.allows("self-hosted", needed))
        self.assertTrue(caps.allows("ubicloud", needed))
        # A tier with no published ceiling is still attempted: refusing it would
        # be a guess, and the ladder is where the guess becomes a measurement.
        self.assertTrue(caps.allows("runcloud", needed))

    def test_a_docker_suite_passes_every_tier_but_the_private_pool(self):
        needed = caps.requirement("linux", "x64", docker=True)
        for tier in ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud"):
            self.assertTrue(caps.allows(tier, needed), tier)
        self.assertFalse(caps.allows("self-hosted", needed))
        self.assertIn("no Docker daemon", caps.refuses("self-hosted", needed))

    def test_no_requirement_is_served_by_every_tier(self):
        needed = caps.requirement()
        for tier in caps.TIERS:
            self.assertTrue(caps.allows(tier, needed), tier)

    def test_an_unstated_platform_is_linux_on_x86_64_with_no_size_requirement(self):
        self.assertEqual(caps.requirement(), {"os": "linux", "arch": "x64", "cores": 0,
                                              "memory_gb": 0, "docker": False})


class LadderTests(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.load(LADDER.read_text(), Loader=yaml.BaseLoader)

    @staticmethod
    def _condition(job):
        return " ".join(str(job.get("if", "")).split())

    def test_every_tier_carries_the_expression_this_table_renders(self):
        # The table is the single source. A condition edited on its own would
        # describe a machine nobody declared, and it fails here instead.
        for tier in caps.TIERS:
            condition = self._condition(self.workflow["jobs"]["ladder-" + tier])
            self.assertIn(caps.expression(tier), condition, tier)

    def test_the_ladder_takes_the_platform_as_inputs_once(self):
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["platform-os"]["default"], "linux")
        self.assertEqual(inputs["platform-arch"]["default"], "x64")
        self.assertEqual(inputs["platform-cores"]["default"], "0")
        self.assertEqual(inputs["platform-memory-gb"]["default"], "0")
        self.assertEqual(inputs["platform-docker"]["default"], "false")

    def test_blacksmith_refuses_a_user_owned_repository(self):
        # Blacksmith provisions runners only inside an organisation, so a stray
        # label variable on a personal repository must not be able to create a job
        # nothing can take.
        condition = self._condition(self.workflow["jobs"]["ladder-blacksmith"])
        self.assertIn("github.event.repository.owner.type == 'Organization'", condition)

    def test_the_gate_reads_the_same_owner_rule(self):
        env = self.workflow["jobs"]["ladder-gate"]["steps"][0]["env"]
        self.assertEqual(env["OWNER_TYPE"], "${{ github.event.repository.owner.type }}")
        self.assertIn("github.event.repository.owner.type == 'Organization'",
                      env["BLACKSMITH_TIER"])

    def test_the_gate_reads_both_names_of_the_hosted_lever(self):
        # The index decides permissions and the account decides wording, and
        # neither may disagree with the tier about which lever stands it down.
        env = self.workflow["jobs"]["ladder-gate"]["steps"][0]["env"]
        self.assertEqual(env["HOSTED_BUDGET"], "${{ vars.CI_RUNNER_HOSTED_BUDGET }}")
        self.assertEqual(env["HOSTED_LEGACY_BUDGET"], "${{ vars.CI_HOSTED_BUDGET }}")


if __name__ == "__main__":
    unittest.main()
