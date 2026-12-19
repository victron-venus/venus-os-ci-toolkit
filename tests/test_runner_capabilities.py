"""Hold the ladder to the capability table, and the table to what was verified."""

import importlib.util
import json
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

    def test_only_the_private_pool_declares_a_tool_its_image_lacks(self):
        # A measured absence, and the only kind this table may carry: the private
        # image installs build-essential (so `c++` is g++) and no Clang, and a
        # suite that declared Clang failed there after passing on hosted. Every
        # other tier declares nothing, because nothing about their toolchains was
        # measured by refusing work they can run.
        self.assertEqual(caps.CAPABILITIES["self-hosted"]["missing_tools"],
                         ("clang", "clang++"))
        for tier in ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud"):
            self.assertNotIn("missing_tools", caps.CAPABILITIES[tier], tier)

    def test_a_size_ceiling_is_the_size_the_lit_label_serves(self):
        # The ceiling is a claim about the lane, not about the provider's
        # catalogue: every organisation lights `sengi-basic-4-ubuntu-2404` and
        # `ubicloud-standard-4`, so 4 cores and 16 GiB is what these tiers serve.
        # Advertising sengi's 8 and Ubicloud's 30 said yes to a job that would
        # land on a 4-vCPU machine.
        self.assertEqual(caps.CAPABILITIES["sengi"]["cores"], 4)
        self.assertEqual(caps.CAPABILITIES["sengi"]["memory_gb"], 16)
        self.assertEqual(caps.CAPABILITIES["ubicloud"]["cores"], 4)
        self.assertEqual(caps.CAPABILITIES["ubicloud"]["memory_gb"], 16)
        self.assertEqual(caps.CAPABILITIES["blacksmith"]["cores"], 4)

    def test_a_ceiling_is_derived_from_a_lit_label_and_never_declared_beside_it(self):
        # Two records of one fact drift; one cannot. Every sized tier's ceiling
        # has to be the maximum of the labels this table declares it lights.
        for tier, lit in caps.LIT_LABELS.items():
            self.assertEqual(caps.CAPABILITIES[tier]["cores"],
                             max(entry[1] for entry in lit), tier)
            memories = [entry[2] for entry in lit]
            if all(memories):
                self.assertEqual(caps.CAPABILITIES[tier]["memory_gb"], max(memories), tier)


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

    def test_a_job_that_asks_for_more_cores_than_a_lane_serves_is_refused_by_name(self):
        needed = caps.requirement("linux", "x64", cores=8)
        for tier in ("blacksmith", "sengi", "ubicloud", "self-hosted"):
            self.assertFalse(caps.allows(tier, needed), tier)
        # The refusal names the machine the lane lights, not just the number it
        # could not meet: a reader has to be able to see which label was too
        # small without opening the table.
        self.assertIn("ubicloud-standard-4", caps.refuses("ubicloud", needed))
        self.assertIn("sengi-basic-4-ubuntu-2404", caps.refuses("sengi", needed))
        self.assertIn("8 cores", caps.refuses("ubicloud", needed))
        # A tier that declares no size ceiling is still attempted: refusing it
        # would be a guess, and the ladder is where the guess becomes a
        # measurement.
        self.assertTrue(caps.allows("runcloud", needed))

    def test_the_hosted_ceiling_is_the_class_the_repository_gets(self):
        # GitHub answers one `ubuntu-24.04` request with a 4 vCPU / 16 GiB machine
        # on a public repository and a 2 vCPU / 8 GiB one on a private repository.
        # A single ceiling would be wrong in one direction or the other, so both
        # are declared and the job's own visibility decides.
        self.assertTrue(caps.allows("github-hosted", caps.requirement(cores=4)))
        self.assertTrue(caps.allows("github-hosted",
                                    caps.requirement(cores=2, memory_gb=8), private=True))
        self.assertFalse(caps.allows("github-hosted", caps.requirement(cores=4),
                                     private=True))
        self.assertFalse(caps.allows("github-hosted", caps.requirement(cores=8)))
        refusal = caps.refuses("github-hosted", caps.requirement(cores=4), private=True)
        self.assertIn("ubuntu-24.04", refusal)
        self.assertIn("2 cores / 8 GiB on a private one", refusal)
        self.assertEqual(caps.sized("github-hosted"), (4, 16))
        self.assertEqual(caps.sized("github-hosted", private=True), (2, 8))

    def test_the_hosted_condition_carries_both_visibilities(self):
        # The rendered condition is what decides at run time, so it has to name
        # the visibility itself: a ceiling of 4 alone would still offer a private
        # repository a machine GitHub will not give it.
        expression = caps.expression("github-hosted")
        self.assertIn("github.event.repository.private != true", expression)
        self.assertIn("github.event.repository.private == true", expression)
        self.assertIn("inputs.platform-cores <= 4", expression)
        self.assertIn("inputs.platform-cores <= 2", expression)

    def test_a_docker_suite_passes_every_tier_but_the_private_pool(self):
        needed = caps.requirement("linux", "x64", docker=True)
        for tier in ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud"):
            self.assertTrue(caps.allows(tier, needed), tier)
        self.assertFalse(caps.allows("self-hosted", needed))
        self.assertIn("no Docker daemon", caps.refuses("self-hosted", needed))

    def test_a_suite_that_needs_clang_passes_every_tier_but_the_private_pool(self):
        # `victron-venus/esphome-jbd-bms-mqtt` run 50444928739: the suite resolved
        # `c++` and found no `clang++` on the self-hosted tier, so it failed there
        # after passing on `github-hosted`. The suite states the tool it needs, and
        # the one tier whose image is measured not to carry it stands down instead
        # of being offered work it will always fail.
        needed = caps.requirement(tools="clang++")
        for tier in ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud"):
            self.assertTrue(caps.allows(tier, needed), tier)
        self.assertFalse(caps.allows("self-hosted", needed))
        refusal = caps.refuses("self-hosted", needed)
        self.assertIn("clang++", refusal)
        self.assertIn("its image carries no clang or clang++", refusal)

    def test_a_tool_no_tier_declares_missing_is_still_attempted(self):
        # The same doctrine as an undeclared size ceiling: a tool nobody measured
        # as absent refuses nothing, and the attempt is where the fact is measured.
        needed = caps.requirement(tools="cmake")
        for tier in caps.TIERS:
            self.assertTrue(caps.allows(tier, needed), tier)

    def test_a_tool_requirement_is_matched_by_name_never_by_substring(self):
        # The suite states a comma-separated list, so the match is anchored on the
        # separators: `clang` is not satisfied by `clang++` and vice versa.
        self.assertIn(",clang,", caps.expression("self-hosted"))
        self.assertIn(",clang++,", caps.expression("self-hosted"))
        self.assertEqual(caps.tools_needed(" clang++ , cmake "), ("clang++", "cmake"))
        self.assertEqual(caps.tools_needed(""), ())
        self.assertEqual(caps.tools_needed(("a", "a", "")), ("a",))

    def test_no_requirement_is_served_by_every_tier(self):
        needed = caps.requirement()
        for tier in caps.TIERS:
            self.assertTrue(caps.allows(tier, needed), tier)

    def test_an_unstated_platform_is_linux_on_x86_64_with_no_size_requirement(self):
        self.assertEqual(caps.requirement(), {"os": "linux", "arch": "x64", "cores": 0,
                                              "memory_gb": 0, "docker": False,
                                              "tools": ()})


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

    def test_the_gate_publishes_what_each_lit_label_serves(self):
        # The gate runs on a lane with no checkout, so it carries the sentences
        # the table renders; a refusal that quoted only a requirement would leave
        # the reader to find the label themselves.
        env = self.workflow["jobs"]["ladder-gate"]["steps"][0]["env"]
        limits = json.loads(" ".join(env["CAPABILITY_LIMITS"].split()))
        self.assertEqual(sorted(limits), sorted(caps.TIERS))
        for tier in caps.TIERS:
            self.assertEqual(limits[tier], caps.serves(tier), tier)
        self.assertIn("ubicloud-standard-4", limits["ubicloud"])

    def test_the_ladder_takes_the_platform_as_inputs_once(self):
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["platform-os"]["default"], "linux")
        self.assertEqual(inputs["platform-arch"]["default"], "x64")
        self.assertEqual(inputs["platform-cores"]["default"], "0")
        self.assertEqual(inputs["platform-memory-gb"]["default"], "0")
        self.assertEqual(inputs["platform-docker"]["default"], "false")
        self.assertEqual(inputs["platform-tools"]["default"], "")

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
