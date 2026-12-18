"""Every rendered job names its tier through the resolver, never a bare label."""

import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import runner_tiers  # noqa: E402

WORKFLOWS = REPO / ".github" / "workflows"
JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
RUNS_ON = re.compile(r"^    runs-on: ?(.*)$")


def job_runner_lines():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for line in path.read_text().split("\n"):
            match = RUNS_ON.match(line)
            if match:
                yield path.name, line


class ResolverTests(unittest.TestCase):
    def test_a_role_resolves_from_variables_alone(self):
        line = runner_tiers.resolver("ci")
        self.assertIn("CI_RUNNER_PIN_CI", line)
        self.assertIn("CI_RUNNER_CI_LABELS", line)
        self.assertIn("CI_RUNNER_LABELS", line)
        self.assertIn("CI_RUNNER_HOSTED_LABELS", line)
        self.assertNotIn("CI_RUNNER_MODE", line)

    def test_a_docker_job_never_resolves_onto_the_pool(self):
        line = runner_tiers.resolver("docker")
        self.assertIn("CI_RUNNER_DOCKER_LABELS", line)
        self.assertNotIn("vars.CI_RUNNER_LABELS", line)
        self.assertIn("CI_RUNNER_HOSTED_LABELS", line)

    def test_a_macos_job_never_resolves_onto_a_linux_label(self):
        line = runner_tiers.resolver("macos")
        self.assertNotIn("CI_RUNNER_HOSTED_LABELS", line)
        self.assertIn("macos-15-intel", line)

    def test_the_metadata_role_ignores_the_organisation_wide_label(self):
        # It holds a hosted label with visibility "all", so leaving it in the
        # chain pinned every scope job to a runner this fleet cannot start.
        line = runner_tiers.resolver("metadata")
        self.assertIn("CI_RUNNER_METADATA_LABELS", line)
        self.assertNotIn("vars.CI_METADATA_LABELS", line)

    def test_an_unknown_role_is_refused(self):
        with self.assertRaises(KeyError):
            runner_tiers.resolver("gpu")

    def test_the_private_pool_is_never_reachable_from_a_public_repository(self):
        # A public repository has free, unlimited hosted minutes, so the pool can
        # never be the cheaper answer there. Without the guard a repository that
        # still carried the pool variable pinned its scopes and scans onto it:
        # 4alvit/terraform-github-victron queued two public jobs for 34 minutes
        # for a machine it never needed.
        for role in ("ci", "release", "security", "automation", "closer"):
            line = runner_tiers.resolver(role)
            for term in ("vars.CI_RUNNER_LABELS", "vars.CI_RUNNER_PIN_" + role.upper()):
                guarded = "(github.event.repository.private == true && (%s != ''" % term
                self.assertIn(guarded, line, "%s: %s is ungated" % (role, term))

    def test_a_private_repository_still_prefers_its_pool_over_hosted(self):
        # The guard must not reorder the chain: on a private repository the pool
        # is the tier that costs nothing, so it stays ahead of the hosted one.
        line = runner_tiers.resolver("ci")
        self.assertLess(line.index("vars.CI_RUNNER_LABELS"),
                        line.index("CI_RUNNER_HOSTED_LABELS"))


JAVASCRIPT = """
const p = JSON.parse(process.argv[1]);
const evaluate = source => new Function('github', 'vars', 'matrix', 'fromJSON', 'contains', 'format', 'inputs',
  'return ' + source)(p.github, p.vars, p.matrix, JSON.parse,
  (values, value) => values.includes(value), (s, value) => s.replace('{0}', value), p.inputs);
console.log(JSON.stringify(evaluate(p.runner)));
"""


def resolved_runner(event, variables, runner, matrix=None):
    """What a `runs-on` expression resolves to, evaluated by the runner's own rules."""
    import json
    import subprocess
    payload = json.dumps({
        "github": event, "vars": variables, "inputs": {},
        "matrix": matrix or {"os": "ubuntu-latest"},
        "runner": runner.removeprefix("${{ ").removesuffix(" }}"),
    })
    result = subprocess.run(["node", "-e", JAVASCRIPT, payload],
                            capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def default_branch_push(private=False):
    return {
        "event_name": "push",
        "ref": "refs/heads/main",
        "repository": "owner/project",
        "event": {"repository": {"private": private, "default_branch": "main"}},
    }


PUBLIC_PUSH = default_branch_push()
PRIVATE_PUSH = default_branch_push(private=True)


class UntrustedEventTests(unittest.TestCase):
    """A fork pull request must never resolve onto private infrastructure."""

    def resolved(self, event, variables, runner, matrix=None):
        return resolved_runner(event, variables, runner, matrix)

    def test_a_fork_pull_request_cannot_reach_the_automation_labels_or_the_pool(self):
        import runner_selection
        variables = {
            "CI_RUNNER_AUTOMATION_LABELS": '["private-automation"]',
            "CI_RUNNER_LABELS": '["private-ci"]',
            "CI_RUNNER_RELEASE_LABELS": '["private-release"]',
        }
        fork = {
            "event_name": "pull_request",
            "ref": "refs/pull/1/merge",
            "repository": "owner/project",
            "event": {
                "repository": {"private": False, "default_branch": "main"},
                "pull_request": {"head": {"repo": {"full_name": "other/fork"}}},
            },
        }
        for profile in ("ci", "automation", "release"):
            with self.subTest(profile=profile):
                labels = self.resolved(fork, variables, runner_selection.runner_labels(profile))
                self.assertEqual(["ubuntu-24.04"], labels)
                self.assertNotIn("private-automation", labels)
                self.assertNotIn("private-ci", labels)

    def test_a_same_repository_pull_request_still_reaches_the_pool(self):
        import runner_selection
        variables = {"CI_RUNNER_AUTOMATION_LABELS": '["private-automation"]'}
        same_repository = {
            "event_name": "pull_request",
            "ref": "refs/pull/1/merge",
            "repository": "owner/project",
            "event": {
                "repository": {"private": False, "default_branch": "main"},
                "pull_request": {"head": {"repo": {"full_name": "owner/project"}}},
            },
        }
        labels = self.resolved(same_repository, variables,
                              runner_selection.runner_labels("automation"))
        self.assertEqual(["private-automation"], labels)

    def test_a_windows_or_macos_matrix_row_never_resolves_onto_the_linux_pool(self):
        """A concrete row image outranks the pool, always.

        The browser expression guards the managed chain with
        `matrix.os == 'ubuntu-latest' && (...)`, and `&&` binds tighter than `||`:
        without the parentheses only the chain's first term was guarded, so a
        repository that sets `CI_RUNNER_LABELS` resolved a Windows or macOS row
        onto the Linux pool. No pool can serve those rows.
        """
        import runner_selection
        variables = {"CI_RUNNER_LABELS": '["private-ci"]'}
        push = {
            "event_name": "push",
            "ref": "refs/heads/main",
            "repository": "owner/project",
            "event": {"repository": {"private": False, "default_branch": "main"}},
        }
        browser = runner_selection.runner_labels(browser_matrix=True)
        for row in ("windows-latest", "windows-2022", "macos-15", "macos-15-intel", "ubuntu-24.04"):
            with self.subTest(row=row):
                self.assertEqual(
                    [row], self.resolved(push, variables, browser, matrix={"os": row}))
        # The one row a pool may serve is the one the guard names — and only in the
        # repository type that owns a pool. A public repository has free, unlimited
        # hosted minutes, so the pool is never the answer there.
        self.assertEqual(["ubuntu-latest"], self.resolved(push, variables, browser))
        self.assertEqual(["private-ci"],
                         self.resolved(PRIVATE_PUSH, variables, browser))


class MetadataLaneTests(unittest.TestCase):
    """A gate or classifier job asks for the control lane, never the work lane.

    The rendered quality gate's two always-run jobs — `Change scope` and `CI gate`
    — resolved the metadata role, whose chain named `CI_RUNNER_LABELS` and never
    `CI_RUNNER_CONTROL_LABELS` at any revision. A carrier therefore published
    `["self-hosted","jit-ci-<repo>"]` for its gate while the broker admitted only
    its control pool, and the gate that owns the run verdict never started:
    `alvit-meet` began nothing for two waiting jobs with `reason=class-budget
    coverage=0 pool=0/1 class=work=4/4`. A job that mostly waits must not be able
    to take a slot a work job needs, so the control lane comes first and the work
    pool is not in this chain at all.
    """

    def setUp(self):
        import runner_selection
        self.runner = runner_selection.metadata_labels()

    # A gate takes a fifth of a minute of compute and is measured by how long it
    # waits for it: over 72 h and 2 994 required contexts the same gate queued
    # p50 0.1 min / p90 5.5 min on hosted and p50 11.0 / p90 63.0 on the control
    # lane. So hosted comes first while the allowance lasts, and the control lane
    # is what a private repository keeps once that allowance is spent.
    LANE = {"CI_RUNNER_CONTROL_LABELS": '["jit-control-owner-repo"]',
            "CI_RUNNER_LABELS": '["jit-ci-owner-repo"]'}

    def test_the_gate_takes_hosted_compute_while_the_allowance_lasts(self):
        variables = dict(self.LANE)
        self.assertEqual(["ubuntu-24.04"],
                         resolved_runner(PRIVATE_PUSH, variables, self.runner),
                         "a private repository with minutes left runs its gate on them")
        self.assertEqual(["ubuntu-24.04"],
                         resolved_runner(PUBLIC_PUSH, variables, self.runner),
                         "a public repository's hosted minutes are free and unmetered")

    def test_the_gate_falls_back_to_the_control_lane_once_hosted_is_spent(self):
        for lever in ({"CI_HOSTED_RUNNERS_ENABLED": "false"},
                      {"CI_RUNNER_HOSTED_BUDGET": "exhausted"},
                      {"CI_HOSTED_BUDGET": "exhausted"}):
            with self.subTest(lever=lever):
                variables = dict(self.LANE, **lever)
                self.assertEqual(["jit-control-owner-repo"],
                                 resolved_runner(PRIVATE_PUSH, variables, self.runner))
                # A public repository is unmetered, so no budget lever may veto
                # its standard runners: that half of the rule spends nothing.
                self.assertEqual(["ubuntu-24.04"],
                                 resolved_runner(PUBLIC_PUSH, variables, self.runner))

    def test_the_work_pool_is_never_the_gates_fallback(self):
        variables = {"CI_RUNNER_LABELS": '["jit-ci-owner-repo"]'}
        self.assertEqual(["ubuntu-24.04"],
                         resolved_runner(PUBLIC_PUSH, variables, self.runner),
                         "a gate must not stand on the lane that serves work jobs")
        # A private repository keeps the existing refusal rather than spending
        # billed minutes, but the refusal is never "yes, the work pool".
        self.assertNotIn("jit-ci-owner-repo",
                         resolved_runner(PRIVATE_PUSH, variables, self.runner))

    def test_a_fork_pull_request_cannot_reach_the_control_lane(self):
        fork = {
            "event_name": "pull_request",
            "ref": "refs/pull/1/merge",
            "repository": "owner/project",
            "event": {
                "repository": {"private": False, "default_branch": "main"},
                "pull_request": {"head": {"repo": {"full_name": "other/fork"}}},
            },
        }
        variables = {"CI_RUNNER_CONTROL_LABELS": '["jit-control-owner-repo"]',
                     "CI_RUNNER_LABELS": '["jit-ci-owner-repo"]'}
        self.assertEqual(["ubuntu-24.04"], resolved_runner(fork, variables, self.runner))


class RenderedWorkflowTests(unittest.TestCase):
    def test_no_job_chooses_a_runner_from_the_mode(self):
        offenders = [name for name, line in job_runner_lines() if "CI_RUNNER_MODE" in line]
        self.assertEqual([], offenders)

    # Thirteen workflows still name their runner outright. They are the ones the
    # resolver has not reached yet: the ladder itself, the container and image
    # jobs, and the scheduled and channel workflows. This list is a ratchet - a
    # file may leave it, never join it. `toolkit-drift.yml` left it when the
    # canonical check took the control lane: it resolves its runner from variables
    # now, so a hosted allowance that is spent can no longer leave it unrunnable.
    REMAINING = (
        "channel-guard.yml", "channel-promote.yml", "disposition-expiry.yml",
        "docker-build.yml", "gvisor-vfs-candidate.yml", "nightly.yml",
        "oci-tool-qualification.yml", "oci-tool-staging.yml", "release-build.yml",
        "release.yml", "review-policy-reusable.yml", "runner-image-artifacts.yml",
        "runner-ladder.yml",
    )

    def test_no_job_names_a_hosted_label_outright(self):
        offenders = set()
        for name, line in job_runner_lines():
            value = line.split("runs-on:", 1)[1].strip()
            if not value or "${{" in value or value.startswith(">"):
                continue
            if name in self.REMAINING:
                continue
            offenders.add("%s: %s" % (name, value))
        self.assertEqual(set(), offenders)

    def test_the_remaining_files_only_shrink(self):
        named = set()
        for name, line in job_runner_lines():
            value = line.split("runs-on:", 1)[1].strip()
            if value and "${{" not in value and not value.startswith(">"):
                named.add(name)
        self.assertEqual(set(self.REMAINING), named)

    def test_no_rendered_metadata_job_omits_the_control_lane(self):
        """A metadata-role job that never asks for the control lane is refused.

        Every rendered workflow in this tree is checked, so a hand-edited or stale
        gate cannot pass by not being regenerated. The test is behavioural: with a
        control lane and a work pool both set, the job must resolve to the control
        lane, and with only a work pool set it must not resolve there at all.
        """
        variables = {"CI_RUNNER_CONTROL_LABELS": '["jit-control-owner-repo"]',
                     "CI_RUNNER_LABELS": '["jit-ci-owner-repo"]'}
        metadata_jobs = [
            (name, line) for name, line in job_runner_lines()
            if any(variable in line for variable in
                   ("CI_RUNNER_METADATA_LABELS", "CI_METADATA_LABELS"))
        ]
        self.assertTrue(metadata_jobs, "the tree renders no metadata-role job to check")
        for name, line in metadata_jobs:
            with self.subTest(workflow=name):
                self.assertIn("vars.CI_RUNNER_CONTROL_LABELS", line,
                              "a metadata job must ask for the control lane")
                self.assertEqual(
                    ["ubuntu-24.04"],
                    resolved_runner(PRIVATE_PUSH, variables,
                                    line.split("runs-on:", 1)[1].strip()))
                self.assertEqual(
                    ["jit-control-owner-repo"],
                    resolved_runner(PRIVATE_PUSH,
                                    dict(variables, CI_RUNNER_HOSTED_BUDGET="exhausted"),
                                    line.split("runs-on:", 1)[1].strip()))
                self.assertEqual(
                    ["ubuntu-24.04"],
                    resolved_runner(PUBLIC_PUSH, variables,
                                    line.split("runs-on:", 1)[1].strip()))
                self.assertEqual(
                    ["ubuntu-24.04"],
                    resolved_runner(PUBLIC_PUSH,
                                    {"CI_RUNNER_LABELS": '["jit-ci-owner-repo"]'},
                                    line.split("runs-on:", 1)[1].strip()))

    def test_every_resolved_job_uses_a_known_role(self):
        # The rendered jobs carry the generator's own output, which wraps the
        # chain in the event boundary, the budget cap or an explicit input. What
        # every one of them shares is the resolver's provenance, so that is what
        # this asserts: a job either carries a role chain or is one of the forms
        # the generator produces for a role.
        import runner_selection
        chains = {
            runner_selection.runner_labels(profile)
            .removeprefix("${{ fromJSON(").removesuffix(") }}")
            for profile in ("ci", "automation", "release")
        }
        chains |= {runner_tiers.chain(role) for role in runner_tiers.ROLES}
        resolvers = {runner_tiers.resolver(role).strip() for role in runner_tiers.ROLES}
        # A job may also take its labels as a workflow input, or from a matrix of
        # platforms: both are tier choices made by the caller, not a bare label.
        # A reusable workflow may take its labels as an input, and a matrix row
        # names its own platform: both are tier choices made by the caller.
        # The change-scope classifier is the one job whose selection is capped by
        # the hosted budget, so its wrapper is its own canonical shape.
        indirect = ("${{ fromJSON(inputs.", "${{ matrix.", "inputs.runner-labels",
                    "CI_HOSTED_RUNNERS_ENABLED")
        # The ladder's own tier jobs name exactly one tier variable: that is the
        # ordered attempt itself, not a job choosing a bare label.
        tier_job = re.compile(r"^runs-on: \$\{\{ fromJSON\(vars\.CI_RUNNER_[A-Z_]+_LABELS\) \}\}$")
        for name, line in job_runner_lines():
            value = line.strip()
            if name in self.REMAINING:
                continue
            if value.startswith("runs-on: >-") or any(token in value for token in indirect):
                continue
            if tier_job.match(value):
                continue
            # The private tier's own line: unreachable, because the job is gated
            # on CI_RUNNER_LABELS being set, and loud rather than silent if it
            # ever does fire.
            if value == "runs-on: ${{ fromJSON(vars.CI_RUNNER_LABELS || '[\"private-runner-not-configured\"]') }}":
                continue
            if value in resolvers:
                continue
            carries = (
                "vars.CI_RUNNER_" in value
                or "vars.CI_CLOSER_LABELS" in value
                or any(chain in value for chain in chains)
            )
            self.assertTrue(carries, "%s: %s carries no role chain" % (name, value[:120]))

    def test_no_resolver_falls_back_to_an_empty_or_missing_label(self):
        for role in runner_tiers.ROLES:
            line = runner_tiers.resolver(role)
            self.assertNotIn("'[]'", line, role)
            self.assertNotIn("not-configured", line, role)


if __name__ == "__main__":
    unittest.main()
