"""Keep runner adoption bounded and the reusable call graph free of hosted bootstrap jobs."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
HARDEN_RUNNER = "step-security/harden-runner@" + next(
    pin["digest"] for pin in json.loads((ROOT / ".github/action-pins.json").read_text())
    if pin["packageName"] == "step-security/harden-runner"
)
sys.path.insert(0, str(ROOT / "scripts"))
from runner_selection import (  # noqa: E402 - Import the source scripts after adding their directory.
    ACTIVE_WORKFLOWS,
    CONDITIONAL_SELECTIONS,
    render_consumer,
    render_workflows,
    runner_labels,
    selection_key,
)


class RunnerSelectionTests(unittest.TestCase):
    def test_documentation_workflow_uses_the_existing_ci_profile(self):
        workflow = yaml.load((ROOT / '.github/workflows/docs-check.yml').read_text(),
                             Loader=yaml.BaseLoader)
        self.assertEqual(workflow['jobs']['docs']['runs-on'], runner_labels('ci'))

    def test_budget_expression_does_not_allocate_hosted_or_untrusted_reserve(self):
        # Execute the generated expression: these fixed boolean/string fixtures
        # use the same &&, ||, == and JSON semantics in Actions and JavaScript.
        expression = runner_labels(hosted_budget=True).removeprefix("${{ ").removesuffix(" }}")
        javascript = """
const p = JSON.parse(process.argv[1]);
const evaluate = new Function('github', 'vars', 'fromJSON', 'toJSON', 'contains', 'format', 'inputs', 'return ' + p.expression);
console.log(JSON.stringify(evaluate(p.github, p.vars, JSON.parse, JSON.stringify,
  (values, value) => values.includes(value), (s, value) => s.replace('{0}', value), p.inputs)));
"""
        variables = {"CI_HOSTED_RUNNERS_ENABLED": "false", "CI_RUNNER_MODE": "self-hosted",
                     "CI_RUNNER_LABELS": '["reviewed-ci"]'}
        github = {"event_name": "workflow_dispatch", "ref": "refs/heads/reviewed-branch",
                  "repository": "owner/project", "event": {"repository": {"private": True, "default_branch": "main"},
                  "pull_request": {"head": {"repo": {"full_name": "owner/project"}}}}}

        def selected(event, values, runner=None):
            evaluated = expression if runner is None else runner_labels(
                explicit_input="runner", scalar=True, hosted_budget=True).removeprefix("${{ ").removesuffix(" }}")
            result = subprocess.run(["node", "-e", javascript, json.dumps({
                "expression": evaluated, "github": event, "vars": values, "inputs": {"runner": runner}})],
                capture_output=True, text=True, check=True)
            return json.loads(result.stdout)

        self.assertEqual(selected(github, variables), ["reviewed-ci"])
        # An unconfigured private pool is named, never left empty: an empty
        # selection is not a refusal GitHub enforces, so whatever self-hosted
        # fleet is installed claims the job and answers in its own words. This
        # dispatch is admitted by the reserve boundary and the account switch is
        # off, so the name is the switch rather than the allowance.
        for changed in ({"CI_RUNNER_LABELS": ""},):
            self.assertEqual(selected(github, variables | changed), ["hosted-runners-disabled"])
        public = github | {"event": github["event"] | {"repository": {"private": False, "default_branch": "main"}}}
        self.assertEqual(selected(public, variables), ["ubuntu-latest"])
        # A public repository never takes the private pool: standard runners are
        # free and unlimited there, so the pool is never the cheaper answer and
        # must not become the branch taken just because a variable survived.
        self.assertEqual(selected(public | {"ref": "refs/heads/main"}, variables), ["ubuntu-latest"])
        fork = github | {"event_name": "pull_request", "event": github["event"] | {
            "pull_request": {"head": {"repo": {"full_name": "other/fork"}}}}}
        self.assertEqual(selected(fork, variables), ["untrusted-event-refused"])
        self.assertEqual(selected(github | {"event_name": "pull_request_target"}, variables),
                         ["untrusted-event-refused"])
        for runner in ("windows-2022", "macos-15", "ubuntu-24.04", "reviewed-ci"):
            self.assertEqual(selected(github, variables, runner), ["reviewed-ci"])
            self.assertEqual(selected(fork, variables, runner), ["untrusted-event-refused"])
            self.assertEqual(selected(github, variables | {"CI_RUNNER_LABELS": ""}, runner),
                             ["hosted-runners-disabled"])
        for enabled in ("", "true"):
            # A private repository never spends paid hosted minutes, so an event
            # outside the trusted boundary refuses the job instead of falling
            # back to `ubuntu-latest`: an exhausted account budget refuses the
            # job before any step runs, and a fork pull request or merge-queue
            # entry would otherwise put unreviewed code on a hosted island. The
            # refusal names itself, because an empty label list would be claimed
            # by any installed self-hosted fleet instead of refusing anything.
            self.assertEqual(selected(github, variables | {"CI_HOSTED_RUNNERS_ENABLED": enabled}),
                             ["untrusted-event-refused"])

    def test_the_hosted_default_reads_the_allowance_in_both_directions(self):
        """The fallback is a budget, not a literal.

        Before this the last term of every rendered selection was
        `|| '["ubuntu-24.04"]'`, so a repository whose mode was unset landed on
        hosted compute whatever `CI_HOSTED_BUDGET` said. The rule the fleet runs
        under has two halves and both are asserted here: a public repository's
        standard runners are free and unmetered, so no budget variable may veto
        them, and a private repository consults its allowance — hosted while the
        free minutes last, never once they are spent.
        """
        javascript = """
const p = JSON.parse(process.argv[1]);
const evaluate = source => new Function('github', 'vars', 'matrix', 'fromJSON', 'toJSON', 'contains', 'format', 'inputs',
  'return fromJSON(' + source.replace(/inputs\\.runner-labels/g, 'inputs["runner-labels"]') + ')')(
  p.github, p.vars, p.matrix, JSON.parse, JSON.stringify,
  (values, value) => values.includes(value), (s, value) => s.replace('{0}', value), p.inputs);
console.log(JSON.stringify(evaluate(p.runner)));
"""
        pool = '["self-hosted","jit-ci-owner-project"]'
        spent = {"CI_HOSTED_BUDGET": "exhausted", "CI_RUNNER_HOSTED_BUDGET": "exhausted"}

        def resolved(variables, private):
            github = {"event_name": "push", "ref": "refs/heads/main", "repository": "owner/project",
                      "event": {"repository": {"private": private, "default_branch": "main"}}}
            result = subprocess.run(["node", "-e", javascript, json.dumps({
                "runner": runner_labels("ci").removeprefix("${{ fromJSON(").removesuffix(") }}"),
                "github": github, "vars": variables, "matrix": {"os": "ubuntu-latest"},
                "inputs": {}})],
                capture_output=True, text=True, check=True)
            return json.loads(result.stdout)

        # Public: hosted under every lever, including the account switch and a
        # spent allowance — those minutes cost nothing and are not metered.
        for lever in ({}, {"CI_HOSTED_BUDGET": "exhausted"},
                      {"CI_RUNNER_HOSTED_BUDGET": "exhausted"},
                      {"CI_HOSTED_RUNNERS_ENABLED": "false"}, spent):
            self.assertEqual(resolved(lever, False), ["ubuntu-24.04"], lever)
        # Private with a pool: the pool, which is the tier that costs nothing.
        for lever in ({}, spent, {"CI_HOSTED_RUNNERS_ENABLED": "false"}):
            self.assertEqual(resolved(lever | {"CI_RUNNER_LABELS": pool}, True),
                             json.loads(pool), lever)
        # Private, no pool, allowance unspent: hosted is available to it.
        self.assertEqual(resolved({}, True), ["ubuntu-24.04"])
        # Private, no pool, allowance spent: no hosted term may answer, not even
        # an organisation-wide hosted label somebody left set.
        for lever in (spent, {"CI_RUNNER_HOSTED_BUDGET": "exhausted"},
                      {"CI_HOSTED_RUNNERS_ENABLED": "false"}):
            for extra in ({}, {"CI_RUNNER_HOSTED_LABELS": '["ubuntu-24.04"]'}):
                self.assertEqual(resolved(lever | extra, True), ["hosted-budget-exhausted"],
                                 (lever, extra))

    def test_no_rendered_runner_selection_can_be_empty(self):
        """Every dispatch expression resolves to a label, never to `[]`.

        An empty `runs-on` selection does not mean "no runner wanted": the job
        still exists with no label filter, so an organisation-wide self-hosted
        fleet — Blacksmith, an ARC scale set — claims it and the run reports that
        provider's own message. A private repository with nothing configured came
        back as `Blacksmith didn't run this job because Blacksmith services are
        paused`, which says nothing about the configuration that caused it.
        """
        combinations = [
            ({}, "push", {}),
            ({"CI_RUNNER_LABELS": '["pool"]'}, "push", {}),
            ({"CI_RUNNER_LABELS": '["pool"]', "CI_RUNNER_HOSTED_LABELS": '["hosted"]'}, "pull_request", {"fork": True}),
            ({"CI_RUNNER_LABELS": '["pool"]'}, "issue_comment", {}),
            ({"CI_RUNNER_LABELS": '["pool"]'}, "workflow_dispatch", {"ref": "refs/heads/feature"}),
            ({"CI_HOSTED_RUNNERS_ENABLED": "false"}, "push", {"private": True}),
            ({}, "pull_request", {"fork": True, "private": True}),
            ({"CI_RUNNER_AUTOMATION_LABELS": '["automation"]'}, "pull_request_target", {}),
        ]
        javascript = """
const p = JSON.parse(process.argv[1]);
const evaluate = source => new Function('github', 'vars', 'matrix', 'fromJSON', 'toJSON', 'contains', 'format', 'inputs',
  'return fromJSON(' + source.replace(/inputs\\.runner-labels/g, 'inputs["runner-labels"]') + ')')(
  p.github, p.vars, p.matrix, JSON.parse, JSON.stringify,
  (values, value) => values.includes(value), (s, value) => s.replace('{0}', value), p.inputs);
console.log(JSON.stringify(evaluate(p.runner)));
"""
        checked = 0
        for path, rendered in render_workflows().items():
            workflow = yaml.load(rendered, Loader=yaml.BaseLoader)
            for name, job in workflow["jobs"].items():
                runner = job.get("runs-on")
                if not isinstance(runner, str) or not runner.startswith("${{ fromJSON("):
                    continue
                if selection_key(runner) in CONDITIONAL_SELECTIONS:
                    # A rung is read only after its own `if:` nominated that tier,
                    # so an unset rung variable is a stood-down job, not an empty
                    # selection. `test_a_rung_names_only_its_own_tier` holds them.
                    continue
                expression = runner.removeprefix("${{ ").removesuffix(" }}")[len("fromJSON("):-1]
                for variables, event, options in combinations:
                    github = {
                        "event_name": event,
                        "ref": options.get("ref", "refs/heads/main"),
                        "repository": "owner/project",
                        "event": {"repository": {"private": options.get("private", False),
                                                 "default_branch": "main"},
                                  "pull_request": {"head": {"repo": {"full_name":
                                      "other/fork" if options.get("fork") else "owner/project"}}}},
                    }
                    result = subprocess.run(["node", "-e", javascript, json.dumps({
                        "runner": expression, "github": github, "vars": variables,
                        "matrix": {"os": "ubuntu-latest"}, "inputs": {}})],
                        capture_output=True, text=True, check=True)
                    selected = json.loads(result.stdout)
                    self.assertTrue(
                        isinstance(selected, list) and selected,
                        "%s %s selected %r for %s" % (path.name, name, selected,
                                                      (variables, event, options)))
                    checked += 1
        self.assertGreater(checked, 0)

    def test_shared_workflows_and_nested_classifier_use_canonical_routing(self):
        for path, expected in render_workflows().items():
            if path.name not in ACTIVE_WORKFLOWS:
                # A lane carries its own declaration, asserted job by job in
                # tests/test_runner_selection_contract.py.
                continue
            self.assertEqual(path.read_text(), expected, path.name)
            workflow = yaml.load(expected, Loader=yaml.BaseLoader)
            for job in workflow["jobs"].values():
                if "runs-on" in job:
                    self.assertNotIn("vars.CI_RUNNER_MODE", job["runs-on"])
                    self.assertIn("CI_RUNNER_HOSTED_LABELS", job["runs-on"])
                elif job.get("uses") == "./.github/workflows/change-scope.yml":
                    self.assertNotIn("runner", job.get("with", {}))
        classifier = yaml.load((ROOT / ".github/workflows/change-scope.yml").read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(classifier["jobs"]["scope"]["runs-on"], runner_labels(explicit_input="runner", scalar=True, hosted_budget=True))
        self.assertNotIn("deploy", ACTIVE_WORKFLOWS)

    def test_python_hosted_pin_survives_canonical_rendering(self):
        """Keep the Python APT suite pinned without changing other CI defaults."""
        rendered = render_workflows()
        python = ROOT / ".github/workflows/python-ci.yml"
        self.assertEqual(rendered[python], python.read_text())
        workflow = yaml.load(rendered[python], Loader=yaml.BaseLoader)
        self.assertEqual(workflow["jobs"]["ci"]["runs-on"],
                         runner_labels("ci").replace('["ubuntu-24.04"]', '["ubuntu-24.04"]'))
        go = ROOT / ".github/workflows/go-ci.yml"
        go_workflow = yaml.load(rendered[go], Loader=yaml.BaseLoader)
        self.assertEqual(go_workflow["jobs"]["ci"]["runs-on"], runner_labels("ci"))

    def test_no_checkout_in_metadata_jobs(self):
        for name in ("auto-merge.yml", "auto-approve-reusable.yml", "coderabbit-review-reusable.yml", "coderabbit-autofix-reusable.yml"):
            workflow = yaml.load((ROOT / ".github/workflows" / name).read_text(), Loader=yaml.BaseLoader)
            for job in workflow["jobs"].values():
                for step in job["steps"]:
                    if "uses" in step:
                        self.assertEqual(step["uses"], HARDEN_RUNNER)
                    self.assertNotIn("checkout", step.get("run", ""))

    def test_rc_fuzz_routes_candidate_code_to_ci_and_keeps_event_boundary(self):
        workflow = yaml.load((ROOT / ".github/workflows/fuzz.yml").read_text(), Loader=yaml.BaseLoader)
        job = workflow['jobs']['campaign']
        self.assertEqual(ACTIVE_WORKFLOWS['fuzz.yml'], 'ci')
        self.assertEqual(job['runs-on'], runner_labels('ci'))
        self.assertEqual(workflow['permissions'], {'contents': 'read'})
        self.assertEqual(job['permissions'], {'contents': 'read'})
        javascript = """
const p = JSON.parse(process.argv[1]);
const evaluate = source => new Function('github', 'vars', 'fromJSON', 'contains', 'format',
  'return ' + source)(p.github, p.vars, JSON.parse,
  (values, value) => values.includes(value), (s, value) => s.replace('{0}', value));
console.log(JSON.stringify([evaluate(p.condition), evaluate(p.runner)]));
"""
        github = {'event_name': 'workflow_dispatch', 'ref': 'refs/heads/main', 'repository': 'owner/project',
                  'event': {'inputs': {'channel': 'rc'}, 'repository': {'private': False, 'default_branch': 'main'}}}
        # The tier follows the labels, so a mode value no longer changes the
        # answer: the pool is selected wherever the event boundary allows it —
        # and only in a private repository, because a public one has free,
        # unlimited hosted minutes and must never be offered the pool.
        cases = [(github, 'self-hosted', True, ['ubuntu-24.04']),
                 (github, 'github', True, ['ubuntu-24.04']),
                 (github | {'ref': 'refs/heads/topic'}, 'self-hosted', False, ['ubuntu-24.04']),
                 (github | {'event_name': 'schedule'}, 'self-hosted', False, ['ubuntu-24.04']),
                 (github | {'event': github['event'] | {'inputs': {'channel': 'beta'}}},
                  'self-hosted', False, ['ubuntu-24.04']),
                 (github | {'event': github['event'] | {'repository': {'private': True, 'default_branch': 'main'}}},
                  'self-hosted', False, ['candidate-ci'])]
        for event, mode, enabled, labels in cases:
            payload = {'github': event, 'vars': {'CI_RUNNER_MODE': mode, 'CI_RUNNER_LABELS': '["candidate-ci"]',
                       'CI_RUNNER_RELEASE_LABELS': '["privileged-release"]'},
                       'condition': job['if'].removeprefix('${{ ').removesuffix(' }}'),
                       'runner': job['runs-on'].removeprefix('${{ ').removesuffix(' }}')}
            with self.subTest(event=event, mode=mode):
                result = subprocess.run(['node', '-e', javascript, json.dumps(payload)],
                                        capture_output=True, text=True, check=True)
                self.assertEqual(json.loads(result.stdout), [enabled, labels])


class ConsumerRunnerAdoptionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.workflows = self.root / ".github/workflows"
        self.workflows.mkdir(parents=True)
        self.policy = {"repository": "owner/project", "mode": "validation-only", "single_entry_ci": True,
                       "validation_workflows": ["ci.yml"], "visibility": "public"}
        (self.root / ".release-policy.json").write_text(json.dumps(self.policy))
        self.source = """# Keep repository explanation and commands.
on: {workflow_call: {}}
permissions: {contents: read}
jobs:
  tests:
    runs-on: ubuntu-latest # Runner purpose.
    timeout-minutes: 10
    steps:
      - run: |
          echo 'runs-on: ubuntu-latest is a literal'
          pytest --cov-fail-under=83
  native:
    strategy: {matrix: {os: [ubuntu-24.04-arm, windows-latest]}}
    runs-on: ${{ matrix.os }}
    steps: [{run: 'echo keep platform'}]
"""
        (self.workflows / "ci.yml").write_text(self.source)
        (self.workflows / "quality-gate.yml").write_text("""on: {workflow_call: {}}
permissions: {contents: read}
jobs:
  check:
    uses: ./.github/workflows/ci.yml
  gate:
    runs-on: ubuntu-latest
    steps: [{run: 'echo existing gate'}]
""")
        (self.root / "VERSION").write_text("1.2.3\n")
        (self.root / "release-client.py").write_text("# Old reviewed client.\n")

    def snapshot(self):
        return {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}

    def cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "scripts/install_release.py"), str(self.root), *args], capture_output=True, text=True, check=False)

    def test_cli_changes_only_runner_nodes_and_check_is_read_only(self):
        before = self.snapshot()
        result = self.cli("--runners-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.snapshot()
        self.assertEqual(set(after), set(before))
        for name in before:
            if not name.endswith('.yml'):
                self.assertEqual(after[name], before[name])
        original = yaml.load(self.source, Loader=yaml.BaseLoader)
        updated = yaml.load((self.workflows / 'ci.yml').read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(updated['jobs']['tests']['runs-on'], runner_labels())
        updated['jobs']['tests']['runs-on'] = 'ubuntu-latest'
        self.assertEqual(updated, original)
        for comment in ('# Keep repository explanation and commands.', '# Runner purpose.'):
            self.assertIn(comment, (self.workflows / 'ci.yml').read_text())
        result = self.cli('--runners-only', '--check')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.snapshot(), after)

    def test_recursive_calls_and_aliases_fail_before_any_write(self):
        path = self.workflows / 'ci.yml'
        for source in (self.source.replace('  tests:\n', '  tests: &shared\n'),
                       self.source + '  cycle:\n    uses: ./.github/workflows/quality-gate.yml\n'):
            path.write_text(source)
            before = self.snapshot()
            result = self.cli('--runners-only')
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.snapshot(), before)

    def test_release_adapter_selects_separate_pool_and_retains_commands(self):
        self.policy['mode'] = 'release'
        (self.workflows / 'release-pipeline.yml').write_text(self.source)
        (self.workflows / 'release-build.yml').write_text(self.source)
        files = render_consumer(self.root, self.policy)
        for name in ('release-build.yml', 'release-pipeline.yml'):
            after = yaml.load(files['.github/workflows/' + name], Loader=yaml.BaseLoader)
            self.assertEqual(after['jobs']['tests']['runs-on'], runner_labels('release'))
            self.assertIn('pytest --cov-fail-under=83', after['jobs']['tests']['steps'][0]['run'])

    def test_declared_release_and_ci_shared_adapter_conflict_is_rejected(self):
        self.policy['mode'] = 'release'
        (self.workflows / 'release-pipeline.yml').write_text(self.source)
        (self.workflows / 'release-build.yml').write_text('jobs:\n  common:\n    uses: ./.github/workflows/common.yml\n')
        (self.workflows / 'ci.yml').write_text('jobs:\n  common:\n    uses: ./.github/workflows/common.yml\n')
        (self.workflows / 'common.yml').write_text(self.source)
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            render_consumer(self.root, self.policy)

    def test_workflow_symlink_cannot_write_outside_selected_repository(self):
        path = self.workflows / 'ci.yml'
        path.unlink()
        target = self.root / 'preserved.yml'
        target.write_text(self.source)
        path.symlink_to(target)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            render_consumer(self.root, self.policy)
        self.assertEqual(target.read_text(), self.source)


if __name__ == '__main__':
    unittest.main()
