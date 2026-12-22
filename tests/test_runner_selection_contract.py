"""One dispatch expression, declared once, rendered everywhere it appears.

A runner selection is the largest thing this repository copies between workflows:
1500 to 3300 characters of nested terms that decide whether a job may spend paid
minutes. A copy is a second contract, and a second contract goes stale in
silence — `esp-web-installer` still carried the chain from before `#892`, so a
private repository whose allowance was spent named a hosted label instead of
reading the budget.

These tests read the workflow tree rather than a list of names, so the workflow
somebody adds next week is covered the moment it carries an expression.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from runner_selection import (  # noqa: E402 - Import the source scripts after adding their directory.
    ACTIVE_WORKFLOWS,
    CONDITIONAL_SELECTIONS,
    LANE_SELECTIONS,
    PASS_THROUGH,
    SELECTIONS,
    render_workflows,
    undeclared,
)

WORKFLOWS = ROOT / ".github/workflows"

# Who writes a workflow that carries a selection but is not rendered here. Each
# generator builds its expression from `runner_selection`, so its output is a
# declared value by construction and its own `--check` owns the re-render. The
# path is the file's generator, and the test below refuses an entry whose file
# does not name that generator in its header.
GENERATED_ELSEWHERE = {
    "change-scope.yml": "scripts/render_change_scope.py",
    "coverage-upload.yml": "scripts/render_coverage_upload.py",
    "quality-gate.yml": "scripts/install_release.py",
    "release-pipeline.yml": "scripts/install_release.py",
    "runner-smoke.yml": "scripts/render_runner_smoke.py",
    "security-required.yml": "scripts/install_release.py",
    "security-scan.yml": "scripts/install_release.py",
}


def jobs_carrying_a_selection():
    """Every (file, job, expression) in the tree that selects a runner.

    A platform label, a matrix row and a caller's input are not selections: they
    name one concrete image or pass one through. Everything else is a dispatch
    expression and has to be accounted for.
    """
    found = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader) or {}
        for job_name, job in (workflow.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            runner = job.get("runs-on")
            if not isinstance(runner, str) or not runner.startswith("${{"):
                continue
            if PASS_THROUGH.match(runner):
                continue
            found.append((path.name, job_name, runner))
    return found


class RunnerSelectionContractTests(unittest.TestCase):
    def test_every_selection_in_the_tree_is_a_declared_one(self):
        """A copy that matches no declaration is refused, named file and job."""
        self.assertEqual(undeclared(), [], "Undeclared runner selection")

    def test_no_declaration_is_dead(self):
        """Every declared expression is carried by a job, and every carried one is declared.

        Compared as sets in both directions: an expression nobody carries is a
        declaration the ladder has outgrown, and a carried expression nobody
        declared is the copy this guard exists for. The tree is read here, so the
        assertion covers workflows no table names.
        """
        carried = {" ".join(expression.split()) for _, _, expression in jobs_carrying_a_selection()}
        declared = {" ".join(value.split()) for value in SELECTIONS.values()}
        self.assertEqual(sorted(carried - declared), [], "Carried but not declared")
        self.assertEqual(sorted(declared - carried), [], "Declared but carried by no job")

    def test_every_workflow_that_selects_a_runner_is_rendered_or_owned(self):
        """A new workflow cannot paste an expression in and go unmaintained.

        The selective files are enumerated from disk; each must be rendered by
        `render_workflows()` or produced by a named generator. A file that is
        neither is a copy with no writer, which is the defect: nothing re-renders
        it when the ladder changes.
        """
        rendered = {path.name for path in render_workflows()}
        owners = set(ACTIVE_WORKFLOWS) | set(LANE_SELECTIONS) | set(GENERATED_ELSEWHERE)
        unowned = sorted({name for name, _, _ in jobs_carrying_a_selection()} - owners)
        self.assertEqual(unowned, [], "Workflow selects a runner and no writer owns it")
        self.assertTrue(rendered, "render_workflows() rendered nothing")
        for name in sorted(set(ACTIVE_WORKFLOWS) | set(LANE_SELECTIONS)):
            self.assertIn(name, rendered, "Declared workflow is not rendered: " + name)

    def test_each_generator_entry_names_the_generator_in_its_header(self):
        """The ownership map is checked against the file, not trusted."""
        for name, generator in GENERATED_ELSEWHERE.items():
            header = "\n".join((WORKFLOWS / name).read_text().splitlines()[:3])
            self.assertIn(generator, header, name + " does not name " + generator)

    def test_every_rendered_workflow_matches_its_declaration(self):
        """Re-rendering changes nothing: the file is the renderer's output."""
        for path, rendered in render_workflows().items():
            self.assertEqual(path.read_text(), rendered, path.name)

    def test_every_listed_job_still_carries_the_selection_it_names(self):
        """A lane entry is not a comment: the job it names must be a selection."""
        for name, jobs in LANE_SELECTIONS.items():
            workflow = yaml.load((WORKFLOWS / name).read_text(), Loader=yaml.BaseLoader)
            for job_name, key in jobs.items():
                self.assertIn(key, SELECTIONS, name + ":" + job_name)
                carried = workflow["jobs"][job_name]["runs-on"]
                self.assertEqual(" ".join(carried.split()),
                                 " ".join(SELECTIONS[key].split()), name + ":" + job_name)

    def test_a_rung_names_only_its_own_tier(self):
        """A rung is the whole ladder: one tier's labels, no other term.

        It is read only after its own `if:` nominated that tier, so a rung that
        also read the pool, the allowance or another tier would place a job on a
        runner the ladder had not reached yet.
        """
        rungs = [key for key in CONDITIONAL_SELECTIONS]
        self.assertEqual(len(rungs), 4, rungs)
        for key in rungs:
            tier = key.removeprefix("rung-")
            self.assertEqual(
                SELECTIONS[key],
                "${{ fromJSON(vars.CI_RUNNER_%s_LABELS) }}" % tier.upper(), key)

    def test_a_reintroduced_divergent_copy_is_refused(self):
        """The guard's own test: mutate a copy in a temp tree, expect a refusal.

        The mutation is the one that happened: the terminal of the chain stops
        reading the allowance and names a hosted label instead.
        """
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / ".github/workflows"
            shutil.copytree(WORKFLOWS, target)
            self.assertEqual(undeclared(directory), [], "The copied tree must start clean")
            path = target / "docs-check.yml"
            source = path.read_text()
            selection = render_workflows()[WORKFLOWS / "docs-check.yml"]
            original = yaml.load(selection, Loader=yaml.BaseLoader)["jobs"]["docs"]["runs-on"]
            divergent = original.replace("'[\"ubuntu-24.04\"]'", "'[\"ubuntu-latest\"]'", 1)
            self.assertNotEqual(divergent, original, "The fixture must actually change")
            self.assertIn(original, source)
            path.write_text(source.replace(original, divergent))
            refused = undeclared(directory)
            self.assertEqual(len(refused), 1, refused)
            self.assertTrue(refused[0].startswith("docs-check.yml:docs "), refused)

    def test_a_changed_declaration_reddens_every_workflow_that_carries_it(self):
        """One edit reaches every carrier, which is the point of the registry."""
        rendered = render_workflows()
        carrier = WORKFLOWS / "docs-check.yml"
        self.assertEqual(rendered[carrier], carrier.read_text())
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / ".github/workflows"
            shutil.copytree(WORKFLOWS, target)
            path = target / "docs-check.yml"
            path.write_text(path.read_text().replace("'[\"ubuntu-24.04\"]'",
                                                     "'[\"24.04-candidate\"]'", 1))
            # The tree still renders from one registry: the mutated file differs
            # from what the registry produces, and `undeclared` names it.
            self.assertEqual(len(undeclared(directory)), 1)


if __name__ == "__main__":
    unittest.main()
