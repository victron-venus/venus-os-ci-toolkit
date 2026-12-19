#!/usr/bin/env python3
"""Render opt-in runner routing without a hosted selector/bootstrap job."""

from __future__ import annotations

import argparse
import io
import json
import re
from pathlib import Path

import release_validation
import runner_tiers

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ".github/workflows"
PROFILES = {
    "ci": "CI_RUNNER_LABELS",
    "automation": "CI_RUNNER_AUTOMATION_LABELS",
    "release": "CI_RUNNER_RELEASE_LABELS",
}
# Forks, merge queues (which can contain forks), PR-target events and unknown
# events stay hosted. Only same-repository PRs and default-branch events qualify.
DEFAULT_BRANCH_EVENT = (
    "(contains(fromJSON('[\"push\",\"schedule\",\"workflow_dispatch\"]'), github.event_name) && "
    "github.ref == format('refs/heads/{0}', github.event.repository.default_branch))"
)
TRUSTED_EVENT = (
    "((github.event_name == 'pull_request' && "
    "github.event.pull_request.head.repo.full_name == github.repository) || "
    + DEFAULT_BRANCH_EVENT + ")"
)
METADATA_EVENT = TRUSTED_EVENT.replace(
    "github.event_name == 'pull_request'",
    "contains(fromJSON('[\"pull_request\",\"pull_request_target\",\"pull_request_review\"]'), github.event_name)",
)
TYPESCRIPT_CI = "typescript-ci.yml"
ACTIVE_WORKFLOWS = {
    "python-ci.yml": "ci", "go-ci.yml": "ci", TYPESCRIPT_CI: "ci",
    "rust-ci.yml": "ci", "terraform-ci.yml": "ci", "security-scan.yml": "ci",
    "ci.yml": "ci", "contract-tests.yml": "ci", "fuzz.yml": "ci",
    "auto-approve-reusable.yml": "automation", "auto-merge.yml": "automation",
    "coderabbit-review-reusable.yml": "automation", "renovate.yml": "automation",
    "coderabbit-autofix-reusable.yml": "automation",
    "vendor-update.yml": "release",
}


def private_refusal(trusted):
    """Refuse the job that must never reach a lane, and only that job.

    A private repository that fell outside the trusted event boundary used to
    land on `ubuntu-latest`: a fork pull request, a merge-queue entry, a dispatch
    of a topic branch and every event the selector does not name. That spends
    billed minutes on a private project, and when the account budget is exhausted
    the job is refused before any step runs, so it publishes neither a log nor a
    verdict. Refusing instead keeps an unreviewed fork head off the private
    network, which a redirect to the private pool would not.

    What is *not* refused here is a trusted job with no pool of its own. The rule
    the fleet runs under is a budget, not a prohibition: a public repository's
    standard runners are free and unmetered, and a private repository consults
    its allowance — hosted is available to it while the free minutes last, and
    once they are spent it must not use hosted at all. So the spent case is the
    hosted term's business, below, where the levers are read. Refusing every
    private job here made the allowance unreadable on exactly the paths that
    could spend it.

    The refusal is a label, not an empty list. An empty selection is not a
    refusal GitHub enforces: the job still exists with no label filter, so any
    self-hosted fleet installed on the repository claims it and the refusal
    arrives as that provider's own message — a private repository with nothing
    configured came back as `Blacksmith didn't run this job because Blacksmith
    services are paused` rather than as a statement about the configuration. A
    label no runner carries keeps the job unrunnable and names the reason in the
    run itself, exactly as the ladder reports `private-runner-not-configured`.
    """
    return ("(github.event.repository.private == true && !(%s) && "
            "'[\"untrusted-event-refused\"]')" % trusted)


def _budget_boundary(profile, trusted, fallback):
    """Add the private-dispatch boundary and the strict empty-selection fallback."""
    if profile != "ci":
        raise ValueError("Hosted budget selection supports the CI profile only")
    # A private repository writer may dispatch its own branch. Public branch
    # and fork jobs must never gain reserve access from a budget setting.
    budget_trusted = (
        f"({trusted} || (vars.CI_HOSTED_RUNNERS_ENABLED == 'false' && "
        "github.event.repository.private == true && github.event_name == 'workflow_dispatch'))"
    )
    # An empty runner selection is a configuration error before allocation,
    # never an implicit fallback to paid hosted compute — but it is written as a
    # label that states the error, because GitHub routes an empty selection to
    # whatever self-hosted fleet is installed rather than refusing it. The
    # switch is a private-repository switch: a public repository's standard
    # runners are free and unlimited, so no budget or mode variable may veto
    # them, and a public job that lands on the pool is a bug rather than a
    # policy. A private repository keeps the veto, because it is the half of
    # this rule that spends money.
    # The last term reads the allowance instead of naming a hosted label: a
    # private repository that got this far has no hosted minutes left by
    # definition, so it is refused with the reason — the account switch where
    # that is what closed the tier, the spent allowance otherwise. A literal
    # here was the whole defect: it armed billed minutes for any repository whose
    # mode was unset, whatever `CI_HOSTED_BUDGET` said.
    budget_fallback = ("(!%s && github.event.repository.private == true "
                       "&& (vars.CI_HOSTED_RUNNERS_ENABLED == 'false' "
                       "&& '[\"hosted-runners-disabled\"]' || '%s') "
                       "|| '[\"ubuntu-latest\"]')" % (runner_tiers.HOSTED_UNSPENT,
                                                       runner_tiers.SPENT))
    return budget_trusted, budget_fallback


def _browser_matrix_selection(managed, fallback, profile, explicit_input, hosted_budget):
    """Keep matrix rows on their own requested runner label."""
    if profile != "ci" or explicit_input is not None:
        raise ValueError("Browser matrices support only the CI profile")
    matrix_fallback = "format('[\"{0}\"]', matrix.os)"
    if hosted_budget:
        # Every row of this matrix is a hosted product, so the row is a hosted
        # term: it keeps its image while the allowance lasts, and a private
        # repository whose month is spent refuses rather than bills.
        matrix_fallback = ("(%s && %s || '%s')" % (
            runner_tiers.HOSTED_UNSPENT, matrix_fallback, runner_tiers.SPENT))
    # The guard has to cover the whole chain: `&&` binds tighter than `||`, so an
    # unparenthesised chain leaves every term but the first outside it and a
    # Windows or macOS row resolves onto the Linux pool.
    return ("matrix.os == 'ubuntu-latest' && (" + managed.removesuffix(
        " || " + fallback
    ) + ") || " + matrix_fallback)


def _explicit_input_selection(managed, trusted, explicit_input, scalar, hosted_budget):
    """Prefer a caller's reviewed explicit input over the managed selection."""
    if explicit_input not in {"runner", "runner-labels"}:
        raise ValueError("Unsupported explicit runner input")
    default = "ubuntu-latest" if scalar else '["ubuntu-latest"]'
    value = f"toJSON(inputs.{explicit_input})" if scalar else f"inputs.{explicit_input}"
    # Existing private callers retain their reviewed explicit pool selection.
    # Public callers cannot use an input to bypass the fork/event boundary.
    explicit_allowed = "vars.CI_HOSTED_RUNNERS_ENABLED != 'false' && " if hosted_budget else ""
    # A caller's input is honoured only when it names a lane. An older caller
    # stub computes its value from `CI_RUNNER_MODE` and falls back to
    # `["private-runner-not-configured"]` when the mode is unset, and this
    # workflow used to take any value but the hosted default as a real target —
    # so that caller ran on a label no runner carries while the automation lane
    # its own repository configures sat idle. The refusal names no runner, so it
    # resolves through the chain below instead of becoming the answer.
    refusal = f"!contains(inputs.{explicit_input} || '', 'private-runner-not-configured') && "
    return (
        f"{explicit_allowed}{refusal}(github.event.repository.private || {trusted}) && "
        f"inputs.{explicit_input} != '{default}' && {value} || ({managed})"
    )


def control_lane():
    """The lane a job that mostly waits stands on: control first, hosted after.

    A change-scope classifier and the aggregate CI gate decide nothing about the
    project's toolchain; they wait. On the pool that serves work jobs a gate holds
    a work slot while it waits for the tier of its own run that needs one, and
    neither resolves: `4alvit/github-deploy-webhook` run 49587947342 and
    `4alvit/home-assistant-k3s` run 49587957232 both stalled that way and were
    cancelled to free the fleet. The ladder's own gate and closer already stand on
    `CI_RUNNER_CONTROL_LABELS` with hosted compute as the default; these jobs
    follow the same rule rather than reaching for the work pool.

    The term stays behind the trusted-event boundary for the same reason every
    other private-infrastructure term does: the control lane is self-hosted too,
    so a fork pull request must not resolve onto it by naming a variable. It also
    stays inside a private repository: a public one has free, unlimited hosted
    minutes, and a public drift or scope job queued behind a busy control lane is
    work the platform would have done for nothing.
    """
    return ("(" + METADATA_EVENT + " && github.event.repository.private == true "
            "&& vars.CI_RUNNER_CONTROL_LABELS != '' && vars.CI_RUNNER_CONTROL_LABELS)")


def hosted_while_allowed():
    """Hosted compute first for a job that only asserts, while the minutes last.

    A gate, a classifier and a closer take a fifth of a minute of compute and are
    measured entirely by how long they wait for it. Over 72 h and 2 994 required
    contexts the same twelve-second ladder gate queued p50 0.1 min / p90 5.5 min
    on hosted and p50 11.0 min / p90 63.0 min on `jit-control-<repository>`, with
    a 407-minute maximum; the closer reached 1 277. Queue, not logic, was 97 % of
    every gate's dwell, so the lane decides a merge's latency and the assertion
    never does.

    That places the term ahead of the control lane rather than behind it, and the
    guard is the condition under which hosted minutes may be spent at all:
    standard runners are free and unmetered on a public repository, so a public
    one always qualifies, and a private one qualifies until its allowance is
    spent — `CI_HOSTED_RUNNERS_ENABLED` is the account switch and
    `CI_RUNNER_HOSTED_BUDGET` (with its `CI_HOSTED_BUDGET` alias) is the tier
    lever the budget publisher writes. A private repository that reads
    `exhausted` falls through to the control lane below and keeps its dwell:
    that quarter is capacity, and this resolver does not buy it with minutes the
    account does not have.
    """
    return (
        "(github.event.repository.private != true || "
        "(vars.CI_HOSTED_RUNNERS_ENABLED != 'false' && "
        "vars.CI_RUNNER_HOSTED_BUDGET != 'exhausted' && "
        "vars.CI_HOSTED_BUDGET != 'exhausted')) && '[\"ubuntu-24.04\"]'"
    )


def metadata_labels():
    """Route a gate or classifier to hosted compute, then to the control lane.

    Hosted first while the allowance lasts, because these jobs mostly wait and
    the wait is what a merge pays for. The control lane comes next for the
    private repository whose hosted minutes are spent: it serves no work job, so
    a gate standing there cannot starve the tier of its own run. Below it the
    metadata variables still apply — a repository that names a dedicated pool for
    this work keeps it — and the chain ends at hosted compute, never at the work
    pool.
    """
    managed = runner_labels("metadata")
    inner = managed[len("${{ fromJSON("):-len(") }}")]
    return (
        "${{ fromJSON(" + hosted_while_allowed() + " || " + control_lane() + " || "
        "vars.CI_METADATA_LABELS != '' && vars.CI_METADATA_LABELS || " + inner + ") }}"
    )


def runner_labels(profile="ci", *, explicit_input=None, scalar=False, browser_matrix=False,
                  hosted_budget=False):
    """Keep hosted defaults and legacy explicit inputs, with no implicit pool reuse."""
    trusted = {"ci": TRUSTED_EVENT, "metadata": METADATA_EVENT,
               "automation": METADATA_EVENT, "release": DEFAULT_BRANCH_EVENT}[profile]
    fallback = "'[\"ubuntu-24.04\"]'"
    hosted = json.loads(fallback.strip("'"))
    if hosted_budget:
        trusted, fallback = _budget_boundary(profile, trusted, fallback)
    # The tier comes from the labels that select it, never from a mode override:
    # see scripts/runner_tiers.py for the order and the roles that refuse the pool.
    managed = runner_tiers.chain(profile, trusted)
    if browser_matrix:
        # A matrix row names a concrete runner image, so it keeps that image
        # rather than the private pool: the row is already an explicit choice.
        managed = _browser_matrix_selection(
            managed + " || " + fallback, fallback, profile, explicit_input, hosted_budget
        )
    else:
        # A private repository never falls back to paid hosted compute: an
        # event outside the trusted boundary refuses the job instead, so a fork
        # pull request cannot put unreviewed code on a hosted island. Below the
        # refusal the hosted default is the tier's own budget rather than a
        # literal, so a spent allowance ends on a label that says so instead of
        # arming minutes the account does not have.
        terminal = fallback if hosted_budget else runner_tiers.hosted_term(hosted)
        managed = managed + " || " + private_refusal(trusted) + " || " + terminal
    if explicit_input is not None:
        managed = _explicit_input_selection(
            managed, trusted, explicit_input, scalar, hosted_budget
        )
    return "${{ fromJSON(" + managed + ") }}"


def yaml_editor():
    """Use the same round-trip dependency as the coverage adapter."""
    # Generator-only dependency; reusable workflows contain the resulting expression.
    from ruamel.yaml import YAML  # pylint: disable=import-outside-toplevel

    editor = YAML(typ="rt", pure=True)
    editor.preserve_quotes = True
    editor.allow_duplicate_keys = False
    editor.indent(mapping=2, sequence=4, offset=2)
    editor.width = 4096
    return editor


class ConsumerRunnerAdapter:
    """Traverse one consumer's workflow graph without writing any files."""

    def __init__(self, directory, policy):
        self.directory = directory
        self.editor = yaml_editor()
        self.roots = dict.fromkeys(policy["validation_workflows"], "ci")
        self.roots["quality-gate.yml"] = "ci"
        beta = release_validation.channel_workflows(policy)
        if beta is not None:
            self.roots.update(dict.fromkeys(beta, "ci"))
            self.roots[release_validation.WORKFLOW] = "ci"
        if policy.get("mode", "release") == "release":
            self.roots.update({"release-pipeline.yml": "release", "release-build.yml": "release"})
        self.files = {}
        self.visited = {}

    def visit(self, name, profile, chain=()):
        """Resolve local calls and reject paths or roles that cannot be adapted safely."""
        if not re.fullmatch(r"[A-Za-z0-9_-]+\.ya?ml", name) or name in chain:
            raise ValueError("Invalid or recursive runner adapter: " + name)
        profile = self.roots.get(name, profile)
        if name in self.visited:
            if self.visited[name] != profile:
                raise ValueError("Workflow has conflicting CI/release runner profiles: " + name)
            return
        self.visited[name] = profile
        path = self.directory / WORKFLOWS / name
        if path.resolve() != self.directory.resolve() / WORKFLOWS / name:
            raise ValueError("Runner workflow must not use a symlink: " + name)
        source = path.read_text()
        workflow = self.editor.load(source)
        changed = adapt_jobs(workflow, profile, name)
        for job in workflow["jobs"].values():
            reference = job.get("uses", "")
            if reference.startswith("./.github/workflows/"):
                self.visit(reference.removeprefix("./.github/workflows/"), profile, (*chain, name))
        output = io.StringIO()
        if changed:
            self.editor.dump(workflow, output)
        self.files[WORKFLOWS + "/" + name] = output.getvalue() if changed else source


def render_consumer(directory, policy):
    """Adapt existing Linux/x64 jobs reachable from the declared CI/release graph."""
    adapter = ConsumerRunnerAdapter(directory, policy)
    for name, profile in adapter.roots.items():
        adapter.visit(name, profile)
    return adapter.files


def can_adapt_job(job):
    """Recognize only owned canonical selections, never similar custom expressions."""
    if any(step.get("uses", "").startswith("ossf/scorecard-action@")
           and str(step.get("with", {}).get("publish_results", "")).lower() == "true"
           for step in job.get("steps", [])):
        return False
    runner = job.get("runs-on")
    return runner == "ubuntu-latest" or runner in [
        *(runner_labels(profile) for profile in PROFILES), runner_labels(hosted_budget=True)
    ]


def _uses_aliases(workflow, job):
    """Report whether a merge key or explicit anchor could hide a runner value."""
    return any(
        getattr(getattr(item, "anchor", None), "value", None) or getattr(item, "merge", None)
        for item in (workflow, workflow["jobs"], job)
    )


def _adapt_job_runner(job, selected_profile, name, job_name):
    """Replace one owned runner selection, returning whether it changed."""
    runner = job.get("runs-on")
    if runner == runner_labels(hosted_budget=True):
        if selected_profile != "ci":
            raise ValueError("Keep hosted-budget selection on CI or preserve it: " + name + ":" + job_name)
        return False
    selected = "ubuntu-latest" if selected_profile == "hosted" else runner_labels(selected_profile)
    if runner == selected:
        return False
    job["runs-on"] = selected
    return True


def adapt_jobs(workflow, profile, name, *, job_profiles=None):
    """Edit owned Linux selections while preserving matrices and other platforms."""
    changed = False
    for job_name, job in workflow["jobs"].items():
        # OpenSSF's publishing service verifies this exact hosted runner label.
        # Keep its publication identity contract even during a compute outage.
        selected_profile = (job_profiles or {}).get(job_name, profile)
        if selected_profile == "preserve" or not can_adapt_job(job):
            continue
        if _uses_aliases(workflow, job):
            raise ValueError("Review aliased/merged runner adapters explicitly: " + name)
        changed = _adapt_job_runner(job, selected_profile, name, job_name) or changed
    return changed


def render_shared_workflow(filename, profile):
    """Normalize one owned workflow while keeping its explicit input contract."""
    editor = yaml_editor()
    path = ROOT / WORKFLOWS / filename
    source = path.read_text()
    workflow = editor.load(source)
    changed = False
    explicit = "runner-labels" if filename in {"auto-merge.yml", "auto-approve-reusable.yml"} else None
    budget = filename == TYPESCRIPT_CI
    selected = runner_labels(profile, explicit_input=explicit, hosted_budget=budget)
    if filename == "python-ci.yml":
        # Its APT source suite and development packages target Ubuntu 24.04.
        selected = selected.replace('["ubuntu-latest"]', '["ubuntu-24.04"]')
    for name, job in workflow["jobs"].items():
        expected = runner_labels(browser_matrix=True, hosted_budget=True) if filename == TYPESCRIPT_CI and name == "browser" else selected
        if "runs-on" in job and job["runs-on"] != expected:
            job["runs-on"] = expected
            changed = True
    output = io.StringIO()
    if changed:
        editor.dump(workflow, output)
    return output.getvalue() if changed else source


def render_workflows():
    """Update job routing only, preserving repository commands, comments and pins."""
    return {ROOT / WORKFLOWS / name: render_shared_workflow(name, profile)
            for name, profile in ACTIVE_WORKFLOWS.items()}


def main():
    """Generate the shared workflow expressions or detect drift without writing."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = render_workflows()
    drift = [path.name for path, text in files.items() if path.read_text() != text]
    if args.check and drift:
        parser.exit(1, "Runner selection drift: " + ", ".join(drift) + "\n")
    if not args.check:
        for path, text in files.items():
            path.write_text(text)
    print(f"Verified shared runner routing in {len(files)} workflows")


if __name__ == "__main__":
    main()
