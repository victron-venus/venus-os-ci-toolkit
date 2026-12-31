#!/usr/bin/env python3
"""Render a reviewed per-repository release policy. No GitHub mutations.

The policy and build/validation adapters must exist first. Copying the engine
keeps rollout independently reviewable; --check detects any vendored drift.
"""

# Keep generated workflow, vendored files and operator docs in one renderer.
# Client and renderer independently validate their input contract when vendored.
# pylint: disable=too-many-lines,duplicate-code

from __future__ import annotations

import argparse
import ast
import copy
import functools
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

# Absolute sibling source is shared by the generators and their import-based tests.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from runner_selection import metadata_labels, render_consumer, runner_labels  # pylint: disable=wrong-import-position
from tls_profile import open_url  # pylint: disable=wrong-import-position
import release_validation  # pylint: disable=wrong-import-position
import source_revision  # pylint: disable=wrong-import-position
import release_fuzz  # pylint: disable=wrong-import-position
import release_signing_workflow  # pylint: disable=wrong-import-position
import release_gh_workflow  # pylint: disable=wrong-import-position
import release_closed_workflow  # pylint: disable=wrong-import-position
import release_receipt_migration  # pylint: disable=wrong-import-position
import release_inventory_migration  # pylint: disable=wrong-import-position
import release_attempt_workflow  # pylint: disable=wrong-import-position
import release_attempt_migration  # pylint: disable=wrong-import-position
import release_push_scope  # pylint: disable=wrong-import-position
import release_proven_head  # pylint: disable=wrong-import-position
from workflow_hardening import harden_jobs  # pylint: disable=wrong-import-position

ROOT = Path(__file__).resolve().parents[1]
TOOLKIT_REPOSITORY = "victron-venus/venus-os-ci-toolkit"
SONAR_CONFIG_FILES = (".sonarcloud.properties", "sonar-project.properties")
SONAR_ORGANIZATION = "sonar.organization"
SONAR_EXCLUSIONS = "sonar.exclusions="
SONAR_CPD_EXCLUSIONS = "sonar.cpd.exclusions="
SONAR_EXCLUSION_NOTE = (
    "# Generated: every path this render writes is a vendored copy of toolkit source,",
    "# analysed once in the toolkit project, so each copy is excluded from analysis and",
    "# duplication. A consumer's own files and its own exclusions are kept.",
)
ACTION_PINS = json.loads((ROOT / ".github/action-pins.json").read_text())
ACTION_REFS = {
    pin["packageName"]: pin["packageName"] + "@" + pin["digest"] for pin in ACTION_PINS
}
CHECKOUT = ACTION_REFS["actions/checkout"]
UPLOAD = ACTION_REFS["actions/upload-artifact"]
DOWNLOAD = ACTION_REFS["actions/download-artifact"]
TOOLKIT = "victron-venus/venus-os-ci-toolkit"
WORKFLOWS = ".github/workflows"
POLICY_FILE = ".release-policy.json"
# A generated job names its module in the command it runs; the toolkit's own path
# appears beside it in the generated header comment, which runs nothing.
SCRIPT_CALL = re.compile(r"\bpython3?\s+scripts/([A-Za-z_][A-Za-z0-9_]*)\.py\b")
# A consumer either calls a toolkit workflow at an immutable revision or runs
# the bundle the toolkit rendered under that revision's name.
TOOLKIT_PIN = re.compile(
    r"victron-venus/venus-os-ci-toolkit/\.github/workflows/[\w.-]+\.ya?ml@([0-9a-f]{40})")
LOCAL_BUNDLE_PIN = re.compile(
    r"\./\.github/workflows/toolkit-[\w.-]+?-([0-9a-f]{40})\.ya?ml")
# A job that delivers or fuzzes names the revision it hands the toolkit in a
# `with:` input, not in its `uses:` ref. The ref moves with the pin wave and the
# input stays where a person last wrote it, so a tree can call one revision and
# describe another while every `uses:` scan reads it as whole.
TOOLKIT_INPUT_PIN = re.compile(
    r"(?m)^[ \t]+(?:toolkit-revision|toolkit-ref):[ \t]*'?([0-9a-f]{40})'?[ \t]*(?:#[^\n]*)?$")
CONTRACT_REQUIREMENTS = ".github/requirements-workflow-contracts.txt"
TEST_ROOT_EXPRESSION = "Path(__file__).parents[1]"
VENDORED_TEST_ROOT_EXPRESSION = "Path(__file__).parents[2]"
FULL_SCOPE = "${{ needs.scope.outputs.run == 'true' }}"
QUALITY_GATE_NAME = "quality-gate.yml"
# The canonical vendored-drift check is generated like the gate that calls it: a
# consumer declares it in validation_workflows and the render writes both, so a
# hand copy cannot quietly drift from the workflow it is supposed to run.
TOOLKIT_DRIFT_NAME = "toolkit-drift.yml"
TOOLKIT_DRIFT_PATH = f"{WORKFLOWS}/{TOOLKIT_DRIFT_NAME}"
TOOLKIT_DRIFT_SOURCE = "docs/examples/toolkit-drift.yml"
# The one step of the canonical check the toolkit's own tree does not run: this
# repository is the upstream source every bundle is rendered from, not a consumer
# that distributes them.
VENDOR_BUNDLES_STEP = (
    "      - name: Compare the vendored bundles with the recorded toolkit revision\n"
    "        run: |\n"
    "          if [ ! -f .github/ci-toolkit-workflows.lock.json ]; then\n"
    '            echo "No ci-toolkit-workflows.lock.json: this repository pins the toolkit'
    ' remotely, so it vendors no bundle to compare."\n'
    "            exit 0\n"
    "          fi\n"
    '          python3 .toolkit/scripts/vendor_workflows.py "$GITHUB_WORKSPACE"'
    " --toolkit-repository .toolkit --check\n"
)
# The canonical check is `workflow_call` only so a hosted gate can call it; a
# `self-hosted` consumer renders no gate, so this block is replaced by triggers.
STANDALONE_TRIGGER_SOURCE = "on:\n  workflow_call: {}\n"
# The check mostly waits, so it stands on the control lane with hosted compute as
# its default, never `[]` and never a bare hosted label: hosted minutes can be
# spent, and a job that resolves to `ubuntu-latest` then fails at scheduling and
# reports a red check with no runner. Every consumer gets this line, in the
# `workflow_call` variant a gate calls as well as the standalone one, because a
# hosted consumer's account has the same budget a `self-hosted` one does.
DRIFT_RUNNER_SOURCE = (
    "    runs-on: ${{ fromJSON(vars.CI_RUNNER_CONTROL_LABELS || '[\"ubuntu-24.04\"]') }}\n"
)
RELEASE_BUILD_PATH = ".github/workflows/release-build.yml"
CHANGE_SCOPE_PATH = "scripts/change_scope.py"
# The no-attribution check travels as a vendored script rather than as a second
# workflow: the gate already runs on every pull request and merge group, so a
# consumer that renders its policy is covered without adding a caller. A commit
# made through an API never passes a local hook, which is why the same check also
# reads every commit message in the range. The identities it accepts are the data
# file the commit hook reads, delivered beside it.
ATTRIBUTION_PATH = "scripts/check_attribution.py"
WORKFLOW_CONTRACTS_PATH = "scripts/workflow_contracts.py"
RELEASE_CONTROL_PATH = "scripts/release_control.py"
RELEASE_PUSH_SCOPE_PATH = "scripts/release_push_scope.py"
RELEASE_VERSIONED_PATH = "scripts/release_versioned.py"
AUTOMATIC_RELEASE_TEST_PATHS_DOC_PATH = "docs/automatic-release-test-paths.md"
GENERATED_WORKFLOW_PREFIX = "# Generated by venus-os-ci-toolkit/scripts/install_release.py;"
# What this render delivered, in the render's own words: the path, the digest of
# the exact bytes written and the toolkit revision they came from. A consumer
# check that admits render output on a header alone admits anything that types the
# header, so the authority has to be the artefact the producer emitted.
RENDER_RECORD_PATH = ".github/toolkit-render.json"
# A consumer's packaged source archive ships exactly the paths its inventory names,
# and a test compares the maintained trees against it, so a render that adds a
# maintained file has to declare it there or the tree fails its own source check.
SOURCE_INVENTORY_PATH = "source-files.json"
SOURCE_INVENTORY_TREES = (
    "scripts/", "tests/", "fuzz/", ".github/release-tests/", ".github/workflow-tests/")
SOURCE_INVENTORY_FILES = frozenset({".github/fuzz.json"})
# The base-read contract's fixture travels with the contract, and this directory
# is the one place a render owns outright: what it writes is the whole of it.
FIXTURE_ROOT = ".github/release-tests/fixtures/base_reads"
# The channel a promotion moved, recorded beside the revision it moved onto.
# A consumer pins an immutable commit because `uses:` cannot follow a moving
# ref; the channel is the other half of the same fact - which deliberate
# promotion the pin followed - and only the pass that decided it can say.
CHANNEL_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
GITHUB_TOKEN = "${{ github.token }}"
EXECUTION_CHECK_RUN_ID = "${{ job.check_run_id }}"
PUBLISH_CANDIDATE_STEP = "Publish checked candidate"
RELEASE_PIPELINE_NAME = 'release-pipeline.yml'
FUZZ_RUNNER_PATH = 'scripts/release_fuzz.py'
FUZZ_PREFLIGHT_PATH = 'scripts/fuzz_python_preflight.py'
FUZZ_DOC_PATH = 'docs/rc-fuzzing.md'
FUZZ_CONTRACT_PATH = 'tests/test_fuzz_preflight_contracts.py'
FUZZ_CONTRACT_SOURCE = 'templates/fuzz-contracts/test_fuzz_preflight_contracts.py.template'
FUZZ_CONTRACT_TEMPLATE_ROOT = 'ROOT = Path(__file__).resolve().parents[2]'
FUZZ_CONTRACT_CONSUMER_ROOT = 'ROOT = Path(__file__).resolve().parents[1]'
CONSUMER_WORKFLOW_TEST_PATH = '.github/workflow-tests/test_workflow_yaml_contracts.py'
WORKFLOW_TEST_PATH = 'tests/test_workflow_yaml_contracts.py'
# The merger is delivered, so the transport double that proves it answers the
# calls the merger makes has to be delivered too: a double a tree writes for
# itself is a hand patch the next render cannot see and cannot keep.
MERGER_WORKFLOW_PATH = '.github/workflows/auto-merge.yml'
CONSUMER_MERGER_PAIRING_PATH = '.github/workflow-tests/test_merger_transport_pairing.py'
MERGER_PAIRING_PATH = 'tests/test_merger_transport_pairing.py'
TEST_RESOLVED_ROOT = 'ROOT = Path(__file__).resolve().parents[1]'
CONSUMER_RESOLVED_ROOT = 'ROOT = Path(__file__).resolve().parents[2]'
RESOLVED_ROOT_EXPRESSION = "Path(__file__).resolve().parents[1]"
VENDORED_RESOLVED_ROOT_EXPRESSION = "Path(__file__).resolve().parents[2]"
SETUP_PYTHON = "actions/setup-python"
NEEDS_JSON = "${{ toJSON(needs) }}"
PLAN_ARTIFACT_EXPRESSION = "${{ needs.prepare.outputs.plan_artifact }}"
DEFAULT_ARTIFACT_PATTERN = "release-assets*"
LOCAL_WORKFLOW_PREFIX = "./.github/workflows/"
LOCAL_WORKFLOW_REFERENCE = r"\./\.github/workflows/[A-Za-z0-9_-]+\.ya?ml"
LADDER_REFERENCE = re.compile(
    re.escape(TOOLKIT) + r"/\.github/workflows/runner-ladder\.yml@[0-9a-f]{40}"
)
RELEASE_VALIDATION_PATH = "scripts/release_validation.py"
# What a commit is refused for, delivered to the tree rather than to CI, because
# the checks that redden a push cost a round trip, a review and a re-run while
# the same answer at commit time costs two hundred milliseconds. Both hooks and
# their installer are rendered like every other generated file, so a tree cannot
# carry a hand-written hook that drifts from the one its siblings run.
PRE_COMMIT_PATH = ".githooks/pre-commit"
COMMIT_MSG_PATH = ".githooks/commit-msg"
INSTALL_HOOKS_PATH = "scripts/install-hooks.sh"
# The co-author identities one message rule reads, delivered as data rather than
# written into either reader: the hook reads it and so does the attribution checker
# that judges pull-request titles, bodies and every commit in a range, so the
# surfaces cannot disagree about who may be a co-author.
ATTRIBUTION_ALLOWLIST_PATH = "scripts/attribution-allowlist.txt"
# The names an agent reads as its own instructions travel as one data file too, for
# the same reason and with three readers: the commit hook refuses the staging of a
# new one, `scripts/check_agent_config.py` refuses one a tree still tracks, and the
# `.gitignore` block this render writes is composed from the same lines. A hook is
# per clone and optional, and a commit made through an API never reaches one, so the
# tree is judged where the change lands as well.
AGENT_CONFIG_PATH = "scripts/check_agent_config.py"
AGENT_CONFIG_PATHS_PATH = "scripts/agent-config-paths.txt"
# A repository's own ignore file is where a shared guarantee belongs: the global
# excludes file protects the machine it is set on, and this block protects a
# contributor who has never seen it. The block is merged into the tree's file rather
# than delivered whole, because every tree already ignores something of its own.
GITIGNORE_PATH = ".gitignore"
AGENT_CONFIG_IGNORE_BEGIN = "# BEGIN toolkit agent configuration (rendered)"
AGENT_CONFIG_IGNORE_END = "# END toolkit agent configuration"
HOOK_TEMPLATES = {
    PRE_COMMIT_PATH: "templates/pre-commit.sh",
    COMMIT_MSG_PATH: "templates/commit-msg.sh",
    INSTALL_HOOKS_PATH: "templates/install-hooks.sh",
    ATTRIBUTION_ALLOWLIST_PATH: "templates/attribution-allowlist.txt",
    AGENT_CONFIG_PATHS_PATH: "templates/agent-config-paths.txt",
}
# The rendered paths a clone has to be able to execute: git runs a hook itself,
# and the installer is the one command a person types from the tree root. The
# allowlist is data and keeps the mode it is written with.
EXECUTABLE_RENDERED = frozenset({PRE_COMMIT_PATH, COMMIT_MSG_PATH, INSTALL_HOOKS_PATH})


class WorkflowLoader(yaml.SafeLoader):
    """Preserve GitHub's `on` key and reject ambiguous duplicate YAML keys."""

    yaml_implicit_resolvers = copy.deepcopy(yaml.SafeLoader.yaml_implicit_resolvers)
    for _key, _values in yaml_implicit_resolvers.items():
        yaml_implicit_resolvers[_key] = [
            item for item in _values if item[0] != "tag:yaml.org,2002:bool"
        ]

    def construct_mapping(self, node, deep=False):
        """Do not silently rewrite a workflow with duplicate mapping keys."""
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise ValueError(f"Duplicate or non-string workflow key: {key!r}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


WorkflowLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.IGNORECASE), list("tTfF")
)


def coverage_policy(policy):
    """Validate opt-in publication independently of existing local test thresholds."""
    config = policy.get("coverage")
    if config is None:
        return None
    if (
        not isinstance(config, dict)
        or set(config) != {"toolkit_ref", "reports"}
        or not isinstance(config["toolkit_ref"], str)
        or not re.fullmatch(r"[0-9a-f]{40}", config["toolkit_ref"])
        or policy.get("visibility", "public") != "public"
        or policy.get("ci_execution", "github") != "github"
    ):
        raise ValueError("coverage requires public hosted CI and an immutable toolkit_ref")
    reports = config["reports"]
    if not isinstance(reports, list) or not reports:
        raise ValueError("coverage.reports must be a nonempty list")
    names = set()
    producers = set()
    for report in reports:
        validate_coverage_report(report, policy)
        identity = (report["workflow"], report["job"], report["path"])
        if identity in producers or report["name"] in names:
            raise ValueError("Duplicate coverage producer report")
        names.add(report["name"])
        producers.add(identity)
    return config


def validate_coverage_report(report, policy):
    """Keep one report identity confined to an explicitly configured validator."""
    if not isinstance(report, dict) or set(report) != {
        "name", "workflow", "job", "path", "format", "required"
    }:
        raise ValueError("coverage report needs name, workflow, job, path, format, required")
    if (
        not isinstance(report["name"], str)
        or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", report["name"])
        or not isinstance(report["workflow"], str)
        or report["workflow"] not in policy.get("validation_workflows", [])
        or not isinstance(report["job"], str)
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", report["job"])
        or type(report["required"]) is not bool
        or not isinstance(report["format"], str)
        or report["format"] not in {"cobertura", "go", "lcov"}
    ):
        raise ValueError("Invalid coverage report identity")
    path = report["path"]
    if (
        not isinstance(path, str)
        or not re.fullmatch(r"[A-Za-z0-9_./-]+", path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        raise ValueError("coverage path must be an exact safe relative report filename")


def coverage_jobs(policy):
    """Only the separate upload caller receives OIDC; validators remain unchanged."""
    config = coverage_policy(policy)
    if config is None:
        return {}
    jobs = {}
    for report in config["reports"]:
        index = policy["validation_workflows"].index(report["workflow"])
        jobs["coverage-" + report["name"]] = {
            "needs": ["scope", f"check-{index}"],
            "if": FULL_SCOPE,
            "uses": f"{TOOLKIT}/.github/workflows/coverage-upload.yml@{config['toolkit_ref']}",
            "permissions": {"contents": "read", "actions": "read", "id-token": "write"},
            "with": {
                "artifact-name": "coverage-" + report["name"],
                "report-file": report["path"].rsplit("/", 1)[-1],
                "format": report["format"],
                "flags": report["name"],
                "required": report["required"],
            },
        }
    return jobs


def configure_ladder_coverage(job, report):
    """Require the ladder producer to publish the report policy already downloads.

    The ladder uploads whatever `artifact-name`/`artifact-path` its caller
    declares, from whichever tier ran the suite. The repository declares that
    export because only it knows what its suite writes, so the renderer verifies
    the declaration instead of inventing one: the upload caller waits on
    `coverage-<name>`, and a ladder producer that publishes anything else would
    break the chain silently.
    """
    inputs = job.get("with", {})
    if not isinstance(inputs, dict):
        raise ValueError("Ladder coverage producer with must be a mapping")
    name = "coverage-" + report["name"]
    if inputs.get("artifact-name") != name:
        raise ValueError("Ladder coverage producer must declare artifact-name: " + name)
    if inputs.get("artifact-path") != report["path"]:
        raise ValueError(
            "Ladder coverage producer must declare artifact-path: " + report["path"]
        )


def configure_shared_coverage(job, report, ref):
    """Select the language workflow's existing report without changing tests."""
    match = re.fullmatch(
        re.escape(TOOLKIT) + r"/\.github/workflows/(python|go)-ci\.yml@[0-9a-f]{40}",
        job["uses"],
    )
    if not match:
        raise ValueError(
            "Coverage producer must directly call shared Python/Go, the runner "
            "ladder, or have steps"
        )
    inputs = job.setdefault("with", {})
    if inputs.get("run-tests", True) is not True:
        raise ValueError("Shared coverage producer must enable tests unconditionally")
    expected = "coverage.xml" if match[1] == "python" else "coverage.out"
    working = inputs.get("working-directory", ".")
    if not isinstance(working, str):
        raise ValueError("Shared coverage working-directory must be a path string")
    expected = expected if working == "." else working.rstrip("/") + "/" + expected
    if report["path"] != expected or report["format"] != {"python": "cobertura", "go": "go"}[match[1]]:
        raise ValueError("Shared coverage profile must match its language and working-directory report")
    base = "coverage-" + report["name"]
    if inputs.get("coverage-artifact-name", base) != base:
        raise ValueError("Shared job cannot export multiple coverage profiles")
    inputs["coverage-artifact-name"] = base
    job["uses"] = job["uses"].rsplit("@", 1)[0] + "@" + ref


def managed_coverage_export(previous, exported):
    """Distinguish prior generated exports from unrelated repository-owned steps."""
    options = previous.get("with", {})
    return (
        set(previous) == set(exported)
        and previous["name"] == exported["name"]
        and re.fullmatch(r"actions/upload-artifact@[0-9a-f]{40}", previous.get("uses", ""))
        and isinstance(options, dict)
        and set(options) == set(exported["with"])
        and all(options[key] == exported["with"][key] for key in ("name", "if-no-files-found", "retention-days"))
    )


def configure_custom_coverage(job, report):
    """Append or refresh one managed export while retaining diagnostic artifacts."""
    steps = job.get("steps")
    if not isinstance(steps, list):
        raise ValueError("Coverage producer requires an existing steps list")
    if any(step.get("uses", "").startswith("codecov/codecov-action@") for step in steps):
        raise ValueError("Review removal of the existing Codecov upload before opting this producer in")
    step_id = "export_coverage_" + report["name"].replace("-", "_")
    exported = {
        "name": "Export coverage: " + report["name"],
        "id": step_id,
        "uses": UPLOAD,
        "with": {
            "name": "coverage-" + report["name"] + "-${{ github.run_attempt }}",
            "path": report["path"],
            "if-no-files-found": "error",
            "retention-days": 7,
        },
    }
    existing = [index for index, step in enumerate(steps) if step.get("id") == step_id]
    if len(existing) > 1:
        raise ValueError("Duplicate generated coverage step")
    if existing:
        if not managed_coverage_export(steps[existing[0]], exported):
            raise ValueError("Coverage step id collides with a repository-owned step")
        previous = steps[existing[0]]
        previous["uses"] = exported["uses"]
        previous["with"].update(exported["with"])
    else:
        steps.append(exported)


def coverage_yaml():
    """Load the generator-only round-trip dependency only for opted-in profiles."""
    try:
        # Consumers vendor the lightweight contract checker, not this editor.
        # pylint: disable-next=import-outside-toplevel
        from ruamel.yaml import YAML
        # pylint: disable-next=import-outside-toplevel
        from ruamel.yaml.comments import CommentedMap
    except ImportError as error:
        raise ValueError(
            "Coverage rendering requires .github/requirements-generator.txt; "
            "install it with pip --require-hashes --only-binary=:all:"
        ) from error
    editor = YAML(typ="rt", pure=True)
    editor.allow_duplicate_keys = False
    editor.preserve_quotes = True
    editor.indent(mapping=2, sequence=4, offset=2)
    editor.width = 4096
    return editor, CommentedMap


def coverage_pin_comment(mapping, version):
    """Update a uses-node label without rewriting shell literals or losing notes."""
    comment = mapping.ca.items.get("uses", [None, None, None, None])[2]
    if comment is None:
        mapping.yaml_add_eol_comment(version, key="uses")
        return
    existing = comment.value.removeprefix("#").strip()
    suffix = re.sub(r"^(?:v(?a:\d)[\w.-]*|main)(?:\s+|$)", "", existing)
    mapping.yaml_add_eol_comment(version + (" " + suffix if suffix else ""), key="uses")


def validate_editable_coverage_job(job):
    """Do not mutate shared aliases or merged settings through a selected producer."""
    if not isinstance(job, dict) or "strategy" in job:
        raise ValueError("Coverage producer must be an existing non-matrix job")
    objects = [job, job.get("with"), job.get("steps")]
    for step in job.get("steps", []):
        if step.get("id", "").startswith("export_coverage_"):
            objects.extend([step, step.get("with")])
    if any(
        getattr(getattr(item, "anchor", None), "value", None) or getattr(item, "merge", None)
        for item in objects
    ):
        raise ValueError("Coverage producer settings must not use YAML anchors or merges")


def annotate_coverage_export(job, report, mapping_type):
    """Apply the canonical action label to the managed export node only."""
    step_id = "export_coverage_" + report["name"].replace("-", "_")
    version = next(
        pin["version"] for pin in ACTION_PINS
        if pin["packageName"] == "actions/upload-artifact"
    )
    for index, step in enumerate(job["steps"]):
        if step.get("id") == step_id:
            if not isinstance(step, mapping_type):
                step = mapping_type(step)
                job["steps"][index] = step
            coverage_pin_comment(step, version)
            return


def coverage_adapters(directory, policy):
    """Export existing reports declaratively without rerunning or changing tests."""
    config = coverage_policy(policy)
    if config is None:
        return {}
    editor, mapping_type = coverage_yaml()
    workflows = {}
    for report in config["reports"]:
        filename = report["workflow"]
        if filename not in workflows:
            source = (directory / WORKFLOWS / filename).read_text()
            # Fail duplicate keys before editing; never construct Python objects.
            yaml.load(source, Loader=WorkflowLoader)
            workflows[filename] = editor.load(source)
        job = workflows[filename].get("jobs", {}).get(report["job"])
        validate_editable_coverage_job(job)
        if "uses" in job:
            reference = job["uses"]
            if isinstance(reference, str) and LADDER_REFERENCE.fullmatch(reference):
                configure_ladder_coverage(job, report)
            else:
                configure_shared_coverage(job, report, config["toolkit_ref"])
                coverage_pin_comment(job, "main")
        else:
            configure_custom_coverage(job, report)
            annotate_coverage_export(job, report, mapping_type)
    files = {}
    for name, workflow in workflows.items():
        output = io.StringIO()
        editor.dump(workflow, output)
        files[WORKFLOWS + "/" + name] = output.getvalue()
    return files


# Wide enough that no generated scalar is folded; a folded value would start on a
# continuation line instead of the line holding its key.
UNFOLDED_WIDTH = 10**9


class Dumper(yaml.SafeDumper):
    """Write workflow YAML with readable literal blocks for multiline strings."""

    def increase_indent(self, flow=False, indentless=False):
        """Indent sequence entries consistently with the fleet's YAML linters."""
        return super().increase_indent(flow, indentless=False)

    def ignore_aliases(self, data):
        """Repeat a shared step rather than writing an anchor and its alias."""
        return True


def multiline(dumper, text):
    """Represent multiline commands and documentation as YAML literal blocks."""
    return dumper.represent_scalar(
        "tag:yaml.org,2002:str", text, style="|" if "\n" in text else None
    )


Dumper.add_representer(str, multiline)


def dump(data):
    """Serialize one generated workflow with its source-of-truth comment.

    Never fold a plain scalar onto continuation lines. A value that starts on the
    next line is legal YAML and GitHub accepts it, but strict config readers, such
    as the run.cloud check that gates every pull request, reject the file with
    "unexpected indent" and "expected key".
    """
    text = (
        GENERATED_WORKFLOW_PREFIX + " edit .release-policy.json.\n"
    ) + yaml.dump(
        harden_jobs(data), Dumper=Dumper, sort_keys=False, width=UNFOLDED_WIDTH
    )
    for pin in ACTION_PINS:
        reference = ACTION_REFS[pin["packageName"]]
        text = re.sub(
            r"(?m)(uses: " + re.escape(reference) + r")$",
            lambda match, version=pin["version"]: match[0] + " # " + version,
            text,
        )
    text = re.sub(
        r"(?m)(uses: " + re.escape(TOOLKIT) + r"/\.github/workflows/[a-z-]+\.yml@[0-9a-f]{40})$",
        r"\1 # main",
        text,
    )
    return text


GATE_PERMISSION_NOTE = (
    "  actions: write  # NOSONAR - a called workflow must declare every scope its "
    "callers may grant; each validator job narrows actions to its own need.\n"
)


def dump_gate(data):
    """Serialize a gate and explain its required workflow-level write grant.

    GitHub refuses a caller that grants `actions: write` to a called workflow
    whose top-level block omits that scope (startup_failure), and the release
    pipeline grants it for the runner ladder. Sonar's githubactions:S8233 asks
    for that grant to move down to a job, which the callee contract forbids, so
    the reviewed line keeps the required grant and explains it.
    """
    text = dump(data)
    note = "\n  actions: write\n"
    if text.count(note) != 1:
        raise ValueError("Generated gate must declare one workflow-level actions scope")
    return text.replace(note, "\n" + GATE_PERMISSION_NOTE)


def platform_path(value, key):
    """Admit one trailing slash for a platform surface directory prefix.

    The classifier distinguishes an exact file from a directory written with its
    trailing slash, and only `platform_paths` names directories.
    """
    if key == "platform_paths" and value.endswith("/"):
        return value[:-1]
    return value


def scope_policy(policy):
    """Validate explicit documentation exceptions and mandatory validators."""
    config = policy.get("change_scope", {})
    allowed = {"documentation_paths", "required_paths", "always_validate_workflows",
               "automatic_release_test_paths", "platform_paths"}
    if not isinstance(config, dict) or set(config) - allowed:
        raise ValueError(
            "change_scope must contain only reviewed path and workflow lists"
        )
    result = {}
    for key in allowed:
        values = config.get(key, [])
        if (
            not isinstance(values, list)
            or any(
                not isinstance(value, str)
                or not value
                or not value.isprintable()
                or value.startswith("/")
                or any(part in {"", ".", ".."} for part in platform_path(value, key).split("/"))
                or any(char in value for char in "\\*?[]")
                for value in values
            )
            or len(values) != len(set(values))
        ):
            raise ValueError(f"change_scope.{key} must be unique exact relative paths")
        result[key] = values
    if set(result["always_validate_workflows"]) - set(
        policy.get("validation_workflows", [])
    ):
        raise ValueError("always_validate_workflows must name configured validators")
    if "automatic_release_test_paths" in config:
        selected = release_push_scope.validate_paths(result["automatic_release_test_paths"])
        if (policy.get("mode", "release") != "release" or not policy.get("versioning")
                or selected.intersection(result["required_paths"])):
            raise ValueError("Automatic release test paths must not replace required paths or validation")
    return result


def validation_oidc_workflows(policy):
    """Allow OIDC only for explicitly selected, configured validator filenames."""
    selected = policy.get("validation_oidc_workflows", [])
    if (
        not isinstance(selected, list)
        or any(
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]+\.ya?ml", name)
            or name in {QUALITY_GATE_NAME, RELEASE_PIPELINE_NAME}
            for name in selected
        )
        or len(selected) != len(set(selected))
    ):
        raise ValueError("validation_oidc_workflows must be unique validator filenames")
    validators = policy.get("validation_workflows", [])
    if not isinstance(validators, list) or any(
        not isinstance(name, str) for name in validators
    ):
        raise ValueError("validation_workflows must be a list of filenames")
    if set(selected) - set(validators):
        raise ValueError("validation_oidc_workflows must name configured validators")
    return set(selected)


def scope_job(policy, *, force_input=False):
    """Classify the complete Git diff before installing project toolchains."""
    config = scope_policy(policy)
    force_full = "true"
    if "change_scope" in policy:
        force_full = (
            "${{ inputs.force-full && 'true' || 'false' }}" if force_input else "false"
        )
    return {
        "name": "Change scope",
        "runs-on": metadata_labels(),
        "timeout-minutes": 5,
        "outputs": {
            "run": "${{ steps.scope.outputs.run }}",
            "reason": "${{ steps.scope.outputs.reason }}",
            "platform": "${{ steps.scope.outputs.platform }}",
        },
        "steps": [
            {
                "uses": CHECKOUT,
                "with": {"persist-credentials": False, "fetch-depth": 0},
            },
            {
                "id": "scope",
                "name": "Classify documentation and build inputs",
                "env": {
                    "DOCUMENTATION_PATHS": json.dumps(config["documentation_paths"]),
                    "REQUIRED_PATHS": json.dumps(config["required_paths"]),
                    "PLATFORM_PATHS": json.dumps(config["platform_paths"]),
                    "FORCE_FULL": force_full,
                },
                "run": (
                    'args=()\nif [[ "$FORCE_FULL" == true ]]; then args+=(--force); fi\n'
                    'python3 scripts/change_scope.py "${args[@]}" '
                    '--documentation-paths-json "$DOCUMENTATION_PATHS" '
                    '--required-paths-json "$REQUIRED_PATHS" '
                    '--platform-paths-json "$PLATFORM_PATHS"\n'
                ),
            },
        ],
    }


def attribution_job():
    """Refuse an unknown co-author or an AI attribution in a change's own words.

    The job reads the event file, so it needs history and nothing from the
    caller: the title and body of a pull request, and every commit message in the
    range. It is in the gate's always-run set because a documentation-only pull
    request is exactly where a quoted trailer must still be told apart from a
    written one.
    """
    return {
        "name": "No attribution",
        "runs-on": metadata_labels(),
        "timeout-minutes": 5,
        "steps": [
            {
                "uses": CHECKOUT,
                "with": {"persist-credentials": False, "fetch-depth": 0},
            },
            {
                "name": "Refuse an unknown co-author or AI attribution",
                "env": {"EVENT_NAME": "${{ github.event_name }}"},
                "run": 'python3 scripts/check_attribution.py --event-name "$EVENT_NAME"\n',
            },
        ],
    }


def agent_config_job():
    """Refuse a tree that still tracks an agent instruction file, wherever it came from.

    The hook refuses the staging of a new one, but it is per clone and optional, and
    a commit made through the API never reaches it. So the job judges the tree the
    change results in rather than the lines it moves: a file that was already
    tracked and untouched by a pull request is still a file the repository
    publishes, and a diff-shaped check would call that clean. It names the file and
    the commit, and separates a name this change introduced from one it inherited.
    History is fetched because the base tree is what tells the two apart.
    """
    return {
        "name": "No agent configuration",
        "runs-on": metadata_labels(),
        "timeout-minutes": 5,
        "steps": [
            {
                "uses": CHECKOUT,
                "with": {"persist-credentials": False, "fetch-depth": 0},
            },
            {
                "name": "Refuse a tracked agent instruction file",
                "env": {"EVENT_NAME": "${{ github.event_name }}"},
                "run": 'python3 scripts/check_agent_config.py --event-name "$EVENT_NAME"\n',
            },
        ],
    }


def agent_config_step_workflow(job):
    """Render one job as the YAML a hand-rendered workflow can append.

    `standalone_drift_workflow` edits the canonical drift file in place, so a second
    check has to arrive as YAML rather than as a second file: a tree that renders no
    gate would otherwise need a new automatic workflow declared in its own policy
    before the render would even pass, and the file it already declares is triggered
    on exactly the events this check needs. The job is serialized through `dump`, so
    it carries the same hardening step and the same pin comments as every other
    generated job - a pin comment is a contract a consumer's linter reads.
    """
    text = dump({"jobs": {"agent-config": job}})
    lines = text.splitlines(True)
    start = next(index for index, line in enumerate(lines) if line.startswith("  agent-config:"))
    return "".join(lines[start:])


def automatic_push_admission(policy, prepare):
    """Retain preparation's exact-predecessor proof; scope always stays forced full."""
    if scope_policy(policy)["automatic_release_test_paths"]:
        prepare["steps"].append(release_push_scope.receipt_step(UPLOAD))


QUALITY_GATE_SCRIPT = """python3 - <<'PY'
import json, os, urllib.error, urllib.request

results = json.loads(os.environ['RESULTS'])
expected = __EXPECTED__
always = __ALWAYS__
prerequisites = __PREREQUISITES__
if set(results) != set(expected) or set(prerequisites) != set(expected):
    raise SystemExit('Validation job inventory differs')
scope = results['scope']
outputs = scope.get('outputs', {})
run = outputs.get('run')
if scope['result'] != 'success' or run not in {'true', 'false'}:
    # A starved scope is refused here and never counted as unevaluated: without its
    # answer no validator's expected result is known, so a pass would publish
    # "everything passed" for a run in which nothing was judged.
    print('Change scope result: ' + str(scope['result']))
    raise SystemExit('Change scope did not succeed')
if run == 'false' and outputs.get('reason') != 'documentation-only':
    raise SystemExit('Unproven documentation-only scope')


def read_jobs():
    \"\"\"Every job this attempt recorded: the only record of whether one ever ran.

    A validator no runner was placed on settles `cancelled` with `runner_name: ""`
    and an empty step list, which is the absence of a verdict on the tree rather
    than a verdict against it. The `needs` context carries the result alone, so the
    run's own jobs are what tells the two apart; a read that fails returns None and
    the reason, never an empty list, because a list nobody read is not evidence.
    \"\"\"
    base = (os.environ.get('GITHUB_API_URL') or 'https://api.github.com').rstrip('/')
    attempt = os.environ.get('GITHUB_RUN_ATTEMPT') or '1'
    path = ('/repos/' + os.environ['GITHUB_REPOSITORY'] + '/actions/runs/' +
            os.environ['GITHUB_RUN_ID'] + '/attempts/' + attempt + '/jobs?per_page=100')
    request = urllib.request.Request(base + path, headers={
        'Authorization': 'Bearer ' + (os.environ.get('GH_TOKEN') or ''),
        'Accept': 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'venus-os-ci-toolkit-quality-gate'})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response).get('jobs') or [], ''
    except (urllib.error.HTTPError, OSError, ValueError) as error:
        return None, str(error)


read = {}


def legs(name):
    \"\"\"This run's jobs under one `needs` key, matched by the job's name segments.

    A called workflow's job is named after the caller's key, so `check-2` is a
    segment of `check-2 / Secret recovery (macos-26, 3.12)` and of the deeper
    `checks / check-2 / ...` a caller one level up records. Matching the segment
    rather than the string keeps `check-2` from matching `check-20`.
    \"\"\"
    if 'answer' not in read:
        read['answer'] = read_jobs()
    jobs, why = read['answer']
    if jobs is None:
        return None, 'this run\\'s jobs could not be read: ' + why
    return [job for job in jobs
            if name in [part.strip() for part in str(job.get('name') or '').split(' / ')]], ''


def title(job, name):
    \"\"\"The job's own name below its caller, so a matrix worker is named as it is.\"\"\"
    segments = [part.strip() for part in str(job.get('name') or '').split(' / ')]
    return (segments[-1] if segments[-1] else name) if segments else name


def unevaluated(name):
    \"\"\"The jobs behind this validator that never got a runner, or why none was read.

    Each job is judged on its own, because a validator is a container of them: one
    that took a step ran, and a job that ran and did not succeed fails the
    validator; one with no runner and no step evaluated nothing and is named. A
    validator where all forty jobs starved and one where two of forty did are the
    same absence told with a different count, and neither is a verdict on the tree.
    \"\"\"
    matched, why = legs(name)
    if matched is None:
        return None, why
    if not matched:
        return None, ('no job of this run is named ' + name +
                      ', so what it evaluated cannot be told')
    starved = []
    for job in matched:
        if str(job.get('status') or '') != 'completed':
            return None, ('it has not settled: the job is ' + str(job.get('status') or
                                                                 'unknown'))
        runner = str(job.get('runner_name') or '').strip()
        steps = job.get('steps') or []
        if not steps:
            if runner:
                return None, ('runner ' + runner + ' was assigned and no step is recorded, so '
                              'whether anything was evaluated cannot be told')
            starved.append(title(job, name))
            continue
        if str(job.get('conclusion') or '') not in ('success', 'skipped'):
            return None, ('it settled ' + str(job.get('conclusion') or 'unknown') +
                          ' after ' + str(len(steps)) + ' step(s) on ' +
                          (runner or 'no runner') + ' as ' + title(job, name))
    if not starved:
        return None, ('every job behind it settled without a failure, so what it did '
                      'not evaluate cannot be told')
    return starved, ''


failed, not_started, never_ran = {}, {}, {}
for name, waited_on in prerequisites.items():
    result = results[name]['result']
    wanted = 'success' if run == 'true' or name in always else 'skipped'
    if result == wanted:
        continue
    if result in ('cancelled', 'abandoned', 'timed_out') and wanted == 'success':
        starved, evidence = unevaluated(name)
        if starved:
            never_ran[name] = starved
            continue
        failed[name] = {'actual': result, 'expected': wanted, 'evidence': evidence}
        continue
    blockers = [job for job in waited_on if results[job]['result'] != 'success']
    if result == 'skipped' and blockers:
        not_started[name] = blockers[0]
    else:
        failed[name] = {'actual': result, 'expected': wanted}
declared = 'unevaluated: ' + str(sum(len(labels) for labels in never_ran.values())) + (
    ' (' + ', '.join(os.environ['GITHUB_REPOSITORY'] + '#' + name + ':' + label
                     for name in sorted(never_ran) for label in never_ran[name]) + ')'
    if never_ran else '')
summary = os.environ.get('GITHUB_STEP_SUMMARY')
if summary:
    try:
        with open(summary, 'a', encoding='utf-8') as handle:
            handle.write('\\n' + declared + '\\n')
    except OSError:
        pass
output = os.environ.get('GITHUB_OUTPUT')
if output:
    try:
        with open(output, 'a', encoding='utf-8') as handle:
            handle.write('unevaluated=' + declared + '\\n')
    except OSError:
        pass
for name in sorted(never_ran):
    print('unevaluated leg: ' + name + ' settled ' + str(results[name]['result']) +
          ' with no runner assigned and no step run on ' + ', '.join(never_ran[name]))
print(declared)
if failed:
    message = f'Validation did not pass: {failed}'
    if not_started:
        message += (f'; never started behind a prerequisite that did not succeed: {not_started}')
    raise SystemExit(message)
if never_ran:
    print('A leg no runner was placed on evaluated nothing; it is recorded as '
          'unevaluated above, not as passed.')
print('Documentation-only: required checks passed; build checks skipped.' if run == 'false'
      else 'All validation workflows passed.')
PY
"""


def quality_gate_script(jobs, always):
    """Accept only the exact intentional skips authorized by a successful scope job.

    The gate names the jobs each validator waits on because GitHub reports a
    validator that a failed dependency skipped in the same state as one a policy
    skipped: with only the results table, one failed prerequisite is reported as a
    failure of every job behind it. The table lets the gate count that skip
    against the job that stopped it and leave an unexplained skip a failure.

    A validator that ends `cancelled` because no runner was ever placed is neither a
    pass nor a failure: the job behind it has `runner_name: ""` and no step, which is
    the absence of a verdict on the tree. That judgement is per job, because a
    validator is a container of them - the matrix worker nobody placed and the
    thirty-nine that ran are not one fact - and each absent job is recorded as
    `unevaluated` with its own name in the summary. A `cancelled` job that took a
    step, a `failure`, a skip nobody authorized and an evidence the gate could not
    read all still fail.
    """
    prerequisites = {
        name: (job["needs"],)
        if isinstance(job.get("needs"), str)
        else tuple(job.get("needs", []))
        for name, job in sorted(jobs.items())
    }
    return (
        QUALITY_GATE_SCRIPT.replace("__EXPECTED__", repr(sorted(jobs)))
        .replace("__ALWAYS__", repr(sorted(always)))
        .replace("__PREREQUISITES__", repr(prerequisites))
    )


def scope_validation_jobs(jobs, always, single_entry):
    """Order checks after classification and preserve configuration prerequisites."""
    for name, job in jobs.items():
        if name == "scope":
            continue
        job["needs"] = ["scope"]
        if name.startswith("check-") and single_entry:
            job["needs"].append("workflow-contracts")
        if name not in always:
            job["if"] = FULL_SCOPE


def validate_shell_permissions(workflow, filename):
    """Require explicit permissions before narrowing any shell job's inherited cap."""
    # Shell commands may upload SARIF directly or through an arbitrary script.
    # Require their author to declare scopes before narrowing an inherited cap.
    for name, job in workflow.get("jobs", {}).items():
        if (
            "permissions" not in workflow
            and "permissions" not in job
            and any("run" in step for step in job.get("steps", []))
        ):
            raise ValueError(
                f"{filename}: job {name} has shell steps with inherited permissions; "
                "declare job or workflow permissions explicitly, including "
                "security-events: write when uploading SARIF"
            )


def job_requires_security_events(directory, filename, workflow, job, chain):
    """Inspect one validator without guessing an opaque reusable workflow's scope."""
    defaults = workflow.get("permissions", {})
    requires_write = (
        permission_level(job.get("permissions", defaults), "security-events") == "write"
    )
    reference = job.get("uses", "")
    if reference.startswith("./"):
        if not re.fullmatch(LOCAL_WORKFLOW_REFERENCE, reference):
            raise ValueError(f"Invalid local workflow reference: {reference}")
        # Validate the call even when this job already requests write access.
        nested_requires_write = requires_security_events(
            directory, reference.rsplit("/", 1)[1], (*chain, filename)
        )
        requires_write = requires_write or nested_requires_write
    elif reference and "permissions" not in job and "permissions" not in workflow:
        return True
    return requires_write or any(
        re.match(r"github/codeql-action/(analyze|upload-sarif)@", step.get("uses", ""))
        for step in job.get("steps", [])
    )


def requires_security_events(directory, filename, chain=()):
    """Keep SARIF writes only for validators that request or inherit that scope."""
    if filename in chain:
        raise ValueError(f"Recursive local workflow call: {chain} -> {filename}")
    # BaseLoader constructs strings/containers and cannot instantiate Python objects.
    workflow = yaml.load(  # nosec B506
        (directory / WORKFLOWS / filename).read_text(),
        Loader=yaml.BaseLoader,
    )
    validate_shell_permissions(workflow, filename)
    requires_write = (
        permission_level(workflow.get("permissions", {}), "security-events") == "write"
    )
    # Every local call must be inspected; an earlier grant cannot hide an error.
    for job in workflow.get("jobs", {}).values():
        job_requires_write = job_requires_security_events(
            directory, filename, workflow, job, chain
        )
        requires_write = requires_write or job_requires_write
    return requires_write


def validator_inputs(policy):
    """Declared workflow-call inputs for configured validators, by filename.

    The renderer owns every byte of quality-gate.yml, so a caller input that
    exists only as a hand edit is lost on the next render. A consumer declares
    the inputs here and the generated caller keeps them.
    """
    declared = policy.get("validation_inputs", {})
    if not isinstance(declared, dict):
        raise ValueError("validation_inputs must map validator filenames to inputs")
    validators = policy.get("validation_workflows", [])
    if not isinstance(validators, list) or any(
        not isinstance(name, str) for name in validators
    ):
        raise ValueError("validation_workflows must be a list of filenames")
    for filename, inputs in declared.items():
        if filename not in validators:
            raise ValueError("validation_inputs must name a configured validator")
        if not isinstance(inputs, dict) or not inputs:
            raise ValueError(
                f"validation_inputs.{filename} must be a nonempty mapping"
            )
        for name, value in inputs.items():
            if (
                not isinstance(name, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]+", name)
                or not isinstance(value, str)
                or not value
                or not value.isprintable()
            ):
                raise ValueError(
                    f"validation_inputs.{filename} must hold printable scalar values"
                )
    return declared


def declared_workflow_inputs(directory, filename):
    """Read the input names a configured validator actually declares."""
    path = directory / WORKFLOWS / filename
    if not path.is_file():
        raise ValueError(f"validation_inputs names an absent validator: {filename}")
    # BaseLoader constructs only strings and containers from consumer YAML.
    workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)  # nosec B506
    triggers = workflow.get("on")
    if not isinstance(triggers, dict) or not isinstance(
        triggers.get("workflow_call"), dict
    ):
        raise ValueError(f"validation_inputs requires workflow_call: {filename}")
    inputs = triggers["workflow_call"].get("inputs") or {}
    if not isinstance(inputs, dict):
        raise ValueError(f"{filename}: workflow_call inputs must be a mapping")
    return set(inputs)


def validation_job(policy, directory, filename, oidc):
    """Build one callable validator with its explicitly required permissions."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.ya?ml", filename) or filename in {
        QUALITY_GATE_NAME,
        RELEASE_PIPELINE_NAME,
    }:
        raise ValueError(f"Invalid/recursive validation workflow: {filename}")
    # `write` covers validators that run the shared runner ladder: its gate
    # reads job conclusions and its closer cancels tiers left without a runner.
    # A called workflow can never widen what its caller grants, and a job cannot
    # widen its workflow's top-level block, so the grant has to be exact here.
    permissions = {"contents": "read", "actions": "write"}
    if filename in oidc:
        permissions["id-token"] = "write"
    if (
        filename != TOOLKIT_DRIFT_NAME
        and policy.get("visibility") != "private"
        and (directory is None or requires_security_events(directory, filename))
    ):
        permissions["security-events"] = "write"
    job = {"uses": LOCAL_WORKFLOW_PREFIX + filename}
    inputs = validator_inputs(policy).get(filename)
    if inputs:
        if directory is not None:
            undeclared = set(inputs) - declared_workflow_inputs(directory, filename)
            if undeclared:
                # An input the callee does not declare is silently dropped by
                # GitHub, which would quietly widen what the gate runs.
                raise ValueError(
                    f"{filename}: undeclared workflow_call inputs: {sorted(undeclared)}"
                )
        job["with"] = dict(inputs)
    job["permissions"] = permissions
    return job


def workflow_contract_job(directory, policy=None):
    """Run the toolkit's own contracts or the consumer's vendored contract suite."""
    is_toolkit = directory is not None and not is_consumer(directory, policy)
    workflow_test_command = (
        "python3 -m unittest discover -s tests -p 'test_workflow_yaml_contracts.py'"
        if is_toolkit
        else "python3 -m unittest discover -s .github/workflow-tests -p 'test_*.py'"
    )
    job = {
        "name": "CI configuration contracts",
        "runs-on": runner_labels(),
        "timeout-minutes": 5,
        "steps": [
            {"uses": CHECKOUT, "with": {"persist-credentials": False}},
            {
                "uses": ACTION_REFS[SETUP_PYTHON],
                "with": {"python-version": "3.12"},
            },
            {
                "run": "python3 -m pip install --require-hashes --only-binary=:all: "
                f"-r {CONTRACT_REQUIREMENTS}"
            },
            {"run": "python3 scripts/workflow_contracts.py"},
            {"run": "python3 scripts/workflow_contracts.py --workflow-layout"},
            {"run": workflow_test_command},
        ],
    }
    if (
        directory is not None
        and (directory / "uv.lock").is_file()
        and (directory / "pyproject.toml").is_file()
    ):
        # A dependency bot reports a lock it could not regenerate in a comment and
        # leaves the branch green, so the commit can carry a new requirement pin
        # the lock never learned. Assert the pair here: comparing the two files
        # needs no resolution, no network and no interpreter download.
        install = next(
            index
            for index, step in enumerate(job["steps"])
            if str(step.get("run", "")).startswith("python3 -m pip install")
        )
        job["steps"].insert(install + 1, {
            "name": "Verify uv.lock records every pinned requirement",
            "run": "python3 scripts/check_locked_dependencies.py",
        })
    if is_toolkit:
        # A reviewed disposition can expire inside any merge window, and the full
        # suite that also covers it is one of the slowest jobs. Fail here first.
        job["steps"].insert(2, {
            "name": "Fail before any reviewed Trivy disposition expires",
            "run": "python3 scripts/check_trivy_ignore_expiry.py",
        })
        job["steps"].insert(-1, {
            "name": "Validate the required source package inventory",
            "run": "python3 - <<'PY_INVENTORY'\n"
            "from pathlib import Path\n"
            "from scripts.toolkit_source import inventory\n"
            "inventory(Path.cwd())\n"
            "PY_INVENTORY\n",
        })
        job["steps"].append({
            "name": "Verify the documented scope regeneration procedure",
            "run": "python3 -m unittest discover -s tests "
            "-p 'test_change_scope_runbook.py' -v",
        })
    configure_python_preflight(job, directory)
    consumer_docs_validation(job, directory, consumer_checks_policy(policy or {}))
    return job


def configure_python_preflight(job, directory):
    """Add deterministic checks to the existing public consumer contract job."""
    manifest = directory / release_fuzz.MANIFEST if directory is not None else None
    if manifest is not None and manifest.exists() and release_fuzz.manifest(directory)["language"] == "python":
        # Preserve the existing contract/setup allowance plus four bounded
        # preflight minutes and one minute for failure diagnostics.
        job["timeout-minutes"] = 10
        # Reuse the small existing Python job; only locked wheels are cached.
        # Full history allows the preflight selector to skip unrelated changes.
        checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        interpreter = next(step for step in job["steps"] if step.get("uses", "").startswith(SETUP_PYTHON + "@"))
        checkout.setdefault("with", {})["fetch-depth"] = 0
        if (directory / ".github/requirements-fuzz.txt").is_file():
            interpreter.setdefault("with", {}).update({"cache": "pip", "cache-dependency-path": ".github/requirements-fuzz.txt\n" + CONTRACT_REQUIREMENTS})
        step = {
            "name": "Replay relevant Python fuzz seeds and verify instrumentation",
            "id": "fuzz_preflight",
            "if": "${{ github.event.repository.private == false && needs.scope.outputs.run == 'true' }}",
            "run": 'python3 scripts/release_fuzz.py preflight --if-changed --output "$RUNNER_TEMP/fuzz-preflight"',
        }
        diagnostics = {
            "name": "Retain failed fuzz preflight diagnostics",
            "if": "${{ failure() && steps.fuzz_preflight.outcome == 'failure' }}",
            "uses": UPLOAD,
            "with": {
                "name": "fuzz-preflight-${{ github.run_attempt }}",
                "path": "${{ runner.temp }}/fuzz-preflight",
                "retention-days": 7,
                "if-no-files-found": "ignore",
            },
        }
        job["steps"] = [old for old in job["steps"] if old.get("name") not in {step["name"], diagnostics["name"]}] + [step, diagnostics]


def release_contract_python(policy):
    """Select a supported interpreter for the consumer's release acceptance tests."""
    version = policy.get("release_contract_python", "3.12")
    if not isinstance(version, str) or version not in {"3.11", "3.12", "3.13", "3.14"}:
        raise ValueError("release_contract_python must be a string from 3.11 through 3.14")
    return version


def release_contract_job(policy, directory):
    """Run original toolkit tests or a consumer's exported release contracts."""
    canonical = directory is not None and not is_consumer(directory, policy)
    tests = "tests" if canonical else ".github/release-tests"
    requirements = ".github/requirements-generator.txt" if canonical else CONTRACT_REQUIREMENTS
    if canonical:
        requirements += " -r tools/secret_control/requirements-github-lock.txt"
    job = {
        "name": "Release tooling contracts",
        "runs-on": runner_labels(),
        # The suite exceeds five minutes on a loaded hosted runner; a budget that
        # cancels it reports an infrastructure stop as an unfinished validation.
        "timeout-minutes": 10,
        "steps": [
            {"uses": CHECKOUT, "with": {"persist-credentials": False}},
            {
                "uses": ACTION_REFS[SETUP_PYTHON],
                "with": {"python-version": release_contract_python(policy)},
            },
            {
                "run": "python3 -m pip install --require-hashes --only-binary=:all: "
                f"-r {requirements}"
            },
            {"run": f"python3 -m unittest discover -s {tests} -p 'test_*.py' -v"},
        ],
    }
    if canonical:
        job["steps"].insert(2, {
            "name": "Install uv for locked dependency contracts",
            "uses": ACTION_REFS["astral-sh/setup-uv"],
            "with": {"version": "0.13.4"},
        })
    consumer_release_cli_retries(job, directory, consumer_checks_policy(policy))
    return job


def is_consumer(directory, policy=None):
    """Distinguish a rendered consumer from the canonical toolkit repository.

    The toolkit repository keeps the canonical layout no matter which checkout
    invokes the renderer. A render started from another clone must not write
    consumer test copies, consumer test paths or the vendored marker into it.
    """
    if directory is None or directory.resolve() == ROOT.resolve():
        return False
    if policy is None:
        try:
            policy = json.loads((directory / POLICY_FILE).read_text())
        except (OSError, ValueError):
            return True
    return not (
        isinstance(policy, dict) and policy.get("repository") == TOOLKIT_REPOSITORY
    )


def merger_pairing_files(directory, policy):
    """The merger's transport pairing test, for a consumer whose tree calls it.

    A tree that renders a merger carries the test that proves its transport
    answers the calls that merger makes, so the pairing cannot be a per-tree
    hand patch: the next render rewrites these bytes from the same revision that
    produced the merger, and the drift gate names the tree that changes them.
    """
    if not is_consumer(directory, policy):
        return {}
    if not (directory / MERGER_WORKFLOW_PATH).is_file():
        return {}
    return {
        CONSUMER_MERGER_PAIRING_PATH: (ROOT / MERGER_PAIRING_PATH).read_text().replace(
            TEST_RESOLVED_ROOT,
            CONSUMER_RESOLVED_ROOT,
        )
    }


def consumer_path(value, label):
    """Require one exact repository-relative file path, never a glob or ref."""
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", value)
        or any(part in {"", ".", ".."} for part in value.split("/"))
    ):
        raise ValueError(f"{label} must be an exact safe relative path")
    return value


def consumer_documentation(documentation):
    """Validate the exact documentation prepare/test pair."""
    if not isinstance(documentation, dict) or set(documentation) != {"prepare", "test"}:
        raise ValueError("consumer_checks.documentation needs exact prepare and test")
    selected = {
        key: consumer_path(documentation[key], "consumer_checks.documentation." + key)
        for key in ("prepare", "test")
    }
    if selected["prepare"] == selected["test"]:
        raise ValueError("consumer_checks.documentation paths must differ")
    return selected


def consumer_retry_files(retries):
    """Validate the unique release CLI retry files and their single Go test."""
    if not isinstance(retries, dict) or set(retries) != {"files"}:
        raise ValueError("consumer_checks.release_cli_retry needs its exact files list")
    names = retries["files"]
    if not isinstance(names, list) or not names:
        raise ValueError("consumer_checks.release_cli_retry.files must be a nonempty list")
    selected = [
        consumer_path(name, "consumer_checks.release_cli_retry.files")
        for name in names
    ]
    if len(selected) != len(set(selected)):
        raise ValueError("consumer_checks.release_cli_retry.files must be unique")
    if sum(name.endswith("_test.go") for name in selected) != 1:
        raise ValueError(
            "consumer_checks.release_cli_retry.files needs exactly one _test.go"
        )
    return selected


def runner_ladder_policy(policy):
    """Validate the optional shared-ladder suite a consumer declares for its CI.

    The ladder is the only mechanism that gives one suite an ordered provider
    fallback inside a single run: GitHub-hosted, then run.cloud, then Blacksmith,
    then the private pool. A repository adopts it by naming one suite command, so
    the generator can emit the call instead of leaving the repository to edit a
    generated gate by hand.
    """
    config = policy.get("runner_ladder")
    if config is None:
        return None
    if not isinstance(config, dict) or set(config) - {"toolkit_ref", "setup", "suite", "timeout"}:
        raise ValueError(
            "runner_ladder must contain only toolkit_ref, setup, suite and timeout"
        )
    ref = config.get("toolkit_ref")
    if not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{40}", ref):
        raise ValueError("runner_ladder.toolkit_ref must be a full 40-character commit SHA")
    suite = config.get("suite")
    if not isinstance(suite, str) or not suite.strip():
        raise ValueError("runner_ladder.suite must name the commands the suite runs")
    setup = config.get("setup", "")
    if not isinstance(setup, str):
        raise ValueError("runner_ladder.setup must be a shell string")
    timeout = config.get("timeout", 60)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 150:
        raise ValueError("runner_ladder.timeout must be an integer between 1 and 150")
    if policy.get("single_entry_ci") is not True:
        raise ValueError("runner_ladder requires single_entry_ci: the ladder runs one suite")
    return {"toolkit_ref": ref, "setup": setup, "suite": suite, "timeout": timeout}


def consumer_checks_policy(policy):
    """Validate optional consumer-owned tests instead of assuming one layout."""
    config = policy.get("consumer_checks")
    if config is None:
        return {}
    if not isinstance(config, dict) or set(config) - {"documentation", "release_cli_retry"}:
        raise ValueError(
            "consumer_checks must contain only documentation and release_cli_retry"
        )
    result = {}
    documentation = config.get("documentation")
    if documentation is not None:
        result["documentation"] = consumer_documentation(documentation)
    retries = config.get("release_cli_retry")
    if retries is not None:
        result["release_cli_retry"] = {"files": consumer_retry_files(retries)}
    if "documentation" in result and policy.get("single_entry_ci") is not True:
        raise ValueError(
            "consumer_checks.documentation requires single_entry_ci; "
            "workflow-contracts is not generated"
        )
    if "release_cli_retry" in result and policy.get("mode", "release") != "release":
        raise ValueError(
            "consumer_checks.release_cli_retry requires mode=release; "
            "release-contracts is not generated"
        )
    return result


def require_consumer_files(directory, paths, label):
    """Fail closed when a reviewed declaration names an absent consumer file."""
    missing = [path for path in paths if not (directory / path).is_file()]
    if missing:
        raise ValueError(f"{label} declares missing files: " + ", ".join(missing))


def consumer_docs_validation(job, directory, config):
    """Run the declared locked documentation compiler inside its contract job.

    The shared job cannot know which consumer documents exist, so the consumer
    names both files in .release-policy.json and the steps follow that review.
    """
    documentation = config.get("documentation")
    if not is_consumer(directory) or documentation is None:
        return
    prepare, test = documentation["prepare"], documentation["test"]
    require_consumer_files(directory, (prepare, test), "consumer_checks.documentation")
    job["steps"].extend([
        {
            "name": "Set up Node for the existing documentation validator",
            "uses": ACTION_REFS["actions/setup-node"],
            # Root package metadata must not select a cache for these dependencies.
            "with": {"node-version": "22", "package-manager-cache": False},
        },
        {
            "name": "Validate documentation with the locked compiler",
            "run": (
                'node ' + prepare + ' "$RUNNER_TEMP/docs-validation"\n'
                'npm ci --ignore-scripts --no-audit --no-fund '
                '--prefix "$RUNNER_TEMP/docs-validation"\n'
                'NODE_PATH="$RUNNER_TEMP/docs-validation/node_modules" node '
                + test + '\n'
            ),
        },
    ])


def consumer_release_cli_retries(job, directory, config):
    """Exercise the declared vendored release CLI download retries under Go."""
    retries = config.get("release_cli_retry")
    if not is_consumer(directory) or retries is None:
        return
    files = retries["files"]
    require_consumer_files(directory, files, "consumer_checks.release_cli_retry")
    job["steps"].extend([
        {
            "uses": ACTION_REFS["actions/setup-go"],
            "with": {"go-version": "1.27.5", "cache": False},
        },
        {
            "name": "Test bounded release CLI download retries",
            "timeout-minutes": 3,
            "env": {
                "GOTOOLCHAIN": "local",
                "GO111MODULE": "off",
                "GOWORK": "off",
                "GOENV": "off",
                "CGO_ENABLED": "0",
                "GODEBUG": "fips140=on",
                "GOMAXPROCS": "2",
                "GOFLAGS": "-p=2",
            },
            "run": "go test -v -count=1 -timeout=60s " + " ".join(files),
        },
    ])


MACOS_IMAGE = re.compile(r"\bmacos(?:-latest|-large|-\d[\w.]*)", re.ASCII | re.IGNORECASE)


def macos_acceptance_lane(policy, directory):
    """Report whether a composed validator can claim a hosted macOS runner.

    The image is read from the validator's own bytes. `runs-on`, a matrix value,
    a `fromJSON` image table and a script-built label are all places a tree names
    the image, and a gate that missed one would cancel the queue position of a
    leg that waits for it; a false positive only costs the cancellation the gate
    no longer performs. Reading the whole file, rather than one path through its
    parsed graph, is what keeps that direction of error.
    """
    if directory is None:
        return False
    for filename in policy.get("validation_workflows", []):
        path = directory / WORKFLOWS / filename
        if path.is_file() and MACOS_IMAGE.search(path.read_text()):
            return True
    return False


def quality(policy, directory=None, *, attribution=True):
    """Compose callable validators and a gate that rejects every non-success result.

    `attribution` is off only for the narrow change-scope migration, which edits a
    graph it was given and must reproduce that graph exactly: a job it cannot add
    cannot appear in the proof command it writes over the old one. The always-run
    arms it composes - no attribution, no agent configuration - are added and
    removed together for that reason.
    """
    validators = policy.get("validation_workflows", [])
    if not validators:
        raise ValueError("At least one real validation workflow is required")
    release_contract_python(policy)
    config = scope_policy(policy)
    oidc = validation_oidc_workflows(policy)
    jobs = {"scope": scope_job(policy, force_input=True)}
    # `always` names the jobs a documentation-only change still runs. The
    # no-attribution check is one of them, because a body is where a written
    # trailer and a quoted one are told apart. Workflow contracts join it only
    # when the tree's own policy always validates a validator; keeping that
    # decision on the validators means the new job does not silently change it.
    always = {"scope"}
    always_validators = []
    if attribution:
        jobs["attribution"] = attribution_job()
        always.add("attribution")
        # The agent-configuration check is in the always-run set for a sharper
        # reason: it reads the tree, and an instruction file is a document, so a
        # documentation-only scope would skip the one job that can see it.
        jobs["agent-config"] = agent_config_job()
        always.add("agent-config")
    for i, filename in enumerate(validators):
        jobs[f"check-{i}"] = validation_job(policy, directory, filename, oidc)
        if filename in config["always_validate_workflows"]:
            always.add(f"check-{i}")
            always_validators.append(filename)
    ladder = runner_ladder_policy(policy)
    if ladder is not None:
        # The gate composes local validators; the suite itself runs on whichever
        # provider can start it, so one exhausted pool no longer fails the run.
        jobs["suite"] = {
            "name": "CI suite",
            "uses": f"{TOOLKIT}/.github/workflows/runner-ladder.yml@{ladder['toolkit_ref']}",
            "permissions": {"contents": "read", "actions": "write"},
            "with": {
                "gate-name": "CI suite",
                "setup-command": ladder["setup"],
                "suite-command": ladder["suite"],
                "suite-timeout-minutes": ladder["timeout"],
            },
        }
    if policy.get("single_entry_ci"):
        jobs["workflow-contracts"] = workflow_contract_job(directory, policy)
        if always_validators:
            always.add("workflow-contracts")
    if policy.get("mode", "release") == "release":
        jobs["release-contracts"] = release_contract_job(policy, directory)
        if policy.get("versioning"):
            single_source = (policy.get("version_state") or {}).get("file")
            steps = jobs["release-contracts"]["steps"]
            steps.append(
                {
                    "name": "Check every committed version field",
                    "run": (
                        "python3 scripts/version_state.py check"
                        if single_source
                        else "python3 scripts/version_plan.py check-base"
                    ),
                }
            )
            if single_source:
                steps.append(
                    {
                        "name": "Check the base is read through the state",
                        "run": "python3 scripts/check_base_reads.py .",
                    }
                )
    scope_validation_jobs(jobs, always, policy.get("single_entry_ci"))
    jobs.update(coverage_jobs(policy))
    jobs["gate"] = {
        "name": "CI gate",
        "needs": list(jobs),
        # GitHub accepts a skipped required check. Always evaluate the results
        # so cancellation cannot hide an unfinished or unsuccessful validator.
        "if": "${{ always() }}",
        "runs-on": metadata_labels(),
        "timeout-minutes": 5,
        "outputs": {"unevaluated": "${{ steps.profile.outputs.unevaluated }}"},
        "steps": [
            {
                "name": "Require every validation workflow",
                "id": "profile",
                # The run's own jobs are where a validator that never got a runner
                # is told apart from one that ran and failed, so the gate reads them
                # with the token the containing run already has.
                "env": {"RESULTS": NEEDS_JSON, "GH_TOKEN": GITHUB_TOKEN},
                "run": quality_gate_script(jobs, always),
            }
        ],
    }
    if policy.get("visibility") == "private":
        # A scheduled event must not consume private runner quota until opted in.
        condition = (
            "github.event_name != 'schedule' || vars.NIGHTLY_CHECKS_ENABLED == 'true'"
        )
        for job in jobs.values():
            existing = job.get("if", "${{ success() }}")[3:-3].strip()
            job["if"] = "${{ (" + existing + ") && (" + condition + ") }}"
    triggers = {
        "pull_request": {},
        "merge_group": {},
        "workflow_call": {
            "inputs": {
                "force-full": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Require real validation for a release or explicit qualification"
                    ),
                }
            },
            # What the gate did not evaluate travels out as a job output, so the
            # release that publishes can name those legs in its own record.
            "outputs": {
                "unevaluated": {
                    "description": "The validation legs no runner was placed on",
                    "value": "${{ jobs.gate.outputs.unevaluated }}",
                }
            },
        },
    }
    if policy.get("mode") == "validation-only":
        triggers.update(
            {
                "push": {"branches": [policy.get("default_branch", "main")]},
                "schedule": [{"cron": schedule(policy)}],
                "workflow_dispatch": {},
            }
        )
    # Include event identity: the gate may also be called by Release pipeline.
    # Cancel stale PRs only; publication and nightly work retain their own policy.
    concurrency = {
        "group": (
            "quality-${{ github.event_name }}-"
            "${{ github.event.pull_request.number || github.ref }}"
        ),
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
    }
    if macos_acceptance_lane(policy, directory):
        # A macOS leg has no ladder tier to fall back to and can spend an hour in
        # the image queue before it starts, so superseding it spends the only
        # asset it holds - its place in that queue - and a re-request after the
        # cancellation puts the same work behind everyone again. Such a gate
        # never cancels in progress. That cannot hide a regression: the gate job
        # runs `always()` and requires each validator's own conclusion, every
        # head runs its own gate, and GitHub keeps a single pending run per
        # group, so the cost is bounded to one queued predecessor.
        concurrency["cancel-in-progress"] = False
    return {
        "name": "Quality gate",
        "concurrency": concurrency,
        "on": triggers,
        # A job can only narrow this block, never widen it. Validators that run
        # the shared runner ladder need `actions: write` there: its gate reads
        # job conclusions and its closer cancels tiers left without a runner.
        # Declaring it at the workflow level keeps every validator callable.
        "permissions": {"contents": "read", "actions": "write"},
        "jobs": jobs,
    }


def release_quality(policy, directory=None):
    """Keep PR validation unchanged; select only beta's explicit release checks."""
    beta = release_validation.channel_workflows(policy)
    if beta is None:
        raise ValueError("Release validation requires a channel policy")
    workflow = quality(policy, directory)
    workflow.pop("concurrency")
    workflow["name"] = "Release validation"
    workflow["on"] = {
        "workflow_call": {
            "inputs": {
                "channel": {"type": "string", "required": True},
            },
            # What this run did not evaluate travels out as a job output, so the
            # release that publishes is able to say what was never checked.
            "outputs": {
                "unevaluated": {
                    "description": "The validation legs no runner was placed on",
                    "value": "${{ jobs.gate.outputs.unevaluated }}",
                }
            },
        }
    }
    jobs = workflow["jobs"]
    scope = jobs["scope"]
    scope["name"] = "Validation profile (${{ inputs.channel }})"
    scope["steps"][-1]["env"]["FORCE_FULL"] = "true"
    scope["steps"].insert(
        1,
        {
            "name": "Validate release channel",
            "env": {"RELEASE_CHANNEL": "${{ inputs.channel }}"},
            "run": 'python3 scripts/release_validation.py select --channel "$RELEASE_CHANNEL"',
        },
    )
    # Beta adds its own validators; it does not replace the tree's. A release
    # that skipped the default checks could ship something the default branch
    # would have refused, and a selected subset is a second copy of the gate's
    # contract with no way to notice it went stale. A beta run is slower and
    # stricter for it, deliberately.
    for index, filename in enumerate(beta):
        jobs[f"beta-check-{index}"] = {
            **validation_job(policy, directory, filename, set()),
            "needs": ["scope", "workflow-contracts"],
            "if": "${{ inputs.channel == 'beta' && needs.scope.outputs.run == 'true' }}",
        }
    jobs["gate"]["needs"] = [name for name in jobs if name != "gate"]
    jobs["gate"]["outputs"] = {
        "unevaluated": "${{ steps.profile.outputs.unevaluated }}",
    }
    jobs["gate"]["steps"] = [
        {"uses": CHECKOUT, "with": {"persist-credentials": False}},
        {
            "name": "Require the exact selected validation profile",
            "id": "profile",
            # The run's own jobs are where a validator that never got a runner is told
            # apart from one that ran and failed, so the gate reads them with the
            # token the containing run already has.
            "env": {
                "RESULTS": NEEDS_JSON,
                "RELEASE_CHANNEL": "${{ inputs.channel }}",
                "GH_TOKEN": GITHUB_TOKEN,
            },
            "run": 'python3 scripts/release_validation.py gate --channel "$RELEASE_CHANNEL"',
        },
    ]
    return workflow


def schedule(policy):
    # Stagger fleet jobs away from minute zero and each other; schedule uses UTC.
    """Choose a deterministic daily UTC schedule staggered across repositories."""
    if "nightly_cron" in policy:
        cron = policy["nightly_cron"]
        if not isinstance(cron, str) or not re.fullmatch(
            r"[0-5]?\d (?:[01]?\d|2[0-3]) \* \* \*", cron, re.ASCII
        ):
            raise ValueError("nightly_cron must be a daily UTC 'M H * * *' expression")
        return cron
    offset = int(hashlib.sha256(policy["repository"].encode()).hexdigest()[:8], 16)
    return f"{7 + offset % 47} {2 + offset % 4} * * *"


def _legacy_release(policy):
    """Build the gated candidate/publication workflow from the reviewed policy."""
    publication_env = publication_token_env(policy)
    oidc = validation_oidc_workflows(policy)
    build_credentials = build_secrets(policy)
    branch = policy.get("default_branch", "main")
    candidate = "${{ needs.prepare.outputs.build == 'true' }}"
    steps_checkout = [{"uses": CHECKOUT, "with": {"persist-credentials": False}}]
    prepare_script = """python3 - <<'PY'
import json, os, subprocess
with open(os.environ['GITHUB_EVENT_PATH'], encoding='utf-8') as event_file:
    event = json.load(event_file)
default = event['repository']['default_branch']
if os.environ['GITHUB_REF'] != 'refs/heads/' + default:
    raise SystemExit('Release pipeline must run from the default branch')
inputs = event.get('inputs') or {}
if inputs.get('expected_sha') and inputs['expected_sha'] != os.environ['GITHUB_SHA']:
    raise SystemExit('Default branch changed since the local release request; refresh and retry')
kind = os.environ['GITHUB_EVENT_NAME']
channel = 'nightly' if kind == 'schedule' else ('beta' if kind == 'push' else inputs.get('channel', ''))
if channel not in {'nightly', 'beta', 'rc', 'stable'}:
    raise SystemExit('Invalid release channel')
if kind == 'workflow_dispatch' and channel != 'nightly' and os.environ.get('PUBLICATION_ENABLED') != 'true':
    raise SystemExit('Enable RELEASE_CHANNELS_ENABLED only after release protections and deployment hooks are migrated')
with open('.release-policy.json', encoding='utf-8') as policy_file:
    config = json.load(policy_file)
if config.get('mode', 'release') != 'release':
    raise SystemExit('This repository policy does not permit releases')
if config.get('release_blockers'):
    raise SystemExit('Release blocked: ' + '; '.join(config['release_blockers']))
version = ''
if channel != 'stable':
    version = subprocess.check_output(['python3', 'scripts/release.py', 'resolve', '--version', inputs.get('version', '')], text=True).strip()
elif kind != 'workflow_dispatch':
    raise SystemExit('Stable requires manual workflow_dispatch')
if channel in {'rc', 'stable'} and config.get('stable_blockers'):
    raise SystemExit('Stable blocked: ' + '; '.join(config['stable_blockers']))
import sys
sys.path.insert(0, 'scripts')
import release_control as rc
closed = rc.closed_push_cycle(rc.GitHub(os.environ['GITHUB_REPOSITORY']), version, kind) if kind == 'push' else None
if closed:
    rc.emit_result(closed)
    raise SystemExit(0)
with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
    output.write(f'channel={channel}\\nversion={version}\\nbuild={str(channel != "stable").lower()}\\n')
PY
"""
    release_scope = scope_job(policy)
    # A newer release run supersedes unfinished candidates. It must remain
    # eligible to replace them and perform full main-push security checks.
    release_scope["steps"][-1]["env"]["FORCE_FULL"] = "true"
    release_scope["runs-on"] = runner_labels("release")
    jobs = {
        "scope": release_scope,
        "prepare": {
            "needs": "scope",
            "if": FULL_SCOPE,
            "runs-on": runner_labels("release"),
            "timeout-minutes": 5,
            "outputs": {
                "channel": "${{ steps.metadata.outputs.channel }}",
                "version": "${{ steps.metadata.outputs.version }}",
                "build": "${{ steps.metadata.outputs.build }}",
                "status": "${{ steps.metadata.outputs.status }}",
            },
            "steps": [
                {
                    "uses": CHECKOUT,
                    "with": {"persist-credentials": False, "fetch-depth": 0},
                }
            ]
            + [
                {
                    "id": "metadata",
                    "run": prepare_script,
                    "env": {
                        "PUBLICATION_ENABLED": "${{ vars.RELEASE_CHANNELS_ENABLED }}",
                        "GH_TOKEN": GITHUB_TOKEN,
                    },
                }
            ],
        },
        "checks": {
            "needs": "prepare",
            "if": "${{ needs.prepare.outputs.channel != 'stable' }}",
            "uses": "./.github/workflows/quality-gate.yml",
            "with": {"force-full": True},
            # The quality gate runs the shared runner ladder, whose gate reads
            # job conclusions and whose closer cancels tiers left without a
            # runner. A called workflow can never widen what its caller grants,
            # so the release caller has to allow `actions: write` as well.
            "permissions": {
                "contents": "read",
                "actions": "write",
                "security-events": "write",
                **({"id-token": "write"} if oidc or coverage_policy(policy) else {}),
            },
        },
        "build": {
            # Secretless packaging can overlap validation; signing must wait.
            "needs": ["prepare", "checks"] if build_credentials else ["prepare"],
            "if": BUILD_AFTER_CHECKS if build_credentials else candidate,
            "uses": "./.github/workflows/release-build.yml",
            "permissions": {"contents": "read"},
            **({"secrets": build_credentials} if build_credentials else {}),
            "with": {
                "version": "${{ needs.prepare.outputs.version }}",
                "channel": "${{ needs.prepare.outputs.channel }}",
            },
        },
        "gate": {
            "name": "Release gate",
            "needs": ["prepare", "checks", "build"],
            "if": (
                "${{ always() && needs.prepare.result != 'skipped' && "
                "needs.prepare.outputs.channel != 'stable' }}"
            ),
            "runs-on": runner_labels("release"),
            "timeout-minutes": 5,
            # A called workflow whose matrix workers were never placed reports the
            # call as abandoned, so the gate reads the run's own jobs to tell that
            # absence from a failure.
            "permissions": {"contents": "read", "actions": "read"},
            "steps": [
                {
                    "id": "profile",
                    "env": {
                        "RESULTS": NEEDS_JSON,
                        "GH_TOKEN": "${{ github.token }}",
                    },
                    "run": (
                        "python3 - <<'PY'\nimport json, os, urllib.error, urllib.request\n"
                        "results = json.loads(os.environ['RESULTS'])\n"
                        "direct = os.environ.get('DIRECT') == 'true'\n"
                        "expected = dict.fromkeys(('prepare', 'checks', 'build'), 'success')\n"
                        "if results.get('prepare', {}).get('outputs', {}).get('status') == 'version-required':\n"
                        "    expected['build'] = 'skipped'\n"
                        "if direct:\n"
                        "    expected['checks'] = 'skipped'\n"
                        "absent = []\n\n\n"
                        "def segments(job):\n"
                        "    return [part.strip() for part in str(job.get('name') or '').split(' / ')]\n\n\n"
                        "def label(job):\n"
                        "    parts = segments(job)\n"
                        "    if not parts:\n"
                        "        return str(job.get('name') or 'unknown')\n"
                        "    return (parts[1] + ':' + parts[-1]) if len(parts) > 2 else parts[-1]\n\n\n"
                        "def jobs():\n"
                        "    \"\"\"Every job this attempt recorded: the only record of whether one ever ran.\"\"\"\n"
                        "    base = (os.environ.get('GITHUB_API_URL') or 'https://api.github.com').rstrip('/')\n"
                        "    path = ('/repos/' + os.environ.get('GITHUB_REPOSITORY', '') + '/actions/runs/' +\n"
                        "            os.environ.get('GITHUB_RUN_ID', '') + '/attempts/' +\n"
                        "            (os.environ.get('GITHUB_RUN_ATTEMPT') or '1') + '/jobs?per_page=100')\n"
                        "    request = urllib.request.Request(base + path, headers={\n"
                        "        'Authorization': 'Bearer ' + (os.environ.get('GH_TOKEN') or ''),\n"
                        "        'Accept': 'application/vnd.github+json',\n"
                        "        'X-GitHub-Api-Version': '2022-11-28',\n"
                        "        'User-Agent': 'venus-os-ci-toolkit-release-gate'})\n"
                        "    try:\n"
                        "        with urllib.request.urlopen(request, timeout=30) as response:\n"
                        "            return json.load(response).get('jobs') or [], ''\n"
                        "    except (urllib.error.HTTPError, OSError, ValueError) as error:\n"
                        "        return None, str(error)\n\n\n"
                        "def explained_by_its_aggregate():\n"
                        "    \"\"\"Whether a cancelled call is the aggregate that passed over absent workers.\n\n"
                        "    A call's outputs do not survive its cancellation, so the verdict is read\n"
                        "    from its own CI gate job, and the workers nobody placed are named.\n"
                        "    \"\"\"\n"
                        "    recorded, why = jobs()\n"
                        "    if recorded is None:\n"
                        "        return 'this run\\'s jobs could not be read: ' + why\n"
                        "    gates = [job for job in recorded if 'CI gate' in segments(job)]\n"
                        "    if len(gates) != 1:\n"
                        "        return ('no single CI gate job of this run carries the verdict, '\n"
                        "                'so the cancellation cannot be told')\n"
                        "    gate = gates[0]\n"
                        "    if str(gate.get('status') or '') != 'completed':\n"
                        "        return 'the CI gate job has not settled: ' + str(gate.get('status') or 'unknown')\n"
                        "    if str(gate.get('conclusion') or '') != 'success':\n"
                        "        return ('the CI gate job settled ' + str(gate.get('conclusion') or 'unknown') +\n"
                        "                ', so the validation did not pass')\n"
                        "    for job in recorded:\n"
                        "        if str(job.get('status') or '') != 'completed':\n"
                        "            continue\n"
                        "        if str(job.get('runner_name') or '').strip() or (job.get('steps') or []):\n"
                        "            continue\n"
                        "        absent.append(label(job))\n"
                        "    return ''\n\n\n"
                        "failed = {}\n"
                        "for name, result in expected.items():\n"
                        "    actual = results.get(name, {}).get('result')\n"
                        "    if actual == result:\n"
                        "        continue\n"
                        "    if name == 'checks' and not direct and actual in ('cancelled', 'abandoned', 'timed_out'):\n"
                        "        why = explained_by_its_aggregate()\n"
                        "        if not why:\n"
                        "            continue\n"
                        "        failed[name] = {'actual': actual, 'expected': result, 'evidence': why}\n"
                        "        continue\n"
                        "    failed[name] = actual\n"
                        "starved = []\n"
                        "recorded, _why = jobs()\n"
                        "if recorded is not None:\n"
                        "    for job in recorded:\n"
                        "        if str(job.get('status') or '') != 'completed':\n"
                        "            continue\n"
                        "        if str(job.get('runner_name') or '').strip() or (job.get('steps') or []):\n"
                        "            continue\n"
                        "        name = label(job)\n"
                        "        if name not in starved and name not in absent:\n"
                        "            starved.append(name)\n"
                        "line = 'unevaluated: ' + str(len(absent)) + (\n"
                        "    ' (' + ', '.join(os.environ.get('GITHUB_REPOSITORY', '') + '#' + name\n"
                        "                     for name in absent) + ')' if absent else '')\n"
                        "bypassed = ''\n"
                        "if direct:\n"
                        "    bypassed = os.environ.get('BYPASSED_LEGS', '').strip()\n"
                        "    if not bypassed.startswith('bypassed: '):\n"
                        "        raise SystemExit('Release blocked: direct stable requires the bypassed-leg record')\n"
                        "summary = os.environ.get('GITHUB_STEP_SUMMARY')\n"
                        "if summary:\n"
                        "    try:\n"
                        "        with open(summary, 'a', encoding='utf-8') as handle:\n"
                        "            handle.write('\\n' + line + '\\n')\n"
                        "            if bypassed:\n"
                        "                handle.write('\\n' + bypassed + '\\n')\n"
                        "    except OSError:\n"
                        "        pass\n"
                        "output = os.environ.get('GITHUB_OUTPUT')\n"
                        "if output:\n"
                        "    try:\n"
                        "        with open(output, 'a', encoding='utf-8') as handle:\n"
                        "            handle.write('unevaluated=' + line + '\\n')\n"
                        "            handle.write('bypassed=' + bypassed + '\\n')\n"
                        "    except OSError:\n"
                        "        pass\n"
                        "print(line)\n"
                        "for name in starved:\n"
                        "    print('::warning::' + os.environ.get('GITHUB_REPOSITORY', '') + '#' + name +\n"
                        "          ': no runner was ever placed on this job; an unplaced leg can settle the '\n"
                        "          'run as failure for infrastructure starvation, not a code verdict')\n"
                        "if bypassed:\n"
                        "    print(bypassed)\n"
                        "if failed:\n    "
                        "raise SystemExit(f'Release blocked: {failed}')\nPY\n"
                    ),
                }
            ],
        },
        "candidate": {
            "needs": ["prepare", "gate"],
            # The gate audits allowed skips; GitHub's implicit success() would
            # otherwise reject a skipped transitive dependency such as fuzz.
            "if": (
                "${{ !cancelled() && needs.gate.result == 'success' && "
                "needs.prepare.outputs.build == 'true' && "
                "needs.prepare.outputs.channel != 'stable' && "
                "vars.RELEASE_CHANNELS_ENABLED == 'true' }}"
            ),
            "runs-on": runner_labels("release"),
            "timeout-minutes": 30,
            "permissions": {"contents": "write", "actions": "read"},
            "steps": steps_checkout
            + [
                {
                    "uses": DOWNLOAD,
                    "with": {
                        "pattern": policy.get("artifact_pattern", DEFAULT_ARTIFACT_PATTERN),
                        "path": ".release-download",
                        "merge-multiple": False,
                    },
                },
                {
                    "run": "python3 scripts/release.py collect .release-download .release-assets"
                },
                {
                    "name": PUBLISH_CANDIDATE_STEP,
                    "id": "publication",
                    "env": {
                        **publication_env,
                        "RELEASE_EXECUTION_CHECK_RUN_ID": EXECUTION_CHECK_RUN_ID,
                        "CHANNEL": "${{ needs.prepare.outputs.channel }}",
                        "VERSION": "${{ needs.prepare.outputs.version }}",
                    },
                    "run": (
                        "python3 scripts/release_control.py candidate --repo "
                        '"$GITHUB_REPOSITORY" --channel "$CHANNEL" --version "$VERSION"'
                        ' --sha "$GITHUB_SHA" --run-id "$GITHUB_RUN_ID" --run-attempt '
                        '"$GITHUB_RUN_ATTEMPT" --assets .release-assets'
                    ),
                },
                {
                    "name": "Store immutable promotion evidence",
                    "if": "${{ steps.publication.outputs.status != 'superseded' }}",
                    "uses": UPLOAD,
                    "with": {
                        "name": "release-evidence",
                        "path": ".release-evidence/release-manifest.json",
                        "include-hidden-files": True,
                        "if-no-files-found": "error",
                        "retention-days": 90,
                    },
                },
            ],
        },
        "stable": {
            "needs": "prepare",
            "if": "${{ needs.prepare.outputs.channel == 'stable' }}",
            "runs-on": runner_labels("release"),
            "timeout-minutes": 30,
            "environment": "release",
            "permissions": {"contents": "write", "actions": "read"},
            "steps": steps_checkout
            + [
                {
                    "uses": ACTION_REFS[SETUP_PYTHON],
                    "with": {"python-version": "3.13"},
                },
                {
                    "name": "Promote RC bytes after approval",
                    "env": {
                        **publication_env,
                        "RELEASE_EXECUTION_CHECK_RUN_ID": EXECUTION_CHECK_RUN_ID,
                        "RC_TAG": "${{ inputs.rc_tag }}",
                    },
                    "run": (
                        "python3 scripts/release_control.py promote --repo "
                        '"$GITHUB_REPOSITORY" --rc "$RC_TAG" --run-id "$GITHUB_RUN_ID"'
                    ),
                }
            ],
        },
    }
    return {
        "name": "Release pipeline",
        "run-name": "Release ${{ inputs.channel || github.event_name }} · ${{ github.sha }}",
        "on": {
            "push": {"branches": [branch]},
            "schedule": [{"cron": schedule(policy)}],
            "workflow_dispatch": {
                "inputs": {
                    "channel": {
                        "type": "choice",
                        "description": "Release channel",
                        "options": ["nightly", "beta", "rc", "stable"],
                        "default": "rc",
                        "required": True,
                    },
                    "version": {
                        "type": "string",
                        "description": "Base X.Y.Z (defaults to committed project version)",
                        "required": False,
                    },
                    "rc_tag": {
                        "type": "string",
                        "description": "For stable only: checked vX.Y.Z-rc.N",
                        "required": False,
                    },
                    "expected_sha": {
                        "type": "string",
                        "description": (
                            "Optional exact default-branch SHA; the local CLI fills this to"
                            " detect ref movement"
                        ),
                        "required": False,
                    },
                }
            },
        },
        "permissions": {"contents": "read"},
        "concurrency": pipeline_concurrency(policy),
        "jobs": jobs,
    }


def release_concurrency(policy):
    """Return the declared release-pipeline queue, defaulting to GitHub's maximum."""
    config = policy.get("release_concurrency", {"queue": "max"})
    if (
        not isinstance(config, dict)
        or set(config) != {"queue"}
        or config["queue"] not in {"max", "single"}
    ):
        raise ValueError(
            "release_concurrency.queue must be max or single"
        )
    return config["queue"]


def pipeline_concurrency(policy):
    """Keep publication runs uncancelled; opt into the queue only where declared.

    GitHub accepts `queue: max` (up to 100 pending runs instead of one), but
    actionlint reads it as an unknown key. A consumer whose own linter rejects it
    declares `single` and gets the reviewed `cancel-in-progress: false` block
    alone, instead of rendered syntax in a workflow its lint step must parse.
    """
    concurrency = {
        "group": "release-${{ github.repository }}",
        "cancel-in-progress": False,
    }
    if release_concurrency(policy) == "max":
        concurrency["queue"] = "max"
    return concurrency


def build_secrets(policy):
    """Forward only explicitly reviewed build secrets; the default is empty."""
    names = policy.get("build_secrets", [])
    if (
        not isinstance(names, list)
        or any(
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", name)
            or name.startswith("GITHUB_")
            for name in names
        )
        or len(set(names)) != len(names)
    ):
        raise ValueError("build_secrets must be unique explicit secret names")
    return {name: "${{ secrets." + name + " }}" for name in sorted(names)}


def publication_token_env(policy):
    """Opt only trusted publication steps into an explicitly named classic token."""
    if "publication_token_secret" not in policy:
        return {"GH_TOKEN": GITHUB_TOKEN}
    name = policy["publication_token_secret"]
    if (
        not isinstance(name, str)
        or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", name)
        or name.startswith("GITHUB_")
        or policy.get("mode", "release") != "release"
    ):
        raise ValueError(
            "publication_token_secret requires an explicit release secret name"
        )
    return {
        "GH_TOKEN": "${{ secrets." + name + " }}",
        "RELEASE_REQUIRE_WORKFLOW_SCOPE": "true",
    }


# The one clause that says when a release pipeline owes the validators. It is a
# named value because the recorded-proof adapter rewrites this condition and a
# restated copy of it silently stopped matching once, which turned every versioned
# consumer's render into a refusal.
RELEASE_CHECKS_DUE = (
    "(needs.prepare.outputs.build == 'true' || "
    "needs.prepare.outputs.status == 'version-required' || "
    "github.event_name == 'push')"
)
# A build that needs the validators (because it carries signing credentials) must
# still run when a starved leg left the called checks aggregate abandoned, while a
# failed validator still blocks it. The release gate refuses an abandoned checks
# whose own CI gate did not pass, so the verdict stays with the gate.
BUILD_AFTER_CHECKS = (
    "${{ !cancelled() && needs.prepare.outputs.build == 'true' && ("
    + release_proven_head.CHECKS_TOLERATED + ") }}"
)


def configure_fuzzing(workflow, policy):
    """Only public RC dispatches allocate a fuzz runner; release publication fails closed."""
    config = release_fuzz.configuration(policy)
    if config is None:
        return
    jobs = workflow["jobs"]
    condition = (
        "github.event.repository.private == false && github.event_name == 'workflow_dispatch' && "
        "github.event.inputs.channel == 'rc' && "
        "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
    )
    jobs["fuzz"] = {
        "needs": "prepare",
        "if": "${{ needs.prepare.outputs.build == 'true' && " + condition + " }}",
        "uses": f"{TOOLKIT}/.github/workflows/fuzz.yml@{config['toolkit_ref']}",
        "with": {"toolkit-ref": config["toolkit_ref"], "release-plan-artifact": PLAN_ARTIFACT_EXPRESSION},
        "permissions": {"contents": "read"},
    }
    gate = jobs["gate"]
    gate["needs"].append("fuzz")
    gate["steps"][0]["env"]["FUZZ_REQUIRED"] = "${{ " + condition + " }}"
    original = "failed = {}\n"
    source = gate["steps"][0]["run"]
    if source.count(original) != 1:
        raise ValueError("Release gate changed; review the fuzz gate")
    extra = (
        "expected['fuzz'] = 'success' if os.environ['FUZZ_REQUIRED'] == 'true' else 'skipped'\n"
        "if set(results) != set(expected):\n"
        "    raise SystemExit('Release job inventory differs')\n"
    )
    gate["steps"][0]["run"] = source.replace(original, extra + original)
    if "sign" in jobs:
        signer = jobs["sign"]
        signer["needs"].append("fuzz")
        existing = signer["if"]
        if not (existing.startswith("${{") and existing.endswith("}}")):
            raise ValueError("Release signer condition changed; review the fuzz gate")
        signer["if"] = (
            existing[:-2].rstrip()
            + " && (needs.fuzz.result == 'success' || (needs.prepare.outputs.channel != 'rc' && "
            "needs.fuzz.result == 'skipped')) }}"
        )


def release(policy):
    """Opt declared consumers into early plans without changing legacy contracts."""
    workflow = _legacy_release(policy)
    if not policy.get("versioning"):
        release_gh_workflow.apply(workflow, ACTION_REFS)
        return workflow
    jobs = workflow["jobs"]
    workflow["on"]["workflow_dispatch"]["inputs"]["direct"] = {
        "type": "boolean",
        "description": (
            "For stable only: build and publish stable directly, bypassing RC and "
            "validation checks"
        ),
        "default": False,
        "required": False,
    }
    if release_validation.channel_workflows(policy) is not None:
        jobs["checks"]["uses"] = LOCAL_WORKFLOW_PREFIX + release_validation.WORKFLOW
        jobs["checks"]["with"] = {
            "channel": "${{ needs.prepare.outputs.channel || "
            "(github.event_name == 'push' && 'beta' || "
            "github.event_name == 'schedule' && 'nightly' || inputs.channel) }}"
        }
    # The gate's own output cannot reach the publisher directly - the publisher
    # depends on the gate, not on the checks it waits behind - so the gate re-states
    # it as a step output of its own. Declared for every policy, because both gates
    # state it and a conditional output is an expression actionlint refuses.
    jobs["gate"]["outputs"] = {
        "unevaluated": "${{ steps.unevaluated.outputs.unevaluated }}",
        "bypassed": "${{ steps.unevaluated.outputs.bypassed }}",
    }
    jobs["gate"]["steps"][0].setdefault("env", {}).update({
        "DIRECT": "${{ needs.prepare.outputs.direct }}",
        "BYPASSED_LEGS": "${{ needs.prepare.outputs.bypassed }}",
    })
    jobs["gate"]["steps"].append({
        "name": "Record what validation did not evaluate",
        "id": "unevaluated",
        # A cancelled call drops its outputs, so the gate's own reading of the run
        # stands in when the checks call it waited on was abandoned.
        "env": {
            "LEGS": "${{ needs.checks.outputs.unevaluated || "
                    "steps.profile.outputs.unevaluated }}",
            "BYPASSED": "${{ steps.profile.outputs.bypassed }}",
        },
        "run": (
            'printf \'unevaluated=%s\\n\' "$LEGS" >> "$GITHUB_OUTPUT"\n'
            'printf \'bypassed=%s\\n\' "$BYPASSED" >> "$GITHUB_OUTPUT"\n'
        ),
    })
    prepare = jobs["prepare"]
    prepare["timeout-minutes"] = 30
    prepare["permissions"] = {"contents": "write", "actions": "read"}
    prepare["outputs"].update(
        {
            "build": "${{ steps.metadata.outputs.build }}",
            "plan_artifact": "${{ steps.metadata.outputs.plan_artifact }}",
            # A source run GitHub concludes `failure` because a worker was never
            # placed names the jobs nobody ran, and the promoted chain says so.
            "source_unevaluated": "${{ steps.metadata.outputs.source_unevaluated }}",
            "direct": "${{ steps.metadata.outputs.direct }}",
            "bypassed": "${{ steps.metadata.outputs.bypassed }}",
        }
    )
    metadata = prepare["steps"][-1]
    metadata["run"] = (
        'python3 scripts/release_versioned.py prepare --repo "$GITHUB_REPOSITORY"'
    )
    metadata["env"]["GH_TOKEN"] = GITHUB_TOKEN
    metadata["env"]["RELEASE_EXECUTION_CHECK_RUN_ID"] = EXECUTION_CHECK_RUN_ID
    prepare["steps"].append(
        {
            "name": "Store exact version plan before building",
            "if": "${{ steps.metadata.outputs.build == 'true' }}",
            "uses": UPLOAD,
            "with": {
                "name": "${{ steps.metadata.outputs.plan_artifact }}",
                "path": ".release-plan.json",
                "include-hidden-files": True,
                "if-no-files-found": "error",
                "retention-days": 90,
            },
        }
    )
    automatic_push_admission(policy, prepare)
    build_condition = "${{ needs.prepare.outputs.build == 'true' }}"
    checks_trusted = (
        f"github.repository == '{policy['repository']}' && "
        f"github.ref == 'refs/heads/{policy.get('default_branch', 'main')}'"
    )
    # A push to the default branch is validated whether or not it is due to
    # release. Preparation answers "is there a release to make", and a closed
    # cycle answers no, which used to skip the validators outright: a merge that
    # landed while a cycle was closed published no verdict on the tree it landed
    # in, so `main` could read green with drift in it. Scope still decides what
    # is owed, so a documentation-only push renders nothing.
    jobs["checks"]["if"] = (
        "${{ !cancelled() && needs.prepare.outputs.direct != 'true' && "
        "((needs.prepare.result == 'success' && "
        + RELEASE_CHECKS_DUE + ") || "
        "(needs.prepare.result == 'failure' && " + checks_trusted + ")) }}"
    )
    build_needs = jobs["build"]["needs"]
    if isinstance(build_needs, str):
        build_needs = [build_needs]
    jobs["build"]["if"] = (
        BUILD_AFTER_CHECKS if "checks" in build_needs else build_condition
    )
    jobs["build"]["permissions"]["actions"] = "read"
    jobs["build"]["with"]["release_plan_artifact"] = (
        PLAN_ARTIFACT_EXPRESSION
    )
    jobs["gate"]["if"] = (
        "${{ always() && (needs.prepare.outputs.build == 'true' || "
        "needs.prepare.outputs.status == 'version-required') }}"
    )
    candidate = jobs["candidate"]
    candidate["steps"].insert(
        1,
        {
            "name": "Download the plan used by every build",
            "uses": DOWNLOAD,
            "with": {"name": PLAN_ARTIFACT_EXPRESSION, "path": "."},
        },
    )
    for step in candidate["steps"]:
        if step.get("name") == PUBLISH_CANDIDATE_STEP:
            step["run"] = (
                'python3 scripts/release_versioned.py publish --repo "$GITHUB_REPOSITORY" '
                "--assets .release-assets"
            )
            # A release that publishes past a leg no runner was placed on says which
            # legs it did not check in the record it publishes. Declared for every
            # policy and empty where nothing was recorded, so the publication jobs are
            # identical with and without a channel profile; `final` is copied from
            # this job afterwards and inherits it.
            step.setdefault("env", {})["UNELEVALUATED_LEGS"] = (
                "${{ needs.gate.outputs.unevaluated }}")
            # The same fact about the run this promotion reads its bytes from: a
            # source run with unplaced jobs is a `failure` conclusion whose own
            # gates succeeded, and the body names the jobs it did not evaluate.
            step.setdefault("env", {})["SOURCE_UNEVALUATED_JOBS"] = (
                "${{ needs.prepare.outputs.source_unevaluated }}")
            step.setdefault("env", {})["BYPASSED_LEGS"] = (
                "${{ needs.gate.outputs.bypassed }}")
        elif step.get("name") == "Store immutable promotion evidence":
            step["if"] = (
                "${{ steps.publication.outputs.status != 'superseded' && "
                "steps.publication.outputs.status != 'reused' }}"
            )
    jobs["stable"]["if"] = (
        "${{ needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.build == 'false' }}"
    )
    final = copy.deepcopy(candidate)
    final["if"] = (
        "${{ !cancelled() && needs.gate.result == 'success' && "
        "needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.build == 'true' }}"
    )
    final["environment"] = "release"
    for step in final["steps"]:
        if step.get("name") == PUBLISH_CANDIDATE_STEP:
            step["name"] = (
                "Publish the separately validated final packages after approval"
            )
    jobs["final"] = final
    release_signing_workflow.apply(workflow, policy, ACTION_REFS)
    configure_fuzzing(workflow, policy)
    release_closed_workflow.apply(workflow, policy, ACTION_REFS)
    release_gh_workflow.apply(workflow, ACTION_REFS)
    release_attempt_workflow.scope(workflow, policy.get("artifact_pattern", DEFAULT_ARTIFACT_PATTERN))
    release_attempt_workflow.collect_every_attempts(
        workflow, policy.get("artifact_pattern", DEFAULT_ARTIFACT_PATTERN))
    # Adapters add jobs, not publication concurrency: the policy owns that one
    # block, so a `single` declaration survives the closed-build adapter.
    workflow["concurrency"] = pipeline_concurrency(policy)
    # A channel wrapper proves its own tiers, a signer waits on `checks`, and a
    # legacy policy has no versioned gate to answer: only the versioned pipeline
    # whose gate is the shared one can be satisfied by a recorded proof.
    if (
        policy.get("versioning")
        and release_validation.channel_workflows(policy) is None
        and not release_signing_workflow.enabled(policy)
    ):
        release_proven_head.apply(
            workflow,
            runners=runner_labels("release"),
            upload=UPLOAD,
            checkout=CHECKOUT,
            token=GITHUB_TOKEN,
            due=RELEASE_CHECKS_DUE,
        )
    return workflow


def validate_asset_suffixes(suffixes, seen):
    """Reject ambiguous or repeated suffixes across every asset restriction."""
    if not isinstance(suffixes, list) or not suffixes:
        raise ValueError("Asset restrictions require a nonempty suffix array")
    for suffix in suffixes:
        if (
            not isinstance(suffix, str)
            or len(suffix) > 64
            or not re.fullmatch(r"\.[a-z0-9]+(?:\.[a-z0-9]+)*", suffix, re.ASCII)
            or suffix in seen
        ):
            raise ValueError(
                "Asset suffixes must be unique lowercase literal extensions"
            )
        seen.add(suffix)


def validate_asset_restrictions(policy: dict) -> tuple[dict, ...]:
    """Validate literal retired suffixes and a clear single-line rejection reason."""
    restrictions = policy.get("asset_restrictions", [])
    if not isinstance(restrictions, list):
        raise ValueError("asset_restrictions must be an array")
    result = []
    seen = set()
    for item in restrictions:
        if not isinstance(item, dict) or set(item) != {"suffixes", "reason"}:
            raise ValueError("Asset restrictions require exactly suffixes and reason")
        suffixes = item["suffixes"]
        validate_asset_suffixes(suffixes, seen)
        reason = item["reason"]
        if (
            not isinstance(reason, str)
            or not reason
            or reason != reason.strip()
            or not reason.isprintable()
            or len(reason) > 500
        ):
            raise ValueError(
                "Asset restriction reason must be a nonempty bounded single line"
            )
        result.append({"suffixes": list(suffixes), "reason": reason})
    return tuple(result)


def validate_compact_distribution(policy: dict) -> None:
    """Require the reviewed compact stable distribution wiring when selected."""
    if "stable_distribution" in policy and policy["stable_distribution"] != "rc-payloads-v1":
        raise ValueError("stable_distribution must be rc-payloads-v1 or absent")
    if policy.get("stable_distribution") == "rc-payloads-v1" and policy.get("sign_releases") is True:
        raise ValueError("Compact stable_distribution does not support full-inventory signing")
    if (policy.get("stable_distribution") == "rc-payloads-v1" and
            (not isinstance(policy.get("versioning"), dict) or
             policy["versioning"].get("promotion") != "promote-bytes")):
        raise ValueError("Compact stable_distribution requires promote-bytes versioning")


def validate_policy_sources(directory: Path, policy: dict) -> None:
    """Validate every optional source, asset and consumer declaration."""
    release_validation.channel_workflows(policy)
    if release_fuzz.configuration(policy) is not None:
        release_fuzz.manifest(directory)
    release_signing_workflow.enabled(policy)
    release_closed_workflow.validate_adapter(directory, policy)
    from release_provenance import policy_pairs  # pylint: disable=import-outside-toplevel

    policy_pairs(policy)
    if "release_notes" in policy and policy["release_notes"] != "CHANGELOG.md":
        raise ValueError("release_notes must name the source-bound CHANGELOG.md")
    validate_asset_restrictions(policy)
    release_contract_python(policy)
    validation_oidc_workflows(policy)
    coverage_policy(policy)
    publication_token_env(policy)
    scope_policy(policy)
    consumer_checks_policy(policy)
    runner_ladder_policy(policy)
    release_concurrency(policy)


def validate_execution_policy(directory: Path, policy: dict, mode: object) -> None:
    """Validate versioning, visibility and the selected CI execution mode."""
    if policy.get("versioning"):
        # Legacy consumers do not vendor the optional version modules.
        # pylint: disable-next=import-outside-toplevel
        from version_plan import validate_policy as validate_version_policy

        validate_version_policy(policy)
        if mode != "release":
            raise ValueError("Version publication policy requires mode=release")
    if mode not in {"release", "validation-only"}:
        raise ValueError("Policy mode must be release or validation-only")
    if policy.get("visibility", "public") not in {"public", "private"}:
        raise ValueError("Policy visibility must be public or private")
    if mode == "release" and policy.get("visibility") == "private":
        raise ValueError(
            "Private application promotion needs an explicit manual approval adapter; "
            "the current release environment adapter is for public repositories only"
        )
    if (
        mode == "validation-only"
        and (directory / ".github/workflows/release-pipeline.yml").exists()
    ):
        raise ValueError(
            "Validation-only policy has a stale release-pipeline.yml; "
            "remove it in the reviewed migration"
        )
    if not re.fullmatch(
        r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", policy.get("repository", "")
    ):
        raise ValueError("Policy needs repository OWNER/REPO")
    schedule(policy)
    execution = policy.get("ci_execution", "github")
    if execution not in {"github", "local", "self-hosted"}:
        raise ValueError("ci_execution must be github, local or self-hosted")
    if execution == "local":
        validate_local_policy(directory, policy)
    elif execution == "self-hosted":
        validate_self_hosted_policy(directory, policy)


def validate_self_hosted_policy(directory: Path, policy: dict) -> None:
    """Keep the local merge gate while dependency validation runs on the pool."""
    if policy.get("mode") != "validation-only":
        raise ValueError("Self-hosted CI requires validation-only mode")
    if (directory / ".github/workflows/quality-gate.yml").exists():
        raise ValueError(
            "Archive the hosted quality-gate.yml before rendering self-hosted CI"
        )
    commands = policy.get("local_checks")
    if (
        not isinstance(commands, list)
        or not commands
        or any(
            not isinstance(command, str) or not command.strip() for command in commands
        )
    ):
        raise ValueError("Self-hosted CI needs a nonempty list of reviewed local_checks")
    if not (directory / "scripts/ci.sh").is_file():
        raise ValueError("Self-hosted CI requires scripts/ci.sh")
    validate_self_hosted_workflows(directory, policy)


def validate_self_hosted_workflows(directory: Path, policy: dict) -> None:
    """Allow automatic runs only for declared workflows; keep the rest manual."""
    declared = policy.get("validation_workflows") or []
    allowed = set(declared)
    for name in sorted(allowed):
        if name == TOOLKIT_DRIFT_NAME:
            # The render writes this workflow from the canonical example, so a
            # consumer that declares it has no copy on disk until the render lands.
            continue
        if not (directory / WORKFLOWS / name).is_file():
            raise ValueError(f"Declared workflow is missing: {name}")
    reusable = []
    sources = {}
    vendored = vendored_bundles(directory)
    for path in (directory / WORKFLOWS).glob("*.y*ml"):
        sources[path.name] = path.read_text()
        workflow = yaml.load(sources[path.name], Loader=yaml.BaseLoader) or {}
        triggers = set(workflow.get("on") or ())
        if path.name in allowed:
            # A reviewed validator or caller may start automatically.
            if not triggers:
                raise ValueError(f"Declared workflow has no trigger: {path}")
            continue
        if triggers == {"workflow_call"}:
            reusable.append(path)
            continue
        if triggers != {"workflow_dispatch"}:
            raise ValueError(
                "Declare the automatic workflow in validation_workflows or archive it: "
                + str(path)
            )
        validate_manual_workflow(path, workflow, vendored)
    for path in reusable:
        # A vendored bundle is reached by whatever calls it, including the manual
        # smoke test whose job is to prove the shipped copy works. Every other
        # reusable workflow still needs a caller the policy declares.
        reference = f".github/workflows/{path.name}"
        reached_by = (
            sources
            if path.name.startswith("toolkit-")
            else {name: sources[name] for name in allowed if name in sources}
        )
        callers = [name for name in reached_by if reference in reached_by[name]]
        if not callers:
            raise ValueError(
                "Reusable workflow is not called by any workflow: " + str(path)
            )


def validate_policy(directory: Path, policy: dict) -> None:
    """Reject unsupported policy modes, stale publishers and invalid repository names."""
    mode = policy.get("mode", "release")
    validate_compact_distribution(policy)
    validate_policy_sources(directory, policy)
    validate_execution_policy(directory, policy, mode)
    require_callers_can_start(directory, policy)


def validate_local_policy(directory: Path, policy: dict) -> None:
    """Keep local validation independent of unavailable hosted workflow adapters."""
    if policy.get("mode") != "validation-only" or policy.get("validation_workflows"):
        raise ValueError(
            "Local CI requires validation-only mode and no hosted validators"
        )
    if (directory / ".github/workflows/quality-gate.yml").exists():
        raise ValueError(
            "Archive the unavailable hosted quality-gate.yml before rendering local CI"
        )
    commands = policy.get("local_checks")
    if (
        not isinstance(commands, list)
        or not commands
        or any(
            not isinstance(command, str) or not command.strip() for command in commands
        )
    ):
        raise ValueError("Local CI needs a nonempty list of reviewed local_checks")
    if not (directory / "scripts/ci.sh").is_file():
        raise ValueError("Local CI requires scripts/ci.sh")
    validate_local_workflows(directory)


def vendored_bundles(directory: Path) -> set[str]:
    """The caller-local bundles this repository vendors at its recorded revision."""
    path = directory / ".github/ci-toolkit-workflows.lock.json"
    if not path.is_file():
        return set()
    lock = yaml.load(path.read_text(), Loader=yaml.BaseLoader) or {}
    files = lock.get("files") if isinstance(lock, dict) else None
    return set(files) if isinstance(files, dict) else set()


def validate_local_workflows(directory: Path) -> None:
    """Allow only explicit manual jobs on an existing self-hosted runner."""
    vendored = vendored_bundles(directory)
    for path in (directory / WORKFLOWS).glob("*.y*ml"):
        validate_manual_workflow(
            path, yaml.load(path.read_text(), Loader=yaml.BaseLoader), vendored
        )


def validate_manual_workflow(path: Path, workflow: dict, vendored=frozenset()) -> None:
    """Keep a manual workflow on the local pool, calling only carried code.

    A manual workflow may call a bundle this repository vendors at the revision
    its lock records: a smoke test whose job is to prove a freshly vendored
    bundle works cannot be required to avoid `uses:` without testing something
    other than what ships. What it may not do is reach for code the repository
    does not carry — a remote pin or a local file the lock does not record.
    """
    if set(workflow.get("on", {})) != {"workflow_dispatch"}:
        raise ValueError(f"Archive unavailable automatic workflow: {path}")
    jobs = workflow.get("jobs", {})
    if not jobs:
        raise ValueError(f"Local workflow has no jobs: {path}")
    for job in jobs.values():
        if "uses" in job:
            reference = str(job["uses"])
            carried = reference[len("./"):] if reference.startswith("./") else None
            if carried not in vendored:
                raise ValueError(
                    "Archive or vendor a manual call this repository does not carry: "
                    f"{reference} in {path}"
                )
            continue
        runner = job.get("runs-on", [])
        labels = [runner] if isinstance(runner, str) else runner
        # A single runs-on string may select the label inside an expression.
        if not any("self-hosted" in str(label) for label in labels):
            raise ValueError(f"Archive unavailable hosted workflow: {path}")


def validate_workflow_adapters(directory: Path, policy: dict) -> None:
    """Check callable validators and permission caps throughout their local graph."""
    validate_local_calls(directory, quality(policy, directory))
    if release_validation.channel_workflows(policy) is not None:
        validate_local_calls(directory, release_quality(policy, directory))
    if policy.get("mode", "release") == "release":
        validate_build_secrets(directory, policy)
    if policy.get("versioning"):
        path = directory / RELEASE_BUILD_PATH
        declaration = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        for key in ("on", "workflow_call", "inputs", "release_plan_artifact"):
            declaration = (
                declaration.get(key) if isinstance(declaration, dict) else None
            )
        if (
            not isinstance(declaration, dict)
            or declaration.get("type") != "string"
            or declaration.get("required") != "true"
        ):
            raise ValueError(
                "Versioned release-build.yml must declare release_plan_artifact "
                "as a required string workflow_call input"
            )


def validate_build_secrets(directory: Path, policy: dict) -> None:
    """Reject undeclared, unused or implicit secrets before rendering a caller."""
    path = directory / RELEASE_BUILD_PATH
    text = path.read_text()
    workflow = yaml.load(text, Loader=yaml.BaseLoader)
    declared = workflow.get("on", {}).get("workflow_call", {}).get("secrets", {})
    used = set(re.findall(r"secrets\.([A-Za-z_](?a:\w)*)", text)) - {
        "GITHUB_TOKEN"
    }
    forwarded = set(build_secrets(policy))
    if (
        not isinstance(declared, dict)
        or set(declared) != forwarded
        or used != forwarded
    ):
        raise ValueError(
            "build_secrets must exactly match release-build.yml declarations and usage"
        )
    if re.search(r"secrets\s*\[", text) or any(
        job.get("secrets") == "inherit" for job in workflow.get("jobs", {}).values()
    ):
        raise ValueError("Build workflows must use explicit named secrets")


def permission_level(permissions: dict | str, scope: str) -> str:
    """Resolve one declared scope, including the workflow wildcard forms."""
    if isinstance(permissions, dict):
        return permissions.get(scope, "none")
    if permissions in {"read-all", "write-all"}:
        return permissions.removesuffix("-all")
    raise ValueError(f"Unsupported permissions declaration: {permissions!r}")


def validate_permission_cap(requested: dict | str, allowed: dict | str, label: str):
    """Reject static permission elevation even when a job's condition is false."""
    scopes = {"*"}
    for declaration in (requested, allowed):
        if isinstance(declaration, dict):
            scopes.update(declaration)
    levels = {"none": 0, "read": 1, "write": 2}
    for scope in sorted(scopes):
        need = permission_level(requested, scope)
        cap = permission_level(allowed, scope)
        if levels[need] > levels[cap]:
            raise ValueError(
                f"{label}: requests {scope}: {need}, but caller allows {cap}"
            )


def validate_codeql_pins(workflow: dict) -> None:
    """Keep the shared CodeQL configuration version consistent within each job."""
    for name, job in workflow.get("jobs", {}).items():
        pins = set()
        for step in job.get("steps", []):
            reference = step.get("uses", "")
            if not re.match(
                r"github/codeql-action/(init|autobuild|analyze)@", reference
            ):
                continue
            pin = reference.rsplit("@", 1)[1]
            if not re.fullmatch(r"[0-9a-f]{40}", pin):
                raise ValueError(
                    f"CodeQL job {name}: every action needs a full commit SHA"
                )
            pins.add(pin)
        if len(pins) > 1:
            raise ValueError(
                f"CodeQL job {name}: init, autobuild and analyze must use the same SHA"
            )


def validate_local_calls(directory, workflow, allowed=None, chain=()):
    """Validate local calls without fetching or trusting mutable remote workflows."""
    validate_codeql_pins(workflow)
    defaults = workflow.get("permissions", allowed or {})
    for name, job in workflow.get("jobs", {}).items():
        permissions = job.get("permissions", defaults)
        label = " -> ".join((*chain, name))
        if allowed is not None:
            validate_permission_cap(permissions, allowed, label)
        reference = job.get("uses", "")
        if not reference.startswith("./"):
            continue
        if not re.fullmatch(LOCAL_WORKFLOW_REFERENCE, reference):
            raise ValueError(f"Invalid local workflow reference: {reference}")
        if reference in chain:
            raise ValueError(f"Recursive local workflow call: {label} -> {reference}")
        path = directory / reference
        if not path.is_file() and path.name == TOOLKIT_DRIFT_NAME:
            # The render writes this workflow from the canonical example, so a
            # consumer declaring it has no copy on disk until the render lands.
            called = yaml.load(
                (ROOT / TOOLKIT_DRIFT_SOURCE).read_text(), Loader=yaml.BaseLoader
            )
        else:
            called = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        if "workflow_call" not in called.get("on", {}):
            raise ValueError(f"{path}: needs workflow_call")
        validate_local_calls(directory, called, permissions, (*chain, reference))


def resolved_test_source(name: str) -> str:
    """Copy toolkit test module name with only its repository root depth adjusted."""
    return (ROOT / f"tests/test_{name}.py").read_text().replace(
        RESOLVED_ROOT_EXPRESSION, VENDORED_RESOLVED_ROOT_EXPRESSION
    )


def vendored_test_source(name: str) -> str:
    """Copy a toolkit test module, adjusting both root expressions for a consumer."""
    return ((ROOT / f"tests/test_{name}.py").read_text()
            .replace(TEST_ROOT_EXPRESSION, VENDORED_TEST_ROOT_EXPRESSION)
            .replace(RESOLVED_ROOT_EXPRESSION, VENDORED_RESOLVED_ROOT_EXPRESSION))


def automatic_release_files() -> dict[str, str]:
    """Copy the opt-in test-only push admission runtime, docs and tests."""
    files = {
        RELEASE_PUSH_SCOPE_PATH: (ROOT / RELEASE_PUSH_SCOPE_PATH).read_text(),
        AUTOMATIC_RELEASE_TEST_PATHS_DOC_PATH:
            (ROOT / AUTOMATIC_RELEASE_TEST_PATHS_DOC_PATH).read_text(),
    }
    for name in ("release_push_scope", "release_push_prepare"):
        files[f".github/release-tests/test_{name}.py"] = resolved_test_source(name)
    return files


def fuzz_contract_source() -> str:
    """The consumer fuzz contract at the root depth a consumer's tests/ directory has."""
    return (ROOT / FUZZ_CONTRACT_SOURCE).read_text().replace(
        FUZZ_CONTRACT_TEMPLATE_ROOT, FUZZ_CONTRACT_CONSUMER_ROOT
    )


def fuzz_contract_adopted(directory: Path) -> bool:
    """Only a tree that already carries this contract gets it refreshed.

    The contract is a consumer suite file rather than a runtime script, so a tree
    that never adopted it keeps its own test inventory untouched.
    """
    return (directory / FUZZ_CONTRACT_PATH).is_file()


def runtime_release_files(directory: Path, policy: dict) -> dict[str, str]:
    """Copy the fixed release runtime, plus closed-build and fuzz support."""
    files = {
        path: (ROOT / path).read_text()
        for path in (
            "scripts/install_release_gh.py", "scripts/download_release_gh.go",
            ".github/gh/release.json", ".github/gh/LICENSE", "docs/release-github-cli.md",
            "scripts/async_process.py", RELEASE_VALIDATION_PATH,
            "scripts/unevaluated_legs.py",
        )
    }
    if policy.get("closed_build"):
        files.update({
            "scripts/release_closed.py": (ROOT / "scripts/release_closed.py").read_text(),
            "scripts/release_promotion.py": (ROOT / "scripts/release_promotion.py").read_text(),
            "docs/closed-builds.md": (ROOT / "docs/closed-builds.md").read_text(),
        })
        files[".github/release-tests/test_release_closed.py"] = resolved_test_source("release_closed")
    if release_fuzz.configuration(policy) is not None:
        files[FUZZ_RUNNER_PATH] = (ROOT / FUZZ_RUNNER_PATH).read_text()
        files[FUZZ_PREFLIGHT_PATH] = (ROOT / FUZZ_PREFLIGHT_PATH).read_text()
        files[FUZZ_DOC_PATH] = (ROOT / FUZZ_DOC_PATH).read_text()
        if fuzz_contract_adopted(directory):
            files[FUZZ_CONTRACT_PATH] = fuzz_contract_source()
    return files


def release_control_file(files: dict[str, str], policy: dict) -> None:
    """Copy the release engine and inject the reviewed asset restrictions."""
    files[RELEASE_CONTROL_PATH] = (ROOT / RELEASE_CONTROL_PATH).read_text()
    marker = "ASSET_RESTRICTIONS = ()"
    if files[RELEASE_CONTROL_PATH].count(marker) != 1:
        raise ValueError(
            "Release engine asset restriction marker is missing or ambiguous"
        )
    files[RELEASE_CONTROL_PATH] = files[RELEASE_CONTROL_PATH].replace(
        marker, f"ASSET_RESTRICTIONS = {validate_asset_restrictions(policy)!r}"
    )


def signed_release_files(files: dict[str, str], policy: dict) -> None:
    """Copy signing support and require signatures in the release engine."""
    marker = "RELEASE_SIGNATURES_REQUIRED = False"
    if files[RELEASE_CONTROL_PATH].count(marker) != 1:
        raise ValueError("Release signature enforcement marker changed")
    files[RELEASE_CONTROL_PATH] = files[RELEASE_CONTROL_PATH].replace(
        marker, "RELEASE_SIGNATURES_REQUIRED = True"
    )
    files["scripts/release_signing.py"] = (ROOT / "scripts/release_signing.py").read_text()
    for name in ("go.mod", "go.sum", "LICENSE", "README.md"):
        path = f".github/cosign/{name}"
        files[path] = (ROOT / path).read_text()
    for path in ("scripts/build_release_signer.py", "docs/release-signer.md"):
        files[path] = (ROOT / path).read_text()

    from release_provenance import policy_pairs  # pylint: disable=import-outside-toplevel

    provenance_source = (ROOT / "scripts/release_provenance.py").read_text()
    if provenance_source.count("REQUIRED_PAIRS = ()") != 1:
        raise ValueError("Provenance enforcement marker changed")
    files["scripts/release_provenance.py"] = provenance_source.replace(
        "REQUIRED_PAIRS = ()", f"REQUIRED_PAIRS = {policy_pairs(policy)!r}"
    )
    files["scripts/merge_oci_archives.py"] = (ROOT / "scripts/merge_oci_archives.py").read_text()

    files[".github/release-tests/test_release_signing.py"] = resolved_test_source("release_signing")
    files["docs/release-signatures.md"] = (ROOT / "docs/release-signatures.md").read_text()


def versioned_release_files(files: dict[str, str], policy: dict) -> None:
    """Copy the versioned runtime, docs and regression suite for a consumer."""
    # Versioned validation imports the provenance verifier even for projects
    # with no OCI artifacts. Fresh consumers need its dependency closure too.
    for name in ("release_provenance", "merge_oci_archives"):
        files.setdefault(f"scripts/{name}.py", (ROOT / f"scripts/{name}.py").read_text())
    # The versioned regression suite imports this helper even when the
    # consumer has not opted into test-only push admission. Keep that
    # generated suite self-contained; its runtime path remains opt-in.
    for name in ("change_scope", "release_push_scope"):
        files[f"scripts/{name}.py"] = (ROOT / f"scripts/{name}.py").read_text()
    files[".github/release-tests/release_push_scope.py"] = files[RELEASE_PUSH_SCOPE_PATH]
    files[".github/release-tests/test_release_push_scope.py"] = vendored_test_source("release_push_scope")
    files["docs/VERSIONING.md"] = (ROOT / "docs/VERSIONING.md").read_text()
    files["docs/release-distribution.md"] = (ROOT / "docs/release-distribution.md").read_text()
    files["docs/runner-preflight.md"] = (ROOT / "docs/runner-preflight.md").read_text()
    for name in (
        "version_plan",
        "version_state",
        "check_base_reads",
        "check_locked_dependencies",
        "version_fixture",
        "version_receipt",
        "apply_release_plan",
        "release_proven_head",
        "runner_preflight",
        "release_state",
        "release_versioned",
        "release_distribution",
        "prepare_version",
        "release_version_adapter",
        "stage_release_assets",
        "release_container_labels",
        "write_web_build_metadata",
        "write_binary_build_metadata",
    ):
        files[f"scripts/{name}.py"] = (ROOT / f"scripts/{name}.py").read_text()
    mark_detached_provenance(files, policy)
    for name in (
        "version_plan",
        "version_state",
        "version_fixture",
        "apply_release_plan",
        "versioned_release",
        "release_create",
        "prepare_version",
        "release_state",
        "version_receipt",
        "runner_preflight",
        "consumer_versioning",
        "cli_version_paths",
        "release_import_modes",
        "release_distribution",
        # Published by this function, proved by the suite the consumer runs.
        "check_base_reads",
        "release_proven_head",
    ):
        files[f".github/release-tests/test_{name}.py"] = vendored_test_source(name)
    files.update(base_reads_fixtures())


def base_reads_fixtures() -> dict[str, str]:
    """Copy the consumer tree the rendered base-read contract runs against.

    Only the clean tree travels. The contract's two negative examples — a workflow
    and a script that read the base on the planner's command line — are written by
    the test into the copy it makes, because a tree that ships them is a tree where
    the render's own `check_base_reads.py .` step reads a fixture as a
    repository-owned base read.
    """
    root = ROOT / "tests/fixtures/base_reads"
    return {
        f"{FIXTURE_ROOT}/{path.relative_to(root).as_posix()}": path.read_text()
        for path in sorted(root.rglob("*")) if path.is_file()
    }


def retired_fixtures(directory: Path, files: dict[str, str]) -> list[str]:
    """Return published fixture files this render no longer writes.

    The fixture directory belongs to the render: every file in it was written by
    one, and the only files that ever left it were the negative examples the
    contract proves. A consumer that rendered one keeps reading it, because a
    stale copy is a base read to `check_base_reads.py .` exactly as a fresh one
    is, so a render that retired a file has to remove it.
    """
    published = {path for path in files if path.startswith(FIXTURE_ROOT + "/")}
    root = directory / FIXTURE_ROOT
    if not published or not root.is_dir():
        return []
    require_real_directory(directory, FIXTURE_ROOT)
    inside = directory.resolve()
    retired = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        # A directory below the fixture may still be a link, and a lexical
        # `relative_to` would then name a file this render never wrote: refuse
        # rather than delete through it.
        if not path.resolve().is_relative_to(inside):
            raise ValueError(
                f"{path} resolves outside the render root; refusing to retire it"
            )
        relative = path.relative_to(directory).as_posix()
        if relative not in published:
            retired.append(relative)
    return retired


def require_real_directory(directory: Path, relative: str) -> None:
    """Refuse a published tree whose components a symlink could redirect."""
    component = directory
    for part in Path(relative).parts:
        component = component / part
        if component.is_symlink():
            raise ValueError(
                f"{component.relative_to(directory).as_posix()} is a symlink; "
                "refusing to retire files through it"
            )


def mark_detached_provenance(files: dict[str, str], policy: dict) -> None:
    """Require detached provenance in the selected versioned runtimes."""
    if not policy.get("detached_provenance"):
        return
    for name in ("version_receipt", "stage_release_assets"):
        path = f"scripts/{name}.py"
        if files[path].count("DETACHED_PROVENANCE_REQUIRED = False") != 1:
            raise ValueError("Provenance enforcement marker changed")
        files[path] = files[path].replace(
            "DETACHED_PROVENANCE_REQUIRED = False", "DETACHED_PROVENANCE_REQUIRED = True"
        )


def detached_release_files(files: dict[str, str]) -> None:
    """Copy detached provenance documentation and its regression tests."""
    files["docs/detached-provenance.md"] = (ROOT / "docs/detached-provenance.md").read_text()
    for name in ("release_provenance", "merge_oci_archives"):
        files[f".github/release-tests/test_{name}.py"] = resolved_test_source(name)


def asset_release_files(files: dict[str, str], policy: dict) -> None:
    """Copy verified publication and container support when artifacts need it."""
    if policy.get("container_assets") or policy.get("pypi_assets"):
        files["scripts/publish_verified.py"] = (ROOT / "scripts/publish_verified.py").read_text()
    if not policy.get("container_assets"):
        return
    files["scripts/verified_images.py"] = (ROOT / "scripts/verified_images.py").read_text()
    if policy.get("versioning"):
        for name in ("merge_oci_archives", "assemble_native_container"):
            files[f"scripts/{name}.py"] = (ROOT / f"scripts/{name}.py").read_text()
            files[f".github/release-tests/test_{name}.py"] = resolved_test_source(name)


def release_test_files(files: dict[str, str], policy: dict) -> None:
    """Copy the release regression tests that every consumer needs."""
    files[".github/release-tests/test_release_control.py"] = vendored_test_source(
        "release_control")
    files[".github/release-tests/test_async_process.py"] = resolved_test_source(
        "async_process")
    files[".github/release-tests/test_github_missing_status.py"] = (
        ROOT / "tests/test_github_http_transport.py"
    ).read_text()
    for name in ("change_scope", "release_client_consumer", "release_download"):
        files[f".github/release-tests/test_{name}.py"] = vendored_test_source(name)
    # Every non-local consumer runs this wrapper, so every consumer gets its suite.
    files[".github/release-tests/test_actionlint_compat.py"] = resolved_test_source(
        "actionlint_compat")
    if policy.get("container_assets"):
        files[".github/release-tests/test_verified_publication.py"] = resolved_test_source(
            "verified_publication")
    files[".github/release-tests/test_release_notes.py"] = (
        (ROOT / "tests/test_release_notes.py")
        .read_text()
        .replace(TEST_ROOT_EXPRESSION, VENDORED_TEST_ROOT_EXPRESSION)
    )
    if policy.get("release_notes") is not None:
        files[".github/release-tests/test_checkout_release_notes.py"] = resolved_test_source(
            "checkout_release_notes")
    files[".github/release-tests/test_asset_streaming.py"] = (
        ROOT / "tests/test_asset_streaming.py"
    ).read_text()
    files[".github/release-tests/test_release_validation.py"] = resolved_test_source(
        "release_validation")
    files[".github/release-tests/test_required_gate_cancellation.py"] = (
        resolved_test_source("required_gate_cancellation")
    )


def widen_local_call_permissions(directory: Path, workflow: dict) -> None:
    """Grant every local call the scopes its callee's own jobs declare.

    A callable workflow can never widen what its caller grants, and GitHub
    refuses to start a pipeline whose caller omits a scope a callee declares:
    the run ends as `startup_failure` with no jobs, so nothing reports why.
    The rendered caller is therefore widened to the union of the called
    workflow's declared scopes, which keeps a signing or security callee
    reachable. Nothing is ever narrowed, and a scope the caller already
    grants at a higher level is left alone.
    """
    levels = {"none": 0, "read": 1, "write": 2}
    defaults = workflow.get("permissions")

    def declared(callee: dict) -> dict[str, str]:
        needed: dict[str, str] = {}

        def record(declaration) -> None:
            if not isinstance(declaration, dict):
                return
            for scope, level in declaration.items():
                if levels.get(level, 0) > levels.get(needed.get(scope, "none"), 0):
                    needed[scope] = level

        record(callee.get("permissions"))
        for called_job in (callee.get("jobs") or {}).values():
            record(called_job.get("permissions"))
        return needed

    for name, job in (workflow.get("jobs") or {}).items():
        reference = job.get("uses", "")
        if not reference.startswith("./"):
            continue
        path = directory / reference
        if not path.is_file():
            continue
        needed = declared(yaml.safe_load(path.read_text()))
        if not needed:
            continue
        current = job.get("permissions")
        if not isinstance(current, dict):
            current = dict(defaults) if isinstance(defaults, dict) else {}
        for scope, level in needed.items():
            if levels.get(level, 0) > levels.get(current.get(scope, "none"), 0):
                current[scope] = level
        job["permissions"] = current


def require_callee_permissions(directory: Path, workflow: dict, filename: str) -> None:
    """Reject a rendered caller that cannot grant what a callee declares."""
    levels = {"none": 0, "read": 1, "write": 2}
    defaults = workflow.get("permissions")
    for name, job in (workflow.get("jobs") or {}).items():
        reference = job.get("uses", "")
        if not reference.startswith("./"):
            continue
        path = directory / reference
        if not path.is_file():
            continue
        callee = yaml.safe_load(path.read_text())
        granted = job.get("permissions")
        if not isinstance(granted, dict):
            granted = defaults if isinstance(defaults, dict) else {}
        declarations = [callee.get("permissions"), *(
            called.get("permissions") for called in (callee.get("jobs") or {}).values()
        )]
        for declaration in declarations:
            if not isinstance(declaration, dict):
                continue
            for scope, level in declaration.items():
                if levels.get(level, 0) > levels.get(granted.get(scope, "none"), 0):
                    raise ValueError(
                        filename + ": job " + name + " calls " + reference +
                        " which declares " + scope + ": " + level +
                        " that the caller does not grant"
                    )


def release_files(directory: Path, policy: dict) -> dict[str, str]:
    """Assemble release tooling only when a real project packaging adapter exists."""
    if not (directory / RELEASE_BUILD_PATH).is_file():
        raise ValueError("A real release-build.yml adapter is required")
    pipeline = release(policy)
    widen_local_call_permissions(directory, pipeline)
    require_callee_permissions(directory, pipeline, "release-pipeline.yml")
    files = {".github/workflows/release-pipeline.yml": dump(pipeline)}
    if scope_policy(policy)["automatic_release_test_paths"]:
        files.update(automatic_release_files())
    if policy.get("versioning"):
        files.update(attempt_scoped_build_adapters(directory, policy))
    files.update(runtime_release_files(directory, policy))
    if release_validation.channel_workflows(policy) is not None:
        files[WORKFLOWS + "/" + release_validation.WORKFLOW] = dump_gate(
            release_quality(policy, directory))
    files["RELEASING.md"] = release_strategy(directory, policy)
    release_control_file(files, policy)
    if release_signing_workflow.enabled(policy):
        signed_release_files(files, policy)
    if policy.get("versioning"):
        versioned_release_files(files, policy)
    if policy.get("detached_provenance"):
        detached_release_files(files)
    asset_release_files(files, policy)
    release_test_files(files, policy)
    if not is_consumer(directory, policy):
        # The toolkit already owns these tests; only consumers need copies.
        return {name: source for name, source in files.items()
                if not name.startswith(".github/release-tests/")}
    return files


LOCAL_NOTES_BEGIN = "<!-- BEGIN local release-note requirements -->"
LOCAL_NOTES_END = "<!-- END local release-note requirements -->"
NOTES_ANCHOR = "## Publication and deployment\n"


def local_notes_block(directory: Path) -> str:
    """Return the reviewed local release-note requirements, when a consumer declares them.

    The requirements live outside the generated template so a maintainer can edit
    them without touching the renderer. Rendering them here means a regeneration
    cannot silently drop the block, which is what a post-render overlay would
    otherwise have to restore.
    """
    path = directory / "docs/release-notes-policy.md"
    if not path.is_file():
        return ""
    notes = path.read_text().strip()
    if not notes or LOCAL_NOTES_BEGIN in notes or LOCAL_NOTES_END in notes:
        raise ValueError("Local release-note requirements must be nonempty and unambiguous")
    return f"{LOCAL_NOTES_BEGIN}\n\n{notes}\n\n{LOCAL_NOTES_END}\n\n"


def release_strategy(directory: Path, policy: dict) -> str:
    """Render the human release policy separately from README and the runbook."""
    blockers = policy.get("release_blockers", []) + policy.get("stable_blockers", [])
    qualification = (
        "**RC/stable are currently blocked:** " + "; ".join(blockers) + "."
        if blockers
        else (
            "**Release readiness:** channels are implemented; activation and every "
            "required gate must pass before publication."
        )
    )
    limits = policy.get("notes", []) + blockers
    versioning = policy.get("versioning")
    final_build = versioning and versioning["promotion"] == "final-build"
    values = {
        "REPOSITORY": policy["repository"],
        "DEFAULT_BRANCH": policy.get("default_branch", "main"),
        "VERSION_SOURCE": "`"
        + policy.get(
            "version_file", "the configured version source in .release-policy.json"
        )
        + "`",
        "QUALIFICATION": qualification,
        "CHANNEL_VALIDATION": (
            "This repository opts beta releases into these validators: "
            + ", ".join("`" + name + "`" for name in release_validation.channel_workflows(policy))
            + ". PR, nightly and RC validation remains complete. All platform packages, "
            "version checks, signatures and immutable publication evidence remain required. "
            "A fast beta is not RC acceptance evidence and cannot be promoted to stable."
            if release_validation.channel_workflows(policy) is not None else ""
        ),
        "PROJECT_LIMITS": "\n".join("- " + note for note in limits)
        or "The complete declared gate and target acceptance remain required.",
        "VERSION_AUTOMATION": (
            "Use `python3 scripts/release.py prepare-version --pr` to synchronize the "
            "declared source fields. A saved release plan fixes the full candidate "
            "version before compilation. See [version plans](docs/VERSIONING.md) "
            "for adapters, counters, retries and provenance. Automatic nightlies keep "
            "all checks and builds but skip duplicate publication when retained evidence "
            "qualifies a beta/RC/stable with the same source, policy and base. Manual "
            "nightly requests still publish."
            if versioning
            else ""
        ),
        "STABLE_CHANNEL": (
            "- **Stable** creates final-version packages from the accepted RC's exact "
            "source and recipe. It repeats all checks and platform builds, then waits "
            "for acceptance of these new bytes in the protected release environment. "
            "It records `derived_from_rc`; it does not claim unchanged RC payloads."
            if final_build
            else "- **Stable** is a separate manual promotion of one accepted RC to `vX.Y.Z`.\n"
            "  Promotion copies the verified RC payloads byte for byte; it never rebuilds them.\n"
            "  Stable publication must not be inferred from a successful branch build."
        ),
        "VERSION_REPRESENTATION": (
            "Declared adapters map the saved full version to each package format. "
            "Native OS fields may retain the numeric base while the application "
            "embeds its full identity. RC packages under promote-bytes already use "
            "the final base; their original candidate identity remains provenance."
            if versioning
            else "Native binaries/packages retain the committed\n"
            "base version; the release tag and manifest identify their channel and source."
        ),
        "PACKAGING_GUIDE": (
            "See [platform packaging and toolchain setup](docs/release-packaging.md) "
            "for additional local prerequisites."
            if (directory / "docs/release-packaging.md").is_file()
            else ""
        ),
    }
    text = (ROOT / "templates/release-strategy.md").read_text()
    for key, value in values.items():
        text = text.replace("@" + key + "@", value)
    if release_fuzz.configuration(policy) is not None:
        text += (
            "\n## Release-candidate fuzzing\n\n"
            "Every RC must pass bounded, network-isolated fuzz campaigns against the exact "
            "candidate source. The release inventory includes the report and its "
            "version-plan receipt. PRs, betas, nightlies and stable builds do not run these "
            "campaigns; stable qualification verifies the accepted RC evidence. See "
            "[the shared fuzzing contract](docs/rc-fuzzing.md) and this project's "
            "`.github/fuzz.json` for targets and budgets.\n"
        )
    block = local_notes_block(directory)
    if block:
        if text.count(NOTES_ANCHOR) != 1:
            raise ValueError("Release runbook structure changed; review local requirements")
        text = text.replace(NOTES_ANCHOR, block + NOTES_ANCHOR)
    return text


VENDOR_MARKER = (
    "# Vendored release toolkit; change the toolkit source, then render again.\n"
    "# ruff: noqa\n# mypy: ignore-errors\n# pylint: skip-file\n# fmt: off\n"
)


def consumer_python(source: str) -> str:
    """Mark verified toolkit copies without applying a consumer's formatting policy."""
    # A source that was itself rendered must not accumulate a second marker.
    while VENDOR_MARKER in source:
        source = source.replace(VENDOR_MARKER, "", 1)
    lines = source.splitlines(keepends=True)
    offset = 1 if lines and lines[0].startswith("#!") else 0
    lines.insert(offset, VENDOR_MARKER)
    return "".join(lines)


def coverage_release_caller(directory, policy):
    """Forward only OIDC and the ladder's actions cap through an existing caller."""
    if policy.get("mode", "release") != "release":
        return {}
    name = WORKFLOWS + "/release-pipeline.yml"
    source = (directory / name).read_text()
    yaml.load(source, Loader=WorkflowLoader)
    editor, _ = coverage_yaml()
    workflow = editor.load(source)
    if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
        raise ValueError("Coverage-only adoption needs an existing release workflow")
    jobs = workflow.get("jobs", {})
    checks = jobs.get("checks", {})
    if not isinstance(checks, dict):
        raise ValueError("Coverage-only adoption needs an existing release checks job")
    permissions = checks.get("permissions")
    channel_validation = release_validation.channel_workflows(policy) is not None
    gate_name = release_validation.WORKFLOW if channel_validation else QUALITY_GATE_NAME
    if (
        checks.get("uses") != LOCAL_WORKFLOW_PREFIX + gate_name
        or not isinstance(permissions, dict)
        or any(
            getattr(getattr(item, "anchor", None), "value", None)
            or getattr(item, "merge", None)
            for item in (workflow, jobs, checks, permissions)
        )
    ):
        raise ValueError(
            "Coverage-only adoption needs an unaliased release checks caller "
            "with explicit permissions and the local " + gate_name
        )
    # The generated gates run the shared runner ladder, whose gate reads job
    # conclusions and whose closer cancels tiers left without a runner. A
    # called workflow can never widen what its caller grants, so the caller's
    # `actions` level has to match the gate's. A caller that omits the scope
    # entirely is still rejected rather than silently raised from nothing.
    if permissions.get("actions") not in {"read", "write"}:
        raise ValueError(
            "Coverage-only adoption needs an explicit actions permission "
            "on the release checks caller"
        )
    required = {"actions": "write", "id-token": "write"}
    already_permitted = all(
        permissions.get(scope) == level for scope, level in required.items()
    )
    permissions.update(required)
    gate = release_quality(policy, directory) if channel_validation else quality(policy, directory)
    validate_local_calls(directory, gate, allowed=permissions)
    if already_permitted:
        return {name: source}
    output = io.StringIO()
    editor.dump(workflow, output)
    return {name: output.getvalue()}


def render_coverage(directory: Path) -> dict[str, str]:
    """Refresh coverage and its CI contracts without replacing the release engine."""
    policy = json.loads((directory / POLICY_FILE).read_text())
    validate_policy(directory, policy)
    if coverage_policy(policy) is None or policy.get("single_entry_ci") is not True:
        raise ValueError("Coverage-only adoption requires coverage and single_entry_ci")
    gate_names = [QUALITY_GATE_NAME]
    channel_validation = release_validation.channel_workflows(policy) is not None
    if channel_validation:
        gate_names.append(release_validation.WORKFLOW)
    for gate_name in gate_names:
        gate_source = (directory / WORKFLOWS / gate_name).read_text()
        if not gate_source.startswith(
            GENERATED_WORKFLOW_PREFIX + " edit .release-policy.json.\n"
        ):
            raise ValueError("Coverage-only adoption needs an existing generated " + gate_name)
        yaml.load(gate_source, Loader=WorkflowLoader)
    if policy.get("versioning") and not (directory / "scripts/version_plan.py").is_file():
        raise ValueError("Existing versioned CI requires scripts/version_plan.py")
    validate_workflow_adapters(directory, policy)
    files = {
        WORKFLOWS + "/quality-gate.yml": dump_gate(quality(policy, directory)),
        CHANGE_SCOPE_PATH: (ROOT / CHANGE_SCOPE_PATH).read_text(),
        ATTRIBUTION_PATH: (ROOT / ATTRIBUTION_PATH).read_text(),
        WORKFLOW_CONTRACTS_PATH: (ROOT / WORKFLOW_CONTRACTS_PATH).read_text(),
        CONTRACT_REQUIREMENTS: (ROOT / CONTRACT_REQUIREMENTS).read_text(),
    }
    if channel_validation:
        files[WORKFLOWS + "/" + release_validation.WORKFLOW] = dump_gate(
            release_quality(policy, directory))
        files[RELEASE_VALIDATION_PATH] = (ROOT / RELEASE_VALIDATION_PATH).read_text()
    files.update(coverage_adapters(directory, policy))
    files.update(coverage_release_caller(directory, policy))
    if is_consumer(directory, policy):
        files[CONSUMER_WORKFLOW_TEST_PATH] = (
            ROOT / WORKFLOW_TEST_PATH
        ).read_text().replace(
            TEST_RESOLVED_ROOT,
            CONSUMER_RESOLVED_ROOT,
        )
        files.update(merger_pairing_files(directory, policy))
        for name, source in files.items():
            if name.endswith(".py"):
                files[name] = consumer_python(source)
    return files


def refresh_fuzz_workflow(directory: Path, name: str, config: dict) -> str:
    """Preserve unrelated YAML while refreshing one adopted fuzz entrypoint."""
    path = WORKFLOWS + "/" + name
    source = (directory / path).read_text()
    if not source.startswith(GENERATED_WORKFLOW_PREFIX):
        raise ValueError("Fuzz-only refresh requires an existing generated " + name)
    # BaseLoader subclass: no object construction.
    yaml.load(source, Loader=WorkflowLoader)  # nosec B506
    editor, _ = coverage_yaml()
    workflow = editor.load(source)
    if name == RELEASE_PIPELINE_NAME:
        job = workflow["jobs"].get("fuzz")
        if not isinstance(job, dict):
            raise ValueError("Adopt fuzzing with the full installer before a fuzz-only refresh")
        job["uses"] = f"{TOOLKIT}/.github/workflows/fuzz.yml@{config['toolkit_ref']}"
        job["with"]["toolkit-ref"] = config["toolkit_ref"]
    else:
        job = workflow["jobs"]["workflow-contracts"]
        if "scope" not in job.get("needs", []):
            raise ValueError("Fuzz preflight requires the existing change-scope dependency")
        configure_python_preflight(job, directory)
    output = io.StringIO()
    editor.dump(workflow, output)
    return output.getvalue()


def render_fuzz(directory: Path) -> dict[str, str]:
    """Refresh only an already-adopted fuzz contract and its immutable pins."""
    policy = json.loads((directory / POLICY_FILE).read_text())
    config = release_fuzz.configuration(policy)
    if config is None:
        raise ValueError("Fuzz-only refresh requires an opted-in public consumer")
    data = release_fuzz.manifest(directory)
    if data["language"] == "python" and policy.get("single_entry_ci") is not True:
        raise ValueError("Automatic Python preflight requires an existing single-entry CI gate")
    files = {name: (ROOT / name).read_text() for name in (
        FUZZ_RUNNER_PATH, FUZZ_PREFLIGHT_PATH,
        WORKFLOW_CONTRACTS_PATH, CONTRACT_REQUIREMENTS, FUZZ_DOC_PATH)}
    if fuzz_contract_adopted(directory):
        files[FUZZ_CONTRACT_PATH] = fuzz_contract_source()
    names = [RELEASE_PIPELINE_NAME]
    if data["language"] == "python":
        names += [QUALITY_GATE_NAME]
        if (directory / WORKFLOWS / release_validation.WORKFLOW).exists():
            names += [release_validation.WORKFLOW]
    for name in names:
        files[WORKFLOWS + "/" + name] = refresh_fuzz_workflow(directory, name, config)
    if is_consumer(directory, policy):
        files[CONSUMER_WORKFLOW_TEST_PATH] = (
            ROOT / WORKFLOW_TEST_PATH).read_text().replace(
                TEST_RESOLVED_ROOT, CONSUMER_RESOLVED_ROOT)
    return prepare_consumer_files(directory, files)


def adapter_document(directory: Path, name: str, exclusive: bool, editor):
    """Load one build adapter and return its local workflow dependencies."""
    path = (release_attempt_migration.regular_workflow(directory, name)
            if exclusive else directory / name)
    source = path.read_text(encoding="utf-8")
    # Validate before round-trip editing, including duplicate mapping keys.
    yaml.load(source, Loader=WorkflowLoader)  # nosec B506
    workflow = editor.load(source)
    if exclusive:
        release_attempt_migration.workflow_supported(workflow)
    pending = []
    for job in workflow.get("jobs", {}).values():
        local = job.get("uses", "")
        if local.startswith(LOCAL_WORKFLOW_PREFIX):
            if not re.fullmatch(LOCAL_WORKFLOW_REFERENCE, local):
                raise ValueError("Invalid local release build workflow")
            # A bundle the toolkit rendered under an immutable revision is a
            # copy of an upstream workflow, not a consumer build adapter: its
            # artifact selectors belong to the toolkit and are already scoped.
            if not LOCAL_BUNDLE_PIN.fullmatch(local):
                pending.append(local[2:])
    return workflow, pending


def adapter_documents(directory: Path, exclusive: bool, editor) -> tuple[dict, set[str]]:
    """Load every reachable build adapter and collect its artifact producers."""
    pending = [RELEASE_BUILD_PATH]
    seen = set()
    workflows = {}
    producers: set[str] = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        workflow, local = adapter_document(directory, name, exclusive, editor)
        workflows[name] = workflow
        producers.update(release_attempt_workflow.producer_selectors(workflow))
        pending.extend(local)
    return workflows, producers


def attempt_scoped_build_adapters(directory: Path, policy: dict, *, exclusive=False) -> dict[str, str]:
    """Refresh local build artifact selectors together with their publisher."""
    editor, _ = coverage_yaml()
    workflows, producers = adapter_documents(directory, exclusive, editor)
    pattern = policy.get("artifact_pattern", DEFAULT_ARTIFACT_PATTERN)
    if exclusive:
        release_attempt_migration.exclusive_adapters(
            directory, workflows, WorkflowLoader, pattern)
    files = {}
    for name, workflow in workflows.items():
        if release_attempt_workflow.scope(workflow, pattern, producers):
            output = io.StringIO()
            editor.dump(workflow, output)
            files[name] = output.getvalue()
    return files


def render_release_attempts(directory: Path) -> dict[str, str]:
    """Migrate existing artifact edges without replacing pins or release tooling.

    Each collector keeps its exact attempt: the retained runtime may still flatten
    one attempt, while merging attempts needs the regenerated collector.
    """
    policy = json.loads((directory / POLICY_FILE).read_text(encoding="utf-8"))
    release_attempt_migration.policy_supported(policy)
    name = WORKFLOWS + "/" + RELEASE_PIPELINE_NAME
    path = release_attempt_migration.regular_workflow(directory, name)
    source = path.read_text(encoding="utf-8")
    if not source.startswith(GENERATED_WORKFLOW_PREFIX):
        raise ValueError("Release-attempt migration requires an existing generated release pipeline")
    yaml.load(source, Loader=WorkflowLoader)  # nosec B506 -- safe duplicate-key loader
    editor, _ = coverage_yaml()
    workflow = editor.load(source)
    release_attempt_migration.pipeline_supported(workflow, policy, ROOT, WorkflowLoader)
    files = attempt_scoped_build_adapters(directory, policy, exclusive=True)
    changed = release_attempt_workflow.scope(
        workflow, policy.get("artifact_pattern", DEFAULT_ARTIFACT_PATTERN))
    if changed:
        output = io.StringIO()
        editor.dump(workflow, output)
        files[name] = output.getvalue()
    return files


def render_release_receipts(directory: Path) -> dict[str, str]:
    """Apply only the reviewed package producer-identity runtime migration."""
    return release_receipt_migration.render(directory)


def render_release_inventory(directory: Path) -> dict[str, str]:
    """Apply the known inventory guard after an operator declares its required set."""
    return release_inventory_migration.render(directory)


def toolkit_revision() -> str | None:
    """Return the revision this toolkit tree is, or None when it states none.

    A released source archive is a supported shape - it is what a consumer
    unpacks - and it is not a checkout, so git cannot name it. The packager
    states the revision it built from inside the archive, and a render taken
    there records that; a tree that states nothing still cannot be recorded.
    """
    if not (ROOT / "source-files.json").is_file():
        return None
    return source_revision.current(ROOT)


def recorded_revision(directory: Path) -> str | None:
    """Return the toolkit revision the policy records for its vendored files."""
    path = directory / POLICY_FILE
    if not path.is_file():
        return None
    policy = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(policy, dict):
        raise ValueError("Vendored check requires a policy object")
    record = record_block(policy)
    if record is None:
        return None
    revision = record.get("toolkit_revision")
    if revision is None:
        return None
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError(
            f"{record_name(policy)}.toolkit_revision must be a full 40-character commit SHA"
        )
    return revision


def record_block(policy: dict) -> dict | None:
    """Return the policy object that holds the recorded revision.

    A repository with version files records under `versioning`. A repository that
    versions nothing has no `versioning` object to write into, so it records its
    provenance under `provenance` instead: the same derived value, the same
    comparison, no invented version file.
    """
    versioning = policy.get("versioning")
    if versioning is not None:
        if not isinstance(versioning, dict):
            raise ValueError("versioning must be an object")
        return versioning
    provenance = policy.get("provenance")
    if provenance is not None:
        if not isinstance(provenance, dict):
            raise ValueError("provenance must be an object")
        return provenance
    return None


def record_name(policy: dict) -> str:
    """Name the block the recorded revision lives in, for error messages."""
    return "versioning" if isinstance(policy.get("versioning"), dict) else "provenance"


def workflow_pins(directory: Path) -> set[str]:
    """Return every toolkit revision the consumer's own workflows execute.

    Renovate moves a `uses:` reference and the generated bundle name it points
    at, but it cannot re-render a vendored file. A revision recorded by hand
    therefore separates from what runs on the next dependency update, so the
    pins are read from the workflows instead of from the record.
    """
    revisions: set[str] = set()
    workflows = directory / WORKFLOWS
    if not workflows.is_dir():
        return revisions
    for path in sorted(workflows.glob("*.y*ml")):
        text = path.read_text(encoding="utf-8", errors="replace")
        revisions.update(TOOLKIT_PIN.findall(text))
        revisions.update(LOCAL_BUNDLE_PIN.findall(text))
        revisions.update(TOOLKIT_INPUT_PIN.findall(text))
    # A step that checks the toolkit out at a commit builds from that commit, so
    # it is one of the revisions this tree executes.
    revisions.update(checkout_pin_sites(directory))
    return revisions


def executed_revision(directory: Path) -> str | None:
    """Return the toolkit revision the consumer runs, or None when it is ambiguous.

    One revision is the normal case. A tree that still calls two revisions
    describes two renders, so no single record is true for it; the caller that
    wants to write a record refuses, and the read-only check keeps using the
    recorded revision.
    """
    revisions = workflow_pins(directory)
    if len(revisions) != 1:
        return None
    return revisions.pop()


def checkout_pin_sites(directory: Path) -> dict[str, list[str]]:
    """Return every toolkit revision a step checks out by `ref:`, with the files naming it.

    A consumer that builds a toolkit tool - the scorecard scanner, the ESP web
    installer, a qualification job - checks the toolkit out beside its own tree,
    and that revision decides which bytes are compiled. It is not a `uses:` ref
    and not a bundle name, so a scan that reads only those calls a tree with two
    revisions clean, and the drift gate then reports it as one revision while the
    job it runs is built from another.
    """
    sites: dict[str, list[str]] = {}
    workflows = directory / WORKFLOWS
    if not workflows.is_dir():
        return sites
    for path in sorted(workflows.glob("*.y*ml")):
        try:
            workflow = yaml.load(  # nosec B506 - only scalars, lists and dictionaries
                path.read_text(encoding="utf-8", errors="replace"), Loader=yaml.BaseLoader)
        except yaml.YAMLError:
            continue
        jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
        if not isinstance(jobs, dict):
            continue
        for job in jobs.values():
            steps = job.get("steps") if isinstance(job, dict) else None
            if not isinstance(steps, list):
                continue
            for step in steps:
                inputs = step.get("with") if isinstance(step, dict) else None
                if not isinstance(inputs, dict) or inputs.get("repository") != TOOLKIT:
                    continue
                revision = inputs.get("ref")
                if isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{40}", revision):
                    sites.setdefault(revision, []).append(path.name + " (checkout ref)")
    return sites


def workflow_pin_sites(directory: Path) -> dict[str, list[str]]:
    """Return every revision the consumer's workflows name, with the files naming it."""
    sites: dict[str, list[str]] = {}
    workflows = directory / WORKFLOWS
    if not workflows.is_dir():
        return sites
    for path in sorted(workflows.glob("*.y*ml")):
        text = path.read_text(encoding="utf-8", errors="replace")
        # One file may name a revision as a reusable call, as a bundle it runs,
        # and as the revision a delivery or fuzz job hands the toolkit.
        for revision in (set(TOOLKIT_PIN.findall(text)) | set(LOCAL_BUNDLE_PIN.findall(text))
                         | set(TOOLKIT_INPUT_PIN.findall(text))):
            sites.setdefault(revision, []).append(path.name)
    # A step that checks the toolkit out beside this tree is a pin too: it decides
    # which bytes the job builds from, and nothing else here would report it.
    for revision, names in checkout_pin_sites(directory).items():
        sites.setdefault(revision, []).extend(names)
    return sites


def publish_pin_notice(text: str) -> None:
    """Print a notice where the run's reader looks, and count it in the summary."""
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary:
        return
    try:
        with open(summary, "a", encoding="utf-8") as handle:  # noqa: PTH123 - the runner names it
            handle.write(
                "\n**Toolkit pin ambiguity**\n\n" +
                "\n".join("> " + line for line in text.splitlines()) + "\n"
            )
    except OSError:
        return


def ambiguous_pin_notice(directory: Path, verdict: str) -> str | None:
    """Describe a tree that names more than one toolkit revision, or say nothing.

    A tree with two revisions describes two renders, so no single record is true
    for it and there is nothing to compare. Saying nothing about that is how these
    trees passed for two days: the run reported success while the repository
    called two toolkit revisions, and the record it never checked was stale as
    well. The notice counts what the tree names and where, so the reader gets the
    revisions, the files and the numbers in one place.
    """
    sites = workflow_pin_sites(directory)
    if len(sites) < 2:
        return None
    files = [(revision, sorted(names)) for revision, names in sites.items()]
    files.sort(key=lambda row: (-len(row[1]), row[0]))
    lines = [
        "This tree names " + str(len(sites)) + " toolkit revisions across " +
        str(sum(len(names) for _, names in files)) + " workflow files, so it describes " +
        str(len(sites)) + " renders and no single record describes it:",
    ]
    for revision, names in files:
        lines.append("    " + revision + " -> " + ", ".join(names))
    lines.append("    " + verdict)
    recorded = recorded_revision(directory)
    if recorded is not None:
        lines.append("    the policy records " + recorded)
    lines.append(
        "ambiguous_pins=" + str(len(sites)) +
        " ambiguous_pin_files=" + str(sum(len(names) for _, names in files))
    )
    return "\n".join(lines)


def require_record_matches_workflows(directory: Path) -> None:
    """Refuse a record that no longer names the revision the workflows execute.

    A tree that names two revisions is refused rather than skipped: one revision
    per tree is what makes the record comparable at all, and a comparison that
    returns early on an input it cannot read is an absent comparison wearing a
    green badge.
    """
    recorded = recorded_revision(directory)
    executed = executed_revision(directory)
    ambiguous = ambiguous_pin_notice(
        directory,
        "one revision for the whole tree is what makes this comparison possible: "
        "align the call sites with a render, then record the revision they name",
    )
    if ambiguous is not None:
        publish_pin_notice(ambiguous)
        raise ValueError(ambiguous)
    if recorded is None or executed is None or recorded == executed:
        return
    raise ValueError(
        "The workflows call toolkit revision " + executed +
        ", but the policy records " + recorded +
        "; re-record it with --record-revision"
    )


CALLER_LANES = ("auto-approve.yml", "auto-merge.yml")
PRIVATE_GATE = re.compile(r"^github\.event\.repository\.private\s*&&")
PRIVATE_LABEL = "private-runner-not-configured"
REPOSITORY_PRIVATE = "github.event.repository.private"


def _caller_workflows(directory: Path):
    """Every bot caller this tree carries, loaded as the workflow GitHub reads."""
    for name in CALLER_LANES:
        path = directory / WORKFLOWS / name
        if not path.is_file():
            continue
        workflow = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(workflow, dict):
            continue
        yield name, workflow


def _trigger_names(workflow: dict) -> set[str]:
    """The events a workflow declares, whichever way YAML spelled `on:`."""
    triggers = workflow.get("on", workflow.get(True))
    if isinstance(triggers, str):
        return {triggers}
    if isinstance(triggers, list):
        return {str(name) for name in triggers}
    if isinstance(triggers, dict):
        return {str(name) for name in triggers}
    return set()


def caller_lane_problems(directory: Path, visibility: str) -> list[str]:
    """Every bot lane this tree carries that cannot start in this repository.

    A caller copied out of a private tree keeps two private assumptions, and
    neither of them is a red check. Its job `if:` requires
    `github.event.repository.private`, so in a public repository the job is
    skipped on every event; and its `runner-labels` input ends on
    `private-runner-not-configured`, a label no runner carries, whatever the
    repository is. Either one leaves the lane absent rather than failed, and a
    rollup has nothing to show for an absent lane: `4alvit/claude-harness`,
    `4alvit/house-fiber-atlas`, `ha-homelab/scripts` and `ha-homelab/automations`
    were rendered this way on the day they became public and ran no approval or
    merge for a week while every surface read normal.

    The profile is read from the policy, which the estate's writer reconciles
    with the repository's own visibility, so a lane that contradicts it is a
    fact this render can refuse rather than a defect someone has to notice.
    """
    problems = []
    for name, workflow in _caller_workflows(directory):
        for job_name, job in (workflow.get("jobs") or {}).items():
            if isinstance(job, dict):
                problems.extend(_lane_problems(name, job_name, job, visibility))
    return problems


def _lane_problems(name: str, job_name: str, job: dict, visibility: str) -> list[str]:
    """The two private assumptions one caller job can carry into a public tree."""
    if visibility != "public":
        return []
    found = []
    gate = job.get("if")
    if isinstance(gate, str) and PRIVATE_GATE.match(gate.strip()):
        found.append(name + ":" + job_name + " requires " + REPOSITORY_PRIVATE +
                     ", so a public repository skips it on every event it declares")
    labels = (job.get("with") or {}).get("runner-labels")
    if (isinstance(labels, str) and PRIVATE_LABEL in labels
            and REPOSITORY_PRIVATE not in labels):
        found.append(name + ":" + job_name + " resolves runner-labels to '" + PRIVATE_LABEL +
                     "' in a public repository, a label no runner carries")
    return found


def require_callers_can_start(directory: Path, policy: dict) -> None:
    """Refuse a tree whose bot lanes are rendered for another visibility."""
    problems = caller_lane_problems(directory, policy.get("visibility", "public"))
    if not problems:
        return
    raise ValueError(
        "Bot lane cannot start in a " + policy.get("visibility", "public") +
        " repository: " + "; ".join(problems) +
        ". Render the caller for this repository's visibility, or correct "
        + POLICY_FILE + " if this repository's visibility changed"
    )


def pull_request_target_callers(directory: Path) -> list[str]:
    """The caller files this tree starts on an event a public repository must allow.

    `pull_request_target` is the one trigger GitHub refuses in a public
    repository before the workflow is even loaded (since 2026-12-02), so the
    files that name it are the ones an Actions event policy has to cover. The
    list is read from the tree so a caller added later is covered the moment it
    declares the event.
    """
    return sorted(name for name, workflow in _caller_workflows(directory)
                  if "pull_request_target" in _trigger_names(workflow))


def caller_lane_notes(directory: Path, policy: dict) -> list[str]:
    """Name the lanes whose start depends on a setting outside this tree.

    Since 2026-12-02 GitHub blocks `pull_request_target` in public repositories
    unless an Actions event policy allows it, and a blocked run is a
    `startup_failure` with no jobs and no log - the one shape no check in the
    tree can report on, because the workflow never loads. Nothing in a
    repository's own files can prove the policy exists, so this render says the
    assumption out loud instead of leaving it to someone noticing the absence of
    a check.
    """
    if policy.get("visibility", "public") != "public":
        return []
    notes = []
    for name, workflow in _caller_workflows(directory):
        if "pull_request_target" not in _trigger_names(workflow):
            continue
        notes.append(
            name + " triggers pull_request_target in a public repository: it starts only "
            "where an Actions event policy allows that event (GitHub blocks it by default "
            "since 2026-12-02, and a blocked run has no job to report on)"
        )
    return notes


def _git(directory: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    """Run one git query in the consumer checkout without touching the network."""
    return subprocess.run(  # noqa: S603 - the arguments are literals, never shell text
        ["git", "-C", str(directory), *arguments],
        capture_output=True, text=True, check=False,
    )


class UnprovenRevision(ValueError):
    """A revision this checkout cannot place on the default branch, either way.

    `git merge-base --is-ancestor` exits 0 for "it is an ancestor" and 1 for "the
    history does not contain it", but a checkout that was fetched at a depth has no
    history to walk: it answers 1 for a commit whose parents were never fetched, and
    128 for an object it does not hold at all. Reporting either as "not an ancestor"
    states a fact about the clone's depth as a fact about the branch, and on
    2026-12-18 that refused 76 trees whose pin is a direct ancestor of main. So the
    answer git could not give is asked again on complete history, then of GitHub's
    compare API, which has no depth - and nothing either of them proves is this:
    unknown, never "no".
    """


# The exit status of `--is-ancestor` is the answer, not a yes/no: 1 is "I walked
# the history and it is not there", and anything else non-zero is "I could not
# answer" (128 when the object is not in this repository at all).
NOT_AN_ANCESTOR = 1
# 3 is this mode's third answer, and a caller that reads only "failed" is the defect
# it exists for: the revision was neither proven on the default branch nor proven
# absent from it.
UNPROVEN_EXIT = 3
ANSWER_TIMEOUT = 300
GITHUB_API = "https://api.github.com"


def is_shallow(directory: Path) -> bool:
    """Whether this checkout was fetched at a depth, so its history is truncated."""
    probe = _git(directory, "rev-parse", "--is-shallow-repository")
    return probe.returncode == 0 and probe.stdout.strip() == "true"


def ancestry_answer(directory: Path, revision: str, ref: str) -> bool | None:
    """Whether `ref` contains `revision`: True, False, or None when git cannot say."""
    completed = _git(directory, "merge-base", "--is-ancestor", revision, ref)
    if completed.returncode == 0:
        return True
    if completed.returncode == NOT_AN_ANCESTOR:
        return False
    return None


def complete_history(directory: Path) -> bool:
    """Ask the checkout's own remote for the history it is missing, and say whether it came.

    Deepening is how an answer git could not give becomes answerable: a shallow
    clone has no parents to walk, so `--unshallow` is the repair that makes the
    question about the branch rather than about the fetch. A public repository
    needs no credential to be read, and a checkout that refuses to deepen reports
    the question as unknown rather than answering it.
    """
    if not is_shallow(directory):
        return True
    try:
        completed = subprocess.run(  # noqa: S603 - the arguments are literals, never shell text
            ["git", "-C", str(directory), "fetch", "--quiet", "--no-tags",
             "--unshallow", "origin"],
            capture_output=True, text=True, check=False, timeout=ANSWER_TIMEOUT,
            # A credential prompt has no answer in a wave, and waiting for one is
            # the refusal this repair exists to avoid: fail in seconds and be unknown.
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0 and not is_shallow(directory)


def origin_repository(directory: Path) -> str:
    """The `owner/name` this checkout's origin names, for a question git cannot answer."""
    url = _git(directory, "remote", "get-url", "origin").stdout.strip()
    match = re.search(r"github\.com[:/]+([^/]+)/([^/]+?)(?:\.git)?/?$", url)
    return match.group(1) + "/" + match.group(2) if match else ""


def compare_on_default(directory: Path, revision: str, head: str) -> bool | None:
    """Ask GitHub whether the branch at `head` contains `revision`, when git cannot walk.

    The compare API answers from the object store on the other side, so it has no
    depth: `ahead` and `identical` mean the branch contains the revision, `behind`
    and `diverged` mean it does not. Anything else - no network, no repository, an
    unexpected status - is unknown, and unknown is never read as "no".
    """
    repository = origin_repository(directory) or TOOLKIT_REPOSITORY
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    request = urllib.request.Request(
        GITHUB_API + "/repos/" + repository + "/compare/" +
        urllib.parse.quote(revision + "..." + head, safe=""),
        headers={"Accept": "application/vnd.github+json"},
    )
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with open_url(request, timeout=ANSWER_TIMEOUT) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError):
        return None
    status = payload.get("status") if isinstance(payload, dict) else None
    if status in ("ahead", "identical"):
        return True
    if status in ("behind", "diverged"):
        return False
    return None


def default_branch_revision(directory: Path) -> tuple[str, str]:
    """Return the remote-tracking ref of the default branch and the commit it names."""
    for candidate in (
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
        "refs/remotes/origin/master",
        "refs/heads/main",
        "refs/heads/master",
    ):
        target = candidate
        if candidate.endswith("refs/remotes/origin/HEAD"):
            symbolic = _git(directory, "symbolic-ref", "--quiet", candidate)
            if symbolic.returncode != 0 or not symbolic.stdout.strip():
                continue
            target = symbolic.stdout.strip()
        resolved = _git(directory, "rev-parse", "--verify", "--quiet", target + "^{commit}")
        if resolved.returncode == 0 and resolved.stdout.strip():
            return target, resolved.stdout.strip()
    return "", ""


def require_revision_on_default(revision: str, directory: Path) -> None:
    """Refuse a revision the default branch does not contain.

    A pin to a commit that only exists on a branch dies at workflow validation
    once the branch is squash-merged: the object is gone, so every rendered
    `uses:` ref points at nothing and the run fails before a job starts.

    Three answers, because two is what stopped the whole estate: an ancestor
    passes, a revision the branch provably lacks is refused in those words, and a
    checkout that cannot see - a shallow clone with no history to walk - is
    unknown, which proves nothing and says exactly that.
    """
    if _git(directory, "rev-parse", "--is-inside-work-tree").returncode != 0:
        raise ValueError(
            "Refusing to record " + revision + ": this tree is not a git checkout, "
            "so the revision cannot be proven to be on the default branch"
        )
    ref, head = default_branch_revision(directory)
    if not ref:
        raise ValueError(
            "Refusing to record " + revision + ": no default branch ref (origin/HEAD, "
            "origin/main or origin/master) is available in this checkout"
        )
    truncated = is_shallow(directory)
    if _git(directory, "cat-file", "-e", revision + "^{commit}").returncode != 0:
        if truncated:
            truncated = not complete_history(directory)
        if _git(directory, "cat-file", "-e", revision + "^{commit}").returncode != 0:
            if truncated:
                raise UnprovenRevision(
                    "The recorded revision " + revision + " is not in this checkout, and "
                    "this checkout's history is shallow, so the commit cannot be placed "
                    "on " + ref + " (" + head + "); that is unknown, not a refusal: "
                    "record it again from a full checkout"
                )
            raise ValueError(
                "The recorded revision " + revision + " does not exist in this checkout, "
                "and " + ref + " is " + head + "; this commit is not on main; record the "
                "merge commit after it lands"
            )
    answer = ancestry_answer(directory, revision, ref)
    if answer is not True and (answer is None or truncated):
        # A truncated history answers "no" for every commit it cannot walk to, so
        # neither its "no" nor its silence is an answer about the branch. Complete
        # the history and ask again; when that is refused, the answer a history that
        # stops early gave is discarded rather than reported.
        if complete_history(directory):
            answer = ancestry_answer(directory, revision, ref)
        else:
            answer = None
        if answer is None:
            answer = compare_on_default(directory, revision, head)
    if answer is True:
        return
    if answer is False:
        raise ValueError(
            "The recorded revision " + revision + " is not an ancestor of " + ref +
            " (" + head + "); this commit is not on main; record the merge commit "
            "after it lands"
        )
    raise UnprovenRevision(
        "The recorded revision " + revision + " is neither proven on nor proven absent "
        "from " + ref + " (" + head + "): this checkout cannot answer whether it is an "
        "ancestor - its history is shallow and could not be completed, and GitHub's "
        "compare API did not answer - so this is unknown rather than a refusal; record "
        "it again from a full checkout"
    )


def revision_owner(directory: Path) -> Path:
    """Return the checkout that owns the revision a policy records.

    A consumer records a revision of the toolkit, so the history that can prove
    the pin is the toolkit tree the renderer runs from. Asking the consumer's own
    repository instead answers no for every pin that has ever worked: it holds no
    other repository's commits, so `--record-revision` refused in exactly the
    repositories the drift check names it in. The toolkit's own policy names its
    own commits and is proved in its own checkout.
    """
    return ROOT if is_consumer(directory) else directory


def record_revision(directory: Path) -> dict[str, str]:
    """Write the policy's recorded revision from the workflows that run it.

    The value is derived, never typed: a literal drifts from the `uses:` refs
    as soon as a dependency update moves them. Only this one field is rewritten
    so the consumer's own policy layout stays untouched.
    """
    revisions = workflow_pins(directory)
    if not revisions:
        raise ValueError("No toolkit workflow call is declared; there is no revision to record")
    if len(revisions) > 1:
        raise ValueError(
            "The workflows call more than one toolkit revision (" +
            ", ".join(sorted(revisions)) +
            "); pin them to one revision before recording it"
        )
    revision = revisions.pop()
    require_revision_on_default(revision, revision_owner(directory))
    path = directory / POLICY_FILE
    text = path.read_text(encoding="utf-8")
    policy = json.loads(text)
    block = record_block(policy)
    name = record_name(policy)
    if block is None:
        # A repository that versions nothing has no block to write into: the
        # render adds `provenance` and derives the revision into it.
        block = {}
    if block.get("toolkit_revision") is None:
        # No field yet: add the block, or the one field inside the block that exists.
        text = add_record_field(text, name, revision)
    else:
        field = re.compile(r'("toolkit_revision"\s*:\s*")[0-9a-f]{40}(")')
        anchor = text.find('"%s"' % name)
        match = field.search(text, anchor) if anchor >= 0 else None
        if match is None:
            raise ValueError(f"{name}.toolkit_revision is missing from the policy")
        text = text[:match.start()] + match.group(1) + revision + match.group(2) + text[match.end():]
    # The legacy top-level `toolkit_revision` is the same value in an older place.
    # It is kept identical here while it is deprecated, so the two can never
    # disagree; a repository that never records again keeps a value that was true
    # when it was written.
    text = sync_legacy_record(text, revision)
    updated = json.loads(text)
    if record_block(updated).get("toolkit_revision") != revision:
        raise ValueError("Refusing to write an ambiguous toolkit revision record")
    return {POLICY_FILE: text}


def add_record_field(text: str, name: str, revision: str) -> str:
    """Insert the recorded revision into a policy that does not carry one yet."""
    opening = text.find("{")
    if opening < 0:
        raise ValueError("Policy file is not a JSON object")
    indent = "  "
    following = re.search(r"\n([ \t]+)\"", text[opening:])
    if following:
        indent = following.group(1)
    entry = (
        f'{indent}"{name}": {{\n'
        f'{indent}{indent}"toolkit_revision": "{revision}"\n'
        f"{indent}}},"
    )
    rest = text[opening + 1:]
    if rest.lstrip().startswith("}"):
        return text[:opening + 1] + "\n" + entry + "\n" + text[opening + 1:]
    return text[:opening + 1] + "\n" + entry + rest


def sync_legacy_record(text: str, revision: str) -> str:
    """Keep a policy's legacy top-level revision equal to the derived one."""
    opening = text.find("{")
    indent_match = re.search(r"\n([ \t]+)\"", text[opening:])
    indent = indent_match.group(1) if indent_match else "  "
    legacy = re.compile(
        r'^(%s"toolkit_revision"\s*:\s*")[0-9a-f]{40}(")' % re.escape(indent), re.MULTILINE
    )
    if not legacy.search(text):
        return text
    return legacy.sub(lambda m: m.group(1) + revision + m.group(2), text, count=1)


def calls_workflow_contracts(directory: Path) -> bool:
    """Report whether a repository workflow runs the vendored contracts script.

    A single-entry consumer gets the script from the render. A repository with
    its own CI graph calls the same vendored script from a workflow instead, so
    the render must keep that copy current; otherwise the repository keeps
    checking the rules it was rendered with and never learns about new ones.
    """
    name = WORKFLOW_CONTRACTS_PATH.rsplit("/", 1)[-1]
    workflows = directory / WORKFLOWS
    if not workflows.is_dir():
        return False
    return any(
        name in path.read_text(encoding="utf-8", errors="replace")
        for path in workflows.glob("*.y*ml")
    )


def require_recorded_revision(directory: Path) -> None:
    """Refuse to compare vendored files with an unrelated toolkit revision.

    A consumer records the revision that rendered its files. Comparing it with
    another checkout would report drift that the consumer never had, and a pin
    older than the recorded one would show unrelated sources. Only a consumer
    that records no revision keeps the previous comparison.
    """
    recorded = recorded_revision(directory)
    if recorded is None:
        return
    running = toolkit_revision()
    if running is None:
        raise ValueError(
            "The vendored check cannot prove this toolkit revision; run it from a "
            "git checkout of the recorded revision " + recorded
        )
    if running != recorded:
        raise ValueError(
            "Vendored files are recorded at toolkit revision " + recorded +
            ", but this checkout is " + running + "; run the check from the "
            "recorded revision, or update the pin after a release that includes it"
        )


def check_vendored(directory: Path, channel: str | None = None) -> dict[str, str]:
    """Render the files this consumer declares, for a read-only drift check.

    Every consumer is compared with its own full render, so the check does not
    need a per-repository allow list. The mode only reads: drift is reported and
    nothing is written. A consumer that records a toolkit revision is compared
    only from that revision; the toolkit's own checkout is the source that
    revision names, so it is compared with its own renderer instead.

    A repository that vendors the toolkit's workflows without a release policy has no
    gate to render and no record to compare, but it is still a tree an agent commits
    to: the guard is compared there, and nothing else is. That is a stated outcome, not
    a pass by omission - the verdict names which part of the tree was judged - and the
    gate's bundle comparison runs either way.
    """
    if not (directory / POLICY_FILE).is_file():
        print(
            "No .release-policy.json: this repository is outside the release standard, so "
            "this renderer judges the agent guard alone - the commit hooks it delivers, the "
            "checker, the name list and the `.gitignore` block. The vendored bundles are "
            "still verified against the revision they record."
        )
        return render_agent_guard(directory)
    require_record_matches_workflows(directory)
    if is_consumer(directory):
        require_recorded_revision(directory)
    return render(directory, channel=channel)


def migrate_push_runtime(source):
    """Replace two known functions only; reject unreviewed consumer runtime drift."""
    canonical = (ROOT / RELEASE_VERSIONED_PATH).read_text()
    # Each accepted digest is one reviewed pre-admission shape: the historical
    # runtime, and the same runtime with the state-aware base check.
    names = {"prepare": {
        "b42d3c1d833912fb01d1d9ec1f40a66a64df6559cf22ce069c5e5ed94bdc7404",
        "ca58395291a8698a32297f88cc0a12b2877250bee256a03cc986a794527b8e8a",
        "cdbdb31d30e0d34b3685d2ef5f08974f1051a2eed0fa7fdbdf32e8936a83bdc8",
    }, "scheduled_reuse": {
        "c66212797408e7878d4e228e3cce8e75e9038dbe17e006f555a4404383e0c885",
    }}
    original = {node.name: node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)}
    desired = {node.name: node for node in ast.parse(canonical).body if isinstance(node, ast.FunctionDef)}
    if "automatic_test_push" in original:
        for name in (*names, "automatic_test_push"):
            if ast.dump(original[name], include_attributes=False) != ast.dump(desired[name], include_attributes=False):
                raise ValueError("Push admission runtime differs from canonical functions")
        return source
    lines = source.splitlines(keepends=True)
    for name in sorted(names, key=lambda name: original[name].lineno, reverse=True):
        node = original[name]
        if node.decorator_list:
            raise ValueError("Push admission rejects decorated runtime functions")
        digest = hashlib.sha256(ast.get_source_segment(source, node).encode()).hexdigest()
        if digest not in names[name]:
            raise ValueError("Push admission requires reviewed prepare/reuse runtime")
        replacement = ast.get_source_segment(canonical, desired[name]) + "\n"
        if name == "prepare":
            replacement = ast.get_source_segment(canonical, desired["automatic_test_push"]) + "\n\n\n" + replacement
        lines[node.lineno - 1:node.end_lineno] = [replacement]
    return "".join(lines)


def render_release_push_admission(directory: Path) -> dict[str, str]:
    """Adopt one prepare proof and receipt without refreshing publisher behavior."""
    from release_receipt_migration import read_local  # pylint: disable=import-outside-toplevel
    policy = json.loads(read_local(directory, POLICY_FILE))
    if not scope_policy(policy)["automatic_release_test_paths"]:
        raise ValueError("Declare automatic_release_test_paths before admission adoption")
    if policy.get("ci_execution", "github") != "github" or policy.get("single_entry_ci") is not True:
        raise ValueError("Admission adoption requires existing hosted single-entry CI")
    name = WORKFLOWS + "/" + RELEASE_PIPELINE_NAME
    source = read_local(directory, name)
    if not source.startswith(GENERATED_WORKFLOW_PREFIX):
        raise ValueError("Admission adoption requires the generated release marker")
    original = yaml.load(source, Loader=WorkflowLoader)  # nosec B506 -- safe duplicate-key loader
    if original.get("defaults") or any(job.get("defaults") for job in original.get("jobs", {}).values()):
        raise ValueError("Admission adoption rejects execution overrides")
    from change_scope_migration import ScalarEditor, normalized  # pylint: disable=import-outside-toplevel
    editor = ScalarEditor(source, WorkflowLoader)
    prepare = editor.data.get("jobs", {}).get("prepare", {})
    if not any(step.get("name") == "Retain test-only push admission" for step in prepare.get("steps", [])):
        node = editor.node(("jobs", "prepare", "steps"))
        if not isinstance(node, yaml.SequenceNode) or node.flow_style or not node.value:
            raise ValueError("Admission requires nonempty block preparation steps")
        receipt = release_push_scope.receipt_step(UPLOAD)
        start = source.rfind("\n", 0, node.end_mark.index) + 1
        fragment = yaml.safe_dump([receipt], sort_keys=False, width=100)
        replacement = "".join(" " * node.start_mark.column + line + "\n" for line in fragment.splitlines())
        editor.edits.append((start, start, replacement))
        editor.expected["jobs"]["prepare"]["steps"].append(normalized(receipt))
        source = editor.finish(WorkflowLoader)
    release_push_scope.validate_workflow(policy, yaml.load(source, Loader=yaml.BaseLoader))
    changed = yaml.load(source, Loader=WorkflowLoader)  # nosec B506
    for value in (original, changed):
        steps = value["jobs"]["prepare"]["steps"]
        steps[:] = [step for step in steps if step.get("name") != "Retain test-only push admission"]
    if original != changed:
        raise ValueError("Admission adoption changed unrelated release nodes")
    files = {name: source, RELEASE_VERSIONED_PATH: migrate_push_runtime(read_local(directory, RELEASE_VERSIONED_PATH))}
    for path in (RELEASE_PUSH_SCOPE_PATH, WORKFLOW_CONTRACTS_PATH, AUTOMATIC_RELEASE_TEST_PATHS_DOC_PATH):
        files[path] = (ROOT / path).read_text()
    for name in ("scope", "prepare"):
        files[f".github/release-tests/test_release_push_{name}.py"] = (
            (ROOT / f"tests/test_release_push_{name}.py").read_text().replace(
                RESOLVED_ROOT_EXPRESSION, VENDORED_RESOLVED_ROOT_EXPRESSION
            )
        )
    runtime = files.pop(RELEASE_VERSIONED_PATH)
    prepared = prepare_consumer_files(directory, files)
    prepared[RELEASE_VERSIONED_PATH] = runtime
    return prepared


CONTRACT_MODULES = ("release_proven_head", "async_process")


def deliver_contract_modules(files: dict[str, str]) -> None:
    """Ship the modules the contracts script imports on its main path.

    `validate_published_scripts` compares a generated job's `scripts/<name>.py`
    with what the render writes, but nothing compared a *script's* own imports
    with it: `workflow_contracts.validate()` imports the proof validator, and the
    render delivered `workflow_contracts.py` to a validation-only tree without
    `release_proven_head.py`, so four repositories could not take the revision
    that added the import. What the contracts import is delivery, not policy, so
    it travels wherever the contracts do.
    """
    if WORKFLOW_CONTRACTS_PATH not in files:
        return
    for name in CONTRACT_MODULES:
        relative = f"scripts/{name}.py"
        files.setdefault(relative, (ROOT / relative).read_text())


def validate_published_scripts(directory: Path, files: dict[str, str]) -> None:
    """Refuse a rendered workflow that runs a script the render does not deliver.

    A generated job names its module with a literal `scripts/<name>.py`, and nothing
    compared those names with what the render writes. #776 shipped a `proven` job
    calling `release_proven_head.py` into every versioned policy while no published
    list carried that module, so 27 repositories could not take the revision that
    added it: the artifact was right and its delivery was not. A consumer-owned
    script is neither the render's to publish nor this check's to demand, so a name
    that already sits in the checkout is accepted.
    """
    delivered = {
        name for name in files if name.startswith("scripts/") and name.endswith(".py")
    }
    referenced = {}
    for name, text in sorted(files.items()):
        if not name.endswith((".yml", ".yaml", ".sh")):
            continue
        for script in SCRIPT_CALL.findall(text):
            if f"scripts/{script}.py" in delivered:
                continue
            if (directory / "scripts" / f"{script}.py").is_file():
                continue
            referenced.setdefault(f"scripts/{script}.py", set()).add(name)
    if referenced:
        raise ValueError(
            "Generated workflow calls an unpublished script: "
            + ", ".join(
                f"{script} (named by {', '.join(sorted(where))})"
                for script, where in sorted(referenced.items())
            )
        )


def render_record(files: dict[str, str], revision: str | None = None,
                  channel: str | None = None) -> str:
    """Account for every file this render delivered, in the render's own terms.

    A consumer cannot tell render output from a copy somebody carried in unless
    the producer says which files it wrote and which bytes it wrote for them:
    that is this record. `revision` defaults to the toolkit tree the render runs
    from - a checkout's own commit, or the revision a released archive states it
    was built from - so the same call that writes the files writes their
    provenance.

    `channel` is the promotion that revision was released on, and it is recorded
    only when the caller names one: the pass that decided to hold the estate to
    `channel/stable` is the only thing that knows it, and a render that was told
    no channel writes none rather than guessing one from a tree that cannot say.
    `revision` stays a full commit SHA, because a consumer's `uses:` reference
    cannot follow a moving ref.
    """
    revision = revision or toolkit_revision()
    if revision is None:
        raise ValueError(
            "Cannot record a render without the revision it came from: run the "
            "renderer from the toolkit checkout or an unpacked source archive, "
            "or name the revision"
        )
    if channel is not None and not CHANNEL_NAME.match(channel):
        raise ValueError(
            "A render records a channel name such as `stable`, not " + repr(channel)
        )
    record = {
        "schema": 1,
        "source": "venus-os-ci-toolkit/scripts/install_release.py",
        "revision": revision,
    }
    if channel is not None:
        record["channel"] = channel
    record["files"] = {
        name: hashlib.sha256(text.encode("utf-8")).hexdigest()
        for name, text in sorted(files.items())
    }
    return json.dumps(record, indent=2) + "\n"


def merged_source_inventory(directory: Path, files: dict[str, str]) -> str | None:
    """Declare every maintained rendered path in the tree's source inventory.

    The inventory is the consumer's own list, so a render merges into it rather
    than replacing it: a tree that declares its tests and fixtures keeps them, and
    the paths this render writes under the maintained trees are added. A tree
    without an inventory has no archive contract to keep and is left untouched.
    """
    path = directory / SOURCE_INVENTORY_PATH
    if not path.is_file():
        return None
    declared = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(declared, list) or any(not isinstance(name, str) for name in declared):
        raise ValueError("Source inventory must be a path array")
    rendered = {
        name for name in files
        if name in SOURCE_INVENTORY_FILES or name.startswith(SOURCE_INVENTORY_TREES)
    }
    return json.dumps(sorted(set(declared) | rendered), indent=2) + "\n"


def render(directory: Path, channel: str | None = None) -> dict[str, str]:
    """Validate adapters and assemble generated workflows, clients and operator docs."""
    policy = json.loads((directory / POLICY_FILE).read_text())
    validate_policy(directory, policy)
    for note in caller_lane_notes(directory, policy):
        print("Lane: " + note)
    # Both modes keep the merge gate on the maintainer checkout: `self-hosted`
    # only adds dependency validation on the private pool, so no hosted quality
    # gate, change-scope router or release engine is rendered for it either.
    local = policy.get("ci_execution") in {"local", "self-hosted"}
    files = (
        {}
        if local
        else {".github/workflows/quality-gate.yml": dump_gate(quality(policy, directory))}
    )
    if not local:
        files[CHANGE_SCOPE_PATH] = (
            ROOT / CHANGE_SCOPE_PATH
        ).read_text()
        files[ATTRIBUTION_PATH] = (ROOT / ATTRIBUTION_PATH).read_text()
        # actionlint rejects the reviewed concurrency queue before any other
        # check. Ship the wrapper that validates and blanks only that field so
        # a consumer linter stays on the pinned version without ignoring more.
        files["scripts/actionlint_compat.py"] = (
            ROOT / "scripts/actionlint_compat.py"
        ).read_text()
    # The agent-configuration guard travels in every mode, because a hook cannot
    # reach a contributor who never installed one and an API commit skips it: the
    # gate calls the checker where a gate exists, and a mode that renders none gets
    # the same check with its own triggers instead of being left without it. It is
    # assembled in one function, which is also the whole of what a tree outside the
    # release standard receives - one assembly, so the two paths cannot disagree.
    files.update(agent_guard_files(directory))
    # A consumer declares the check and the render writes it, in every mode: the
    # hosted gate calls it, while `self-hosted` renders no gate to call anything
    # and gets the same job with its own triggers instead. `local` mode lets a
    # policy declare no validator at all, so it never reaches here.
    if TOOLKIT_DRIFT_NAME in (policy.get("validation_workflows") or []):
        files[TOOLKIT_DRIFT_PATH] = drift_workflow(
            policy, standalone=policy.get("ci_execution") == "self-hosted"
        )
    if not local and (
        policy.get("single_entry_ci") or policy.get("mode", "release") == "release"
    ):
        files[CONTRACT_REQUIREMENTS] = (ROOT / CONTRACT_REQUIREMENTS).read_text()
    if not local and (
        policy.get("single_entry_ci") or calls_workflow_contracts(directory)
    ):
        files[WORKFLOW_CONTRACTS_PATH] = (
            ROOT / WORKFLOW_CONTRACTS_PATH
        ).read_text()
    if policy.get("single_entry_ci") and not local:
        if release_validation.channel_workflows(policy) is not None:
            files[RELEASE_VALIDATION_PATH] = (ROOT / RELEASE_VALIDATION_PATH).read_text()
        if is_consumer(directory, policy):
            files[CONSUMER_WORKFLOW_TEST_PATH] = (
                ROOT / WORKFLOW_TEST_PATH
            ).read_text().replace(
                TEST_RESOLVED_ROOT,
                CONSUMER_RESOLVED_ROOT,
            )
            files.update(merger_pairing_files(directory, policy))
    files["docs/release-workflow.md"] = operator_guide(policy)
    if not local:
        validate_workflow_adapters(directory, policy)
    client = "scripts/local_ci.py" if local else "scripts/release.py"
    files["scripts/release.py"] = (ROOT / client).read_text()
    if policy.get("mode", "release") == "release":
        files.update(release_files(directory, policy))
    files.update(coverage_adapters(directory, policy))
    # A commit hook is delivered in every mode: it is the cheapest place to catch
    # what the push would reject, and a `local` tree has no gate behind it.
    if is_consumer(directory, policy):
        files.update(sonar_configuration(directory, files))
    # A toolkit render writes into the toolkit's own checkout, where every module
    # its own workflows name is its own code; only a consumer depends on delivery.
    if is_consumer(directory):
        deliver_contract_modules(files)
        validate_published_scripts(directory, files)
    # Consumers use different format/type policies. These copies are verified by
    # the toolkit's tests and the mandatory Release tooling contracts job.
    files = prepare_consumer_files(directory, files)
    # The record is written last, over the bytes finally delivered, and only for a
    # consumer: a toolkit render writes into its own checkout, where the source
    # manifest already accounts for every file.
    if is_consumer(directory):
        files[RENDER_RECORD_PATH] = render_record(files, channel=channel)
    return files


def source_drift_workflow(source: str) -> str:
    """Return the toolkit's own drift check, which renders the checkout it runs in.

    The toolkit repository is the source the recorded revision names, not a
    consumer of it. Comparing its tree with a checkout of the record made every
    change to a rendered file red on its own pull request, so the source variant
    runs this checkout's renderer and drops the record's checkout. The bundle
    comparison goes with it: this repository is the upstream source of every
    bundle a consumer vendors, so its own callers are not one distribution to
    verify and its workflows do not all render through this generator.
    """
    header = (
        "# Canonical consumer vendor drift check.\n"
        "#\n"
        "# It reads the toolkit revision this repository records - `versioning` or\n"
        "# `provenance` in `.release-policy.json`, else the vendored lock's own\n"
        "# `source_sha` when the repository vendors the toolkit without a policy - checks\n"
        "# out exactly that commit and runs the pinned renderer's `--vendored-check\n"
        "# --check`; a repository that vendors the toolkit's workflows then runs their own\n"
        "# renderer's `--check` too, which is what catches a pinned-source digest table the\n"
        "# pin left behind. A hosted consumer declares it in `validation_workflows` and the\n"
        "# render writes it as `workflow_call` only, called by the same render's quality\n"
        "# gate. A `self-hosted` consumer gets the same job with its own triggers, because\n"
        "# that mode renders no gate to call it. Its runner is the fleet's control lane\n"
        "# with hosted compute as the default, in both variants: a check that mostly waits\n"
        "# must start on a lane that serves no work job, and a bare hosted label leaves it\n"
        "# unrunnable the moment the account's hosted allowance is spent. Adoption steps\n"
        "# are in ../CONSUMER_GUIDE.md.\n"
    )
    own = (
        "# Toolkit source vendor drift check.\n"
        "#\n"
        "# This file is `workflow_call` only. The toolkit repository is the source its\n"
        "# record names, so this checkout is compared with its own renderer: a consumer\n"
        "# compares its files with the revision it recorded, while a change here is red\n"
        "# only when the tree disagrees with what this renderer produces.\n"
    )
    if not source.startswith(header):
        raise ValueError("The canonical drift workflow changed shape; update source_drift_workflow")
    source = own + source[len(header):]
    start = source.find("      - name: Read the recorded toolkit revision\n")
    end = source.find("      - uses: actions/setup-python@", start)
    if start < 0 or end < start:
        raise ValueError("The canonical drift workflow changed shape; update source_drift_workflow")
    source = source[:start] + source[end:]
    if not source.endswith(VENDOR_BUNDLES_STEP):
        raise ValueError("The canonical drift workflow changed shape; update source_drift_workflow")
    source = source[: -len(VENDOR_BUNDLES_STEP)]
    for replacement, expected in (
        (".toolkit/.github/requirements-generator.txt", 1),
        (".toolkit/.github/requirements-workflow-contracts.txt", 1),
        ("name: Compare the vendored files with the recorded toolkit revision", 1),
        ("python3 .toolkit/scripts/install_release.py", 1),
    ):
        if source.count(replacement) != expected:
            raise ValueError("The canonical drift workflow changed shape; update source_drift_workflow")
    return (source
            .replace(".toolkit/.github/requirements-generator.txt", ".github/requirements-generator.txt")
            .replace(".toolkit/.github/requirements-workflow-contracts.txt",
                     ".github/requirements-workflow-contracts.txt")
            .replace("name: Compare the vendored files with the recorded toolkit revision",
                     "name: Compare the toolkit's own tree with its renderer")
            .replace("python3 .toolkit/scripts/install_release.py",
                     "python3 scripts/install_release.py"))


def drift_workflow(policy: dict, standalone: bool = False) -> str:
    """Return the canonical drift check for this policy.

    The canonical example reads the revision this repository records, wherever it
    keeps it: `versioning`, else `provenance`, else the vendored lock's own
    `source_sha` for a repository that vendors the toolkit without a policy. Every
    consumer therefore gets the same check, byte for byte, and no repository needs
    a hand copy to say where its pin lives.

    The toolkit's own policy gets the source variant, which never compares itself
    with a checkout of its own record. `standalone` gives a `self-hosted` consumer
    the same job with its own triggers, because that mode renders no quality gate
    to call it.
    """
    source = (ROOT / TOOLKIT_DRIFT_SOURCE).read_text()
    if policy.get("repository") == TOOLKIT_REPOSITORY:
        return source_drift_workflow(source)
    if standalone:
        return standalone_drift_workflow(source, policy)
    return source


def standalone_drift_workflow(source: str, policy: dict) -> str:
    """Give a `self-hosted` consumer the canonical job with its own triggers.

    A hosted consumer's gate is `workflow_call` only, called by the quality gate
    the same render writes. `self-hosted` mode renders neither that gate nor a
    caller, so the check arrives with the triggers a declared validator may have:
    a pull request against the default branch, a push to it, and a manual run.
    Every job, step, timeout, permission and the runner line stay canonical; only
    the triggers differ, so the two variants can no longer disagree about the lane.

    The push trigger is the whole point of a drift check and not a duplicate of
    the pull-request one: "is this change acceptable" and "is what is on the
    branch right now acceptable" are different questions, and a check that only
    answers the first lets a default branch publish no verdict at all. A pin
    render, a re-record, or a bot push can put a tree out of step with its own
    record without any pull request in between, and `main` then reads green
    because nothing asked. A `self-hosted` consumer has no gate and no release
    pipeline to ask later, so the answer has to start here.
    """
    if STANDALONE_TRIGGER_SOURCE not in source:
        raise ValueError("The canonical drift workflow changed shape; update standalone_drift_workflow")
    if source.count(DRIFT_RUNNER_SOURCE) != 1:
        raise ValueError("The canonical drift workflow changed shape; update standalone_drift_workflow")
    branch = policy.get("default_branch", "main")
    triggers = (
        "on:\n"
        "  pull_request:\n"
        f"    branches: [{branch}]\n"
        "  push:\n"
        f"    branches: [{branch}]\n"
        "  workflow_dispatch:\n"
    )
    text = source.replace(STANDALONE_TRIGGER_SOURCE, triggers, 1)
    # The same run answers the agent-configuration rule: this mode renders no gate,
    # and a check nothing starts is the defect that reads green because nothing
    # asked. The job is appended rather than delivered as its own workflow, because
    # an automatic workflow this mode did not declare would fail the render.
    if not text.endswith("\n"):
        text += "\n"
    return text + agent_config_step_workflow(agent_config_job())


def corrected_sonar_organization(lines, owner):
    """Point an organisation property at the repository that owns the settings."""
    corrected = []
    for line in lines:
        key, separator, value = line.partition("=")
        if separator and key.strip() == SONAR_ORGANIZATION and value.strip() != owner:
            corrected.append(key + "=" + owner)
        else:
            corrected.append(line)
    return corrected


def declared_sonar_exclusions(lines, prefix):
    """Return the entries a consumer already declared for one exclusion property."""
    existing = next((line for line in lines if line.startswith(prefix)), "")
    return [entry for entry in existing[len(prefix):].split(",") if entry]


def sonar_configuration(directory: Path, files: dict[str, str]) -> dict[str, str]:
    """Exclude the vendored toolkit paths from a consumer's analysis and duplication.

    A consumer runs SonarCloud automatic analysis from its own configuration. The
    paths this render writes are generated artifacts: each is the bytes of one
    toolkit source file, verified against the render record and analysed once in
    the toolkit project, so analysing the copies is not extra coverage but one file
    counted once per consumer. They are excluded from analysis for that reason, and
    from duplication because a re-pin reports them as duplicated new code.

    The excluded set is the render's own file list, never a pattern: a glob over
    `scripts/` would also cover a file a consumer wrote by hand, which is not
    vendored and has to stay analysed, and the render record is what tells the two
    apart. A consumer's own entries and every other property are kept.

    The same file names the organisation that owns the repository. A consumer
    without one gets it, because a missing file silently drops the exclusion and
    leaves the gate unarmed. A file that names another organisation is
    corrected: automatic analysis ignores that line, so a wrong one survives every
    re-render and points a later scanner-based analysis at the organisation the
    repository moved away from.
    """
    repository = json.loads((directory / POLICY_FILE).read_text())["repository"]
    owner = repository.partition("/")[0]
    name = next(
        (candidate for candidate in SONAR_CONFIG_FILES
         if (directory / candidate).is_file()),
        SONAR_CONFIG_FILES[0],
    )
    # `.gitignore` is a file the tree already had and this render merged into, not a
    # copy of a toolkit source: excluding it from analysis would say the opposite.
    # The result is sorted once at its only use, so this set carries no order.
    vendored = {path for path in files if path != GITIGNORE_PATH}
    generated = sorted(
        path for path in files
        if path.startswith(("scripts/", ".github/release-tests/", ".github/workflow-tests/"))
        and path.endswith(".py")
    )
    path = directory / name
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = [f"{SONAR_ORGANIZATION}={owner}"]
    lines = corrected_sonar_organization(lines, owner)
    analysed = sorted(set(declared_sonar_exclusions(lines, SONAR_EXCLUSIONS)) | set(vendored))
    excluded = sorted(set(declared_sonar_exclusions(lines, SONAR_CPD_EXCLUSIONS)) | set(generated))
    merged = [
        line for line in lines
        if not line.startswith((SONAR_EXCLUSIONS, SONAR_CPD_EXCLUSIONS))
        and line not in SONAR_EXCLUSION_NOTE
    ]
    while merged and not merged[-1].strip():
        merged.pop()
    merged.extend(SONAR_EXCLUSION_NOTE)
    merged.append(SONAR_EXCLUSIONS + ",".join(analysed))
    merged.append(SONAR_CPD_EXCLUSIONS + ",".join(excluded))
    return {name: "\n".join(merged) + "\n"}


def agent_config_ignore(directory: Path) -> str:
    """Return this tree's `.gitignore` with the agent-configuration block in it.

    The mechanism that makes the rule stick cannot be the global excludes file: that
    is set on one machine, and a contributor who has never seen this one would add an
    instruction file by accident and find out from CI. A repository's own ignore file
    is where a shared guarantee belongs, so the render merges a block into it - and
    merges rather than delivers, because every tree already ignores something of its
    own and a delivered file would delete it.

    The block is stripped and re-appended, so a second render is byte-identical and
    the drift check stays honest. Everything outside the markers is kept exactly as
    the tree wrote it. Markers that do not balance are refused rather than repaired:
    a hand-edited marker is the one case where re-appending would delete lines.
    """
    template = ROOT / HOOK_TEMPLATES[AGENT_CONFIG_PATHS_PATH]
    names = [
        line.split("#", 1)[0].strip()
        for line in template.read_text(encoding="utf-8").splitlines()
    ]
    names = [name for name in names if name]
    block = [
        AGENT_CONFIG_IGNORE_BEGIN,
        "# An agent instruction file is local configuration, linked to the one file",
        "# outside every tree, and is never committed. The commit hook refuses a new one",
        "# and `scripts/check_agent_config.py` refuses a tracked one; this block is what",
        "# keeps one from being added by accident. Edit the toolkit template, not this.",
        *names,
        AGENT_CONFIG_IGNORE_END,
    ]
    path = directory / GITIGNORE_PATH
    kept, inside = [], False
    for line in path.read_text(encoding="utf-8").splitlines() if path.is_file() else []:
        marker = line.strip()
        if marker == AGENT_CONFIG_IGNORE_BEGIN:
            if inside:
                raise ValueError(f"{GITIGNORE_PATH} opens the agent block twice")
            inside = True
            continue
        if marker == AGENT_CONFIG_IGNORE_END:
            if not inside:
                raise ValueError(f"{GITIGNORE_PATH} closes the agent block it never opened")
            inside = False
            continue
        if inside:
            continue
        kept.append(line)
    if inside:
        raise ValueError(f"{GITIGNORE_PATH} opens the agent block and never closes it")
    while kept and not kept[-1].strip():
        kept.pop()
    return "\n".join(kept + ([""] if kept else []) + block) + "\n"


def hook_files() -> dict[str, str]:
    """Return the commit hooks and their installer, exactly as the toolkit states them.

    The hooks are text, not a generated workflow, so nothing in this render formats
    them: a consumer gets the bytes the toolkit tested. They are written for every
    policy, including `local`, where a tree has no CI gate at all and the hook is
    the only thing standing between a commit and a broken default branch.
    """
    files = {}
    for relative, template in sorted(HOOK_TEMPLATES.items()):
        path = ROOT / template
        if not path.is_file():
            raise ValueError(
                f"The hooks cannot be rendered: {template} is missing from the toolkit"
            )
        files[relative] = path.read_text()
    return files


def agent_guard_files(directory: Path) -> dict[str, str]:
    """The agent-configuration guard's whole file set: hooks, checker, names, ignore block.

    A commit hook is delivered in every mode, because it is the cheapest place to
    catch what the push would reject and a `local` tree has no gate behind it. The
    ignore block is the same rule where neither a hook nor a check can reach: a
    contributor who never installed a hook and never opened a pull request still has
    this repository's own `.gitignore` in front of `git add`.

    Nothing here reads a policy. The hooks are copies of the toolkit's templates, the
    checker and the name list are copies of the toolkit's sources, and the ignore block
    is composed from those names plus this tree's own `.gitignore`. That is what makes
    the guard deliverable to a tree with no `.release-policy.json` without becoming a
    second writer of anything: `render_agent_guard` calls this same function, and the
    test suite proves the guard set is exactly the subset of a policy render's set.
    """
    files = hook_files()
    files[AGENT_CONFIG_PATH] = (ROOT / AGENT_CONFIG_PATH).read_text()
    files[GITIGNORE_PATH] = agent_config_ignore(directory)
    return prepare_consumer_files(directory, files)


# The guard's hook files, as distinct from its data: a tree can own a commit hook and
# still have no business owning the rest.
GUARD_HOOK_PATHS = frozenset(
    {PRE_COMMIT_PATH, COMMIT_MSG_PATH, INSTALL_HOOKS_PATH, ATTRIBUTION_ALLOWLIST_PATH}
)


def _tracked_guard_hooks(directory: Path) -> set[str]:
    """Which guard hook paths this tree already tracks, read from its own repository.

    `git ls-files` answers for the repository it finds, which is not this tree when the
    render was pointed at a directory inside another checkout: a render would then read
    a stranger's `tracked set` and withhold a hook on that basis. So the top level is
    read first and has to be this directory, and a directory that is no repository at
    all has nothing tracked and nothing to protect.
    """
    top = _git(directory, "rev-parse", "--show-toplevel")
    if top.returncode != 0:
        return set()
    if Path(top.stdout.strip()).resolve() != directory.resolve():
        raise ValueError(
            "The agent guard cannot be rendered into " + str(directory) + ": git resolves"
            " it inside " + top.stdout.strip() + " instead, so whether this tree tracks a"
            " commit hook cannot be read."
        )
    completed = _git(directory, "ls-files", "-z", "--", *sorted(GUARD_HOOK_PATHS))
    if completed.returncode != 0:
        raise ValueError(
            "Cannot read the commit hooks " + str(directory) + " already tracks: " +
            (completed.stderr or "").strip()
        )
    return {name for name in completed.stdout.split("\0") if name}


def render_agent_guard(directory: Path) -> dict[str, str]:
    """Render the guard alone, into a tree that carries no `.release-policy.json`.

    A tree with no policy renders no gate, no release client and no record, and this
    renderer refuses to start without a policy at all - so the trees the wave reaches
    only through their pins have had no hook, no checker and no ignore block. The guard
    is the one part of the render that a policy cannot change, so it is addressed
    directly rather than by inventing a policy for a tree that publishes nothing.

    A commit hook this tree wrote itself is left alone and named. The toolkit's hook
    refuses what a tree's own gate does not carry - a secrets scan is the shape of it -
    and a render that deletes another repository's check to install its own is the
    weakening this estate does not allow. So each guard hook file the tree already
    tracks is withheld, the rest are delivered, and the absence is printed rather than
    passed over: a silent skip is indistinguishable from a render that never ran.
    """
    files = agent_guard_files(directory)
    tracked = _tracked_guard_hooks(directory)
    withheld = sorted(tracked & GUARD_HOOK_PATHS)
    if withheld:
        files = {path: text for path, text in files.items() if path not in withheld}
        print(
            "Guard: this tree tracks " + ", ".join(withheld) + ", which it wrote itself."
            " The guard does not deliver over a commit hook the toolkit did not write -"
            " the toolkit's hook refuses what a tree's own gate does not carry, and"
            " replacing that gate is a weakened check. The checker, the name list and"
            " the ignore block are delivered; the hook still needs this tree's own"
            " agent-configuration stage."
        )
    return files


def prepare_consumer_files(directory: Path, files: dict[str, str]) -> dict[str, str]:
    """Apply the Python compatibility conversion to copied consumer sources."""
    if is_consumer(directory):
        for name, source in files.items():
            if name.endswith(".py"):
                files[name] = consumer_python(source)
    return files


def render_change_scope(directory: Path) -> dict[str, str]:
    """Enable reviewed scope routing without updating release engines or pins."""
    import change_scope_migration  # pylint: disable=import-outside-toplevel
    return change_scope_migration.render(directory, generator=sys.modules[__name__])


def render_runners(directory: Path) -> dict[str, str]:
    """Adopt runner routing without replacing release clients, docs or test commands."""
    policy = json.loads((directory / POLICY_FILE).read_text())
    validate_policy(directory, policy)
    if policy.get("ci_execution", "github") != "github" or not policy.get("single_entry_ci"):
        raise ValueError("Runner adoption requires existing hosted single-entry CI")
    validate_workflow_adapters(directory, policy)
    return render_consumer(directory, policy)


DIRECT_STABLE_GUIDE = """## Direct stable

A trivial change since the previous stable release can be built and published
directly without an RC, fuzz campaign or validation matrix. Dispatch
`release-pipeline.yml` with `channel: stable` and `direct: true`; `direct` is
valid only with `stable`, rejects `rc_tag`, and defaults to `false`.

Preparation still requires the protected `release` environment, the default
branch, a clean committed base version, valid release notes and no existing
stable release at that tag. It records `direct: true` in the frozen plan and
exports the named validation legs it will skip. The `checks` job is skipped;
the build, signing (when enabled) and release gate still run. The gate expects
`checks: skipped` and fails on any other checks result, including a success or
a failure, and it writes a `bypassed: N (repo#leg, ...)` line to its output and
run summary. The publisher refuses to publish without that exact bypass record.

The run summary and the published release body list the commits and changed
files since the previous stable release. Direct stable refuses to proceed when
the previous stable release is not an ancestor of the source commit. The
published manifest records the direct plan and has no `derived_from_rc`
provenance. Use the normal RC path for any change that needs validation.
Before the first direct stable publication, upgrade every independent
`publish_verified.py` and closed-build resolver to a direct-capable toolkit
revision; older readers reject a direct plan.

"""


def operator_guide(policy: dict) -> str:
    """Describe the exact release operations and limits configured for a repository."""
    repo = policy["repository"]
    if policy.get("ci_execution") in {"local", "self-hosted"}:
        return local_guide(policy)
    text = f"""# CI and release operations — {repo}

The source of truth is `.release-policy.json`. `quality-gate.yml` runs the callable
validation workflows and produces the required **CI gate** status on every PR
and merge-queue commit. Superseded PR runs are cancelled. Without an explicit
`change_scope` policy, every change keeps full CI and normal release preparation.
Documentation-only skipping requires that explicit opt-in. When enabled, the
Change scope job checks the complete Git diff first; the gate accepts only proven
documentation skips. Missing, failed or unexpectedly skipped workflows fail the
gate. Unknown files, incomplete history, code, workflows and lockfile changes run
full validation.

The required ordinary **CI gate** uses `always()` so its existing result checks
still run after cancellation. [GitHub accepts skipped required checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks#handling-skipped-but-required-checks),
so using `!cancelled()` on this aggregate could allow an unfinished validator to
be hidden behind a skipped gate. Failed, cancelled, missing or unauthorized
skipped dependencies must produce a failing aggregate. A cancelled run whose
validators already all succeeded retains that valid result. Superseded runs can
therefore retain a short queued aggregate; do not trade this protection for
faster queue cleanup. Keep the separate release publication and signing guards
unchanged: cancellation must still stop those operations.

The optional `change_scope` policy provides exact `documentation_paths`, exact
`required_paths` for documentation used as a build input,
`always_validate_workflows` for independently required checks, and
`platform_paths` naming the exact files and directory prefixes a compiled or
browser leg observes. The scope job answers a third question from the same diff:
`platform` is `true` unless the complete change provably touches none of that
surface, so a consumer that declares nothing keeps every leg running and only the
consumer can narrow it. Documentation paths cannot exempt source, tests,
fixtures, build configuration or dependencies.
Documentation-only PRs may skip expensive validation after explicit opt-in.
Main-branch release pushes, manual dispatch and scheduled runs keep full
preparation and qualification. A newer automatic run supersedes unfinished
candidates, so it must remain eligible to replace them and run the required
security checks. Release-note files parsed by contracts remain required inputs.
The configured nightly policy is unchanged.

## Live release execution

Release steps pass the official `job.check_run_id` context as
`RELEASE_EXECUTION_CHECK_RUN_ID`. If aggregate run metadata is delayed, the
publisher first checks the exact attempt, then may match this identifier to the
unique attempt job's exact GitHub `check_run_url`. The job must still be executing
on the current runner with a current-attempt executing step. Display names and
matrix labels do not identify the job. The shared five-minute deadline and all
prerequisite gates remain required; terminal or conflicting metadata fails.
Older workflows and hosts without this context keep the strict aggregate-status
path. Adopt both the reviewed generated workflow and publisher together.
Ambiguous-create confirmation uses a fresh bounded job read, never a saved status.
Completed historical RCs still require successful terminal validation.

## Local checks

Use Python 3.11+ for the CLI and the project toolchains documented in `scripts/ci.sh`.
The scripts fail on missing dependencies and do not publish anything during checks.

```bash
python3 scripts/release.py check
python3 scripts/release.py status
```

## Commit hooks

`.githooks/pre-commit` and `.githooks/commit-msg` are rendered with the rest of
this tree and refuse a commit for the first thing a push would reject: workflow
and action contracts, lockfile sync, formatting and lint on changed files,
rendered-file drift and the source inventory, plus a `Co-authored-by:` trailer or
a tool attribution line in the message. Each check invokes a checker this tree
already runs in CI and names every check it could not run.

Install them once per clone, from the tree root:

```bash
bash scripts/install-hooks.sh
```

git reads `core.hooksPath` from the clone's own configuration, so no workflow can
install them for you: a clone that never ran this commits unguarded.

Callable validation workflows:
"""
    text += "".join(
        f"- `.github/workflows/{name}`\n" for name in policy["validation_workflows"]
    )
    beta = release_validation.channel_workflows(policy)
    if beta is not None:
        text = text.replace(
            "Manual dispatch, scheduled runs and release qualification remain full.",
            "Manual dispatch, scheduled runs and release qualification never use "
            "documentation-only skipping.",
        )
        text += (
            "\nBeta releases explicitly select "
            + ", ".join("`" + name + "`" for name in beta)
            + " through `release-quality-gate.yml`. PRs, merge queues, nightlies, "
            "RCs and final builds keep the complete default validation set. "
            "All platform packages and artifact checks remain required. "
            "A beta cannot be promoted to stable; it needs a fully validated RC.\n"
        )
    if release_concurrency(policy) == "single":
        text += """
This repository's generated release pipeline omits `concurrency.queue`. It still
never cancels a running publication (`cancel-in-progress: false`), but it keeps the
single pending run GitHub queues by default instead of the 100 that `queue: max`
allows, because this repository's own workflow linter reports the key as an
unexpected `concurrency` entry (actionlint 1.7.12, rhysd/actionlint#654). The
declaration is `"release_concurrency": {"queue": "single"}` in
`.release-policy.json`. Restore `max` once that lint step runs
`scripts/actionlint_compat.py`, which validates the field and blanks only it in
the lint copy.
"""

    if policy.get("mode", "release") == "release":
        text += """
The [release strategy](../RELEASING.md) defines versioning, channels, acceptance,
ownership, hotfixes and rollback. This document is the operational runbook.

## Nightly, beta and RC

During rollout, checks and builds run but public candidate publication is disabled
until repository variable `RELEASE_CHANNELS_ENABLED=true`. Enable it only after
the `release` environment exists and legacy production webhooks have
been migrated. This prevents the first nightly/beta from reaching an old auto-deploy
handler. Manual beta/RC/stable requests fail with an explicit configuration error
until enabled; build-only nightlies remain available in Actions artifacts.

Nightly runs daily at the repository's staggered UTC schedule. Default-branch
pushes request beta builds through the same validation and build gates. Publication
also requires the opt-in variable and an eligible unreleased base version. GitHub can delay
scheduled runs; schedule timing is not an SLA. A committed base version (`X.Y.Z`)
is required. Version changes go through PR review, including any native companion
version files. Native binaries keep that base version; the release manifest records
the beta/RC/nightly channel and exact source SHA.

From a clean checkout matching GitHub's default-branch HEAD:

```bash
python3 scripts/release.py package --version 1.2.3 --channel rc
python3 scripts/release.py nightly --dry-run
python3 scripts/release.py beta --version 1.2.3
python3 scripts/release.py rc --version 1.2.3
python3 scripts/release.py status
```

Replace the example version with the committed project version. Native multi-OS
packages require the hosted build matrix; local packaging covers only supported
local targets. These commands never stage unrelated changes, push `main`, or create
tags directly. Publication commands dispatch `release-pipeline.yml` on the default
branch; `package` builds locally, `status` reads run history, and `--dry-run` only
displays the request.

If the base version already has a stable release, bump the committed version through
a PR before beta/RC publication. Nightly builds may still use that existing base.
Automatic push betas skip packaging/publication with `version-required` when their
committed base already has a stable release. A tag alone does not close the cycle:
it holds no published bytes, so the base is still waiting to be finished. Quality
and security checks still run. Prepare the next version through a PR; manual
beta/RC requests still fail strictly on a released base.

Candidate tags are unique and immutable: `vX.Y.Z-beta.N`, `vX.Y.Z-rc.N`, or
`vX.Y.Z-nightly.<UTC timestamp>.<run>.<attempt>`. Candidates are prereleases and
never update stable/latest. All required platforms must build before publication.
`release-manifest.json` records source SHA, workflow/run attempt and every payload
SHA-256. The manifest is also saved in immutable Actions evidence for 90 days.
Versioned Actions packages also record their producer repository, run ID, attempt
and source in every receipt; publication requires the current verified run identity.
The installer scopes build, signing and collection artifact names to that attempt.
ID-selected candidate downloads require a separate consumer check of receipt
producer identity and payload digest; the name-scoping helper does not verify them.
**Re-run failed jobs** can retain successful checks and packages from an older
attempt, so it is insufficient when publication requires fresh inputs from the
current attempt. Before publication starts, read back the release ledger and
existing tags and releases. If the reservation is still eligible, its build
number is above the publication floor, and the candidate tag is absent, use
**Re-run all jobs** on the same run only when the allocator and release policy
permit it. Recreate every required input in the same attempt; older packages
must not fill missing current builds.

Once the publication floor has consumed the build number, use a policy-authorized
new workflow run and reservation. If publication started or its external result
is partial or uncertain, inspect existing tags, releases and assets first: a
published release means the version is spent and needs a new base, while a tag or
draft with no release is adopted by the attempt that publishes that same source
commit. Never reset the ledger or overwrite published assets. See [publication-phase retry rules](VERSIONING.md#package-identity-across-reruns).
Update shared fuzz workflow pins with the producer and collector rollout. Local
offline receipts cannot qualify live publication.

Automatic push betas and scheduled nightlies publish the current default HEAD.
An older source is explicitly marked `superseded` only after ancestry and one
newer automatic replacement run at current HEAD are verified. This does not claim
that the replacement passed or published. No tag, release or promotion evidence
is created for that skipped publication, and its reserved number is not reused.
Missing replacement evidence or API failures remain errors. Manual releases keep
their existing checks. Automatic publication validates the captured default-branch
source before consuming the reservation, then checks the default branch and source
again after uploads, immediately before publishing the draft. A detected late
change leaves the draft unpublished and the consumed reservation intact. The last
check and GitHub PATCH are not atomic; inspect any error and dispatch a fresh run
at current HEAD, never reset the ledger.

## Stable promotion

After testing the RC on the intended target/environment:

```bash
python3 scripts/release.py doctor
python3 scripts/release.py stable --rc v1.2.3-rc.1 --dry-run
python3 scripts/release.py stable --rc v1.2.3-rc.1
```

Approve the pending `release` environment in GitHub Actions when the environment
still asks for reviewers; an environment without that rule starts the publisher
immediately. The publisher verifies the RC's successful run/attempt, default
branch ancestry, Release gate, immutable evidence and every payload checksum.
Stable `vX.Y.Z` copies the tested RC bytes without rebuilding. No override or
force-tag option exists. Expired/missing evidence requires a new RC. A partial
upload remains an unpublished draft; inspect it before any manual recovery.

Compact stable distribution is opt-in: the current driver's top-level policy
must explicitly set `stable_distribution` to `rc-payloads-v1`. Absent means the
existing full-manifest copy behavior; unknown, null and boolean values fail.
The historical RC policy need not contain this field. Opted-in byte promotions
ship unchanged payloads with a new schema-2 manifest linking the full RC proof.
Only declared, verified receipts and the exact declared fuzz report stay solely
on the RC; runtime JSON, feeds, metadata, checksums and signatures remain shipped.
Every omitted file is still verified before publication. Keep the referenced RC
and its immutable Actions evidence available and unexpired. Old schema-1 stable
and final-build paths remain supported. See [compact distribution](release-distribution.md)
for the narrow scripts/tests/docs migration and its workflow-preservation limits.

## Direct stable

A trivial change since the previous stable release can be built and published
directly without an RC, fuzz campaign or validation matrix. Dispatch
`release-pipeline.yml` with `channel: stable` and `direct: true`; `direct` is
valid only with `stable`, rejects `rc_tag`, and defaults to `false`.

Preparation still requires the protected `release` environment, the default
branch, a clean committed base version, valid release notes and no existing
stable release at that tag. It records `direct: true` in the frozen plan and
exports the named validation legs it will skip. The `checks` job is skipped;
the build, signing (when enabled) and release gate still run. The gate expects
`checks: skipped` and fails on any other checks result, including a success or
a failure, and it writes a `bypassed: N (repo#leg, ...)` line to its output and
run summary. The publisher refuses to publish without that exact bypass record.

The run summary and the published release body list the commits and changed
files since the previous stable release. Direct stable refuses to proceed when
the previous stable release is not an ancestor of the source commit. The
published manifest records the direct plan and has no `derived_from_rc`
provenance. Use the normal RC path for any change that needs validation.
Before the first direct stable publication, upgrade every independent
`publish_verified.py` and closed-build resolver to a direct-capable toolkit
revision; older readers reject a direct plan.

The version tag is written last. A publication creates its draft, uploads and
re-verifies every payload, and only then writes `refs/tags/<tag>`, because a tag
that stands with no release behind it is what makes one failed attempt spend a
version number for ever. A failure before that write leaves no tag at all; a
failure after it removes the tag this attempt wrote, unless the ref has moved to
another commit, which is not this attempt's to delete. Nothing is removed once the
publication request has been sent, because the release may be live by then.

The next attempt therefore claims the same version instead of a new one. A tag
with no release is adopted when it names that attempt's exact source commit, and an
unpublished draft is finished by replacing its attachments with the newly verified
set. Either leftover is refused with its own reason when it names another commit —
release from that commit, or prepare the next version. A version is refused because
it was *published*, never because an attempt failed: the tag alone proves nothing,
the release is the publication.

Assets are uploaded to the draft's known release ID. Publication does not
repeat a tag lookup for each upload: a draft may not appear in the
published-release-by-tag API. After a non-201 response, timeout or malformed
response, the publisher reads the complete asset inventory for that exact release
ID. An exact name, size and digest match confirms the upload; if the API omits its
digest, the publisher downloads and hashes that exact asset. The final verification
still downloads and checks every payload before making the release public.

Only an explicit HTTP 500, 502, 503 or 504 followed by a successful complete
inventory showing the exact asset name absent allows one retry. A timeout, lost
or malformed HTTP response, or any other status never authorizes a retry, but an
exact matching inventory may still confirm that upload. Conflicting assets,
malformed or unavailable inventory, or an asset still absent after the permitted
retry stop publication. No retry overwrites or deletes an asset. The bounded
error records the attempt, HTTP outcome when available, and reconciliation state
without response bodies or credentials. Preserve the draft and its evidence for
inspection; do not reset the version allocation ledger to reuse the failed build
number.

Release-asset downloads use the expected size and SHA-256 from the validated
inventory before opening a new destination. Every chunk is checked before it is
written; a longer, shorter or different response is rejected. The transfer also
has one deadline covering stdout, stderr and silent waiting. Failure or
cancellation stops and reaps the transfer process and removes only its own
incomplete file. Existing destinations are never overwritten.

The shared `download_asset` helper requires `expected={"size": ..., "sha256": ...}`
and a `DownloadBudget(max_bytes, reserve_bytes=...)`. Reuse one budget across the
whole sequential inventory. `max_bytes` counts cumulative downloaded bytes, even
if a verified staging file is removed before the next download; hashing the same
bytes does not charge them twice. The separate `reserve_bytes` is the operator's
minimum free space on the destination filesystem, checked before each file and
during transfer, including silent waiting. Its default is zero; callers retain
any additional environment-specific capacity admission and reserve. Neither
parameter changes a consumer's release-size cap or reserves space against other
processes. Before each asset, its full expected size must fit the remaining byte
budget and currently free space above that floor.

The built-in promotion, closed-build resolution, registry publication and
versioned verification paths
share a budget derived from their validated manifest. Upload readback uses the
known local identities and a shared budget for its complete upload inventory.
Upload readback and promotion source downloads each use an internal allowance
of three times their total expected inventory size, with at most three GET
attempts per asset within one shared transfer deadline. Failed prefixes remain
charged to that allowance; each retry clears only its own staging file and
resets the per-file hash. Every accepted file must still
match its expected size and SHA-256. Authentication failures, download timeouts
and cancellations are not retried. Publication writes other than the bounded
upload exception above are never replayed.
Operator-supplied budgets and other download paths keep their existing caps:
a retry stops if the remaining budget cannot fit the complete expected asset.
A consumer backport must update `release_control.py`, `release_closed.py`,
`release_versioned.py` and any installed `publish_verified.py` atomically
with their generated contract tests; the installer ships this complete bundle.
Calling the raw transport with an unbounded file object is no longer accepted.
The final release snapshot, provenance and signature checks still run after the
transfer. The offline regression suite is `tests/test_release_download.py`.

During publication, the current Actions run and its prerequisite gate can take
time to appear consistently in the API. The publisher shares one five-minute
wait across both updates and rechecks execution identity on every read. It
publishes only after the exact Release gate reports completed success. Failed,
skipped, duplicate or mismatched gates stop immediately; validating a previously
completed release never uses this propagation wait.

For a targeted consumer backport, record the reviewed toolkit commit and the
resulting client/test file hashes in the change review. Preserve that consumer's
signing requirements, asset restrictions and import adaptations. A partial
backport does not update every vendored module, so it must not claim a new
whole-toolkit revision. The installer reads files from its own checkout; a later
full regeneration from an older checkout can overwrite the backport. Regenerate
from a reviewed checkout containing these fixes, inspect the complete diff and
update the general revision only as part of that full migration.

GitHub releases do not deploy production. Existing push/tag/CI deployment hooks
must be migrated or disabled before enabling automatic prereleases. Container
and PyPI publication use verified stable assets as a separate explicit operation.
"""
        if not policy.get("versioning"):
            text = text.replace(DIRECT_STABLE_GUIDE, "")
        if policy.get("container_assets"):
            text += """
```bash
# Verify and display the exact registry operations; requires skopeo and registry login.
python3 scripts/publish_verified.py containers --tag v1.2.3
# Import the same OCI bytes, then optionally move latest after all version tags exist.
python3 scripts/publish_verified.py containers --tag v1.2.3 --execute --latest
```

Each mapped destination needs a usable login before the payload verification
downloads anything; otherwise the run stops with
`No registry credentials for <host>; run docker login for that registry and retry`.
`docker login` is enough: `credsStore` and `credHelpers` entries are resolved
through the matching `docker-credential-*` helper, including the
`https://index.docker.io/v1/` key Docker uses for Docker Hub, and a helper that
reports an OAuth refresh token as the `<token>` username keeps its identity-token
semantics. A `skopeo login` found in skopeo's own auth files is accepted without
a docker login. Setting `REGISTRY_AUTH_FILE` is the operator override: the tool
then contributes no credentials of its own. The generated credential file is
created with `0600` permissions and passed only to the skopeo commands, so the
shell's `DOCKER_CONFIG` is left untouched.

If publication partially fails, inspect the existing immutable version tags before
retrying. The tool refuses to overwrite them. Never rebuild an image for stable.
"""
        if policy.get("pypi_assets"):
            text += """
```bash
# Requires twine and publication credentials; wheel bytes come from the checked RC.
python3 scripts/publish_verified.py pypi --tag v1.2.3
python3 scripts/publish_verified.py pypi --tag v1.2.3 --execute
```
"""
    else:
        text += """
## Nightly validation and deployment

This repository uses validation-only policy: PR/merge queue checks and staggered
nightly validation. It does not publish synthetic application beta/RC releases.
Infrastructure deployments remain manual and use the checks and explicit source
approval declared by their deployment workflow. Terraform validation uses backend-disabled
copies; a green syntax/validate job is not a reviewed plan or a deployment.
"""
    if policy.get("visibility") == "private":
        text += """
## Private repository: no paid GitHub prerequisites

This policy does not require GitHub Code Security, code scanning/SARIF upload,
dependency review, paid rulesets or protected-environment reviewers. Security tools
run as ordinary processes: findings fail the job and appear in its log.

Scheduled GitHub jobs are disabled unless `NIGHTLY_CHECKS_ENABLED=true` is explicitly
set for this repository. PR and manual checks remain available within the existing
Actions allowance. Do not raise spending limits or enable paid products to activate
this migration. If runner quota is unavailable, run the local checks on an existing
machine using the toolkit's [local nightly runner](https://github.com/victron-venus/venus-os-ci-toolkit/blob/main/docs/LOCAL_NIGHTLY.md).
No local scheduler or self-hosted runner is installed automatically.

Without server-enforced branch rules, maintainers must inspect the CI gate before
merging. This is an operating policy, not a claim that GitHub prevents every admin
or branch writer from bypassing it. Deployment approval is an explicit manual
operation; a second independent reviewer is not enforced by a paid environment.
"""
    if policy.get("mode", "release") == "release":
        text += "\n## Qualified GitHub CLI\n\n"
        text += "Release jobs install and check the exact native GitHub CLI before GitHub API operations. "
        text += "For local use, follow [the supported CLI installation and TLS profile](release-github-cli.md).\n"
    text += "\n## Project limits and rollout requirements\n\n"
    text += "".join(f"- {note}\n" for note in policy.get("notes", []))
    text += "".join(
        f"- **RC/stable blocked:** {note}\n"
        for note in policy.get("stable_blockers", [])
    )
    text += "".join(
        f"- **Release blocked:** {note}\n"
        for note in policy.get("release_blockers", [])
    )
    if policy.get("visibility") != "private":
        text += """
For public repositories, merge and verify the workflows before enabling the
additive Terraform **CI gate** ruleset. Where release/deployment workflows use
environments, configure reviewers and default-branch-only policies. The governance
repositories contain `release-standards.tf` and opt-in examples for public
repositories only. Do not extend these requirements to private repositories by
buying a plan or to workflows that have not landed.
"""
    text += """
Existing review/security rules remain in force. Physical hardware, real
credentials/streams and production access are not implied by unit tests or builds.

The release engine/client are vendored from `victron-venus/venus-os-ci-toolkit`.
They are excluded from consumer-specific formatting/type policy. Application
release workflows run the mandatory Release tooling contracts job; validation-only
projects receive the local client, whose contracts run in the toolkit. Update the toolkit source, then run
`python3 scripts/install_release.py /path/to/consumer` from the toolkit checkout;
add `--check` to detect drift without writing files. The installer is not vendored
into consumer repositories.

References: [GitHub schedules](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule),
[protected environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments),
[artifact provenance](https://docs.github.com/en/rest/actions/artifacts).
"""
    if policy.get("versioning"):
        text = text.replace(
            "Nightly builds may still use that existing base.",
            "Nightly builds may still use that existing base. After every fresh check and "
            "platform build passes, an automatic nightly skips duplicate GitHub publication "
            "if retained immutable evidence qualifies an existing beta/RC/stable at the "
            "same source, policy and base. It reports `reused` with that tag, retains its "
            "Actions build artifacts, and does not advance the publication floor or create "
            "new promotion evidence. Reserved counters may have gaps. Mutable build inputs "
            "and current security databases are still exercised. Manual nightly requests, "
            "new sources and missing/expired/unverifiable evidence retain full publication.",
        )
        text = text.replace(
            "version files. Native binaries keep that base version; the release manifest records\n"
            "the beta/RC/nightly channel and exact source SHA.",
            "version files. The frozen release plan supplies full candidate versions to declared\n"
            "format adapters before compilation; the manifest binds the plan and build receipts.",
        )
        text += "\n" + release_attempt_migration.operator_guide()
        text += (
            "\n## Automatic version preparation\n\n"
            "Run `python3 scripts/release.py prepare-version --pr` from the clean default-branch "
            "HEAD. The command refreshes tags and opens a PR with synchronized "
            "owned version fields. "
            "An existing unreleased base is retained; use `--bump minor`, `--bump major`, or "
            "`--version X.Y.Z` for explicit intent. See [version plans](VERSIONING.md) for "
            "build overlays, the dedicated allocation ledger and recovery.\n"
            "\nA local candidate package also needs the saved `.release-plan.json` "
            "at its exact source "
            "commit. Restore the `version_plan` object from the published `release-manifest.json` "
            "as `.release-plan.json` in a disposable checkout. Apply the recorded version "
            "fields with "
            "`python3 scripts/apply_release_plan.py --root . --plan .release-plan.json` "
            "before `release.py package`; do not invent a tag or "
            "native counter locally. Ordinary development builds can use the project's native "
            "build command and explicitly local version identity.\n"
        )
        text += "\n" + release_receipt_migration.operator_guide()
        text += "\n" + release_inventory_migration.operator_guide()
        if policy["versioning"]["promotion"] == "final-build":
            text = text.replace(
                "Stable `vX.Y.Z` copies the tested RC bytes without rebuilding. "
                "No override or\nforce-tag option exists.",
                "Stable `vX.Y.Z` is a new build of the accepted RC's exact source, "
                "locks and recipe. "
                "The RC must match current HEAD. All checks and builds run again; approve the "
                "new final artifacts after acceptance. The manifest records new hashes and "
                "`derived_from_rc`. No override or force-tag option exists.",
            )
    if scope_policy(policy)["automatic_release_test_paths"]:
        text += "\n" + (ROOT / AUTOMATIC_RELEASE_TEST_PATHS_DOC_PATH).read_text()
    return text


LOCAL_EXECUTION_NOTE = (
    "This private repository uses **local validation**. Unavailable GitHub-hosted\n"
    "workflows and automatic approval/merge callers have been removed from active\n"
    "workflow discovery. Their definitions are preserved as text in\n"
    "`docs/github-hosted-workflows/` for reference."
)

SELF_HOSTED_EXECUTION_NOTE = (
    "This private repository keeps **local validation** as the merge gate and runs\n"
    "dependency validation on the isolated private CI pool. The declared commands\n"
    "below run on the maintainer checkout, and they are the evidence recorded for a\n"
    "merge."
)


def local_guide(policy: dict) -> str:
    """Describe local checks without claiming unavailable hosted gates or schedules."""
    text = (ROOT / "templates/local-operations.md").read_text()
    values = {
        "REPOSITORY": policy["repository"],
        "EXECUTION_NOTE": (
            SELF_HOSTED_EXECUTION_NOTE
            if policy.get("ci_execution") == "self-hosted"
            else LOCAL_EXECUTION_NOTE
        ),
        "LOCAL_COMMANDS": "\n".join(
            "- `" + command + "`" for command in policy["local_checks"]
        ),
        "PROJECT_LIMITS": "\n".join("- " + note for note in policy.get("notes", []))
        or "Real hardware, credentials and production behavior require separate acceptance.",
    }
    for key, value in values.items():
        text = text.replace("@" + key + "@", value)
    return text


def argument_parser() -> argparse.ArgumentParser:
    """Parse the render directory and the exclusive refresh modes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument(
        "--render-channel", default="", metavar="NAME",
        help="record the channel NAME this render was released on, beside the "
             "revision it records; a render told no channel records none",
    )
    parser.set_defaults(renderer=render)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--coverage-only", action="store_const", dest="renderer", const=render_coverage,
        help="refresh coverage and CI support only; preserve the existing release engine",
    )
    modes.add_argument(
        "--change-scope-only", action="store_const", dest="renderer", const=render_change_scope,
        help="apply reviewed documentation scope to known generated workflows only",
    )
    modes.add_argument(
        "--runners-only", action="store_const", dest="renderer", const=render_runners,
        help="adapt existing Linux/x64 job routing only; preserve other release files",
    )
    modes.add_argument(
        "--fuzz-only", action="store_const", dest="renderer", const=render_fuzz,
        help="refresh adopted fuzz pins, evidence and deterministic preflight only",
    )
    modes.add_argument(
        "--release-attempts-only", action="store_const", dest="renderer", const=render_release_attempts,
        help="scope existing versioned release artifact edges without upgrading pins or tooling",
    )
    modes.add_argument(
        "--release-receipts-only", action="store_const", dest="renderer", const=render_release_receipts,
        help="migrate known package receipt identity checks without upgrading other release tooling",
    )
    modes.add_argument(
        "--release-inventory-only", action="store_const", dest="renderer", const=render_release_inventory,
        help="enforce declared package receipt inventory without replacing other release tooling",
    )
    modes.add_argument(
        "--record-revision", action="store_const", dest="renderer", const=record_revision,
        help="derive versioning.toolkit_revision from the workflows' own pins; writes only the policy",
    )
    modes.add_argument(
        "--vendored-check", action="store_const", dest="renderer", const=check_vendored,
        help="compare a consumer with its pin through the renderer its policy selects; read-only",
    )
    modes.add_argument(
        "--agent-guard-only", action="store_const", dest="renderer", const=render_agent_guard,
        help="deliver the agent-configuration guard alone, to a tree with no release policy",
    )
    modes.add_argument(
        "--release-push-admission-only", action="store_const", dest="renderer", const=render_release_push_admission,
        help="adopt reviewed automatic test-only push admission without replacing publication jobs",
    )
    return parser


RECORD_COMPARED_KEYS = ("schema", "revision", "files")


def record_agrees(on_disk: str, rendered: str) -> bool:
    """Whether a rendered record agrees with this tree about what a check can prove.

    A record carries two kinds of fact. `schema`, `revision` and `files` describe
    what this render delivered, and a re-render proves them: a record naming
    another revision or other bytes is drift, which is the whole of what this
    comparison is for. `channel` names the promotion that revision was released
    on, and only the pass that decided it can know it - so a consumer's drift gate,
    which renders the record from the revision it pins and was told no channel,
    renders a record without that key. Comparing it would report every consumer as
    drifted for a fact the check cannot compute, and a red that fires on every
    render is invisible as a signal. The same rule read the other way is why a
    record rendered with a channel is written as it is: what a render was told is
    what it states.
    """
    if on_disk == rendered:
        return True
    try:
        kept, fresh = json.loads(on_disk), json.loads(rendered)
    except ValueError:
        return False
    if not isinstance(kept, dict) or not isinstance(fresh, dict):
        return False
    return all(kept.get(key) == fresh.get(key) for key in RECORD_COMPARED_KEYS)


def compare_or_write(directory: Path, files: dict[str, str], check: bool) -> list[str]:
    """Return drifted paths, or write every generated file when not checking."""
    drift = []
    inventory = (
        merged_source_inventory(directory, files) if is_consumer(directory) else None
    )
    if inventory is not None and check:
        path = directory / SOURCE_INVENTORY_PATH
        if not path.is_file() or path.read_text(encoding="utf-8") != inventory:
            drift.append(SOURCE_INVENTORY_PATH)
    for relative, content in files.items():
        path = directory / relative
        if check:
            on_disk = path.read_text(encoding="utf-8") if path.is_file() else None
            agrees = (on_disk is not None and record_agrees(on_disk, content)
                      if relative == RENDER_RECORD_PATH
                      else on_disk == content)
            if not agrees:
                drift.append(relative)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))
        # A rendered consumer script is executable; the toolkit's own tree keeps
        # the modes its canonical manifest pins. The hooks are executable in both:
        # git will not run a hook it cannot execute, and a source tree runs its
        # own hooks before it renders anything.
        if (path.suffix == ".py" and is_consumer(directory)) or relative in EXECUTABLE_RENDERED:
            path.chmod(0o755)
    retired = retired_fixtures(directory, files)
    if check:
        return drift + retired
    if inventory is not None:
        (directory / SOURCE_INVENTORY_PATH).write_text(inventory, encoding="utf-8")
    for relative in retired:
        (directory / relative).unlink()
    return drift


def main():
    """Render files or fail a read-only check when any generated file has drifted.

    Exit 1 is a refusal and exit 3 is the third answer: the check could not tell
    whether the recorded revision is on the default branch, which is a different
    fact from the branch not containing it.
    """
    args = argument_parser().parse_args()
    try:
        if args.renderer is check_vendored and not args.check:
            raise ValueError("The vendored check is read-only; add --check")
        if args.renderer is record_revision and args.check:
            raise ValueError("Recording writes the policy; drop --check")
        if args.render_channel:
            # Only the modes that write the render record can honour a channel: a
            # mode that does not is refused rather than silently ignoring it.
            if args.renderer not in (render, check_vendored):
                raise ValueError(
                    "--render-channel records a channel in the render record, which this "
                    "mode does not write; use it with a render or the vendored check"
                )
            if not CHANNEL_NAME.match(args.render_channel):
                raise ValueError(
                    "--render-channel takes a channel name such as `stable`, not " +
                    repr(args.render_channel)
                )
            args.renderer = functools.partial(args.renderer, channel=args.render_channel)
        files = args.renderer(args.directory)
        drift = compare_or_write(args.directory, files, args.check)
        if drift:
            raise ValueError("Generated files drifted: " + ", ".join(drift))
        print(
            f"{'Verified' if args.check else 'Rendered'} {len(files)} files in {args.directory}"
        )
    except UnprovenRevision as error:
        print(error, file=sys.stderr)
        return UNPROVEN_EXIT
    except (OSError, KeyError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
