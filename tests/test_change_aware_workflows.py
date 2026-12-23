"""Execute rendered scope/gate contracts without GitHub or project toolchains."""

# Keep each contract suite independent; their small isolated Git fixtures match.
# pylint: disable=duplicate-code

import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "change_aware_installer", ROOT / "scripts/install_release.py"
)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


def policy(**overrides):
    """Model SWOP's required CodeQL plus normal release validation."""
    return {
        "repository": "example/change-aware",
        "mode": "release",
        "default_branch": "main",
        "visibility": "public",
        "single_entry_ci": True,
        "validation_workflows": ["ci.yml", "codeql.yml", "dependency-review.yml"],
        "change_scope": {"always_validate_workflows": ["codeql.yml"]},
    } | overrides


def rendered(data):
    """Exercise the serialized workflow, including literal generated scripts."""
    return yaml.safe_load(installer.dump(data))


class ConsumerOwnedContractStepTests(unittest.TestCase):
    """Consumer-owned checks follow the reviewed policy, not one repository layout."""

    DOCS = "Validate documentation with the locked compiler"
    RETRIES = "Test bounded release CLI download retries"
    DOCS_FILES = {"prepare": "tools/render-docs.cjs", "test": "test/docs.cjs"}
    RETRY_FILES = {"files": ["cli/download.go", "cli/download_test.go"]}

    @staticmethod
    def render(directory, consumer_checks=None):
        config = policy()
        if consumer_checks is not None:
            config["consumer_checks"] = consumer_checks
        return rendered({
            "jobs": {
                "contracts": installer.workflow_contract_job(directory, config),
                "release": installer.release_contract_job(config, directory),
            }
        })["jobs"]

    @staticmethod
    def touch(root, *paths):
        for path in paths:
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("")

    @staticmethod
    def names(job):
        return [step.get("name") for step in job["steps"]]

    def test_declared_consumer_files_enable_docs_and_release_cli_checks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.touch(root, *self.DOCS_FILES.values(), *self.RETRY_FILES["files"])
            jobs = self.render(root, {"documentation": self.DOCS_FILES,
                                      "release_cli_retry": self.RETRY_FILES})
        docs = [s for s in jobs["contracts"]["steps"] if s.get("name") == self.DOCS]
        retries = [s for s in jobs["release"]["steps"] if s.get("name") == self.RETRIES]
        self.assertEqual(len(docs), 1)
        self.assertEqual(len(retries), 1)
        self.assertIn("node tools/render-docs.cjs", docs[0]["run"])
        self.assertTrue(docs[0]["run"].endswith("node test/docs.cjs\n"))
        self.assertIn(
            'NODE_PATH="$RUNNER_TEMP/docs-validation/node_modules"', docs[0]["run"]
        )
        self.assertIn(
            "-timeout=60s cli/download.go cli/download_test.go", retries[0]["run"]
        )
        for job, action in (("contracts", "actions/setup-node"),
                            ("release", "actions/setup-go")):
            uses = [
                step["uses"] for step in jobs[job]["steps"]
                if step.get("uses", "").startswith(action + "@")
            ]
            self.assertEqual(len(uses), 1)
            self.assertRegex(uses[0], r"^" + action + r"@[0-9a-f]{40}$")
        node = next(
            step for step in jobs["contracts"]["steps"]
            if step.get("uses", "").startswith("actions/setup-node@")
        )
        self.assertIs(node["with"]["package-manager-cache"], False)

    def test_committed_files_without_a_declaration_add_nothing(self):
        """A consumer layout alone must never select these optional steps."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.touch(root, "scripts/prepare-docs-validation.cjs",
                       "tests/test_readme_docs.cjs", "scripts/download_release_gh.go",
                       "scripts/download_release_gh_test.go")
            jobs = self.render(root)
        self.assertNotIn(self.DOCS, self.names(jobs["contracts"]))
        self.assertNotIn(self.RETRIES, self.names(jobs["release"]))

    def test_declared_consumer_file_must_exist(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.touch(root, *self.RETRY_FILES["files"])
            with self.assertRaisesRegex(ValueError, "declares missing files.*tools/render-docs"):
                self.render(root, {"documentation": self.DOCS_FILES})
            self.touch(root, *self.DOCS_FILES.values())
            missing = {"files": ["cli/download.go", "cli/download_test.go"]}
            (root / "cli/download_test.go").unlink()
            with self.assertRaisesRegex(ValueError, "declares missing files.*download_test"):
                self.render(root, {"release_cli_retry": missing})

    def test_canonical_toolkit_never_runs_consumer_checks(self):
        jobs = self.render(ROOT, {"documentation": self.DOCS_FILES,
                                  "release_cli_retry": self.RETRY_FILES})
        self.assertNotIn(self.DOCS, self.names(jobs["contracts"]))
        self.assertNotIn(self.RETRIES, self.names(jobs["release"]))

    def test_declarations_for_absent_jobs_are_rejected(self):
        """A check must not be declared when its shared job is not generated."""
        cases = (
            (policy(single_entry_ci=False,
                    consumer_checks={"documentation": self.DOCS_FILES}),
             "single_entry_ci"),
            (policy(mode="validation-only",
                    consumer_checks={"release_cli_retry": self.RETRY_FILES}),
             "mode=release"),
        )
        for config, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    installer.consumer_checks_policy(config)

    def test_invalid_declarations_are_rejected(self):
        """Unknown keys, unsafe paths and malformed file lists fail review."""
        cases = (
            ({"unknown": self.DOCS_FILES}, "only documentation"),
            ({"documentation": {"prepare": "docs.cjs"}}, "prepare and test"),
            ({"documentation": {"prepare": "a.cjs", "test": "a.cjs"}}, "must differ"),
            ({"documentation": {"prepare": "/a.cjs", "test": "b.cjs"}}, "safe relative"),
            ({"documentation": {"prepare": "a/../a.cjs", "test": "b.cjs"}}, "safe relative"),
            ({"documentation": {"prepare": "a/*.cjs", "test": "b.cjs"}}, "safe relative"),
            ({"release_cli_retry": {"files": []}}, "nonempty list"),
            ({"release_cli_retry": {"files": ["cli/download.go"]}}, "one _test.go"),
            ({"release_cli_retry": {"files": ["a_test.go", "a_test.go"]}}, "must be unique"),
            ({"release_cli_retry": {"files": ["a.go"], "extra": []}}, "files list"),
        )
        for consumer_checks, message in cases:
            with self.subTest(consumer_checks=consumer_checks):
                target_policy = policy(consumer_checks=consumer_checks)
                with self.assertRaisesRegex(ValueError, message):
                    installer.consumer_checks_policy(target_policy)


def job_runs(job, needs, *, ancestor_results=(), workflow_cancelled=False, value_only=False, **context):
    """Evaluate only rendered job conditions; fail on unsupported expression syntax.

    This deliberately small harness models GitHub's implicit success() guard and
    missing output strings, not its whole expression engine or scope algorithm.
    Ancestor results model skipped transitive dependencies such as RC-only fuzz.
    """
    names = job.get("needs", [])
    names = [names] if isinstance(names, str) else names
    success = (
        not workflow_cancelled
        and all(needs[name]["result"] == "success" for name in names)
        and all(result == "success" for result in ancestor_results)
    )
    expression = (
        job.get("if", "${{ success() }}").removeprefix("${{").removesuffix("}}")
    )
    if (
        not re.search(r"\b(?:always|success|failure|cancelled)\(", expression)
        and not success
    ):
        return False

    def value(match):
        fields = match.group().split(".")
        current = {"needs": needs, **context}
        for field in fields:
            current = current.get(field, "") if isinstance(current, dict) else ""
        return repr(current)

    expression = re.sub(
        r"\b(?:needs|github|vars|inputs)(?:\.[\w-]+)+", value, expression
    )
    expression = expression.replace("always()", "True").replace(
        "success()", repr(success)
    ).replace("cancelled()", repr(workflow_cancelled))
    expression = re.sub(r"!(?!=)", " not ", expression)
    expression = expression.replace("&&", " and ").replace("||", " or ").strip()

    def evaluate(node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not evaluate(node.operand)
        if isinstance(node, ast.BoolOp):
            values = [evaluate(child) for child in node.values]
            if isinstance(node.op, ast.And):
                return next((value for value in values if not value), values[-1])
            if isinstance(node.op, ast.Or):
                return next((value for value in values if value), values[-1])
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right = evaluate(node.left), evaluate(node.comparators[0])
            if isinstance(node.ops[0], ast.Eq):
                return left == right
            if isinstance(node.ops[0], ast.NotEq):
                return left != right
        raise AssertionError(f"Unsupported generated condition: {expression}")

    result = evaluate(ast.parse(expression, mode="eval").body)
    return result if value_only else bool(result)


class GeneratedPreparationFailureChecks(unittest.TestCase):
    """Bad release metadata must not suppress trusted source diagnostics."""

    @staticmethod
    def jobs(signed=False, channel_profile=False, default_branch="main"):
        config = policy(
            default_branch=default_branch,
            sign_releases=signed,
            versioning={"schema": 1, "promotion": "final-build",
                        "files": [{"path": "VERSION", "format": "text", "value": "package"}]},
            fuzzing={"toolkit_ref": "a" * 40},
        )
        if channel_profile:
            config["channel_validation_workflows"] = {"beta": ["ci.yml"]}
        return rendered(installer.release(config))["jobs"]

    @staticmethod
    def context():
        return {"repository": "example/change-aware", "ref": "refs/heads/main"}

    def test_failed_prepare_runs_checks_but_no_build_or_publication(self):
        for signed in (False, True):
            jobs = self.jobs(signed)
            for outputs in ({}, {"build": "true", "channel": "beta"},
                            {"build": "true", "channel": "stable"}):
                values = {name: {"result": "skipped", "outputs": {}} for name in jobs}
                values["prepare"] = {"result": "failure", "outputs": outputs}
                values["checks"]["result"] = "success"
                with self.subTest(signed=signed, outputs=outputs):
                    self.assertTrue(job_runs(jobs["checks"], values, github=self.context()))
                    for name in ("build", "fuzz", "sign", "candidate", "final", "stable"):
                        if name in jobs:
                            self.assertFalse(job_runs(jobs[name], values, github=self.context(),
                                                      vars={"RELEASE_CHANNELS_ENABLED": "true"}), name)
                    # Even partially written prepare outputs cannot make the real gate pass.
                    gate = subprocess.run(
                        ["bash", "-e", "-c", next(step["run"] for step in jobs["gate"]["steps"] if "run" in step)],
                        env=dict(os.environ, RESULTS=json.dumps({name: values[name]
                            for name in jobs["gate"]["needs"]}), FUZZ_REQUIRED="false"),
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertNotEqual(gate.returncode, 0)

    def test_failed_prepare_is_limited_to_trusted_default_branch(self):
        job = self.jobs()["checks"]
        values = {"prepare": {"result": "failure", "outputs": {"build": "true"}}}
        for context in ({"repository": "someone/fork", "ref": "refs/heads/main"},
                        {"repository": "example/change-aware", "ref": "refs/heads/topic"}):
            with self.subTest(context=context):
                self.assertFalse(job_runs(job, values, github=context))

    def test_failure_obeys_configured_non_main_default_branch(self):
        job = self.jobs(default_branch="trunk")["checks"]
        values = {"prepare": {"result": "failure", "outputs": {}}}
        self.assertTrue(job_runs(job, values, github={
            "repository": "example/change-aware", "ref": "refs/heads/trunk",
        }))
        self.assertFalse(job_runs(job, values, github=self.context()))
        self.assertFalse(job_runs(job, values, github={
            "repository": "someone/fork", "ref": "refs/heads/trunk",
        }))

    def test_cancelled_and_skipped_preparation_do_not_start_checks(self):
        job = self.jobs()["checks"]
        for result in ("cancelled", "skipped"):
            values = {"prepare": {"result": result, "outputs": {"build": "true"}}}
            self.assertFalse(job_runs(job, values, github=self.context()))
        for result in ("success", "failure"):
            values = {"prepare": {"result": result, "outputs": {"build": "true"}}}
            self.assertFalse(job_runs(job, values, github=self.context(), workflow_cancelled=True))

    def test_successful_preparation_preserves_check_selection(self):
        job = self.jobs()["checks"]
        unproven = {"result": "success", "outputs": {"proven": "false"}}
        for outputs, expected in (({"build": "true", "channel": "beta"}, True),
                                  ({"build": "false", "status": "version-required"}, True),
                                  ({"build": "false", "channel": "stable"}, False),
                                  ({}, False)):
            with self.subTest(outputs=outputs):
                values = {"prepare": {"result": "success", "outputs": outputs},
                          "proven": unproven}
                self.assertEqual(job_runs(job, values, github=self.context()), expected)
        # A recorded proof over this exact tree is the only thing that stands the
        # gate down; a refusal keeps it running.
        proven_over_this_tree = {"result": "success", "outputs": {"proven": "true"}}
        values = {"prepare": {"result": "success",
                              "outputs": {"build": "true", "channel": "beta"}},
                  "proven": proven_over_this_tree}
        self.assertFalse(job_runs(job, values, github=self.context()))
        failed_proof = {"result": "failure", "outputs": {"proven": "true"}}
        values["proven"] = failed_proof
        self.assertFalse(job_runs(job, values, github=self.context()))
        legacy = rendered(installer.release(policy()))["jobs"]["checks"]
        self.assertFalse(job_runs(legacy, {"prepare": {"result": "failure", "outputs": {}}},
                                  github=self.context()))

    def test_missing_channel_uses_original_event_and_still_validates_it(self):
        expression = self.jobs(channel_profile=True)["checks"]["with"]["channel"]
        with tempfile.TemporaryDirectory() as temp:
            event_path = Path(temp) / "event.json"
            for event, requested, expected in (("push", "", "beta"),
                                               ("schedule", "", "nightly"),
                                               ("workflow_dispatch", "rc", "rc"),
                                               ("workflow_dispatch", "stable", "stable")):
                event_path.write_text(json.dumps({"inputs": {"channel": requested}}))
                selected = job_runs({"if": expression}, {"prepare": {"outputs": {}}}, value_only=True,
                                    github={"event_name": event}, inputs={"channel": requested})
                with self.subTest(event=event, requested=requested), patch.dict(os.environ, {
                    "GITHUB_EVENT_NAME": event, "GITHUB_EVENT_PATH": str(event_path),
                }):
                    self.assertEqual(selected, expected)
                    installer.release_validation.check_event(selected)
            event_path.write_text(json.dumps({"inputs": {"channel": "rc"}}))
            with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "workflow_dispatch",
                                         "GITHUB_EVENT_PATH": str(event_path)}):
                for output in ("beta", "invalid"):
                    selected = job_runs({"if": expression}, {"prepare": {"outputs": {"channel": output}}},
                                        value_only=True, github={"event_name": "workflow_dispatch"},
                                        inputs={"channel": "rc"})
                    self.assertEqual(selected, output)
                    with self.assertRaisesRegex(ValueError, "differs"):
                        installer.release_validation.check_event(selected)
                selected = job_runs({"if": expression}, {"prepare": {"outputs": {}}}, value_only=True,
                                    github={"event_name": "workflow_dispatch"}, inputs={"channel": "invalid"})
                with self.assertRaisesRegex(ValueError, "differs"):
                    installer.release_validation.check_event(selected)


class GeneratedFuzzPublication(unittest.TestCase):
    """Optional RC fuzz must not suppress successful non-RC publication."""

    @staticmethod
    def jobs(signed):
        return rendered(installer.release(policy(
            sign_releases=signed,
            versioning={"schema": 1, "promotion": "final-build",
                        "files": [{"path": "VERSION", "format": "text", "value": "package"}]},
            fuzzing={"toolkit_ref": "a" * 40},
        )))["jobs"]

    @staticmethod
    def results(channel):
        values = {name: {"result": "success"} for name in
                  ("scope", "prepare", "checks", "build", "sign", "gate", "fuzz")}
        values["prepare"]["outputs"] = {"channel": channel, "build": "true"}
        values["fuzz"]["result"] = "success" if channel == "rc" else "skipped"
        return values

    def test_publication_uses_successful_gate_despite_skipped_fuzz_ancestor(self):
        for signed in (False, True):
            jobs = self.jobs(signed)
            for channel in ("nightly", "beta", "rc", "stable"):
                values = self.results(channel)
                for name in ("candidate", "final"):
                    with self.subTest(signed=signed, channel=channel, job=name):
                        self.assertEqual(job_runs(
                            jobs[name], values,
                            ancestor_results=[values["fuzz"]["result"]],
                            vars={"RELEASE_CHANNELS_ENABLED": "true"},
                        ), (name == "final") == (channel == "stable"))

    def test_unsuccessful_gate_still_blocks_publication(self):
        for channel, name in (("beta", "candidate"), ("stable", "final")):
            for conclusion in ("failure", "cancelled", "skipped"):
                with self.subTest(channel=channel, conclusion=conclusion):
                    values = self.results(channel)
                    values["gate"]["result"] = conclusion
                    self.assertFalse(job_runs(
                        self.jobs(True)[name], values,
                        ancestor_results=["skipped"],
                        vars={"RELEASE_CHANNELS_ENABLED": "true"},
                    ))

    def test_candidate_still_requires_publication_opt_in_and_a_build(self):
        candidate = self.jobs(True)["candidate"]
        for enabled, build in (("false", "true"), ("true", "false")):
            values = self.results("beta")
            values["prepare"]["outputs"]["build"] = build
            self.assertFalse(job_runs(candidate, values, ancestor_results=["skipped"],
                                      vars={"RELEASE_CHANNELS_ENABLED": enabled}))

    def test_cancellation_after_successful_gate_stops_publication_and_signing(self):
        jobs = self.jobs(True)
        for channel, name in (("beta", "candidate"), ("rc", "candidate"),
                              ("stable", "final"), ("beta", "sign"),
                              ("rc", "sign"), ("stable", "sign")):
            with self.subTest(channel=channel, job=name):
                self.assertFalse(job_runs(
                    jobs[name], self.results(channel), workflow_cancelled=True,
                    vars={"RELEASE_CHANNELS_ENABLED": "true"},
                    github={"repository": "example/change-aware", "ref": "refs/heads/main"},
                ))

    def test_signer_allows_skipped_non_rc_fuzz_but_requires_each_build_dependency(self):
        signer = self.jobs(True)["sign"]
        context = {"github": {"repository": "example/change-aware", "ref": "refs/heads/main"}}
        for channel in ("beta", "rc", "stable"):
            values = self.results(channel)
            with self.subTest(channel=channel):
                self.assertTrue(job_runs(signer, values, **context))
                for name in ("prepare", "checks", "build"):
                    values[name]["result"] = "failure"
                    self.assertFalse(job_runs(signer, values, **context))
                    values[name]["result"] = "success"
        values = self.results("rc")
        values["fuzz"]["result"] = "skipped"
        self.assertFalse(job_runs(signer, values, **context))

    def test_byte_promotion_has_no_fuzz_dependency_and_requires_preparation(self):
        promotion = self.jobs(True)["stable"]
        self.assertEqual(promotion["needs"], "prepare")
        values = self.results("stable")
        values["prepare"]["outputs"]["build"] = "false"
        self.assertTrue(job_runs(promotion, values))
        for conclusion in ("failure", "cancelled", "skipped"):
            values["prepare"]["result"] = conclusion
            self.assertFalse(job_runs(promotion, values))


class GeneratedGateExecution(unittest.TestCase):
    """A green required gate must prove the exact expected execution inventory."""

    def setUp(self):
        self.jobs = rendered(installer.quality(policy()))["jobs"]
        self.command = next(step["run"] for step in self.jobs["gate"]["steps"] if "run" in step)

    def results(self, full=False):
        """Build the complete expected job inventory for full or docs-only CI."""
        # The no-attribution check runs on a documentation-only change too: a
        # quoted trailer is only told apart from a written one by reading the body.
        # The agent-configuration check runs for a second reason: it reads the tree,
        # and an instruction file is a document, so a docs-only scope would be the
        # one change that adds one and skips the only job that can see it.
        always = {"scope", "attribution", "agent-config", "check-1", "workflow-contracts"}
        values = {
            name: {
                "result": "success" if full or name in always else "skipped",
                "outputs": {},
            }
            for name in self.jobs
            if name != "gate"
        }
        values["scope"]["outputs"] = {
            "run": "true" if full else "false",
            "reason": "non-documentation-change" if full else "documentation-only",
        }
        return values

    def run_gate(self, values):
        """Execute the rendered gate with controlled GitHub needs metadata."""
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-c", self.command],
            env=dict(os.environ, RESULTS=json.dumps(values)),
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )

    def assert_rejected(self, values):
        """Require the real gate script to fail for an invalid job result."""
        result = self.run_gate(values)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_docs_only_gate_executes_with_only_authorized_skips(self):
        """Accept only the exact skips justified by a successful docs-only scope."""
        result = self.run_gate(self.results())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Documentation-only", result.stdout)
        self.assertEqual(self.jobs["gate"]["name"], "CI gate")
        self.assertEqual(set(self.jobs["gate"]["needs"]), set(self.jobs) - {"gate"})

    def test_full_gate_executes_only_after_every_job_succeeded(self):
        """Reject every unsuccessful validator when full validation is required."""
        result = self.run_gate(self.results(full=True))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in self.results(full=True):
            for conclusion in ("skipped", "failure", "cancelled"):
                with self.subTest(job=name, conclusion=conclusion):
                    values = self.results(full=True)
                    values[name]["result"] = conclusion
                    self.assert_rejected(values)

    def test_a_skip_behind_a_failed_prerequisite_is_counted_against_it(self):
        """One failed prerequisite is one failure, not a failure of every job behind it."""
        values = self.results(full=True)
        values["workflow-contracts"]["result"] = "failure"
        for name in ("check-0", "check-2"):
            values[name]["result"] = "skipped"
        result = self.run_gate(values)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            "'workflow-contracts': {'actual': 'failure', 'expected': 'success'}",
            result.stderr,
        )
        self.assertIn("never started behind a prerequisite that did not succeed", result.stderr)
        for name in ("check-0", "check-2"):
            self.assertIn(f"'{name}': 'workflow-contracts'", result.stderr)
            self.assertNotIn(f"'{name}': {{'actual'", result.stderr)

    def test_a_skip_no_failed_prerequisite_explains_is_a_failure_of_the_job(self):
        """A skip the results cannot justify stays a failure of the job that skipped."""
        values = self.results(full=True)
        values["release-contracts"]["result"] = "skipped"
        result = self.run_gate(values)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            "'release-contracts': {'actual': 'skipped', 'expected': 'success'}",
            result.stderr,
        )
        self.assertNotIn("never started", result.stderr)

    def test_the_gate_names_the_prerequisites_the_rendered_jobs_declare(self):
        """The gate's skip attribution cannot drift from the workflow's own needs."""
        start = self.command.index("prerequisites = {")
        stated = ast.literal_eval(
            self.command[start + len("prerequisites = ") : self.command.index("\n", start)]
        )
        declared = {
            name: (job["needs"],)
            if isinstance(job.get("needs"), str)
            else tuple(job.get("needs", []))
            for name, job in self.jobs.items()
            if name != "gate"
        }
        self.assertEqual(stated, declared)

    def test_required_aggregate_evaluates_every_dependency_after_cancellation(self):
        """A skipped required check must not replace rejection of unfinished CI."""
        for workflow_cancelled in (False, True):
            values = self.results(full=True)
            self.assertTrue(job_runs(
                self.jobs["gate"], values, workflow_cancelled=workflow_cancelled
            ))
            self.assertEqual(self.run_gate(values).returncode, 0)
            for name in values:
                for conclusion in ("failure", "cancelled", "skipped"):
                    with self.subTest(cancelled=workflow_cancelled, job=name, result=conclusion):
                        incomplete = self.results(full=True)
                        incomplete[name]["result"] = conclusion
                        self.assertTrue(job_runs(
                            self.jobs["gate"], incomplete,
                            workflow_cancelled=workflow_cancelled,
                        ))
                        self.assert_rejected(incomplete)

    def test_private_required_aggregate_preserves_nightly_opt_in(self):
        """Cancellation still reaches the gate without enabling private schedules."""
        jobs = rendered(installer.quality(policy(visibility="private")))["jobs"]
        values = self.results(full=True)
        values["check-0"]["result"] = "failure"
        for event, opted_in, expected in (("pull_request", "", True),
                                          ("schedule", "", False),
                                          ("schedule", "true", True)):
            with self.subTest(event=event, opted_in=opted_in):
                context = {"github": {"event_name": event},
                           "vars": {"NIGHTLY_CHECKS_ENABLED": opted_in}}
                self.assertEqual(job_runs(jobs["gate"], values, **context), expected)
                self.assertEqual(
                    job_runs(jobs["gate"], values, workflow_cancelled=True, **context),
                    expected,
                )

    def test_missing_or_extra_job_cannot_turn_into_a_green_gate(self):
        """Reject an incomplete or unexpected validation job inventory."""
        for name in self.results():
            with self.subTest(missing=name):
                values = self.results()
                del values[name]
                self.assert_rejected(values)
        values = self.results()
        values["unexpected-validator"] = {"result": "success"}
        self.assert_rejected(values)
        self.assert_rejected({})

    def test_unsuccessful_scope_cannot_authorize_skips(self):
        """Require the scope job itself to succeed before trusting its outputs."""
        for conclusion in ("failure", "cancelled", "skipped", "neutral", ""):
            with self.subTest(conclusion=conclusion):
                values = self.results()
                values["scope"]["result"] = conclusion
                self.assert_rejected(values)

    def test_missing_and_malformed_outputs_do_not_authorize_docs_only(self):
        """Reject missing scope output fields and incorrectly typed boolean values."""
        for outputs in (
            {},
            {"run": "false"},
            {"reason": "documentation-only"},
            {"run": False, "reason": "documentation-only"},
            {"run": "FALSE", "reason": "documentation-only"},
            {"run": "", "reason": "documentation-only"},
        ):
            with self.subTest(outputs=outputs):
                values = self.results()
                values["scope"]["outputs"] = outputs
                self.assert_rejected(values)
        values = self.results()
        del values["scope"]["outputs"]
        self.assert_rejected(values)

    def test_false_with_error_or_forged_reason_is_rejected(self):
        """Only the exact documentation-only reason can authorize a skip."""
        for reason in (
            "git-error",
            "forced",
            "invalid-revisions",
            "",
            None,
            "documentation-only\nrun=true",
            "documentation-only ",
        ):
            with self.subTest(reason=reason):
                values = self.results()
                values["scope"]["outputs"]["reason"] = reason
                self.assert_rejected(values)

    def test_required_codeql_and_configuration_contracts_really_run(self):
        """Keep independently required validators active on documentation changes."""
        for name in ("check-1", "workflow-contracts"):
            for conclusion in ("skipped", "failure", "cancelled"):
                with self.subTest(job=name, conclusion=conclusion):
                    values = self.results()
                    values[name]["result"] = conclusion
                    self.assert_rejected(values)
        results = self.results()
        self.assertTrue(job_runs(self.jobs["check-1"], results))
        self.assertTrue(job_runs(self.jobs["workflow-contracts"], results))
        self.assertFalse(job_runs(self.jobs["check-0"], results))
        self.assertEqual(self.jobs["check-1"]["uses"], "./.github/workflows/codeql.yml")
        self.assertEqual(
            self.jobs["check-1"]["permissions"]["security-events"], "write"
        )

    def test_docs_exemption_does_not_hide_failed_optional_checks(self):
        """Require optional jobs to match the planned skip instead of hiding failures."""
        for name in ("check-0", "check-2", "release-contracts"):
            for conclusion in ("failure", "cancelled", "success"):
                with self.subTest(job=name, conclusion=conclusion):
                    values = self.results()
                    values[name]["result"] = conclusion
                    self.assert_rejected(values)

    def test_gate_still_runs_after_failed_or_cancelled_dependencies(self):
        """Evaluate the gate even when an upstream validator did not succeed."""
        for conclusion in ("failure", "cancelled", "skipped"):
            values = self.results(full=True)
            values["check-0"]["result"] = conclusion
            self.assertTrue(job_runs(self.jobs["gate"], values))

    def test_private_nightly_opt_in_and_manual_validation_are_preserved(self):
        """Preserve private nightly opt-in and full manual validation."""
        jobs = rendered(
            installer.quality(policy(mode="validation-only", visibility="private"))
        )["jobs"]
        values = {
            name: {"result": "success", "outputs": {}}
            for name in jobs
            if name != "gate"
        }
        values["scope"]["outputs"] = {"run": "true", "reason": "unsupported-event"}
        for event, enabled, expected in (
            ("schedule", "", False),
            ("schedule", "false", False),
            ("schedule", "true", True),
            ("workflow_dispatch", "", True),
        ):
            for name, job in jobs.items():
                with self.subTest(event=event, enabled=enabled, job=name):
                    self.assertEqual(
                        job_runs(
                            job,
                            values,
                            github={"event_name": event},
                            vars={"NIGHTLY_CHECKS_ENABLED": enabled},
                        ),
                        expected,
                    )
                    self.assertNotIn("security-events", job.get("permissions", {}))


class PlatformSurfacePolicyTests(unittest.TestCase):
    """Only exact files and one trailing-slash directory reach the classifier."""

    def test_surface_entries_are_exact_files_or_declared_directories(self):
        for value in ("src/", "src/main.kt", ".github/workflows/toolkit.lock.json"):
            with self.subTest(accepted=value):
                config = installer.scope_policy(
                    policy(change_scope={"platform_paths": [value]})
                )
                self.assertEqual(config["platform_paths"], [value])
        for value in ("/src", "../src", "src//", "src/*", "src/../app", "", "."):
            with self.subTest(rejected=value):
                with self.assertRaises(ValueError):
                    installer.scope_policy(
                        policy(change_scope={"platform_paths": [value]})
                    )

    def test_duplicate_surface_entries_are_rejected(self):
        with self.assertRaises(ValueError):
            installer.scope_policy(
                policy(change_scope={"platform_paths": ["src/", "src/"]})
            )


class GeneratedReleaseScopeExecution(unittest.TestCase):
    """The real classifier decides whether allocation may start in either renderer."""

    def setUp(self):
        # enterContext registers cleanup even if a later setUp step fails.
        # pylint: disable-next=consider-using-with
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.root / "consumer"
        (self.repo / "scripts").mkdir(parents=True)
        shutil.copy2(
            ROOT / "scripts/change_scope.py", self.repo / "scripts/change_scope.py"
        )
        self.git("init", "-q")
        self.git("config", "user.name", "Workflow fixture")
        self.git("config", "user.email", "workflow@example.invalid")
        (self.repo / "README.md").write_text("original documentation\n")
        self.base = self.commit()
        (self.repo / "README.md").write_text("corrected documentation\n")
        self.head = self.commit()
        self.event = self.root / "event.json"
        self.event.write_text(json.dumps({"before": self.base, "after": self.head}))

    def git(self, *args):
        """Read or update only the isolated fixture repository through Git."""
        return subprocess.check_output(
            ["git", "-C", str(self.repo), *args], text=True, stderr=subprocess.PIPE
        ).strip()

    def commit(self):
        """Commit fixture changes with signing and workstation hooks disabled."""
        self.git("add", ".")
        self.git(
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "-qm",
            "fixture",
        )
        return self.git("rev-parse", "HEAD")

    @staticmethod
    def release(versioned):
        """Render either the legacy or versioned release orchestration."""
        config = policy()
        if versioned:
            config["versioning"] = {
                "schema": 1,
                "promotion": "promote-bytes",
                "files": [{"path": "VERSION", "format": "text", "value": "package"}],
                "artifacts": [],
            }
        return rendered(installer.release(config))

    def scope(self, job, event="push", force=False):
        """Execute the generated scope command and return the docs verdict."""
        written = self.scope_raw(job, event, force)
        return {key: written[key] for key in ("run", "reason")}

    def scope_raw(self, job, event="push", force=False):
        """Execute the generated scope command with controlled event inputs."""
        step = next(step for step in job["steps"] if step.get("id") == "scope")
        output = self.root / "github-output"
        output.unlink(missing_ok=True)
        environment = dict(
            os.environ,
            GITHUB_EVENT_NAME=event,
            GITHUB_EVENT_PATH=str(self.event),
            GITHUB_OUTPUT=str(output),
            DOCUMENTATION_PATHS=step["env"]["DOCUMENTATION_PATHS"],
            REQUIRED_PATHS=step["env"]["REQUIRED_PATHS"],
            PLATFORM_PATHS=step["env"].get("PLATFORM_PATHS", "[]"),
            FORCE_FULL=(
                step["env"]["FORCE_FULL"]
                if step["env"]["FORCE_FULL"] in {"true", "false"}
                else ("true" if force else "false")
            ),
        )
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-c", step["run"]],
            cwd=self.repo,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def scope_outputs(self, job, event="push", force=False):
        """The full output channel: both verdicts, not only the docs one."""
        written = self.scope_raw(job, event, force)
        return written

    def test_without_explicit_opt_in_docs_keep_full_ci_and_release_preparation(self):
        """Upgrading a legacy consumer must not silently skip its docs builds/betas."""
        config = policy()
        del config["change_scope"]
        for renderer in (installer.quality, installer.release):
            jobs = rendered(renderer(config))["jobs"]
            outputs = self.scope(jobs["scope"])
            self.assertEqual(outputs, {"run": "true", "reason": "forced"})
            # The generated gate scope declares no platform surface, so the second
            # verdict stays shut: only the reusable workflow may open that question.
            full = self.scope_outputs(jobs["scope"])
            self.assertEqual(
                (full["platform"], full["platform_reason"]),
                ("true", "forced"),
            )
            values = {name: {"result": "success", "outputs": {}} for name in jobs}
            values["scope"]["outputs"] = outputs
            for name, job in jobs.items():
                if name == "prepare" or name.startswith("check-"):
                    self.assertTrue(job_runs(job, values), name)

    def test_declared_platform_surface_answers_the_second_question(self):
        """A consumer that declares a surface can gate a leg on the third verdict."""
        surface = ["src/", "app/"]
        jobs = rendered(installer.quality(policy(change_scope={"platform_paths": surface})))["jobs"]
        step = next(entry for entry in jobs["scope"]["steps"] if entry.get("id") == "scope")
        self.assertEqual(json.loads(step["env"]["PLATFORM_PATHS"]), surface)
        self.assertIn('--platform-paths-json "$PLATFORM_PATHS"', step["run"])
        self.assertEqual(
            jobs["scope"]["outputs"]["platform"], "${{ steps.scope.outputs.platform }}"
        )
        # A documentation change is outside the declared surface.
        outside = self.scope_outputs(jobs["scope"])
        self.assertEqual((outside["run"], outside["platform"]), ("false", "false"))
        # A change inside it must reach the legs that observe that surface.
        (self.repo / "src").mkdir()
        (self.repo / "src" / "core.kt").write_text("val core = 1\n")
        self.event = self.root / "inside.json"
        self.event.write_text(
            json.dumps({"before": self.base, "after": self.commit()})
        )
        inside = self.scope_outputs(jobs["scope"])
        self.assertEqual((inside["run"], inside["platform"]), ("true", "true"))

    def test_undeclared_surface_keeps_every_leg_running(self):
        """Without a declared surface the third verdict stays shut, as before."""
        jobs = rendered(installer.quality(policy(change_scope={})))["jobs"]
        written = self.scope_outputs(jobs["scope"])
        self.assertEqual(
            (written["platform"], written["platform_reason"]),
            ("true", "no-platform-surface"),
        )

    def test_explicit_scope_reduces_quality_but_preserves_full_release(self):
        """PR optimization must not turn a successor release into a no-op."""
        jobs = rendered(installer.quality(policy(change_scope={})))['jobs']
        self.assertEqual(self.scope(jobs['scope']),
                         {'run': 'false', 'reason': 'documentation-only'})
        jobs = rendered(installer.release(policy(change_scope={})))['jobs']
        self.assertEqual(self.scope(jobs['scope']),
                         {'run': 'true', 'reason': 'forced'})

    def test_docs_push_retains_preparation_and_full_security_qualification(self):
        """A successor still reaches the existing release engine and real checks."""
        for versioned in (False, True):
            with self.subTest(versioned=versioned):
                jobs = self.release(versioned)['jobs']
                values = {
                    'scope': {'result': 'success', 'outputs': self.scope(jobs['scope'])}
                }
                self.assertEqual(values['scope']['outputs'],
                                 {'run': 'true', 'reason': 'forced'})
                self.assertTrue(job_runs(jobs['prepare'], values))
                values['prepare'] = {'result': 'success', 'outputs': {
                    'channel': 'beta', 'build': 'true', 'status': 'prepared'}}
                if 'proven' in jobs:
                    values['proven'] = {'result': 'success',
                                        'outputs': {'proven': 'false'}}
                self.assertTrue(job_runs(jobs['checks'], values))
                self.assertIs(jobs['checks']['with']['force-full'], True)
                metadata = next(step for step in jobs['prepare']['steps']
                                if step.get('id') == 'metadata')
                self.assertIn('release_versioned.py prepare' if versioned else "'resolve'",
                              metadata['run'])

    def test_toolkit_release_notes_change_keeps_contract_validation(self):
        """Declared release notes are parsed input even though they are Markdown."""
        config = json.loads((ROOT / '.release-policy.json').read_text())
        notes = self.repo / config['release_notes']
        notes.parent.mkdir(parents=True, exist_ok=True)
        notes.write_text('Invalid release notes still require the real parser.\n')
        head = self.commit()
        self.event.write_text(json.dumps({'before': self.base, 'after': head}))
        jobs = rendered(installer.quality(config))['jobs']
        outputs = self.scope(jobs['scope'])
        self.assertEqual(outputs['run'], 'true')
        values = {'scope': {'result': 'success', 'outputs': outputs}}
        self.assertTrue(job_runs(jobs['release-contracts'], values))

    def test_release_qualification_forces_real_checks_even_for_documentation_commit(
        self,
    ):
        """Require full validation when release qualification calls Quality gate."""
        for versioned in (False, True):
            with self.subTest(versioned=versioned):
                checks = self.release(versioned)["jobs"]["checks"]
                self.assertEqual(checks["uses"], "./.github/workflows/quality-gate.yml")
                self.assertIs(checks["with"]["force-full"], True)
        quality = rendered(installer.quality(policy()))
        call = quality["on"]["workflow_call"]["inputs"]["force-full"]
        self.assertEqual(call["type"], "boolean")
        self.assertEqual(
            self.scope(quality["jobs"]["scope"], force=True),
            {"run": "true", "reason": "forced"},
        )

    def test_manual_and_schedule_release_runs_still_reach_prepare(self):
        """Preserve explicit and scheduled release preparation in both renderers."""
        for versioned in (False, True):
            workflow = self.release(versioned)
            self.assertEqual(workflow["on"]["push"], {"branches": ["main"]})
            self.assertEqual(
                workflow["on"]["schedule"], [{"cron": installer.schedule(policy())}]
            )
            inputs = workflow["on"]["workflow_dispatch"]["inputs"]
            self.assertEqual(
                inputs["channel"]["options"], ["nightly", "beta", "rc", "stable"]
            )
            self.assertIn("expected_sha", inputs)
            self.assertIn("rc_tag", inputs)
            for event in ("schedule", "workflow_dispatch"):
                with self.subTest(versioned=versioned, event=event):
                    jobs = workflow["jobs"]
                    values = {
                        "scope": {
                            "result": "success",
                            "outputs": self.scope(jobs["scope"], event),
                        }
                    }
                    self.assertEqual(values["scope"]["outputs"]["run"], "true")
                    self.assertTrue(job_runs(jobs["prepare"], values))

    def test_scope_failure_never_reaches_version_preparation(self):
        """Block version preparation after an unsuccessful scope job."""
        for versioned in (False, True):
            jobs = self.release(versioned)["jobs"]
            for conclusion in ("failure", "cancelled", "skipped"):
                with self.subTest(versioned=versioned, conclusion=conclusion):
                    values = {
                        "scope": {"result": conclusion, "outputs": {"run": "true"}}
                    }
                    self.assertFalse(job_runs(jobs["prepare"], values))

    def test_required_documentation_override_reaches_prepare(self):
        """Treat documentation declared as a build input as a real release change."""
        config = policy(change_scope={"required_paths": ["README.md"]})
        quality = rendered(installer.quality(config))["jobs"]
        self.assertEqual(self.scope(quality["scope"]),
                         {"run": "true", "reason": "required-path-change"})
        jobs = rendered(installer.release(config))["jobs"]
        outputs = self.scope(jobs["scope"])
        self.assertEqual(outputs, {"run": "true", "reason": "forced"})
        self.assertTrue(
            job_runs(
                jobs["prepare"], {"scope": {"result": "success", "outputs": outputs}}
            )
        )

    def test_closed_push_cycle_preserves_checks_without_packaging_or_publication(self):
        """The sole main CI entry must still test code after a stable release."""
        for versioned in (False, True):
            jobs = self.release(versioned)["jobs"]
            values = {
                "prepare": {
                    "result": "success",
                    "outputs": {
                        "build": "false",
                        "channel": "beta",
                        "status": "version-required",
                    },
                },
                "checks": {"result": "success"},
                "build": {"result": "skipped"},
                "gate": {"result": "success"},
            }
            if "proven" in jobs:
                values["proven"] = {"result": "success", "outputs": {"proven": "false"}}
            for name in ("checks", "gate"):
                self.assertTrue(job_runs(jobs[name], values))
            self.assertIs(jobs["checks"]["with"]["force-full"], True)
            for name in ("build", "candidate", "stable", "final"):
                if name in jobs:
                    with self.subTest(versioned=versioned, job=name):
                        self.assertFalse(job_runs(jobs[name], values))
            self.assertEqual(
                jobs["prepare"]["outputs"]["status"],
                "${{ steps.metadata.outputs.status }}",
            )
            for check_result in ("success", "failure", "cancelled", "skipped"):
                values["checks"]["result"] = check_result
                gate = subprocess.run(
                    ["bash", "-e", "-c", next(step["run"] for step in jobs["gate"]["steps"] if "run" in step)],
                    env=dict(os.environ, RESULTS=json.dumps(values)),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(gate.returncode == 0, check_result == "success")

    def test_versioned_nightly_keeps_full_gates_and_explicit_evidence_decisions(self):
        """A deduplicated publisher cannot turn failed fresh work into success."""
        jobs = self.release(True)["jobs"]
        values = {
            "prepare": {
                "result": "success",
                "outputs": {"build": "true", "channel": "nightly"},
            },
            "checks": {"result": "success"},
            "build": {"result": "success"},
            "proven": {"result": "success", "outputs": {"proven": "false"}},
        }
        self.assertTrue(job_runs(jobs["checks"], values))
        self.assertIs(jobs["checks"]["with"]["force-full"], True)
        self.assertTrue(job_runs(jobs["build"], values))
        for name in ("checks", "build"):
            for result in ("success", "failure", "cancelled", "skipped"):
                with self.subTest(job=name, result=result):
                    changed = json.loads(json.dumps(values))
                    changed[name]["result"] = result
                    self.assertTrue(job_runs(jobs["gate"], changed))
                    gate = subprocess.run(
                        ["bash", "-e", "-c", next(step["run"] for step in jobs["gate"]["steps"] if "run" in step)],
                        env=dict(os.environ, RESULTS=json.dumps(changed)),
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=10,
                    )
                    self.assertEqual(gate.returncode == 0, result == "success")
        step = next(
            item
            for item in jobs["candidate"]["steps"]
            if item.get("name") == "Store immutable promotion evidence"
        )
        condition = {"if": step["if"].replace("steps.", "needs.")}
        for status in ("published", "reused", "superseded", "", "unknown"):
            with self.subTest(status=status):
                self.assertEqual(
                    job_runs(
                        condition, {"publication": {"outputs": {"status": status}}}
                    ),
                    status not in {"superseded", "reused"},
                )


class ToolkitValidationPolicy(unittest.TestCase):
    """The toolkit's real required security contexts survive documentation skips."""

    def test_gate_explains_the_called_workflow_write_grant(self):
        # A caller may grant only a scope the called workflow declares, and the
        # release pipeline grants actions: write for the runner ladder. Sonar's
        # githubactions:S8233 cannot move that grant to a job, so the reviewed
        # note has to stay on the workflow-level line.
        text = (ROOT / ".github/workflows/quality-gate.yml").read_text()
        self.assertIn(
            "  actions: write  # NOSONAR - a called workflow must declare every scope",
            text,
        )
        release = yaml.safe_load(
            (ROOT / ".github/workflows/release-pipeline.yml").read_text()
        )["jobs"]
        checks = next(job for job in release.values()
                      if job.get("uses") == "./.github/workflows/quality-gate.yml")
        # The callee declares actions: write, so every caller has to grant it or
        # the release run stops at startup.
        self.assertEqual(checks["permissions"]["actions"], "write")

    def setUp(self):
        self.jobs = yaml.safe_load(
            (ROOT / ".github/workflows/quality-gate.yml").read_text()
        )["jobs"]
        self.codeql = next(
            name
            for name, job in self.jobs.items()
            if job.get("uses") == "./.github/workflows/ci.yml"
        )

    def security_job(self):
        return next(name for name, job in self.jobs.items()
                    if job.get("uses") == "./.github/workflows/security-required.yml")

    def results(self, full=False):
        """Model the expected real toolkit jobs for one scope decision."""
        always = {
            "scope",
            "attribution",
            "agent-config",
            "workflow-contracts",
            self.codeql,
            self.security_job(),
        }
        values = {
            name: {"result": "success" if full or name in always else "skipped"}
            for name in self.jobs
            if name != "gate"
        }
        values["scope"]["outputs"] = {
            "run": "true" if full else "false",
            "reason": "non-documentation-change" if full else "documentation-only",
        }
        return values

    def run_gate(self, values):
        """Execute the committed required gate instead of reproducing its policy."""
        return subprocess.run(
            ["bash", "-e", "-c", next(step["run"] for step in self.jobs["gate"]["steps"] if "run" in step)],
            env=dict(os.environ, RESULTS=json.dumps(values)),
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )

    def test_documentation_runs_security_without_heavy_contracts(self):
        """Keep actual security analysis required while skipping unrelated builds."""
        policy = json.loads((ROOT / ".release-policy.json").read_text())
        self.assertIn("security-required.yml", policy["change_scope"]["always_validate_workflows"])
        values = self.results()
        self.assertTrue(job_runs(self.jobs[self.codeql], values))
        self.assertTrue(job_runs(self.jobs["workflow-contracts"], values))
        for filename in ("contract-tests.yml",):
            jobs = [
                job
                for job in self.jobs.values()
                if job.get("uses") == f"./.github/workflows/{filename}"
            ]
            self.assertEqual(len(jobs), 1)
            self.assertFalse(job_runs(jobs[0], values))
        self.assertTrue(job_runs(self.jobs[self.security_job()], values))
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        self.assertEqual(set(workflow["jobs"]), {"analyze", "analyze-go"})
        for job in workflow["jobs"].values():
            self.assertTrue(
                any(
                    step.get("uses", "").startswith("github/codeql-action/analyze@")
                    for step in job["steps"]
                )
            )
        result = self.run_gate(values)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_documentation_cannot_skip_or_fail_required_security(self):
        """Reject the missing security result that would leave branch rules pending."""
        for name in (self.codeql, self.security_job()):
            for conclusion in ("skipped", "failure", "cancelled"):
                with self.subTest(job=name, conclusion=conclusion):
                    values = self.results()
                    values[name]["result"] = conclusion
                    self.assertNotEqual(self.run_gate(values).returncode, 0)

    def test_nested_security_scan_really_runs_for_documentation(self):
        directory = ROOT / ".github/workflows"
        adapter = yaml.load((directory / "security-required.yml").read_text(), Loader=yaml.BaseLoader)
        reusable = yaml.load((directory / "security-scan.yml").read_text(), Loader=yaml.BaseLoader)
        job = adapter["jobs"]["trivy"]
        self.assertEqual(job["uses"], "./.github/workflows/security-scan.yml")
        inputs = job["with"]
        self.assertEqual(inputs["run-trivy"], "true")
        self.assertEqual(inputs["strict-trivy"], "true")
        default = reusable["on"]["workflow_call"]["inputs"]["force-full"]["default"]
        self.assertEqual(inputs.get("force-full", default), "true")

    def test_full_validation_requires_every_real_validator(self):
        """Full runs cannot silently omit the newly separated contract workflow."""
        values = self.results(full=True)
        for name, job in self.jobs.items():
            self.assertTrue(job_runs(job, values), name)
        self.assertEqual(self.run_gate(values).returncode, 0)
        for name in values:
            with self.subTest(job=name):
                missing = self.results(full=True)
                missing[name]["result"] = "skipped"
                self.assertNotEqual(self.run_gate(missing).returncode, 0)


if __name__ == "__main__":
    unittest.main()
