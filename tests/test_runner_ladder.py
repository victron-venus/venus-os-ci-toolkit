"""Keep the shared runner ladder able to fail over inside one run."""

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LADDER = ROOT / ".github/workflows/runner-ladder.yml"
TIERS = ["ladder-runcloud", "ladder-github-hosted", "ladder-blacksmith", "ladder-self-hosted"]


class RunnerLadderTests(unittest.TestCase):
    def setUp(self):
        self.text = LADDER.read_text()
        self.workflow = yaml.load(self.text, Loader=yaml.BaseLoader)

    def test_every_tier_exists_and_never_fails_the_run_by_itself(self):
        jobs = self.workflow["jobs"]
        for tier in TIERS:
            self.assertIn(tier, jobs)
            self.assertEqual(jobs[tier].get("continue-on-error"), "true", tier)

    def test_tier_names_are_static(self):
        # A skipped job keeps the uninterpolated template, so a job name built
        # from inputs resolves differently per tier. The gate looks tiers up by
        # name and would wait forever on a name that never appears that way.
        for tier in TIERS + ["ladder-run-closer"]:
            name = self.workflow["jobs"][tier]["name"]
            self.assertNotIn("${{", name, tier)
            self.assertTrue(name.startswith("Runner ladder"), tier)

    def test_gate_binds_tiers_to_its_own_invocation(self):
        # A nested call prefixes the published name with the caller chain
        # ("CI / Runner ladder (github-hosted)"), and one run holds a ladder per
        # matrix leg and per validation entry. A suffix lookup therefore binds
        # to whichever ladder the API lists first, so the gate must resolve its
        # own caller chain from its own job before it reads any tier.
        for job in ("ladder-gate", "ladder-run-closer", "ladder-self-hosted"):
            steps = self.workflow["jobs"][job]["steps"]
            script = "\n".join(step.get("run", "") for step in steps)
            envs = [step.get("env", {}) for step in steps if step.get("run")]
            self.assertTrue(
                any(env.get("JOB_CHECK_RUN_ID") == "${{ job.check_run_id }}" for env in envs),
                job)
            self.assertIn("check_run_url", script, job)
        steps = self.workflow["jobs"]["ladder-gate"]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        for tier in TIERS:
            name = self.workflow["jobs"][tier]["name"]
            self.assertIn('"%s"' % name, script, tier)
        self.assertIn('prefix + " / " + name', script)
        self.assertNotIn('jobs.get(name)', script)

    def test_gate_is_the_only_job_that_owns_the_check_name(self):
        jobs = self.workflow["jobs"]
        gate = jobs["ladder-gate"]
        self.assertEqual(gate["name"], "${{ inputs.gate-name }}")
        for tier in TIERS:
            self.assertNotEqual(jobs[tier]["name"], "${{ inputs.gate-name }}", tier)

    def test_no_tier_waits_on_a_tier_that_can_stay_queued(self):
        jobs = self.workflow["jobs"]
        # The gate must not use `needs` on hosted/blacksmith/self-hosted: a job
        # that never gets a runner stays queued forever and would hang the run.
        self.assertEqual(jobs["ladder-gate"]["needs"], ["ladder-runcloud"])
        self.assertNotIn("ladder-github-hosted", jobs["ladder-gate"]["needs"])

    def test_gate_reads_tier_conclusions_from_the_api(self):
        steps = self.workflow["jobs"]["ladder-gate"]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        self.assertIn("actions/runs", script)
        self.assertIn("conclusion", script)
        self.assertIn("gate-name", self.text)

    def test_gate_and_closer_run_where_the_chain_can_always_start(self):
        for job in ("ladder-gate", "ladder-run-closer"):
            runner = self.workflow["jobs"][job]["runs-on"]
            self.assertIn("CI_RUNNER_CLOUD_LABELS", runner, job)
            self.assertIn("ubuntu-24.04", runner, job)
            # The hosted image stays the public fallback only: a private
            # repository falls back to its own pool, never to billed minutes.
            self.assertIn("github.event.repository.private", runner, job)
            self.assertIn("private-runner-not-configured", runner, job)

    def test_a_private_repository_never_starts_the_hosted_tier(self):
        # An exhausted hosted budget refuses the job before any step runs, so
        # the tier would publish neither a log nor a verdict and the chain would
        # wait on it. A private repository therefore must not attempt it.
        hosted = self.workflow["jobs"]["ladder-github-hosted"]
        self.assertIn("github.event.repository.private != true", hosted["if"])
        self.assertEqual(hosted["runs-on"], "ubuntu-24.04")

    def test_closer_ends_the_run_only_when_nothing_else_is_left(self):
        # GitHub exposes no job-level cancel: `/actions/jobs/{id}/force-cancel`
        # is a 404 on a queued job, so a tier no runner can reach is only endable
        # with the run. The run also holds every matrix leg and the caller's other
        # validation entries, so the closer pulls that lever only after proving
        # nothing else in the run is unfinished.
        steps = self.workflow["jobs"]["ladder-run-closer"]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        self.assertIn('run_api + "/force-cancel"', script)
        self.assertNotIn("/actions/jobs/%s/force-cancel", script)
        self.assertNotIn('"/cancel"', script)
        self.assertIn("left_open_by_others", script)

    @staticmethod
    def _starved_payload(extra=()):
        """This ladder published a verdict and left one tier without a runner."""
        return {"jobs": [
            # The closer's own job binds the caller chain onto the tier names.
            {"name": "CI / Runner ladder (run closer)", "status": "in_progress",
             "conclusion": None, "steps": [],
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            {"name": "CI / CI", "status": "completed", "conclusion": "failure",
             "steps": []},
            {"name": "CI / Runner ladder (runcloud)", "status": "completed",
             "conclusion": "failure", "steps": []},
            {"name": "CI / Runner ladder (github-hosted)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (blacksmith)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (self-hosted)", "status": "queued",
             "conclusion": None, "steps": []},
            *extra,
        ]}

    def test_closer_ends_a_run_left_with_only_the_starved_tier(self):
        result = self._run_embedded_script(
            "ladder-run-closer", "PY_CLOSER", self._starved_payload(),
            extra_env={"GATE": "failure"})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.posts, ["https://api.github.com/repos/o/r/actions/runs/1/force-cancel"])
        self.assertIn("Closing the run", result.stdout)
        self.assertIn("The run is closed.", result.stdout)

    def test_closer_refuses_to_end_a_run_that_still_holds_other_work(self):
        # A matrix leg or another validation entry is still computing its own
        # verdict; ending the run would turn that verdict into a cancellation.
        result = self._run_embedded_script(
            "ladder-run-closer", "PY_CLOSER",
            self._starved_payload([
                {"name": "CI / Docs", "status": "in_progress", "conclusion": None,
                 "steps": []},
            ]),
            extra_env={"GATE": "failure"})
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.posts, [])
        self.assertIn("Run left open", result.stdout)

    def test_self_hosted_tier_needs_an_explicit_pool_and_a_declared_mode(self):
        job = self.workflow["jobs"]["ladder-self-hosted"]
        self.assertIn("CI_RUNNER_LABELS", job["runs-on"])
        self.assertIn("private-runner-not-configured", job["runs-on"])
        self.assertIn("CI_RUNNER_MODE", job["if"])

    def test_optional_tiers_are_skipped_when_their_label_is_unset(self):
        jobs = self.workflow["jobs"]
        self.assertIn("CI_RUNNER_CLOUD_LABELS", jobs["ladder-runcloud"]["if"])
        self.assertIn("CI_RUNNER_BLACKSMITH_LABELS", jobs["ladder-blacksmith"]["if"])

    def test_suite_is_a_parameter_so_one_definition_serves_every_repository(self):
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["suite-command"]["required"], "true")
        body = "\n".join(line for line in self.text.splitlines()
                         if not line.lstrip().startswith("#"))
        self.assertNotIn("scripts/ci.sh", body)

    def test_declared_permissions_cover_what_callers_grant_and_the_gate_needs(self):
        # A caller passing a permission this workflow does not declare is
        # rejected before any job starts: `startup_failure` with no jobs, which
        # reads like a broken workflow and is invisible in the caller's logs.
        declared = self.workflow["permissions"]
        self.assertEqual(declared["contents"], "read")
        self.assertIn("actions", declared)
        self.assertEqual(declared["actions"], "write")

    def test_every_action_reference_is_pinned_to_a_full_commit(self):
        # Only job/step keys count: the header comment shows a calling example.
        used = [line.split("uses:", 1)[1].split()[0]
                for line in self.text.splitlines() if line.strip().startswith(("- uses:", "uses:"))]
        for reference in used:
            if reference.startswith("./"):
                continue
            self.assertRegex(reference, r"@[0-9a-f]{40}$", reference)

    def _run_embedded_script(self, job, marker, payload, extra_env=None):
        """Execute one embedded script against a fixture instead of the network."""
        import json as _json
        import pathlib
        import subprocess
        import sys
        import tempfile
        import textwrap

        steps = self.workflow["jobs"][job]["steps"]
        script = "\n".join(step.get("run", "") for step in steps)
        opening = "<<'%s'\n" % marker
        body = script[script.index(opening) + len(opening):].split(marker, 1)[0]

        environment = {"PATH": "/usr/bin:/bin", "REPO": "o/r", "RUN_ID": "1",
                       "GH_TOKEN": "x", "GATE_NAME": "CI", "POLL_SECONDS": "0",
                       "HARD_LIMIT_MINUTES": "1", "QUEUE_GRACE_MINUTES": "1",
                       "SETTLE_SECONDS": "0", "GATE": "success",
                       "JOB_CHECK_RUN_ID": "4242"}
        environment.update(extra_env or {})
        driver = (
            "import json, sys, types\n"
            "payload = json.load(open(sys.argv[1]))\n"
            "mod = types.ModuleType('urllib.request')\n"
            "class R:\n"
            "    def __init__(self, d): self._d = d\n"
            "    headers = {}\n"
            "    def read(self, *a): return self._d\n"
            "    def __enter__(self): return self\n"
            "    def __exit__(self, *a): return False\n"
            "posts = []\n"
            "def _request(url, **k):\n"
            "    if k.get('method') == 'POST': posts.append(url)\n"
            "    call = types.SimpleNamespace(full_url=url)\n"
            "    return call\n"
            "mod.Request = _request\n"
            "def _open(call, *a, **k):\n"
            "    url = getattr(call, 'full_url', call)\n"
            "    if isinstance(url, str) and url.endswith('/actions/runs/1'):\n"
            "        state = 'completed' if posts else 'in_progress'\n"
            "        return R(json.dumps({'status': state}).encode())\n"
            "    return R(json.dumps(payload).encode())\n"
            "mod.urlopen = _open\n"
            "err = types.ModuleType('urllib.error')\n"
            "class HTTPError(Exception):\n"
            "    code = 500\n"
            "err.HTTPError = HTTPError\n"
            "urllib = types.ModuleType('urllib'); urllib.request = mod\n"
            "urllib.error = err; urllib.__path__ = []\n"
            "sys.modules['urllib'] = urllib; sys.modules['urllib.request'] = mod\n"
            "sys.modules['urllib.error'] = err\n"
            "try:\n"
            "    exec(compile(open(sys.argv[2]).read(), '<script>', 'exec'))\n"
            "finally:\n"
            "    print('POSTS=' + json.dumps(posts))\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            files = pathlib.Path(directory)
            (files / "payload.json").write_text(_json.dumps(payload))
            (files / "body.py").write_text(textwrap.dedent(body))
            (files / "driver.py").write_text(driver)
            completed = subprocess.run(
                [sys.executable, str(files / "driver.py"),
                 str(files / "payload.json"), str(files / "body.py")],
                env=environment, capture_output=True, text=True, timeout=60)
        markers = [line[len("POSTS="):] for line in completed.stdout.splitlines()
                   if line.startswith("POSTS=")]
        completed.posts = _json.loads(markers[-1]) if markers else []
        return completed

    @staticmethod
    def _nested_payload():
        # A called workflow prefixes the caller chain onto every job name.
        return {"jobs": [
            {"name": "CI / CI", "status": "completed", "conclusion": "failure",
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            {"name": "CI / Runner ladder (github-hosted)", "status": "completed",
             "conclusion": "success", "steps": []},
            {"name": "CI / Runner ladder (runcloud)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (blacksmith)", "status": "completed",
             "conclusion": "skipped", "steps": []},
            {"name": "CI / Runner ladder (self-hosted)", "status": "completed",
             "conclusion": "skipped", "steps": []},
        ]}

    @staticmethod
    def _two_ladder_payload(own_conclusion):
        """One run holding a failing sibling ladder and this ladder's tiers."""
        def tier(name, status, conclusion):
            return {"name": name, "status": status, "conclusion": conclusion,
                    "steps": []}
        return {"jobs": [
            # The sibling ladder the API lists first. Its gate and its tiers are
            # the jobs a suffix lookup resolves instead of this ladder's own.
            {"name": "Repository validation / Repository validation",
             "status": "completed", "conclusion": "failure",
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/9999"},
            tier("Repository validation / Runner ladder (runcloud)",
                 "completed", "failure"),
            tier("Repository validation / Runner ladder (github-hosted)",
                 "completed", "failure"),
            tier("Repository validation / Runner ladder (blacksmith)",
                 "completed", "skipped"),
            tier("Repository validation / Runner ladder (self-hosted)",
                 "completed", "skipped"),
            # This invocation: the gate job names its own caller chain.
            {"name": "Lint / Lint", "status": "in_progress", "conclusion": None,
             "check_run_url": "https://api.github.com/repos/o/r/check-runs/4242"},
            tier("Lint / Runner ladder (runcloud)", "completed", "failure"),
            tier("Lint / Runner ladder (github-hosted)", "completed", own_conclusion),
            tier("Lint / Runner ladder (blacksmith)", "completed", "skipped"),
            tier("Lint / Runner ladder (self-hosted)", "completed", "skipped"),
        ]}

    def test_gate_script_decides_a_nested_run(self):
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE", self._nested_payload())
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertIn("succeeded on github-hosted", result.stdout)

    def test_gate_ignores_a_failing_sibling_ladder(self):
        # Every ladder of the run shares one job list, so one real failure in
        # the Repository validation ladder used to red every sibling gate with
        # "every configured tier failed or was skipped" while its own tier had
        # already succeeded.
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE",
            self._two_ladder_payload("success"),
            extra_env={"GATE_NAME": "Lint"})
        self.assertEqual(result.returncode, 0, result.stdout[-1500:] + result.stderr[-1500:])
        self.assertIn("succeeded on github-hosted", result.stdout)

    def test_gate_does_not_borrow_a_sibling_ladder_success(self):
        # The same binding must not turn a real failure green.
        result = self._run_embedded_script(
            "ladder-gate", "PY_GATE",
            self._two_ladder_payload("failure"),
            extra_env={"GATE_NAME": "Lint"})
        self.assertEqual(result.returncode, 1, result.stdout[-1500:])
        self.assertIn("every configured tier failed or was skipped", result.stdout)

    def test_closer_script_reads_a_nested_run(self):
        # The closer reads the same job list; reading it as a mapping crashed it
        # after the gate had already decided the run.
        result = self._run_embedded_script(
            "ladder-run-closer", "PY_CLOSER", self._nested_payload())
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertIn("Every tier reached a terminal state", result.stdout)

    def test_every_tier_prepares_the_same_toolchain(self):
        # A repository's suite needs the interpreter the old ci.yml installed.
        # If one tier skipped that preparation, the same suite would pass on one
        # provider and fail on another instead of failing over cleanly.
        for tier in TIERS:
            steps = self.workflow["jobs"][tier]["steps"]
            names = [step.get("name", "") for step in steps]
            for toolchain in ("Set up Python", "Set up Node.js", "Set up Go", "Set up uv"):
                matching = [n for n in names if n.startswith(toolchain)]
                self.assertEqual(len(matching), 1, (tier, toolchain))

    def test_toolchain_steps_use_pinned_actions(self):
        # The suite depends on exact tool versions; installing them as shell
        # commands would drop the pin.
        for tier in TIERS:
            for step in self.workflow["jobs"][tier]["steps"]:
                if step.get("name", "").startswith(("Set up Python", "Set up Node.js", "Set up Go", "Set up uv")):
                    self.assertRegex(step["uses"], r"@[0-9a-f]{40}$", (tier, step["name"]))

    def test_toolchain_is_installed_before_the_suite(self):
        for tier in TIERS:
            names = [step.get("name", "") for step in self.workflow["jobs"][tier]["steps"]]
            suite = next(i for i, n in enumerate(names) if n.startswith("Run suite"))
            prepare = next(i for i, n in enumerate(names) if n.startswith("Prepare the suite environment"))
            python = next(i for i, n in enumerate(names) if n.startswith("Set up Python"))
            self.assertLess(python, prepare, tier)
            self.assertLess(prepare, suite, tier)

    def test_every_tier_audits_outbound_calls(self):
        # The repositories hardened every job with harden-runner. Replacing the
        # job body with one ladder call would silently drop that audit on all
        # four providers, so the ladder has to carry it.
        for tier in TIERS:
            steps = self.workflow["jobs"][tier]["steps"]
            hardened = [s for s in steps if str(s.get("uses", "")).startswith("step-security/harden-runner@")]
            self.assertEqual(len(hardened), 1, tier)
            self.assertEqual((hardened[0].get("with") or {}).get("egress-policy"), "audit")

    def test_every_tier_honours_the_requested_checkout_depth(self):
        # Some suites read history or tags; a hard-coded shallow clone would
        # fail them on every tier.
        # BaseLoader keeps every scalar as text, so the default reads as "0".
        self.assertEqual(self.workflow["on"]["workflow_call"]["inputs"]["fetch-depth"]["default"], "0")
        for tier in TIERS:
            checkouts = [s for s in self.workflow["jobs"][tier]["steps"]
                         if str(s.get("uses", "")).startswith("actions/checkout@")]
            self.assertEqual(len(checkouts), 1, tier)
            self.assertEqual((checkouts[0].get("with") or {}).get("fetch-depth"),
                             "${{ inputs.fetch-depth }}", tier)

    def test_checkout_depth_is_declared_before_use(self):
        declared = self.workflow["on"]["workflow_call"]["inputs"]
        for tier in TIERS:
            for step in self.workflow["jobs"][tier]["steps"]:
                for value in (step.get("with") or {}).values():
                    if isinstance(value, str) and "inputs.fetch-depth" in value:
                        self.assertIn("fetch-depth", declared)

    def test_every_tier_runs_the_same_security_scan(self):
        # Trivy is a gate, not a linter: if only the chosen provider scanned,
        # a retry elsewhere would pass a repository whose scan fails.
        for tier in TIERS:
            steps = self.workflow["jobs"][tier]["steps"]
            scans = [s for s in steps if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@")]
            self.assertEqual(len(scans), 1, tier)
            self.assertEqual(scans[0].get("if"), "inputs.trivy-scan", tier)
            # BaseLoader already strips the quotes YAML used for the string.
            self.assertEqual((scans[0].get("with") or {}).get("exit-code"), "1", tier)
            self.assertEqual((scans[0].get("with") or {}).get("severity"), "HIGH,CRITICAL", tier)

    def test_the_security_scan_runs_before_the_suite(self):
        for tier in TIERS:
            names = [step.get("name", "") for step in self.workflow["jobs"][tier]["steps"]]
            scan = next(i for i, n in enumerate(names) if n.startswith("Block high and critical"))
            suite = next(i for i, n in enumerate(names) if n.startswith("Run suite"))
            self.assertLess(scan, suite, tier)


class RunnerLadderArtifactTests(unittest.TestCase):
    """A suite that writes a report keeps publishing it on every provider."""

    def setUp(self):
        self.text = LADDER.read_text()
        self.workflow = yaml.load(self.text, Loader=yaml.BaseLoader)

    def test_the_artifact_inputs_are_optional(self):
        inputs = self.workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["artifact-name"]["type"], "string")
        self.assertEqual(inputs["artifact-name"]["default"], "")
        self.assertEqual(inputs["artifact-path"]["default"], "")
        self.assertEqual(inputs["artifact-if-no-files-found"]["default"], "ignore")

    def test_every_tier_publishes_only_when_the_caller_names_an_artifact(self):
        for tier in TIERS:
            steps = self.workflow["jobs"][tier]["steps"]
            uploads = [s for s in steps
                       if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
            self.assertEqual(len(uploads), 1, tier)
            upload = uploads[0]
            # A tier that cannot start leaves the suite unrun; only the tier that
            # actually produced the files may publish them, and a failed suite
            # must still leave its diagnostics behind.
            self.assertIn("always()", upload["if"], tier)
            self.assertIn("inputs.artifact-name != ''", upload["if"], tier)
            self.assertEqual(
                upload["with"]["name"],
                "${{ inputs.artifact-name }}-${{ github.run_attempt }}",
                tier,
            )
            self.assertEqual(upload["with"]["path"], "${{ inputs.artifact-path }}", tier)
            # Two tiers can run in one ladder, so the later one replaces the
            # earlier name instead of failing the job on a duplicate.
            self.assertEqual(upload["with"]["overwrite"], "true", tier)

    def test_the_published_name_is_the_attempt_the_uploader_selects(self):
        """The export the ladder publishes is the one the coverage uploader resolves.

        `coverage-upload.yml` selects `coverage-<name>-<attempt>` and skips an
        unsuffixed name, so a caller that declares `artifact-name: coverage-python`
        is reachable only because the upload appends the attempt itself, exactly
        as `python-ci.yml` does with `coverage-artifact-name`.
        """
        names = {}
        for tier in TIERS:
            upload = next(
                step for step in self.workflow["jobs"][tier]["steps"]
                if str(step.get("uses", "")).startswith("actions/upload-artifact@")
            )
            names[tier] = upload["with"]["name"]
        self.assertEqual(len(set(names.values())), 1, names)

        published = (
            names[TIERS[0]]
            .replace("${{ inputs.artifact-name }}", "coverage-python")
            .replace("${{ github.run_attempt }}", "2")
        )
        self.assertEqual(published, "coverage-python-2")

        sys.path.insert(0, str(ROOT / "scripts"))
        import coverage_reports  # noqa: E402

        environment = {
            "COVERAGE_ARTIFACT": "coverage-python",
            "COVERAGE_FILE": "coverage.xml",
            "COVERAGE_FORMAT": "cobertura",
            "COVERAGE_FLAGS": "python",
            "COVERAGE_MODE": "oidc",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_RUN_ID": "12345",
            "GITHUB_REPOSITORY": "example/project",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REF": "refs/pull/42/merge",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_TOKEN": "synthetic-read-token",
        }
        event = {
            "repository": {"id": 100, "full_name": "example/project", "private": False},
            "pull_request": {
                "number": 42,
                "base": {"sha": "c" * 40, "repo": {"full_name": "example/project"}},
                "head": {"sha": "b" * 40, "repo": {"id": 100, "full_name": "example/project"}},
            },
        }
        producer = {
            "id": 1001,
            "name": published,
            "expired": False,
            "expires_at": "2099-01-01T00:00:00Z",
            "digest": "sha256:" + "d" * 64,
            "workflow_run": {
                "id": 12345,
                "repository_id": 100,
                "head_repository_id": 100,
                "head_sha": "b" * 40,
            },
        }
        selected = coverage_reports.select_artifact(
            environment, event, [producer], now=datetime(2026, 11, 14, tzinfo=timezone.utc)
        )
        self.assertEqual(
            (selected["artifact_id"], selected["producer_attempt"]), (1001, 2)
        )
        with self.assertRaisesRegex(ValueError, "No coverage artifact"):
            coverage_reports.select_artifact(
                environment,
                event,
                [producer | {"name": "coverage-python"}],
                now=datetime(2026, 11, 14, tzinfo=timezone.utc),
            )

    def test_the_artifact_is_published_after_the_suite(self):
        for tier in TIERS:
            names = [step.get("name", "") for step in self.workflow["jobs"][tier]["steps"]]
            suite = next(i for i, n in enumerate(names) if n.startswith("Run suite"))
            upload = next(i for i, n in enumerate(names) if n.startswith("Publish suite artifacts"))
            self.assertGreater(upload, suite, tier)


class RunnerLadderEmissionTests(unittest.TestCase):
    """The generator can emit the ladder call instead of leaving it to hand edits."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import install_release as generator  # noqa: E402

        self.generator = generator

    def policy(self, **overrides):
        policy = {
            "repository": "owner/repo",
            "single_entry_ci": True,
            "runner_ladder": {
                "toolkit_ref": "a" * 40,
                "suite": "bash scripts/ci.sh",
                "timeout": 30,
            },
        }
        policy.update(overrides)
        return policy

    def test_declared_suite_is_accepted(self):
        config = self.generator.runner_ladder_policy(self.policy())
        self.assertEqual(config["toolkit_ref"], "a" * 40)
        self.assertEqual(config["setup"], "")
        self.assertEqual(config["timeout"], 30)

    def test_absent_policy_keeps_the_gate_unchanged(self):
        self.assertIsNone(self.generator.runner_ladder_policy({"repository": "owner/repo"}))

    def test_mutable_pin_and_unknown_keys_are_rejected(self):
        for overrides in (
            {"toolkit_ref": "main"},
            {"suite": "   "},
            {"timeout": 0},
            {"timeout": 151},
            {"secrets": "BOT_PAT"},
        ):
            config = {"toolkit_ref": "a" * 40, "suite": "bash scripts/ci.sh", **overrides}
            with self.assertRaises(ValueError, msg=str(overrides)):
                self.generator.runner_ladder_policy(
                    {"repository": "owner/repo", "single_entry_ci": True, "runner_ladder": config}
                )

    def test_the_ladder_requires_one_owned_suite(self):
        with self.assertRaises(ValueError):
            self.generator.runner_ladder_policy(self.policy(single_entry_ci=False))


class MetadataRoutingTests(unittest.TestCase):
    """Metadata jobs must not take the single private worker by default."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import runner_selection  # noqa: E402

        self.selection = runner_selection

    def test_metadata_jobs_honour_their_own_variable_and_keep_the_default(self):
        expression = self.selection.metadata_labels()
        self.assertIn("vars.CI_METADATA_LABELS != ''", expression)
        # The previous selection stays the fallback, so an unset variable changes
        # nothing for deployments that do not opt in.
        self.assertIn("vars.CI_RUNNER_LABELS", expression)
        self.assertIn("'[\"ubuntu-latest\"]'", expression)
        self.assertTrue(expression.startswith("${{ fromJSON("))
        self.assertTrue(expression.endswith(") }}"))


if __name__ == "__main__":
    unittest.main()
