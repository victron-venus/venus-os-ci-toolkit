"""The converger moves every toolkit pin class, and never publishes a tree it cannot prove.

Two properties are load-bearing and are what these tests hold: a pin site the
renderer can read is a pin site this command moves, and a tree whose checks fail
is named and left alone - never committed, never pushed, never given an empty
pull request.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import converge_toolkit_pins as converge  # noqa: E402
import install_release  # noqa: E402

TARGET = "b" * 40
OLD = "a" * 40
CALLER = (
    "jobs:\n"
    "  approve:\n"
    "    uses: victron-venus/venus-os-ci-toolkit/"
    ".github/workflows/auto-approve-reusable.yml@" + OLD + "\n"
)
BUNDLE_CALLER = (
    "jobs:\n"
    "  approve:\n"
    "    uses: ./.github/workflows/toolkit-auto-approve-reusable-" + OLD + ".yml\n"
)
FUZZ = (
    "jobs:\n"
    "  fuzz:\n"
    "    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/fuzz.yml@" + OLD + "\n"
    "    with:\n"
    "      toolkit-ref: " + OLD + "\n"
)
CHECKOUT = (
    "jobs:\n"
    "  scan:\n"
    "    steps:\n"
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
    "        with:\n"
    "          repository: victron-venus/venus-os-ci-toolkit\n"
    "          ref: " + OLD + "\n"
)
POLICY = (
    '{\n'
    '  "repository": "owner/other",\n'
    '  "versioning": {"schema": 1, "toolkit_revision": "' + OLD + '"},\n'
    '  "fuzzing": {"toolkit_ref": "' + OLD + '"}\n'
    '}\n'
)
LOCK = {
    "schema": 1,
    "upstream": "victron-venus/venus-os-ci-toolkit",
    "files": {
        ".github/workflows/toolkit-auto-approve-reusable-" + OLD + ".yml": {
            "sha256": "f" * 64,
            "source_path": ".github/workflows/auto-approve-reusable.yml",
            "source_sha": OLD,
        }
    },
    "calls": {
        ".github/workflows/auto-approve.yml": {
            "approve": "victron-venus/venus-os-ci-toolkit/"
                       ".github/workflows/auto-approve-reusable.yml@" + OLD
        }
    },
    "local": {},
}


class FakeApi:
    """A GitHub that answers from a table and records every call it was given."""

    def __init__(self, answers=None):
        self.answers = answers or {}
        self.calls = []

    def call(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        for (wanted_method, prefix), answer in self.answers.items():
            if method == wanted_method and path.startswith(prefix):
                status, body = answer
                return status, body, {}
        return 200, [], {}

    def paged(self, path):
        status, body, _headers = self.call("GET", path)
        return status, body if isinstance(body, list) else []


class Tree:
    """A consumer checkout in a temporary directory, with the files a pin touches."""

    def __init__(self, directory: Path):
        self.root = directory
        (self.root / ".github/workflows").mkdir(parents=True, exist_ok=True)
        (self.root / ".github/scripts").mkdir(parents=True, exist_ok=True)

    def write(self, relative: str, text: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def read(self, relative: str) -> str:
        return (self.root / relative).read_text(encoding="utf-8")


class StatedRevisionTests(unittest.TestCase):
    def test_every_pin_class_the_renderer_reads_is_a_stated_revision(self):
        cases = {
            "a reusable caller": {"ci.yml": CALLER},
            "a policy-pinned input": {"fuzz.yml": FUZZ},
            "a checkout ref": {"scorecard.yml": CHECKOUT},
            "a bundle name": {"auto-approve.yml": BUNDLE_CALLER},
        }
        for label, workflows in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as temporary:
                tree = Tree(Path(temporary))
                for name, text in workflows.items():
                    tree.write(".github/workflows/" + name, text)
                self.assertEqual(converge.stated_revisions(tree.root), {OLD})

    def test_a_marked_literal_a_consumer_suite_pins_is_a_stated_revision(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write("tests/test_pin.py",
                       "# renovate: toolkit-reference\nTOOLKIT_REF = \"" + OLD + "\"\n")
            self.assertEqual(converge.stated_revisions(tree.root), {OLD})

    def test_a_composite_action_self_reference_is_a_stated_revision(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml",
                       "jobs:\n  build:\n    steps:\n      - uses: victron-venus/"
                       "venus-os-ci-toolkit/actions/setup-go@" + OLD + "\n")
            self.assertEqual(converge.stated_revisions(tree.root), {OLD})

    def test_a_lock_records_the_call_and_the_source_it_was_rendered_from(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(converge.LOCK, json.dumps(LOCK))
            self.assertEqual(converge.lock_pin_values(tree.root), {OLD})

    def test_a_tree_that_names_no_toolkit_revision_names_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", "jobs: {}\n")
            self.assertEqual(converge.stated_revisions(tree.root), set())


class RetargetTests(unittest.TestCase):
    def test_text_pins_move_and_nothing_else_in_the_file_does(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER + "  note: keep this line\n")
            tree.write(converge.POLICY, POLICY)
            changed = converge.retarget(tree.root, TARGET, {OLD})
            self.assertEqual(changed, [".github/workflows/ci.yml", converge.POLICY])
            self.assertEqual(tree.read(".github/workflows/ci.yml"),
                             CALLER.replace(OLD, TARGET) + "  note: keep this line\n")
            self.assertNotIn(OLD, tree.read(converge.POLICY))

    def test_a_vendored_bundle_is_named_and_never_edited(self):
        bundle = "toolkit-auto-approve-reusable-" + OLD + ".yml"
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/" + bundle, "# Source: victron-venus/" +
                       "venus-os-ci-toolkit/.github/workflows/auto-approve-reusable.yml@"
                       + OLD + "\n")
            converge.retarget(tree.root, TARGET, {OLD})
            self.assertEqual(
                tree.read(".github/workflows/" + bundle),
                "# Source: victron-venus/venus-os-ci-toolkit/.github/workflows/"
                "auto-approve-reusable.yml@" + OLD + "\n",
            )

    def test_the_lock_moves_its_calls_and_its_source_digests_but_not_its_file_names(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(converge.LOCK, json.dumps(LOCK))
            self.assertEqual(converge.retarget(tree.root, TARGET, {OLD}), [converge.LOCK])
            moved = json.loads(tree.read(converge.LOCK))
            self.assertTrue(moved["calls"][".github/workflows/auto-approve.yml"]["approve"]
                            .endswith("@" + TARGET))
            metadata = next(iter(moved["files"].values()))
            self.assertEqual(metadata["source_sha"], TARGET)
            self.assertEqual(list(moved["files"]), list(LOCK["files"]))

    def test_a_marked_literal_moves_with_the_job_that_reads_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write("scripts/pins.py",
                       "# renovate: toolkit-reference\nTOOLKIT_REF = \"" + OLD + "\"\n")
            converge.retarget(tree.root, TARGET, {OLD})
            self.assertIn(TARGET, tree.read("scripts/pins.py"))


class DecisionTests(unittest.TestCase):
    """The state machine, with the renderer replaced by what each state has to mean."""

    def converge(self, tree, github=None, publish_allowed=False, verify=False, key=None):
        return converge.converge_checkout(
            github or FakeApi(), tree.root, "owner/other", "main", TARGET, "token",
            ("Toolkit pin render", "bot@example.com"), key, verify, publish_allowed, "")

    def test_a_tree_that_already_states_the_target_is_left_alone(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER.replace(OLD, TARGET))
            with patch.object(converge, "verify_only") as verify:
                result = self.converge(tree)
            self.assertEqual(result["state"], "at-target")
            verify.assert_not_called()

    def test_a_clean_tree_that_is_not_its_own_render_is_a_failure_with_its_words(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER.replace(OLD, TARGET))
            with patch.object(converge, "verify_only",
                              side_effect=converge.Refused("drifted: .github/workflows/ci.yml")):
                result = self.converge(tree, verify=True)
            self.assertEqual(result["state"], "failed")
            self.assertIn("drifted", result["detail"])

    def test_a_tree_with_no_toolkit_pin_is_not_a_consumer(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", "jobs: {}\n")
            self.assertEqual(self.converge(tree)["state"], "no-toolkit-pin")

    def test_a_drifting_tree_renders_in_place_and_publishes_nothing_without_a_push(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            receipts = {"vendored": "Verified 12 files in ."}
            with (
                patch.object(converge, "render_tree", return_value=receipts),
                patch.object(converge, "changed_paths",
                             return_value=[".github/workflows/ci.yml"]),
                patch.object(converge, "commit") as commit,
                patch.object(converge, "push") as push,
            ):
                result = self.converge(tree, publish_allowed=False)
            self.assertEqual(result["state"], "would-render")
            self.assertEqual(result["receipts"], receipts)
            self.assertIn(".github/workflows/ci.yml", result["changed"])
            commit.assert_not_called()
            push.assert_not_called()

    def test_a_refused_render_publishes_nothing_and_names_the_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            github = FakeApi()
            with (
                patch.object(converge, "render_tree",
                             side_effect=converge.Refused("vendor_workflows.py --check:"
                                                          " changed 2")),
                patch.object(converge, "commit") as commit,
                patch.object(converge, "push") as push,
            ):
                result = self.converge(tree, github, publish_allowed=True, key=Path("/dev/null"))
            self.assertEqual(result["state"], "failed")
            self.assertEqual(result["detail"], "vendor_workflows.py --check: changed 2")
            commit.assert_not_called()
            push.assert_not_called()
            self.assertEqual(github.calls, [])

    def test_a_render_that_leaves_another_revision_behind_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            with (
                patch.object(converge, "render_tree", return_value={}),
                patch.object(converge, "stated_revisions", return_value={OLD}),
                patch.object(converge, "commit") as commit,
            ):
                result = self.converge(tree, publish_allowed=True, key=Path("/dev/null"))
            self.assertEqual(result["state"], "failed")
            self.assertIn("outside what this command rewrites", result["detail"])
            commit.assert_not_called()

    def test_a_publishing_pass_without_a_signing_key_refuses_to_open_a_branch(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            with (
                patch.object(converge, "render_tree", return_value={}),
                patch.object(converge, "changed_paths", return_value=["ci.yml"]),
                patch.object(converge, "commit") as commit,
            ):
                result = self.converge(tree, publish_allowed=True, key=None)
            self.assertEqual(result["state"], "failed")
            self.assertIn("signing key", result["detail"])
            commit.assert_not_called()

    def test_an_unverified_commit_is_a_failure_not_a_successful_wave(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            github = FakeApi({
                ("GET", "/repos/owner/other/commits/"): (200, {"verification": {
                    "verified": False, "reason": "unverified_email"}}),
            })
            with (
                patch.object(converge, "render_tree", return_value={}),
                patch.object(converge, "changed_paths", return_value=["ci.yml"]),
                patch.object(converge, "commit", return_value="c" * 40),
                patch.object(converge, "push"),
                patch.object(converge, "publish", return_value={
                    "pr": 7, "url": "https://example/7", "verified": False,
                    "verification_reason": "unverified_email", "superseded": []}),
            ):
                result = self.converge(tree, github, publish_allowed=True, key=Path("/dev/null"))
            self.assertEqual(result["state"], "failed")
            self.assertIn("unverified_email", result["detail"])


class ReportTests(unittest.TestCase):
    def test_a_clean_wave_says_so_in_the_run_summary(self):
        report = {"target": TARGET, "trees": [
            {"repository": "owner/other", "state": "at-target", "detail": "States the target"}]}
        markdown = converge.report_markdown(report, "https://example/run")
        self.assertIn("Nothing is drifting", markdown)
        self.assertIn("owner/other", markdown)

    def test_a_failing_tree_leads_the_report_with_its_renderer_message(self):
        report = {"target": TARGET, "trees": [
            {"repository": "owner/broken", "state": "failed",
             "detail": "vendor_workflows.py --check: Generated workflow drift: x.yml"}]}
        markdown = converge.report_markdown(report, "")
        self.assertIn("Trees the render could not move", markdown)
        self.assertIn("Generated workflow drift", markdown)

    def test_the_verdict_is_one_red_for_the_repositories_that_failed(self):
        report = [{"target": TARGET, "accounts": ["4alvit"], "trees": [
            {"repository": "owner/other", "state": "rendered", "pr": 3,
             "url": "https://example/3", "receipts": {"vendored": "Verified 12 files"}},
            {"repository": "owner/broken", "state": "failed", "detail": "refused"}], "reading": []}]
        github = FakeApi({
            ("POST", "/repos/victron-venus/venus-os-ci-toolkit/issues"):
                (201, {"number": 5}),
        })
        with patch.object(converge, "publish_summary"):
            self.assertEqual(converge.summarise(report, github, "victron-venus/venus-os-ci-toolkit",
                                                "", ("4alvit",)), 1)
        created = [call for call in github.calls if call[0] == "POST"]
        self.assertEqual(len(created), 1)
        self.assertIn("owner/broken", created[0][2]["body"])

    def test_a_clean_run_closes_the_issue_the_failure_opened(self):
        issue = {"number": 12, "body": converge.ISSUE_MARKER + "\n\ntrees"}
        github = FakeApi({("GET", "/repos/victron-venus/venus-os-ci-toolkit/issues"): (200, [issue])})
        report = [{"target": TARGET, "accounts": ["4alvit"], "trees": [
            {"repository": "owner/other", "state": "at-target", "detail": "clean"}], "reading": []}]
        with patch.object(converge, "publish_summary"):
            self.assertEqual(converge.summarise(report, github, "victron-venus/venus-os-ci-toolkit",
                                                "", ("4alvit",)), 0)
        patches = [call for call in github.calls if call[0] == "PATCH"]
        self.assertTrue(patches and patches[0][2]["state"] == "closed")

    def test_a_clean_run_with_no_open_issue_creates_nothing(self):
        github = FakeApi()
        report = [{"target": TARGET, "accounts": ["4alvit"], "trees": [], "reading": []}]
        with patch.object(converge, "publish_summary"):
            self.assertEqual(converge.summarise(report, github, "victron-venus/venus-os-ci-toolkit",
                                                "", ("4alvit",)), 0)
        self.assertEqual([call for call in github.calls if call[0] != "GET"], [])


class SummaryReportPlumbingTests(unittest.TestCase):
    """A report that never arrived is a named failure, not a clean account."""

    def reports(self, accounts):
        return [{"target": TARGET, "accounts": [account], "trees": [], "reading": []}
                for account in accounts]

    def test_a_wave_where_every_account_reported_and_nothing_drifts_is_green(self):
        published = []
        with patch.object(converge, "publish_summary", published.append):
            self.assertEqual(converge.summarise(
                self.reports(converge.ACCOUNTS), FakeApi(), "victron-venus/venus-os-ci-toolkit",
                "", converge.ACCOUNTS), 0)
        self.assertTrue(published and "Nothing is drifting" in published[0])

    def test_a_matrix_job_that_delivered_no_report_is_named_and_publishes_no_verdict(self):
        # The subagent-style failure that reddened the first dispatched wave: the
        # matrix published its pull requests and one job delivered no report. The
        # summary must say which account, and must not publish a wave verdict.
        published = []
        error = io.StringIO()
        with patch.object(converge, "publish_summary", published.append), \
                contextlib.redirect_stderr(error):
            verdict = converge.summarise(self.reports(converge.ACCOUNTS[:3]), FakeApi(),
                                         "victron-venus/venus-os-ci-toolkit", "", converge.ACCOUNTS)
        self.assertEqual(verdict, 1)
        self.assertIn(converge.ACCOUNTS[3], error.getvalue())
        self.assertIn("::error title=No report from " + converge.ACCOUNTS[3], error.getvalue())
        self.assertEqual(published, [])

    def test_a_summary_that_received_nothing_says_whether_the_matrix_failed(self):
        # Two causes, one symptom, and they are different defects: the matrix
        # concluded without writing, or it wrote and the reports did not reach
        # this job. The message must name which, so the reader is not left
        # guessing between a suite and a plumbing fault.
        error = io.StringIO()
        with patch.object(converge, "publish_summary"), contextlib.redirect_stderr(error):
            verdict = converge.summarise([], FakeApi(), "victron-venus/venus-os-ci-toolkit",
                                        "", converge.ACCOUNTS, "failure")
        self.assertEqual(verdict, 1)
        self.assertIn("the render matrix concluded failure", error.getvalue())

    def test_a_summary_that_received_nothing_names_lost_reports_not_a_failed_job(self):
        error = io.StringIO()
        with patch.object(converge, "publish_summary"), contextlib.redirect_stderr(error):
            verdict = converge.summarise([], FakeApi(), "victron-venus/venus-os-ci-toolkit",
                                        "", converge.ACCOUNTS, "success")
        self.assertEqual(verdict, 1)
        self.assertIn("no report reached this job", error.getvalue())
        self.assertNotIn("concluded failure", error.getvalue())

    def test_the_summary_never_touches_the_pull_requests_the_wave_opened(self):
        # The pull requests are the work and the summary is the verdict. A broken
        # verdict must never roll back or hide the work, so this asserts the
        # summary only ever reads pull requests and writes the tracking issue.
        github = FakeApi()
        trees = [{"repository": "4alvit/example", "state": "rendered", "pull_request": 7,
                  "branch": "ci/render-x", "reason": "", "lines": 3, "receipt": ""}]
        reports = [{"target": TARGET, "accounts": list(converge.ACCOUNTS), "trees": trees,
                    "reading": []}]
        with patch.object(converge, "publish_summary"):
            converge.summarise(reports, github, "victron-venus/venus-os-ci-toolkit", "",
                               converge.ACCOUNTS)
        mutating = [(method, path) for method, path, _payload in github.calls
                    if method != "GET" and "/pulls" in path]
        self.assertEqual([], mutating)
        self.assertTrue(all(method in ("GET", "POST", "PATCH") for method, _path, _payload
                            in github.calls))

    def test_every_account_writes_a_report_under_its_own_name(self):
        # Four artifacts carrying one file name merge into one file, so a
        # collection that worked was still discarding three of the four reports.
        import yaml

        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/toolkit-pin-converge.yml").read_text())
        steps = workflow["jobs"]["converge"]["steps"]
        render = next(step for step in steps
                      if "Render every drifting tree" in str(step.get("name")))
        self.assertIn("${{ matrix.account }}", render["env"]["REPORT"])
        upload = next(step for step in steps if "upload-artifact" in str(step.get("uses")))
        self.assertIn("${{ matrix.account }}", upload["with"]["path"])
        collect = " ".join(str(step.get("run", ""))
                           for step in workflow["jobs"]["summary"]["steps"])
        self.assertNotIn("-maxdepth 1", collect)
        self.assertIn("--matrix-result", collect)

    def test_the_expected_accounts_are_the_accounts_the_matrix_renders(self):
        # Two places hold the list: the matrix and the summary's expectation. A
        # wave that renders four accounts and joins three must fail the build, not
        # the reader.
        import yaml

        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/toolkit-pin-converge.yml").read_text())
        expected = [name.strip() for name in workflow["env"]["CONVERGE_ACCOUNTS"].split(",")]
        matrix = workflow["jobs"]["converge"]["strategy"]["matrix"]["account"]
        self.assertEqual(expected, matrix)
        summary_run = " ".join(str(step.get("run", ""))
                               for step in workflow["jobs"]["summary"]["steps"])
        self.assertIn('--expect "$CONVERGE_ACCOUNTS"', summary_run)


class TargetTests(unittest.TestCase):
    def test_a_target_this_checkout_is_not_is_refused(self):
        github = FakeApi({("GET", "/repos/victron-venus/venus-os-ci-toolkit/commits/main"):
                          (200, {"sha": TARGET})})
        with patch.object(converge.source_revision, "current", return_value=OLD):
            with self.assertRaisesRegex(converge.Refused, "a render must be the revision"):
                converge.resolve_target(github, TARGET)

    def test_a_target_that_is_not_a_full_commit_sha_is_refused(self):
        with self.assertRaisesRegex(converge.Refused, "full 40-character commit SHA"):
            converge.resolve_target(FakeApi(), "main")

    def test_a_report_name_is_a_plain_file_name_in_the_temporary_area(self):
        with patch.dict(converge.os.environ, {"RUNNER_TEMP": tempfile.gettempdir()}, clear=False):
            written = converge.report_path("converge-report.json")
            self.assertEqual(written.parent, Path(tempfile.gettempdir()).resolve())
            for rejected in ("../report.json", "/etc/passwd", "report.txt", "a/b.json", ""):
                with self.subTest(rejected), self.assertRaisesRegex(converge.Refused, "plain file name"):
                    converge.report_path(rejected)

    def test_a_signing_key_is_read_from_the_runners_own_temp_and_never_from_an_argument(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.dict(converge.os.environ, {"RUNNER_TEMP": temporary}, clear=False):
                with self.assertRaisesRegex(converge.Refused, "No signing key at"):
                    converge.signing_key(required=True)
                self.assertIsNone(converge.signing_key(required=False))
                key = Path(temporary) / converge.SIGNING_KEY_NAME
                key.write_text("not a key")
                key.chmod(0o600)
                with self.assertRaisesRegex(converge.Refused, "cannot be read"):
                    converge.signing_key(required=True)
                key.unlink()
                made = converge.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)])
                self.assertEqual(made.returncode, 0, made.stderr)
                self.assertEqual(converge.signing_key(required=True), key.resolve())

    def test_a_commit_identity_that_is_not_one_safe_line_is_refused(self):
        github = FakeApi()
        for name, email in (("a\nb", "b@example.com"), ("ok", "not an email"),
                            ("ok", "b@example.com\nfoo")):
            with self.subTest(name=name, email=email), self.assertRaisesRegex(
                    converge.Refused, "single safe line"):
                converge.identity_of(github, name, email)

    def test_the_identity_falls_back_to_the_account_the_token_belongs_to(self):
        github = FakeApi({("GET", "/user"): (200, {"login": "californiantiramisu"})})
        self.assertEqual(converge.identity_of(github, "", ""),
                         ("californiantiramisu (toolkit pin render)",
                          "californiantiramisu@users.noreply.github.com"))


class CensusTests(unittest.TestCase):
    def test_a_user_account_is_read_through_both_readings(self):
        github = FakeApi({
            ("GET", "/orgs/4alvit"): (404, {"message": "Not Found"}),
            ("GET", "/users/4alvit/repos"): (200, [
                {"full_name": "4alvit/public-one", "permissions": {"push": True}}]),
            ("GET", "/user/repos"): (200, [
                {"full_name": "4alvit/private-one", "permissions": {"push": True},
                 "owner": {"login": "4alvit"}},
                {"full_name": "somebody/else", "permissions": {"push": True},
                 "owner": {"login": "somebody"}}]),
        })
        found, reading = converge.census(github, ("4alvit",))
        self.assertEqual(sorted(found), ["4alvit/private-one", "4alvit/public-one"])
        self.assertEqual(found["4alvit/public-one"]["readings"], {"user"})
        self.assertEqual(found["4alvit/private-one"]["readings"], {"affiliations"})
        self.assertEqual([row["account"] for row in reading], ["4alvit", "affiliations"])

    def test_an_owner_this_token_cannot_read_is_a_failure_with_its_status(self):
        github = FakeApi({("GET", "/orgs/victron-venus"): (403, {"message": "Forbidden"}),
                          ("GET", "/user/repos"): (200, [])})
        with patch.object(converge, "ROSTER", "no-such-roster.json"):
            report = converge.wave(github, ("victron-venus",), TARGET,
                                   Path(tempfile.gettempdir()), "token", ("n", "e@x"), None,
                                   False, False, "")
        failure = next(tree for tree in report["trees"] if tree["repository"] == "victron-venus")
        self.assertEqual(failure["state"], "failed")
        self.assertIn("HTTP 403", failure["detail"])


class DeclaredRevisionTests(unittest.TestCase):
    def test_the_converger_reads_pins_with_the_renderers_own_readers(self):
        # A pin class the renderer learns to see must be a class this command
        # moves, so the discovery path is shared rather than re-implemented.
        self.assertIs(converge.install_release.workflow_pins, install_release.workflow_pins)


class WorkflowDependencyTests(unittest.TestCase):
    """Every job that runs the converger installs the stack it imports."""

    def test_each_job_running_the_converger_installs_its_locked_dependencies(self):
        # The summary job opens no branch and renders no tree, and it still runs
        # this program: importing it loads the renderer's YAML stack. A job left
        # without the requirements fails on `No module named 'yaml'` after the
        # matrix has already published the wave, which is a run that did its work
        # and reported none of it.
        import yaml

        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/toolkit-pin-converge.yml").read_text())
        running = {name: job for name, job in workflow["jobs"].items()
                   if any("converge_toolkit_pins.py" in str(step.get("run", ""))
                          for step in job.get("steps", []))}
        self.assertEqual(sorted(running), ["converge", "summary"])
        for name, job in running.items():
            commands = [str(step.get("run", "")) for step in job.get("steps", [])]
            self.assertTrue(any(".github/requirements-generator.txt" in command
                                and "--require-hashes" in command for command in commands),
                            name + " runs the converger without installing its dependencies")


if __name__ == "__main__":
    unittest.main()
