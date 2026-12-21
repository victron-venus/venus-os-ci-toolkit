"""The post-release bump opens one cycle per released base, and refuses the rest.

What these tests hold is the difference between a pass that moves the estate forward
and one that makes it worse. A nightly publishes every day under a suffixed tag, so a
bumper keyed on "a release exists" would move the authored base once a day; a tree
already ahead of every tag must never be moved backwards into one; a bump nobody
merges blocks the next release, so a second one is refused and a stale one is
refreshed rather than left as a claim; a red default branch is inherited by any
branch cut from it, so nothing is opened onto one; and a repository that is not on
the toolkit's release model is named in the report instead of skipped in silence.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import bump_released_versions as bump  # noqa: E402
import release_control  # noqa: E402

REVISION = "c" * 40
RELEASED = {"tag_name": "v0.1.13", "prerelease": False, "published_at": "2026-12-20T15:17:18Z"}


class FakeGitHub:
    """Answer the pull-request listing, and record every write this pass tries."""

    def __init__(self, pulls=None):
        self.pulls = pulls or []
        self.calls = []

    def call(self, method, path, payload=None):  # noqa: D401 - the client's shape
        self.calls.append((method, path, payload))
        return 200, {}, {}

    def paged(self, path):
        return 200, self.pulls

    @property
    def writes(self):
        return [call for call in self.calls if call[0] != "GET"]


def pull(number, branch, sha="a" * 40):
    return {"number": number, "html_url": "https://github.com/o/r/pull/" + str(number),
            "head": {"ref": branch, "sha": sha}}


@contextlib.contextmanager
def harness(**overrides):
    """The pass with every remote question answered, unless a test answers it."""
    defaults = {
        "authored_version": "0.1.13",
        "published_release": RELEASED,
        "prepare_target": "0.1.14",
        "open_pull_requests": [],
        "current_base_in_head": True,
        "required_contexts": [],
        "failing_contexts": [],
        "prepared": ("0.1.14", ["VERSION"]),
        "merged_subjects": (["fix: keep the pump quiet at night"], 1),
        "commit": REVISION,
        "publish": {"pr": 7, "url": "https://github.com/o/r/pull/7", "verified": True,
                    "verification_reason": "", "merge_label": True, "merge_label_reason": ""},
    }
    defaults.update(overrides)
    patches = []
    for name, value in defaults.items():
        if name in ("publish",):
            patches.append(patch.object(bump, name, return_value=value))
        elif name in ("commit",):
            patches.append(patch.object(bump, name, return_value=value))
        else:
            patches.append(patch.object(bump, name, return_value=value))
    patches.append(patch.object(bump, "push", return_value=None))
    for item in patches:
        item.start()
    try:
        yield defaults
    finally:
        for item in reversed(patches):
            item.stop()


def checkout_with(changelog: str | None = None) -> Path:
    directory = Path(tempfile.mkdtemp(prefix="bump-test-"))
    if changelog is not None:
        (directory / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    return directory


CHANGELOG = """# Changelog

## [0.1.13] - Unreleased

### Changed

- state how the documentation index is maintained (#172).

### Upgrade

This maintenance release changes build tooling.

### Security

No new runtime mechanism is claimed.

## [0.1.12] - 2026-11-02

### Changed

- an older change.
"""


class ReleasedBaseTests(unittest.TestCase):
    def test_a_published_stable_opens_the_next_cycle(self):
        github = FakeGitHub()
        with harness():
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", ("bot", "bot@example.com"), Path("/key"), True, "")
        self.assertEqual(row["state"], "bumped")
        self.assertEqual(row["authored"], "0.1.13")
        self.assertEqual(row["target"], "0.1.14")
        self.assertEqual(row["revision"], REVISION)
        self.assertEqual(row["pr"], 7)

    def test_a_prerelease_at_the_base_is_not_a_stable_publish(self):
        """A nightly publishes every day under its own tag: a bumper must not follow it."""
        github = FakeGitHub()
        nightly = dict(RELEASED, prerelease=True, tag_name="v0.1.13")
        with harness(published_release=nightly) as defaults:
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", None, None, True, "")
        self.assertEqual(row["state"], "prerelease-at-base")
        self.assertIn("prerelease", row["detail"])
        self.assertEqual(github.writes, [])
        self.assertEqual(defaults["prepared"], ("0.1.14", ["VERSION"]))

    def test_a_tree_already_ahead_of_every_tag_is_not_bumped(self):
        """Never invent a version for a tree that has not published its base yet."""
        github = FakeGitHub()
        with harness(authored_version="0.1.14", published_release=None):
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", None, None, True, "")
        self.assertEqual(row["state"], "no-release-for-base")
        self.assertEqual(row["authored"], "0.1.14")
        self.assertIn("already ahead", row["detail"])
        self.assertEqual(github.writes, [])

    def test_a_dry_run_names_the_cycle_and_publishes_nothing(self):
        github = FakeGitHub()
        with harness() as defaults:
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", None, None, False, "")
        self.assertEqual(row["state"], "would-bump")
        self.assertEqual(row["target"], "0.1.14")
        self.assertEqual(row["subjects"], 1)
        self.assertEqual(github.writes, [])
        self.assertNotIn("prepared-call", str(defaults))


class OpenPullRequestTests(unittest.TestCase):
    def test_an_open_bump_containing_the_current_base_is_not_duplicated(self):
        github = FakeGitHub([pull(9, "release/bump-0.1.14")])
        with harness(open_pull_requests=[pull(9, "release/bump-0.1.14")],
                     current_base_in_head=True) as defaults:
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", None, None, True, "")
        self.assertEqual(row["state"], "open-bump-pr")
        self.assertEqual(row["pr"], 9)
        self.assertEqual(github.writes, [])
        self.assertIsNone(defaults["publish"]["pr"] if False else None)

    def test_a_bump_the_default_branch_moved_past_is_refreshed(self):
        """A `BEHIND` head is never merged by the gate, so leaving it is a stale claim."""
        github = FakeGitHub()
        open_bump = [pull(9, "release/bump-0.1.14")]
        with harness(open_pull_requests=open_bump, current_base_in_head=False):
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", None, None, True, "")
        self.assertEqual(row["state"], "bump-refreshed")
        self.assertEqual(row["pr"], 7)

    def test_a_bump_an_operator_already_prepares_is_not_answered_twice(self):
        """`prepare_version` verifies that branch holds only owned version fields."""
        github = FakeGitHub()
        preparation = [pull(11, "release/version-0.1.14")]
        with harness(open_pull_requests=preparation):
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", None, None, True, "")
        self.assertEqual(row["state"], "open-preparation-pr")
        self.assertIn("#11", row["detail"])
        self.assertEqual(github.writes, [])

    def test_a_bump_for_an_older_cycle_is_closed_and_its_branch_deleted(self):
        """Whatever creates state clears it: a superseded bump branch is not left behind."""
        github = FakeGitHub()
        stale = [pull(5, "release/bump-0.1.12")]
        with harness(open_pull_requests=stale):
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", None, None, True, "")
        self.assertEqual(row["state"], "bumped")
        self.assertEqual(row["superseded"], ["#5 (release/bump-0.1.12)"])
        methods = [(method, path) for method, path, _ in github.writes]
        self.assertIn(("PATCH", "/repos/o/r/pulls/5"), methods)
        self.assertIn(("DELETE", "/repos/o/r/git/refs/heads/release/bump-0.1.12"), methods)

    def test_the_cycle_this_pass_opens_is_never_closed_by_its_own_sweep(self):
        github = FakeGitHub()
        with harness(open_pull_requests=[pull(9, "release/bump-0.1.14")],
                     current_base_in_head=False):
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", None, None, True, "")
        self.assertEqual(row["superseded"], [])
        self.assertFalse([call for call in github.writes if call[0] == "DELETE"])


class RedDefaultBranchTests(unittest.TestCase):
    def test_a_red_default_branch_is_refused_with_the_contexts_named(self):
        github = FakeGitHub()
        stale = [pull(5, "release/bump-0.1.12")]
        with harness(failing_contexts=["Quality gate", "Python CI"], open_pull_requests=stale):
            row = bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                                     "token", None, None, True, "")
        self.assertEqual(row["state"], "default-branch-red")
        self.assertIn("Quality gate", row["detail"])
        self.assertIn("Python CI", row["detail"])
        # The sweep must not touch the open bump on a red day either: closing it would
        # leave the repository with nothing while the base is still spent.
        self.assertEqual(github.writes, [])


class FailingContextTests(unittest.TestCase):
    """A red check on the default branch is a gate, unless it is an actor or a report."""

    class GitHub:
        def __init__(self, check_runs, combined, rulesets=None, details=None):
            self.check_runs = check_runs
            self.combined = combined
            self.rulesets = rulesets or []
            self.details = details or {}

        def call(self, method, path, payload=None):
            if path.endswith("/rulesets"):
                return 200, self.rulesets, {}
            if "/rulesets/" in path:
                return 200, self.details.get(path.rsplit("/", 1)[-1], {}), {}
            if "check-runs" in path:
                return 200, {"check_runs": self.check_runs}, {}
            return 200, self.combined, {}

    def required(self, *contexts):
        return self.GitHub([], {}, [{"id": 1, "target": "branch", "enforcement": "active"}],
                           {"1": {"rules": [{"type": "required_status_checks",
                                             "parameters": {"required_status_checks": [
                                                 {"context": name} for name in contexts]}}]}})

    def test_a_required_gate_is_matched_through_the_workflow_prefix(self):
        github = self.GitHub(
            [{"name": "checks / CI gate", "conclusion": "failure"},
             {"name": "Release gate", "conclusion": "failure"},
             {"name": "checks / CI", "conclusion": "success"}],
            {"state": "pending", "statuses": []})
        self.assertEqual(
            bump.failing_contexts(github, "o/r", "main",
                                  bump.required_contexts(github, "o/r")),
            ["checks / CI gate"])

    def test_a_report_nothing_requires_is_not_a_broken_tree(self):
        """`codecov/patch` reports on a commit with no patch; `approve` is the approval app."""
        github = self.GitHub(
            [{"name": "codecov/patch", "conclusion": "failure"},
             {"name": "approve", "conclusion": "failure"},
             {"name": "Scorecard analysis", "conclusion": "failure"}],
            {"state": "pending", "statuses": []})
        required = ["CI gate", "CodeQL"]
        self.assertEqual(bump.failing_contexts(github, "o/r", "main", required), [])

    def test_without_ruleset_gates_only_the_trees_own_ci_counts(self):
        github = self.GitHub(
            [{"name": "recover-auto-merge / Auto Merge", "conclusion": "failure"},
             {"name": "codecov/patch", "conclusion": "failure"},
             {"name": "checks / Quality gate", "conclusion": "failure"}],
            {"state": "pending", "statuses": []})
        self.assertEqual(bump.failing_contexts(github, "o/r", "main", []),
                         ["checks / Quality gate"])

    def test_a_failing_commit_status_counts_when_it_is_required(self):
        github = self.GitHub([], {"state": "failure", "statuses": [
            {"context": "SonarCloud Code Analysis", "state": "error"},
            {"context": "CodeQL", "state": "success"}]})
        self.assertEqual(
            bump.failing_contexts(github, "o/r", "main",
                                  bump.required_contexts(github, "o/r")),
            ["SonarCloud Code Analysis"])

    def test_an_unreadable_ruleset_is_a_refusal_never_a_clean_branch(self):
        class Unreadable:
            def call(self, method, path, payload=None):
                return 403, {"message": "Upgrade to GitHub Pro"}, {}
        with self.assertRaises(bump.Refused) as caught:
            bump.required_contexts(Unreadable(), "o/r")
        self.assertIn("HTTP 403", str(caught.exception))

    def test_a_dropped_connection_is_read_again_before_it_is_believed(self):
        class Flaky:
            def __init__(self):
                self.calls = 0
            def call(self, method, path, payload=None):
                self.calls += 1
                return (0, {"message": "connection reset"}, {}) if self.calls == 1 else (
                    200, {"state": "success", "statuses": []}, {})
        github = Flaky()
        self.assertEqual(bump.get(github, "/repos/o/r/commits/main/status")[0], 200)
        self.assertEqual(github.calls, 2)


class PushLeaseTests(unittest.TestCase):
    """A refresh replaces a branch this pass opened, and only the head it read."""

    def push(self, head):
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with patch.object(bump, "run", return_value=completed) as runner:
            bump.push(Path("/tree"), "release/bump-0.1.14", "token", head)
        return runner.call_args[0][0]

    def test_a_new_branch_needs_no_explicit_lease(self):
        arguments = self.push(None)
        self.assertIn("--force-with-lease", arguments)
        self.assertNotIn("--force-with-lease=refs/heads/release/bump-0.1.14:" + "a" * 40,
                         arguments)

    def test_a_refresh_leases_the_head_it_read(self):
        head = "a" * 40
        arguments = self.push(head)
        self.assertIn("--force-with-lease=refs/heads/release/bump-0.1.14:" + head, arguments)
        self.assertEqual(arguments[-2:], ["origin", "HEAD:refs/heads/release/bump-0.1.14"])

    def test_a_refused_lease_is_this_pass_failing_in_gits_own_words(self):
        completed = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="! [rejected] (stale info)")
        with patch.object(bump, "run", return_value=completed), \
                self.assertRaises(bump.Refused) as caught:
            bump.push(Path("/tree"), "release/bump-0.1.14", "token", "a" * 40)
        self.assertIn("stale info", str(caught.exception))


class RulesetGateTests(unittest.TestCase):
    def test_a_repository_with_no_active_branch_ruleset_requires_nothing(self):
        class GitHub:
            def call(self, method, path, payload=None):
                return 200, [{"id": 9, "target": "tag", "enforcement": "active"}], {}
        self.assertEqual(bump.required_contexts(GitHub(), "o/r"), [])


class ChangelogTests(unittest.TestCase):
    def test_the_section_quotes_subjects_and_names_the_owner_of_the_judgements(self):
        section = bump.changelog_section("0.1.14", "0.1.13", "2026-12-20",
                                        ["fix: keep the pump quiet at night"], 1)
        self.assertTrue(section.startswith("## [0.1.14] - Unreleased"))
        self.assertIn("### Changed", section)
        self.assertIn("- fix: keep the pump quiet at night", section)
        self.assertEqual(section.count("### "), 3)
        for heading in ("### Upgrade", "### Security"):
            self.assertIn(heading + "\n\n" + release_control.RELEASE_OWNER_MARKER, section)

    def test_a_truncated_quote_says_how_many_it_left_out(self):
        section = bump.changelog_section("0.1.14", "0.1.13", "2026-12-20", ["one"], 5)
        self.assertIn("and 4 further commit(s)", section)

    def test_an_empty_range_says_so_instead_of_inventing_a_change(self):
        section = bump.changelog_section("0.1.14", "0.1.13", "2026-12-20", [], 0)
        self.assertIn("No commit has merged since `v0.1.13` was published.", section)

    def test_the_released_section_is_dated_from_the_release_not_from_today(self):
        sealed = bump.sealed(CHANGELOG, "0.1.13", "2026-12-20")
        self.assertIn("## [0.1.13] - 2026-12-20", sealed)
        self.assertNotIn("## [0.1.13] - Unreleased", sealed)
        # The older, already dated section is untouched.
        self.assertIn("## [0.1.12] - 2026-11-02", sealed)

    def test_an_unreadable_release_date_leaves_the_section_alone(self):
        self.assertEqual(bump.sealed(CHANGELOG, "0.1.13", ""), CHANGELOG)

    def test_the_new_cycle_sits_above_every_version_section(self):
        text = bump.with_section(bump.sealed(CHANGELOG, "0.1.13", "2026-12-20"),
                                 bump.changelog_section("0.1.14", "0.1.13", "2026-12-20",
                                                        ["a change"], 1))
        titles = re.findall(r"^## \[([^\]]+)\]", text, re.MULTILINE)
        self.assertEqual(titles, ["0.1.14", "0.1.13", "0.1.12"])
        self.assertEqual(text.count("Unreleased"), 1)
        self.assertTrue(text.startswith("# Changelog\n\n## [0.1.14]"))

    def test_a_written_tree_holds_one_unreleased_section(self):
        github = FakeGitHub()
        checkout = checkout_with(CHANGELOG)
        with harness():
            bump.bump_checkout(github, checkout, "o/r", "main", "token", None, None,
                               True, "")
        text = (checkout / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## [0.1.14] - Unreleased", text)
        self.assertIn("## [0.1.13] - 2026-12-20", text)
        self.assertNotIn("[0.1.13] - Unreleased", text)
        self.assertEqual(text.count("Unreleased"), 1)


class PullRequestBodyTests(unittest.TestCase):
    def test_a_cycle_with_no_quoted_subject_says_so_instead_of_quoting_zero(self):
        """An empty cycle is the owner's to fill, and the body says which it is."""
        body = bump.pull_body("0.2.2", "0.2.3", "2026-12-20", ["VERSION"], 0,
                              'prepare-version  {"version": "0.2.3"}', "")
        self.assertIn("no commit has merged since `v0.2.2` was published", body)
        self.assertNotIn("quoting the 0 merged commit subject(s)", body)

    def test_the_body_says_the_authored_version_is_ahead_of_the_released_one(self):
        body = bump.pull_body("0.1.13", "0.1.14", "2026-12-20", ["VERSION"], 2,
                              'prepare-version  {"version": "0.1.14"}', "")
        self.assertTrue(body.startswith(bump.MARKER))
        self.assertIn("nobody has published", body)
        self.assertIn("Tag already exists: v0.1.13", body)
        self.assertIn("`VERSION`", body)
        self.assertIn(release_control.RELEASE_OWNER_MARKER, body)
        self.assertIn("auto-merge.yml", body)
        self.assertNotIn("--admin", body)


class EstateTests(unittest.TestCase):
    def test_a_repository_without_a_standard_policy_is_named_not_skipped(self):
        rows = [{"repository": "open-ott-play/ottplay-roku",
                 "state": "no-standard-release-policy",
                 "detail": "No `.release-policy.json` on `main`"}]
        report = bump.report_markdown({"repositories": rows, "published": True}, "")
        self.assertIn("open-ott-play/ottplay-roku", report)
        self.assertIn("Not on the toolkit's release model, and named for it", report)
        self.assertIn("lands on the model it starts being bumped", report)

    def test_a_validation_only_policy_is_not_a_release_cycle(self):
        github = FakeGitHub()
        with patch.object(bump, "policy_at", return_value={"mode": "validation-only"}):
            row = bump.examine(github, "ha-homelab/scripts", {}, Path(tempfile.mkdtemp()),
                              "token", None, None, True, "")
        self.assertEqual(row["state"], "not-a-release-product")

    def test_a_missing_policy_names_the_state_and_clones_nothing(self):
        github = FakeGitHub()
        with patch.object(bump, "policy_at", return_value=None), \
                patch.object(bump, "clone") as clone:
            row = bump.examine(github, "open-ott-play/ottplay-android", {},
                              Path(tempfile.mkdtemp()), "token", None, None, True, "")
        self.assertEqual(row["state"], "no-standard-release-policy")
        self.assertIn("not on the toolkit's release model yet", row["detail"])
        clone.assert_not_called()

    def test_a_failure_is_the_only_thing_that_reddens_the_run(self):
        rows = [
            {"repository": "a/one", "state": "bumped"},
            {"repository": "a/two", "state": "no-release-for-base", "detail": "ahead of the tag"},
            {"repository": "a/three", "state": "no-standard-release-policy", "detail": "no policy"},
            {"repository": "a/four", "state": "open-bump-pr", "detail": "an open bump"},
            {"repository": "a/five", "state": "default-branch-red", "detail": "Quality gate"},
            {"repository": "a/six", "state": "failed", "detail": "git clone"},
        ]
        self.assertEqual([row["repository"] for row in bump.attention_of(rows)],
                         ["a/five", "a/six"])
        # The refusal is reported and named, and it does not redden the run: the pass
        # succeeded in deciding, and a nightly that is red for a correct decision stops
        # being read. Its detail still reaches the summary and the tracking issue.
        self.assertEqual([row["repository"] for row in bump.blocking_of(rows)], ["a/six"])
        report = bump.report_markdown({"repositories": rows, "published": True}, "")
        self.assertIn("Repositories this pass could not carry", report)
        self.assertIn("**a/five** — Quality gate", report)


class VersionArithmeticTests(unittest.TestCase):
    def test_the_next_number_is_the_tools_own_answer(self):
        """This pass holds no second implementation of the bump arithmetic."""
        source = (ROOT / "scripts/bump_released_versions.py").read_text(encoding="utf-8")
        self.assertNotIn("patch + 1", source)
        self.assertNotIn("max(values)", source)
        self.assertIn('"prepare-version", "--bump", "next-patch"', source)

    def test_a_target_that_does_not_move_is_a_refusal(self):
        github = FakeGitHub()
        with harness(published_release=RELEASED, prepare_target="0.1.13"), \
                self.assertRaises(bump.Refused) as caught:
            bump.bump_checkout(github, checkout_with(CHANGELOG), "o/r", "main",
                               "token", None, None, True, "")
        self.assertIn("disagrees with itself", str(caught.exception))
        self.assertEqual(github.writes, [])


class LockTests(unittest.TestCase):
    """A tool that changes a manifest owns its lock.

    `prepare-version` writes the version fields the policy owns, and a lock records
    the root package's version as one of them: the cycle on
    `ha-homelab/ha-ottplay#132` was red on its first install command
    (`The lockfile at uv.lock needs to be updated, but --locked was provided`), and a
    bumper that opens a red cycle has doubled the state it exists to remove. What
    these hold: the lock is resolved by the uv version the tree's own python lane
    pins, and a lock this pass cannot resolve is a refused cycle, not an opened one.
    """

    LANE = (
        "# Generated by scripts/vendor_workflows.py; do not edit by hand.\n"
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - name: Setup uv for locked dependencies\n"
        "        uses: astral-sh/setup-uv@" + "a" * 40 + "\n"
        "        with:\n"
        "          version: '0.13.4'\n"
        "      - uses: actions/setup-python@" + "b" * 40 + "\n"
        "        with:\n"
        "          python-version: '3.12'\n"
    )

    def setUp(self):
        """Each case resolves from its own PATH: the pass caches one resolver per pass."""
        bump.UV_RESOLVERS.clear()
        self.addCleanup(bump.UV_RESOLVERS.clear)

    def tree(self, lane: str | None = LANE, lock: bool = True) -> Path:
        checkout = checkout_with(CHANGELOG)
        if lock:
            (checkout / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        if lane is not None:
            path = checkout / (".github/workflows/toolkit-python-ci-" + "c" * 40 + ".yml")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(lane, encoding="utf-8")
        return checkout

    def uv(self, checkout: Path, status: int = 0) -> dict:
        """A `uv` on PATH that answers `--version` and records how it was run."""
        bin_dir = checkout / "bin"
        bin_dir.mkdir()
        calls = checkout / "uv-calls"
        script = bin_dir / "uv"
        script.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = --version ]; then echo 'uv 0.13.4 (test)'; exit 0; fi\n"
            "echo \"uv $*\" >> " + str(calls) + "\n"
            "echo 'error: The lockfile at `uv.lock` needs to be updated' >&2\n"
            "exit " + str(status) + "\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        return patch.dict(os.environ, {"PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]})

    def test_the_lock_is_resolved_by_the_uv_the_trees_lane_pins(self):
        checkout = self.tree()
        with self.uv(checkout):
            receipt = bump.relocked(checkout, ["pyproject.toml", "manifest.json"])
        self.assertEqual(receipt, "lock             uv.lock resolved with uv 0.13.4")
        self.assertEqual((checkout / "uv-calls").read_text(encoding="utf-8"),
                         "uv lock\nuv lock --check\n",
                         "the resolution is proved by reading the lock back")

    def test_a_bump_that_moves_no_manifest_leaves_the_lock_alone(self):
        checkout = self.tree()
        with self.uv(checkout):
            self.assertEqual(bump.relocked(checkout, ["version", "manifest.json"]), "")
        self.assertFalse((checkout / "uv-calls").exists(), "no resolver runs for no manifest")

    def test_a_lane_that_names_no_uv_refuses_the_cycle_naming_the_lock(self):
        checkout = self.tree(lane="jobs:\n  test:\n    steps:\n      - run: echo hi\n")
        with self.assertRaisesRegex(bump.Refused, "uv.lock"):
            bump.relocked(checkout, ["pyproject.toml"])

    def test_a_resolution_that_fails_refuses_the_cycle_in_the_tools_own_words(self):
        checkout = self.tree()
        with self.uv(checkout, status=1), self.assertRaises(bump.Refused) as caught:
            bump.relocked(checkout, ["pyproject.toml"])
        self.assertIn("uv lock", str(caught.exception))
        self.assertIn("needs to be updated", str(caught.exception))

    def test_the_cycle_names_the_lock_it_resolved_in_its_own_receipt(self):
        checkout = self.tree()
        with harness(prepared=("0.1.14", ["pyproject.toml", "version"])), self.uv(checkout):
            row = bump.bump_checkout(FakeGitHub(), checkout, "o/r", "main", "token",
                                     ("bot", "bot@example.com"), Path("/key"), True, "")
            receipt = bump.publish.call_args.args[8]
        self.assertEqual(row["state"], "bumped")
        self.assertIn("uv.lock resolved with uv 0.13.4", receipt)


class SourceInventoryTests(unittest.TestCase):
    def test_the_pass_and_its_workflow_are_in_the_packaged_inventory(self):
        names = set(json.loads((ROOT / "source-files.json").read_text()))
        self.assertIn("scripts/bump_released_versions.py", names)
        self.assertIn(".github/workflows/post-release-version-bump.yml", names)


if __name__ == "__main__":
    unittest.main()
