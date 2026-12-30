"""The converger moves every toolkit pin class, and never publishes a tree it cannot prove.

Two properties are load-bearing and are what these tests hold: a pin site the
renderer can read is a pin site this command moves, and a tree whose checks fail
is named and left alone - never committed, never pushed, never given an empty
pull request.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import converge_toolkit_pins as converge  # noqa: E402
import install_release  # noqa: E402
import vendor_workflows  # noqa: E402

TARGET = "b" * 40
OLD = "a" * 40

PRINTED = io.StringIO()


def summarise(*arguments, _sink=None, **keywords):
    """Join a matrix of reports with the join's own output contained.

    `converge.summarise` prints GitHub workflow commands when the wave did not
    converge, and the runner parses those from whatever writes to the step's stdout:
    a test that asserts the refusal must not hand the run a `::error::` annotation of
    its own fabrication. The text stays readable in `PRINTED`, or in the `_sink` a
    test supplies so it can assert the refusal is still emitted.
    """
    sink = PRINTED if _sink is None else _sink
    sink.seek(0)
    sink.truncate()
    with contextlib.redirect_stdout(sink):
        return converge.summarise(*arguments, **keywords)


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
DELIVERY = (
    "jobs:\n"
    "  deliver:\n"
    "    uses: victron-venus/venus-os-ci-toolkit/"
    ".github/workflows/vendor-update.yml@" + OLD + "\n"
    "    with:\n"
    "      toolkit-revision: '" + TARGET + "'\n"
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


# The shape GitHub answers for a commit, reduced to what this pass reads: recorded
# from `repos/victron-venus/inverter-climate/commits/0dc318cfd0` on 2026-12-18. The
# verification sits under `commit`, and there is nothing at the top level - which is
# why every signed render of run 50214468825 was reported unverified.
COMMIT_READ = {
    "sha": "0dc318cfd0a0033aa0d34c5bb241cc869c8aba80",
    "commit": {
        "message": "ci: render the toolkit pin at 5dbab6f5\n",
        "verification": {
            "verified": True,
            "reason": "valid",
            "signature": "-----BEGIN SSH SIGNATURE-----\nsSHJ...\n-----END SSH SIGNATURE-----",
            "payload": "tree fe5c970baac6ed24e58ab03cfcf152f0be21b2a5\n",
            "verified_at": "2026-12-18T03:07:36Z",
        },
    },
}


class FakeApi:
    """A GitHub that answers from a table and records every call it was given."""

    def __init__(self, answers=None):
        self.answers = answers or {}
        self.calls = []

    def call(self, method, path, payload=None, **_options):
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

    def test_a_with_input_naming_a_revision_is_a_stated_revision(self):
        """A delivery job's `toolkit-revision` names a revision the `uses:` scan misses.

        `open-ott-play/ottplay-core` called `vendor-update.yml@cb4d137b` while its
        `toolkit-revision:` input still said `d1dcd6a9`, and the tree's own
        contracts test demands the two agree: the input is a statement about which
        toolkit qualified the payload, so a wave that moves the call has to move it
        too, and the reader has to be able to see it at all.
        """
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/core.yml", DELIVERY)
            self.assertEqual(
                converge.stated_revisions(tree.root),
                {OLD, TARGET},
            )
            self.assertEqual(
                install_release.workflow_pin_sites(tree.root),
                {OLD: ["core.yml"], TARGET: ["core.yml"]},
            )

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

    def test_a_delivery_call_and_its_revision_input_move_together(self):
        """The call and the `toolkit-revision` it hands over are one statement."""
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/core.yml",
                       DELIVERY.replace(TARGET, "c" * 40))
            changed = converge.retarget(tree.root, TARGET, converge.stated_revisions(tree.root))
            self.assertEqual(changed, [".github/workflows/core.yml"])
            text = tree.read(".github/workflows/core.yml")
            self.assertIn("vendor-update.yml@" + TARGET, text)
            self.assertIn("toolkit-revision: '" + TARGET + "'", text)
            self.assertEqual(converge.stated_revisions(tree.root), {TARGET})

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

    def test_a_retargeted_pin_moves_its_version_comment_with_it(self):
        """The comment beside a pin is read by a machine, so it names the new revision.

        Substituting the SHA alone left `# v0.1.20-beta.187` beside a newer commit:
        a comment claiming a release the pin is not, which is `#957`'s branch defect
        arriving one wave later with a version instead.
        """
        caller = ("jobs:\n  approve:\n    uses: victron-venus/venus-os-ci-toolkit/"
                  ".github/workflows/auto-approve-reusable.yml@" + OLD
                  + "  # v0.1.19\n")
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", caller)
            converge.retarget(tree.root, TARGET, {OLD})
            text = tree.read(".github/workflows/ci.yml")
            self.assertIn("@" + TARGET + "  # v" + converge.source_revision.version_string(
                converge.TOOLKIT_ROOT), text)
            self.assertNotIn("v0.1.19", text)

    def test_a_retargeted_pin_names_the_release_its_target_is_tagged_with(self):
        tagged = subprocess.run(
            ["git", "-C", str(converge.TOOLKIT_ROOT), "rev-parse", "v0.1.20-beta.187^{commit}"],
            capture_output=True, text=True, check=False)
        if tagged.returncode != 0:
            self.skipTest("this checkout does not carry the v0.1.20-beta.187 tag")
        release = tagged.stdout.strip()
        caller = ("jobs:\n  approve:\n    uses: victron-venus/venus-os-ci-toolkit/"
                  ".github/workflows/auto-approve-reusable.yml@" + OLD + " # v0.1.20\n")
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", caller)
            converge.retarget(tree.root, release, {OLD})
            self.assertIn("@" + release + " # v0.1.20-beta.187",
                          tree.read(".github/workflows/ci.yml"))

    def test_a_pin_comment_that_cannot_be_derived_refuses_the_line_by_name(self):
        """A refusal at wave time is visible; a plausible comment is not."""
        caller = ("jobs:\n  approve:\n    uses: victron-venus/venus-os-ci-toolkit/"
                  ".github/workflows/auto-approve-reusable.yml@" + OLD + "  # v0.1.19\n")
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", caller)
            with patch.object(converge.source_revision, "comment", return_value=None):
                with self.assertRaisesRegex(ValueError, r"\.github/workflows/ci\.yml: a pin"
                                            r" at line 3 carries a version comment"):
                    converge.retarget(tree.root, TARGET, {OLD})
            self.assertEqual(tree.read(".github/workflows/ci.yml"), caller)

    def test_a_pin_with_no_comment_is_not_given_one(self):
        """The pass moves what a tree states; it does not invent a comment for it."""
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            converge.retarget(tree.root, TARGET, {OLD})
            self.assertEqual(tree.read(".github/workflows/ci.yml"),
                             CALLER.replace(OLD, TARGET))


class PinnedDigestTableTests(unittest.TestCase):
    """A table records bytes, so a pin moves through it by being derived again.

    `ha-homelab/home-assistant-private` pins the merger remotely and keeps its
    digest in `.github/scripts/`, which makes the table the only record of the
    bytes that workflow published. Substituting a revision there gives every
    historical entry one key while the digests stay with the revisions they were
    read from, and the consumer's own guard reports the pinned source as changed.
    """

    SOURCE = ".github/workflows/auto-merge.yml"
    TABLE = ".github/scripts/test_renovate_merge_base.py"

    def git(self, repository: Path, *arguments: str) -> str:
        return subprocess.run(["git", "-C", str(repository), *arguments], check=True,
                              capture_output=True, text=True).stdout.strip()

    def toolkit(self, root: Path) -> tuple[Path, list[str]]:
        """A toolkit checkout with one workflow published at three revisions."""
        repository = root / "toolkit"
        (repository / self.SOURCE).parent.mkdir(parents=True)
        self.git(repository, "init", "--quiet")
        revisions = []
        for index in range(3):
            (repository / self.SOURCE).write_text(
                "on: {workflow_call: {}}\njobs:\n  merge:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: echo revision-" + str(index) + "\n")
            self.git(repository, "add", ".")
            self.git(repository, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                     "commit", "--quiet", "-m", "revision " + str(index))
            revisions.append(self.git(repository, "rev-parse", "HEAD"))
        return repository, revisions

    def digest(self, repository: Path, revision: str) -> str:
        return hashlib.sha256(subprocess.run(
            ["git", "-C", str(repository), "show", f"{revision}:{self.SOURCE}"],
            check=True, capture_output=True).stdout).hexdigest()

    def table(self, tree: Tree, entries: list[tuple[str, str]]) -> None:
        body = "".join(f'    "{key}": (\n        "{value}"\n    ),\n' for key, value in entries)
        tree.write(self.TABLE,
                   '"""Execute the merger from the revision the caller pins."""\n\n'
                   f'SOURCE_PATH = "{self.SOURCE}"\n\n'
                   f"PINNED_SOURCE_HASHES = {{\n{body}}}\n\n\n"
                   "def expected_digest(pin):\n    return PINNED_SOURCE_HASHES[pin]\n")

    def recorded(self, tree: Tree) -> list[tuple[str, str]]:
        block = converge.vendor_workflows.TABLE_BLOCK.search(tree.read(self.TABLE))
        return converge.vendor_workflows.table_entries(block.group(1), self.TABLE)

    def caller(self, tree: Tree, name: str, revision: str) -> None:
        tree.write(".github/workflows/" + name,
                   "on: push\njobs:\n  merge:\n    uses: victron-venus/"
                   "venus-os-ci-toolkit/" + self.SOURCE + "@" + revision + "\n")

    def test_a_pin_moves_into_the_table_with_the_digest_of_its_own_revision(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree, repository, (first, second, target) = Tree(root), *self.toolkit(root)
            self.table(tree, [(first, self.digest(repository, first)),
                              (second, self.digest(repository, second))])
            self.caller(tree, "auto-merge.yml", first)
            self.caller(tree, "release.yml", second)
            with patch.object(converge, "TOOLKIT_ROOT", repository):
                changed = converge.retarget(tree.root, target,
                                            converge.stated_revisions(tree.root))
            self.assertIn(self.TABLE, changed)
            self.assertEqual(self.recorded(tree),
                             [(target, self.digest(repository, target)),
                              (first, self.digest(repository, first)),
                              (second, self.digest(repository, second))])
            self.assertEqual(converge.stated_revisions(tree.root), {target})

    def test_the_retargeted_table_keeps_the_invariant_its_guard_reads(self):
        """One entry per revision, each holding the sha256 of that revision's bytes.

        A key written twice is one entry that silently wins, and a value belonging
        to another revision is what the guard reports as a changed source - the
        collapse measured on a consumer's own table. Asserted over the written
        table, not against an expected list.
        """
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree, repository, (first, second, target) = Tree(root), *self.toolkit(root)
            self.table(tree, [(first, self.digest(repository, first)),
                              (first, self.digest(repository, second)),
                              (second, "d" * 64)])
            self.caller(tree, "auto-merge.yml", first)
            self.caller(tree, "release.yml", second)
            with patch.object(converge, "TOOLKIT_ROOT", repository):
                converge.retarget(tree.root, target, converge.stated_revisions(tree.root))
            entries = self.recorded(tree)
            keys = [key for key, _value in entries]
            self.assertEqual(len(keys), len(set(keys)), "one entry per revision")
            for key, value in entries:
                self.assertEqual(value, self.digest(repository, key),
                                 key + " held another revision's digest")

    def test_a_revision_it_cannot_read_keeps_the_digest_the_table_recorded(self):
        """Stale is the honest answer for history this checkout cannot check."""
        unreachable = "c" * 40
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree, repository, (first, _second, target) = Tree(root), *self.toolkit(root)
            self.table(tree, [(first, self.digest(repository, first)),
                              (unreachable, "d" * 64)])
            self.caller(tree, "auto-merge.yml", first)
            with patch.object(converge, "TOOLKIT_ROOT", repository):
                converge.retarget(tree.root, target, converge.stated_revisions(tree.root))
            self.assertEqual(self.recorded(tree),
                             [(target, self.digest(repository, target)),
                              (first, self.digest(repository, first)),
                              (unreachable, "d" * 64)])

    def test_a_module_that_names_the_table_without_holding_one_is_not_a_table(self):
        """The name is not the table, and a tree holding the renderer's own source said so.

        `scripts/vendor_workflows.py` carries `DIGEST_TABLE, DIGEST_SOURCE =
        "PINNED_SOURCE_HASHES", "SOURCE_PATH"`, so the toolkit's own tree was refused by
        name on every pass - "a pinned digest table this pass cannot read" - while the
        revision it stated was plain text a substitution could move.
        """
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree, repository, (first, _second, target) = Tree(root), *self.toolkit(root)
            self.caller(tree, "auto-merge.yml", first)
            tree.write("scripts/vendor_workflows.py",
                       'DIGEST_TABLE, DIGEST_SOURCE = "PINNED_SOURCE_HASHES", "SOURCE_PATH"\n'
                       f'PINNED = "{first}"\n')
            with patch.object(converge, "TOOLKIT_ROOT", repository):
                changed = converge.retarget(tree.root, target, converge.stated_revisions(tree.root))
            self.assertIn("scripts/vendor_workflows.py", changed)
            self.assertEqual(tree.read("scripts/vendor_workflows.py"),
                             'DIGEST_TABLE, DIGEST_SOURCE = "PINNED_SOURCE_HASHES", "SOURCE_PATH"\n'
                             f'PINNED = "{target}"\n')

    def test_an_assignment_it_cannot_read_still_refuses_the_tree_by_name(self):
        """A table whose block does not read is refused, never substituted in place."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree, repository, (first, _second, target) = Tree(root), *self.toolkit(root)
            self.caller(tree, "auto-merge.yml", first)
            tree.write(self.TABLE, vendor_workflows.DIGEST_TABLE + " = {\n"
                                    f'    "{first}": (\n        "{"d" * 64}"\n    ),\n')
            with patch.object(converge, "TOOLKIT_ROOT", repository), \
                    self.assertRaisesRegex(ValueError, self.TABLE):
                converge.retarget(tree.root, target, converge.stated_revisions(tree.root))

    def test_a_pin_it_cannot_describe_refuses_the_tree_by_name(self):
        """A table given an entry nothing read is worse than one that says it cannot."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree, repository, (first, _second, target) = Tree(root), *self.toolkit(root)
            self.table(tree, [(first, self.digest(repository, first))])
            (repository / self.SOURCE).unlink()
            self.git(repository, "add", "-A")
            self.git(repository, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                     "commit", "--quiet", "-m", "retire the source")
            target = self.git(repository, "rev-parse", "HEAD")
            self.caller(tree, "auto-merge.yml", first)
            with patch.object(converge, "TOOLKIT_ROOT", repository), \
                    self.assertRaisesRegex(ValueError, self.TABLE):
                converge.retarget(tree.root, target, converge.stated_revisions(tree.root))


class DecisionTests(unittest.TestCase):
    """The state machine, with the renderer replaced by what each state has to mean."""

    def converge(self, tree, github=None, publish_allowed=False, verify=False, key=None,
                 channel="stable", row=None):
        return converge.converge_checkout(
            github or FakeApi(), tree.root, "owner/other", "main", TARGET, channel, "token",
            ("Toolkit pin render", "bot@example.com"), key, verify, publish_allowed, "", row)

    def test_a_tree_that_already_states_the_target_is_left_alone(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER.replace(OLD, TARGET))
            with patch.object(converge, "verify_only") as verify:
                result = self.converge(tree)
            self.assertEqual(result["state"], "at-target")
            verify.assert_not_called()

    def test_a_tree_at_the_channel_revision_is_a_no_op_however_it_was_dispatched(self):
        # A run is not a wave because it happened: a tree already at the revision
        # the channel names publishes nothing, which is what makes "nothing is
        # drifting" a statement about the channel rather than about the calendar.
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER.replace(OLD, TARGET))
            github = FakeApi()
            with (
                patch.object(converge, "render_tree") as render,
                patch.object(converge, "publish") as publish,
            ):
                result = self.converge(tree, github, publish_allowed=True, key=Path("/dev/null"))
            self.assertEqual(result["state"], "at-target")
            render.assert_not_called()
            publish.assert_not_called()
            self.assertEqual(github.calls, [])

    def test_a_public_tree_at_the_target_keeps_the_lane_it_could_not_prove(self):
        # A wave over a settled estate is all at-target trees: the lane note is the
        # only thing such a run has to say, so the no-op path carries it or the
        # summary counts nothing and the unproven lane vanishes from the report.
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/auto-merge.yml",
                       "on:\n  pull_request_target:\n    types: [opened]\n" + CALLER.replace(OLD, TARGET))
            github = FakeApi({("GET", "/repos/owner/other/actions/policies"):
                              (404, {"message": "Not Found"})})
            result = self.converge(tree, github, row={"private": False})
        self.assertEqual(result["state"], "at-target")
        self.assertIn("lane unverified", result["lane"])
        self.assertIn("HTTP 404", result["lane"])

    def test_a_tree_at_another_revision_renders_at_the_channel_and_opens_one_wave(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            with (
                patch.object(converge, "render_tree", return_value={}) as render,
                patch.object(converge, "changed_paths", return_value=["ci.yml"]),
                patch.object(converge, "commit", return_value="c" * 40),
                patch.object(converge, "push"),
                patch.object(converge, "publish", return_value={
                    "pr": 7, "url": "https://example/7", "verified": True,
                    "verification_reason": "valid", "superseded": []}),
            ):
                result = self.converge(tree, publish_allowed=True, key=Path("/dev/null"))
            self.assertEqual(result["state"], "rendered")
            render.assert_called_once_with(tree.root, "stable")

    def test_a_clean_tree_that_is_not_its_own_render_is_a_failure_with_its_words(self):
        # A check the render cannot make whole by rewriting is a refusal. What the
        # render *can* rewrite - its own rendered paths the tree never carried - is the
        # repair path, which is a different state and has its own tests.
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER.replace(OLD, TARGET))
            with (
                patch.object(converge, "verify_only",
                             side_effect=converge.Refused("drifted: .github/workflows/ci.yml")),
                patch.object(converge, "unclaimed_drift", return_value=None),
            ):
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
                ("GET", "/repos/owner/other/commits/"): (200, {"sha": "c" * 40, "commit": {
                    "verification": {"verified": False, "reason": "unverified_email"}}}),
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

    def test_a_verified_render_is_a_successful_wave_and_streams_its_own_publish(self):
        # Run 50214468825's regression, through the real publish path: the commit
        # is signed and verified, so this tree rendered and nothing about it fails.
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            github = FakeApi({
                ("GET", "/repos/owner/other/commits/"): (200, COMMIT_READ),
                ("POST", "/repos/owner/other/pulls"): (201, {"number": 7}),
            })
            with (
                patch.object(converge, "render_tree", return_value={}),
                patch.object(converge, "changed_paths", return_value=["ci.yml"]),
                patch.object(converge, "commit", return_value="c" * 40),
                patch.object(converge, "push"),
            ):
                result = self.converge(tree, github, publish_allowed=True, key=Path("/dev/null"))
            self.assertEqual(result["state"], "rendered")
            self.assertIs(result["verified"], True)
            self.assertEqual(result["pr"], 7)
            self.assertNotIn("unverified", result["detail"])

    def test_a_render_whose_verification_cannot_be_read_says_unknown_and_keeps_the_push(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            with (
                patch.object(converge, "render_tree", return_value={}),
                patch.object(converge, "changed_paths", return_value=["ci.yml"]),
                patch.object(converge, "commit", return_value="c" * 40),
                patch.object(converge, "push") as push,
                patch.object(converge, "publish", return_value={
                    "pr": 7, "url": "https://example/7", "verified": None,
                    "verification_reason": "reading the commit answered HTTP 404",
                    "superseded": []}),
            ):
                result = self.converge(tree, publish_allowed=True, key=Path("/dev/null"))
            push.assert_called_once()
            self.assertEqual(result["state"], "unresolved")
            self.assertIsNone(result["verified"])
            self.assertIn("pull request #7", result["detail"])
            self.assertIn("HTTP 404", result["detail"])
            self.assertIn("cannot say the branch is mergeable", result["detail"])
            self.assertNotIn("unverified", result["detail"])


class MergeLabelTests(unittest.TestCase):
    """The wave asks the estate's own auto-merge path to carry it, and nothing more.

    The label is the whole of this pass's merge-adjacent authority: `auto-merge.yml` merges
    only when every required context on the head is green, binds the merge to the head it
    read, and holds no admin bypass. So the tests here hold three things - the label is
    written, a refused label never fails the render, and no merge, admin flag or ruleset
    write appears anywhere in the module.
    """

    def publish(self, answers):
        github = FakeApi(answers)
        published = converge.publish(github, "owner/other", "ci/render-" + TARGET, TARGET,
                                     "main", "stable", {"ci": "exit 0"}, ["ci.yml"],
                                     TARGET, "https://example/run/1")
        return published, github

    def labels(self, github):
        return [payload for method, path, payload in github.calls
                if method == "POST" and path.endswith("/labels")]

    def test_a_published_render_carries_the_automerge_label(self):
        published, github = self.publish({
            ("POST", "/repos/owner/other/pulls"): (201, {"number": 7}),
            ("POST", "/repos/owner/other/issues/7/labels"): (200, []),
            ("GET", "/repos/owner/other/commits/"): (200, COMMIT_READ),
        })
        self.assertEqual(self.labels(github), [{"labels": ["automerge"]}])
        self.assertIs(published["merge_label"], True)
        self.assertEqual(published["pr"], 7)

    def test_a_refused_label_does_not_fail_the_render(self):
        published, github = self.publish({
            ("POST", "/repos/owner/other/pulls"): (201, {"number": 7}),
            ("POST", "/repos/owner/other/issues/7/labels"):
                (403, {"message": "Resource not accessible by integration"}),
            ("GET", "/repos/owner/other/commits/"): (200, COMMIT_READ),
        })
        self.assertEqual(len(self.labels(github)), 1)
        self.assertIsNone(published["merge_label"])
        self.assertIn("403", published["merge_label_reason"])
        self.assertIn("Resource not accessible", published["merge_label_reason"])
        self.assertEqual(published["pr"], 7)

    def test_the_body_says_the_label_does_not_merge_the_render(self):
        body = converge.pull_body(TARGET, "stable", "ci/render-" + TARGET, {"ci": "exit 0"},
                                  ["ci.yml"], "https://example/run/1")
        self.assertIn("carries the `automerge` label", body)
        self.assertIn("does not merge it", body)
        self.assertIn("no admin bypass", body)
        self.assertNotIn("merged by a person who read it", body)

    def test_the_module_holds_no_merge_authority_of_its_own(self):
        source = (ROOT / "scripts/converge_toolkit_pins.py").read_text(encoding="utf-8")
        for forbidden in ("--admin", "merge_method", "bypass_actors", "/merge"):
            self.assertNotIn(forbidden, source)
        self.assertEqual(converge.MERGE_LABEL, "automerge")


class CommitVerificationTests(unittest.TestCase):
    """GitHub's verdict, read where GitHub puts it, and unknown kept distinct from false."""

    def read(self, answer):
        github = FakeApi({("GET", "/repos/owner/other/commits/"): answer})
        return converge.commit_verification(github, "owner/other", "c" * 40), github

    def test_a_signed_commit_is_verified_and_its_reason_is_githubs(self):
        (verified, reason), github = self.read((200, COMMIT_READ))
        self.assertIs(verified, True)
        self.assertEqual(reason, "valid")
        self.assertEqual(github.calls,
                         [("GET", "/repos/owner/other/commits/" + "c" * 40, None)])

    def test_the_verdict_is_read_from_commit_dot_verification_and_nowhere_else(self):
        # The exact path, so the top-level read cannot come back: this body carries
        # a top-level `verification` that says the opposite of the nested one.
        body = {"sha": "c" * 40, "verification": {"verified": True, "reason": "valid"},
                "commit": {"verification": {"verified": False, "reason": "not_signed"}}}
        (verified, reason), _github = self.read((200, body))
        self.assertIs(verified, False)
        self.assertEqual(reason, "not_signed")
        # And a body carrying only the top-level object is not a verdict at all.
        (verified, reason), _github = self.read(
            (200, {"sha": "c" * 40, "verification": {"verified": True, "reason": "valid"},
                   "commit": {"message": "no verification object here"}}))
        self.assertIsNone(verified)
        self.assertIn("commit.verification", reason)

    def test_an_unverified_commit_carries_githubs_own_reason(self):
        body = {"sha": "c" * 40, "commit": {"verification": {
            "verified": False, "reason": "unverified_email"}}}
        (verified, reason), _github = self.read((200, body))
        self.assertIs(verified, False)
        self.assertEqual(reason, "unverified_email")

    def test_a_read_without_a_verdict_is_unknown_and_never_unverified(self):
        for label, answer in (
                ("no verification object", (200, {"sha": "c" * 40, "commit": {"message": "x"}})),
                ("no commit object", (200, {"sha": "c" * 40})),
                ("no verdict inside it", (200, {"commit": {"verification": {"reason": "x"}}})),
                ("a read that did not answer 200", (404, {"message": "Not Found"}))):
            with self.subTest(label):
                (verified, reason), _github = self.read(answer)
                self.assertIsNone(verified)
                self.assertTrue(reason)


class RecordedUnevaluatedTests(unittest.TestCase):
    """The wave quotes the promotion's count; it never judges a check itself."""

    TAG = "/repos/" + converge.TOOLKIT + "/git/ref/tags/channel/stable"
    ANNOTATION = "/repos/" + converge.TOOLKIT + "/git/tags/"

    def github(self, message):
        return FakeApi({
            ("GET", self.TAG): (200, {"object": {"sha": "a" * 40, "type": "tag"}}),
            ("GET", self.ANNOTATION): (200, {"object": {"sha": TARGET, "type": "commit"},
                                             "message": message}),
        })

    def test_the_count_the_promotion_wrote_is_read_from_the_tag(self):
        recorded = converge.recorded_unevaluated(
            self.github("channel/stable 0.1.20\n\nPromoted from " + TARGET +
                        "\nunevaluated: 2 (o/r#check-2 / Secret recovery (macos-26, 3.12))"
                        "\nReason: nightly"), "stable")
        self.assertEqual(recorded, "unevaluated: 2 (o/r#check-2 / Secret recovery "
                                   "(macos-26, 3.12))")

    def test_a_tag_that_states_no_count_is_not_read_as_zero(self):
        self.assertEqual(converge.recorded_unevaluated(
            self.github("channel/stable 0.1.20\n\nPromoted from " + TARGET), "stable"), "")

    def test_a_tag_object_that_could_not_be_read_states_nothing(self):
        self.assertEqual(converge.recorded_unevaluated(
            FakeApi({("GET", self.TAG): (403, {"message": "forbidden"})}), "stable"), "")

    def test_the_report_quotes_the_count_it_was_given(self):
        markdown = converge.report_markdown(
            {"channel": "stable", "target": TARGET, "trees": [],
             "unevaluated": "unevaluated: 2 (o/r#a, o/r#b)"}, "")
        self.assertIn("The promotion recorded `unevaluated: 2 (o/r#a, o/r#b)` on its own "
                      "tag", markdown)

    def test_a_promotion_that_recorded_nothing_says_so_rather_than_zero(self):
        markdown = converge.report_markdown(
            {"channel": "stable", "target": TARGET, "trees": [], "unevaluated": ""}, "")
        self.assertIn("records no unevaluated count", markdown)
        self.assertNotIn("unevaluated: 0", markdown)


class ReportTests(unittest.TestCase):
    def test_a_clean_wave_says_so_in_the_run_summary(self):
        report = {"target": TARGET, "trees": [
            {"repository": "owner/other", "state": "at-target", "detail": "States the target"}]}
        markdown = converge.report_markdown(report, "https://example/run")
        self.assertIn("Nothing is drifting", markdown)
        self.assertIn("owner/other", markdown)

    def test_the_report_names_the_channel_and_the_revision_the_run_held_to(self):
        # A reader has to be able to tell "nothing drifted" from "the channel did
        # not move", and neither from "the run did not say what it held to".
        report = {"channel": "stable", "target": TARGET, "trees": [
            {"repository": "owner/other", "state": "at-target", "detail": "States the target"}]}
        markdown = converge.report_markdown(report, "")
        self.assertIn("channel `stable`", markdown)
        self.assertIn("`channel/stable` = `" + TARGET + "`", markdown)
        self.assertIn("every tree that pins the toolkit states `" + TARGET + "`, the revision",
                      markdown)

    def test_a_run_that_held_to_no_channel_does_not_claim_one(self):
        markdown = converge.report_markdown({"target": TARGET, "trees": []}, "")
        self.assertNotIn("channel", markdown.lower())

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
            self.assertEqual(summarise(report, github, "victron-venus/venus-os-ci-toolkit",
                                       "", ("4alvit",)), 1)
        # The refusal still states itself as a workflow command: it is contained here,
        # not silenced, so nothing the runner reads can take it for this run's verdict.
        self.assertIn("::error title=Toolkit pin convergence::1 tree(s) did not converge",
                      PRINTED.getvalue())
        created = [call for call in github.calls if call[0] == "POST"]
        self.assertEqual(len(created), 1)
        self.assertIn("owner/broken", created[0][2]["body"])

    def test_a_clean_run_closes_the_issue_the_failure_opened(self):
        issue = {"number": 12, "body": converge.ISSUE_MARKER + "\n\ntrees"}
        github = FakeApi({("GET", "/repos/victron-venus/venus-os-ci-toolkit/issues"): (200, [issue])})
        report = [{"target": TARGET, "accounts": ["4alvit"], "trees": [
            {"repository": "owner/other", "state": "at-target", "detail": "clean"}], "reading": []}]
        with patch.object(converge, "publish_summary"):
            self.assertEqual(summarise(report, github, "victron-venus/venus-os-ci-toolkit",
                                       "", ("4alvit",)), 0)
        patches = [call for call in github.calls if call[0] == "PATCH"]
        self.assertTrue(patches and patches[0][2]["state"] == "closed")

    def test_a_clean_run_with_no_open_issue_creates_nothing(self):
        github = FakeApi()
        report = [{"target": TARGET, "accounts": ["4alvit"], "trees": [], "reading": []}]
        with patch.object(converge, "publish_summary"):
            self.assertEqual(summarise(report, github, "victron-venus/venus-os-ci-toolkit",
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
            self.assertEqual(summarise(
                self.reports(converge.ACCOUNTS), FakeApi(), "victron-venus/venus-os-ci-toolkit",
                "", converge.ACCOUNTS), 0)
        self.assertTrue(published and "Nothing is drifting" in published[0])

    def test_a_channel_that_moved_while_the_matrix_read_it_publishes_no_verdict(self):
        # Four jobs resolve the channel one after another. A promotion between two
        # of them describes two revisions, and joining those reports would say the
        # estate converged on whichever report was read first.
        reports = self.reports(converge.ACCOUNTS)
        for report in reports:
            report["channel"] = "stable"
        reports[-1]["target"] = OLD
        errors = io.StringIO()
        published = []
        with (
            patch.object(converge, "publish_summary", published.append),
            patch.object(sys, "stderr", errors),
        ):
            self.assertEqual(summarise(
                reports, FakeApi(), "victron-venus/venus-os-ci-toolkit",
                "", converge.ACCOUNTS), 1)
        self.assertEqual(published, [])
        self.assertIn("a channel moved while the matrix was reading it", errors.getvalue())
        self.assertIn(OLD, errors.getvalue())

    def test_a_matrix_job_that_delivered_no_report_is_named_and_publishes_no_verdict(self):
        # The subagent-style failure that reddened the first dispatched wave: the
        # matrix published its pull requests and one job delivered no report. The
        # summary must say which account, and must not publish a wave verdict.
        published = []
        error = io.StringIO()
        with patch.object(converge, "publish_summary", published.append), \
                contextlib.redirect_stderr(error):
            verdict = summarise(self.reports(converge.ACCOUNTS[:3]), FakeApi(),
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
            verdict = summarise([], FakeApi(), "victron-venus/venus-os-ci-toolkit",
                                "", converge.ACCOUNTS, "failure")
        self.assertEqual(verdict, 1)
        self.assertIn("the render matrix concluded failure", error.getvalue())

    def test_a_summary_that_received_nothing_names_lost_reports_not_a_failed_job(self):
        error = io.StringIO()
        with patch.object(converge, "publish_summary"), contextlib.redirect_stderr(error):
            verdict = summarise([], FakeApi(), "victron-venus/venus-os-ci-toolkit",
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
            summarise(reports, github, "victron-venus/venus-os-ci-toolkit", "",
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


CHANNEL_REF = "/repos/victron-venus/venus-os-ci-toolkit/git/ref/tags/channel/"
ANNOTATION = "/repos/victron-venus/venus-os-ci-toolkit/git/tags/"


class ChannelTargetTests(unittest.TestCase):
    """The target is a channel a promotion moved, never a raw commit on `main`.

    The toolkit cuts a release on every push to `main`, so a target read from the
    head made every commit a wave: 105 pull requests, three times in one hour on
    2026-12-18, for two commits that changed nothing a consumer runs. A channel
    moves only through `channel-promote.yml`, onto a commit whose checks are all
    green, so the pin follows that promotion and the render is still pinned at the
    exact revision the tag names.
    """

    def resolve(self, answers=None, channel="stable", requested=None, running=TARGET):
        github = FakeApi(answers or {})
        with patch.object(converge.source_revision, "current", return_value=running):
            return converge.resolve_target(github, channel, requested), github

    def test_the_target_is_the_commit_the_channel_tag_peels_to(self):
        # The promotion writes an annotated tag, so the ref names a tag object and
        # never the commit a consumer can pin.
        target, github = self.resolve({
            ("GET", CHANNEL_REF + "stable"): (200, {"object": {"type": "tag", "sha": "d" * 40}}),
            ("GET", ANNOTATION + "d" * 40): (200, {"object": {"type": "commit", "sha": TARGET}}),
        })
        self.assertEqual(target, TARGET)
        self.assertEqual([path for _method, path, _payload in github.calls],
                         [CHANNEL_REF + "stable", ANNOTATION + "d" * 40])

    def test_a_lightweight_channel_names_its_commit_directly(self):
        target, github = self.resolve({
            ("GET", CHANNEL_REF + "stable"): (200, {"object": {"type": "commit", "sha": TARGET}}),
        })
        self.assertEqual(target, TARGET)
        self.assertEqual(len(github.calls), 1)

    def test_a_channel_that_does_not_exist_is_refused_in_its_own_words(self):
        with self.assertRaisesRegex(converge.Refused,
                                    "channel/stable does not exist in victron-venus"):
            self.resolve({("GET", CHANNEL_REF + "stable"): (404, {"message": "Not Found"})})

    def test_a_channel_read_that_fails_is_not_a_channel_that_does_not_exist(self):
        # "The channel is absent" and "I could not read it" are different facts,
        # and only the first is a reason to hold the estate where it is.
        for status in (403, 429, 500, 0):
            with self.subTest(status=status):
                with self.assertRaisesRegex(converge.Refused,
                                            "answered HTTP " + str(status)) as raised:
                    self.resolve({("GET", CHANNEL_REF + "stable"): (status, {"message": "no"})})
                self.assertNotIn("does not exist", str(raised.exception))

    def test_an_annotation_that_cannot_be_read_refuses_rather_than_target_the_tag_object(self):
        # Rendering at a tag object's sha is not rendering at a commit, and a
        # record written there names a revision nothing can check out.
        with self.assertRaisesRegex(converge.Refused, "annotation of channel/stable"):
            self.resolve({
                ("GET", CHANNEL_REF + "stable"): (200, {"object": {"type": "tag", "sha": "d" * 40}}),
                ("GET", ANNOTATION + "d" * 40): (500, {"message": "no"}),
            })

    def test_an_annotation_that_names_no_commit_is_refused(self):
        with self.assertRaisesRegex(converge.Refused, "does not name a commit"):
            self.resolve({
                ("GET", CHANNEL_REF + "stable"): (200, {"object": {"type": "tag", "sha": "d" * 40}}),
                ("GET", ANNOTATION + "d" * 40): (200, {"object": {"type": "blob", "sha": "e" * 40}}),
            })

    def test_a_requested_target_must_be_what_the_channel_names(self):
        answers = {("GET", CHANNEL_REF + "stable"): (200, {"object": {"type": "commit",
                                                                     "sha": TARGET}})}
        with self.assertRaisesRegex(converge.Refused, "is not what channel/stable names"):
            self.resolve(answers, requested=OLD)
        self.assertEqual(self.resolve(answers, requested=TARGET)[0], TARGET)

    def test_a_requested_target_that_is_not_a_full_commit_sha_is_refused(self):
        answers = {("GET", CHANNEL_REF + "stable"): (200, {"object": {"type": "commit",
                                                                     "sha": TARGET}})}
        with self.assertRaisesRegex(converge.Refused, "full 40-character commit SHA"):
            self.resolve(answers, requested="main")

    def test_a_checkout_that_is_not_the_channel_revision_is_refused(self):
        answers = {("GET", CHANNEL_REF + "stable"): (200, {"object": {"type": "commit",
                                                                     "sha": TARGET}})}
        with self.assertRaisesRegex(converge.Refused, "a render must be the revision"):
            self.resolve(answers, running=OLD)

    def test_a_channel_that_is_not_a_channel_name_is_refused(self):
        for bad in ("channel/stable", "Stable", "", "stable\n", "../stable"):
            with self.subTest(bad=bad), self.assertRaisesRegex(converge.Refused,
                                                               "must name a channel"):
                converge.resolve_target(FakeApi(), bad)

    def test_the_channel_that_reaches_a_command_line_is_the_published_one(self):
        # The name is selected from the channels this toolkit publishes, so a
        # caller's string never reaches a git ref or a renderer's argv itself.
        self.assertEqual(converge.channel_name("stable"), "stable")
        for bad in ("Stable", "stable ", "channel/stable", "", "../stable", "beta\n"):
            with self.subTest(bad=bad), self.assertRaisesRegex(converge.Refused, "publishes"):
                converge.channel_name(bad)


class TargetTests(unittest.TestCase):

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


class RosterAndJoinTests(unittest.TestCase):
    """A failure list names a repository once, and only when a reading could not see it.

    Run 50214468825's second defect: four jobs each read one account, each compared
    the whole roster against its own census, and the summary concatenated the four.
    The list named every repository up to four times and called 261 repositories
    "returned by no reading" with `answered HTTP 200` in the same sentence.
    """

    def problems(self, roster, found, accounts, answers=None):
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / converge.ROSTER).write_text(json.dumps(roster))
            github = FakeApi(answers or {})
            with patch.object(converge, "TOOLKIT_ROOT", Path(temporary)):
                return converge.roster_problems(github, found, accounts), github

    def test_a_repository_another_account_owns_is_not_this_passs_failure(self):
        rows, github = self.problems(
            ["victron-venus/dbus-ev", "open-ott-play/ottplay-core", "ha-homelab/scripts"],
            {"ha-homelab/scripts": {"readings": {"org"}}}, ("ha-homelab",))
        self.assertEqual(rows, [])
        self.assertEqual(github.calls, [])

    def test_a_readable_repository_the_listing_did_not_return_is_unlisted_not_unread(self):
        # A 200 is a reading that saw the repository, so the failure it states is the
        # listing's, and never that the repository could not be read.
        rows, github = self.problems(
            ["4alvit/gh-traffic-archive"], {}, ("4alvit",),
            {("GET", "/repos/4alvit/gh-traffic-archive"):
                (200, {"full_name": "4alvit/gh-traffic-archive", "archived": False})})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["state"], "unlisted")
        self.assertNotIn("returned by no reading", rows[0]["detail"])
        self.assertIn("GET /repos/4alvit/gh-traffic-archive answered HTTP 200", rows[0]["detail"])
        self.assertEqual([call[1] for call in github.calls], ["/repos/4alvit/gh-traffic-archive"])

    def test_a_repository_no_reading_could_see_is_a_failure_with_its_status(self):
        rows, _github = self.problems(
            ["4alvit/vamished"], {}, ("4alvit",),
            {("GET", "/repos/4alvit/vamished"): (404, {"message": "Not Found"})})
        self.assertEqual([row["state"] for row in rows], ["failed"])
        self.assertIn("HTTP 404", rows[0]["detail"])

    def test_an_archived_roster_entry_is_the_named_exception_and_not_a_failure(self):
        rows, _github = self.problems(
            ["4alvit/default"], {}, ("4alvit",),
            {("GET", "/repos/4alvit/default"): (200, {"archived": True})})
        self.assertEqual(rows, [])

    def test_the_join_names_a_repository_once_however_many_jobs_reported_it(self):
        reports = [
            {"accounts": ["ha-homelab"], "trees": [
                {"repository": "ha-homelab/scripts", "state": "failed", "detail": "drifted"},
                {"repository": "victron-venus/dbus-ev", "state": "failed",
                 "detail": "returned by no reading"}]},
            {"accounts": ["victron-venus"], "trees": [
                {"repository": "victron-venus/dbus-ev", "state": "rendered", "pr": 4},
                {"repository": "ha-homelab/scripts", "state": "failed",
                 "detail": "returned by no reading"}]},
        ]
        joined = converge.join_trees(reports)
        self.assertEqual(sorted(tree["repository"] for tree in joined),
                         ["ha-homelab/scripts", "victron-venus/dbus-ev"])
        by_name = {tree["repository"]: tree for tree in joined}
        self.assertEqual(by_name["victron-venus/dbus-ev"]["state"], "rendered")
        self.assertEqual(by_name["ha-homelab/scripts"]["detail"], "drifted")

    def test_the_summary_names_every_repository_once_and_only_from_its_own_account(self):
        reports = [
            {"target": TARGET, "accounts": ["ha-homelab"], "reading": [], "trees": [
                {"repository": "ha-homelab/scripts", "state": "failed", "detail": "drifted"},
                {"repository": "victron-venus/dbus-ev", "state": "failed",
                 "detail": "Named by renovate-repositories.json but returned by no reading"}]},
            {"target": TARGET, "accounts": ["victron-venus"], "reading": [], "trees": [
                {"repository": "victron-venus/dbus-ev", "state": "failed", "detail": "drifted"},
                {"repository": "ha-homelab/scripts", "state": "failed",
                 "detail": "Named by renovate-repositories.json but returned by no reading"}]},
        ]
        published, error = [], io.StringIO()
        github = FakeApi({("POST", "/repos/victron-venus/venus-os-ci-toolkit/issues"):
                          (201, {"number": 5})})
        with patch.object(converge, "publish_summary", published.append), \
                contextlib.redirect_stderr(error):
            verdict = summarise(reports, github, "victron-venus/venus-os-ci-toolkit",
                                         "", ("ha-homelab", "victron-venus"))
        self.assertEqual(verdict, 1)
        summary = published[0]
        for name in ("ha-homelab/scripts", "victron-venus/dbus-ev"):
            with self.subTest(name):
                self.assertEqual(summary.count(name), 1)
        self.assertNotIn("returned by no reading", summary)
        body = next(call[2]["body"] for call in github.calls if call[0] == "POST")
        self.assertEqual(body.count("victron-venus/dbus-ev"), 1)

    def summary_of(self, trees, accounts=("4alvit",)):
        github = FakeApi({("POST", "/repos/victron-venus/venus-os-ci-toolkit/issues"):
                          (201, {"number": 5})})
        published, out = [], io.StringIO()
        reports = [{"target": TARGET, "accounts": list(accounts), "reading": [], "trees": trees}]
        with patch.object(converge, "publish_summary", published.append), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            verdict = summarise(reports, github, "victron-venus/venus-os-ci-toolkit",
                                "", accounts, _sink=out)
        body = next((call[2]["body"] for call in github.calls if call[0] == "POST"), "")
        return verdict, published[0] if published else "", body, out.getvalue()

    def test_a_pushed_branch_with_an_unreadable_verification_keeps_the_issue_open(self):
        # The verdict this pass could not read is not a pass: a wave that cannot say
        # a branch is mergeable must not close the issue that reports it, and must
        # not word it as unverified either.
        verdict, summary, issue, error = self.summary_of([{
            "repository": "4alvit/example", "state": "unresolved", "pr": 7,
            "url": "https://example/7", "verified": None,
            "verification_reason": "reading the commit answered HTTP 404",
            "detail": "Rendered at the target over record " + OLD + "; the branch is pushed as"
                      " pull request #7, and GitHub's verification of its commit is unknown"
                      " (reading the commit answered HTTP 404), so this pass cannot say the"
                      " branch is mergeable"}])
        self.assertEqual(verdict, 1)
        self.assertIn("Pushed, and GitHub's verification of the commit could not be read", summary)
        self.assertIn("4alvit/example", issue)
        self.assertIn("4alvit/example (unresolved)", error)
        self.assertNotIn("unverified", summary)

    def test_a_repository_no_listing_returned_keeps_the_issue_open_and_not_the_failed_list(self):
        # CodeRabbit's second finding: an unexamined tree is a coverage gap, so the
        # run may not report the estate converged - and it is still not a row that
        # says nothing could read the repository.
        verdict, summary, issue, error = self.summary_of([{
            "repository": "4alvit/gh-traffic-archive", "state": "unlisted",
            "detail": "Named by renovate-repositories.json and readable - GET /repos/"
                      "4alvit/gh-traffic-archive answered HTTP 200 - but no listing this pass"
                      " read returned it, so this pass did not render it"}])
        self.assertEqual(verdict, 1)
        self.assertIn("Readable, and not returned by this pass's listing", summary)
        self.assertNotIn("Trees the render could not move", summary)
        self.assertNotIn("returned by no reading", summary)
        self.assertIn("4alvit/gh-traffic-archive (unlisted)", error)
        self.assertIn("4alvit/gh-traffic-archive", issue)

    def test_the_published_table_carries_the_verification_verdict_of_every_row(self):
        report = {"target": TARGET, "trees": [
            {"repository": "4alvit/verified", "state": "rendered", "pr": 1,
             "url": "https://example/1", "revision": "c" * 40, "verified": True,
             "verification_reason": "valid", "receipts": {}},
            {"repository": "4alvit/unknown", "state": "rendered", "pr": 2,
             "url": "https://example/2", "revision": "c" * 40, "verified": None,
             "verification_reason": "reading the commit answered HTTP 404", "receipts": {}},
            {"repository": "4alvit/unverified", "state": "rendered", "pr": 3,
             "url": "https://example/3", "revision": "c" * 40, "verified": False,
             "verification_reason": "unverified_email", "receipts": {}},
            {"repository": "4alvit/dry-run", "state": "would-render", "revision": "c" * 40,
             "receipts": {}}]}
        markdown = converge.report_markdown(report, "")
        self.assertIn("| verification |", markdown)
        self.assertIn("| verified |", markdown)
        self.assertIn("| unknown: reading the commit answered HTTP 404 |", markdown)
        self.assertIn("| unverified: unverified_email |", markdown)

    def test_a_tree_the_render_could_not_place_is_a_red_of_its_own_kind(self):
        # It may not be reported as a tree the render could not move - nothing here
        # says the pin is wrong - and it may not be reported as converged either.
        verdict, summary, issue, error = self.summary_of([{
            "repository": "4alvit/example", "state": "unproven",
            "detail": "install_release.py --record-revision: the recorded revision " + OLD +
                      " is neither proven on nor proven absent from refs/remotes/origin/main"
                      " (" + TARGET + "): this is unknown rather than a refusal"}])
        self.assertEqual(verdict, 1)
        self.assertIn("Trees whose revision the render could not place on the default branch",
                      summary)
        self.assertNotIn("Trees the render could not move", summary)
        self.assertNotIn("Nothing is drifting", summary)
        self.assertIn("4alvit/example (unproven)", error)
        self.assertIn("4alvit/example", issue)

    def test_a_clean_wave_with_no_attention_is_still_green(self):
        verdict, summary, _issue, _error = self.summary_of([
            {"repository": "4alvit/example", "state": "at-target", "detail": "clean"}])
        self.assertEqual(verdict, 0)
        self.assertIn("Nothing is drifting", summary)


class PushRefusalTests(unittest.TestCase):
    """A tree this credential cannot push to is a consumer only if it says so itself."""

    def wave(self, revisions):
        github = FakeApi({
            ("GET", "/orgs/4alvit/repos"): (200, [
                {"full_name": "4alvit/pull-only", "default_branch": "main",
                 "permissions": {"push": False}}]),
            ("GET", "/orgs/4alvit"): (200, {"login": "4alvit"}),
            ("GET", "/user/repos"): (200, []),
        })
        with (
            patch.object(converge, "ROSTER", "no-such-roster.json"),
            patch.object(converge, "remote_stated_revisions", return_value=revisions),
            patch.object(converge, "converge_tree") as converge_tree,
        ):
            report = converge.wave(github, ("4alvit",), TARGET, "stable",
                                   Path(tempfile.gettempdir()), "token", ("n", "e@x"), None,
                                   False, False, "")
        tree = next(row for row in report["trees"] if row["repository"] == "4alvit/pull-only")
        return tree, converge_tree, report

    def test_a_tree_that_names_no_revision_is_not_a_consumer_and_not_a_red(self):
        tree, converge_tree, report = self.wave(set())
        self.assertEqual(tree["state"], "no-toolkit-pin")
        self.assertIn("not a consumer", tree["detail"])
        self.assertIn("cannot push here", tree["detail"])
        converge_tree.assert_not_called()
        self.assertEqual(converge.failures_of(report["trees"]), [])
        self.assertEqual(converge.counts(report["trees"])["no-toolkit-pin"], 1)

    def test_a_tree_that_names_a_revision_is_a_consumer_this_wave_cannot_move(self):
        tree, _converge_tree, report = self.wave({OLD})
        self.assertEqual(tree["state"], "failed")
        self.assertIn(OLD, tree["detail"])
        self.assertIn("cannot push here", tree["detail"])
        self.assertEqual([row["repository"] for row in converge.failures_of(report["trees"])],
                         ["4alvit/pull-only"])

    def test_a_tree_that_could_not_be_read_stays_red(self):
        # Unreadable is not the same as needing nothing: a clone this pass could not
        # make says nothing about whether the tree is a consumer.
        tree, _converge_tree, report = self.wave(None)
        self.assertEqual(tree["state"], "failed")
        self.assertIn("could not be read", tree["detail"])
        self.assertEqual(len(converge.failures_of(report["trees"])), 1)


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
            report = converge.wave(github, ("victron-venus",), TARGET, "stable",
                                   Path(tempfile.gettempdir()), "token", ("n", "e@x"), None,
                                   False, False, "")
        failure = next(tree for tree in report["trees"] if tree["repository"] == "victron-venus")
        self.assertEqual(failure["state"], "failed")
        self.assertIn("HTTP 403", failure["detail"])


class RenderChannelTests(unittest.TestCase):
    """A render is told the channel, and so is every check that proves the render.

    The record carries two facts: the revision whose bytes were delivered, and the
    channel the promotion named. The render and its verification are separate
    invocations, and a check told no channel renders a record without one - which
    is drift on every consumer at once, the very defect the record's comparison
    exists to catch.
    """

    def offline(self):
        calls = []

        def recorded(arguments, cwd=None):
            calls.append(list(arguments))
            return subprocess.CompletedProcess(arguments, 0, "Rendered 4 files in .\n", "")

        return calls, recorded

    def test_the_render_and_its_verification_are_both_told_the_channel(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".release-policy.json", POLICY)
            calls, recorded = self.offline()
            with patch.object(converge, "run", side_effect=recorded):
                receipts = converge.render_tree(tree.root, "stable")
        self.assertTrue(receipts)
        renders = [call for call in calls if "--vendored-check" not in call]
        checks = [call for call in calls if "--vendored-check" in call]
        self.assertEqual(len(renders), 1, calls)
        self.assertEqual(renders[0][-2:], ["--render-channel", "stable"])
        self.assertTrue(checks, calls)
        for call in checks:
            self.assertEqual(call[-2:], ["--render-channel", "stable"], call)

    def test_a_tree_without_a_policy_is_rendered_for_its_guard_and_verified(self):
        # The wave reaches a tree through its pins whether or not it carries a policy.
        # The guard is the one part of the render that does not need one, so a tree
        # with no gate still gets a hook, a checker and an ignore block - and the same
        # `--vendored-check` the wave runs everywhere proves those bytes.
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/auto-approve.yml", CALLER)
            calls, recorded = self.offline()
            with patch.object(converge, "run", side_effect=recorded):
                receipts = converge.render_tree(tree.root, "stable")
        self.assertIn("guard", receipts)
        renders = [call for call in calls if "--agent-guard-only" in call]
        self.assertEqual(len(renders), 1, calls)
        self.assertNotIn("--check", renders[0])
        self.assertNotIn("--render-channel", renders[0])
        # Nothing may render a gate or a record into a tree no policy describes.
        self.assertFalse([call for call in calls
                          if "--agent-guard-only" not in call and "--vendored-check" not in call])
        checks = [call for call in calls if "--vendored-check" in call]
        self.assertTrue(checks, calls)
        self.assertEqual(checks[0][-2:], ["--render-channel", "stable"])

    def test_a_tree_without_a_policy_is_judged_by_the_guard_and_not_as_empty(self):
        # A renderer that reported nothing to compare here would read as a pass while
        # the tree carries no hook at all - the defect this delivery exists to close.
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/auto-approve.yml", CALLER)
            files = converge.rendered_files(tree.root, "stable")
        self.assertIn(install_release.PRE_COMMIT_PATH, files)
        self.assertIn(install_release.AGENT_CONFIG_PATH, files)
        self.assertIn(install_release.GITIGNORE_PATH, files)

    def test_a_tree_that_already_holds_the_target_is_verified_on_the_channel_too(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            calls, recorded = self.offline()
            with patch.object(converge, "run", side_effect=recorded):
                converge.verify_only(tree.root, "stable")
        self.assertEqual([call[-2:] for call in calls], [["--render-channel", "stable"]])


class UnprovenRecordTests(unittest.TestCase):
    """The renderer's third answer keeps its own state all the way into the verdict."""

    def recorded(self, code, stderr):
        def answer(arguments, cwd=None):
            if "--record-revision" in arguments:
                return subprocess.CompletedProcess(arguments, code, "", stderr)
            return subprocess.CompletedProcess(arguments, 0, "Rendered 4 files in .\n", "")

        return answer

    def test_a_renderer_that_could_not_answer_is_not_reported_as_a_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".release-policy.json", POLICY)
            tree.write(".github/workflows/ci.yml", CALLER)
            with patch.object(converge, "run", side_effect=self.recorded(
                    3, "The recorded revision " + OLD + " is neither proven on nor proven"
                       " absent from refs/remotes/origin/main; this is unknown rather than"
                       " a refusal\n")):
                with self.assertRaises(converge.Unproven) as caught:
                    converge.render_tree(tree.root, "stable")
        self.assertIn("install_release.py --record-revision", str(caught.exception))
        self.assertIn("unknown rather than a refusal", str(caught.exception))

    def test_a_refusal_keeps_being_a_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".release-policy.json", POLICY)
            tree.write(".github/workflows/ci.yml", CALLER)
            with patch.object(converge, "run", side_effect=self.recorded(
                    1, "The recorded revision " + OLD + " is not an ancestor of"
                       " refs/remotes/origin/main; this commit is not on main\n")):
                with self.assertRaises(converge.Refused) as caught:
                    converge.render_tree(tree.root, "stable")
        self.assertNotIsInstance(caught.exception, converge.Unproven)
        self.assertIn("is not an ancestor", str(caught.exception))

    def test_a_tree_the_render_cannot_place_is_its_own_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            github = FakeApi()
            with (
                patch.object(converge, "render_tree",
                             side_effect=converge.Unproven(
                                 "install_release.py --record-revision: unknown rather than"
                                 " a refusal")),
                patch.object(converge, "commit") as commit,
                patch.object(converge, "push") as push,
            ):
                result = converge.converge_checkout(
                    github, tree.root, "owner/other", "main", TARGET, "stable", "token",
                    ("Toolkit pin render", "bot@example.com"), Path("/dev/null"), False,
                    True, "")
        self.assertEqual(result["state"], "unproven")
        self.assertIn("unknown rather than a refusal", result["detail"])
        commit.assert_not_called()
        push.assert_not_called()
        self.assertEqual(github.calls, [])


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


class RepairTests(unittest.TestCase):
    """A rendered file this tree never carried is repairable; one it edited is not.

    On 2026-12-18 `victron-venus/inverter-desktop` (`Cargo.lock` in its `.gitignore`)
    and `victron-venus/dbus-mqtt-battery` (`*.lock`) each rendered the `base_reads`
    fixture, verified it, and had `git add --all` drop it: the pin pull request carried
    every other path, both trees recorded `ef16a77c`, and every later wave refused with
    `Generated files drifted: .../src-tauri/Cargo.lock`. The render was right, the file
    was its own, and the tree had never carried it - so the check has to be able to say
    which of the two it is looking at. A file the tree committed and changed stays a
    refusal, because that is the whole of what the vendored check is for.
    """

    DRIFT = ("install_release.py --vendored-check --check: Generated files drifted:"
             " .github/release-tests/fixtures/base_reads/legacy-cli/src-tauri/Cargo.lock")
    LOCK = ".github/release-tests/fixtures/base_reads/legacy-cli/src-tauri/Cargo.lock"

    def converge(self, tree, **keywords):
        arguments = {"publish_allowed": True, "key": Path("/dev/null"), "verify": True}
        arguments.update(keywords)
        return converge.converge_checkout(
            FakeApi(), tree.root, "owner/other", "main", TARGET, "stable", "token",
            ("Toolkit pin render", "bot@example.com"), arguments["key"], arguments["verify"],
            arguments["publish_allowed"], "")

    def at_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER.replace(OLD, TARGET))
            yield tree

    def test_a_tree_that_never_carried_a_rendered_file_repairs_it_and_the_branch_carries_it(self):
        for tree in self.at_target():
            with (
                patch.object(converge, "verify_only", side_effect=converge.Refused(self.DRIFT)),
                patch.object(converge, "unclaimed_drift", return_value=[self.LOCK]),
                patch.object(converge, "render_tree",
                             return_value={"vendored": "Verified 81 files in ."}) as render,
                patch.object(converge, "ignored_rendered", return_value=[self.LOCK]),
                patch.object(converge, "commit", return_value="c" * 40) as commit,
                patch.object(converge, "push"),
                patch.object(converge, "publish", return_value={
                    "pr": 7, "url": "https://example/7", "verified": True,
                    "verification_reason": "valid", "superseded": []}) as publish,
            ):
                result = self.converge(tree)
            self.assertEqual(result["state"], "rendered")
            self.assertEqual(result["repaired"], [self.LOCK])
            # The branch carries the file, and the receipt a reader checks says so.
            self.assertIn(self.LOCK, result["changed"])
            self.assertIn(self.LOCK, publish.call_args.args[7])
            self.assertIn("rewrote 1 rendered file", result["receipts"]["repair"])
            self.assertEqual(commit.call_args.args[4], [self.LOCK])
            render.assert_called_once_with(tree.root, "stable")

    def test_a_rendering_tree_force_adds_the_rendered_file_its_gitignore_would_skip(self):
        # This is the shape #887 took in `inverter-desktop`: five pin sites visible to
        # git, the fixture written and verified, and nothing saying the file was left
        # behind. A branch that carries the pin sites alone is a tree that can never
        # satisfy the check again.
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/ci.yml", CALLER)
            with (
                patch.object(converge, "render_tree", return_value={}),
                patch.object(converge, "ignored_rendered", return_value=[self.LOCK]),
                patch.object(converge, "commit", return_value="c" * 40) as commit,
                patch.object(converge, "push"),
                patch.object(converge, "publish", return_value={
                    "pr": 7, "url": "https://example/7", "verified": True,
                    "verification_reason": "valid", "superseded": []}),
            ):
                result = self.converge(tree)
            self.assertEqual(result["state"], "rendered")
            self.assertEqual(result["changed"], [self.LOCK])
            self.assertEqual(commit.call_args.args[4], [self.LOCK])

    def test_a_tree_that_committed_and_changed_a_rendered_file_still_refuses(self):
        # The render is allowed to write a file the tree never carried. It is never
        # allowed to replace one the tree did: that is a local edit, and this is the
        # check that exists to catch it.
        for tree in self.at_target():
            with (
                patch.object(converge, "verify_only", side_effect=converge.Refused(self.DRIFT)),
                patch.object(converge, "unclaimed_drift", return_value=None),
                patch.object(converge, "render_tree") as render,
                patch.object(converge, "commit") as commit,
                patch.object(converge, "push") as push,
                patch.object(converge, "publish") as publish,
            ):
                result = self.converge(tree)
            self.assertEqual(result["state"], "failed")
            self.assertEqual(result["detail"], self.DRIFT)
            render.assert_not_called()
            commit.assert_not_called()
            push.assert_not_called()
            publish.assert_not_called()

    def test_a_refusal_the_render_cannot_fix_is_not_repaired_into_a_branch(self):
        for tree in self.at_target():
            with (
                patch.object(converge, "verify_only",
                             side_effect=converge.Refused("vendor_workflows.py --check: changed 2")),
                patch.object(converge, "unclaimed_drift", return_value=[]),
                patch.object(converge, "render_tree") as render,
                patch.object(converge, "commit") as commit,
            ):
                result = self.converge(tree)
            self.assertEqual(result["state"], "failed")
            self.assertIn("vendor_workflows.py --check", result["detail"])
            render.assert_not_called()
            commit.assert_not_called()

    def test_a_repair_whose_file_cannot_reach_the_branch_is_refused_not_opened_empty(self):
        for tree in self.at_target():
            with (
                patch.object(converge, "verify_only", side_effect=converge.Refused(self.DRIFT)),
                patch.object(converge, "unclaimed_drift", return_value=[self.LOCK]),
                patch.object(converge, "render_tree", return_value={}),
                patch.object(converge, "ignored_rendered", return_value=[]),
                patch.object(converge, "commit") as commit,
                patch.object(converge, "publish") as publish,
            ):
                result = self.converge(tree)
            self.assertEqual(result["state"], "failed")
            self.assertIn("produced no change", result["detail"])
            commit.assert_not_called()
            publish.assert_not_called()


class GitClaimTests(unittest.TestCase):
    """Which paths a render owns, and which of those the tree has claimed for itself."""

    def repo(self, temporary):
        root = Path(temporary)
        converge.run(["git", "init", "--quiet", str(root)])
        return root

    def test_an_ignored_untracked_rendered_file_is_force_added_and_a_tracked_one_is_not(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.repo(temporary)
            (root / ".gitignore").write_text("*.lock\n", encoding="utf-8")
            for name in ("dropped.lock", "carried.lock", "visible.txt"):
                (root / name).write_text(name, encoding="utf-8")
            # `carried.lock` is tracked despite the ignore rule - the `-f` the wave
            # gives a rendered path it owns is the only way a path like this lands.
            converge.run(["git", "-C", str(root), "add", "-f", "carried.lock", "visible.txt"])
            rendered = {"dropped.lock": "x", "carried.lock": "y", "visible.txt": "z"}
            with patch.object(converge, "rendered_files", return_value=rendered):
                self.assertEqual(converge.ignored_rendered(root, "stable"), ["dropped.lock"])
            self.assertEqual(
                converge.tracked_paths(root, ["dropped.lock", "carried.lock"]), ["carried.lock"])

    def test_drift_this_tree_never_claimed_is_repairable_and_drift_it_committed_is_not(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.repo(temporary)
            (root / "claimed.txt").write_text("edited locally", encoding="utf-8")
            (root / "dropped.txt").write_text("", encoding="utf-8")
            converge.run(["git", "-C", str(root), "add", "claimed.txt"])
            with (
                patch.object(converge, "rendered_files", return_value={"x": "y"}),
                patch.object(install_release, "compare_or_write",
                             return_value=["dropped.txt"]),
            ):
                self.assertEqual(converge.unclaimed_drift(root, "stable"), ["dropped.txt"])
            with (
                patch.object(converge, "rendered_files", return_value={"x": "y"}),
                patch.object(install_release, "compare_or_write",
                             return_value=["claimed.txt"]),
            ):
                self.assertIsNone(converge.unclaimed_drift(root, "stable"))

    def test_a_tree_with_no_policy_has_the_guard_to_repair_and_nothing_else(self):
        # A tree outside the release standard has no gate, no release client and no
        # record - but it is still a tree an agent commits to, so the guard is what the
        # render owns there, and it is what the wave carries into such a tree.
        with tempfile.TemporaryDirectory() as temporary:
            root = self.repo(temporary)
            self.assertEqual(
                set(converge.unclaimed_drift(root, "stable") or []),
                set(install_release.agent_guard_files(root)),
            )
            # Nothing in the guard may be a path this tree's ignore rules would keep out
            # of the commit: a guarded file git skips is a guard that never lands.
            self.assertEqual(converge.ignored_rendered(root, "stable"), [])


class CloneRetryTests(unittest.TestCase):
    """One dropped TLS connection must not cost a wave, and a dead repository must."""

    def clone(self):
        return converge.clone("owner/other", Path("/tmp/does-not-matter"), "main", "token")

    def attempt(self):
        return subprocess.CompletedProcess(
            args=[], returncode=128, stdout="",
            stderr="fatal: unable to access ... SSL connection timeout")

    def success(self):
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    def test_a_dropped_connection_is_retried_and_the_clone_succeeds(self):
        with (
            patch.object(converge, "run",
                         side_effect=[self.attempt(), self.success()]) as run,
            patch.object(converge.time, "sleep") as sleep,
        ):
            converge.clone("owner/other", Path("/tmp/x"), "main", "token")
        self.assertEqual(run.call_count, 2)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [2])

    def test_a_clone_that_fails_every_attempt_still_fails_the_tree(self):
        with (
            patch.object(converge, "run", return_value=self.attempt()) as run,
            patch.object(converge.time, "sleep") as sleep,
        ):
            with self.assertRaises(converge.Refused) as refused:
                self.clone()
        self.assertEqual(run.call_count, converge.CLONE_ATTEMPTS)
        self.assertIn("SSL connection timeout", str(refused.exception))
        self.assertEqual(sum(call.args[0] for call in sleep.call_args_list),
                         sum(converge.CLONE_BACKOFF_SECONDS))

    def test_a_retry_clears_the_partial_clone_it_replaces(self):
        # A half-written tree is a directory `git clone` refuses to write into, so a
        # retry that left it behind would fail on its own leftovers, not on the network.
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "tree"
            found = []

            def failed_clone(*arguments, **keywords):
                found.append((destination / "half").exists())
                destination.mkdir(parents=True, exist_ok=True)
                (destination / "half").write_text("x", encoding="utf-8")
                return self.attempt()

            with (
                patch.object(converge, "run", side_effect=failed_clone),
                patch.object(converge.time, "sleep"),
            ):
                with self.assertRaises(converge.Refused):
                    converge.clone("owner/other", destination, "main", "token")
            self.assertEqual(found, [False] + [False] * (converge.CLONE_ATTEMPTS - 1))


if __name__ == "__main__":
    unittest.main()


class DeclaredDigestTableTests(unittest.TestCase):
    """A tree's own checker is part of the pin, and the wave moves it in the same pass.

    `ha-homelab/ruview-home-sensing` pins `auto-approve.yml` and `auto-merge.yml` by
    exact bytes in `tools/check_workflows.py`. Both files carry the toolkit revision in
    their `uses:` line, so every pin wave invalidated that record by construction and
    the render could never be green on the strength of its own diff: the wave rewrote
    the pin and never looked at the file that hashes it. These hold the repair on a
    tree shaped like it - a declared table under `tools/`, keyed by file name - and the
    refusals that keep the surface a boundary rather than a waiver.
    """

    TABLE = "tools/check_workflows.py"
    CALLERS = ("auto-approve.yml", "auto-merge.yml")

    def digest(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def review(self, tree: Tree, revisions: dict[str, str]) -> None:
        """The consumer's own checker: a declared table of reviewed caller bytes."""
        body = "".join(f'    "{name}": "{revisions[name]}",\n' for name in self.CALLERS)
        tree.write(self.TABLE,
                   '"""Reviewed metadata callers, byte for byte."""\n\n'
                   "# toolkit-pin-table: METADATA_CALLERS\n"
                   f"METADATA_CALLERS = {{\n{body}}}\n\n\n"
                   "def reviewed(name):\n    return METADATA_CALLERS[name]\n")
        for name in self.CALLERS:
            tree.write(".github/workflows/" + name,
                       "on: pull_request_target\njobs:\n  gate:\n    uses: victron-venus/"
                       "venus-os-ci-toolkit/.github/workflows/auto-merge.yml@"
                       + revisions[name] + "\n")

    def reviewed_bytes(self, tree: Tree) -> dict[str, str]:
        return {name: self.digest(tree.root / ".github/workflows" / name) for name in self.CALLERS}

    def test_a_caller_pin_and_the_table_that_hashes_it_move_together(self):
        """The recorded digest is read from the bytes the pass just wrote."""
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            before, target = "a" * 40, "b" * 40
            self.review(tree, {name: before for name in self.CALLERS})
            changed = converge.retarget(tree.root, target, converge.stated_revisions(tree.root))
            self.assertIn(self.TABLE, changed)
            self.assertEqual(converge.stated_revisions(tree.root), {target})
            for name in self.CALLERS:
                self.assertIn("@" + target, tree.read(".github/workflows/" + name))
            recorded = converge.vendor_workflows.table_block(tree.read(self.TABLE))[1]
            written = {match.group("key"): match.group("value")
                       for match in converge.vendor_workflows.TABLE_FILE_ENTRY.finditer(
                           recorded.group(0))}
            self.assertEqual(written, self.reviewed_bytes(tree),
                             "the record must hash the bytes the pass wrote")

    def test_a_caller_pin_with_no_table_still_moves(self):
        """A tree that keeps no record of the bytes is the shape before this repair."""
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            tree.write(".github/workflows/auto-merge.yml",
                       "on: pull_request_target\njobs:\n  gate:\n    uses: victron-venus/"
                       "venus-os-ci-toolkit/.github/workflows/auto-merge.yml@" + "a" * 40 + "\n")
            changed = converge.retarget(tree.root, "b" * 40,
                                        converge.stated_revisions(tree.root))
            self.assertEqual(changed, [".github/workflows/auto-merge.yml"])
            self.assertEqual(converge.stated_revisions(tree.root), {"b" * 40})

    def test_a_table_outside_the_marked_surface_is_refused_by_name(self):
        """A record this pass cannot rewrite is named, never skipped quietly."""
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            before = "a" * 40
            self.review(tree, {name: before for name in self.CALLERS})
            (tree.root / "tools/nested").mkdir(parents=True)
            (tree.root / self.TABLE).rename(tree.root / "tools/nested/check.py")
            with self.assertRaisesRegex(ValueError, "outside the surface this pass rewrites"):
                converge.retarget(tree.root, "b" * 40, converge.stated_revisions(tree.root))
            self.assertEqual(converge.stated_revisions(tree.root), {before},
                             "a refused tree keeps the pin it stated")

    def test_a_table_naming_a_file_the_tree_lacks_fails_closed(self):
        """An entry whose bytes are absent is refused, never carried across."""
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            before = "a" * 40
            self.review(tree, {name: before for name in self.CALLERS})
            (tree.root / ".github/workflows/auto-merge.yml").unlink()
            with self.assertRaisesRegex(ValueError, "does not carry"):
                converge.retarget(tree.root, "b" * 40, converge.stated_revisions(tree.root))

    def test_a_declared_table_it_cannot_read_is_refused_by_name(self):
        """A declaration with no readable block names the file instead of passing."""
        with tempfile.TemporaryDirectory() as temporary:
            tree = Tree(Path(temporary))
            self.review(tree, {name: "a" * 40 for name in self.CALLERS})
            tree.write(self.TABLE,
                       "# toolkit-pin-table: METADATA_CALLERS\n"
                       'METADATA_CALLERS = {\n    "auto-approve.yml": "'
                       + "d" * 64 + '"\n')
            with self.assertRaisesRegex(ValueError, self.TABLE):
                converge.retarget(tree.root, "b" * 40, converge.stated_revisions(tree.root))


class EventPolicyReadTests(unittest.TestCase):
    """A policy read the credential cannot make is counted, never a refusal of the wave.

    The platform answers 404 rather than 403 to an identity that cannot administer a
    repository, so the wave cannot tell "this credential cannot see the endpoint" from
    "this repository has no policy" - and in the dry wave that one line failed 92 of
    114 trees. The render is the prevention; the policy is an add-on. So the read is
    recorded against the tree and the summary counts it as a number.
    """

    def test_a_refused_read_becomes_a_lane_note_and_no_change(self):
        change, lane = converge.ensure_event_policy(
            FakeApi({("GET", "/repos/o/r/actions/policies"): (404, {"message": "Not Found"})}),
            "o/r", ["ci.yml"], publish_allowed=False)
        self.assertIsNone(change)
        self.assertIn("lane unverified", lane)
        self.assertIn("HTTP 404", lane)
        self.assertIn("cannot administer the repository", lane)

    def test_an_answer_that_reads_a_policy_still_reports_the_change(self):
        change, lane = converge.ensure_event_policy(
            FakeApi({("GET", "/repos/o/r/actions/policies"): (200, {"total_count": 0,
                                                                   "policies": []})}),
            "o/r", ["ci.yml"], publish_allowed=False)
        self.assertIn("Would declare an Actions event policy", change)
        self.assertIsNone(lane)

    def test_a_tree_with_no_pull_request_target_caller_asks_nothing(self):
        api = FakeApi()
        change, lane = converge.ensure_event_policy(api, "o/r", [], publish_allowed=False)
        self.assertEqual((change, lane), (None, None))
        self.assertEqual(api.calls, [])

    def test_another_status_is_still_a_refusal(self):
        with self.assertRaises(converge.Refused):
            converge.ensure_event_policy(
                FakeApi({("GET", "/repos/o/r/actions/policies"): (403, {"message": "Forbidden"})}),
                "o/r", ["ci.yml"], publish_allowed=False)

    def test_the_report_counts_unproven_lanes_as_a_number(self):
        trees = [
            {"repository": "o/one", "state": "at-target", "lane": "lane unverified: no read"},
            {"repository": "o/two", "state": "at-target", "lane": "lane unverified: no read"},
            {"repository": "o/three", "state": "at-target", "lane": ""},
        ]
        markdown = converge.report_markdown(
            {"channel": "stable", "target": TARGET, "trees": trees, "reading": []}, "")
        self.assertIn("lane unverified: 2 tree(s)", markdown)
        self.assertEqual(markdown.count("lane unverified: no read"), 2)
