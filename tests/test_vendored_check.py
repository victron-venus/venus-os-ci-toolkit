"""The read-only vendored drift check must fit every consumer."""
import importlib
import subprocess
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
installer = importlib.import_module("install_release")


PIN = "a" * 40
OTHER_PIN = "b" * 40
POLICY_TEXT = (
    '{\n'
    '  "repository": "owner/other",\n'
    '  "toolkit_revision": "'
    + "c" * 40
    + '",\n'
    '  "versioning": {\n'
    '    "schema": 1,\n'
    '    "toolkit_revision": "'
    + "d" * 40
    + '"\n'
    '  }\n'
    '}\n'
)


class RecordRevisionTests(unittest.TestCase):
    """A recorded revision must follow the pins the workflows actually execute."""

    def setUp(self):
        """Answer the default-branch query as a full checkout would."""

        def git(_directory, *arguments):
            given = tuple(arguments)
            if given == ("rev-parse", "--is-inside-work-tree"):
                return subprocess.CompletedProcess(["git"], 0, "true\n", "")
            if given and given[0] == "symbolic-ref":
                return subprocess.CompletedProcess(["git"], 0, "refs/remotes/origin/main\n", "")
            if given and given[0] == "rev-parse":
                return subprocess.CompletedProcess(["git"], 0, PIN + "\n", "")
            if given and given[0] in {"cat-file", "merge-base"}:
                return subprocess.CompletedProcess(["git"], 0, "", "")
            return subprocess.CompletedProcess(["git"], 128, "", "unsupported query")

        patcher = patch.object(installer, "_git", git)
        patcher.start()
        self.addCleanup(patcher.stop)

    def consumer(self, directory, workflows, policy=POLICY_TEXT):
        root = Path(directory)
        (root / ".github/workflows").mkdir(parents=True, exist_ok=True)
        for name, text in workflows.items():
            (root / ".github/workflows" / name).write_text(text, encoding="utf-8")
        (root / installer.POLICY_FILE).write_text(policy, encoding="utf-8")
        return root

    def caller(self, revision=PIN):
        return (
            "jobs:\n  approve:\n    uses: victron-venus/venus-os-ci-toolkit/"
            ".github/workflows/auto-approve-reusable.yml@" + revision + "\n"
        )

    def test_the_record_is_derived_from_the_pinned_caller(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {"auto-approve.yml": self.caller()})
            written = installer.record_revision(root)
            policy = json.loads(written[installer.POLICY_FILE])
            self.assertEqual(policy["versioning"]["toolkit_revision"], PIN)
            # The deprecated top-level record is kept equal to the derived value
            # while it lives, so the two can never disagree; the rest of the
            # consumer's own layout stays exactly as written.
            self.assertEqual(policy["toolkit_revision"], PIN)
            self.assertEqual(written[installer.POLICY_FILE],
                             POLICY_TEXT.replace("c" * 40, PIN).replace("d" * 40, PIN))

    def test_a_generated_bundle_name_is_the_same_pin(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {"auto-approve.yml": self.caller()})
            bundle = "toolkit-auto-approve-reusable-" + PIN + ".yml"
            (root / ".github/workflows" / bundle).write_text(
                "# Source: victron-venus/venus-os-ci-toolkit/.github/workflows/"
                "auto-approve-reusable.yml@" + PIN + "\n", encoding="utf-8")
            self.assertEqual(installer.executed_revision(root), PIN)
            installer.record_revision(root)

    def test_a_checkout_ref_is_a_pin_too(self):
        # A consumer that builds a toolkit tool checks the toolkit out beside its
        # own tree: the scorecard scanner, the ESP web installer, a qualification
        # job. That revision decides which bytes the job is built from, so a tree
        # that names it and calls another is two renders wearing one record - and
        # a scan that reads only `uses:` refs reports it as clean.
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {
                "auto-approve.yml": self.caller(),
                "scorecard.yml": (
                    "jobs:\n  score:\n    steps:\n"
                    "      - uses: actions/checkout@" + PIN + "\n"
                    "        with:\n"
                    "          repository: victron-venus/venus-os-ci-toolkit\n"
                    "          ref: " + OTHER_PIN + "\n"
                    "          path: .scorecard-toolkit\n"
                ),
            })
            self.assertEqual(installer.checkout_pin_sites(root),
                             {OTHER_PIN: ["scorecard.yml (checkout ref)"]})
            self.assertIsNone(installer.executed_revision(root))
            with self.assertRaises(ValueError) as caught:
                installer.require_record_matches_workflows(root)
            self.assertIn(OTHER_PIN, str(caught.exception))
            self.assertIn("scorecard.yml (checkout ref)", str(caught.exception))

    def test_a_checkout_ref_that_is_an_expression_is_not_a_pin(self):
        # The drift check names its own checkout after the revision it reads, so
        # the match has to be a literal commit and not an expression: reading one
        # as a pin would make every consumer ambiguous with itself.
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {
                "auto-approve.yml": self.caller(),
                "toolkit-drift.yml": (
                    "jobs:\n  drift:\n    steps:\n"
                    "      - uses: actions/checkout@" + PIN + "\n"
                    "        with:\n"
                    "          repository: victron-venus/venus-os-ci-toolkit\n"
                    "          ref: ${{ steps.revision.outputs.revision }}\n"
                    "          path: .toolkit\n"
                ),
            })
            self.assertEqual(installer.checkout_pin_sites(root), {})
            self.assertEqual(installer.executed_revision(root), PIN)

    def test_a_tree_naming_two_revisions_fails_and_says_which(self):
        # Two revisions describe two renders, so there is nothing to compare — and
        # returning early on an input the check cannot read is how these trees read
        # as passes for two days. The failure names every revision and every file.
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {
                "auto-approve.yml": self.caller(),
                "ci.yml": self.caller(OTHER_PIN),
            }, policy=POLICY_TEXT)
            summary = Path(temporary) / "summary.md"
            with patch.dict("os.environ", {"GITHUB_STEP_SUMMARY": str(summary)}):
                with patch("sys.stdout", new_callable=io.StringIO) as printed:
                    with self.assertRaises(ValueError) as caught:
                        installer.require_record_matches_workflows(root)
            message = str(caught.exception)
            for expected in (PIN, OTHER_PIN, "auto-approve.yml", "ci.yml",
                             "ambiguous_pins=2", "ambiguous_pin_files=2",
                             "align the call sites with a render"):
                self.assertIn(expected, message)
            self.assertIn("ambiguous_pins=2", printed.getvalue())
            self.assertIn("ambiguous_pins=2", summary.read_text())

    def test_the_read_only_check_fails_on_an_ambiguous_tree(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {
                "auto-approve.yml": self.caller(),
                "ci.yml": self.caller(OTHER_PIN),
            }, policy=POLICY_TEXT)
            with patch.object(installer, "render", side_effect=AssertionError("must not render")):
                with self.assertRaises(ValueError) as caught:
                    installer.check_vendored(root)
            self.assertIn("no single record describes it", str(caught.exception))

    def test_one_revision_has_no_notice(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {"auto-approve.yml": self.caller()})
            self.assertIsNone(installer.ambiguous_pin_notice(root, "verdict"))

    def test_two_revisions_are_never_recorded_as_one(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {
                "auto-approve.yml": self.caller(PIN),
                "auto-merge.yml": self.caller(OTHER_PIN),
            })
            self.assertIsNone(installer.executed_revision(root))
            with self.assertRaises(ValueError):
                installer.record_revision(root)
            self.assertEqual((root / installer.POLICY_FILE).read_text(encoding="utf-8"),
                             POLICY_TEXT)

    def test_a_record_that_differs_from_the_workflows_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {"auto-approve.yml": self.caller()})
            with self.assertRaises(ValueError) as refused:
                installer.require_record_matches_workflows(root)
            self.assertIn(PIN, str(refused.exception))
            self.assertIn("re-record", str(refused.exception))

    def test_the_read_only_check_refuses_before_rendering(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.consumer(temporary, {"auto-approve.yml": self.caller()})
            with patch.object(installer, "render") as render:
                with self.assertRaises(ValueError):
                    installer.check_vendored(root)
            render.assert_not_called()


class VendoredCheckTests(unittest.TestCase):
    """Exercise the read-only mode without a per-repository allow list."""

    def write_policy(self, consumer, policy):
        """Write the only file the read-only check inspects before rendering."""
        (consumer / ".release-policy.json").write_text(json.dumps(policy), encoding="utf-8")

    def test_consumer_is_compared_with_its_full_render(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            installer, "render", return_value={"scripts/release.py": "full"}
        ) as full:
            self.write_policy(Path(temporary), {"repository": "owner/other"})
            self.assertEqual(
                installer.check_vendored(Path(temporary)),
                {"scripts/release.py": "full"},
            )
        full.assert_called_once()

    def test_recorded_revision_must_match_this_checkout(self):
        """An old pin must name its own revision, not another one's drift."""
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
        ), patch.object(installer, "toolkit_revision", return_value="2" * 40), \
                patch.object(installer, "render") as full, \
                patch.object(sys, "stderr", errors):
            self.write_policy(Path(temporary), {
                "repository": "owner/other",
                "versioning": {"schema": 1, "toolkit_revision": "1" * 40},
            })
            self.assertEqual(installer.main(), 1)
        message = errors.getvalue()
        self.assertIn("1" * 40, message)
        self.assertIn("2" * 40, message)
        self.assertIn("run the check from the recorded revision", message)
        full.assert_not_called()

    def test_unproven_checkout_revision_refuses_to_compare(self):
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
        ), patch.object(installer, "toolkit_revision", return_value=None), \
                patch.object(installer, "render") as full, \
                patch.object(sys, "stderr", errors):
            self.write_policy(Path(temporary), {
                "repository": "owner/other",
                "versioning": {"schema": 1, "toolkit_revision": "1" * 40},
            })
            self.assertEqual(installer.main(), 1)
        self.assertIn("cannot prove this toolkit revision", errors.getvalue())
        full.assert_not_called()

    def test_recorded_revision_must_be_a_full_commit(self):
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
        ), patch.object(installer, "render") as full, patch.object(sys, "stderr", errors):
            self.write_policy(Path(temporary), {
                "repository": "owner/other",
                "versioning": {"schema": 1, "toolkit_revision": "main"},
            })
            self.assertEqual(installer.main(), 1)
        self.assertIn("full 40-character commit SHA", errors.getvalue())
        full.assert_not_called()

    def test_partial_bundle_fails_closed(self):
        """A consumer with only part of the toolkit must report the other files."""
        with tempfile.TemporaryDirectory() as temporary:
            consumer = Path(temporary)
            shutil.copytree(installer.ROOT / ".github/workflows", consumer / ".github/workflows")
            shutil.copyfile(installer.ROOT / installer.POLICY_FILE, consumer / installer.POLICY_FILE)
            shutil.copyfile(installer.ROOT / ".github/fuzz.json", consumer / ".github/fuzz.json")
            policy = json.loads((consumer / installer.POLICY_FILE).read_text(encoding="utf-8"))
            # The copy pins the toolkit's own workflows; record what they run so the
            # subject under test stays the missing files, not a stale record.
            revision = installer.executed_revision(consumer)
            self.assertIsNotNone(revision)
            policy["versioning"]["toolkit_revision"] = revision
            (consumer / installer.POLICY_FILE).write_text(json.dumps(policy), encoding="utf-8")
            expected = installer.render(consumer)
            kept = "scripts/release.py"
            (consumer / kept).parent.mkdir()
            (consumer / kept).write_text(expected[kept], encoding="utf-8")
            errors = io.StringIO()
            with patch.object(
                sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
            ), patch.object(installer, "toolkit_revision", return_value=revision), \
                    patch.object(sys, "stderr", errors):
                self.assertEqual(installer.main(), 1)
            message = errors.getvalue()
            self.assertIn("Generated files drifted", message)
            self.assertIn(".github/workflows/quality-gate.yml", message)
            self.assertNotIn(kept, message)

    def test_vendored_check_refuses_to_render(self):
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            sys, "argv", ["install_release.py", temporary, "--vendored-check"]
        ), patch.object(sys, "stderr", errors):
            self.assertEqual(installer.main(), 1)
        self.assertIn("read-only", errors.getvalue())

    def test_vendored_check_reports_each_drifted_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            consumer = Path(temporary)
            (consumer / "scripts").mkdir()
            (consumer / "scripts/release.py").write_text("stale")
            errors = io.StringIO()
            with patch.object(
                sys, "argv", ["install_release.py", temporary, "--vendored-check", "--check"]
            ), patch.object(
                installer, "check_vendored",
                return_value={"scripts/release.py": "fresh"},
            ), patch.object(sys, "stderr", errors):
                self.assertEqual(installer.main(), 1)
            self.assertIn("Generated files drift", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
