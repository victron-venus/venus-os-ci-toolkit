"""The render records what it delivered, so a consumer can trust the record.

A consumer check that admits render output on a header alone admits anything that
types the header. These tests hold the stronger property: the producer writes the
path, the digest of the exact bytes and the toolkit revision it rendered from, a
re-render replaces a stale record, and a stale record fails the read-only check
instead of quietly describing a tree that has moved on.
"""

import hashlib
import importlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
installer = importlib.import_module("install_release")

REVISION = "b" * 40
DELIVERED = {
    "docs/release-workflow.md": "# CI and release operations\n",
    "scripts/release.py": "# Vendored release toolkit\nVALUE = 1\n",
}


class RenderRecordTests(unittest.TestCase):
    def record(self, files=None, revision=REVISION):
        return json.loads(
            installer.render_record(dict(files or DELIVERED), revision)  # type: ignore[attr-defined]
        )

    def test_the_record_lists_every_delivered_path_with_its_digest(self):
        record = self.record()
        self.assertEqual(record["schema"], 1)
        self.assertEqual(record["revision"], REVISION)
        self.assertEqual(record["source"], "venus-os-ci-toolkit/scripts/install_release.py")
        self.assertEqual(sorted(record["files"]), sorted(DELIVERED))
        for name, text in DELIVERED.items():
            self.assertEqual(
                record["files"][name],
                hashlib.sha256(text.encode("utf-8")).hexdigest(),
                f"{name} is recorded by the bytes the render wrote",
            )

    def test_the_record_does_not_account_for_itself(self):
        self.assertNotIn(installer.RENDER_RECORD_PATH, self.record()["files"])  # type: ignore[attr-defined]

    def test_the_revision_defaults_to_the_checkout_that_renders(self):
        self.assertRegex(installer.toolkit_revision(), r"^[0-9a-f]{40}$")  # type: ignore[attr-defined]
        self.assertEqual(self.record(revision=None)["revision"], installer.toolkit_revision())  # type: ignore[attr-defined]

    def test_a_render_that_cannot_name_its_revision_is_refused(self):
        with mock.patch.object(installer, "toolkit_revision", return_value=None):
            with self.assertRaises(ValueError) as raised:
                installer.render_record(dict(DELIVERED))  # type: ignore[attr-defined]
        self.assertIn("without the revision it came from", str(raised.exception))

    def test_a_tree_that_states_no_revision_still_cannot_record(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "source-files.json").write_text("[]")
        with mock.patch.object(installer, "ROOT", root):
            with self.assertRaises(ValueError) as raised:
                installer.render_record(dict(DELIVERED))  # type: ignore[attr-defined]
        self.assertIn("without the revision it came from", str(raised.exception))

    def test_an_unpacked_archive_records_the_revision_it_states(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "source-files.json").write_text("[]")
        (root / installer.source_revision.MEMBER).write_text(REVISION + "\n")
        with mock.patch.object(installer, "ROOT", root):
            self.assertEqual(installer.toolkit_revision(), REVISION)  # type: ignore[attr-defined]
            record = json.loads(installer.render_record(dict(DELIVERED)))  # type: ignore[attr-defined]
        self.assertEqual(record["revision"], REVISION)

    def test_a_stale_record_is_refused_and_a_re_render_replaces_it(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        files = dict(DELIVERED)
        files[installer.RENDER_RECORD_PATH] = installer.render_record(  # type: ignore[attr-defined]
            dict(DELIVERED), REVISION
        )
        installer.compare_or_write(directory, files, check=False)  # type: ignore[attr-defined]
        self.assertEqual(installer.compare_or_write(directory, files, check=True), [])  # type: ignore[attr-defined]

        # The record alone goes stale - the delivered bytes are untouched.
        record = json.loads((directory / installer.RENDER_RECORD_PATH).read_text())  # type: ignore[attr-defined]
        record["revision"] = "c" * 40
        (directory / installer.RENDER_RECORD_PATH).write_text(json.dumps(record))  # type: ignore[attr-defined]
        self.assertEqual(
            installer.compare_or_write(directory, files, check=True),  # type: ignore[attr-defined]
            [installer.RENDER_RECORD_PATH],  # type: ignore[attr-defined]
        )
        installer.compare_or_write(directory, files, check=False)  # type: ignore[attr-defined]
        self.assertEqual(installer.compare_or_write(directory, files, check=True), [])  # type: ignore[attr-defined]

        # A delivered script moves while the record still describes the old bytes.
        (directory / "scripts/release.py").write_text("# Vendored release toolkit\nVALUE = 2\n")
        self.assertEqual(
            installer.compare_or_write(directory, files, check=True),  # type: ignore[attr-defined]
            ["scripts/release.py"],
        )

    def test_a_consumer_render_records_itself_and_the_toolkit_render_does_not(self):
        files = installer.render(ROOT)  # type: ignore[attr-defined]
        self.assertNotIn(installer.RENDER_RECORD_PATH, files)  # type: ignore[attr-defined]
        with mock.patch.object(installer, "is_consumer", return_value=True):
            with mock.patch.object(installer, "prepare_consumer_files", lambda _directory, files: files):
                files = installer.render(ROOT)  # type: ignore[attr-defined]
        record = json.loads(files[installer.RENDER_RECORD_PATH])  # type: ignore[attr-defined]
        self.assertEqual(record["revision"], installer.toolkit_revision())  # type: ignore[attr-defined]
        for name, text in files.items():
            if name == installer.RENDER_RECORD_PATH:  # type: ignore[attr-defined]
                continue
            self.assertEqual(
                record["files"][name], hashlib.sha256(text.encode("utf-8")).hexdigest()
            )


class RenderChannelTests(unittest.TestCase):
    """The record names the promotion the pin followed, beside the revision it pins.

    `revision` stays the full 40-character commit a consumer pins, because a
    `uses:` reference cannot follow a moving ref. `channel` is the other half of
    the same fact: which promotion the pin followed, so a reader of the record can
    tell a deliberate release from a render somebody made from a commit.
    """

    def test_the_record_names_the_channel_beside_the_revision(self):
        record = json.loads(installer.render_record(dict(DELIVERED), REVISION, "stable"))  # type: ignore[attr-defined]
        self.assertEqual(record["revision"], REVISION)
        self.assertEqual(record["channel"], "stable")
        self.assertEqual(sorted(record["files"]), sorted(DELIVERED))
        self.assertEqual(list(record), ["schema", "source", "revision", "channel", "files"])

    def test_a_render_that_was_told_no_channel_writes_none(self):
        self.assertNotIn("channel", json.loads(installer.render_record(dict(DELIVERED), REVISION)))  # type: ignore[attr-defined]

    def test_a_channel_that_is_not_a_channel_name_is_refused(self):
        for bad in ("Stable", "channel/stable", "", "stable\n", "-stable", "a" * 40, "stable "):
            with self.subTest(bad=bad), self.assertRaises(ValueError) as raised:
                installer.render_record(dict(DELIVERED), REVISION, bad)  # type: ignore[attr-defined]
            self.assertIn("channel", str(raised.exception).lower())

    def test_a_channel_a_check_cannot_compute_is_not_drift_and_a_revision_is(self):
        # A consumer's drift gate renders the record from the revision it pins and
        # knows no channel, so the channel is not a fact it can dispute - while the
        # delivered bytes and the revision are the whole of what it compares.
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        files = dict(DELIVERED)
        files[installer.RENDER_RECORD_PATH] = installer.render_record(  # type: ignore[attr-defined]
            dict(DELIVERED), REVISION, "stable"
        )
        installer.compare_or_write(directory, files, check=False)  # type: ignore[attr-defined]
        unchecked = dict(files)
        unchecked[installer.RENDER_RECORD_PATH] = installer.render_record(  # type: ignore[attr-defined]
            dict(DELIVERED), REVISION
        )
        self.assertEqual(installer.compare_or_write(directory, unchecked, check=True), [])  # type: ignore[attr-defined]
        other = dict(files)
        other[installer.RENDER_RECORD_PATH] = installer.render_record(  # type: ignore[attr-defined]
            dict(DELIVERED), "c" * 40, "stable"
        )
        self.assertEqual(
            installer.compare_or_write(directory, other, check=True),  # type: ignore[attr-defined]
            [installer.RENDER_RECORD_PATH],  # type: ignore[attr-defined]
        )

    def test_the_channel_is_given_to_a_render_and_to_the_check_and_to_no_other_mode(self):
        """`--render-channel` writes a record, so it belongs to a render or a check."""
        errors = io.StringIO()
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with (
            mock.patch.object(sys, "argv", ["install_release.py", str(directory),
                                            "--record-revision", "--render-channel", "stable"]),
            mock.patch.object(sys, "stderr", errors),
        ):
            self.assertEqual(installer.main(), 1)
        self.assertIn("--render-channel", errors.getvalue())

    def test_a_render_told_the_channel_writes_it_into_the_record(self):
        with mock.patch.object(installer, "is_consumer", return_value=True):
            with mock.patch.object(installer, "prepare_consumer_files",
                                  lambda _directory, files: files):
                files = installer.render(ROOT, "stable")  # type: ignore[attr-defined]
        record = json.loads(files[installer.RENDER_RECORD_PATH])  # type: ignore[attr-defined]
        self.assertEqual(record["channel"], "stable")


class SourceInventoryTests(unittest.TestCase):
    def tree(self, declared=None):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        if declared is not None:
            (directory / installer.SOURCE_INVENTORY_PATH).write_text(json.dumps(declared) + "\n")  # type: ignore[attr-defined]
        return directory

    def test_a_render_declares_the_maintained_paths_it_writes(self):
        directory = self.tree(["source-files.json", "scripts/own.py", "tests/test_own.py"])
        merged = installer.merged_source_inventory(directory, {  # type: ignore[attr-defined]
            "scripts/own.py": "",
            "scripts/rendered.py": "",
            ".github/release-tests/test_rendered.py": "",
            ".github/release-tests/fixtures/base_reads/x.json": "",
            ".github/workflow-tests/test_contracts.py": "",
            ".github/fuzz.json": "{}",
            "docs/release-workflow.md": "",
        })
        self.assertEqual(json.loads(merged), [
            ".github/fuzz.json",
            ".github/release-tests/fixtures/base_reads/x.json",
            ".github/release-tests/test_rendered.py",
            ".github/workflow-tests/test_contracts.py",
            "scripts/own.py",
            "scripts/rendered.py",
            "source-files.json",
            "tests/test_own.py",
        ])

    def test_a_tree_without_an_inventory_is_left_alone(self):
        directory = self.tree()
        self.assertIsNone(installer.merged_source_inventory(directory, {"scripts/a.py": ""}))  # type: ignore[attr-defined]

    def test_the_check_reports_an_undeclared_rendered_path(self):
        directory = self.tree(["source-files.json"])
        (directory / "scripts").mkdir()
        (directory / "scripts/rendered.py").write_text("")
        files = {"scripts/rendered.py": ""}
        self.assertEqual(
            installer.compare_or_write(directory, files, check=True),  # type: ignore[attr-defined]
            [installer.SOURCE_INVENTORY_PATH],  # type: ignore[attr-defined]
        )
        installer.compare_or_write(directory, files, check=False)  # type: ignore[attr-defined]
        self.assertEqual(installer.compare_or_write(directory, files, check=True), [])  # type: ignore[attr-defined]
        self.assertEqual(
            json.loads((directory / installer.SOURCE_INVENTORY_PATH).read_text()),  # type: ignore[attr-defined]
            ["scripts/rendered.py", "source-files.json"],
        )


if __name__ == "__main__":
    unittest.main()
