"""The render records what it delivered, so a consumer can trust the record.

A consumer check that admits render output on a header alone admits anything that
types the header. These tests hold the stronger property: the producer writes the
path, the digest of the exact bytes and the toolkit revision it rendered from, a
re-render replaces a stale record, and a stale record fails the read-only check
instead of quietly describing a tree that has moved on.
"""

import hashlib
import importlib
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


if __name__ == "__main__":
    unittest.main()
