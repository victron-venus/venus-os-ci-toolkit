"""A tree names the revision it is, from its checkout or from its archive.

A released archive is both a supported shape and not a checkout, so the two
answers have to be told apart without either one becoming a licence to record an
unattributed render: a checkout answers with its own commit, an archive with the
revision its packager stated, and a tree that states neither still answers
nothing.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import source_revision  # noqa: E402

REVISION = "d" * 40
# The caller's repository must never be the one these fixtures commit into.
FIXTURE_ENV = {name: value for name, value in os.environ.items()
               if name not in ("GIT_DIR", "GIT_WORK_TREE")}


class SourceRevisionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def state(self, text):
        (self.root / source_revision.MEMBER).write_text(text)

    def commit(self, directory):
        environment = dict(FIXTURE_ENV)
        for arguments in (
            ["git", "init", "-q"],
            ["git", "add", "file"],
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"],
        ):
            subprocess.run(arguments, cwd=directory, env=environment, check=True)
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=directory, env=environment, text=True
        ).strip()

    def checkout(self, name):
        directory = self.root / name
        directory.mkdir()
        # Distinct content per fixture: two identical commits would share a sha.
        (directory / "file").write_text(f"content of {name}\n")
        return directory, self.commit(directory)

    def test_a_tree_without_git_and_without_a_statement_names_nothing(self):
        self.assertIsNone(source_revision.checkout(self.root))
        self.assertIsNone(source_revision.recorded(self.root))
        self.assertIsNone(source_revision.current(self.root))

    def test_an_archive_states_the_revision_its_packager_built_from(self):
        self.state(source_revision.member_bytes(REVISION).decode())
        self.assertEqual(source_revision.recorded(self.root), REVISION)
        self.assertEqual(source_revision.current(self.root), REVISION)

    def test_a_checkout_answers_with_its_own_commit(self):
        directory, head = self.checkout("repository")
        # A statement left in the tree by an older unpack never overrides the
        # commit the tree actually is.
        (directory / source_revision.MEMBER).write_text(
            source_revision.member_bytes(REVISION).decode()
        )
        self.assertEqual(source_revision.current(directory), head)

    def test_a_selector_in_the_environment_does_not_redirect_the_answer(self):
        other, _ = self.checkout("other")
        target, head = self.checkout("target")
        environment = dict(FIXTURE_ENV)
        environment.update({"GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(other)})
        with mock.patch.dict(os.environ, environment, clear=True):
            self.assertEqual(source_revision.checkout(target), head)
        # The same selector, obeyed, is what git answers without the guard.
        redirected = subprocess.check_output(
            ["git", "-C", str(target), "rev-parse", "HEAD"], env=environment, text=True
        ).strip()
        self.assertNotEqual(redirected, head)

    def test_a_statement_that_is_not_a_commit_is_not_an_answer(self):
        for text in ("main", REVISION[:-1], REVISION.upper(), "", REVISION + "\nextra\n"):
            with self.subTest(text=text):
                self.state(text)
                self.assertIsNone(source_revision.recorded(self.root))

    def test_a_statement_that_is_not_a_regular_file_is_not_an_answer(self):
        (self.root / "target").write_text(REVISION + "\n")
        (self.root / source_revision.MEMBER).symlink_to(self.root / "target")
        self.assertIsNone(source_revision.recorded(self.root))

    def test_only_a_full_commit_can_be_stated(self):
        with self.assertRaises(ValueError):
            source_revision.member_bytes("main")


if __name__ == "__main__":
    unittest.main()
