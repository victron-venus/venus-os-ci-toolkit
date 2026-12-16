"""A tree names the revision it is, from its checkout or from its archive.

A released archive is both a supported shape and not a checkout, so the two
answers have to be told apart without either one becoming a licence to record an
unattributed render: a checkout answers with its own commit, an archive with the
revision its packager stated, and a tree that states neither still answers
nothing.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import source_revision  # noqa: E402

REVISION = "d" * 40


class SourceRevisionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def state(self, text):
        (self.root / source_revision.MEMBER).write_text(text)

    def test_a_tree_without_git_and_without_a_statement_names_nothing(self):
        self.assertIsNone(source_revision.checkout(self.root))
        self.assertIsNone(source_revision.recorded(self.root))
        self.assertIsNone(source_revision.current(self.root))

    def test_an_archive_states_the_revision_its_packager_built_from(self):
        self.state(source_revision.member_bytes(REVISION).decode())
        self.assertEqual(source_revision.recorded(self.root), REVISION)
        self.assertEqual(source_revision.current(self.root), REVISION)

    def test_a_checkout_answers_with_its_own_commit(self):
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        (self.root / "file").write_text("content\n")
        subprocess.run(["git", "add", "file"], cwd=self.root, check=True)
        subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"],
            cwd=self.root, check=True,
        )
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.root, text=True).strip()
        # A statement left in the tree by an older unpack never overrides the
        # commit the tree actually is.
        self.state(source_revision.member_bytes(REVISION).decode())
        self.assertEqual(source_revision.current(self.root), head)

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
