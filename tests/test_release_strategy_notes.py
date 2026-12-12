"""The generated runbook must carry a consumer's reviewed release-note policy."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def module(name):
    """Load a toolkit script directly without executing its command entry point."""
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


generator = module("install_release")


class ReleaseStrategyNotesTests(unittest.TestCase):
    def strategy(self, root):
        return generator.release_strategy(
            root, {"repository": "owner/repo", "versioning": None}
        )

    def test_consumer_without_a_policy_gets_no_local_block(self):
        with tempfile.TemporaryDirectory() as temp:
            text = self.strategy(Path(temp))
        self.assertNotIn(generator.LOCAL_NOTES_BEGIN, text)
        self.assertNotIn(generator.LOCAL_NOTES_END, text)

    def test_reviewed_requirements_are_rendered_once_before_the_anchor(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "docs").mkdir()
            (root / "docs/release-notes-policy.md").write_text("### Required notes\n\nKeep me.\n")
            text = self.strategy(root)
        self.assertEqual(text.count(generator.LOCAL_NOTES_BEGIN), 1)
        self.assertEqual(text.count(generator.LOCAL_NOTES_END), 1)
        self.assertIn(
            generator.LOCAL_NOTES_BEGIN + "\n\n### Required notes\n\nKeep me.\n\n"
            + generator.LOCAL_NOTES_END + "\n\n" + generator.NOTES_ANCHOR,
            text,
        )

    def test_requirements_cannot_redeclare_the_boundaries(self):
        for notes in ("", "   ", generator.LOCAL_NOTES_BEGIN, generator.LOCAL_NOTES_END):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / "docs").mkdir()
                (root / "docs/release-notes-policy.md").write_text(notes)
                with self.subTest(notes=notes), self.assertRaises(ValueError):
                    self.strategy(root)


if __name__ == "__main__":
    unittest.main()
