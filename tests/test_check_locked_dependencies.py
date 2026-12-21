"""A pin the lock never learned must not stay green and mergeable."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_locked_dependencies  # noqa: E402

PROJECT = """[project]
name = "example"
version = "0.1.0"
dependencies = ["requests==2.32.0", "PyTurboJPEG==2.6.1"]

[project.optional-dependencies]
dev = ["ruff>=0.9"]

[dependency-groups]
dev = [
  "pytest-homeassistant==2026.12.3",
  {include-group = "build"},
]

[dependency-groups.build]
build = ["build==1.2.1"]
"""

LOCK = """version = 1
revision = 3

[[package]]
name = "example"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "requests"
version = "2.32.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pyturbojpeg"
version = "2.6.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest-homeassistant"
version = "2026.12.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "build"
version = "1.2.1"
source = { registry = "https://pypi.org/simple" }
"""


class LockedDependenciesTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def run_check(self, project: str, lock: str) -> tuple[int, str, str]:
        (self.root / "pyproject.toml").write_text(project, encoding="utf-8")
        (self.root / "uv.lock").write_text(lock, encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = check_locked_dependencies.main([str(self.root)])
        return code, out.getvalue(), err.getvalue()

    def lock_without(self, name: str) -> str:
        blocks = LOCK.split("\n[[package]]\n")
        kept = [blocks[0]] + [
            block for block in blocks[1:]
            if f'name = "{name}"' not in block.splitlines()[0]
        ]
        return "\n[[package]]\n".join(kept)

    def test_a_consistent_pair_passes(self) -> None:
        code, out, _ = self.run_check(PROJECT, LOCK)
        self.assertEqual(code, 0)
        self.assertIn("records every exact pin", out)

    def test_a_pin_the_lock_misses_fails(self) -> None:
        code, _, err = self.run_check(PROJECT, self.lock_without("pytest-homeassistant"))
        self.assertEqual(code, 1)
        self.assertIn("pytest-homeassistant==2026.12.3", err)
        self.assertIn("uv.lock has no entry", err)

    def test_a_pin_the_lock_holds_at_another_version_fails(self) -> None:
        stale = LOCK.replace(
            'name = "pytest-homeassistant"\nversion = "2026.12.3"',
            'name = "pytest-homeassistant"\nversion = "2026.11.1"',
        )
        code, _, err = self.run_check(PROJECT, stale)
        self.assertEqual(code, 1)
        self.assertIn("uv.lock records 2026.11.1", err)

    def test_the_name_the_bot_writes_matches_the_lock_spelling(self) -> None:
        # uv writes the PEP 503 name; the project may spell it PyTurboJPEG.
        renamed = LOCK.replace('name = "pyturbojpeg"', 'name = "PyTurboJPEG"')
        code, _, err = self.run_check(PROJECT, renamed)
        self.assertEqual(code, 0, err)

    def test_a_new_requirement_the_lock_never_saw_fails(self) -> None:
        # The bot adds a dependency and its lock regeneration fails: the name is
        # absent from the lock entirely, which is the same defect as a moved pin.
        project = PROJECT.replace(
            '"requests==2.32.0"', '"requests==2.32.0", "wakeonlan==4.0.0"'
        )
        code, _, err = self.run_check(project, LOCK)
        self.assertEqual(code, 1)
        self.assertIn("wakeonlan==4.0.0", err)

    def test_ranges_and_extras_are_not_asserted(self) -> None:
        project = PROJECT.replace(
            '"requests==2.32.0"',
            '"requests>=2.31", "uvicorn[standard]>=0.30"',
        )
        code, _, err = self.run_check(project, LOCK)
        self.assertEqual(code, 0, err)
        self.assertNotIn("uvicorn", err)

    def test_a_marker_qualified_pin_is_still_asserted(self) -> None:
        # A universal lock records every marker branch, so an exact pin behind a
        # platform marker must appear too.
        project = PROJECT.replace(
            '"requests==2.32.0"',
            '"requests==2.32.0", "tomli==2.1.0; python_version < \'3.11\'"',
        )
        code, _, err = self.run_check(project, LOCK)
        self.assertEqual(code, 1)
        self.assertIn("tomli==2.1.0", err)

    def test_a_declared_local_source_is_skipped(self) -> None:
        project = PROJECT + '\n[tool.uv.sources]\nshared = { path = "../shared" }\n'
        project = project.replace(
            '"requests==2.32.0"', '"requests==2.32.0", "shared==0.0.0"'
        )
        code, _, err = self.run_check(project, LOCK)
        self.assertEqual(code, 0, err)

    def test_a_lock_recorded_local_source_is_skipped(self) -> None:
        project = PROJECT.replace(
            '"requests==2.32.0"', '"requests==2.32.0", "shared==0.0.0"'
        )
        lock = LOCK + '\n[[package]]\nname = "shared"\nversion = "0.0.0"\n'\
            'source = { workspace = true }\n'
        code, _, err = self.run_check(project, lock)
        self.assertEqual(code, 0, err)

    def test_a_tree_without_the_pair_passes(self) -> None:
        (self.root / "pyproject.toml").write_text(PROJECT, encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = check_locked_dependencies.main([str(self.root)])
        self.assertEqual(code, 0)
        self.assertIn("nothing to check", out.getvalue())

    def test_the_toolkit_own_tree_passes(self) -> None:
        # The toolkit ships no uv.lock of its own, so the step is inert here.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(check_locked_dependencies.main([str(ROOT)]), 0)


if __name__ == "__main__":
    unittest.main()
