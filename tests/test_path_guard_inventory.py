"""The path-guard inventory rejects new reviewed_path copies and stale allowances."""

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import textwrap
import unittest
from unittest import mock

from scripts import check_path_guard_inventory as check


GUARD = """\
from pathlib import Path


def confined(root, value):
    path = Path(value)
    if ".." in path.parts:
        raise ValueError("traversal")
    return path.resolve().is_relative_to(root)
"""

OUTPUT_ONLY = """\
from pathlib import Path


def output(root, value):
    return Path(value).resolve().is_relative_to(root)
"""

CONDITIONAL_GUARD = """\
from pathlib import Path

if True:
    def conditional(root, value):
        if ".." in Path(value).parts:
            raise ValueError("traversal")
        return Path(value).resolve().is_relative_to(root)
"""

METHOD_GUARD = """\
from pathlib import Path


class Guarded:
    def method(self, root, value):
        try:
            if ".." in Path(value).parts:
                raise ValueError("traversal")
            return Path(value).resolve().is_relative_to(root)
        except ValueError:
            raise
"""

QUOTED_ENGINE = """\
ENGINE = '''
def confined(root, value):
    if ".." in value.parts:
        raise ValueError("traversal")
    return value.resolve().is_relative_to(root)
'''
"""


def run_main(root, allowed):
    stdout, stderr = io.StringIO(), io.StringIO()
    with mock.patch.object(check, "ALLOWED_GUARDS", allowed), \
            redirect_stdout(stdout), redirect_stderr(stderr):
        status = check.main(["--root", str(root)])
    return status, stdout.getvalue(), stderr.getvalue()


class PathGuardInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, name, source):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(source))
        return name

    def declare(self, *names):
        (self.root / "source-files.json").write_text(json.dumps(sorted(names)))

    def test_repository_inventory_matches_the_reviewed_allowlist(self):
        status, stdout, stderr = run_main(
            Path(__file__).resolve().parents[1], check.ALLOWED_GUARDS)
        self.assertEqual(status, 0, stderr)
        self.assertIn("reviewed local path guards", stdout)

    def test_allowlist_is_sorted_and_unique(self):
        keys = list(check.ALLOWED_GUARDS)
        self.assertEqual(keys, sorted(set(keys)))

    def test_new_local_confinement_guard_is_rejected(self):
        module = self.write("scripts/guard.py", GUARD)
        self.declare(module)
        status, stdout, stderr = run_main(self.root, {})
        self.assertEqual(status, 1)
        self.assertIn("scripts/guard.py:confined", stderr)
        self.assertIn("confinement-guard", stderr)
        self.assertIn("reviewed_path()", stderr)
        self.assertNotIn("reviewed local path guards", stdout)

    def test_allowlisted_copy_is_accepted(self):
        module = self.write("scripts/guard.py", GUARD)
        self.declare(module)
        status, stdout, stderr = run_main(
            self.root, {"scripts/guard.py:confined": "reviewed local guard"})
        self.assertEqual(status, 0, stderr)
        self.assertIn("1 reviewed local path guards", stdout)

    def test_second_copy_in_an_allowlisted_module_is_rejected(self):
        module = self.write(
            "scripts/guard.py", GUARD + "\n\ndef confined_again(root, value):\n"
            "    if '..' in Path(value).parts:\n"
            "        raise ValueError('traversal')\n"
            "    return Path(value).resolve().is_relative_to(root)\n")
        self.declare(module)
        status, stdout, stderr = run_main(
            self.root, {"scripts/guard.py:confined": "reviewed local guard"})
        self.assertEqual(status, 1)
        self.assertIn("scripts/guard.py:confined_again", stderr)
        self.assertNotIn("scripts/guard.py:confined re-implements", stderr)

    def test_stale_allowance_is_rejected(self):
        module = self.write("scripts/guard.py", OUTPUT_ONLY)
        self.declare(module)
        status, stdout, stderr = run_main(
            self.root, {"scripts/guard.py:removed": "reviewed local guard"})
        self.assertEqual(status, 1)
        self.assertIn("no longer carries a local reviewed_path copy", stderr)

    def test_guard_inside_a_module_level_block_is_rejected(self):
        module = self.write("scripts/guard.py", CONDITIONAL_GUARD)
        self.declare(module)
        status, stdout, stderr = run_main(self.root, {})
        self.assertEqual(status, 1)
        self.assertIn("scripts/guard.py:conditional", stderr)

    def test_guard_inside_a_method_block_is_rejected(self):
        module = self.write("scripts/guard.py", METHOD_GUARD)
        self.declare(module)
        status, stdout, stderr = run_main(self.root, {})
        self.assertEqual(status, 1)
        self.assertIn("scripts/guard.py:Guarded.method", stderr)

    def test_quoted_engine_source_is_not_a_copy(self):
        module = self.write("scripts/migration.py", QUOTED_ENGINE)
        self.declare(module)
        status, stdout, stderr = run_main(self.root, {})
        self.assertEqual(status, 0, stderr)

    def test_output_containment_without_rejection_is_not_a_copy(self):
        module = self.write("scripts/output.py", OUTPUT_ONLY)
        self.declare(module)
        status, stdout, stderr = run_main(self.root, {})
        self.assertEqual(status, 0, stderr)

    def test_modules_outside_the_inventory_are_not_read(self):
        self.write("scripts/guard.py", GUARD)
        declared = self.write("scripts/other.py", OUTPUT_ONLY)
        self.declare(declared)
        status, stdout, stderr = run_main(self.root, {})
        self.assertEqual(status, 0, stderr)

    def test_missing_inventory_is_not_a_pass(self):
        status, stdout, stderr = run_main(self.root, {})
        self.assertEqual(status, 2)
        self.assertIn("could not be read", stderr)

    def test_unparsable_declared_module_is_not_a_pass(self):
        module = self.write("scripts/broken.py", "def broken(\n")
        self.declare(module)
        status, stdout, stderr = run_main(self.root, {})
        self.assertEqual(status, 2)
        self.assertIn("could not be read", stderr)


if __name__ == "__main__":
    unittest.main()
