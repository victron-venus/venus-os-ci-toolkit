"""Every data file a shipped test loads must be declared in the source inventory."""

import ast
import unittest
from pathlib import Path

from scripts import toolkit_source

ROOT = Path(__file__).resolve().parents[1]


def literals(path):
    """Return every string constant a module contains."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)}


def shipped_tests(declared):
    """Walk the test modules the source archive ships."""
    for name in sorted(declared):
        module = ROOT / name
        if name.startswith("tests/") and name.endswith(".py") and module.is_file():
            yield module


# A name longer than the strictest filesystem this suite runs on can hold cannot be a
# file, so a prose constant is not probed for one. The bound is the POSIX minimum
# PATH_MAX, several times the 1024 bytes a macOS path allows and four times Linux's.
MAX_NAME = 4096


def named_test_data(module):
    """Resolve each string constant to a shipped-under-tests data file it names."""
    for raw in literals(module):
        if not raw or "\n" in raw or len(raw) > MAX_NAME:
            continue
        for base in (module.parent, ROOT):
            try:
                target = base / raw
                if not target.is_file():
                    continue
                named = target.resolve().relative_to(ROOT.resolve()).as_posix()
            except (OSError, ValueError):
                # A long command string is not a path, and a name the filesystem
                # refuses cannot be a fixture either.
                continue
            if named.startswith("tests/") and not named.endswith(".py"):
                yield named


class ShippedTestDataTests(unittest.TestCase):
    def test_every_test_data_file_a_shipped_test_names_is_declared(self):
        """An undeclared fixture is invisible in a checkout and fatal in the archive."""
        declared = set(toolkit_source.inventory(ROOT))
        undeclared = {
            named
            for module in shipped_tests(declared)
            for named in named_test_data(module)
            if named not in declared
        }
        self.assertEqual(
            sorted(undeclared), [],
            "Shipped test data missing from source-files.json: " + ", ".join(sorted(undeclared)))

    def test_the_walk_reaches_a_known_fixture(self):
        """Negative control: the walk finds the admission dump the archive once dropped."""
        fixture = "tests/fixtures/qualification-admission-policies.json"
        self.assertTrue(fixture in toolkit_source.inventory(ROOT),
                        "The shipped inventory must declare the qualification admission dump")
        self.assertEqual(
            set(named_test_data(ROOT / "tests/test_runner_qualification.py")),
            {fixture},
            "The fixture walk no longer resolves the qualification admission dump")
