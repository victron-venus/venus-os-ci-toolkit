"""Every file a packaged file invokes by path must be in the source inventory.

`#878` proved the inventory covered the file *types* a package needs and `#881` proved
it covered the data a shipped test loads. The composite actions were the remaining
hole, and it cost a red main: `actions/setup-go/action.yml` runs `cache-key.sh` beside
it and `tests/test_cache_lifecycle.py` runs that script directly, but neither was in
the inventory, so the archive shipped the wrapper without its payload. In the checkout
every test passed; inside the package five of them died on `bash` exit 127, because
the suite that matters is the one the archive can run.
"""

import unittest
from pathlib import Path

from scripts import toolkit_source

ROOT = Path(__file__).resolve().parents[1]


def invoked(declared):
    """Map each packaged path a packaged file invokes to the files that invoke it."""
    found = {}
    for name in sorted(declared):
        for named in toolkit_source.invoked_paths(ROOT, name):
            found.setdefault(named, []).append(name)
    return found


class InvokedFileTests(unittest.TestCase):
    def test_every_file_a_packaged_file_invokes_is_declared(self):
        """An invocation the archive cannot resolve is a test the archive cannot run."""
        declared = set(toolkit_source.inventory(ROOT))
        # One walk answers both the verdict and the message that explains it; asking
        # twice was two passes over 800 files for the same answer.
        found = invoked(declared)
        missing = sorted(named for named in found if named not in declared)
        self.assertEqual(
            missing, [],
            "Files invoked by the package but missing from source-files.json: " + ", ".join(
                named + " (invoked by " + ", ".join(found[named]) + ")"
                for named in missing))

    def test_the_walk_reaches_the_cache_key_the_archive_once_dropped(self):
        """Negative control: the inventory is only as good as the walk that reads it."""
        declared = set(toolkit_source.inventory(ROOT))
        self.assertIn("actions/setup-go/cache-key.sh", declared,
                      "The shipped inventory must declare the setup-go cache key script")
        self.assertEqual(
            toolkit_source.invoked_paths(ROOT, "actions/setup-go/action.yml"),
            ["actions/setup-go/cache-key.sh"],
            "The invocation walk no longer resolves the script the wrapper runs beside it")
        self.assertEqual(
            toolkit_source.invoked_paths(ROOT, "tests/test_cache_lifecycle.py"),
            ["scripts/prune_pull_request_caches.sh"],
            "The invocation walk no longer resolves a path a shipped test names")


if __name__ == "__main__":
    unittest.main()
