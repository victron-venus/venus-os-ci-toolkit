"""Formatted samples in rendered documentation.

Consumers run `ruff format --check` over their whole checkout, so a fenced
Python sample in documentation the installer writes into a consumer repository
is source they format. A sample that is not format-clean therefore fails the
consumer's lint job, not the toolkit's.
"""

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# install_release.py writes docs/VERSIONING.md and README.md into consumers;
# check every document next to them so a new sample cannot arrive unformatted.
TARGETS = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


def ruff_command():
    executable = shutil.which("ruff")
    if executable:
        return [executable]
    return [shutil.which("python3") or "python3", "-m", "ruff"]


class RenderedDocsFormatTest(unittest.TestCase):
    def test_rendered_documentation_is_format_clean(self):
        assert TARGETS[0].is_file(), "README.md is missing"
        result = subprocess.run(
            [
                *ruff_command(),
                "format",
                "--check",
                "--config",
                str(ROOT / "ruff.toml"),
                *[str(path) for path in TARGETS],
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            result.returncode,
            0,
            "A documented sample that a consumer formats is not ruff-format clean, "
            "so the consumer's lint job fails on it:\n%s%s"
            % (result.stdout, result.stderr),
        )


if __name__ == "__main__":
    unittest.main()
