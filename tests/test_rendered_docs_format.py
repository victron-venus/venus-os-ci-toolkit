"""Formatted samples in rendered documentation.

Consumers run `ruff format --check` over their whole checkout, so a fenced
Python sample in documentation the installer writes into a consumer repository
is source they format. A sample that is not format-clean therefore fails the
consumer's lint job, not the toolkit's.

A fence that is opened and never closed has the same shape: markdown reads
everything after it as a code block, so a consumer's documentation contract
stops seeing the headings it links to. `## Commit hooks` ended with one and
every heading after it disappeared from the anchor index of every consumer
that adopted the document (ha-homelab/ha-echo-show-5, `check-3 / Documentation
and diagram contracts`: "docs/release-github-cli.md:116: missing heading:
release-workflow.md#stable-promotion").
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]

# install_release.py writes docs/VERSIONING.md and README.md into consumers;
# check every document next to them so a new sample cannot arrive unformatted.
TARGETS = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]

# The reviewed formatter, and the lock that installs it for the interpreter.
LOCK = ROOT / ".github" / "requirements-generator.txt"


def interpreter_ruff():
    """The hash-locked formatter this interpreter carries, or None."""
    installed = [sys.executable, "-m", "ruff"]
    probe = subprocess.run([*installed, "--version"], capture_output=True, text=True)
    return installed if probe.returncode == 0 else None


def ruff_command():
    """The formatter the repository lints with: this interpreter, else PATH.

    `scripts/ci.sh` and the contract-tests job lint through `python3 -m ruff`,
    and the package acceptance step runs `venv/bin/python -m unittest` with the
    runner's PATH, where the hash-locked ruff is installed but never on PATH.
    The interpreter is therefore asked first: a PATH lookup there answered
    "no ruff" while the lock had installed one, and the check failed a
    documented sample the formatter reports clean.
    """
    installed = interpreter_ruff()
    if installed:
        return installed
    executable = shutil.which("ruff")
    if executable:
        return [executable]
    return None


FENCE = re.compile(r"^(`{3,}|~{3,})(.*)$")


def unclosed_fences(text):
    """One line number per fence a reader never sees closed, in document order.

    A closing fence is the same character as the one that opened it and no
    shorter, which is what lets a documented sample contain a shorter fence of
    its own. Anything else is content inside the block.
    """
    opened = []
    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE.match(line.strip())
        if not match:
            continue
        marker = match.group(1)
        if not opened:
            opened.append((marker, number))
            continue
        outer, _ = opened[-1]
        if marker[0] == outer[0] and len(marker) >= len(outer):
            opened.pop()
    return [number for _marker, number in opened]


def toolkit_policy():
    """The repository's own policy: the document a consumer receives is this one."""
    import json

    return json.loads((ROOT / ".release-policy.json").read_text(encoding="utf-8"))


class RenderedDocsFormatTest(unittest.TestCase):
    def test_the_generated_operator_guide_closes_its_fences(self):
        """The document a consumer receives is generated, not this tree's copy.

        Reading only `docs/release-workflow.md` would pass while every consumer
        still got the stray fence: the text is a template inside the installer.
        """
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "install_release", ROOT / "scripts" / "install_release.py"
        )
        installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(installer)
        self.assertEqual(
            unclosed_fences(installer.operator_guide(toolkit_policy())), []
        )

    def test_every_rendered_document_closes_its_fences(self):
        for path in TARGETS:
            with self.subTest(document=path.relative_to(ROOT)):
                self.assertEqual(
                    unclosed_fences(path.read_text(encoding="utf-8")),
                    [],
                    "a fence no line closes makes every later heading part of the "
                    "code block, so a consumer's documentation contract cannot "
                    "reach the anchors it links to",
                )

    def test_the_interpreter_formatter_is_found_without_a_path_binary(self):
        if interpreter_ruff() is None:
            self.skipTest("this interpreter does not carry the hash-locked ruff")
        with tempfile.TemporaryDirectory() as empty:
            with mock.patch.dict(os.environ, {"PATH": empty}):
                self.assertIsNone(shutil.which("ruff"), "PATH still offers a ruff")
                self.assertEqual(ruff_command(), [sys.executable, "-m", "ruff"])

    def test_rendered_documentation_is_format_clean(self):
        assert TARGETS[0].is_file(), "README.md is missing"
        command = ruff_command()
        if command is None:
            self.skipTest(
                "ruff is neither importable by %s nor on PATH, so the documented-sample "
                "format check did not run; install %s"
                % (sys.executable, LOCK.relative_to(ROOT))
            )
        result = subprocess.run(
            [
                *command,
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
