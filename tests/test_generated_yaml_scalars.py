"""Keep workflow values on their key's line and sequences indented under it."""

import re
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def folded_scalars(text):
    """Return the line numbers of scalars folded past the line that holds their key."""
    found = []

    def walk(node):
        if isinstance(node, yaml.ScalarNode):
            if node.style not in ("|", ">") and node.start_mark.line != node.end_mark.line:
                found.append(node.start_mark.line + 1)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                walk(child)
        elif isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                walk(key)
                walk(value)

    for document in yaml.compose_all(text):
        walk(document)
    return found


def anchors_or_aliases(text):
    """Return the line numbers of anchor and alias markers.

    A step anchored on an item line alone (`- &id001`) leaves the item without a
    value on that line, which the same strict reader rejects.
    """
    return [
        number
        for number, line in enumerate(text.splitlines(), start=1)
        if re.search(r"(?:^|\s)[&*][A-Za-z0-9_-]+(?:\s|$)", line)
    ]


def same_indent_sequence_items(text):
    """Return the line numbers of keys whose sequence items share their column."""
    found = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"^( *)([A-Za-z0-9_.-]+):\s*(#.*)?$", line)
        if not match:
            continue
        indent = len(match.group(1))
        first = next((item for item in lines[index + 1:] if item.strip()), "")
        if first.startswith(" " * indent + "- "):
            found.append(index + 1)
    return found


class GeneratedYAMLScalarTests(unittest.TestCase):
    """A folded value continues on an indented line, which strict readers reject."""

    def test_shipped_workflows_keep_values_on_their_key_line(self):
        for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
            with self.subTest(workflow=path.name):
                self.assertEqual(
                    folded_scalars(path.read_text(encoding="utf-8")), []
                )

    def test_shipped_workflows_indent_sequence_items_under_their_key(self):
        for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
            with self.subTest(workflow=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(same_indent_sequence_items(text), [])
                self.assertEqual(anchors_or_aliases(text), [])

    def test_generator_does_not_write_anchors(self):
        import install_release as generator

        for name, text in generator.render(ROOT).items():
            if name.endswith((".yml", ".yaml")):
                with self.subTest(workflow=name):
                    self.assertEqual(anchors_or_aliases(text), [])

    def test_generator_does_not_write_folded_scalars(self):
        import install_release as generator

        workflows = {
            name: text
            for name, text in generator.render(ROOT).items()
            if name.endswith((".yml", ".yaml"))
        }
        self.assertTrue(workflows)
        for name, text in workflows.items():
            with self.subTest(workflow=name):
                self.assertEqual(folded_scalars(text), [])
                self.assertEqual(same_indent_sequence_items(text), [])
