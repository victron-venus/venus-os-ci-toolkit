"""The render delivers the proof that its merger's transport answers its calls.

A tree's own transport double is a hand patch: the reviewed merger began reading
its `rate_limit` budget before it observed any candidate, and fifteen trees were
patched by hand inside their render commits while three went red. The pairing is
therefore delivered, and this test holds the render to it: the delivered bytes
must recognise every call the merger can make, and must fail on the first call a
revision adds that the double has no answer for.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import install_release as installer  # noqa: E402

MERGED = ROOT / installer.MERGER_WORKFLOW_PATH
BUNDLE = "toolkit-auto-merge-" + "1" * 40 + ".yml"


def consumer(root, merged=True):
    """A consumer tree that calls the merger through a vendored bundle."""
    (root / ".github/workflows").mkdir(parents=True, exist_ok=True)
    (root / ".github/workflow-tests").mkdir(parents=True, exist_ok=True)
    (root / ".release-policy.json").write_text(json.dumps({"repository": "owner/consumer"}))
    if merged:
        (root / ".github/workflows" / BUNDLE).write_text(MERGED.read_text())
        (root / installer.MERGER_WORKFLOW_PATH).write_text(
            "name: Auto Merge\non: [push]\njobs:\n  auto-merge:\n"
            f"    uses: ./.github/workflows/{BUNDLE}\n")
    return root


def mutate(text, call):
    """Insert one GitHub call before the merger reads its candidate list."""
    anchor = next(line for line in text.splitlines() if "run_cache = {run_id" in line)
    indent = anchor[: len(anchor) - len(anchor.lstrip())]
    return text.replace(anchor + "\n", anchor + "\n" + indent + call + "\n", 1)


class DeliveryTests(unittest.TestCase):
    def test_a_tree_that_calls_the_merger_is_delivered_its_pairing_test(self):
        with tempfile.TemporaryDirectory() as temp:
            root = consumer(Path(temp))
            files = installer.merger_pairing_files(root, {"repository": "owner/consumer"})
            self.assertEqual(list(files), [installer.CONSUMER_MERGER_PAIRING_PATH])
            delivered = files[installer.CONSUMER_MERGER_PAIRING_PATH]
            self.assertIn(installer.CONSUMER_RESOLVED_ROOT, delivered)
            self.assertNotIn(installer.TEST_RESOLVED_ROOT, delivered)

    def test_a_tree_without_the_merger_is_delivered_nothing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = consumer(Path(temp), merged=False)
            self.assertEqual(
                installer.merger_pairing_files(root, {"repository": "owner/consumer"}), {})

    def test_the_toolkit_itself_keeps_its_own_copy(self):
        policy = json.loads((ROOT / ".release-policy.json").read_text())
        self.assertEqual(installer.merger_pairing_files(ROOT, policy), {})

    def deliver(self, root, call=None):
        """Write the pairwise-delivered bytes and run them the way a consumer does."""
        files = installer.merger_pairing_files(root, {"repository": "owner/consumer"})
        for name, content in files.items():
            (root / name).write_text(content)
        if call is not None:
            bundle = root / ".github/workflows" / BUNDLE
            bundle.write_text(mutate(bundle.read_text(), call))
        return subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", ".github/workflow-tests",
             "-p", "test_*.py"],
            cwd=root, capture_output=True, text=True, check=False)

    def test_the_delivered_bytes_pass_against_the_merger_they_were_rendered_with(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self.deliver(consumer(Path(temp)))
            self.assertEqual(result.returncode, 0, result.stderr[-3000:])

    def test_a_call_no_rule_recognises_fails_and_names_itself(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self.deliver(
                consumer(Path(temp)), "gh('api', 'search/issues', '-f', 'q=is:pr')")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("gh api search/issues", result.stderr)

    def test_a_new_read_before_any_observation_fails_and_names_itself(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self.deliver(
                consumer(Path(temp)), "gh('api', 'graphql', '-f', 'query={viewer{login}}')")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("gh api graphql", result.stderr)


if __name__ == "__main__":
    unittest.main()
