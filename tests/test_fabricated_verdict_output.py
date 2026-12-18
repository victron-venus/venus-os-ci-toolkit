"""A test's fabricated verdict must never be read as the run's verdict.

Several shipped passes state their failure as a GitHub workflow command, and the
runner parses those out of whatever the step wrote to stdout or stderr. When a test
calls such a pass in process and asserts the refusal, the annotation it proves lands
in the run's log as `##[error]` — the job `build / package` on ef0c4a9fc carried four
such annotations, none of which was its failure, and the one real red (an archive
missing a file its tests run) was the only line that did not have one.

So a test may run these passes only with their output contained. This gate is static:
it reads each test module, resolves the module aliases it imports, and refuses a call
to an emitting function that is not inside a redirect or a patched stream.
"""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
TESTS = ROOT / "tests"

WORKFLOW_COMMAND = ("::error",)


def emitters():
    """Map each shipped script to the functions that print a workflow command."""
    found = {}
    for path in sorted(SCRIPTS.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = set()

        def walk(node, function):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function = node.name
            elif isinstance(node, ast.Call) and getattr(node.func, "id", None) == "print":
                printed = any(
                    isinstance(part, ast.Constant) and isinstance(part.value, str)
                    and any(marker in part.value for marker in WORKFLOW_COMMAND)
                    for argument in node.args for part in ast.walk(argument)
                )
                if printed:
                    names.add(function or "<module>")
            for child in ast.iter_child_nodes(node):
                walk(child, function)

        walk(tree, None)
        if names:
            found[path.name] = names
    return found


def aliases(tree):
    """Resolve the local names a test module imports to the shipped scripts they name."""
    stems = {path.stem: path.name for path in SCRIPTS.glob("*.py")}
    resolved = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                base = alias.name.split(".")[-1]
                if base in stems:
                    resolved[alias.asname or base] = stems[base]
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name in stems:
                    resolved[alias.asname or alias.name] = stems[alias.name]
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            # `smoke = module_from_spec(spec)` loads a shipped script by path: a module
            # spec names it, or a name that was itself assigned a module spec.
            spec = node.value
            if isinstance(spec, ast.Call) and getattr(spec.func, "attr", None) == "module_from_spec":
                for argument in spec.args:
                    if isinstance(argument, ast.Name) and argument.id in resolved:
                        resolved[node.targets[0].id] = resolved[argument.id]
            for part in ast.walk(spec):
                if isinstance(part, ast.Constant) and isinstance(part.value, str) and part.value.endswith(".py"):
                    resolved[node.targets[0].id] = Path(part.value).name
    return resolved


def contained(parents):
    """Whether a call sits inside a redirect of, or a patch of, the process streams."""
    for parent in parents:
        if isinstance(parent, ast.With):
            for item in parent.items:
                call = item.context_expr
                if not isinstance(call, ast.Call):
                    continue
                name = getattr(call.func, "attr", None) or getattr(call.func, "id", None)
                rendered = ast.dump(call)
                if name in {"redirect_stdout", "redirect_stderr"}:
                    return True
                # `patch(...)`, `patch.object(...)` and `unittest.mock.patch.object(...)`
                # all replace the stream the runner reads.
                if "patch" in ast.dump(call.func) and ("stdout" in rendered or "stderr" in rendered):
                    return True
        if isinstance(parent, ast.Assign):
            call = parent.value
            if isinstance(call, ast.Call) and getattr(call.func, "attr", None) in {"redirect_stdout", "redirect_stderr"}:
                return True
    return False


def uncontained(tree, known):
    """Every call of an emitting function that is not contained, as `line name`."""
    resolved = aliases(tree)
    found = []

    def walk(node, parents):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            target = node.func.value
            if isinstance(target, ast.Name) and resolved.get(target.id) in known:
                if node.func.attr in known[resolved[target.id]] and not contained(parents):
                    found.append((node.lineno, target.id + "." + node.func.attr))
        for child in ast.iter_child_nodes(node):
            walk(child, parents + [node])

    walk(tree, [])
    return sorted(found)


class FabricatedVerdictTests(unittest.TestCase):
    def test_every_in_process_call_of_an_emitting_pass_is_contained(self):
        known = emitters()
        self.assertTrue(known, "No shipped pass emits a workflow command, so this gate proves nothing")
        uncontained_calls = {
            path.name: uncontained(ast.parse(path.read_text(encoding="utf-8")), known)
            for path in sorted(TESTS.glob("test_*.py"))
        }
        leaked = {
            name: calls for name, calls in uncontained_calls.items() if calls
        }
        self.assertEqual(
            leaked, {},
            "These tests let a fabricated workflow command reach the run's log: " + ", ".join(
                name + " line " + ", ".join(str(line) for line, _ in calls)
                for name, calls in sorted(leaked.items())))

    def test_the_guard_flags_an_uncontained_call(self):
        """Negative control: an uncaptured call of the same shape must be reported."""
        source = (
            "import runner_smoke\n"
            "def test_it():\n"
            "    runner_smoke.main([])\n"
        )
        self.assertEqual(uncontained(ast.parse(source), emitters()), [(3, "runner_smoke.main")])
        captured = (
            "import contextlib, io, runner_smoke\n"
            "def test_it():\n"
            "    with contextlib.redirect_stdout(io.StringIO()):\n"
            "        runner_smoke.main([])\n"
        )
        self.assertEqual(uncontained(ast.parse(captured), emitters()), [])


if __name__ == "__main__":
    unittest.main()
