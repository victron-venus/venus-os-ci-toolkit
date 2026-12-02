#!/usr/bin/env python3
"""Fail when a toolkit script copies the reviewed path guard.

`scripts/release_control.py:reviewed_path` is the only accepted confinement
check for a caller-supplied path: it rejects parent traversal, Git directories,
symlinked entries, hard links and paths outside the trusted roots. A local copy
is short, plausible and then drifts, so this check inventories every copy that
already exists and refuses new ones.

A copy is a function that confines with `Path.is_relative_to` while also
rejecting `..` traversal or symlinked components. `ALLOWED_GUARDS` records each
reviewed copy as `module:qualified_function` with the root it owns; a copy
outside the allowlist fails, and so does an allowlisted name without a copy, so
an allowance can never become headroom for a new one.

Only modules declared in `source-files.json` are read: untracked scratch files
and migrations that quote old engine source in strings cannot hide or create a
copy. Exit status is 0 when the inventory matches, 1 when it drifts, and 2 when
the inventory or a module cannot be read.
"""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import sys

REPOSITORY = Path(__file__).resolve().parents[1]
INVENTORY = "source-files.json"
CONFINEMENT_GUARD = "confinement-guard"

# Every reviewed local copy of the confinement guard, keyed by
# module:qualified_function, with the root it owns. `reviewed_path` is the shared
# guard; a copy belongs here only when that helper cannot own its roots and the
# reason names the root it does own.
ALLOWED_GUARDS = {
    "scripts/arc_recovery_payload.py:workspace_path":
        "confines operator-selected recovery workspace paths before payload streaming",
    "scripts/build_gvisor_vfs_candidate.py:inside":
        "confines Bazel output and control paths to the owned build tree",
    "scripts/build_runner_go_tools.py:ci_directories":
        "pins the CI tool directory beneath the worker temporary directory",
    "scripts/coverage_reports.py:validate_report":
        "pins the enumerated report entry to the downloaded coverage artifact",
    "scripts/esp_web_installer.py:local_file":
        "confines installer inputs beneath the reviewed web root",
    "scripts/install_release_gh.py:_install_destination":
        "owns installer roots: PATH entries and the exact system image path",
    "scripts/install_release_gh.py:_read_local_archive":
        "reads a bounded archive from the installer roots through one descriptor",
    "scripts/merge_oci_archives.py:confined_cli_path":
        "confines CLI paths to the installed checkout and rejects Git directories",
    "scripts/prepare_browser_compatibility.py:main":
        "writes only beneath the consumer directory named on the CLI",
    "scripts/release_attempt_migration.py:regular_workflow":
        "confines adapter discovery to the selected consumer checkout",
    "scripts/release_closed_workflow.py:validate_adapter":
        "confines the closed worker workflow to the checkout",
    "scripts/release_control.py:reviewed_path":
        "the shared guard for caller-supplied checkout and runner-temp paths",
    "scripts/release_provenance.py:main":
        "confines the provenance directory to the checkout",
    "scripts/run_nightly.py:main":
        "confines persistent logs beneath each selected repository root",
    "scripts/runner_image_site.py:confined_path":
        "confines workspace-relative reserve files to the operator workspace",
    "scripts/version_plan.py:_path":
        "confines version metadata inputs and rejects their symlinks and hard links",
    "scripts/version_receipt.py:confined_cli_path":
        "constrains receipt CLI paths to the installed checkout",
}


def shipped_modules(root):
    """Return the Python modules the source inventory declares under scripts/."""
    try:
        names = json.loads((root / INVENTORY).read_text())
    except (OSError, ValueError) as error:
        raise ValueError("Source inventory is unreadable: " + str(error)) from error
    if (not isinstance(names, list) or not names
            or any(not isinstance(name, str) or not name for name in names)):
        raise ValueError("Source inventory must be a nonempty path array")
    return [name for name in names if name.startswith("scripts/") and name.endswith(".py")]


def _scope_nodes(node):
    """Yield one function's descendants without entering a nested scope."""
    pending = list(ast.iter_child_nodes(node))
    while pending:
        child = pending.pop()
        yield child
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        pending.extend(ast.iter_child_nodes(child))


def _calls(node, attribute):
    """Report a call of a named method on any expression in this scope."""
    return any(
        isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute)
        and child.func.attr == attribute
        for child in _scope_nodes(node))


def _rejects_parent_traversal(node):
    """Report a `".." in path.parts` comparison in this scope."""
    for child in _scope_nodes(node):
        if not isinstance(child, ast.Compare):
            continue
        references_parent = any(
            isinstance(part, ast.Constant) and part.value == ".."
            for part in ast.walk(child))
        names_components = any(
            isinstance(part, ast.Attribute) and part.attr == "parts"
            for part in ast.walk(child))
        if references_parent and names_components:
            return True
    return False


def _confines_with_guard(node):
    """Report a function that re-implements reviewed_path's confinement."""
    return _calls(node, "is_relative_to") and (
        _rejects_parent_traversal(node) or _calls(node, "is_symlink"))


def _functions(tree):
    """Yield a qualified name and node for every function and method."""
    pending = [("", tree)]
    while pending:
        prefix, scope = pending.pop()
        for child in ast.iter_child_nodes(scope):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + child.name
                yield name, child
                pending.append((name + ".", child))
            elif isinstance(child, ast.ClassDef):
                pending.append((prefix + child.name + ".", child))
            else:
                # An if, try, with, for or while block is not a scope of its own:
                # keep the current prefix so definitions inside it are scanned.
                pending.append((prefix, child))


def guards(root, modules):
    """Map every module:function that carries a local confinement guard."""
    found = {}
    for name in modules:
        tree = ast.parse((root / name).read_text(), filename=name)
        for qualname, node in _functions(tree):
            if _confines_with_guard(node):
                found[name + ":" + qualname] = CONFINEMENT_GUARD
    return found


def compare(found, allowed=ALLOWED_GUARDS):
    """Return every copy that is unreviewed or whose allowance is stale."""
    problems = []
    for key in sorted(found):
        if key not in allowed:
            problems.append(
                key + " re-implements " + found[key] + " instead of calling "
                "reviewed_path() from scripts/release_control.py; record the copy in "
                "ALLOWED_GUARDS with the root it owns only when that helper cannot")
    for key in sorted(allowed):
        if key not in found:
            problems.append(
                key + " is allowlisted but no longer carries a local reviewed_path "
                "copy; remove the entry")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=REPOSITORY,
                        help="toolkit checkout to inspect (default: this checkout)")
    args = parser.parse_args(argv)
    try:
        modules = shipped_modules(args.root)
        found = guards(args.root, modules)
    except (OSError, ValueError, SyntaxError) as error:
        print("path guard inventory could not be read: " + str(error), file=sys.stderr)
        return 2
    problems = compare(found, ALLOWED_GUARDS)
    for problem in problems:
        print("path guard drift: " + problem, file=sys.stderr)
    if problems:
        print("Review the local path guards above before this change can pass.",
              file=sys.stderr)
        return 1
    print(str(len(found)) + " reviewed local path guards in " +
          str(len(modules)) + " shipped modules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
