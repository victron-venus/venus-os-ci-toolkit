"""Source candidates preserve the declared inputs and reject malformed archives."""

import base64
import hashlib
import io
import json
import shutil
import sys
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import release_control, source_revision, toolkit_source, version_plan


EXECUTABLE_PAYLOAD = (".sh", ".py", ".cjs", ".mjs", ".js")


def packaged_checkout(root, work):
    """A checkout of exactly the declared set, with the commit a build must state."""
    checkout = work / "checkout"
    for name in toolkit_source.inventory(root):
        target = checkout / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / name, target)
    # Model a source checkout even when this test runs inside a versioned candidate.
    base = (checkout / "SOURCE_VERSION").read_text().strip().split("-", 1)[0]
    (checkout / "SOURCE_VERSION").write_text(base + "\n")
    subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
    subprocess.run(["git", "add", "-f", "--", "."], cwd=checkout, check=True)
    # A checkout states the commit it is, and the archive ships that: an index with no
    # commit has no revision to give a render.
    subprocess.run(
        ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"],
        cwd=checkout, check=True,
    )
    return checkout, base


class ToolkitReleaseNotesTests(unittest.TestCase):
    def test_checkout_inventory_includes_runtime_harnesses_and_acceptance_tests(self):
        root = Path(__file__).resolve().parents[1]
        declared = set(toolkit_source.inventory(root))
        required = {
            str(path.relative_to(root))
            for directory in ("scripts", "tests", "fuzz", "tools")
            for path in (root / directory).rglob("*.py")
        }
        required.update({
            ".github/requirements-generator.txt",
            ".github/oci-tools/accepted-builder.json",
            "docs/ACCEPTED_BUILDER_CONSUMER.md",
            "deploy/arc-private/CAPACITY_PREFLIGHT.md",
            "deploy/arc-private/capacity_preflight.py",
            "tools/secret_control/requirements-github-lock.txt",
        })
        required.update(
            str(path.relative_to(root))
            for path in (root / "docs").glob("RUNNER_ADVISORY_REVIEW_*.json")
        )
        # Every shipped workflow file, because the extracted tree is a working
        # checkout and its own tests read these: `test_toolkit_drift_gate` reads
        # `.github/workflows/toolkit-drift.yml`, which was the one file the
        # inventory had never declared, so the packager's acceptance run died on
        # a FileNotFoundError instead of on the render.
        required.update(
            str(path.relative_to(root))
            for path in (root / ".github" / "workflows").glob("*.yml")
        )
        self.assertFalse(required - declared, f"Unshipped source or acceptance input: {sorted(required - declared)}")

    def test_every_rendered_template_on_disk_is_declared(self):
        """A renderer reads its template by path, so an unshipped template is a dead archive."""
        root = Path(__file__).resolve().parents[1]
        declared = set(toolkit_source.inventory(root))
        templates = {path.relative_to(root).as_posix() for path in (root / "templates").rglob("*") if path.is_file()}
        self.assertTrue(templates, "The template walk found no templates to check")
        undeclared = sorted(templates - declared)
        self.assertEqual(undeclared, [], "Templates missing from source-files.json: " + ", ".join(undeclared))

    def test_source_archive_ships_admission_and_migration_inputs(self):
        root = Path(__file__).resolve().parents[1]
        declared = toolkit_source.inventory(root)
        required = {
            "scripts/release_push_scope.py",
            "tests/test_release_push_admission_generator.py",
            "tests/test_release_push_prepare.py",
            "tests/test_release_push_scope.py",
            "docs/automatic-release-test-paths.md",
        }
        self.assertFalse(required - set(declared), "Acceptance inputs missing from source archive")
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            checkout, base = packaged_checkout(root, work)
            archive = toolkit_source.build(checkout, work / "package", base, "beta")
            extracted = toolkit_source.extract_verified(checkout, archive, work / "extracted")
            for name in required:
                self.assertEqual((extracted / name).read_bytes(), (root / name).read_bytes())
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-c",
                 "import sys; sys.path[:0] = ['scripts', 'tests']; "
                 "import install_release, release_push_scope; "
                 "import test_release_push_admission_generator, test_release_push_prepare, test_release_push_scope; "
                 "from pathlib import Path; "
                 "assert Path(install_release.__file__).resolve().is_relative_to(Path.cwd()); "
                 "assert 'automatic_release_test_paths' in Path('docs/automatic-release-test-paths.md').read_text()"],
                cwd=extracted, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            # Exercise documentation from the shipped archive, including its
            # workflow, canonical pins, navigation and image dependencies.
            # This pattern excludes this package test, so it cannot recurse.
            for command in (
                [sys.executable, "-I", "-B", "-m", "unittest", "discover",
                 "-s", "tests", "-p", "test*docs*.py", "-v"],
                [sys.executable, "-I", "-B", "scripts/check_docs.py", "--root", "."],
            ):
                result = subprocess.run(
                    command, cwd=extracted, capture_output=True, text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_archive_runs_the_tests_that_invoke_the_scripts_it_ships(self):
        """The package is the tree under test, so its own invocations run from inside it.

        A suite that passes in the checkout says nothing about the archive: `#881`'s
        `cache-key.sh` was green in every checkout and fatal in the package, where five
        tests reported `bash` exit 127 and no test named the file. So this walks what
        each packaged file invokes, names anything the archive is missing, and then runs
        the shipped tests that invoke the action payloads from the unpacked tree.
        """
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            checkout, base = packaged_checkout(root, work)
            archive = toolkit_source.build(checkout, work / "package", base, "beta")
            extracted = toolkit_source.extract_verified(checkout, archive, work / "extracted")
            # Resolved from the real checkout, not from the fixture: a file the
            # inventory dropped is missing from the fixture too, so a walk of the
            # fixture would take the omission for the absence of an invocation.
            invocations = {
                name: toolkit_source.invoked_paths(root, name)
                for name in toolkit_source.inventory(checkout)
            }
            absent = sorted({
                named for names in invocations.values() for named in names
                if not (extracted / named).is_file()
            })
            self.assertEqual(
                absent, [],
                "The archive is missing files its own members invoke: " + ", ".join(absent))
            payloads = {
                named.rsplit("/", 1)[-1]
                for named in {named for names in invocations.values() for named in names}
                if named.startswith("actions/") and named.endswith(EXECUTABLE_PAYLOAD)
            }
            self.assertTrue(payloads, "No action payload is invoked, so this gate proves nothing")
            modules = sorted(
                path.stem for path in (extracted / "tests").glob("test_*.py")
                # This package test is the one module that would build a package of the
                # package, so it is the one module that cannot run inside one.
                if path.stem != Path(__file__).stem
                and any(payload in path.read_text(encoding="utf-8") for payload in payloads)
            )
            self.assertTrue(modules, "No shipped test invokes an action payload: " + ", ".join(sorted(payloads)))
            for module in modules:
                result = subprocess.run(
                    [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests",
                     "-p", module + ".py", "-v"],
                    cwd=extracted, capture_output=True, text=True, check=False,
                )
                self.assertEqual(
                    result.returncode, 0,
                    module + " fails inside the package:\n" + result.stdout + result.stderr)

    def test_checkout_changelog_supports_beta_and_rc(self):
        root = Path(__file__).resolve().parents[1]
        policy = json.loads((root / ".release-policy.json").read_text())
        base = (root / "SOURCE_VERSION").read_text().strip().split("-", 1)[0]
        raw = (root / "CHANGELOG.md").read_bytes()
        source = "a" * 40
        response = {
            "type": "file", "path": "CHANGELOG.md", "encoding": "base64",
            "content": base64.b64encode(raw).decode(), "size": len(raw),
            "sha": hashlib.sha1(
                b"blob " + str(len(raw)).encode() + b"\0" + raw,
                usedforsecurity=False,
            ).hexdigest(),
        }
        for channel in ("beta", "rc"):
            with self.subTest(channel=channel):
                github = Mock(spec=release_control.GitHub)
                github.api.return_value = response
                with patch.object(release_control, "source_policy_snapshot", return_value={"data": policy}):
                    notes = release_control.release_notes(github, f"v{base}-{channel}.1", source, "Source-bound build evidence.")
                github.api.assert_called_once_with(f"contents/CHANGELOG.md?ref={source}")
                self.assertIn(f"## Changes in {base}", notes)
                self.assertIn("### Upgrade", notes)
                self.assertIn("### Security", notes)
                self.assertIn("Source-bound build evidence.", notes)


class ToolkitSourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "SOURCE_VERSION").write_text("0.1.1\n")
        (self.root / "tool.py").write_text("print('portable toolkit')\n")
        (self.root / "tool.py").chmod(0o755)
        (self.root / "source-files.json").write_text(json.dumps(["SOURCE_VERSION", "source-files.json", "tool.py"]))
        self.policy = {"versioning": {"schema": 1, "promotion": "final-build", "files": [
            {"path": "SOURCE_VERSION", "format": "text", "value": "package"}
        ], "artifacts": [{"path": "*.tar.gz", "format": "tar-text", "member": "venus-os-ci-toolkit/SOURCE_VERSION", "value": "package"}]}}
        (self.root / ".release-policy.json").write_text(json.dumps(self.policy))
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def test_acceptance_installs_shipped_secret_test_dependencies_before_discovery(self):
        source = self.root / "extracted"
        with (
            patch.object(toolkit_source, "extract_verified", return_value=source),
            patch.object(toolkit_source.subprocess, "run") as run,
        ):
            toolkit_source.acceptance(self.root, self.root / "source.tar.gz")
        commands = [call.args[0] for call in run.call_args_list]
        install_index = next(i for i, command in enumerate(commands) if "pip" in command)
        discover_index = next(i for i, command in enumerate(commands) if "discover" in command)
        install = commands[install_index]
        requirements = {install[i + 1] for i, value in enumerate(install) if value == "-r"}
        self.assertEqual(requirements, {
            str(source / ".github/requirements-generator.txt"),
            str(source / "tools/secret_control/requirements-github-lock.txt"),
        })
        self.assertIn("--require-hashes", install)
        self.assertIn("--only-binary=:all:", install)
        self.assertLess(install_index, discover_index)
        self.assertEqual(run.call_args_list[discover_index].kwargs["cwd"], source)
        self.assertTrue(all(call.kwargs["check"] for call in run.call_args_list))

    def test_the_plan_base_is_stated_only_when_the_tree_carries_the_plan(self):
        """An archive is told the base it was cut from; a tree without a plan is told nothing."""
        self.assertEqual(toolkit_source.planned_base(self.root), {})
        (self.root / ".release-plan.json").write_text(json.dumps({"base_version": "0.1.1"}))
        self.assertEqual(toolkit_source.planned_base(self.root),
                         {toolkit_source.BASE_ENV: "0.1.1"})
        (self.root / ".release-plan.json").write_text(json.dumps({"channel": "beta"}))
        self.assertEqual(toolkit_source.planned_base(self.root), {})

    def test_beta_and_rc_versions_are_frozen_and_reproducible(self):
        for channel in ("beta", "rc"):
            with self.subTest(channel=channel):
                (self.root / "SOURCE_VERSION").write_text("0.1.1\n")
                plan = version_plan.create_plan("0.1.1", channel, 2, self.git("rev-parse", "HEAD"), self.policy)
                (self.root / ".release-plan.json").write_text(json.dumps(plan))
                version_plan.sync_versions(self.root, self.policy, plan)
                first = toolkit_source.build(self.root, self.root / f"{channel}-a", "0.1.1", channel)
                second = toolkit_source.build(self.root, self.root / f"{channel}-b", "0.1.1", channel)
                self.assertEqual(first.read_bytes(), second.read_bytes())
                result = toolkit_source.extract_verified(self.root, first, self.root / f"{channel}-out")
                self.assertEqual((result / "SOURCE_VERSION").read_text().strip(), f"0.1.1-{channel}.2")
                self.assertTrue((result / "tool.py").stat().st_mode & 0o111)
                with self.assertRaises(ValueError):
                    toolkit_source.build(self.root, self.root / "wrong", "0.1.1", "nightly")

    def test_the_archive_states_the_commit_it_was_built_from(self):
        archive = toolkit_source.build(self.root, self.root / "stated", "0.1.1", "beta")
        head = self.git("rev-parse", "HEAD")
        with tarfile.open(archive, "r:gz") as package:
            stream = package.extractfile(f"{toolkit_source.PREFIX}/{source_revision.MEMBER}")
            self.assertEqual(stream.read(), source_revision.member_bytes(head))
        # Outside the checkout, which is the shape a released archive arrives in.
        with tempfile.TemporaryDirectory() as elsewhere:
            extracted = toolkit_source.extract_verified(self.root, archive, Path(elsewhere))
            self.assertIsNone(source_revision.checkout(extracted))
            self.assertEqual(source_revision.recorded(extracted), head)

    def test_an_archive_that_states_another_revision_is_refused(self):
        original = toolkit_source.build(self.root, self.root / "restated", "0.1.1", "beta")
        target = self.root / "restated.tar.gz"
        with tarfile.open(original, "r:gz") as source, tarfile.open(target, "w:gz") as output:
            for entry in source.getmembers():
                raw = source.extractfile(entry).read()
                if entry.name == f"{toolkit_source.PREFIX}/{source_revision.MEMBER}":
                    raw = source_revision.member_bytes("e" * 40)
                    entry.size = len(raw)
                output.addfile(entry, io.BytesIO(raw))
        with self.assertRaises(ValueError):
            toolkit_source.extract_verified(self.root, target, self.root / "restated-out")

    def test_rejects_untracked_and_symlinked_inputs(self):
        (self.root / "untracked").write_text("unreviewed")
        (self.root / "source-files.json").write_text(json.dumps(["SOURCE_VERSION", "untracked"]))
        with self.assertRaises(ValueError):
            toolkit_source.build(self.root, self.root / "out", "0.1.1", "beta")
        (self.root / "link").symlink_to(self.root / "tool.py")
        (self.root / "source-files.json").write_text(json.dumps(["link"]))
        with self.assertRaises(ValueError):
            toolkit_source.inventory(self.root)

    def test_rejects_archive_membership_type_mode_and_byte_changes(self):
        original = toolkit_source.build(self.root, self.root / "original", "0.1.1", "beta")
        for mutation in ("duplicate", "missing", "extra", "symlink", "mode", "content", "traversal"):
            with self.subTest(mutation=mutation):
                target = self.root / f"{mutation}.tar.gz"
                with tarfile.open(original, "r:gz") as source, tarfile.open(target, "w:gz") as output:
                    entries = source.getmembers()
                    for index, entry in enumerate(entries):
                        raw = source.extractfile(entry).read()
                        if index == 0:
                            if mutation == "missing":
                                continue
                            if mutation == "duplicate":
                                output.addfile(entry, io.BytesIO(raw))
                            if mutation == "symlink":
                                entry.type, entry.linkname, entry.size = tarfile.SYMTYPE, "/tmp/escape", 0
                            if mutation == "mode":
                                entry.mode = 0o777
                            if mutation == "content":
                                raw = b"x" * len(raw)
                            if mutation == "traversal":
                                entry.name = "../outside"
                        output.addfile(entry, io.BytesIO(raw))
                    if mutation == "extra":
                        output.addfile(tarfile.TarInfo("extra"), io.BytesIO())
                with self.assertRaises(ValueError):
                    toolkit_source.extract_verified(self.root, target, self.root / mutation)



class SourceInventoryLinkTests(unittest.TestCase):
    """A shipped document must ship the files it links by relative path.

    The archive carries exactly `source-files.json`, so a relative link out of a
    shipped document is a promise the inventory has to keep. `docs/README.md`
    linked `docs/RELEASE_SET.md` without the entry that ships it, and the
    archive's own documentation check failed on the default branch instead.
    """

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "docs").mkdir()

    def manifest(self, *names):
        (self.root / "source-files.json").write_text(json.dumps(sorted(names)))

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_a_shipped_document_must_ship_what_it_links_relatively(self):
        self.write("docs/README.md", "# Index\n\n| [Register](RELEASE_SET.md) |\n")
        self.write("docs/RELEASE_SET.md", "# Release set\n")
        self.manifest("docs/README.md")
        with self.assertRaisesRegex(
            ValueError, r"docs/README\.md: link RELEASE_SET\.md names docs/RELEASE_SET\.md"
        ):
            toolkit_source.inventory(self.root)

    def test_a_shipped_document_may_keep_a_file_out_of_the_package_absolutely(self):
        """An absolute link is the declared exception, and how a document stays out."""
        self.write(
            "docs/README.md",
            "# Index\n\n| [Snapshot](https://github.com/o/r/blob/main/docs/results.md) |\n",
        )
        self.write("docs/results.md", "# Kept outside the package\n")
        self.manifest("docs/README.md")
        self.assertEqual(toolkit_source.inventory(self.root), ["docs/README.md"])

    def test_the_release_set_that_landed_without_its_entry_is_refused(self):
        """One bad row among shipped rows, which is how #939 happened."""
        rows = "".join(
            f"| [Shipped {index}](SHIPPED_{index}.md) |\n" for index in range(3)
        )
        self.write("docs/README.md", "# Index\n\n| | |\n|---|---|\n" + rows
                   + "| [The release set](RELEASE_SET.md) | |\n")
        for index in range(3):
            self.write(f"docs/SHIPPED_{index}.md", f"# Shipped {index}\n")
        self.write("docs/RELEASE_SET.md", "# Release set\n")
        shipped = ["docs/README.md", *(f"docs/SHIPPED_{index}.md" for index in range(3))]
        self.manifest(*shipped)
        unreachable = toolkit_source.shipped_links(self.root, shipped)
        self.assertEqual(len(unreachable), 1, unreachable)
        self.assertIn("RELEASE_SET.md", unreachable[0])
        with self.assertRaisesRegex(ValueError, "docs/README.md: link RELEASE_SET.md"):
            toolkit_source.inventory(self.root)

    def test_a_link_that_resolves_nowhere_is_the_link_checks_finding(self):
        """A missing target is a broken link, not a promise this archive can keep."""
        self.write("docs/README.md", "# Index\n\n[Gone](ABSENT.md)\n")
        self.manifest("docs/README.md")
        self.assertEqual(toolkit_source.inventory(self.root), ["docs/README.md"])

    def test_the_shipped_documents_are_all_reachable_by_relative_links(self):
        """The real inventory: no shipped document may promise an unshipped file."""
        root = Path(__file__).resolve().parents[1]
        names = toolkit_source.inventory(root)
        self.assertEqual(toolkit_source.shipped_links(root, names), [])
        # Not vacuous: the index alone declares the rows this rule walks.
        self.assertGreater(
            len(toolkit_source.check_docs.declared_links(root, root / "docs/README.md")), 10)


if __name__ == "__main__":
    unittest.main()
