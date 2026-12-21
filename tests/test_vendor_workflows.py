"""Prove local reuse preserves immutable sources and refuses destructive drift."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vendor_workflows as vendor


class Fixture:
    """A toolkit clone at one commit and a consumer tree calling it remotely."""

    SOURCE = ".github/workflows/parent.yml"
    HISTORY, HISTORY_DIGEST = "b" * 40, "c" * 64

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve()
        self.source, self.consumer = root / "source", root / "consumer"
        for directory in (self.source, self.consumer):
            (directory / ".github/workflows").mkdir(parents=True)
        self.git("init", "--quiet")
        self.write_source("child.yml", "on: {workflow_call: {}}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: victron-venus/venus-os-ci-toolkit/actions/setup-python@" + "a" * 40 + "\n")
        self.write_source("parent.yml", "on: {workflow_call: {}, push: {}}\njobs:\n  nested:\n    uses: ./.github/workflows/child.yml\n")
        self.revision = self.commit()
        self.caller = self.consumer / ".github/workflows/ci.yml"
        self.caller.write_text("on: push\njobs:\n  ci:\n    uses: " + vendor.UPSTREAM + "parent.yml@" + self.revision + "\n")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.source), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    def write_source(self, name, text):
        (self.source / vendor.WORKFLOWS / name).write_text(text)

    def commit(self):
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--quiet", "-m", "fixture")
        return self.git("rev-parse", "HEAD")

    def table(self, entries=None):
        """The consumer's pinned-source registry, with the entries it has."""
        path = self.consumer / ".github/scripts/test_renovate_merge_base.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        pairs = [(self.HISTORY, self.HISTORY_DIGEST)] if entries is None else entries
        body = "".join(f'    "{key}": (\n        "{value}"\n    ),\n' for key, value in pairs)
        path.write_text(
            '"""Execute the merger from the revision the caller pins."""\n\n'
            f'SOURCE_PATH = "{self.SOURCE}"\n\n'
            f"PINNED_SOURCE_HASHES = {{\n{body}}}\n\n\n"
            "def expected_digest(pin):\n    return PINNED_SOURCE_HASHES[pin]\n"
        )
        return path

    def vendored_digest(self, revision, source=None):
        """The digest of the very bytes the toolkit publishes at that revision."""
        return hashlib.sha256(subprocess.run(
            ["git", "-C", str(self.source), "show", f"{revision}:{source or self.SOURCE}"],
            check=True, capture_output=True,
        ).stdout).hexdigest()

    def recorded(self, path):
        """What the consumer's table records, read the way the renderer reads it."""
        block = vendor.TABLE_BLOCK.search(path.read_text())
        self.assertIsNotNone(block, "the fixture table must stay readable")
        return dict(vendor.table_entries(block.group(1), str(path)))

    def apply(self):
        files, stale = vendor.render(self.consumer, self.source)
        for name, text in files.items():
            (self.consumer / name).write_text(text)
        for name in stale:
            (self.consumer / name).unlink()
        return files

    def change_set(self):
        """What `--check` would report: every file a render would write or delete."""
        files, stale = vendor.render(self.consumer, self.source)
        return {
            name for name, text in files.items()
            if not (self.consumer / name).exists() or (self.consumer / name).read_text() != text
        } | stale


class VendorWorkflowsTests(Fixture, unittest.TestCase):
    def test_complete_closure_and_idempotence(self):
        first = self.apply()
        lock = json.loads(first[vendor.LOCK])
        self.assertEqual(len(lock["files"]), 2)
        parent = first[vendor.WORKFLOWS + vendor.local_name("parent.yml", self.revision)]
        parsed = vendor.yaml_editor().load(parent)
        self.assertEqual(set(parsed["on"]), {"workflow_call"})
        self.assertEqual(parsed["jobs"]["nested"]["uses"], "./" + vendor.WORKFLOWS + vendor.local_name("child.yml", self.revision))
        child = first[vendor.WORKFLOWS + vendor.local_name("child.yml", self.revision)]
        self.assertIn("actions/setup-python@" + "a" * 40, child)
        for name, metadata in lock["files"].items():
            self.assertEqual(metadata["sha256"], hashlib.sha256(first[name].encode()).hexdigest())
        second, stale = vendor.render(self.consumer, self.source)
        self.assertFalse(stale)
        for name, text in second.items():
            self.assertEqual((self.consumer / name).read_text(), text)

    def test_same_stem_extensions_cannot_silently_replace_a_dependency(self):
        self.write_source("child.yaml", "on: {workflow_call: {}}\njobs: {}\n")
        self.write_source("parent.yml", "on: {workflow_call: {}}\njobs:\n  first:\n    uses: ./.github/workflows/child.yml\n  second:\n    uses: ./.github/workflows/child.yaml\n")
        revision = self.commit()
        self.caller.write_text(self.caller.read_text().replace(self.revision, revision))
        before = self.caller.read_text()
        with self.assertRaisesRegex(ValueError, "collision"):
            vendor.render(self.consumer, self.source)
        self.assertEqual(self.caller.read_text(), before)
        self.assertEqual(len(list(self.caller.parent.iterdir())), 1)

    def test_case_only_source_names_fail_before_reading_second_source(self):
        bundle = vendor.WorkflowBundle(self.source)
        bundle.add("child.yml", self.revision)
        with self.assertRaisesRegex(ValueError, "collision"):
            bundle.add("CHILD.yml", self.revision)

    def test_refuses_generated_edits(self):
        self.apply()
        path = self.consumer / vendor.WORKFLOWS / vendor.local_name("child.yml", self.revision)
        path.write_text(path.read_text() + "# manually changed\n")
        with self.assertRaisesRegex(ValueError, "drift"):
            vendor.render(self.consumer, self.source)

    def test_refuses_unowned_destination(self):
        path = self.consumer / vendor.WORKFLOWS / vendor.local_name("parent.yml", self.revision)
        path.write_text("on: workflow_dispatch\njobs: {}\n")
        with self.assertRaisesRegex(ValueError, "unowned"):
            vendor.render(self.consumer, self.source)

    def test_refuses_mutable_pin(self):
        self.caller.write_text(self.caller.read_text().replace(self.revision, "main"))
        with self.assertRaisesRegex(ValueError, "immutable"):
            vendor.render(self.consumer, self.source)

    def test_cycle_fails_without_mutation(self):
        self.write_source("child.yml", "on: {workflow_call: {}}\njobs:\n  nested:\n    uses: ./.github/workflows/parent.yml\n")
        revision = self.commit()
        self.caller.write_text(self.caller.read_text().replace(self.revision, revision))
        before = self.caller.read_text()
        with self.assertRaisesRegex(ValueError, "Cyclic"):
            vendor.render(self.consumer, self.source)
        self.assertEqual(self.caller.read_text(), before)

    def policy_pinned(self):
        """A consumer whose release policy calls the fuzz workflow at one revision."""
        self.write_source("fuzz.yml", "on: {workflow_call: {}}\njobs:\n  fuzz:\n"
                                      "    runs-on: ubuntu-latest\n")
        revision = self.commit()
        (self.consumer / ".release-policy.json").write_text(
            json.dumps({"fuzzing": {"toolkit_ref": revision}}))
        pipeline = self.consumer / ".github/workflows/release-pipeline.yml"
        pipeline.write_text(
            "on: workflow_dispatch\njobs:\n  fuzz:\n    uses: " + vendor.UPSTREAM + "fuzz.yml@"
            + revision + "\n    with:\n      toolkit-ref: " + revision + "\n")
        return revision, pipeline

    def test_a_policy_pinned_workflow_stays_remote(self):
        revision, pipeline = self.policy_pinned()
        before = pipeline.read_text()
        files, stale = vendor.render(self.consumer, self.source)
        self.assertNotIn(vendor.WORKFLOWS + vendor.local_name("fuzz.yml", revision), files)
        self.assertNotIn(".github/workflows/release-pipeline.yml", files)
        self.assertNotIn(".github/workflows/release-pipeline.yml",
                         json.loads(files[vendor.LOCK])["calls"])
        self.assertEqual(stale, set())
        self.assertEqual(pipeline.read_text(), before)

    def test_a_policy_pinned_workflow_cannot_be_vendored(self):
        revision, pipeline = self.policy_pinned()
        bundle = vendor.WORKFLOWS + vendor.local_name("fuzz.yml", revision)
        # An adopted tree whose ledger already records the vendored copy: the
        # caller resolves, and the policy pin is the thing that refuses it.
        self.apply()
        lock = json.loads((self.consumer / vendor.LOCK).read_text())
        lock["calls"][".github/workflows/release-pipeline.yml"] = {
            "fuzz": vendor.UPSTREAM + "fuzz.yml@" + revision,
        }
        (self.consumer / vendor.LOCK).write_text(json.dumps(lock))
        (self.consumer / bundle).write_text("on: workflow_call\njobs: {}\n")
        pipeline.write_text("on: workflow_dispatch\njobs:\n  fuzz:\n    uses: ./" + bundle
                            + "\n    with:\n      toolkit-ref: " + revision + "\n")
        with self.assertRaisesRegex(ValueError, "must stay remote at its policy revision"):
            vendor.render(self.consumer, self.source)

    def test_a_policy_pinned_workflow_cannot_be_called_elsewhere(self):
        _, pipeline = self.policy_pinned()
        pipeline.write_text(
            "on: workflow_dispatch\njobs:\n  fuzz:\n    uses: " + vendor.UPSTREAM
            + "fuzz.yml@" + self.revision + "\n")
        with self.assertRaisesRegex(ValueError, "must stay remote at its policy revision"):
            vendor.render(self.consumer, self.source)

    def test_retired_calls_only_remove_owned_files(self):
        first = self.apply()
        self.caller.write_text("on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps: [{run: true}]\n")
        files, stale = vendor.render(self.consumer, self.source)
        self.assertEqual(stale, set(json.loads(first[vendor.LOCK])["files"]))
        self.assertEqual(json.loads(files[vendor.LOCK])["files"], {})


    def local_bundle(self):
        """Caller that references a generated bundle carrying a reviewed local patch."""
        patched = vendor.WORKFLOWS + "toolkit-local-patch-" + self.revision + ".yml"
        (self.consumer / patched).write_text("on: workflow_call\n# reviewed local correction\njobs: {}\n")
        caller = self.consumer / ".github/workflows/local.yml"
        caller.write_text("on: pull_request\njobs:\n  local:\n    uses: ./" + patched + "\n")
        return caller, patched

    def declare_local(self, job_id, patched, caller=".github/workflows/local.yml"):
        lock = json.loads((self.consumer / vendor.LOCK).read_text())
        lock["local"] = {caller: {job_id: patched}}
        (self.consumer / vendor.LOCK).write_text(json.dumps(lock))
        return lock

    def test_declared_local_bundle_is_left_untouched(self):
        self.apply()
        _, patched = self.local_bundle()
        declared = self.declare_local("local", patched)
        before = (self.consumer / patched).read_text()
        files, stale = vendor.render(self.consumer, self.source)
        self.assertEqual((self.consumer / patched).read_text(), before)
        self.assertEqual(stale, set())
        written = json.loads(files[vendor.LOCK])
        self.assertEqual(written["local"], declared["local"])
        self.assertNotIn(patched, written["files"])
        self.assertNotIn(".github/workflows/local.yml", written["calls"])

    def test_undeclared_local_bundle_still_fails(self):
        self.apply()
        self.local_bundle()
        with self.assertRaisesRegex(ValueError, "Untracked generated workflow reference"):
            vendor.render(self.consumer, self.source)

    def test_local_bundle_cannot_also_be_generated(self):
        self.apply()
        generated = vendor.WORKFLOWS + vendor.local_name("parent.yml", self.revision)
        self.declare_local("ci", generated, caller=".github/workflows/ci.yml")
        with self.assertRaisesRegex(ValueError, "cannot also be locally patched"):
            vendor.render(self.consumer, self.source)

    def test_unrecorded_generated_bundle_is_refused_and_kept(self):
        """A bundle no caller names and no lock records is drift, not debris."""
        self.apply()
        orphan = self.consumer / vendor.WORKFLOWS / ("toolkit-orphan-" + "b" * 40 + ".yml")
        orphan.write_text("# Generated by scripts/vendor_workflows.py; do not edit by hand.\n"
                          "on: {workflow_call: {}}\njobs: {}\n")
        with self.assertRaisesRegex(ValueError, "Unrecorded generated workflow"):
            vendor.render(self.consumer, self.source)
        # Refusing must not quietly delete the evidence of the drift.
        self.assertTrue(orphan.is_file())
        orphan.unlink()
        files, stale = vendor.render(self.consumer, self.source)
        self.assertIn(vendor.LOCK, files)
        self.assertFalse(stale)

    def test_local_bundle_must_exist(self):
        self.apply()
        self.declare_local("local", vendor.WORKFLOWS + "toolkit-missing-" + self.revision + ".yml")
        with self.assertRaisesRegex(ValueError, "Missing locally patched bundle"):
            vendor.render(self.consumer, self.source)

    def test_the_rendered_drift_gate_is_not_mistaken_for_a_bundle(self):
        """`toolkit-drift.yml` shares the prefix and carries no revision, so it is no bundle."""
        self.apply()
        gate = self.consumer / vendor.WORKFLOWS / "toolkit-drift.yml"
        gate.write_text("name: Toolkit vendor drift\non: {workflow_call: {}}\njobs: {}\n")
        files, stale = vendor.render(self.consumer, self.source)
        self.assertIn(vendor.LOCK, files)
        self.assertFalse(stale)
        self.assertNotIn(vendor.WORKFLOWS + "toolkit-drift.yml", files)
        self.assertTrue(gate.is_file())

    def test_lock_always_carries_the_local_map(self):
        """An empty map, not a missing key, records a tree with no local patches."""
        first = self.apply()
        self.assertIn('"local": {}', first[vendor.LOCK])
        self.assertEqual(json.loads(first[vendor.LOCK])["local"], {})
        second, stale = vendor.render(self.consumer, self.source)
        self.assertFalse(stale)
        self.assertEqual(second[vendor.LOCK], first[vendor.LOCK])

    def test_the_last_local_override_retires_into_a_regenerated_bundle(self):
        """Upstreaming the last correction keeps the key instead of dropping it."""
        self.apply()
        self.write_source("child.yml", "on: {workflow_call: {}}\njobs:\n  test:\n"
                                       "    runs-on: ubuntu-latest\n    steps:\n"
                                       "      - run: echo corrected\n")
        revision = self.commit()
        patched = vendor.WORKFLOWS + vendor.local_name("child.yml", revision)
        (self.consumer / patched).write_text("on: workflow_call\n# reviewed local correction\njobs: {}\n")
        caller = self.consumer / ".github/workflows/local.yml"
        caller.write_text("on: pull_request\njobs:\n  local:\n    uses: ./" + patched + "\n")
        declared = self.declare_local("local", patched)
        files, _ = vendor.render(self.consumer, self.source)
        self.assertEqual(json.loads(files[vendor.LOCK])["local"], declared["local"])
        # Re-pin the caller at the upstream source and retire the reviewed copy.
        caller.write_text("on: pull_request\njobs:\n  local:\n    uses: "
                          + vendor.UPSTREAM + "child.yml@" + revision + "\n")
        (self.consumer / patched).unlink()
        lock = json.loads((self.consumer / vendor.LOCK).read_text())
        lock["local"] = {}
        (self.consumer / vendor.LOCK).write_text(json.dumps(lock))
        files, stale = vendor.render(self.consumer, self.source)
        written = json.loads(files[vendor.LOCK])
        self.assertEqual(written["local"], {})
        self.assertIn(patched, written["files"])
        self.assertEqual(written["files"][patched]["source_sha"], revision)
        self.assertIn("# Generated by scripts/vendor_workflows.py", files[patched])
        self.assertIn("./" + patched, files[".github/workflows/local.yml"])
        self.assertEqual(stale, set())


class AdoptionTests(Fixture, unittest.TestCase):
    """Prove the one deliberate way into a ledger, and what it refuses."""

    def _unadopted(self):
        """A tree carrying the bundles a render wrote, with no lock beside them."""
        self.apply()
        (self.consumer / vendor.LOCK).unlink()

    _policy_pinned = VendorWorkflowsTests.policy_pinned
    _change_set = Fixture.change_set

    def _local(self, name="ci.yml", job="ci", pinned="parent.yml", revision=None):
        """Point a caller at a bundle by its generated name."""
        (self.consumer / ".github/workflows" / name).write_text(
            f"on: push\njobs:\n  {job}:\n    uses: ./" + vendor.WORKFLOWS
            + vendor.local_name(pinned, revision or self.revision) + "\n"
        )

    def test_adopt_records_the_calls_the_callers_already_name(self):
        self._unadopted()
        with self.assertRaisesRegex(ValueError, "Untracked generated workflow reference"):
            vendor.render(self.consumer, self.source)
        files, stale, ledger = vendor.adopt(self.consumer, self.source)
        self.assertEqual(stale, set())
        self.assertEqual(ledger["calls"][".github/workflows/ci.yml"]["ci"],
                         vendor.UPSTREAM + "parent.yml@" + self.revision)
        lock = json.loads(files[vendor.LOCK])
        self.assertEqual(set(lock["files"]), {n for n in files if n.startswith(vendor.WORKFLOWS + "toolkit-")})
        self.assertEqual(lock["calls"][".github/workflows/ci.yml"]["ci"],
                         vendor.UPSTREAM + "parent.yml@" + self.revision)
        # Nothing was replaced: the tree already held exactly what a render makes.
        report = vendor.adoption_report(self.consumer, ledger, {})
        self.assertIn("captured 0 bundle(s), replaced 0 file(s)", report)

    def test_adopted_tree_checks_clean_and_a_second_run_is_a_no_op(self):
        self._unadopted()
        files, _, _ = vendor.adopt(self.consumer, self.source)
        for name, text in files.items():
            (self.consumer / name).write_text(text)
        self.assertEqual(self.change_set(), set())
        first = json.loads((self.consumer / vendor.LOCK).read_text())
        with self.assertRaisesRegex(ValueError, "Adoption requires an unadopted tree"):
            vendor.adopt(self.consumer, self.source)
        second, stale = vendor.render(self.consumer, self.source)
        self.assertFalse(stale)
        for name, text in second.items():
            self.assertEqual((self.consumer / name).read_text(), text)
        self.assertEqual(json.loads(second[vendor.LOCK]), first)

    def test_adopt_regenerates_a_hand_edited_bundle(self):
        self._unadopted()
        path = self.consumer / vendor.WORKFLOWS / vendor.local_name("parent.yml", self.revision)
        edited = path.read_text() + "# hand edited in the consumer\n"
        path.write_text(edited)
        files, _, ledger = vendor.adopt(self.consumer, self.source)
        changed = {
            name: text for name, text in files.items()
            if not (self.consumer / name).exists() or (self.consumer / name).read_text() != text
        }
        report = vendor.adoption_report(self.consumer, ledger, changed)
        self.assertIn("replaced 1 file(s)", report)
        self.assertIn("parent", report.split("replaced 1 file(s)")[1])
        self.assertNotIn("hand edited", files[str(path.relative_to(self.consumer))])
        self.assertIn("# Generated by scripts/vendor_workflows.py",
                      files[str(path.relative_to(self.consumer))])

    def test_adopt_declares_a_consumer_owned_workflow(self):
        """A consumer file that uses the toolkit prefix is declared, not regenerated."""
        owned = vendor.WORKFLOWS + "toolkit-drift.yml"
        (self.consumer / owned).write_text("on: workflow_call\n# the consumer's own check\njobs: {}\n")
        (self.consumer / ".github/workflows/local.yml").write_text(
            "on: pull_request\njobs:\n  drift:\n    uses: ./" + owned + "\n")
        files, _, ledger = vendor.adopt(self.consumer, self.source)
        self.assertEqual(ledger["local"], {".github/workflows/local.yml": {"drift": owned}})
        lock = json.loads(files[vendor.LOCK])
        self.assertEqual(lock["local"], ledger["local"])
        self.assertNotIn(owned, lock["files"])
        for name, text in files.items():
            (self.consumer / name).write_text(text)
        self.assertEqual((self.consumer / owned).read_text(),
                         "on: workflow_call\n# the consumer's own check\njobs: {}\n")
        self.assertEqual(self.change_set(), set())

    def test_adopt_refuses_a_workflow_the_toolkit_does_not_publish(self):
        missing = vendor.WORKFLOWS + vendor.local_name("absent.yml", self.revision)
        (self.consumer / missing).write_text("on: workflow_call\njobs: {}\n")
        (self.consumer / ".github/workflows/absent.yml").write_text(
            "on: push\njobs:\n  absent:\n    uses: ./" + missing + "\n")
        with self.assertRaisesRegex(ValueError, "Toolkit does not publish absent at"):
            vendor.adopt(self.consumer, self.source)
        self.assertFalse((self.consumer / vendor.LOCK).exists())

    def test_adopt_refuses_a_revision_the_toolkit_cannot_read(self):
        unknown = vendor.WORKFLOWS + vendor.local_name("parent.yml", "c" * 40)
        (self.consumer / unknown).write_text("on: workflow_call\njobs: {}\n")
        (self.consumer / ".github/workflows/absent.yml").write_text(
            "on: push\njobs:\n  absent:\n    uses: ./" + unknown + "\n")
        # A revision the clone does not hold is unreadable, not adoptable: the
        # refusal names the workflow and the revision that was asked for.
        with self.assertRaisesRegex(ValueError, "does not publish parent at " + "c" * 40):
            vendor.adopt(self.consumer, self.source)

    def test_adopt_refuses_a_reference_to_a_file_that_is_not_there(self):
        missing = vendor.WORKFLOWS + vendor.local_name("parent.yml", self.revision)
        (self.consumer / ".github/workflows/absent.yml").write_text(
            "on: push\njobs:\n  absent:\n    uses: ./" + missing + "\n")
        with self.assertRaisesRegex(ValueError, "Missing locally referenced workflow: " + missing):
            vendor.adopt(self.consumer, self.source)

    def test_adopt_refuses_callers_that_disagree(self):
        self.write_source("child.yml", "on: {workflow_call: {}}\njobs:\n  test:\n"
                                       "    runs-on: ubuntu-latest\n    steps: [{run: echo two}]\n")
        second = self.commit()
        for revision in (self.revision, second):
            (self.consumer / vendor.WORKFLOWS / vendor.local_name("parent.yml", revision)).write_text(
                "on: workflow_call\njobs: {}\n")
        self._local()
        self._local(name="second.yml", job="second", revision=second)
        with self.assertRaisesRegex(ValueError, "Callers disagree about parent.yml"):
            vendor.adopt(self.consumer, self.source)

    def test_adopt_refuses_a_local_bundle_that_names_another_source(self):
        alias = vendor.WORKFLOWS + "toolkit-alias.yml"
        (self.consumer / alias).write_text(
            "# Source: " + vendor.UPSTREAM + "parent.yml@" + self.revision
            + "\non: workflow_call\njobs: {}\n")
        (self.consumer / ".github/workflows/alias.yml").write_text(
            "on: push\njobs:\n  alias:\n    uses: ./" + alias + "\n")
        with self.assertRaisesRegex(ValueError, "not named for its source"):
            vendor.adopt(self.consumer, self.source)

    def test_adopt_refuses_an_unrecorded_bundle_instead_of_adopting_around_it(self):
        self._unadopted()
        orphan = self.consumer / vendor.WORKFLOWS / ("toolkit-orphan-" + "d" * 40 + ".yml")
        orphan.write_text("on: workflow_call\njobs: {}\n")
        with self.assertRaisesRegex(ValueError, "Unrecorded generated workflow"):
            vendor.adopt(self.consumer, self.source)
        self.assertTrue(orphan.is_file())

    def test_adopt_leaves_a_policy_pinned_workflow_remote(self):
        revision, _ = self._policy_pinned()
        files, _, ledger = vendor.adopt(self.consumer, self.source)
        lock = json.loads(files[vendor.LOCK])
        self.assertNotIn(vendor.WORKFLOWS + vendor.local_name("fuzz.yml", revision), lock["files"])
        self.assertNotIn(".github/workflows/release-pipeline.yml", lock["calls"])
        for name, text in files.items():
            (self.consumer / name).write_text(text)
        self.assertEqual(self._change_set(), set())

    def test_adopt_refuses_a_tree_that_already_has_a_lock(self):
        self.apply()
        with self.assertRaisesRegex(ValueError, "Adoption requires an unadopted tree"):
            vendor.adopt(self.consumer, self.source)


if __name__ == "__main__":
    unittest.main()


class PolicyRevisionTests(Fixture, unittest.TestCase):
    """Prove the check cannot bless a bundle older than the recorded revision."""

    def declare(self, revision):
        (self.consumer / ".release-policy.json").write_text(
            json.dumps({"versioning": {"toolkit_revision": revision}})
        )

    def move_toolkit(self):
        self.write_source("child.yml", "on: {workflow_call: {}}\njobs:\n  test:\n"
                                       "    runs-on: ubuntu-latest\n")
        return self.commit()

    def test_a_bundle_recording_the_policy_revision_checks_clean(self):
        self.apply()
        self.declare(self.revision)
        self.assertEqual(self.change_set(), set())

    def test_a_hand_frozen_bundle_fails_once_the_policy_moves_on(self):
        """The render reproduces the old pin faithfully, so bytes alone say nothing."""
        self.apply()
        self.declare(self.revision)
        newer = self.move_toolkit()
        self.declare(newer)
        with self.assertRaisesRegex(ValueError, "Caller-local bundles record"):
            self.change_set()

    def test_the_check_command_exits_non_zero_on_a_frozen_bundle(self):
        self.apply()
        self.declare(self.revision)
        newer = self.move_toolkit()
        self.declare(newer)
        result = subprocess.run(
            [sys.executable, str(Path(vendor.__file__)), "--check",
             "--toolkit-repository", str(self.source), str(self.consumer)],
            capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Caller-local bundles record", result.stderr)

    def test_the_upgrade_path_renders_the_policy_revision(self):
        """Lifting the caller to the reviewed remote source lands the new bundle."""
        self.apply()
        self.declare(self.revision)
        newer = self.move_toolkit()
        self.declare(newer)
        self.caller.write_text(
            "on: push\njobs:\n  ci:\n    uses: " + vendor.UPSTREAM + "parent.yml@" + newer + "\n"
        )
        files, stale = vendor.render(self.consumer, self.source)
        bundle = vendor.WORKFLOWS + vendor.local_name("parent.yml", newer)
        self.assertIn(bundle, files)
        self.assertIn(newer, files[bundle])
        self.assertIn(vendor.WORKFLOWS + vendor.local_name("parent.yml", self.revision), stale)
        self.assertNotIn(bundle, stale)


class ConsumerDigestTests(Fixture, unittest.TestCase):
    """Prove the table a consumer's own suite enforces is written, not hand-copied.

    The table is the tenth place a pin is written and the only one no renderer
    reached: a wave that moved every revision this generator knows about left it
    describing the revision before, and the consumer went red on the next push.
    """

    def check(self):
        return subprocess.run(
            [sys.executable, str(Path(vendor.__file__)), str(self.consumer), "--check",
             "--toolkit-repository", str(self.source)],
            capture_output=True, text=True,
        )

    def test_the_render_records_the_digest_of_the_bytes_it_vendored(self):
        path = self.table()
        self.apply()
        recorded = self.recorded(path)
        self.assertEqual(recorded[self.revision], self.vendored_digest(self.revision))
        self.assertEqual(recorded[self.HISTORY], self.HISTORY_DIGEST)
        self.assertEqual(next(iter(recorded)), self.revision, "the newest pin reads first")
        self.assertEqual(self.change_set(), set(), "a written table is not written twice")

    def test_the_check_fails_when_the_table_lacks_the_coming_revision(self):
        self.table()
        self.apply()
        self.table()
        missing = self.check()
        self.assertNotEqual(missing.returncode, 0, "the pin's own revision is not recorded")
        self.assertIn(".github/scripts/test_renovate_merge_base.py", missing.stderr)
        self.assertIn(self.revision, missing.stderr)
        self.assertIn(self.vendored_digest(self.revision), missing.stderr)
        self.apply()
        self.assertEqual(self.check().returncode, 0, self.check().stderr)

    def test_the_check_corrects_a_digest_that_disagrees_with_the_bytes(self):
        path = self.table([(self.revision, "d" * 64)])
        wrong = self.check()
        self.assertNotEqual(wrong.returncode, 0, "a hand-written digest is drift")
        self.assertIn("must record", wrong.stderr)
        self.apply()
        self.assertEqual(self.recorded(path)[self.revision], self.vendored_digest(self.revision))
        self.assertEqual(self.check().returncode, 0)

    def test_a_workflow_pinned_remotely_is_recorded_from_its_own_revision(self):
        """A tree that pins by `uses:` and vendors no bundle still has a table to write.

        `ha-homelab/home-assistant-private` calls the merger remotely and keeps its
        digest in `.github/scripts/`; no bundle of any render names that workflow, so
        recording only from the vendored set left the revision the caller states
        described by the digest of the revision before it - and the consumer's own
        suite refused the pin it was running.
        """
        self.write_source("fuzz.yml", "on: {workflow_call: {}}\njobs:\n  fuzz:\n"
                                      "    runs-on: ubuntu-latest\n")
        revision = self.commit()
        (self.consumer / ".release-policy.json").write_text(
            json.dumps({"fuzzing": {"toolkit_ref": revision}}))
        (self.consumer / ".github/workflows/release-pipeline.yml").write_text(
            "on: workflow_dispatch\njobs:\n  fuzz:\n    uses: " + vendor.UPSTREAM + "fuzz.yml@"
            + revision + "\n")
        path = self.table()
        path.write_text(path.read_text().replace(
            f'SOURCE_PATH = "{self.SOURCE}"', f'SOURCE_PATH = "{vendor.WORKFLOWS}fuzz.yml"'))
        self.apply()
        self.assertEqual(self.recorded(path)[revision],
                         self.vendored_digest(revision, vendor.WORKFLOWS + "fuzz.yml"))
        self.assertEqual(
            list((self.consumer / vendor.WORKFLOWS).glob("toolkit-fuzz-*.yml")), [],
            "the policy's workflow stays remote; only its digest is this tree's to write")

    def test_a_revision_recorded_twice_is_written_once_from_its_own_bytes(self):
        """A collapsed table is repaired from Git, not carried forward.

        Moving every 40-hex key of a table onto the revision being rendered leaves
        one revision holding whichever digests the older entries had, and a guard
        that reads the revision the caller pins gets the last one. The revision's
        digest is derivable from the bytes it published, so the entries collapse
        back into the one entry that revision has.
        """
        path = self.table([(self.revision, "d" * 64), (self.revision, "e" * 64),
                           (self.HISTORY, self.HISTORY_DIGEST)])
        self.apply()
        block = vendor.TABLE_BLOCK.search(path.read_text())
        self.assertEqual(vendor.table_entries(block.group(1), str(path)),
                         [(self.revision, self.vendored_digest(self.revision)),
                          (self.HISTORY, self.HISTORY_DIGEST)])

    def test_a_written_table_keeps_the_invariant_its_guard_reads(self):
        """One entry per revision, each holding the sha256 of that revision's bytes.

        The guard reads this table by key, so a key written twice is one entry that
        silently wins and a value that belongs to another revision reads as "the
        pinned source changed". Asserted over the written table rather than against
        an expected list, because the failure that mattered was a collapse: three
        revisions becoming one key while the digests stayed where they were.
        """
        self.write_source("fuzz.yml", "on: {workflow_call: {}}\njobs:\n  fuzz:\n"
                                      "    runs-on: ubuntu-latest\n")
        revision = self.commit()
        path = self.table([(self.HISTORY, self.HISTORY_DIGEST), (revision, "d" * 64),
                           (revision, "e" * 64)])
        self.apply()
        block = vendor.TABLE_BLOCK.search(path.read_text())
        entries = vendor.table_entries(block.group(1), str(path))
        keys = [key for key, _value in entries]
        self.assertEqual(len(keys), len(set(keys)), "one entry per revision")
        for key, value in entries:
            if key == self.HISTORY:
                self.assertEqual(value, self.HISTORY_DIGEST, "an unreadable entry is left as it was")
                continue
            self.assertEqual(value, self.vendored_digest(key), key + " held another revision's digest")

    def test_two_digests_for_a_revision_it_cannot_read_are_refused(self):
        """One revision cannot have two digests; a stale table is the honest answer."""
        self.table([(self.HISTORY, "c" * 64), (self.HISTORY, "d" * 64)])
        with self.assertRaisesRegex(ValueError, "two different digests"):
            vendor.render(self.consumer, self.source)

    def test_a_table_it_cannot_read_is_refused(self):
        path = self.table()
        path.write_text(path.read_text().replace(
            "PINNED_SOURCE_HASHES = {", "PINNED_SOURCE_HASHES = {\n    'junk',"
        ))
        with self.assertRaisesRegex(ValueError, "not a flat revision map"):
            vendor.render(self.consumer, self.source)

    def test_a_source_outside_the_workflows_directory_is_refused(self):
        """The path reaches Git, so it is a published workflow or it is nothing."""
        path = self.table()
        path.write_text(path.read_text().replace(
            f'SOURCE_PATH = "{self.SOURCE}"', 'SOURCE_PATH = "../elsewhere/parent.yml"'))
        with self.assertRaisesRegex(ValueError, "does not publish"):
            vendor.render(self.consumer, self.source)

    def test_a_table_naming_no_pinned_source_is_refused(self):
        path = self.table()
        path.write_text(path.read_text().replace(
            f'SOURCE_PATH = "{self.SOURCE}"', "SOURCE_PATH = None"
        ))
        with self.assertRaisesRegex(ValueError, "names no single pinned source"):
            vendor.render(self.consumer, self.source)


class StaleReferenceTests(Fixture, unittest.TestCase):
    """Prove a consumer gate that still names an older pin cannot be rendered around."""

    HISTORY = "b" * 40

    def gate(self, text):
        path = self.consumer / "scripts/ci-policy.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('"""The consumer\'s own gate: which bundle each job calls."""\n\n' + text)
        return path

    def bundle_literal(self, revision):
        """A bundle name written as adjacent literals, the way a real gate writes it."""
        return ('USES = (\n    "./.github/workflows/toolkit-parent-"\n' f'    "{revision}.yml"\n)\n')

    def test_a_gate_naming_the_current_bundle_is_accepted(self):
        self.apply()
        self.gate(self.bundle_literal(self.revision))
        self.assertEqual(self.change_set(), set())

    def test_a_gate_naming_an_older_bundle_is_refused(self):
        self.apply()
        self.gate(self.bundle_literal(self.HISTORY))
        with self.assertRaisesRegex(ValueError, "revision this tree does not carry") as raised:
            vendor.render(self.consumer, self.source)
        self.assertIn("scripts/ci-policy.py", str(raised.exception))
        self.assertIn("toolkit-parent-" + self.HISTORY, str(raised.exception))
        self.assertIn(self.revision, str(raised.exception), "the refusal names what the tree pins")

    def test_a_remote_reference_at_the_pinned_revision_is_accepted(self):
        self.apply()
        self.gate('CI = "' + vendor.UPSTREAM + "parent.yml@" + self.revision + '"\n')
        self.assertEqual(self.change_set(), set())

    def test_a_remote_reference_at_another_revision_is_refused(self):
        self.apply()
        self.gate('CI = "' + vendor.UPSTREAM + "parent.yml@" + self.HISTORY + '"\n')
        with self.assertRaisesRegex(ValueError, "revision this tree does not carry"):
            vendor.render(self.consumer, self.source)
