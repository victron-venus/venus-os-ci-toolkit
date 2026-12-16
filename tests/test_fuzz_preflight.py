"""Cheap fuzz preflight, durable metrics and bounded corpus evidence."""
import json
import hashlib
import os
from pathlib import Path
import sys
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import fuzz_python_preflight as python_preflight  # noqa: E402
import release_fuzz as fuzz  # noqa: E402
import install_release as installer  # noqa: E402


class FuzzPreflightTests(unittest.TestCase):
    def test_schema_two_requires_actual_work_and_declared_instrumentation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".github").mkdir()
            config = {"schema": 1, "language": "python", "setup": [], "targets": [{
                "name": "parse", "engine": "atheris", "command": ["python", "fuzz.py"], "seconds": 1,
                "instrumentation": [{"module": "owned", "functions": ["parse"]}]}]}
            source = root / fuzz.MANIFEST
            source.write_text(json.dumps(config))
            proof = {"target": "parse", "engine": "atheris", "executions": 3,
                     "instrumentation": [{"module": "owned", "function": "parse"}]}
            report = {"schema": 2, "repository": "o/r", "source_sha": "a" * 40,
                "run_id": 1, "run_attempt": 1, "channel": "rc", "private": False, "status": "passed",
                "network": "isolated", "manifest_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                "targets": [{"name": "parse", "seconds": 1, "exit_code": 0, "engine": "atheris", "executions": 100}],
                "preflight": {"python_targets": [proof], "commands": 0}}
            for count, proofs, accepted in ((100, [proof], True), (0, [proof], False),
                                            (True, [proof], False), (100, [], False),
                                            (100, [{**proof, "executions": 0}], False),
                                            (100, [{**proof, "executions": True}], False),
                                            (100, [{**proof, "executions": None}], False)):
                report["targets"][0]["executions"] = count
                report["preflight"]["python_targets"] = proofs
                (root / fuzz.REPORT).write_text(json.dumps(report))
                if accepted:
                    fuzz.verify_report(root, root, "o/r", "a" * 40, 1, 1)
                else:
                    with self.assertRaises(ValueError):
                        fuzz.verify_report(root, root, "o/r", "a" * 40, 1, 1)
            report["schema"] = 1
            (root / fuzz.REPORT).write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "schema-2"):
                fuzz.verify_report(root, root, "o/r", "a" * 40, 1, 1)

    def test_targeted_migration_preserves_custom_workflow_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in (".github/fuzz.json", ".github/requirements-fuzz.txt",
                         ".github/workflows/quality-gate.yml", ".github/workflows/release-pipeline.yml"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text((ROOT / name).read_text())
            policy = json.loads((ROOT / ".release-policy.json").read_text())
            policy["repository"] = "owner/consumer"
            (root / ".release-policy.json").write_text(json.dumps(policy))
            source = root / ".github/workflows/release-pipeline.yml"
            source.write_text(source.read_text() + "# retain this reviewed consumer comment\n")
            first = installer.render_fuzz(root)
            workflow = installer.yaml.load(first[".github/workflows/quality-gate.yml"], Loader=installer.WorkflowLoader)
            self.assertEqual(workflow["jobs"]["workflow-contracts"]["timeout-minutes"], 10)
            interpreter = next(step for step in workflow["jobs"]["workflow-contracts"]["steps"]
                               if step.get("uses", "").startswith("actions/setup-python@"))
            self.assertEqual(interpreter["with"]["cache-dependency-path"].splitlines(),
                             [".github/requirements-fuzz.txt", installer.CONTRACT_REQUIREMENTS])
            self.assertIn("# retain this reviewed consumer comment", first[".github/workflows/release-pipeline.yml"])
            self.assertNotIn("scripts/release_control.py", first)
            for name, content in first.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            self.assertEqual(first, installer.render_fuzz(root))
            self.assertIn("parents[2]", first[".github/workflow-tests/test_workflow_yaml_contracts.py"])
            subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", ".github/workflow-tests"],
                           cwd=root, check=True, capture_output=True)
            policy_path = root / ".release-policy.json"
            policy = json.loads(policy_path.read_text())
            policy.pop("single_entry_ci")
            policy_path.write_text(json.dumps(policy))
            manifest_path = root / ".github/fuzz.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["language"] = "javascript"
            manifest["targets"] = [{"name": "parse", "engine": "libfuzzer", "seconds": 1, "command": ["jazzer"]}]
            manifest_path.write_text(json.dumps(manifest))
            native = installer.render_fuzz(root)
            self.assertIn(".github/workflows/release-pipeline.yml", native)
            self.assertNotIn(".github/workflows/quality-gate.yml", native)
            self.assertIn(installer.CONTRACT_REQUIREMENTS, native)

    def test_preflight_diff_rejects_arguments_at_the_process_boundary(self):
        import change_scope

        for revisions in (("--output=/tmp/unsafe", "b" * 40, ".."),
                          ("a" * 40, "--ext-diff", "..."),
                          ("a" * 40, "b" * 40, " -- ")):
            with patch.object(change_scope, "event_revisions", return_value=revisions), patch.object(
                    fuzz.subprocess, "check_output") as query:
                with self.assertRaises(ValueError):
                    fuzz.preflight_changed_paths(ROOT, "pull_request", {})
                query.assert_not_called()

    def test_corpus_retains_regular_inputs_with_hard_storage_caps(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "cache/fuzz/example/FuzzParse"
            source.mkdir(parents=True)
            (source / "a").write_bytes(b"first")
            (source / "b").write_bytes(b"second")
            (source / "external").symlink_to(root / "secret")
            (root / "secret").write_bytes(b"never copy")
            with patch.object(fuzz, "CORPUS_BYTES", 6):
                report = fuzz.retain_corpus(root / "cache/fuzz", root / "out")
            self.assertEqual(report, {"files": 1, "bytes": 5, "truncated": True})
            self.assertEqual((root / "out/example/FuzzParse/a").read_bytes(), b"first")
            self.assertFalse((root / "out/example/FuzzParse/external").exists())

    def test_declared_preflight_corpus_is_required_and_walk_errors_propagate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = {"name": "parse", "corpus": "missing"}
            with self.assertRaisesRegex(ValueError, "existing directory"):
                fuzz.replay_python_target(root, root, target, 100)
            self.assertEqual(fuzz.retain_corpus(root / "absent-go-cache", root / "optional")["files"], 0)
            source = root / "source"
            source.mkdir()
            def unreadable(_source, *, onerror, **_kwargs):
                onerror(PermissionError("unreadable corpus"))
                return iter(())
            with patch.object(fuzz.os, "walk", side_effect=unreadable):
                with self.assertRaisesRegex(PermissionError, "unreadable corpus"):
                    fuzz.retain_corpus(source, root / "required", required=True)

    def test_required_corpus_rejects_missing_file_symlink_and_empty_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "file").write_bytes(b"seed")
            (root / "empty").mkdir()
            (root / "link").symlink_to(root / "empty", target_is_directory=True)
            for name in ("missing", "file", "empty", "link"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    fuzz.retain_corpus(root / name, root / (name + "-out"), required=True)
            (root / "escape").symlink_to(root.parent, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "outside source"):
                fuzz.confined(root, "escape")
            (root / "seeds").mkdir()
            (root / "seeds/empty-seed").write_bytes(b"")
            self.assertEqual(fuzz.retain_corpus(root / "seeds", root / "good", required=True)["files"], 1)
            for linked in (root / "file", root / "empty"):
                link = root / "seeds/linked"
                link.symlink_to(linked, target_is_directory=linked.is_dir())
                with self.subTest(linked=linked), self.assertRaisesRegex(ValueError, "contain symlinks"):
                    fuzz.retain_corpus(root / "seeds", root / "rejected", required=True)
                link.unlink()

    def test_go_version_file_requires_a_confined_existing_regular_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".github").mkdir()
            (root / "engine").mkdir()
            (root / "engine/go.mod").write_text("module example.invalid/engine\ngo 1.26\n")
            (root / "link").symlink_to(root / "engine/go.mod")
            config = {"schema": 1, "language": "go", "setup": [], "targets": [{
                "name": "parse", "engine": "go", "command": ["go", "test", "-fuzz=FuzzParse"], "seconds": 1}]}
            for path in (".", "engine", "missing.mod", "link"):
                (root / fuzz.MANIFEST).write_text(json.dumps({**config, "go-version-file": path}))
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "existing regular file"):
                    fuzz.manifest(root)
            (root / fuzz.MANIFEST).write_text(json.dumps({**config, "go-version-file": "engine/go.mod"}))
            self.assertEqual(fuzz.manifest(root)["go-version-file"], "engine/go.mod")

    def test_setup_only_python_proof_cannot_substitute_for_native_seed_replay(self):
        for log, accepted in (("Setup only\n", False), ("Done 0 runs in 0 second(s)\n", False),
                              ("Done 3 runs in 0 second(s)\n", True)):
            with self.subTest(log=log), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                def execute(command, _cwd, output, *_args):
                    Path(command[command.index("--output") + 1]).write_text(json.dumps({"target": "parse"}))
                    output.write_text(log)
                    return 0, 0.0
                target = {"name": "parse", "command": ["python", "harness.py"]}
                with patch.object(fuzz, "bounded_preflight", side_effect=execute):
                    if accepted:
                        proof = fuzz.replay_python_target(root, root, target, 100)
                        self.assertEqual(proof["executions"], 3)
                        self.assertEqual(proof, json.loads((root / "parse/instrumentation.json").read_text()))
                    else:
                        with self.assertRaisesRegex(ValueError, "positive engine execution"):
                            fuzz.replay_python_target(root, root, target, 100)

    def test_every_engine_rejects_empty_declared_corpus_before_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "empty").mkdir()
            for engine in ("go", "atheris", "libfuzzer"):
                target = {"name": engine, "engine": engine, "seconds": 1,
                          "command": ["never-executed"], "corpus": "empty"}
                with self.subTest(engine=engine), patch.object(fuzz, "execute") as execute:
                    with self.assertRaisesRegex(ValueError, "at least one regular seed"):
                        fuzz.run_target(root, root, target)
                    execute.assert_not_called()

    def test_go_target_retains_generated_cache_outside_testdata(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            generated = root / "cache/fuzz/example/FuzzParse"
            generated.mkdir(parents=True)
            (generated / "interesting").write_text('go test fuzz v1\n[]byte("x")\n')
            def execute(_command, _cwd, output, _timeout, _isolated):
                output.write_text("fuzz: elapsed: 1s, execs: 23, new interesting: 1\n")
                return 0, 1.0
            with patch.object(fuzz, "execute", side_effect=execute), patch.object(
                    fuzz.subprocess, "check_output", return_value=str(root / "cache")):
                report = fuzz.run_target(root, root, {"name": "parse", "seconds": 1,
                    "engine": "go", "command": ["go", "test", "-fuzz=FuzzParse"]})
            self.assertEqual(report["executions"], 23)
            self.assertEqual(report["generated_corpus"]["files"], 1)
            self.assertEqual(report["go_regressions"], {"files": 0, "bytes": 0, "truncated": False})
            self.assertTrue((root / "parse/go-generated-corpus/example/FuzzParse/interesting").is_file())

    def test_go_regressions_are_bounded_across_packages_and_keep_relative_paths(self):
        for limits in ({"CORPUS_FILES": 1}, {"CORPUS_BYTES": 5}):
            with self.subTest(limits=limits), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                output = root / "diagnostics/parse"
                output.mkdir(parents=True)
                for package in ("a", "b"):
                    source = root / package / "testdata/fuzz/FuzzParse"
                    source.mkdir(parents=True)
                    (source / "seed").write_bytes(b"seed")
                with patch.multiple(fuzz, **limits), patch.object(
                        fuzz.subprocess, "check_output", return_value=str(root / "cache")):
                    generated = fuzz.retain_go_diagnostics(root, root, output, None)
                summary = json.loads((output / "go-regressions.json").read_text())
                self.assertEqual(summary, {"files": 1, "bytes": 4, "truncated": True})
                self.assertEqual((output / "go-regressions/a/testdata/fuzz/FuzzParse/seed").read_bytes(), b"seed")
                self.assertFalse((output / "go-regressions/b").exists())
                self.assertEqual(generated["generated_corpus"], {"files": 0, "bytes": 0, "truncated": False})
                self.assertEqual(generated["go_regressions"], summary)

    def test_go_regressions_do_not_follow_links_or_recapture_output_and_vendor_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output = root / "diagnostics/parse"
            output.mkdir(parents=True)
            source = root / "pkg/testdata/fuzz/FuzzParse"
            source.mkdir(parents=True)
            (source / "seed").write_bytes(b"seed")
            secret = root / "secret"
            secret.write_bytes(b"not a seed")
            (source / "linked-file").symlink_to(secret)
            (source / "linked-dir").symlink_to(root, target_is_directory=True)
            (root / "alias").symlink_to(root / "pkg", target_is_directory=True)
            for directory in ("diagnostics/previous", "vendor/dependency", "node_modules/dependency", ".git/worktree"):
                excluded = root / directory / "testdata/fuzz/FuzzParse"
                excluded.mkdir(parents=True)
                (excluded / "ignored").write_bytes(b"must not copy")
            with patch.object(fuzz.subprocess, "check_output", return_value=str(root / "cache")):
                fuzz.retain_go_diagnostics(root, root, output, None)
            copied = [p.relative_to(output / "go-regressions").as_posix()
                      for p in (output / "go-regressions").rglob("*") if p.is_file()]
            self.assertEqual(copied, ["pkg/testdata/fuzz/FuzzParse/seed"])
            self.assertEqual(json.loads((output / "go-regressions.json").read_text()),
                             {"files": 1, "bytes": 4, "truncated": False})

    def test_optional_generated_corpus_rejects_existing_invalid_roots(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "file").write_bytes(b"not a directory")
            (root / "link").symlink_to(root / "missing")
            for name in ("file", "link"):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "directory without symlinks"):
                    fuzz.retain_corpus(root / name, root / (name + "-out"))
            self.assertEqual(fuzz.retain_corpus(root / "missing", root / "out"),
                             {"files": 0, "bytes": 0, "truncated": False})

    def test_go_regression_scan_propagates_unreadable_directories(self):
        def unreadable(_source, *, onerror, **_kwargs):
            onerror(PermissionError("unreadable Go regressions"))
            return iter(())
        with patch.object(fuzz.os, "walk", side_effect=unreadable):
            with self.assertRaisesRegex(PermissionError, "unreadable Go regressions"):
                list(fuzz.go_regression_files(Path("/source"), Path("/output/target")))

    def test_target_name_cannot_collide_with_preflight_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".github").mkdir()
            (root / fuzz.MANIFEST).write_text(json.dumps({
                "schema": 1, "language": "go", "setup": [], "targets": [{
                    "name": "preflight", "engine": "go", "seconds": 1, "command": ["go", "test"]}]}))
            with self.assertRaises(ValueError):
                fuzz.manifest(root)

    def test_libfuzzer_metrics_use_completed_engine_work(self):
        result = fuzz.engine_metrics("atheris", "#123 DONE cov: 10 ft: 20 corp: 3/10b\nDone 123 runs in 1 second(s)")
        self.assertEqual(result, {"engine": "atheris", "executions": 123, "coverage_edges": 10, "coverage_features": 20})
        self.assertEqual(fuzz.engine_metrics("atheris", "no target")['executions'], 0)

    def test_go_wrapper_queries_selected_go_in_declared_module(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "engine").mkdir()
            (root / "engine/go.mod").write_text("module example.invalid/engine\ngo 1.26\n")
            def execute(_command, _cwd, output, _timeout, _isolated):
                output.write_text("fuzz: elapsed: 1s, execs: 23, new interesting: 0\n")
                return 0, 1.0
            with patch.object(fuzz, "execute", side_effect=execute), patch.object(
                    fuzz.subprocess, "check_output", return_value=str(root / "cache")) as query:
                report = fuzz.run_target(root, root, {"name": "parse", "seconds": 1,
                    "engine": "go", "command": ["python3", "engine/build.py", "fuzz"]},
                    go_version_file="engine/go.mod")
            query.assert_called_once_with(["go", "env", "GOCACHE"], cwd=root / "engine", text=True, timeout=30)
            self.assertEqual(report["generated_corpus"]["files"], 0)

    def test_instrumentation_requires_loaded_project_functions_and_idempotence(self):
        def owned():
            return 1
        declaration = [{"module": "audit_owned", "functions": ["owned"]}]
        with patch.dict(sys.modules, {"audit_owned": SimpleNamespace(owned=owned)}):
            good = SimpleNamespace(instrument_func=lambda function: function)
            self.assertEqual(len(python_preflight.verify_instrumentation(declaration, ROOT, good)), 1)
            def missing(function):
                function.__code__ = (lambda: 2).__code__
            missing_atheris = SimpleNamespace(instrument_func=missing)
            with self.assertRaisesRegex(ValueError, "Missing production instrumentation"):
                python_preflight.verify_instrumentation(declaration, ROOT, missing_atheris)
            with self.assertRaisesRegex(ValueError, "project-local"):
                python_preflight.verify_instrumentation(declaration, ROOT / "other", good)
        with self.assertRaisesRegex(ValueError, "not loaded"):
            python_preflight.verify_instrumentation(declaration, ROOT, good)

    def test_preflight_change_selection_is_public_scoped_and_fail_open_on_missing_diff(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            event = root / "event.json"
            event.write_text(json.dumps({"repository": {"private": False, "full_name": "o/r"},
                "pull_request": {"base": {"sha": "a" * 40}, "head": {"sha": "b" * 40}}}))
            with patch.dict(os.environ, {"GITHUB_EVENT_PATH": str(event), "GITHUB_EVENT_NAME": "pull_request", "GITHUB_REPOSITORY": "o/r"}):
                for paths, expected in ((b"docs/guide.md\0", False), (b"app/parser.py\0", True),
                                        (b".github/fuzz.json\0", True), (b"scripts/change_scope.py\0", True),
                                        (b"app2/parser.py\0", False)):
                    with patch.object(fuzz.subprocess, "check_output", return_value=paths):
                        self.assertEqual(fuzz.preflight_needed(root, {"preflight-paths": ["app"]}), expected)
                for error in (subprocess.CalledProcessError(1, "git"), FileNotFoundError("git unavailable")):
                    with patch.object(fuzz.subprocess, "check_output", side_effect=error):
                        self.assertTrue(fuzz.preflight_needed(root, {"preflight-paths": ["app"]}))
                with patch.object(fuzz.subprocess, "check_output") as query:
                    self.assertTrue(fuzz.preflight_needed(root, {"preflight-paths": ["."]}))
                    query.assert_not_called()
                event.write_text(json.dumps({"repository": {"private": True, "full_name": "o/r"}}))
                with self.assertRaisesRegex(ValueError, "public repository"):
                    fuzz.preflight_needed(root, {})

    def test_nonpython_preflight_never_runs_campaign_setup(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(fuzz, "execute") as execute:
                evidence = fuzz.run_preflight(root, root / "preflight", {"language": "rust", "setup": [["expensive-build"]]}, setup=True)
            execute.assert_not_called()
            self.assertEqual(evidence, {"python_targets": [], "commands": 0,
                                        "network_isolation": fuzz.isolation_mode()})

    def test_python_preflight_rejects_missing_declarations_before_setup(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = {"language": "python", "setup": [["must-not-install"]],
                    "targets": [{"engine": "atheris", "command": ["python", "harness.py"]}]}
            with patch.object(fuzz, "execute") as execute:
                with self.assertRaisesRegex(ValueError, "production instrumentation declarations"):
                    fuzz.run_preflight(root, root / "preflight", data, setup=True)
                execute.assert_not_called()


    def test_isolation_probe_prefers_sudo_then_unprivileged_namespaces(self):
        def refused(command, **_kwargs):
            return SimpleNamespace(returncode=1 if command[0] == "sudo" else 0)
        for probes, expected in ((refused, "user"), (None, "none")):
            with self.subTest(expected=expected), patch.object(fuzz, "_ISOLATION", {}), patch.object(
                    fuzz.subprocess, "run", side_effect=probes or (lambda *_a, **_k: SimpleNamespace(returncode=1))):
                self.assertEqual(fuzz.isolation_mode(), expected)
        with patch.object(fuzz, "_ISOLATION", {"mode": "sudo"}):
            prefixed, note = fuzz.isolated_argv("/venv/bin/python", ["-m", "pip", "check"], ["PATH=/bin"])
        self.assertEqual(prefixed[:3], ["sudo", "-n", "unshare"])
        self.assertIn(f"--setuid={os.getuid()}", prefixed)
        self.assertEqual(prefixed[-5:], ["GOMEMLIMIT=1536MiB", "/venv/bin/python", "-m", "pip", "check"])
        self.assertIsNone(note)

    def test_runner_that_refuses_root_runs_unisolated_and_says_so(self):
        with patch.object(fuzz, "_ISOLATION", {"mode": "none"}):
            prefixed, note = fuzz.isolated_argv("/venv/bin/python", ["-m", "pip", "check"], ["PATH=/bin"])
        self.assertEqual(prefixed[:3], ["/usr/bin/env", "-i", "PATH=/bin"])
        self.assertNotIn("sudo", prefixed)
        self.assertNotIn("unshare", prefixed)
        self.assertIn("without network isolation", note)

    def test_refused_sandbox_is_named_instead_of_blamed_on_dependencies(self):
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "pip-check-0.log"
            log.write_text('sudo: The "no new privileges" flag is set, which prevents sudo from running as root.\n')
            with self.assertRaisesRegex(ValueError, "Fuzz sandbox could not be entered: sudo: The"):
                raise fuzz.isolated_failure("Fuzz dependency environment failed pip check", log)
            log.write_text("atheris 3.1.0 requires requests, which is not installed.\n")
            with self.assertRaisesRegex(ValueError, "failed pip check: atheris 3.1.0 requires requests"):
                raise fuzz.isolated_failure("Fuzz dependency environment failed pip check", log)

if __name__ == "__main__":
    unittest.main()
