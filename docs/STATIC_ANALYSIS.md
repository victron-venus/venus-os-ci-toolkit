# Static-analysis review notes

Keep executable source in the analysis scope. Assess findings individually and
record the affected flow, its validation and the evidence for any false-positive
decision. A documented assessment does not close an issue in the scanning service.

## Release preparation: `pythonsecurity:S8707`

[The finding in PR 125](https://sonarcloud.io/project/issues?id=victron-venus_venus-os-ci-toolkit&pullRequest=125&open=AaEbk_HvUxnp6n_oBMrt)
reports path traversal from the CLI `--version` argument to
`body.write_text(...)` in `scripts/prepare_version.py`.

Assessment: false positive for this specific flow. `choose_version` accepts an
explicit version only when it fully matches `version_plan.BASE`, an ASCII-only
numeric `X.Y.Z` expression. The accepted version is interpolated into the document
contents. It does not select the output path: `body` is always
`Path(temp) / "pr-body.md"`, where `temp` is created by `TemporaryDirectory`.
`Path.write_text` takes document data as its first argument; the receiver supplies
the filename. No version-derived path component reaches that receiver.

The preparation tests exercise real local Git repositories and worktrees while
replacing only GitHub transport. The regression test
`test_untrusted_requested_version_is_rejected_before_preparation_writes` checks
traversal, absolute-path, option-like, control-character and Unicode inputs. They
are rejected before version synchronization or preparation-branch handling, with
no changed files, refs, worktrees, pushes or PR creation. The existing successful
preparation test covers the accepted version path.

Run the focused suite in the development environment:

```sh
python3 -m unittest discover -s tests -p test_prepare_version.py
```

This assessment is limited to the reported version-to-document-content flow; it
does not exempt other release-policy inputs or external tools from review.

## Vendored release scripts: `pythonsecurity:S8707`

Consumer repositories report two path-traversal flows after they vendor the
release scripts: `scripts/version_receipt.py` in `dbus-emporia-vue` and
`scripts/release_control.py` in `integration-tests`. Both flows start at CLI
arguments, and the engine does not model the guards that already confine them:

1. `version_receipt.verify_receipts` opens `directory / name` for each build
   receipt. `directory` is the staging directory of the reviewed run, and `name`
   must fully match `release-inputs-[A-Za-z0-9._-]+\.json` and must already name
   a staged payload. Any other name is dropped before the open.
2. `release_control.open_reviewed` calls `reviewed_path`, which refuses parent
   traversal, any `.git` component, symbolic links, hard links and every resolved
   path outside the trusted checkout, temporary and `RUNNER_TEMP` roots. The
   descriptor is then opened with `O_NOFOLLOW`, so the reviewed inode is the one
   that is read.

Both findings are false positives for these flows. The two sinks carry a
rule-scoped `# NOSONAR(S8707)` comment with the reason. No guard was removed or
relaxed.

The covering tests are `tests/test_release_path_guards.py` (traversal, symlinks,
directories and outside files) and `tests/test_version_receipt.py` (receipt
coverage and identity). Run them with:

```sh
python3 -m unittest discover -s tests -p test_release_path_guards.py
python3 -m unittest discover -s tests -p test_version_receipt.py
```

## Pinned-source digest: `pythonsecurity:S8705`

The finding reports command-argument injection into `published_digest`'s
`git show <revision>:<path>` in `scripts/vendor_workflows.py`. The argv is built
from a table key and a `SOURCE_PATH` literal in a consumer's own module.

Assessment: false positive for this flow, and the flow was narrowed anyway. A key
must fully match `[0-9a-f]{40}` before it reaches the writer (`TABLE_ENTRY`,
`SHA`), and `table_source` now refuses a `SOURCE_PATH` that is not
`.github/workflows/<name>.y[a]ml` — a path this toolkit publishes — where it used
to accept any literal. `published_digest` re-checks both patterns before the call,
so Git is handed a commit SHA and a workflow path, never an option and never a
path outside the toolkit's own directory. Nothing is written by the command: it
prints one blob, and a revision or path that does not exist is simply unreadable
and leaves the table as it was.

The sink carries a rule-scoped `# NOSONAR(S8705)` with the reason. No guard was
removed or relaxed; `test_a_source_outside_the_workflows_directory_is_refused` and
`test_a_workflow_pinned_remotely_is_recorded_from_its_own_revision` cover the
refusal and the accepted path. Run them with:

```sh
python3 -m unittest discover -s tests -p test_vendor_workflows.py
```
