# Checks selected by changed files

The toolkit maintains one classifier in `scripts/change_scope.py`. Generated
consumer pipelines receive a verified copy; standalone reusable workflows use
the generated `change-scope.yml` at the same immutable toolkit revision. The
reusable workflow embeds the classifier so it never executes a same-named
script from the consumer repository.

Pull requests compare the complete branch diff from the merge base. Pushes and
merge groups compare the complete before/after range. Classification uses Git
objects, including deleted paths and file modes, without API file-list limits.
Missing revisions, shallow history, unknown events, an empty diff and other
uncertainty require full validation.

Only ordinary Markdown and reStructuredText documentation is exempt by default:
root README, CHANGELOG, CONTRIBUTING, SECURITY, RELEASING and CODE_OF_CONDUCT,
plus documentation below `docs/`. Source, tests, fixtures, assets, templates,
scripts, dependencies, build configuration and hidden directories are never
exempt merely because a filename ends in `.md`. Executable files, symlinks,
submodules and mode changes require full validation. Both sides of a rename are
checked, so renaming source into documentation cannot hide a code change.

## Generated consumer pipelines

`scripts/install_release.py` renders a lightweight **Change scope** job before
validation or release preparation. Documentation-only PRs retain the **CI gate**
check. The gate verifies the scope result and accepts only the skips explicitly
authorized by that result; missing jobs, failures and unexpected skips still fail.

An optional policy section customizes exact paths and independently required
validators:

```json
"change_scope": {
  "documentation_paths": ["vendor/README.md"],
  "required_paths": ["docs/privacy-policy.md"],
  "always_validate_workflows": ["codeql.yml"]
}
```

These lists contain exact paths, not globs. An added documentation path cannot
override protected source or fixture locations. Use `required_paths` for prose
that generates application or deployed content, including a package README or
the configured release-notes file when release contracts parse it. An always-required validator
must be named in `validation_workflows` and must genuinely succeed on every run.

Documentation-only PRs can skip expensive validation. Release entry points,
including main-branch pushes, retain full preparation and qualification. A newer
release run supersedes an unfinished candidate, so it must remain eligible to
replace that candidate; it must also run the required main-branch security checks.
There is currently no documentation-only release fast path. Existing nightly
policy is unchanged. A reviewed `nightly_cron` policy value (`M H * * *`, UTC) can retain
an existing daily slot when updating older generated workflows; otherwise the
usual deterministic schedule applies. Scheduled jobs and manual dispatch always request full validation;
release callers also pass `force-full: true` to Quality gate, including when the
release source differs only in documentation. Publication still requires real
validation and build evidence.

## Reusable workflows

Pin `.github/workflows/change-scope.yml` to the reviewed toolkit commit when
adding the same classifier to a custom pipeline. Its inputs are `force-full`
(boolean, default false), `documentation-paths` and `required-paths` (JSON arrays
of exact paths). Outputs are `run` (`true` or `false`) and `reason`. Only
`run=false` together with `reason=documentation-only` authorizes a skip.

The language and security reusable workflows keep `force-full: true` by default
for compatibility with release callers. A caller responsible for ordinary
PR/push validation can explicitly set it to false and supply the two path
inputs. Generated Quality gate decides scope before invoking validators, whose
full-validation defaults remain intact.

A forced call already knows its answer: the classifier's `--force` path always
reports `run=true`, `reason=forced` before it reads any git object. The language
reusable workflows therefore do not start their classifier job at all when
`force-full` is true, so a caller with several language legs pays one
classification rather than one per leg. Their dependent jobs run on the constant
in that case and otherwise still require a classifier that ran and succeeded; a
failed or unexpectedly skipped classifier cannot be turned into validation. The
TypeScript browser verdict accepts the absent classifier only under `force-full`,
where the documentation-only route is unreachable by construction. Security scan
is rendered into each consumer and picks the same shortcut up with the render
wave.

Do not use workflow-level `paths-ignore` for required checks: a workflow that
never starts cannot produce the gate result. Keep job names and existing review,
security and release requirements unchanged.

A skipped reusable workflow call emits only its caller's skipped context; it
does not emit the nested job contexts that a full run produces. Before enabling
documentation-only skips, verify the existing required checks against an actual
run. After validating equivalent coverage, consolidate legacy required build
and test job contexts into **CI gate**, which verifies their full-run results
and authorizes only proven documentation skips. Retain independently required
security contexts such as CodeQL and Sonar, and keep their real validators active.
The toolkit itself always runs CodeQL, configuration checks and its full-source
security scan. Documentation-only changes skip its separate contract-test workflow.

## Maintaining the classifier

After modifying the canonical script, run `python3 scripts/render_change_scope.py`.
The generated workflow includes its source digest. Contract tests check its
exact embedded source and execute it against temporary consumer repositories.
Run `scripts/install_release.py CONSUMER` to update generated consumers and use
`--check` to reject drift. No copied classifier is maintained independently.

## Activate scope in an existing generated consumer

The presence of a classifier or `scope` job does not mean skipping is enabled.
Without an explicit `change_scope` policy, generated workflows deliberately set
`FORCE_FULL` to true. Review required checks and secret/documentation validation
before opting in: workflows that supply those checks belong in
`always_validate_workflows`. Keep exact `required_paths` for documentation used
as a build or deployment input.

For an existing, recognized generated graph with the current shared classifier,
edit the consumer policy, then follow the [verified regeneration procedure](#regenerate-documentation-scope-safely).

This mode changes selected scope inputs, validation conditions and the
final gate proof in the existing workflows. It can also replace the one known
classifier copy predating the import-comment spacing correction. Both the old
and corrected copies are identified by exact SHA-256 digests; other classifier
changes remain unsupported. It retains, or repairs,
`FORCE_FULL: true` in the release entry point while preserving its path inputs.
Actual release qualification still passes `force-full: true`; main-branch
release pushes and scheduled/manual events remain full. Action pins, runner selection, triggers, timeouts, release engines, signing
and publication steps remain untouched. No GitHub settings are changed.

The migration rejects custom/legacy graphs, altered classifier commands,
unrecognized classifier copies and aliases of edited YAML nodes. Review those
consumers individually; do not bypass the rejection or replace their whole
release implementation merely to enable documentation routing. After migration,
verify a documentation-only and a source-change run and retain independent
security checks. The CI change itself correctly requests full validation.

This narrow mode does not rewrite existing consumer documentation. Before
publishing the migration, update any runbook that says documentation-only main
pushes skip release preparation. Describe the reduced PR checks, full main-branch
release qualification and required package/release-note inputs. Review this
small documentation edit directly; do not regenerate unrelated release files.

The toolkit itself keeps its CodeQL and full-source security scanners active on
documentation changes. This includes secret scanning: prose can contain a secret
even when no source code changed. The aggregate gate rejects a skipped scanner.
The lightweight configuration check also validates the existing source package
inventory, so deleting a required documentation file cannot silently break the
next source release. Editing its contents still uses the documentation route.

## Regenerate documentation scope safely

Use this maintained procedure when updating an existing, recognized generated
consumer. The supported generator is pinned below; a policy's historical
`toolkit_revision` records provenance and does not select a safe executable.
Custom and legacy workflow graphs still require individual review when the
scope-only generator rejects them. Do not replace their release implementation
to bypass that rejection.

Set `TOOLKIT` to a dedicated, clean checkout of the pinned revision. Run the
entire block from the **consumer repository root**, using a Python environment
with the toolkit's hash-locked generator dependencies installed outside that
checkout. The guard verifies the physical working-tree root, clears inherited
Git directory/index selectors, and rejects tracked modifications, untracked and
ignored files, index flags that hide changes, tracked symlinks and submodules.
Keep virtual environments and caches outside this checkout; `-B` prevents Python
bytecode from dirtying it. These checks validate Git checkout state and assume
trusted Git/Python executables and a trusted local account.

<!-- change-scope-safe-regeneration:start -->
```sh
(
  set -eu
  unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
  TOOLKIT=/path/to/fixed/venus-os-ci-toolkit
  TOOLKIT=$(cd "$TOOLKIT" && pwd -P)
  toolkit_root=$(git -C "$TOOLKIT" rev-parse --show-toplevel)
  toolkit_root=$(cd "$toolkit_root" && pwd -P)
  test "$toolkit_root" = "$TOOLKIT"
  toolkit_head=$(git -C "$TOOLKIT" rev-parse HEAD)
  test "$toolkit_head" = 523765f36f4909b72e77dff29c073521fdfbf795
  toolkit_index_flags=$(git -C "$TOOLKIT" ls-files -v --stage)
  toolkit_unsafe_entries=$(printf '%s\n' "$toolkit_index_flags" | LC_ALL=C sed -n '/^[a-zS] /p; /^[A-Z] 1[26]0000 /p')
  test -z "$toolkit_unsafe_entries"
  toolkit_status=$(git -C "$TOOLKIT" -c core.fsmonitor=false -c core.untrackedCache=false status --porcelain=v1 --untracked-files=all --ignored=matching --ignore-submodules=none)
  test -z "$toolkit_status"
  python3 -B "$TOOLKIT/scripts/install_release.py" . --change-scope-only
  python3 -B "$TOOLKIT/scripts/install_release.py" . --change-scope-only --check
)
```
<!-- change-scope-safe-regeneration:end -->

A failed revision, inventory, cleanliness or generator check stops the subshell;
the verification command runs only after a successful update. If a guard fails,
inspect the checkout or prepare a separate clean one. Do not discard local work
or remove guard clauses merely to continue.

Review the resulting diff and run the consumer's local workflow-contract tests.
The scoped migration preserves unrelated action pins, release engines and
publication settings; it also preserves existing custom contract steps. Keep
release qualification full and verify both documentation-only and source-change
PR behavior. Consumer runbooks link here so future corrections to this procedure
do not require copied shell blocks to be maintained across repositories.
