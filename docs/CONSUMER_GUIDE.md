# Consumer Guide

How to pin, update, and validate reusable workflows from this toolkit.

---

## Versioning Policy

### Pin to Full Commit SHA (Required for Reproducibility)

All consumers **must** pin reusable workflows to a full 40-character commit SHA, not a branch or tag.

```yaml
# Correct — reproducible
uses: victron-venus/venus-os-ci-toolkit/.github/workflows/python-ci.yml@5b18667880c7a0154b7c7e6686042eff5f47cdb7

# Wrong — moves on every push
uses: victron-venus/venus-os-ci-toolkit/.github/workflows/python-ci.yml@main

# Wrong — moves on every tag
uses: victron-venus/venus-os-ci-toolkit/.github/workflows/python-ci.yml@v1.0.0
```

Full SHA pinning prevents silent breakage when this toolkit is updated. GitHub Actions evaluates `uses:` at queue time, not at workflow authoring time — so even a committed workflow can pick up a newer commit if it pins to a mutable ref.

### Why Not `@main`?

`@main` is a branch ref. GitHub resolves it to a commit SHA at run time. Any change merged to `main` (bug fix, input rename, step reordering) silently propagates to every consumer the next time their CI runs. This has caused broken pipelines across the fleet in this org.

### Source releases and workflow pins

The toolkit publishes versioned source releases and `v*` tags. See
[source installation and qualification](self-release.md) for their contents and
[the release strategy](../RELEASING.md) for the channel policy. A source release
does not update consumer workflow references: continue to pin a reviewed full
commit SHA, including when selecting a revision from a release tag.

### When to Update Your Pin

Update the pinned SHA when adopting a toolkit feature or security fix. A pinned
revision keeps its own input definitions and implementation; inputs added in a
later revision are unavailable until you update. Review the diff, migration
notes and consumer checks before changing the pin. Pinning does not guarantee
compatibility with future runner images or external services.

### How to Find the Current SHA

```bash
git ls-remote https://github.com/victron-venus/venus-os-ci-toolkit.git refs/heads/main
```

Or from a local clone:

```bash
# Run in a local clone; FETCH_HEAD identifies this explicit fetch.
git fetch https://github.com/victron-venus/venus-os-ci-toolkit.git main
git rev-parse FETCH_HEAD
```

### Security Implications

- A compromised commit SHA cannot be overwritten in git. Tags and branches can be force-pushed.
- GitHub caches workflow files by SHA. A SHA that is deleted from `main` history (rewritten branch) may still be runnable if GitHub's cache retains it.
- If you suspect a toolkit SHA was compromised, rotate to the next good SHA immediately and report to the maintainers.

---

## Compatibility Matrix

Reusable entry points declare `workflow_call`; some other workflow files are
repository-owned callers. A consumer uses `uses: ...@<sha>` with explicit caller
permissions and forwards only the secrets declared by the selected entry point.

Local validation jobs containing shell steps must declare `permissions` at the
job or workflow level before the generator can narrow their caller token.
Declare `security-events: write` when a script uploads SARIF; ordinary build and
test jobs can declare `contents: read`. The generator rejects inherited shell
permissions because an arbitrary script's API calls cannot be inferred safely.
Nested wrappers must forward every scope their validators require.

Validators that authenticate through GitHub OIDC must explicitly opt in through
`.release-policy.json`, for example
`"validation_oidc_workflows": ["python-ci.yml"]`. This list must contain unique
filenames already listed in `validation_workflows`; paths, wildcards and generated
caller workflows are rejected. The generator adds `id-token: write` only to those
Quality gate caller jobs and to the Release pipeline's `checks` forwarding job.
It does not grant OIDC to build or publication jobs. The leaf job and any nested
wrapper must also declare the scope; configuration validation rejects a missing
permission hop. Omitting this field, or using an empty list, preserves existing
permissions. This capability does not change an uploader's authentication or
required/optional policy; configure the repository-owned adapter explicitly.

### Declared validator inputs

Quality gate owns every byte of its caller jobs, so an input that exists only as
a hand edit to `quality-gate.yml` is lost on the next render. Name the inputs a
validator declares in its own `workflow_call` block in `.release-policy.json` and
the generator writes them into that caller:

```json
"validation_inputs": {
  "ci.yml": {"run-heavy-tests": "${{ needs.scope.outputs.run == 'true' }}"}
}
```

Keys must be filenames already listed in `validation_workflows`, values must be
single printable scalar strings, and every input name must be declared by that
workflow's `workflow_call.inputs`; an undeclared name fails the render rather than
being dropped silently by GitHub. Omit the field to keep callers input-free.

### Central Codecov publication

`coverage-upload.yml` is the only publication path. The producers export a report
artifact and upload nothing themselves: `python-ci.yml` and `go-ci.yml` carried an
inline `codecov/codecov-action` step until 22 December 2026, which no private
consumer could authenticate (a reusable workflow receives no `CODECOV_TOKEN`) and
which `continue-on-error` made silent, so two paths appeared to exist and only one
did. An empty `coverage-artifact-name` now collects the report and emits a
`::warning::` naming this section instead of uploading.

Use the [coverage policy](COVERAGE.md) to connect an existing report to the shared
`coverage-upload.yml`. `install_release.py --coverage-only` exports the report and adds the upload
caller to Quality gate. Only that caller receives OIDC; test validators need no
OIDC allowlist entry. Python and Go already produce reports. Other languages must
first collect a real report in their existing test job.

### Consumer-owned contract tests

A consumer may already own contract tests that the generated
`workflow-contracts` and `release-contracts` jobs should run. Name their exact
repository-relative files in `.release-policy.json`; the generator emits the
steps only for that declaration and never assumes a particular consumer layout.

```json
"consumer_checks": {
  "documentation": {
    "prepare": "scripts/prepare-docs-validation.cjs",
    "test": "tests/test_readme_docs.cjs"
  },
  "release_cli_retry": {
    "files": ["scripts/download_release_gh.go", "scripts/download_release_gh_test.go"]
  }
}
```

`documentation` selects a Node step that runs the declared preparation script in
a temporary directory, installs that directory's lock with `npm ci`, and then
runs the declared test with `NODE_PATH` pointing at the installed modules. That
step also disables setup-node's automatic package-manager cache, because the
declared dependencies live only in the temporary directory.
`release_cli_retry` selects a Go step that runs the declared files with a
bounded timeout, so the list must contain exactly one `*_test.go` file.

Both entries are optional and independent. Every declared path must be an exact
safe relative path that still exists when the workflows are rendered: a missing
file fails rendering instead of silently dropping the check. `documentation`
requires `single_entry_ci`, and `release_cli_retry` requires `mode=release`,
because those settings decide whether the containing jobs exist. The canonical
toolkit ignores this section, and a consumer that declares nothing gains no
extra steps even if it happens to commit files with the same names.

### Supported Consumer Workflow Files

| Consumer workflow file | Toolkit workflow called | Notes |
|---|---|---|
| `.github/workflows/ci.yml` | `python-ci.yml` | Python lint, type check, test, coverage |
| `.github/workflows/ci.yml` | `go-ci.yml` | Go lint, vulncheck, test, coverage |
| `.github/workflows/ci.yml` | `typescript-ci.yml` | TypeScript lint, type check, build; optional tests and browser matrix |
| `.github/workflows/ci.yml` | `rust-ci.yml` | Rust fmt, clippy, test, optional frontend |
| `.github/workflows/ci.yml` | `terraform-ci.yml` | Terraform fmt, init, validate, tflint |
| `.github/workflows/security.yml` | `security-scan.yml` | CodeQL, Trivy, dependency review |
| Existing legacy caller | `docker-build.yml` | Retired; migrate to a build-only adapter and release policy |
| Existing legacy caller | `release.yml` | Retired; migrate to gated release channels |
| `.github/workflows/auto-approve.yml` | `auto-approve-reusable.yml` | Trusted approval via reusable |
| `.github/workflows/auto-merge.yml` | `auto-merge.yml` | Auto-merge when checks pass |
| Existing legacy caller | `nightly.yml` | Retired; use the generated per-repository schedule |

### Workflow YAML that the hosted config check accepts

A pin update renders the toolkit workflows, but it never rewrites files the
consumer owns: `.github/workflows/release-build.yml`, a native adapter such as
`.github/workflows/native-container-check.yml`, and any hand-written caller.
Those files still have to pass the same `workflow-contracts` job, whose
`python3 scripts/workflow_contracts.py --workflow-layout` step reads every
`.github/workflows/*.y*ml` in the consumer checkout. Migrate them in the same
change as the pin update, or the job fails with the exact file and line.

GitHub accepts four constructs that the hosted `run-cloud / config` check
refuses, so actionlint and a YAML loader stay silent while that check keeps
failing on every pull request:

| Construct | Reported as |
|---|---|
| block sequence item written at its key's column | `sequence item shares its key's column` |
| plain or quoted scalar continued on the next line | `plain value continues on a continuation line` / `quoted value continues on a continuation line` |
| flow collection (`[..]`, `{..}`) spread over several lines | `flow collection continues on a continuation line` / `flow collection starts on the line after its key` |
| anchor or alias | `sequence item holds only an anchor or alias` |

Re-indent the sequence and its children without changing the item order:

```yaml
# rejected
    steps:
    - name: Harden the runner
      uses: step-security/harden-runner@<sha> # v2.23.0

# accepted
    steps:
      - name: Harden the runner
        uses: step-security/harden-runner@<sha> # v2.23.0
```

Keep a folded value's parsed value identical. `>` joins lines with spaces and
`|` keeps the newlines, so choose the one that reproduces what the step already
receives, and re-check that value with its own tooling:

```yaml
# rejected: a single-quoted scalar continued on the next line
          labels: 'org.opencontainers.image.version=${{ steps.plan.outputs.version }}

            org.opencontainers.image.revision=${{ steps.plan.outputs.revision }}'

# accepted
          labels: >-
            org.opencontainers.image.version=${{ steps.plan.outputs.version }}
            org.opencontainers.image.revision=${{ steps.plan.outputs.revision }}
```

A long expression that was wrapped inside `${{ ... }}` moves back onto one
line; the generator already writes its own values without wrapping. Consumer
tests that build a workflow fixture and call `scripts/workflow_contracts.validate()`
need the same treatment: the layout check runs before the pin and graph checks,
so an old-style fixture reports an indentation error instead of the message the
test asserts. Search `.github/workflow-tests`, `.github/release-tests` and
`tests` for `validate(` and inline `steps:` fixtures.

Verify in the consumer checkout before pushing:

```sh
python3 scripts/workflow_contracts.py --workflow-layout   # shipped and generated workflows
python3 scripts/workflow_contracts.py --actions-only      # native adapter with a custom CI graph
python3 scripts/workflow_contracts.py                     # the checks the policy's CI model implies
python3 -m unittest discover -s .github/workflow-tests -p 'test_*.py'
```

The last command reads the model from `.release-policy.json` rather than from
the caller. A policy that declares `single_entry_ci` hands the whole graph to the
toolkit, and the reader then requires what that model owes: every validator is a
callable job of Quality gate, the gate names all of them plus the configuration
contracts job, and nothing else starts on a pull request. A policy that does not
declare it keeps its own graph — the render still writes the drift check and the
gate it is called from, but the repository runs its own validators on their own
triggers and registers the checks itself, so those files keep the triggers they
carry and are not judged for not being inside a gate. The same reader is
therefore safe to run over either kind of tree, and it says which model it read
so a green is never a check that quietly asked nothing.

The release engine that the pin also brings in reads through
`scripts/async_process.py`, which needs Python 3.12 or newer on Linux and 3.13
or newer on macOS. Run any job that executes `.github/release-tests` on a
supported interpreter, and keep that helper in the consumer's own source
distribution list when it ships one.

The same check reads the `release-version-state` metadata branch, whose files
predate the current generator and are never rewritten. When it reports a
`release-version-state` failure while the default branch is clean, refresh that
branch instead of editing the workflows: [refreshing the inherited
tree](VERSIONING.md#refreshing-the-inherited-tree) publishes the default branch's
tree on it and keeps `release-version-state.json` byte for byte.

### Composite Actions

| Action | Description |
|---|---|
| `actions/setup-python` | Python + hash-locked ruff/pytest |
| `actions/setup-go` | Go + module cache + golangci-lint/govulncheck |
| `actions/setup-docker` | Docker Buildx + GHCR login |

These may also be pinned by consumers, though they are primarily consumed internally by the reusable workflows above.

`actions/setup-python` installs the reviewed versions in its own
`actions/setup-python/requirements.txt`, including transitive dependencies and
SHA-256 hashes. The requirements path is resolved from the composite action
directory, independently of a consumer's working directory. The action does
not enable setup-python's workspace-based pip cache: a downloaded composite
action lives outside that workspace, so hashing its lock file for that cache
would fail in a consumer with no Python project files.
It uses the interpreter's existing pip and installs wheels only; it does not
perform an unpinned pip upgrade or install a consumer's dependencies.

Python 3.10 or newer is required. Older Python versions select pytest releases
affected by [CVE-2025-71176](https://github.com/advisories/GHSA-6w46-j5rx-g56g);
the fixed pytest series requires Python 3.10+. Upgrade the `python-version`
input rather than using vulnerable compatibility pins. CI exercises Python
3.10 and 3.14 on Linux, macOS and Windows, plus 3.11–3.13 on Linux. This describes
the tested matrix, not every architecture or future interpreter release.

To update the common tools, edit `actions/setup-python/requirements.in` and
regenerate the hash lock using the exact command in its header with uv 0.13.4.
Renovate uses the same input and `requirements-wheels-only.in` policy file to
update all hashes together; the policy continues to reject source distributions.
Review all version changes and run the action matrix, the offline path/hash
regressions and a vulnerability audit of every locked version, including
platform-specific dependencies. Consumer application locks remain independent.

The Go action defaults to Go 1.26.12. It builds `govulncheck v1.8.0` and
`golangci-lint v1.64.8` from separate committed `go.mod`/`go.sum` files using
`go install -mod=readonly`. The v1 linter preserves existing consumer configs;
its locked transitive dependencies include fixes for known mapstructure,
x/text and x/mod vulnerabilities. Set the composite action input
`golangci-lint-major: '2'` to build `golangci-lint v2.14.0` from its separate
lock files for a project with a v2 configuration. Consult the
[upstream migration guide](https://golangci-lint.run/docs/product/migration-guide/)
before changing the configuration generation.

The contract matrix runs real lint, vulnerability analysis and tests with
Go 1.26.12/v1 and Go 1.27.5/v2. These qualified patch-level toolchains include the
standard-library fixes for GO-2026-6859. A selected Go toolchain of at least 1.26 is
required. The pinned `actions/setup-go` exports `GOTOOLCHAIN=local`, so an older
requested version fails instead of silently downloading a newer compiler.
Tool installation disables workspace discovery (`GOWORK=off`); consumer
`go.work` replacements cannot alter the reviewed tool graphs. Go checks
fetched modules against the committed sums. Update a tool in its directory
under `actions/setup-go/tools`, run `go mod tidy`, review the complete graph
change and run both the action matrix and a vulnerability scan of the built
binaries. Consumer module files remain independent.

### Workflow Inputs Reference

#### `python-ci.yml`

Packaged projects must select `use-uv-lock: true` and commit a current `uv.lock`.
The requirements fallback is for scripts with fully hash-locked wheel requirements; it
rejects packaged projects and source distributions. `dependency-extras: '*'`
keeps the existing all-extras behavior. Use a comma-separated list of existing
extra names to limit optional integrations, or an empty string for none. See
[locked dependency and build-backend setup](../README.md#validation).

`native-dependencies: true` installs `libdbus-1-dev`, `libglib2.0-dev`,
`libcairo2-dev` and the gobject-introspection development packages on Linux and
verifies them through `pkg-config`. It is off by default because the install
costs two to four minutes of apt on every run; a tree whose tests import `dbus`
or `gi` needs it only when it compiles those bindings rather than stubbing them.
The opt-in also pins the hosted image to Ubuntu 24.04 for that job.

The fallback type checker is hash-locked in
`actions/install-mypy/requirements.txt`, which
[actions/install-mypy](../actions/install-mypy/action.yml) reads. A consumer that
already provides `mypy` keeps its own, and a `use-uv-lock: true` consumer must
have it in the lock: the action then asserts `mypy --version` instead of
installing anything.

Pytest and its minimum coverage threshold remain mandatory. This workflow
publishes nothing: it exports the report as an artifact when
`coverage-artifact-name` is set, and `coverage-upload.yml` is the only path that
reaches Codecov, under OIDC, with `fail_ci_if_error: true` on both of its lanes. A
green CI job does not by itself prove that the report reached Codecov; inspect the
publication outcome the uploader records.

| Input | Type | Default | Required |
|---|---|---|---|
| `python-version` | string | `'3.12'` | No |
| `working-directory` | string | `'.'` | No |
| `install-dependencies` | boolean | `true` | No |
| `native-dependencies` | boolean | `false` | Only for a tree that compiles dbus-python or PyGObject |
| `use-uv-lock` | boolean | `false` | Required for packaged projects |
| `dependency-extras` | string | `'*'` (all extras) | No |
| `build-dependency-group` | string | `''` | Required when the project needs a locked native-build environment |
| `run-lint` | boolean | `true` | No |
| `run-type-check` | boolean | `true` | No |
| `run-tests` | boolean | `true` | No |
| `test-args` | string | `''` | No |
| `coverage-threshold` | number | `80` | No |
| `coverage-artifact-name` | string | `''` (warns; exports nothing) | No |

No Codecov secret is forwarded and this workflow publishes nothing. Publication
is `coverage-upload.yml` alone, authenticated by GitHub OIDC; `GITHUB_TOKEN` and
`BOT_PAT` are not Codecov upload tokens.

#### `go-ci.yml`

The workflow uses Go 1.26.12 by default and installs its tools from the action's
isolated, checked-in Go module graphs. Select `golangci-lint-major: '2'` for a
version 2 configuration; the default preserves version 1 configurations.

The coverage floor defaults to 80 in both language workflows. The two differed
(80 for Python, 70 for Go) with no recorded reason, and no live consumer relied on
the Go value: `inverter-dashboard-go` states its own floor. A tree whose suite
cannot meet the default states its own, and the number it states is the one the
run is measured against.

| Input | Type | Default | Required |
|---|---|---|---|
| `go-version` | string | `'1.26.12'` | No |
| `golangci-lint-major` | string | `'1'` | No |
| `working-directory` | string | `'.'` | No |
| `run-lint` | boolean | `true` | No |
| `run-tests` | boolean | `true` | No |
| `run-vulncheck` | boolean | `true` | No |
| `test-args` | string | `'-race -coverprofile=coverage.out -covermode=atomic'` | No |
| `coverage-threshold` | number | `80` | No |
| `coverage-artifact-name` | string | `''` (warns; exports nothing) | No |

No Codecov secret is forwarded and this workflow publishes nothing; publication
is `coverage-upload.yml` alone, authenticated by GitHub OIDC.

#### `rust-ci.yml`

| Input | Type | Default | Required |
|---|---|---|---|
| `working-directory` | string | `'.'` | No |
| `rust-toolchain` | string | `'stable'` | No |
| `components` | string | `'clippy,rustfmt'` | No |
| `enable-clippy` | boolean | `true` | No |
| `enable-fmt` | boolean | `true` | No |
| `enable-tests` | boolean | `true` | No |
| `test-args` | string | `''` | No |
| `apt-packages` | string | `''` | No |
| `enable-frontend` | boolean | `false` | No |
| `node-version` | string | `'24'` | No |
| `frontend-working-directory` | string | `''` | No |

#### `terraform-ci.yml`

| Input | Type | Default | Required |
|---|---|---|---|
| `working-directory` | string | `'.'` | No |
| `terraform-version` | string | `'1.16.5'` | No |
| `tflint-enabled` | boolean | `true` | No |

The requested version is passed to the upstream action's `terraform_version`
input, and its CLI wrapper is disabled. The workflow reports the installed
version and rejects a mismatch when an exact version was requested. Version
constraints supported by the upstream action remain accepted; use an exact
version for reproducible CI.

The default was updated after an October 2026 binary audit: Terraform 1.15.7
on Darwin ARM64 contained 27 reported vulnerable symbol groups. The official
1.16.5 binaries for Darwin ARM64 and Linux AMD64/ARM64 contained one remaining upstream advisory,
[GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932), for the unmaintained OpenPGP
package. This is a binary dependency finding, not proof of exploitability in
this validation workflow. The upgrade does not claim a clean dependency audit.

When enabled, TFLint 0.64.0 is downloaded for Linux x64 or arm64 and its archive
is checked against a committed SHA-256 before extraction and execution. Other
architectures fail explicitly. The workflow initializes configured plugins, then
runs the linter; initialization alone does not inspect the Terraform source.
Existing lint warnings can therefore fail validation after adopting this update.
Plugin versions and signing policy remain the consuming project's responsibility.

#### `security-scan.yml`

| Input | Type | Default | Required |
|---|---|---|---|
| `languages` | string | `'python,javascript,go'` | No |
| `working-directory` | string | `'.'` | No |
| `run-codeql` | boolean | `true` | No |
| `allow-codeql-private` | boolean | `false` | Opt in to CodeQL in a private repository |
| `run-trivy` | boolean | `true` | No |
| `run-dependency-review` | boolean | `true` | No |
| `strict-trivy` | boolean | `false` | No |
| `trivy-severity` | string | `'HIGH,CRITICAL'` | No |

CodeQL runs in every public repository. In a private one it runs only with
`allow-codeql-private: true`, because the analysis spends the estate's metered
runner minutes; a private caller that leaves it false gets a `::warning::`
annotation naming the repository and the input rather than a silently skipped
job. Dependency review is GitHub-only on public pull requests and does not run in
private repositories at all.

#### Scorecard

This revision has no reusable `scorecard.yml`. The maintained scanner is the
[Scorecard adapter](../tools/scorecard-scan/README.md); its guide covers build,
credentials, output and failure handling.

#### `docker-build.yml` (retired)

This entry point now fails with a migration message. Use a repository build-only
adapter and the gated release policy in [release operations](release-workflow.md).
The following input list describes the old interface only.

| Input | Type | Default | Required |
|---|---|---|---|
| `image-name` | string | — | **Yes** |
| `registry` | string | `'ghcr.io'` | No |
| `registry-owner` | string | `'${{ github.repository_owner }}'` | No |
| `image` | string | `''` | No |
| `dockerfile` | string | `'Dockerfile'` | No |
| `context` | string | `'.'` | No |
| `platforms` | string | `'linux/amd64,linux/arm64'` | No |
| `tags` | string | `''` | No |
| `push` | boolean | `true` | No |
| `sbom` | boolean | `false` | No |
| `provenance` | boolean | `false` | No |
| `cache-from` | string | `'type=gha'` | No |
| `cache-to` | string | `'type=gha,mode=max'` | No |

Secrets: `REGISTRY_USERNAME`, `REGISTRY_PASSWORD` (optional; defaults to GHCR via GITHUB_TOKEN).

#### `release.yml` (retired)

Tag-triggered publication is retired. Use `scripts/release.py` and approved RC
promotion; see [release operations](release-workflow.md). The inputs below are
historical and no longer authorize publication.

| Input | Type | Default | Required |
|---|---|---|---|
| `tag-pattern` | string | `'^v[0-9]+\.[0-9]+\.[0-9]+$'` | No |
| `release-name` | string | `'Release ${{ github.ref_name }}'` | No |
| `draft` | boolean | `false` | No |
| `prerelease` | boolean | `false` | No |
| `generate-notes` | boolean | `true` | No |
| `body-file` | string | `''` | No |
| `skip-checkout` | boolean | `false` | No |

#### `auto-approve-reusable.yml`

Use [the approval caller example](examples/auto-approve.yml) with an immutable toolkit commit. The direct `auto-approve.yml` is this toolkit's own caller, not a reusable workflow. The examples select `pull_request` for same-repository heads and `pull_request_target` for forks, with separate concurrency groups per event. Never check out or run PR source in these workflows. Same-repository branch writers can change the caller definition, as in the previous workflow model; use target-only callers and a one-time human review when that trust is not appropriate.

| Input | Type | Default | Required |
|---|---|---|---|
| `authors` | string | `'["dependabot[bot]","renovate[bot]","4alvit","californiantiramisu"]'` | No |

A ready PR from a trusted author targeting the repository's default branch is eligible for approval regardless of labels. The `automerge` label is required only by the merge workflow. The current PR author is evaluated independently of the event actor. Approval is tied to the current head; an old approval does not suppress review of a new commit.

Dependabot approval uses the caller's automatic `GITHUB_TOKEN` and the `github-actions[bot]` identity, without PAT secrets. Grant `pull-requests: write` in the caller and enable **Allow GitHub Actions to create and approve pull requests** in repository Actions settings. Select `pull_request` for Dependabot; the toolkit's own caller retains `pull_request_target` for other authors. The PR author determines the credential even when another actor triggers the event. Existing CODEOWNERS and review rules still apply.

For other authors, explicitly forward `BOT_PAT` and optional `APPROVAL_PAT`. Approval first checks the actual account behind `BOT_PAT`. It uses `APPROVAL_PAT` only when `BOT_PAT` is absent or belongs to the PR author; the selected account must be independent of the author. Invalid credentials fail explicitly rather than silently selecting another account. `BOT_PAT` requires repository write permission for merging and pull request write permission for approval. When `BOT_PAT` is confirmed to belong to the PR author `californiantiramisu`, a same-repository PR can use `GITHUB_TOKEN` as the independent Actions reviewer if no independent `APPROVAL_PAT` was selected. This fallback requires Actions approval to be enabled, verifies the repository again before approval, and does not apply to forks, other authors or manual recovery. Missing credentials or remaining self-approval are configuration errors. The merge workflow continues using `BOT_PAT` for every author so downstream workflows retain their existing event behavior.

When a same-repository PR authored by `californiantiramisu` retains a PAT review of the current head and checked base, but GitHub still reports `REVIEW_REQUIRED`, the workflow can add a supplementary `github-actions[bot]` approval. This narrow path requires the PAT reviewer to match the event's `GITHUB_ACTOR`, rechecks the same repository, head and base, and is disabled for forks, other authors and manual recovery. It preserves the PAT review needed by CODEOWNERS instead of replacing it.

These are trusted automation approvals from distinct authenticated identities, **not evidence of independent human code inspection**. Do not advertise bot reviews alone as human review in security attestations or badges. CI, CodeRabbit findings and any human review remain separate checks. Do not adopt this automatic approval policy where a person must inspect the code after every push.

Title/body-only PR edits skip the approval and merge jobs before a runner is
allocated. The `edited` event remains subscribed because changing the base branch
must re-evaluate eligibility; the [GitHub webhook schema](https://github.com/github/rest-api-description/blob/main/descriptions/api.github.com/api.github.com.json) reports that as `changes.base`. Copy the
caller concurrency groups as well as their conditions: ignored metadata events
use their own run IDs so they cannot cancel or replace a queued state-changing
run. Keep the filter and concurrency update together in the caller. Reusable
workflows retain their existing event behavior so a consumer updating only its
toolkit pin cannot lose an approval after an older caller cancels pending work.
Other subscribed events and explicit approval recovery retain their behavior.

#### `auto-merge.yml`

Use [the merge caller example](examples/auto-merge.yml) with an immutable toolkit commit and native auto-merge enabled in the consumer repository.

| Input | Type | Default | Required |
|---|---|---|---|
| `pr-author` | string | `'4alvit,californiantiramisu,dependabot[bot],renovate[bot]'` | No |
| `merge-method` | string | `'squash'` | No |
| `required-status-checks` | string | `''` | No |

`pr-author` can narrow the trusted author set. `required-status-checks` adds exact comma-separated check names that must be present; the latest attempt of every observed check must also succeed (neutral/skipped checks are accepted). Empty means use the actual reported checks and repository protections, not invented generic check names. Pending checks wait for up to two hours; failed checks stop the run. Only this merge job's own waiting check is excluded. Before requesting native auto-merge, the workflow rechecks eligibility, check results, and the current head. It never uses an administrator override.

For reviewed merges on a scarce metadata runner, the opt-in
`reviewed-single-pass` mode releases the runner between evaluations. It requires
completion/review/external-status wakeups, a recovery schedule and current-base
ancestry; see [reviewed evaluation and official Actions reviewer options](AUTO_MERGE.md#release-the-runner-between-reviewed-evaluations)
before changing the caller. Existing polling and native modes keep their defaults.

Secrets: explicitly forward `BOT_PAT`. The `automerge` label, a ready PR, and the default target branch are required. Existing branch protection and CODEOWNERS rules still apply. After repairing a failed check, rerun the merge workflow if no new PR event occurs.

#### `nightly.yml` (retired)

The generated per-repository workflows now declare their own schedules and wait for
their validation/build gates. This legacy dispatcher fails with a migration message.

| Input | Type | Default | Required |
|---|---|---|---|
| `cron` | string | `'0 2 * * *'` | No |
| `workflow-to-trigger` | string | — | **Yes** |
| `workflow-inputs` | string | `'{}'` | No |

---

## Verifying Your Workflow

Run the toolkit's local checks as described in [CONTRIBUTING](../CONTRIBUTING.md).
The [contract-test workflow](../.github/workflows/contract-tests.yml) calls the
current Python and Go validators using `./.github/workflows/...` and the
projects in [`tests/fixtures`](../tests/fixtures/README.md).

The fixture directories also retain standalone consumers pinned to historical
toolkit revisions. Running those with `act` exercises their pinned code, not
uncommitted changes or the current toolkit branch. A local run does not establish
hosted permissions, artifact publication or Codecov delivery; verify the proposed
consumer revision with its actual GitHub Actions checks before adoption.

### Vendored release files

The pin also fixes the release-distribution files that the full renderer
writes. **Declare `toolkit-drift.yml` in `validation_workflows` and re-render**:
the render writes the canonical
[`docs/examples/toolkit-drift.yml`](examples/toolkit-drift.yml) into
`.github/workflows/`, so the check cannot drift from the workflow it is supposed
to run and no hand copy exists to keep in step. A hosted consumer's quality gate
calls it in the same render. A `ci_execution: self-hosted` consumer renders no
quality gate, so the same job arrives with its own triggers — a pull request
against the default branch and a manual run. Only the `on:` block and the
one-line runner differ: a `self-hosted` repository's budget can stand hosted
compute down, so its gate takes hosted `ubuntu-24.04` while that allowance lasts
and the control lane (`CI_RUNNER_CONTROL_LABELS`) once the hosted lever reads
spent, exactly as the ladder's own gate does. Every job, step, timeout and permission
stays canonical.

The job reads the toolkit revision the repository records — `versioning` or
`provenance` in `.release-policy.json`, and, for a repository that vendors the
toolkit without a release policy at all, the `source_sha` its
`.github/ci-toolkit-workflows.lock.json` records — checks out that exact toolkit
commit, installs its hash-locked YAML dependencies and runs
`--vendored-check --check`. A file that is changed, missing or partly
migrated fails the job with exit status 1. A repository that carries a
`.github/ci-toolkit-workflows.lock.json` then runs the pinned
`vendor_workflows.py --check` too, so a bundle, a lock or a pinned-source digest
table the pin left behind fails this pull request rather than the consumer's own
suite on the next push; a repository without a lock pins the toolkit remotely,
has nothing vendored to compare, and says so instead of passing silently. A tree
with no `.release-policy.json` has no render to compare, and the renderer step
says exactly that rather than failing on a missing file — the bundle comparison
is the whole check for such a tree. The check writes nothing and does not
change the pin. It also refuses to compare from another toolkit checkout: it reads
the recorded revision and fails with both revisions when the running checkout is
different. An older pin therefore reports its own revision instead of another
revision's drift.

Record that revision instead of typing it. `install_release.py <directory>
--record-revision` derives the value from the pins in `.github/workflows/` — a
remote reusable reference or the revision named in a generated bundle — and
rewrites only `versioning.toolkit_revision`, so a dependency update that moves a
`uses:` reference can be followed by one command instead of a hand-pinned
literal. It refuses a tree that still names two revisions: unify the pins first,
because a single record cannot describe two renders. The read-only check reads
the same pins and fails with both revisions when the record has fallen behind,
which is the state 42 repositories were in after their Renovate waves.

The check has three answers, and they are different facts. A revision the default
branch contains is recorded. A revision it provably does not contain is refused,
naming the revision and the branch head. A checkout that cannot tell — a clone
fetched at a depth has no parents to walk, so `git merge-base --is-ancestor`
answers "no" for a commit whose history it never fetched — is `unknown`: it
completes its own history with `git fetch --unshallow` and asks GitHub's compare
API when that is refused, and when neither answers it exits **3** and says the
commit could not be placed, never that it is not on main. Exit 1 is a refusal; a
caller that treats both the same will refuse pins that are on the default branch,
which is how a wave of 76 trees was stopped on 2026-12-18.

The pinned revision must contain `install_release.py --vendored-check`. An older
pin fails the job with an unknown option, so adopt the workflow together with a
pin update. The mode is read-only: it compares every consumer with its own full
render and never writes a file. Run the check locally against the candidate pin
before you declare it.
