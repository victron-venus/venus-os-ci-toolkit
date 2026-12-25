# Dependency updates

GitHub Actions and reusable workflows are maintained by the centrally scheduled
`Renovate dependency updates` workflow in this repository. It uses the existing
organization `BOT_PAT`, an explicit repository allowlist, and `requireConfig:
required`. Repositories opt in with `renovate.json` extending
`local>victron-venus/venus-os-ci-toolkit:renovate-fleet`.

Each repository receives one `renovate/ci-workflows` PR containing all available
CI updates. Major, minor, patch and digest updates are grouped together. CodeQL
`init`, `autobuild`, `analyze` and `upload-sarif` must use the same full commit SHA
across all workflows; the existing required CI configuration check rejects a
partial update before invoking the scanners. Renovate does not enable automatic
merging or apply an `automerge` label. The normal review and required CI gate apply.

The generator reads `.github/action-pins.json`. Renovate updates this manifest in
the same group as workflow references, and the contracts reject generated
workflows that disagree with it. Regeneration preserves version comments, so
Renovate can continue resolving pinned actions. The SHA remains the executable
reference; the comment identifies the upstream release or branch to track.

### Reconciling the Codecov pin before and after merge

`scripts/reconcile_codecov_pin.py` reads `.github/action-pins.json`, re-renders
`coverage-upload.yml`, updates the vendored `tests/fixtures/codecov-*` wrapper,
its SHA256 and the references in `source-files.json`,
`tests/test_coverage_integrity.py` and `.sonarcloud.properties`. Run it by hand
on a branch with `python3 scripts/reconcile_codecov_pin.py --root <checkout>`, or
with `--check` to report drift only.

`.github/workflows/renovate-ci-reconcile.yml` runs the script and pushes the
result to `renovate/ci-workflows`. Only pull requests authored by the
`californiantiramisu` automation account can trigger that push, and manual
dispatches are restricted to the same account. The workflow trigger is
`pull_request_target` so it runs trusted scripts from the default branch and
treats the pull request branch as data. **Post-merge limitation:** GitHub reads a
`pull_request_target` workflow definition from the repository's default branch,
not from the pull request head, so a pull request that adds or changes this
workflow cannot run it before that change merges to `main`. A pull request that
introduces the workflow therefore needs a manual reconciliation run before
merge; after the workflow is present on `main`, later `renovate/ci-workflows`
pull requests reconcile automatically. The workflow deliberately has no
`pull_request` or `push` trigger that would execute pull request head code with
the push token before merge.

The same update group includes `.release-policy.json` toolkit digests and the
`with.toolkit-ref` input of jobs that call this toolkit. The runtime input manager
parses YAML structurally: it updates literal 40-character digests only for actual
toolkit callers, leaving other workflows and examples inside shell scripts intact.
The contract suite exercises extraction and replacement with the pinned Renovate
release, including multiple callers in one file. This keeps the invoked workflow,
its runtime source and the release policy on the same revision.

Every CodeQL `uses` line needs an inline full release comment such as
`# v4.38.3`, including separate workflow-analysis jobs and SARIF uploads. Bare
SHAs can be skipped by Renovate while annotated steps move to a new release.
The workflow contract now rejects missing or inconsistent CodeQL version
comments as well as mixed SHAs. Consumers receive this guard when their
vendored `scripts/workflow_contracts.py` is refreshed from the toolkit.

The full-fleet preset extends the original `renovate-ci` preset with native
application and container managers. Consumers explicitly list their managers
and preserve project-specific version ceilings, groups and source exclusions.
The `pep621` manager owns `pyproject.toml` and `uv.lock`. Historical browser
generations, vendored sources and copied build overlays require their existing
source-aware update procedures. Runner images, action tool-version inputs and
Python `requires-python` runtime migrations remain explicit project changes.

The fleet preset also holds Python runtime images at their interpreter. A pinned
`python:X.Y-slim` image carries that interpreter into a compiled lock and a
startup probe that asserts it, so a routine minor move breaks the image instead
of updating it. Major and minor proposals for the `python` dockerfile dependency
are disabled; digest and patch updates of the same interpreter still flow, which
keeps base-image security fixes automatic. The interpreter move and a
same-interpreter patch share the default non-major bucket, where only the move
would be proposed, so the preset gives `python` its own minor and patch buckets
first; without that split, disabling the move would also swallow the patch. Moving the interpreter stays a
reviewed project change that updates the image, its lock and its probe together,
and consumers must not re-enable those updates locally.

PEP 621 projects with lockfiles use `rangeStrategy: update-lockfile`: when a
newer dependency fits an existing range such as `>=1.0`, Renovate refreshes the lockfile without
raising that lower bound. Its default `replace` behavior would otherwise skip
these in-range updates. Out-of-range updates keep the normal replacement
behavior and remain subject to each consumer's version bounds and review.
Coupled exports run after lock-only changes as well as manifest changes.

Every path the render owns is closed to the updater, not only the two locks. The
renderer writes `quality-gate.yml`, `release-pipeline.yml`, `toolkit-drift.yml`
and, where channel validation is enabled, `release-quality-gate.yml`, records
their digests in `.github/toolkit-render.json`, and `--vendored-check` compares a
tree with the bytes that tree's recorded revision renders. An updater that bumps
an action inside one of them moves the file away from the render without changing
anything the toolkit produces, so the drift check reports it on the head of every
later pull request in that repository — and no bot branch can repair it, because
repairing it means re-rendering. The same holds for the rendered cosign module
(`.github/cosign/go.mod`, `go.sum`) and the base-reads fixture under
`.github/release-tests/fixtures/`. The generator manifest `.github/action-pins.json`
is closed too, because it generates files the updater may no longer edit: a bump
to the manifest alone reds `CI configuration contracts` with
`quality-gate.yml: step-security/harden-runner differs from generator pins`.
Action pins travel with the toolkit's own
`.github/action-pins.json` and reach a consumer on the next render at a new
toolkit revision; a rendered pin is never a consumer dependency. Workflows a
consumer owns stay updatable — `release-build.yml`, `tests.yml`, `codeql.yml` and
their neighbours are not render output, and the fleet preset names only what the
renderer emits. `tests/test_ci_dependency_updates.py` derives that set from the
renderer and fails when it learns to emit a workflow the preset does not cover,
so the exclusion cannot rot when the template grows.

Two requirement locks are generated output rather than an input:
`.github/requirements-workflow-contracts.txt` and
`.github/requirements-generator.txt`. The full-fleet preset disables
`pip_requirements` updates on both, because a consumer's copy is compared with the
bytes its recorded toolkit revision renders — a bot edit moves one copy and
reddens the vendored drift check without changing anything the toolkit produces.
Regenerate them with the reviewed command in their header with uv 0.13.4, and let
a re-render carry the new pin to consumers.

Application updates form a separate group, with major updates separated from
minor/patch updates. Defaults permit two open ordinary PRs and one new ordinary
PR per hour per repository. Renovate reads GitHub vulnerability alerts for
security fixes, with one concurrent security PR and no dashboard approval wait.

### A major that cannot lock is a dashboard item, not a pull request

A major in an ecosystem that carries a lock artifact (`pep621`,
`pip_requirements`, `npm`, `poetry`, `cargo`, `bundler`, `gomod`) is held
for approval on the Dependency Dashboard. The bot regenerates the artifact on
the branch it proposes, and a regeneration that fails is reported in a comment:
the manifest keeps the new pin, the lock keeps the old version, the branch stays
green, and the locked install never notices because it installs what the lock
says. That branch is mergeable and wrong, so the fleet does not let an unattended
major create one. Minor, patch and digest updates still flow ungated, and
security fixes keep their `prHourlyLimit`/`prConcurrentLimit` exemption.

`dependencyDashboard: true` is what makes the checkbox answerable, so the fleet
preset enables the issue in every consumer that extends it. A repository that
already carries open bot PRs keeps them; approval gates branch creation, not an
existing branch.

The gate cannot rely on resolution to catch a stale pair: `uv lock --check`
also fails on a healthy tree, because unpinned transitive dependencies resolve
differently as the index moves. `scripts/check_locked_dependencies.py` compares
the two files instead — every `==` pin in `pyproject.toml` must appear in
`uv.lock` at that version, with PEP 503 name normalization and path, workspace
and editable sources skipped. It needs no network, no interpreter download and no
build, and the rendered `quality-gate.yml` runs it in `CI configuration
contracts` for a tree that ships both files, so no new required context is
added. Patch updates, which the approval rule does not cover, red the same way.
CI security fixes remain in the same atomic `renovate/ci-workflows` branch;
application security fixes retain separate per-package branches, unless a
consumer preserves a required coupled dependency group. Both presets omit
`vulnerabilityAlerts.enabled`: alert detection is active by default, and
setting this field to `true` would force-enable dependencies that a consumer
intentionally disables. Source and ABI compatibility rules therefore also
apply to security updates; their alerts remain visible for manual remediation.
Normal review and required CI still apply; automatic merging is disabled.

Remove `.github/dependabot.yml` (or `.yaml`) after the replacement configuration
is reviewed, and disable GitHub's **Dependabot security updates** setting. Keep
the dependency graph and vulnerability alerts enabled, because Renovate reads
those alerts. Terraform must declare `enabled = false` for security-update
resources so a later apply cannot restore the old PR producer. Compatible
review logic for historical Dependabot PRs can remain.

The public runner contains only public repository names. Private consumers and
the existing `ha-homelab/home-assistant` exception belong to the private runner's
explicit inventory and visibility preflight. Each repository belongs to exactly
one runner. Repositories without dependency or workflow inputs need no updater.

## Operations

The sweep runs daily at 09:23 UTC. For a read-only check, dispatch the workflow
with `dry-run=true` (the manual default). Dispatch with `dry-run=false` for an
immediate update sweep. Only the default branch may run the privileged job.
Failures are visible in the workflow run; a missing token fails the job instead
of silently disabling updates. Dependency lifecycle scripts, plugins and shell
execution remain disabled. Post-upgrade tasks can run only the exact reviewed
generator commands enumerated in `renovate-runner.cjs`.

Some Python consumers export requirements from `uv.lock` or compile a platform
lock constrained by that export. Their native source update is followed by a
reviewed `uv export --locked --offline --no-build` or `uv pip compile --no-build`
command. Export rejects a stale source/lock pair; no command may build source
distributions. Tasks pin uv 0.13.4, name the exact files allowed into the commit,
and use `executionMode: update` on the matching source rule. Branch mode can
lose a task when another dependency leads a mixed update group in Renovate
44.215.0. Temporary constraint exports are excluded from committed artifacts.

Adding a generator requires reviewing its complete literal command, source
ownership and output files, testing a changed dependency and stale-input failure,
and extending the runner allowlist and its negative command-policy tests. A
consumer must wait for that allowlist to reach the runner default branch before
enabling its task. Unsupported source builds and local-interpreter contracts
remain explicit manual boundaries. See [post-upgrade task configuration](https://docs.renovatebot.com/configuration-options/#postupgradetasks).

### The toolkit revision is a render, and the render is its only writer

A toolkit revision is written in more than one place in a consumer: the `uses:`
refs and `with.toolkit-ref` inputs a bot can see, the policy fields the renderer
reads, the record the drift check compares against, the generated files whose
names carry the revision, the calls and source digests in the vendor lock, a
composite action self-reference, the digest table a consumer's own suite
enforces, and a `checkout` whose `ref:` decides which bytes a job builds from.

A dependency update that moves only the part the bot can see therefore lands a
tree that calls one revision while its record names another. That is not a
narrow miss: **the 2026-12-17 wave left 42 trees in exactly that state, and two of
them passed their own drift gate while split**, because a gate that compares the
record with the files it can render never looks at the `checkout` `ref:` a job
builds from. A passing gate is evidence that the gate looked, not that the tree
holds one revision.

`renovate-ci.json` therefore proposes no toolkit pin at all: its last package
rule disables `victron-venus/venus-os-ci-toolkit` as a package, in every manager
that can name it, and nothing else in the preset changes. Application
dependencies, GitHub Actions versions and every other CI component still flow
through the grouped and security paths above.

The pin is owned by `toolkit-pin-converge.yml`, which runs
`scripts/converge_toolkit_pins.py`. One pass:

1. resolves the target as the commit `channel/<name>` names when the run starts -
   `stable` unless a dispatch names another channel - peeling the annotation the
   promotion writes, and names both the channel and the revision it held to in
   the run's own summary, so a reader can tell "nothing drifted" from "the
   channel did not move". It refuses a channel that does not exist (with the
   name), a channel it could not read (with the HTTP status, never as "nothing to
   do"), a `--target` that disagrees with what the channel names, and a checkout
   that is not that revision, because a render records the revision it was taken
   from;
2. enumerates the accounts **by reading them** - never from a list - with two
   independent readings (each owner's own listing and the token's affiliations),
   and reports a repository the roster names, **in the accounts this pass reads**,
   that no reading returned; a repository one reading answered HTTP 200 for is
   reported as unlisted by the listing rather than as one nothing could see;
3. reads each tree's pins through the renderer's own readers, and leaves a tree
   that already names the target alone (re-rendering it to prove it is its own
   render when verification is on);
4. for a drifting tree, in a scratch clone: rewrites every pin site at the
   target, renders with the renderer pinned at the target and told the channel
   (`--render-channel <name>`), re-renders the vendored bundles, derives the
   record from what was written, and proves the result with `--vendored-check
   --check` (`Verified N files`, told the same channel) and `vendor_workflows.py
   --check` (`changed 0`) where a lock exists;
5. commits that result signed, pushes `ci/render-<target>`, and opens one pull
   request per repository, with the receipts in its body and no `automerge` label.

A tree that cannot be made whole is named in the renderer's own words and left
exactly as it was; the wave continues, and the summary job is the run's only
verdict - it is red when anything did not converge, and it closes the tracking
issue a previous failure opened. Three states are not a pass and each is named in
its own words: a tree the render could not move, a tree it pushed whose commit
GitHub gave no verification verdict for (`unresolved`, with its pull request - a
verdict this pass could not read is never reported as unverified), and a tree no
listing returned although a direct read answered HTTP 200 (`unlisted`, and not
examined). A pass that finds nothing drifting is green and says so.

Three properties are deliberate. **The target is a channel, not `main`'s head**:
the toolkit cuts a release on every push to `main` (`release-pipeline.yml` is
`on: push: branches: [main]`), so a target read from the head made every commit a
wave - three waves of 105 pull requests in one hour on 2026-12-18, for two commits
that changed nothing a consumer runs - while `channel/stable` moves only through
`channel-promote.yml`, onto a commit whose check runs and commit statuses are all
green. A tree already at the channel's revision is a no-op, exactly as before, so
"nothing is drifting" is a statement about that channel at that revision and not
about the calendar. The branch name carries the revision it was rendered at, so a
wave that starts after the channel moved supersedes the older pull request with a
pointer instead of updating a branch that would then name one revision and carry
another. And the triggers are `workflow_dispatch` plus one off-minute `schedule`,
not a push to `main`: a cron is not a promise (the budget publisher's hourly
entry produced no `schedule` events in a day), so the dispatch is the trigger that
is certain and the schedule is the drift detector - it renders nothing when the
channel has not moved, because then nothing has drifted.

**The record names the channel beside the revision.** `.github/toolkit-render.json`
gains `channel` next to `revision`: `revision` stays the full 40-character commit
a consumer pins, because a `uses:` reference cannot follow a moving ref, and the
channel says which promotion that commit was released on. The two are recorded by
the same render that writes the files, and only by a render that was told a
channel, so a record without one is a tree that has not been re-rendered since -
not a mismatch to chase. For the same reason the record's drift comparison owns
`schema`, `revision` and `files`, which a re-render can prove, and not `channel`,
which a consumer's drift gate cannot compute: comparing it would report every
consumer as drifted for a fact the check cannot see, and a red that fires on every
render is invisible as a signal.

Credentials and identity. `BOT_PAT` is the organisation secret every dependency
pull request in all four accounts has been opened with, and the auto-approve and
auto-merge workflows have been approving and merging with it; an account the
token cannot read is a failure with its HTTP status, never a skip, and a
repository the listing says it cannot push to is classified **by reading the
tree**: one that names no toolkit revision at any pin site is not a consumer and
is counted as such, one that names a revision is a failure naming that revision,
and one whose default branch could not be read stays a failure - unreadable is
not the same as needing nothing. There is no list of repositories the wave may
skip, because a second list of who consumes the toolkit is the drift this wave
exists to remove. Commits are
signed with the same dedicated SSH key described below (`RENOVATE_SIGNING_KEY`,
registered on `4alvit`), because these repositories require signed commits and an
unsigned branch would look like a successful wave while being unmergeable: a
branch whose commit GitHub reports as unverified, in `commit.verification` of the
commit read, is a failure with its reason - and a verdict this pass could not read
is reported as unknown, with the push it made, never as unverified.

`scripts/renovate_toolkit_pin.py` remains in the tree as the refusal it always
was - it names the two revisions a half-moved branch carries - but nothing runs
it now: the branch it would have refused is no longer proposed, and a render is
the only thing that can reconcile the sites it used to complete.
### Security branch compatibility

The two fleet runners use the official Renovate 44.215.0 image with a narrowly
scoped, in-memory compatibility fix. Its branch planner otherwise takes all
branch settings from the first alphabetically sorted dependency. A mixed group
can therefore lose its security priority when the vulnerable dependency sorts
later. The fix selects a vulnerable member as the branch settings source while
preserving the entire ordered upgrade list and the existing aggregate review,
automerge and minimum-group-size rules. Ordinary-only groups are unchanged.

The loader verifies the package version and SHA-256 of the one affected upstream
planner module before the CLI can access credentials. Unknown source fails closed; it
never edits the installed package, loads repository code, or exports Node loader
flags to package-manager subprocesses. Contract tests exercise native branch
planning, both directions of the npm/Cargo pair, scheduling and independent
security limits, plus an isolated official-image smoke test without credentials.
The runtime version itself requires a reviewed change while this compatibility
fix is present. To upgrade, reproduce the native tests against the new upstream
version and either retire the fix or explicitly requalify its one-module hash;
do not simply advance the runtime pin.

### Python package build boundary

The same loader also verifies four Python manager and post-upgrade modules and appends
`--no-build` to UV compile and lock commands. The UV compile header parser accepts
that flag for subsequent runs. Native generation and allowed post-upgrade UV
commands use the reviewed UV 0.13.4, preserving other tool constraints. Legacy
pip-tools compilation is not qualified for this runner. `ignoreScripts` and `UV_NO_BUILD` alone do not prevent all metadata
backend execution in the reviewed Renovate/UV combination.

UV lock resolution can still run a first-party project's metadata backend even
with `--no-build`. Before invoking it, the runner checks the raw project metadata
and local file context. Dynamic metadata, workspaces, local editable/directory
sources and unqualified configuration stop the update with an artifact error.
Static projects and confined prebuilt wheel sources remain supported. This check
is separate from third-party source builds, which the CLI flag prohibits.

Existing source-only compiler environments are held as complete source/output
units in their repository policies; security alerts remain enabled for manual
remediation. Do not accept resolver downgrades or change package origins to make
such an environment pass. An existing immutable source archive may use reviewed,
version-specific static dependency metadata without running its build backend.
The offline official-image contract test exercises an inert metadata backend,
requires the unprotected control to execute it, and requires the guarded path
to reject it while still generating a hashed wheel lockfile. Requalify all five
module hashes and these behavior tests before changing the runtime version.

### npm registry bundle compatibility

npm 12.2.2 misclassifies some registry-resolved bundled-dependency archives as
arbitrary remote URLs during lockfile-only resolution
([upstream issue 9800](https://github.com/npm/cli/issues/9800)). The runner keeps
remote and Git dependency sources disabled and lifecycle scripts ignored.
A sixth hash-verified Renovate module adds a supported post-install pre-command:
only when the repository's npm requirement admits 12.2.2, it selects that exact
version and validates the installed containerbase executable paths, package,
CLI and Arborist source hashes. Node constraints remain unchanged, and a selected
Node that cannot run the qualified npm is rejected before package resolution.

The read-only helper changes one module inside the ephemeral npm tool cache.
It copies npm's existing registry-origin/path predicate into the bundled archive
fetch; direct tarball URLs, including URLs on the registry host, and Git sources
remain denied. The helper is idempotent and rejects altered modules, unexpected
launchers and repository-shadowed executables. It does not modify the repository
or execute its code. Requalify the npm package, helper and sixth Renovate module
together before changing either pinned runtime.

The official-image contract installs the exact Node/npm toolchain and tests both
public root and private `/config` read-only helper mounts. A loopback registry
fixture must fail with the original npm and generate a lock through the guarded
native updater, while direct URLs and Git stay blocked and an otherwise active
lifecycle canary does not run. The existing planner and Python boundary tests
remain required.

### Private Python and Go tool lifecycle

The private runner uses a separate, first `--import` preload for the qualified
Renovate 44.215.0 command generator. The public runner does not enable it.
Before installing a different Python version, a fixed helper reads the official
containerbase JSON inventory. It removes only recorded old Python versions and
their qualified `uv` 0.13.4 and `hashin` 1.0.5 leaves using explicit, non-recursive official uninstall
commands. If the requested Python version already exists, its Python tool family
is preserved; normal containerbase installation reuses and relinks that version.

The same private preload handles a Go version transition before installation.
If the requested Go version is absent, it removes only recorded obsolete Go
versions through the official non-recursive CLI. Any Go child tool or unrecorded
path rejects the entire removal plan. An already installed requested Go version
is reused without removal. Python, Node, download archives and repository caches
are not removed by the Go transition.

Before a Python installation or reuse, the private command generator also checks
the entire execution's requested tool list. If it contains no Go request, the
same helper retires recorded Go versions first through the official CLI. This
also applies to a first Python installation and an already installed Python.
Both orderings of a mixed Go/Python request preserve Go. The combined removal
plan is validated before any deletion; unknown Go children or paths fail closed.
Node, npm, download archives and native module caches remain untouched. A later
Go command installs its requested version again, including an identical version
whose old in-memory marker remains. This reduces the overlapping tool footprint;
it does not establish a sufficient disk reserve or a bound on all future peaks.

The helper validates the complete removal plan, fixed canonical tool paths and
all parent relationships before its first mutation, then rechecks the inventory
and process namespace before every uninstall. Unknown children, shared child-tool
parents, symlinks, unexpected state or any process outside its ancestor chain
stop the artifact update. No process is killed and no repository path is removed.
Only the private Python/UV/hashin/Go memoization shortcut is bypassed, so failed installs
and an A-to-B-to-A transition cannot reuse a stale in-memory installed marker.
Other tool memoization and all existing build and security guards remain active.
The private hashin installer uses 1.0.5 only when the requested PEP 440 tool
constraint admits it; an incompatible explicit constraint fails closed.
Scheduling changes such as sleeping to running do not change process identity;
PID, parent PID and start time must remain stable, with both snapshots requiring
live ancestors and no unrelated process.

This mode requires an exclusive updater container: do not run `docker exec`
inside it during a sweep. Observe logs from outside the PID namespace. Two
process snapshots reject already-present orphans; they are not an atomic lock
against an external actor starting a new process afterward. The helper's
120-second monotonic deadline, per-command bounds and existing outer runner
limits remain in force. Successful cleanup does not itself guarantee enough
space for every future tool or repository.

The official-image contract tests the exact combined preload order, actual
Python/UV/hashin transitions and reuse, unknown-child and process/path rejection, and
native compiled-lock and hashed-requirements generation afterward. Go transition
and native artifact checks run in the same official image, including two UV
outputs, a subsequent guarded npm lock and a later same-version Go reinstall.
Hosted tests establish
functional behavior; the complete private sweep on its unchanged 3 GiB Docker
filesystem remains the capacity check. Requalify the module hash, official
containerbase inventory/layout and these tests before changing either runtime.
