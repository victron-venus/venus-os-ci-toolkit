# Optional self-hosted routing

For reinstall, backup and another organization, use the [ARC recovery index](ARC_RECOVERY.md).

For pinned branded browsers, Playwright OS dependencies and architecture limits,
see [runner browser prerequisites](RUNNER_BROWSERS.md).

For private consumers spanning multiple owners, use the
[caller-local workflow distribution](WORKFLOW_DISTRIBUTION.md). It preserves
immutable shared sources and the explicit `github` / `self-hosted` switch while
keeping every reusable job definition inside the caller repository.

GitHub-hosted `ubuntu-latest` remains the default. No new runner, bootstrap job,
secret or Actions variable is created by the toolkit. The existing reusable
workflows evaluate routing directly when GitHub dispatches each job, including
the nested change-scope classifier and coverage uploader.

## The default label is `ubuntu-24.04`, and it was measured

Measured on 2026-12-15 across the 26 selected `victron-venus` repositories, over
one hour of jobs: `ubuntu-latest` completed 31 jobs and left **72 queued**, while
`ubuntu-24.04` completed 8 and left 3. Both are GitHub-hosted runners. The
resolver's default therefore names `ubuntu-24.04` — the label with headroom —
rather than the moving `ubuntu-latest`.

This is a deliberate, dated choice, not a preference. `ubuntu-24.04` is a pinned
image, so the default does not silently follow a moving tag, and it is retired on
a published schedule rather than without notice. The chain keeps it overridable
per repository (`CI_RUNNER_PIN_<ROLE>`, `CI_RUNNER_<ROLE>_LABELS`), for a suite
that needs a newer toolchain.

One exception is still spelled the other way: `change-scope.yml` declares its
`runner` input default as `ubuntu-latest`, and its routing expression compares a
caller's value against that same literal, so the default and the comparison move
together or not at all. Both labels select the same image today — `ubuntu-latest`
is Ubuntu 24.04 — so a classifier that takes the default and the CI job it gates
land on one image. Changing the literal means changing the input default, the
comparison, and the matching default in `scripts/runner_selection.py` in one
commit, and re-rendering every consumer's caller; that is a fleet-wide render for
a rename, and it is not done here.


## Provider priority

The order is the operator's rule and it is one fact, held in one place: each
tier's own wait, the gate's account, the closer, and the header of the ladder
file all name it.

| # | tier | enabled by | spent when | why here |
| --- | --- | --- | --- | --- |
| 1 | `github-hosted` | the repository is public, or a private one with an allowance left | `CI_RUNNER_HOSTED_BUDGET=exhausted` (private only) | free and unlimited on a public repository |
| 2 | `blacksmith` | an organisation's `CI_RUNNER_BLACKSMITH_LABELS` | `CI_RUNNER_BLACKSMITH_BUDGET=exhausted` | 3,000 free minutes a month, per organisation |
| 3 | `sengi` | `CI_RUNNER_SENGI_LABELS` | `CI_RUNNER_SENGI_BUDGET=exhausted` | 3,000 free credits a month |
| 4 | `ubicloud` | `CI_RUNNER_UBICLOUD_LABELS` | `CI_RUNNER_UBICLOUD_BUDGET=exhausted` | 1,250 free minutes a month |
| 5 | `runcloud` | `CI_RUNNER_CLOUD_LABELS` | `CI_RUNNER_CLOUD_BUDGET=exhausted` | bills a shared credit |
| 6 | `self-hosted` | `CI_RUNNER_LABELS`, or `["self-hosted","linux","x64"]` when unset | — | capacity-limited, always answers, so it is conserved and stays last |

Two of those rows are not free choices. **Blacksmith is organisation-scoped** —
it provisions runners only inside an organisation, so the tier refuses a
user-owned repository outright, whatever its variables say: a stray label there
would create a job nothing can ever take. And every tier is a machine with a
platform, so a tier that provably cannot serve the job is **skipped before it is
offered one**; the table that decides that is
[`scripts/runner_capabilities.py`](../scripts/runner_capabilities.py), the
ladder's inputs state the job's platform once, and a test fails if a tier's
condition and that table ever disagree.

Sengi is ahead of Ubicloud because its allowance is the larger of the two, and
both are ahead of run.cloud because they are free until the allowance runs out.
The private pool is the terminator: it is the one tier that always works and the
one the fleet has least of, so nothing may be parked on it and nothing may reach
it before every hosted option above has been tried. Hosted is the default: leave
`CI_RUNNER_MODE` empty or `github` unless a job genuinely needs the private image
or the private network.

A private repository never falls back to hosted compute. The hosted default only
applies to a public repository; for a private one every event outside the trusted
boundary - a fork pull request, a merge-queue entry, a dispatch of a topic branch
- refuses the job with an empty selection instead of starting `ubuntu-latest`.
Two things follow. An exhausted or unpaid hosted budget can no longer break a
private repository, which today fails such a job before any step runs and so
publishes no log and no verdict. And an unreviewed fork head can never reach a
private runner either: the refusal is not a redirect to the private pool, because
that pool sits on the private network and holds the private toolchain. A private
repository that needs those events must run them from the trusted ones (a
same-repository pull request, a default-branch push, schedule or dispatch).

`CI_RUNNER_MODE=self-hosted` is a break-glass switch. It sends every profile in
that repository to its configured labels, including the approval and merge jobs
that run fine on hosted, so a repository in that mode without a documented
private requirement is misconfigured. Keep the mode off and select only the
profile that needs isolation, for example `CI_RUNNER_RELEASE_LABELS` for signed
publication.

The label variables accept any existing label, so one profile can move to hosted
without editing a workflow: `CI_RUNNER_AUTOMATION_LABELS=["ubuntu-latest"]` runs
approval and merge on hosted while CI keeps its private toolchain. A job that
asserts tools only the private image carries (`actionlint`, `uv`, `trivy`,
`terraform`, `gh` 2.106) cannot move until the hosted job installs them. Remove
`CI_HOSTED_RUNNERS_ENABLED=false` when hosted is wanted; it exists to stop
hosted spend, not to select a private pool.

Where the reusable [runner ladder](../.github/workflows/runner-ladder.yml) is
adopted, it tries GitHub-hosted first, then Blacksmith, sengi and Ubicloud where
their label variables are set, then run.cloud, and the private pool last. That is
the operator's order: hosted compute first, the free managed allowances next, and
a fallover to a paid or capacity-limited pool only when nothing free can run. No tier `needs` another, because every provider here can refuse a job
and leave it queued with no log: an exhausted hosted allowance, a spent run.cloud
credit, a suspended Blacksmith account, or the private pool behind another
repository's work. Each tier instead reads the tiers ahead of it from the job
list under one bounded wait — a queue grace for an attempt that never gets a
runner, `hosted-priority-minutes` for a running one — and stands down with
`outcome=deferred` when one of them already passed. A refused tier therefore
costs minutes, never the run, and a tier that stood aside records `deferred` as a
green: it has no verdict of its own to publish, and a red check there would redden
the pull request for the pass that made it stand aside — on every repository where
a higher tier is available. No check is weakened by that: a tier that ran and
failed still fails, and so does one that never ran its suite for any other reason.
The gate reads the tier's own suite step, so its agent names the tier that ran the
suite and never the one that stood aside. The gate and
the closer list the tiers in ladder order, so the gate's `succeeded on <tier>`
names the earliest tier that passed. A private repository skips the hosted tier
altogether, so it has three tiers, and Blacksmith offers organization runners
only, so personal-account repositories skip it.

The gate and the closer take hosted compute while the allowance lasts and the
control lane once it is spent, and never a pool that serves work jobs: a gate
spends its life waiting, so a work slot it holds is a slot the tier it supervises
cannot use, and with the fleet's work ceiling reached the two wait for each other
forever. Hosted comes first because it is the lane that answers: measured over
72 h, the same twelve-second gate queued p50 0.1 min on hosted against p50 11.0
min and p90 63.0 on a control lane shared by every repository that declares one.
A private repository that has spent its minutes reads `exhausted` from its hosted
lever and falls back to the control lane, which is the capacity it keeps. Two runs stalled exactly that way
(`4alvit/github-deploy-webhook` run 49587947342 and
`4alvit/home-assistant-k3s` run 49587957232: each `Dependency validation` gate on
a `jit-ci-*` work runner while the self-hosted tier of its own run queued for one
of the same slots), and both were cancelled to free the fleet. The variable is
`CI_RUNNER_CONTROL_LABELS`, and it names a pool by its labels exactly as every
tier does — the broker's control lane is
`["self-hosted","jit-control-<repository>"]`, metered against its own
`max_concurrent_control` budget so a waiting job never spends a work slot. Unset,
the gate and the closer take hosted compute, which serves no work job and always
starts. Neither shape is ever an empty label list, and neither reads
`CI_RUNNER_MODE`. `CI_RUNNER_CLOUD_BUDGET` is the
run.cloud mirror of `CI_HOSTED_BUDGET`, and `CI_RUNNER_BLACKSMITH_BUDGET` is the
same lever for the monthly Blacksmith minutes: `exhausted` skips the tier, and
the gate reads the same value, so the two never disagree about which pool can
start.

A run whose only remaining jobs are queued on a label no runner serves never
closes, and with `cancel-in-progress: false` it then holds its concurrency group
until somebody cancels it by hand while the board reads green. So the
registration is read **before** a job exists: `ladder-preflight` stands on the
control lane, checks each configured tier's label set against the repository's
and the organisation's registered runners, and reports `refused` — with the label
set and "no runner registered" — for a pool that names nothing. Every tier and
the gate wait on that one job, which is safe because it stands on the control
lane, always starts, and carries no condition beyond cancellation. A managed
provider registers nothing until it claims a job, so a missing registration there
is normal and those tiers are left to their budgets; a token that cannot read the
runner inventory answers `unknown`, which attempts the tier, because this refuses
what it can prove and never what it cannot see. The gate's account names the
refusal in the same row as the tier it belongs to, and names **every** reason that
applies to a tier — a tier that is both out of allowance and unable to serve the
platform says both, so one fact never hides the other, and the hosted tier says
which platform it could not serve instead of reporting itself absent.

The gate is also bounded. While nothing has passed and every remaining tier is
still queued, it gives up after `queue-grace-minutes` (60 by default) and reports
`tier did not start within 60m` as the run's outcome, with the labels that tier
waited on and whether a runner ever registered on them. The two readings name two
different repairs: a label set no runner ever joins is a scheduling defect (the
label names no pool, the pool was never declared, or the broker that would admit
it is not running), while a runner that registers on the same labels and never
takes the job is a broker defect (the dispatcher did not match it). The
registration comes from GitHub's runner inventory when the token may read it and
from a recent job on the same labels when it may not; a token that can read
neither says so instead of guessing. A gate that gives up is red — a hang belongs
in a rollup, a fabricated pass does not.

The gate also accounts for every tier in its own output, in ladder order: the
tier that ran the suite, each tier that stood down with the variable that
decided it, and any tier that never got a runner. A run that is waiting on a
runner therefore names the tier and the reason instead of showing an empty
queue, on the first poll and again with the verdict.

An empty `runs-on` selection is never emitted. It does not mean "no runner
wanted": the job still exists with no label filter, so any organisation-wide
self-hosted fleet — Blacksmith, an ARC scale set — claims it and the run reports
that provider's own message instead of the configuration that caused it. A
refusal is therefore a label no runner carries and whose name states the problem:
`untrusted-event-refused` when the event is outside the trusted boundary,
`hosted-runners-disabled` when `CI_HOSTED_RUNNERS_ENABLED=false`, and
`hosted-budget-exhausted` when the allowance is spent and the private repository
has no pool under the hosted tier. `tests/test_runner_selection.py` and
`tools/runner-expressions/test.mjs` evaluate every rendered dispatch expression
across private, public, fork and dispatch events and fail on any empty result.

**The hosted default is a budget, not a literal.** Every rendered selection used
to end `|| '["ubuntu-24.04"]'`, so a repository whose `CI_RUNNER_MODE` was unset
landed on hosted compute whatever `CI_HOSTED_BUDGET` said: removing the mode did
not defer to the allowance, it armed billed minutes. The term now reads the same
three levers the ladder's own hosted rung reads — `CI_HOSTED_RUNNERS_ENABLED`,
`CI_RUNNER_HOSTED_BUDGET` and its `CI_HOSTED_BUDGET` alias — and the rule has two
halves. A **public** repository always attempts GitHub-hosted first, whatever any
budget variable says: those minutes are free and unmetered for it, so no lever may
veto them. A **private** one consults its allowance — hosted is available to it
while the free minutes last, and once they are spent no hosted term may answer,
not even an organisation-wide `CI_RUNNER_HOSTED_LABELS` somebody left set; the
resolution continues past every hosted term to the self-hosted terminator, which
is the tier that always works. The refusal under it names the month rather than
the configuration, because a spent allowance is a fact about the month and not a
setting anybody got wrong.

A caller that hands a reusable workflow a label set gets it honoured only when it
names a lane. An older caller stub computed its value from `CI_RUNNER_MODE` and
passed `["private-runner-not-configured"]` when the mode was unset, and the
workflow took any value but the hosted default as a real target — so that
automation ran on a label no runner carries while the automation lane its own
repository configures sat idle.

The shapes the ladder can and cannot serve — a Python matrix, a pipeline of
several jobs, a macOS or Windows job, a container build, a job that delegates to
another reusable workflow — are recorded per repository, together with the cost
of each mechanism, in [which CI shapes the runner ladder
serves](RUNNER_LADDER_SHAPES.md).

The gate and the closer do not fall back to a tier's own pool. `CI_RUNNER_CONTROL_LABELS`
is the whole selection; hosted compute is what an unset variable means. A private
repository therefore spends a few hosted minutes on its gate rather than a work
slot on the fleet, which is the trade the deadlock above settled.

A host-local private pool is a single worker by design: `maxRunners` is per
scale set, so every repository sharing that node serializes behind whichever job
holds it. Routine CI and routine merge work must not depend on it, or one
repository's matrix starves every other queue.

A suite that writes a report keeps publishing it: pass `artifact-name` and
`artifact-path` to the ladder and every tier uploads after the suite, including a
failed one, so coverage and diagnostics survive a provider change. The published
name carries the run attempt (`<artifact-name>-<run_attempt>`), which is the name
the shared coverage uploader selects and the shape `python-ci.yml` exports for
`coverage-artifact-name`; an unsuffixed name is invisible to that uploader. The
name is overwritten, not duplicated, because two tiers can run in one ladder. One thing
does not move: a reusable workflow cannot forward arbitrary caller secrets, so a
suite that needs a token other than `suite-token` keeps its own job.

## Configuration

Configure Actions variables in the **calling repository or its organization**:

- `CI_RUNNER_LABELS`: JSON array selecting an isolated ephemeral Linux/x64 CI
  pool. For example `["self-hosted","linux","x64","your-ci-label"]`. The
  ladder's last rung is always available: it uses this variable when set and
  falls back to `["self-hosted","linux","x64"]` when it is unset, so a
  repository whose other allowances are spent still reaches a linux/x64
  self-hosted runner. On a private repository whose hosted allowance is spent,
  the rung still needs `CI_RUNNER_CONTROL_LABELS`: the admission and gate jobs
  wait on that control lane, and a spent private hosted allowance cannot start
  them on `ubuntu-24.04`. No mode variable
  decides a tier.
- `CI_RUNNER_MODE`: a router for jobs that are not ladders — the hand-written
  `runs-on` expressions that read `mode == 'self-hosted' && CI_RUNNER_LABELS`.
  Empty or `github` sends those to hosted runners; `self-hosted` (`k3s` is an
  alias) sends them to the configured pool. It neither enables nor disables a
  ladder rung, and setting it is not how a repository chooses a tier.
- `CI_RUNNER_AUTOMATION_LABELS`: JSON array selecting a separate trusted pool
  for approval, merging, CodeRabbit metadata requests and Renovate's bot tokens.
- `CI_RUNNER_RELEASE_LABELS`: JSON array selecting a separate trusted pool for
  release orchestration, publication and verified vendor delivery.
- `CI_RUNNER_SENGI_LABELS`: JSON array selecting the sengi pool, for example
  `["sengi-basic-2-ubuntu-2404"]`. sengi Basic is `$0.001`, `$0.002` and `$0.004`
  a minute at 2, 4 and 8 vCPU, and Premium is exactly three times Basic at the
  same size. Leaving it empty skips the tier; a budget never enables one.
- `CI_RUNNER_UBICLOUD_LABELS`: JSON array selecting the Ubicloud pool, for
  example `["ubicloud-standard-2"]`. The published labels are
  `ubicloud-standard-{2,4,8,16,30}`, with an optional `-arm` and an optional
  `-ubuntu-2204`/`-2404`/`-2604` suffix; billing is linear in vCPU, so a 4-vCPU
  minute consumes two of the 2-vCPU minutes the allowance counts.
- `CI_RUNNER_CLOUD_LABELS`: JSON array selecting the shared run.cloud pool. It
  bills that provider, not the GitHub allowance, so `CI_HOSTED_BUDGET` says
  nothing about it. Leaving it empty skips the tier.
- `CI_RUNNER_HOSTED_BUDGET`: the lever for hosted compute, and the one that does
  not apply to every caller. `CI_HOSTED_BUDGET` is the name this file carried
  first and is still read: either one being `exhausted` stands a private
  repository's hosted tier down, and the budget job writes both. A public repository's standard runners are free and
  unlimited, so this value can never stand the hosted tier down there: a public
  repository always attempts it. Every private-repository minute is billed, so a
  private repository attempts the tier only while this is not `exhausted`.
- `CI_RUNNER_BLACKSMITH_BUDGET`, `CI_RUNNER_SENGI_BUDGET`,
  `CI_RUNNER_UBICLOUD_BUDGET`, `CI_RUNNER_CLOUD_BUDGET`: the same lever for each
  managed pool's allowance. `available` (or absent) lets the tier try,
  `exhausted` skips it by its own condition, and the gate names the variable in
  its account, so a spent month costs one skipped job instead of a run that
  queues against a label set with no capacity left. The tier's label variable
  still has to name the pool: a budget never enables a tier, it only stands one
  down.

The four states those two values make are worth naming, because GitHub resolves a
repository-level variable ahead of an organisation-level one:

| organisation | repository | what happens |
| --- | --- | --- |
| `available` | unset | the tier runs: the organisation's value is the only one |
| `exhausted` | unset | the tier is skipped in every repository of the organisation |
| `available` | `exhausted` | this repository alone skips the tier |
| `exhausted` | `available` | this repository alone runs it — the override that defeats a block |

That last row is why the budget job below writes a block at **both** levels: an
organisation-wide `exhausted` with a leftover repository-level `available` is a
repository still spending an allowance the fleet has already spent.

The names above are routing configuration, not runner registrations. Use labels
that actually exist and are available to the caller. ARC scale sets use their
single scale-set name, not a guessed array of generic labels. Missing labels in
an enabled profile produce an empty `runs-on` selection and fail admission;
malformed JSON also fails. Neither case guesses a private pool or silently sends
the job back to GitHub. Existing explicit `runner`/`runner-labels` inputs retain
their behavior for private callers and override shared routing when provided.

Spending a provider's allowance is a fleet event, so decide it once and write it
everywhere before the jobs queue, one organisation variable where the
repositories share one and one write per repository otherwise. Every lever has
the same shape, so a spent month is the same command with a different variable:

```sh
for repo in $(gh repo list 4alvit --limit 300 --json name --jq '.[].name'); do
  gh variable set CI_RUNNER_SENGI_BUDGET --repo "4alvit/$repo" --body exhausted
  gh variable set CI_RUNNER_UBICLOUD_BUDGET --repo "4alvit/$repo" --body exhausted
done
```

The ladder then skips each spent tier on the next run and every later tier still
runs. Restore an allowance by setting the variable to `available`, or by deleting
it, which the tiers read as `available`.

## Measuring the allowance, and standing a tier down before it runs out

Writing those levers by hand is the emergency path. The scheduled
[runner budget](../.github/workflows/runner-budget.yml) job is the routine one: it
sums what this UTC month actually ran, and at 90% of an allowance it writes
`exhausted` for both levels of the account, then the first of the next month puts
everything back. See [the allowance rules](RUNNER_BUDGET.md) for where the numbers
come from and what the ledger records.

`CI_METADATA_LABELS`: JSON array selecting a pool for metadata-only jobs. The
change-scope classifier and the aggregate gate install no project toolchain and
reach nothing on the private network, yet in `self-hosted` mode they used to take
the same single worker as the heavy suites, so a twenty-second classifier delayed
every other repository on the host. These jobs ask `CI_RUNNER_CONTROL_LABELS`
first — the lane the ladder's own gate and closer stand on — then
`CI_RUNNER_METADATA_LABELS`, then this variable, then hosted compute. They never
resolve onto `CI_RUNNER_LABELS`: a gate that can take a work slot deadlocks with
the tier of its own run that needs one.

The generator emits the shared ladder itself when a repository declares its
suite. The `runner_ladder` block in `.release-policy.json` names an immutable
toolkit revision, an optional `setup` command, the `suite` command and a
`timeout`; rendering adds a `CI suite` job that calls
`runner-ladder.yml@<revision>`, and the generated gate then requires it like any
other validator:

```json
"runner_ladder": {
  "toolkit_ref": "0123456789abcdef0123456789abcdef01234567",
  "suite": "bash scripts/ci.sh",
  "timeout": 30
}
```

The block requires `single_entry_ci`: the ladder runs one suite on whichever
provider can start it, so a repository with several independent CI entry points
keeps its own routing. Long-lived publication credentials stay out of the suite;
the ladder forwards only the suite command and the toolchains it installs.

The ladder covers the jobs it runs. A repository whose CI has several
independent entry points keeps its own routing, and such a job can still be
starved: a job that never gets a runner stays `queued` indefinitely, because
`timeout-minutes` does not apply before a runner assigns the job, and every job
that `needs` it then waits forever. One starved job holds its PR checks, its
concurrency group and its release queue with it. No shared file can reroute that
job — a reusable workflow cannot override a caller's `runs-on` — so the toolkit
ships a closer that ends the run instead of hanging it:

```yaml
jobs:
  suite:
    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/runner-ladder.yml@<revision>
  queued-closer:
    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/stuck-queue-closer.yml@<revision>
    permissions:
      contents: read
      actions: write
    with:
      watch-jobs: '^(CI|fixtures|native-core .*)$'
```

`stuck-queue-closer.yml` runs on the pool the ladder's own gate uses - the
configured `run.cloud` tier when the repository has one, the private pool on a
private repository, otherwise the hosted runner - because a closer that shared
the starved pool could not report the starvation it exists for.

GitHub exposes no job-level cancel: `POST /actions/jobs/{id}/force-cancel`
answers 404, and the only lever on a job that holds no runner is
`POST /actions/runs/{id}/force-cancel`. The closer therefore ends the run, and
only when closing it costs nothing. All four must hold: nothing else in the run
is running or waiting, the run is older than `grace-minutes` (default 30, above a
loaded hosted queue), the stalled state has lasted `settle-seconds` (default 120)
so a job just released by its dependency still gets its runner, and every job
still queued is one whose name matches `watch-jobs`. The last condition is what
keeps other work safe: because the close is all or nothing, a queued job the
caller did not name stops the closer and is reported instead of being cancelled
along with the rest. Widen the pattern to cover it, or leave the run alone.

The default `watch-jobs` is `^$`, which matches nothing: a caller that omits it
changes no run. `dry-run: true` reports the same set without closing anything, so
a pattern can be reviewed first; an unreadable run only warns, so a brief API
outage cannot block a merge.

Naming the jobs is deliberate. A repository-scoped token cannot enumerate
organization runners, so "no runner matches these labels" is not knowable from
inside the run, and an approval wait or a concurrency-bound release job must stay
untouchable. The closer therefore acts only on the names a caller declares. The
closed job reports as cancelled and the caller's own gate reports the failure,
which is the honest outcome: the check is red with a named reason rather than
pending forever.

`runner-labels` is declared as a `string` that carries the JSON array in text
form. Pass a literal such as `runner-labels: '["runcloud-standard-4"]'`, or a
expression that produces one string, for example
`format('["{0}"]', vars.CI_POOL)` for a single-label pool. Passing an array, as
in `runner-labels: ${{ fromJSON(vars.CI_POOL) }}`, makes the caller invalid: the
run fails at startup with a workflow validation error before any job is queued,
so it does not silently fall back to a hosted runner.

## GitHub CLI requirement for metadata jobs

The approval, merge and CodeRabbit metadata workflows read paginated REST
responses with `gh api --paginate --slurp`. A self-hosted pool must provide a
GitHub CLI that supports `--slurp`: the Ubuntu 24.04 package is 2.45 and rejects
the flag, so a pool host that inherits that CLI fails metadata jobs with
`unknown flag: --slurp`. GitHub-hosted images and this toolkit's private image,
which installs the pinned 2.106.0, satisfy the requirement; see
[private ephemeral runners](PRIVATE_EPHEMERAL_RUNNERS.md) for the image check
that enforces it.

Set organization variables for the selected projects to switch centrally;
repository variables can override them. Organization variables do not configure
personal-account repositories such as `4alvit/*`. Runner visibility and group
permissions still apply in the caller's context. Sharing a workflow across owners
does not share the toolkit organization's machines. GitHub documents self-hosted
reuse for workflows owned by the same user/organization as the caller; cross-owner
callers such as `4alvit/*` calling this organization require separate live
qualification and must not be advertised as ready from configuration alone.

## Event and privilege boundaries

Shared CI routing accepts same-repository `pull_request` and default-branch
`push`, `schedule` and `workflow_dispatch`. Fork PRs, merge queues (which can
include fork changes), non-default branch dispatches and unknown events stay on
GitHub-hosted runners. Explicit inputs cannot bypass that boundary for public
callers. The metadata-only profile additionally permits same-repository
`pull_request_target` and `pull_request_review`; these workflows never check out
or execute PR code. Release routing accepts only default-branch events.

Use ephemeral jobs with fresh workspaces, no host/container runtime sockets, no
production network access and no shared signing/automation credentials in the CI
pool. Labels are selectors, not authorization: enforce selected-repository and,
where appropriate, pinned-workflow access through GitHub runner groups. Do not
reuse a runner attached to a private infrastructure repository for public code.
Promotion still enforces the existing source, toolchain and artifact checks; a
runner change cannot waive release evidence or replace RC bytes.

## Hosted macOS egress-audit coverage

A successful `harden-runner` action does not by itself prove that its macOS
agent installed or collected egress telemetry. On 4 November 2026, the pinned
v2.22.3 action (`46b06cea07f9e64621fdf066ba77ac6915163d43`) reported a missing
`/Library/SystemExtensions/db.plist` while the action and the job concluded
successfully. The job's source checks remain separate from this missing audit
coverage; do not describe that execution as agent-audited from its green status.

Record the actual runner image, action pin and agent initialization result from
the job log before reporting macOS egress-audit coverage. Retain the existing
pinned action and required checks while following the
[toolkit tracking issue](https://github.com/victron-venus/venus-os-ci-toolkit/issues/395)
and the [upstream installation/status defect](https://github.com/step-security/harden-runner/issues/692).
These reports document the observed limitation; they do not establish an
installation result for other jobs or platforms.

## One-time adoption

Consumers pin reusable workflows to reviewed commit SHAs. Merge the toolkit
change and adopt the new pins through the existing grouped Renovate updates.
For existing generated gates and repository-owned Linux/x64 validation/build
adapters, use the same installer without upgrading the release engine:

The pinned generator lock needs Python 3.10 or later: on an older
interpreter pip reports `bandit==1.9.4` as an unavailable version instead of
naming the interpreter as unsupported. [CONTRIBUTING.md](../CONTRIBUTING.md)
asks for 3.12.

```bash
python3 -m pip install --require-hashes --only-binary=:all: -r .github/requirements-generator.txt
python3 scripts/install_release.py /path/to/consumer --runners-only
python3 scripts/install_release.py /path/to/consumer --runners-only --check
```

This mode follows local workflow calls from the policy's validators, Quality gate
and release workflows. It changes only literal `ubuntu-latest` and previously
managed toolkit runner expressions, preserving test commands, permissions,
thresholds, versions, locks and release scripts. It refuses recursive calls,
ambiguous aliases and helpers shared across conflicting CI/release profiles.
Its check covers runner adaptation only, not full release-toolkit freshness.

Other Ubuntu versions, custom/matrix selectors, native ARM64, Windows and macOS
retain their current routing. Review these explicitly before claiming that a
whole project can run during a hosted-runner outage. This switch does not move a
job already queued; after configuration changes start a new run and verify its
actual runner identity. Roll back with `CI_RUNNER_MODE=github`.

Before activating, verify runner/group access and a real trusted smoke run for
each required profile, its toolchains (Python/Node/Go/Java, Docker where used),
artifact access and network isolation. Linux alone is insufficient: for example
the Python adapter requires its existing apt/sudo and DBus build dependencies.
An offline or missing pool will leave jobs queued. Keep GitHub mode until this
admission is complete; do not change group visibility as an automatic fallback.

The Python workflow uses fixed Ubuntu 24.04 on GitHub-hosted Linux. It creates a
temporary Noble/amd64 APT source list and fresh package indexes under `/tmp`,
whose parent is traversable by APT's unprivileged `_apt` process. Runner-owned
`RUNNER_TEMP` paths may have private ancestors. The temporary directory is removed
on success or failure; the runner's `/etc/apt` configuration is not changed.
Self-hosted runners retain their operator-provisioned sources and mirror priorities.

The hosted update first uses only `https://archive.ubuntu.com/ubuntu/`. If that
complete update fails, it tries only `https://mirrors.kernel.org/ubuntu/` in a
separate, empty index directory. This is transaction-level failover: a successful
`InRelease` download cannot send later package-index requests back to a failed
host through a mirror list. Partial primary indexes are never combined with the
fallback indexes. Installation uses the source and complete indexes from the
successful update attempt. The Canonical archive and security hostnames
can resolve to the same server, so a second hostname alone did not provide an
independent fallback. Kernel.org operates the second service independently;
its current HTTPS endpoint is documented by the
[Linux Kernel Archives](https://mirrors.kernel.org/) and its archive service is
listed in [Ubuntu's mirror registry](https://launchpad.net/ubuntu/+mirror/mirrors.us.kernel.org-archive).
The registry's legacy hostname is not used for HTTPS because its certificate
does not cover that name. Both configured mirrors serve the Noble release,
updates, backports and security suites. APT must authenticate all metadata and
packages through the existing Ubuntu archive keyring; no mirror-specific key,
TLS exception or signature bypass is permitted. When changing a mirror, recheck
its operator, registry entry, HTTPS certificate and suite availability, then
run the actual hosted consumer qualification. Local reachability is not proof
that a GitHub runner can reach it.

The system dependency step now uses these fixed budgets:

- HTTP/HTTPS connection and idle timeout: 20 seconds; two retries per failed file.
- Package lock wait: at most 60 seconds, included in the command deadline.
- Hosted index refresh: one shared 180-second budget, including termination grace.
  The primary attempt gets at most 60 seconds before TERM. The fallback gets only
  the remaining budget, reserving its 15-second KILL grace; time is never reset.
  Each attempt requires a complete refresh (`apt-get update --error-on=any`).
  Both failed attempts, or an exhausted budget, stop before installation.
- Self-hosted index refresh retains its single 180-second command deadline and
  operator-provisioned sources; no automatic source replacement occurs.
- Package installation: 360 seconds. Each command sends TERM at its deadline,
  with 15 seconds before KILL if necessary; the complete step has a 10-minute limit.

Exit 124 identifies a command deadline; exit 137 means the command was killed;
other failures retain APT's exit code. On failure, inspect the preceding APT
output for the affected source, DNS/TLS failures, package errors or lock
contention before retrying. On a persistent runner, inspect package-manager
state after an interrupted installation. Do not disable signature verification
or add an arbitrary mirror to make CI green. These budgets stop a stalled
repository from consuming the entire job; they do not guarantee that an
unavailable repository will recover. Consumers pinned to an older SHA must
explicitly adopt the updated Python workflow. Ubuntu 24.04's APT supports the
[strict refresh option](https://manpages.ubuntu.com/manpages/noble/man8/apt-get.8.html);
[transport timeouts](https://manpages.ubuntu.com/manpages/noble/man1/apt-transport-http.1.html)
and the [outer command deadline](https://www.gnu.org/software/coreutils/manual/html_node/timeout-invocation.html)
cover different failure modes.

The browser workflow retains its separate GitHub-hosted Linux preparation:
when the image-provisioned list contains the recognized Azure primary and HTTPS
Ubuntu fallback, it removes only the Azure entry. A missing or unfamiliar list
is left unchanged with a diagnostic; self-hosted sources are not modified by
that browser step. Its package requirements and timeouts are unchanged.

Self-hosted runners still depend on GitHub Actions orchestration, authentication,
checkout and artifact services. They cover hosted compute outages, not a complete
GitHub outage. No automatic failover is enabled.

## Toolkit checks

### Inspect ARC snapshots without changing routing

`scripts/arc_readiness.py` evaluates sanitized inventory files with Python's
standard library. It makes no API requests, changes no variables or pools, and
starts no jobs. Keep inventories and reports containing private repository names
outside public source trees.

The two paths are chosen by the local operator; this is not an HTTP endpoint or
an LLM tool with delegated filesystem access. Parent directories must be controlled
by that operator. On Linux/macOS the reader opens each final file without following
symlinks, rejects nonregular files (including FIFOs/devices) without blocking, and
limits reads to 8 MB. It emits selected inventory fields, never raw file contents.

```sh
python3 scripts/arc_readiness.py --repositories repositories.json --cluster cluster.json
```

The repository input declares the expected profiles rather than guessing them
from existing workers. Use effective Actions variables after repository overrides:

```json
{"schema":1,"observed_at":"2026-01-01T00:00:00Z","complete":true,
 "repositories":[{"repository":"example/project","mode":"self-hosted",
   "profiles":{"ci":["example-ci"],"automation":[]},"queued_jobs":{"ci":2}}]}
```

Each profile is an exact label array; an empty array means missing configuration
and `null` means unknown. An empty profile object is listed under
`profiles_not_declared`, without inventing requirements. `queued_jobs` is optional and must describe the same
profile; absent demand remains unknown. A hosted/default mode is reported without
enabling the declared reserve. This checks declared selectors, not every caller's
workflow expression, event eligibility or explicit runner override.

The cluster input has `schema: 1`, a timezone-bearing `observed_at`, and
`collections.asrs`, `.listeners` and `.pods`. Each collection contains sanitized
Kubernetes `items`, `complete`, `source_metadata` (including any unconsumed
`continue` token) and `scope: "cluster-all"`. For filtered Pod collections use
`namespace_prefixes`, for example `["arc-", "runner-reserve"]`, instead of claiming
cluster-wide coverage. Collect every page before marking a collection complete.
Omitted collections, partial pages and namespaces outside the declared coverage
cannot establish absence or zero workers.

Preserve object metadata names, namespaces, UIDs, generations, linking labels,
owner references and deletion timestamps. ASRS objects need `githubConfigUrl`,
`runnerScaleSetName`, optional `runnerScaleSetLabels`, `minRunners`, `maxRunners`
and status `observedGeneration`. Listeners need scope and `runnerScaleSetId`.
Pods need phase, readiness conditions and container readiness. Listener capacity
must also be captured: differing explicit limits mean pending reconciliation;
a missing maximum cannot establish available capacity. Do not include
Secret objects, Pod environment values or JIT credentials. Preserve absent,
explicit `null` and zero fields separately; never normalize them with a default
that fabricates a hold or an empty worker population.

The report separates matching ASRS configuration, observed scale-set registration
IDs, configured admission, listener Pod readiness and worker Pod counts. A listener
is joined by both scale-set name and namespace; its Pod must have the matching
owner UID. An organization scope remains `organization-access-unverified` until
runner-group access is checked separately. Zero GitHub runner registrations alone
are not evidence that an ARC pool is missing. A complete Pod census with no workers,
current controller generation, a uniquely matched ready listener, matching
listener capacity and an enabled zero-minimum pool is
reported as `idle-scale-to-zero`. A configured `maxRunners: 0` is `held`, or
`held-with-queued-demand` when demand is supplied; existing workers may still drain.
Unset limits, missing registration evidence and incomplete snapshots remain unknown.
Positive observations from partial collections are retained, but cannot establish
uniqueness or readiness when additional matching objects may have been omitted.

Freshness defaults to 15 minutes (`--max-age-seconds` accepts 1–86400). Stale or
future snapshots retain their historical observations but set `evidence_fresh`
false. The command's zero exit status means valid input was evaluated, not that
CI is ready. Every report says `qualification: "not-assessed"`: registration,
listener health and idle capacity cannot prove toolchain compatibility, isolation,
job execution or cleanup. Those still require the trusted smoke checks above.

`scripts/runner_selection.py --check` verifies the shared declarations: every
runner selection in `.github/workflows/` is written from one registry, a
workflow that differs from the value declared for it is named, and an
expression no declaration produces is refused.
`tools/runner-expressions/test.mjs` evaluates dispatch using the pinned official
`@actions/expressions` parser/evaluator, including defaults, profile separation,
fork exclusion, malformed configuration and private-input compatibility.
The existing CI contract job installs its locked test dependency and runs it.

References: [reusable workflow runners and variables](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations),
[runner group access](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/manage-access),
[self-hosted runner security](https://docs.github.com/en/actions/reference/security/secure-use).

## Public reserve preparation

The public reserve inventory is `deploy/runner-reserve/repositories.json`.
It is separate from private runner groups and the Renovate repository inventory.
The catalog contains 77 repositories: 18 personal repositories and selected
projects in three organizations. It renders 63 scope/profile registrations across
separate CI, automation and release profiles. Catalog membership does not prove
that any corresponding pool is registered or qualified.
The retired `4alvit/default` HACS submission fork is excluded; the DESLOC
integration and card remain covered through the `ha-homelab` organization.
Organization variables must have selected-repository visibility matching that
inventory; personal-account repositories need their own variables. Prepare all
four variables with `CI_RUNNER_MODE=github`. The label values alone do not prove
that a corresponding pool exists or has passed qualification.

For the one-time adoption across existing consumer workflows, including projects
without a single-entry release policy:

```bash
python3 scripts/prepare_runner_reserve.py /path/to/consumer --toolkit-ref REVIEWED_40_CHARACTER_SHA
python3 scripts/prepare_runner_reserve.py /path/to/consumer --toolkit-ref REVIEWED_40_CHARACTER_SHA --check
```

This uses the existing runner-expression generator, updates shared workflow pins
and keeps coverage and fuzzing policy pins consistent. Policy JSON retains its
original whitespace, compact arrays, key order and line endings; only the two
owned pin values can change. Duplicate policy keys are rejected, and the complete
decoded result must match the intended policy before any files are written.
A configured fuzz workflow,
its helper checkout input and its policy must already agree; all three are updated
together or adoption refuses the edit set. It preserves the release engine
revision. A `vendor-update.yml` call and its required `toolkit-revision` input
must also agree on an immutable SHA; both advance together so delivery executes
the helper belonging to its reviewed workflow. Missing or inconsistent inputs
stop adoption before any files are written. The command preserves
platform matrices, fixed Ubuntu images, hardware/private selections,
commands, permissions and event filters. Review platform exceptions and qualify
the actual workflow graph before activation. No mode or runner registration is
changed by this command.

Migration only adapts literal `ubuntu-latest` and the generator's exact canonical
expressions. Fixed platform labels and custom expressions retain their selection.
Before moving a local job, the generator requires review when permissions are
unknown or writable, credentials are referenced, or publication/deployment
indicators are present. A job-level permission map replaces the workflow map.
These checks identify reasons for review; they cannot prove arbitrary scripts
safe. Inspect the job's commands and credentials before assigning its role.

Record reviewed exceptions on the existing command, repeating `--job-profile`:

```sh
python3 scripts/prepare_runner_reserve.py /path/to/consumer --toolkit-ref REVIEWED_40_CHARACTER_SHA \
  --job-profile ci.yml:publish=release \
  --job-profile scorecards.yml:analysis=hosted \
  --job-profile auto-approve.yml:approve=preserve
```

Roles are `ci`, `automation`, `release`, `hosted` and `preserve`. `hosted` keeps a
literal hosted selector or restores an exact canonical expression to its known
`ubuntu-latest` fallback. `preserve` acknowledges a reviewed job while keeping its
selector unchanged; it makes no claim about where that selector runs. Unknown
workflows/jobs, repeated overrides and overrides of reusable-call jobs fail.
An override for an existing fixed-platform job may deliberately make no change.
Use the same arguments with `--check` to verify the result.

Review short-lived scan/upload credentials before allowing them in the CI pool.
Long-lived deployment credentials or `BOT_PAT` belong only to their reviewed
release or metadata automation job, never to a candidate-code CI job. Privileged
`workflow_run` jobs require `hosted` or an independently reviewed `preserve`
exception; migration does not expand the shared event trust boundary.

Shared RC fuzzing also uses the CI profile, because it builds and executes the
candidate's fuzz targets. Its public-repository, default-branch RC-dispatch guard
and read-only permissions remain unchanged; it does not use the release pool.

OpenSSF Scorecard publication also stays on its required literal `ubuntu-latest`
runner. Its publishing service validates the workflow's hosted-runner identity;
the reserve must not weaken that contract. Local scan/completeness jobs can use
the CI pool, but public Scorecard publication remains a hosted-service dependency.

The GitHub App specifications in `deploy/runner-reserve/github-apps.json` map
`organizations.victron-venus`, `organizations.ha-homelab` and
`organizations.open-ott-play` to three separately owned private Apps with distinct
organization-prefixed names. Create each under its matching organization, using
only that entry as the App manifest. Each requests only organization self-hosted
runner administration, with no repository permissions, events or webhook. Limit
each organization's runner groups to its listed public projects; an App installation
alone does not impose that runner-group restriction.

The separate `personal` App retains only the repository administration permission
GitHub requires for personal repository runners. Install it under `4alvit` with
**Only select repositories**, selecting the 18 personal public repositories in
`repositories.json`, not all repositories. App names must be globally available
when created and no longer than 34 characters; record any naming adjustment with
the corresponding owner entry. See [GitHub App registration](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app).
These source specifications do not create Apps or grant access.

Do not copy a developer PAT or `BOT_PAT` into the runner
controller, worker image, workspace or source repository. Private keys belong in
controller-only secrets; workers receive ephemeral registration material.
The catalog's `organization_secrets` binds each organization to a distinct
namespace-local Secret reference and installation identity. Do not reuse private
runner credentials for these public pools. Keep `CI_RUNNER_MODE=github` during
registration and qualification.

Prepared variable values, a merged adoption PR, or downloaded ARC/gVisor versions
are not a readiness certificate. Readiness requires registered pools, admission
and network isolation, toolchain/service-container tests, same-owner and
cross-owner reusable calls, and a successful job followed by worker destruction.
Keep normal routing on `github` until all applicable checks are evidenced.

### Linux/x64 sandbox deployment

The files under `deploy/runner-reserve/` prepare the public reserve independently
of normal GitHub routing. `render_pool.py` reads the same public inventory and
renders three scale sets per organization and personal repository (63 across
three organizations and 18 personal repositories). Kubernetes scale-set names include the repository scope;
ARC 0.15 custom `scaleSetLabels` preserve the shared Actions-variable labels
without collisions between personal repositories in the same namespace.
Active rendering requires a fresh physical-host capacity plan with an explicit
zero/one allocation for every scope/profile. Each set has `minRunners: 0` and the
allocated `maxRunners`; namespace quotas match the per-profile allocation sums
and include gVisor overhead. There is no implicit six-worker budget.
See [the capacity-plan contract](../deploy/runner-reserve/CAPACITY-PLAN.md) for
measurement freshness, growth allowances, limits, and offline validation.

For registration-only preparation, pass `--held` to `render_pool.py`. Every
generated pool then has `minRunners: 0` and `maxRunners: 0`; this mode requires no
capacity plan and preserves its previous outputs. The flag only creates held
values files and never changes GitHub routing or deploys them. Open admission
only after separate acceptance; do not apply generated foundations blindly over
existing infrastructure. Capacity-plan acceptance is not runtime qualification
or continuous physical-disk admission control.

The node runtime uses the pinned gVisor release with `systrap`, which works in a
nested VM without KVM. `containerd-config.toml.tmpl` extends K3s's base template;
never replace an existing custom template without integrating its settings.
`runsc.toml`, the shim and `RuntimeClass` must agree on their installed paths and
handler. Changing containerd's handler configuration needs an approved node
restart; it must not be applied blindly to a control-plane server. The existing
shim reads `runsc.toml` for newly created sandboxes without a containerd restart.
This dedicated runtime enables guest `allow-suid` for package installers run by
the non-root user. Public reserve and private sandbox pods both use this setting;
guest root remains inside gVisor and the host/network admission boundaries stay
in force. Native private LAN/ARM profiles retain their separate runtime policy.

`node_guard.py` is a node service, not code supplied to a job. Install the pinned
CRI client at `/opt/victron-ci-reserve/crictl`; `versions.json` records its checksum.
Its root-owned configuration supplies `node_ip`, `dns_ip` and `extra_denied`
(including any public address of local infrastructure). The CNI cache contract is
specific to this K3s/flannel deployment. It binds sandbox identity to the actual
host veth and MAC before atomically installing an nftables bridge fence. Only
reserved worker namespaces/labels are affected. Private, metadata, node and
cluster destinations are blocked; public TCP 80/443 and cluster DNS are allowed.
A bounded read-only HTTPS endpoint admits only the source pod's exact UID.
The worker verifies its certificate against the public CA bundled in its image;
no insecure TLS bypass is permitted. A focused regression test rejects plaintext,
untrusted certificates and hostname mismatches. The single S5332 suppression at
`serve_forever` accounts for older Sonar analyzers that classify the inherited
server loop as plaintext without following its mandatory TLS wrapper (see the
[upstream check and its documented limitation](https://github.com/SonarSource/sonar-python/blob/master/python-checks/src/main/java/org/sonar/python/checks/hotspots/ClearTextProtocolsCheck.java)).
The guard checks local CNI state and the live veth MAC/ifindex every two seconds,
without spawning a process. A disappeared or reused interface revokes admission.
CRI discovery runs every 15 seconds; a new worker may wait that long for its
first admission. The owned nftables table is inspected every 10 seconds and
atomically replaced only when workers or filtering rules change. Rule order,
selectors, verdicts and chain attributes are compared; packet counters and kernel
handles are ignored. The expected snapshot comes from the guard's own atomic
transaction, and a separate read must match before admission. A deleted or
externally modified table is therefore repaired without trusting it as a new
baseline. Existing unrelated tables and private runners are not changed.

The root-owned JSON configuration optionally sets `identity_check_interval_seconds`
(default 2, range 1–10), `discovery_interval_seconds` (default 15, range 1–300) and
`firewall_check_interval_seconds` (default 10, range 1–60). Intervals are seconds
between completed checks, plus scheduler delays on an overloaded node. Readiness
expires after twice the identity interval plus one second if the checking thread
stalls. A healthy but slow reconciliation can also temporarily return 503;
startup retries until fresh checks succeed. This short lease deliberately
prefers delayed registration to stale admission. Already running workers do not
poll this startup endpoint. Discovery, identity, firewall-read or firewall-write
failures clear admission; recovery requires fresh CRI discovery. NetworkPolicy
provides another boundary; it does not replace the node fence.

Generate the node guard TLS key and certificate on the node, with the node IP in
the certificate SAN. Keep the private key root-readable on that node; configure
`tls_private_key` and `tls_certificate` in the node service configuration. Copy
only the public certificate to `deploy/runner-reserve/guard-ca.crt` (Git-ignored).
Rebuild/requalify the worker image before certificate expiry or trust rotation.

Build from the **repository root** with BuildKit, preserving every base-image
digest. `deploy/runner-reserve/Dockerfile.dockerignore` limits this root context
to the exact image sources, the public CA and the shared pinned GitHub CLI
manifest/installer; it excludes Git history, keys and unrelated working files.
Do not substitute a directory-wide allowlist. The image verifies the CLI archive,
binary and version, then requires `gh api --paginate --slurp` support used by
shared automation; distribution-provided `gh` is insufficient.

```bash
docker build --platform linux/amd64 --file deploy/runner-reserve/Dockerfile \
  --tag localhost/victron-reserve-worker:qualification .
```

Building alone does not qualify an image. Preload the resulting image into K3s
containerd on the selected node and
use its immutable **manifest digest**, not the Docker configuration/image ID.
Workers use `imagePullPolicy: Never` so a standby launch does not need a registry
credential or a new image download during an outage. Keep a recoverable image
archive and requalify after node replacement or cache eviction.

```bash
python3 deploy/runner-reserve/render_pool.py --held \
  --node WORKER_NODE \
  --worker-image 'localhost/victron-reserve-worker@sha256:QUALIFIED_MANIFEST_DIGEST' \
  --node-ip NODE_ADDRESS_COVERED_BY_GUARD_CERTIFICATE \
  --output /path/to/new-reserve-plan
```

Before deploying, verify that `--node` matches the installed `victron-reserve`
RuntimeClass's `scheduling.nodeSelector` (the supplied `runtime-class.yaml` names
`mp` and `amd64`). The renderer does not rewrite or inspect that RuntimeClass.
Verify the final manifest is `linux/amd64`, matching that RuntimeClass; do not
use the build host's native architecture implicitly. A different worker node
requires separately reviewed runtime installation,
matching RuntimeClass scheduling, guard certificate/address and preloaded image;
a listener placement change does not move any of these worker prerequisites.
Keep `--held` and `CI_RUNNER_MODE=github` while preparing and qualifying them.

#### Distribute listeners separately from workers

Each scale set needs a listener Pod in `runner-reserve-system`, even while its
workers are held at zero. The 63-set inventory therefore needs 63 listener Pod
slots, with aggregate requests of 630m CPU and 2520Mi memory. Worker namespace
quotas do not include these listeners. Account for both populations and reserve
headroom before selecting nodes; free memory alone does not imply free Pod slots.

By default listeners use the worker's `--node`. To distribute them, provide
`--listener-placement /path/to/listener-placement.json`. This changes only
`listenerTemplate.spec.nodeSelector.kubernetes.io/hostname`. Worker placement,
guard address, image, runtime, security settings and `--held` limits are preserved.
No-map output remains unchanged.

The JSON format is `{"schema": 1, "placements": {"SCOPE": {"PROFILE": "NODE"}}}`.
It must include every current scope and all three profiles (`ci`, `automation`,
`release`); there is no partial-map fallback. A scope is an organization name or
the full name of a personal repository from `repositories.json`. Duplicate,
unknown or missing entries and invalid node names fail before output is created.

From the repository root, generate a complete starting map into a **new file**:

```bash
python3 - <<'PY'
import json
from pathlib import Path
catalog = json.loads(Path('deploy/runner-reserve/repositories.json').read_text())
scopes = [*catalog['organizations'], *[
    repo['name'] for repo in catalog['repositories']
    if repo['name'].split('/')[0] not in catalog['organizations']]]
plan = {'schema': 1, 'placements': {
    scope: {profile: 'choose-listener-node' for profile in catalog['profiles']}
    for scope in scopes}}
with open('listener-placement.json', 'x') as output:
    output.write(json.dumps(plan, indent=2) + '\n')
PY
```

Replace each placeholder with a reviewed node hostname, then pass the file to
the existing render command along with `--held` during registration preparation.
Inspect the resulting values and current node capacity before any installation.
The renderer checks structure; it does not contact Kubernetes, verify that nodes
exist, or certify their capacity or the worker image. A placement map alone does
not make the reserve ready.

The renderer validates the inventory and digest format, creates a new output
directory, and never installs resources or changes Actions variables. Its
`foundations.json` contains namespaces, no-permission worker service accounts,
quotas, network policies and a fail-closed Kubernetes admission policy. Admission
requires the pinned worker image, gVisor, the fixed bootstrap, no host namespaces,
no host/persistent/credential volumes, no API token and no privileged host
container. The image defaults to UID 1001; only the enforced gVisor pod specification
requests root for bootstrap. Root and Docker capabilities are emulated **inside Sentry**. Each job
gets a fresh container filesystem, including Docker storage and the tool cache.
The runner payload is installed with its final ownership in the image, avoiding
a full payload copy at every cold start. Link MTU is read through netlink because
gVisor does not expose Linux sysfs network-interface files.
The bootstrap refuses an ordinary Linux runtime and waits for node admission
before starting Docker or the JIT-configured runner. It never mounts a host socket.

Validate foundations on the server, then install them before any scale set. Put
the separately scoped GitHub App secrets in each worker namespace using the
names emitted in the values files; only the ARC control plane may read them.
Workers have no Kubernetes API credentials or network route to the API. Render
and validate the pinned scale-set Helm chart with the corresponding values file
from `index.json`, and install each release in the namespace specified there.
Keep `CI_RUNNER_MODE=github` throughout preparation and manual qualification.

`RUNNER_RESERVE_QUALIFICATION=1` selects the fixed manual probe after the same
TLS admission and Docker bootstrap; it never registers a GitHub runner. It
checks sandbox/toolchain prerequisites, public HTTPS, offline npm pack/install/ci,
a nested BuildKit build, Compose config/up/down using that same local image
without pulling another image, and a published PostgreSQL service. The npm
fixture is retained in the image so it runs again as the unprivileged sandbox
user. Never set the qualification flag in normal scale-set values.
After bootstrap, only this probe has a 600-second deadline and a 15-second forced
termination grace. The root timeout supervisor retains a process group across
the probe's UID drop; ordinary JIT runner jobs do not get this probe deadline.
A timeout or nonzero exit is a failed qualification, never a partial pass. This
limit does not include the earlier admission/Docker startup budgets or replace
operator cleanup: remove the owned test Pod and verify its containers, network
fence entry and other owned resources are gone even after forced termination.

A local Docker or networking probe is insufficient to certify a pool. Record a
real GitHub JIT worker for each profile/owner, a cross-owner reusable call,
Python/Node/Go setup, a Docker build, a published PostgreSQL service, artifact
upload/download, blocked private endpoints and destruction of the worker after
completion. No GitHub registration or successful smoke job means **not ready**.
ARM64, fixed Ubuntu/platform matrices, macOS, Windows, hardware jobs and Scorecard
publication remain explicit exceptions from the one-time adoption described
above. A hosted-compute outage and a GitHub control-plane outage are different;
ARC still requires GitHub's orchestration and artifact services.
