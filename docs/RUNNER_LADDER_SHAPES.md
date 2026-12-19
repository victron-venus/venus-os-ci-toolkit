# Which CI shapes the runner ladder serves

The runner [ladder](../.github/workflows/runner-ladder.yml) was migrated into 30
repositories whose CI is one suite behind one check. Fourteen repositories were
left out because their CI is not that shape. This document answers whether the
ladder can serve those shapes, which mechanism each needs, and what the mechanism
costs. It is a design record, not a migration: nothing here changes the ladder.

Every constraint below was read from the workflow and measured on real check
runs. Where a mechanism is used in production today, the repository and the
check-run names are named so the claim can be re-read.

## 1. What the ladder actually accepts

| Constraint | Where it lives | Consequence |
| --- | --- | --- |
| One caller job | the caller replaces a job body with a single `uses:` | a job is either steps or one call, never both |
| One suite command | `suite-command`, run as `bash -euo pipefail -c` | a multi-step job survives only as a shell sequence |
| One setup command | `setup-command`, same shell handling | anything the suite needs must be installable by a shell, not by an action with `with:` inputs |
| Installed toolchains | `python-version`, `node-version`, `go-version`, `uv-version`, `trivy-scan` | these five are the only toolchains a tier installs for you |
| A host tool the suite needs | `platform-tools` | a tier whose image is measured not to carry a listed tool is skipped before the job exists; a tool no tier declares missing is attempted, so anything the pool's image lacks must be installed by `setup-command` |
| Linux/x64 tiers | `ubuntu-24.04` hosted, `CI_RUNNER_CLOUD_LABELS`, `CI_RUNNER_BLACKSMITH_LABELS`, `CI_RUNNER_LABELS` (a Linux/x64 pool) | no macOS, Windows or arm64 tier exists |
| The gate publishes the check | `gate-name` becomes the gate job's `name:` | the published name is `<caller chain> / <caller job> / <gate-name>` |
| Tier conclusions from the API | the gate and the closer list jobs and match names | a tier that never gets a runner cannot hold the run open |
| Artifacts, upload only | `artifact-name`, `artifact-path`, `artifact-if-no-files-found` | a tier can publish files; no tier can download another job's artifact |
| One forwarded secret | `suite-token` | the suite sees `SUITE_TOKEN`, not `github.token`, not the caller's other secrets |

Two of those constraints are easy to misread, so they are stated plainly:

* **The suite is not given a GitHub token.** The suite step exports
  `SUITE_COMMAND`, `SUITE_TOKEN`, `IMMUTABLE_WORKER` and `RUNNER_TIER`. A suite
  that must call the API — to download an artifact, to post a status — only
  works if the caller passes a token as `suite-token`.
* **The hosted tier is skipped on private repositories** (`github.event.repository.private != true`,
  added in #689). A private repository therefore has three tiers, not four.

## 2. The naming model, measured

A ladder call publishes one check run per tier and one for the gate. The names
are composed from the caller chain, so a call always adds a segment:

| Call site | Published checks |
| --- | --- |
| `quality-gate.yml` → `ci.yml` job `ci` → ladder, `gate-name: CI` | `checks / check-0 / CI / CI`, `checks / check-0 / CI / Runner ladder (github-hosted)` |
| a matrix job `compile` (`name: ESPHome Compile`) → ladder, `gate-name: ESPHome Compile` | `check-1 / ESPHome Compile (patterns/jbd-bms/single-bms.yaml, 2026.11.0b1) / ESPHome Compile` and three tier rows per leg |
| a top-level job `dependency-validation` (`name: Dependency validation`) → ladder, same `gate-name` | `Dependency validation / Dependency validation`, `Dependency validation / Runner ladder (runcloud)` |

Three conclusions follow, and they decide most of the verdicts below:

1. **The gate name is preserved as the last segment.** Where a repository's
   required check is an aggregator (`CI gate` in `quality-gate.yml`) that
   aggregates by job key, the required name never moves.
2. **A required check published by the replaced job itself does move.** In the
   third row the check the caller's job published (`Dependency validation`) is
   now `Dependency validation / Dependency validation`: the required context no
   longer exists unless branch protection is edited. This is the one naming
   failure the ladder cannot engineer around.
3. **A matrix leg is a caller segment, not a gate.** Every leg keeps its own
   gate, so every interpreter can keep its own check name — provided the caller's
   `name:` includes the matrix value (`Python ${{ matrix.python }}`), otherwise
   GitHub appends the matrix signature to the caller segment.

## 3. The mechanisms, judged

### 3.1 A matrix dimension passed into the ladder

Not viable, at the ladder's core rather than at its edges. A reusable workflow
can declare a `strategy.matrix` on its jobs — but its matrix legs are **tiers**:
the class it runs on, not the class it reports. There is one gate job and it
publishes one name. Passing `python: [3.12, 3.13, 3.15]` into the ladder would
therefore run three interpreters and report one check, which is exactly the loss
the exclusion named. Matrix dimensions cannot be checks.

What does work is the opposite: **the caller keeps the matrix and calls the
ladder once per leg**. Each leg is an independent ladder with its own gate,
closer and tier set, and the leg is the unit that fails over. This is not a
proposal — it is running today in `4alvit/esphome-ble-sensor-patterns`
(8 legs × 1 version, 76 check runs on one commit, all green), and it is
prototyped in `victron-venus/inverter-climate` below.

### 3.2 Per-job ladder calls

A pipeline of several jobs becomes a pipeline of several ladders. Each call
keeps its own `gate-name`, so each job keeps its own check name, and each job
gets its own failover chain. This is prototyped in `open-ott-play/ottplay-swop`
below.

It is not free. A job's steps split into three kinds, and only the first two
survive a swap unchanged:

| Step kind | Survives? | Why |
| --- | --- | --- |
| shell steps (`run:`) | yes, verbatim in `suite-command` | that is what the suite command is |
| `actions/setup-{python,node,go,uv}` | yes, as ladder inputs | the ladder installs the same pinned actions |
| any other action (`setup-terraform`, `rust-toolchain`, `docker/buildx`, `trivy-action`, `codecov`, `upload/download-artifact`, caching) | no, unless reproduced in `setup-command` or dropped | the ladder has no `with:` surface for them |

The third row is where a swap silently narrows a suite, and it is also where
the real cost lives: a pinned action reproduced as shell moves its checksum
verification and its cache into the repository's own script.
`hashicorp/setup-terraform`, `pnpm/action-setup`, `dtolnay/rust-toolchain`,
`Swatinem/rust-cache` and `codecov/codecov-action` are all in this class.

Two further costs are structural:

* **Artifact handoff becomes one-directional.** A tier can upload (measured:
  the `worker-validation` artifact in the prototype), but no tier can download.
  A downstream job that consumes an artifact must either keep its steps (the
  prototype's choice), or pass `suite-token` and fetch it inside the suite with
  `${{ github.run_id }}` interpolated into the command, or rebuild its input.
* **Every job gets its own gate budget.** `suite-timeout-minutes` bounds a tier,
  but the gate gives up after `queue-grace-minutes` (60) with `tier did not start
  within 60m` when no tier has passed and none is running, and fails at 150
  minutes otherwise. A job that used to fail in 20 minutes can now fail in 150.
* **The gate and the closer cost one control slot, not a work slot.** They name
  `CI_RUNNER_CONTROL_LABELS` (hosted compute when it is unset), so a repository
  with a control lane set spends a 100m/512Mi control Pod while it waits instead
  of one of the fleet's work slots — which is what made a gate and its own
  self-hosted tier wait for each other.

### 3.3 The ladder invoked from an existing gate job

This works only when the "gate" is a single validator, not an aggregator.

* *As a validator inside an aggregating gate* (the shape of
  `victron-venus/dbus-emporia-vue`: `quality-gate.yml` → `python-ci.yml` with one
  `Test` job): replace that job's body with the ladder call. The aggregator and
  its `CI gate` check are untouched; the inner check gains one segment. Adoptable.
* *As the aggregating gate itself*: impossible. The gate job must evaluate
  `needs` to prove that every validator passed; a `uses:` job has no steps and
  cannot evaluate anything. A ladder call replaces the aggregation, it does not
  perform it.

### 3.4 A macOS or Windows tier

A toolkit change, and one whose benefit is negative here.

The four tiers exist so that a job that cannot start on one provider starts on
another. For macOS there is no second provider: `macos-*` labels are
GitHub-hosted only, and the ladder already refuses hosted compute on private
repositories — the repos that would need macOS tiers
(`4alvit/room-inventory-ios`, `victron-venus/inverter-desktop`) are exactly the
ones with hosted-only platforms. `harden-runner` does support Windows and macOS
runners in audit mode since 2026-02, so the hardening step is not the blocker;
the missing second provider is. Building per-tier `runs-on` inputs would add a
`macos` / `windows` tier to a chain that can never fall over, and it would put
the gate, the closer and the tier-priority poll — all Linux jobs that read the
API — into a run where the only tier is a 10×-priced hosted macOS minute.

Experimental Apple-silicon self-hosted runners exist. Registering one is a
different decision with a different owner, and the ladder would still need the
per-tier inputs first. **Not adoptable today; the mechanism would be a new
input set, not a new caller shape.**

### 3.5 Not applicable: the job body is a workflow, a container, or a permission

Some jobs cannot be expressed as "run this command on a Linux runner". They are
listed separately from the repos, because no caller shape fixes them:

* **The job body is a reusable workflow.** `uses: …/python-ci.yml`, `…/go-ci.yml`,
  `…/typescript-ci.yml`. A suite command cannot call a reusable workflow —
  GitHub resolves `uses:` statically and does not accept an input as a ref.
  Adopting would mean reimplementing that workflow's steps inline, which for
  `go-ci.yml` means taking over `golangci-lint`, `govulncheck`, the coverage
  upload and the composite action that installs them. That is not a ladder
  migration; it is a rewrite of the toolkit's own contract in a consumer.
* **Container build or service dependency.** `docker build`, `docker/setup-buildx`,
  a compose stack, a network topology test. The private pool is required to have
  "no host/container runtime sockets" ([runners](RUNNERS.md)), so the tier that
  exists to rescue a starved job cannot run the suite at all: the retry would go
  red for a reason the pull request did not cause. The same applies to jobs
  whose point is the image itself (smoke test, provenance export, tag cleanup).
* **A permission the ladder cannot grant.** `security-events: write` for CodeQL,
  `id-token: write` for OIDC coverage and attestation. The ladder declares
  `contents: read` and `actions: write`; a caller cannot grant more than the
  called workflow declares, so these steps stay in their own jobs.
* **A platform Linux cannot provide.** macOS/Xcode jobs (`macos-26`,
  `xcode-27`), Windows packaging jobs, an arm64 leg
  (`ubuntu-24.04-arm`), a specific hosted image the job depends on
  (`ubuntu-26.04`).

## 4. Per-repository verdict

Required checks are read from each repository's rulesets, not from the workflow
text.

| Repository | Shape that blocks it | Required check | Verdict |
| --- | --- | --- | --- |
| `victron-venus/inverter-climate` | 3-leg Python matrix (+ CodeQL, container) | `CI gate` | **Adoptable — one ladder per leg.** Prototype #152. CodeQL and the container job stay. |
| `open-ott-play/ottplay-swop` | 3 chained jobs, artifact handoff | `CI gate`, `CodeQL` | **Adoptable — per-job ladders.** Prototype #168; the Terraform job stays because it consumes the artifact. |
| `victron-venus/inverter-dashboard-vue` | 5 jobs; browser acceptance is a reusable workflow | `CI gate`, `CodeQL`, `SonarCloud Code Analysis` | **Partly adoptable:** `lint`, `Unit Tests`, `Build Preview`, `HTTPS deployment profile` as four per-job ladders. Browser acceptance stays. Low value: these jobs are short and node-only. |
| `victron-venus/dbus-emporia-vue` | `quality-gate.yml` → local `python-ci.yml`, one `Test` job | `CI gate`, `CodeQL`, `SonarCloud Code Analysis` | **Adoptable, after one prerequisite — ladder as a validator.** The `codecov` step uses `use_oidc: true` and needs `id-token: write`, which the ladder cannot grant, so the coverage upload must move into its own job first. |
| `victron-venus/inverter-dashboard-go` | `ci` job delegates to `go-ci.yml`; integration job runs a compose stack | `CI gate`, `Trivy`, `CodeQL`, `SonarCloud Code Analysis` | **Not adoptable.** The suite is a reusable workflow, and its toolchain (`golangci-lint`, `govulncheck`) is installed by the toolkit's composite action. |
| `victron-venus/venus-os-observability` | `ci.yml` → `python-ci.yml`; separate `test.yml`, `lint.yml`, `docker.yml` | `CI gate`, `CodeQL`, `SonarCloud Code Analysis` | **Not adoptable.** Reusable-workflow suite, three independent entry points, one of them a Docker build. |
| `victron-venus/inverter-desktop` | 6 jobs across `ubuntu`, `macos-26-intel`, `windows-latest`; 18-step Rust+pnpm job | `cargo-deny`, `CI gate`, `CodeQL`, `SonarCloud Code Analysis` | **Not adoptable.** A 3-OS matrix, system packages, an MQTT fixture, worker payload builds and a Windows package lifecycle. |
| `victron-venus/inverter-gateway` | `test` builds an image, smoke-tests it and exports provenance | `CI gate`, `CodeQL`, `SonarCloud Code Analysis` | **Not adoptable.** Container build plus provenance; `dependency-audit` is a second job with its own tool. |
| `victron-venus/terraform-cloudflare-inverter-gateway` | `validate.yml`: select → provider scan → 16-shard unit tests → validate, with artifacts between all four | `CI gate`, `CodeQL`, `SonarCloud Code Analysis` | **Not adoptable.** Artifact edges in both directions, provider qualification, TLS profile, OpenTofu profile. |
| `4alvit/terraform-github-ha-homelab` | one job publishes the required check itself | `Terraform validation` | **Not adoptable.** A ladder call publishes `validate / Terraform validation`; the required context disappears and every PR blocks until the ruleset is edited. Also needs `ACTIONS_POLICY_TOKEN`, which the ladder cannot forward. |
| `4alvit/room-inventory-ios` | macOS/Xcode jobs (`macos-26`, `xcode-27`) | `CI gate` | **Not adoptable.** Linux tiers cannot host Xcode; the `recovery` job depends on a specific Xcode image. |
| `4alvit/k3s-self-healing` | `dependency-validation.yml` is already the ladder, hand-rolled | not readable (private repository, no rulesets) | **Not adoptable today.** Adopting would *lose* a tier: the hand-rolled chain includes a hosted tier, and the ladder skips hosted compute on private repositories. |
| `4alvit/dbus-service-template` | `quality-gate.yml` → `generate-test.yml`, three jobs with an artifact between them | `CI gate`, `CodeQL` | **Not adoptable as-is.** `test-generated` consumes `generate`'s artifact and runs `codecov`; the handoff cost lands on every migration of this shape. |
| `open-ott-play/ottplay-foss` | 11 jobs, an arm64 matrix leg, `ubuntu-26.04` pins, a 22-step artifact build | `CI gate` | **Not adoptable.** The `linux-playback-compat` matrix includes `ubuntu-24.04-arm`; no ladder tier is arm64. |

Counted: **0 adoptable as-is, 4 adoptable with a named mechanism, 10 not
adoptable.** The 10 are not a backlog: each names a property the ladder does not
have (a workflow as a suite, a container, a permission, a platform, a published
required name, or a provider the ladder deliberately withholds).

## 5. Prototypes

Both are one pull request each, both keep the required checks and every existing
check name, and both were read at their head rather than mid-run.

| Prototype | Mechanism | What it proves |
| --- | --- | --- |
| [`open-ott-play/ottplay-swop#168`](https://github.com/open-ott-play/ottplay-swop/pull/168) | per-job ladders for `Typecheck` and `Build`; `Terraform` untouched | two ladders in one run, each with its own gate name; an artifact uploaded by a tier is still the artifact the next job downloads |
| [`victron-venus/inverter-climate#152`](https://github.com/victron-venus/inverter-climate/pull/152) | one ladder per matrix leg, three interpreters | a matrix survives adoption; each leg publishes `Python 3.12` / `3.13` / `3.15`; the 3.12-only bundle artifact still lands |

### Measured at the head

| Prototype | Head | Published checks, as read from the API |
| --- | --- | --- |
| `ottplay-swop#168` | `aa71db2` | `check-0 / Typecheck / Typecheck`, `check-0 / Build / Build`, `check-0 / Terraform`, `CI gate`, `CodeQL` — all success; 22 jobs in the gate run |
| `inverter-climate#152` | `6b6b3b4` | `check-0 / Python 3.12 / Python 3.12`, `… 3.13 …`, `… 3.15 …`, `CI gate`, `CodeQL`, `Container build and offline CLI smoke test` — all success; 27 jobs in the gate run |

Two properties are proven rather than argued:

* **The artifact crosses the boundary.** `worker-validation` (10 868 bytes) was
  uploaded by whichever tier ran `Build`, and the unchanged `Terraform` job
  downloaded it and passed: `check-0 / Terraform` success.
* **A leg-specific artifact survives a matrix.** The 3.12 leg published
  `inverter-climate-venus` (745 941 bytes) from inside the ladder; the 3.13 and
  3.15 legs published nothing, because `artifact-name` evaluated empty.

Both pin `runner-ladder.yml@e7396c5` (`v0.1.20-beta.26`). The pin is part of the
finding. In this fleet's checkouts, 33 of the 36 ladder references pin
`a1cdada` (`v0.1.20-beta.4`) and 3 pin `5c95cb30c` (`v0.1.20-beta.22`); the
closer only refuses to cancel a run that holds other unfinished jobs from #689,
which is `beta.22`. **Multi-ladder adoption on `beta.4` is unsafe** — a starved
tier in one ladder can force-cancel the run that also holds the other ladders
and the caller's other jobs.

## 6. Cost per adoptable shape

### One ladder per matrix leg

* **Caller:** `strategy.matrix` stays; the job body becomes the call; the
  `gate-name` and `python-version` inputs take the matrix value; the leg's steps
  move into `suite-command`; a leg-specific artifact becomes a conditional
  `artifact-name`. `permissions: actions: write` moves to the top level of the
  calling workflow.
* **New failure modes:** N ladders per run means N × 3 tier jobs and N gates;
  each leg has its own 150-minute worst case, so a full run's slowest path grows
  with the number of legs; a leg whose name does not carry the matrix value
  publishes a colliding check name.
* **Ladder change:** none. Already in production.

### Per-job ladders

* **Caller:** every job body becomes a call; non-shell actions must be reproduced
  in `setup-command` or the job stays as it is; artifact consumers need
  `suite-token` and an interpolated `${{ github.run_id }}`, or must rebuild their
  input; `permissions: actions: write` at the top level.
* **New failure modes:** cross-job cache loss (`setup-node`'s `cache: npm`,
  `rust-cache`); one extra check-name segment per job; a job's 20-minute budget
  becomes a 150-minute gate budget; the closer must be the #689 revision or the
  run's other jobs are at risk.
* **Ladder change:** optional, and separate from any migration — an
  `artifact-download` input, or a documented `suite-token` + `run_id` recipe.
  Neither is required for the prototype, which keeps its artifact consumer.

### Ladder as a validator inside an aggregating gate

* **Caller:** the validator workflow's single job body becomes the call; the
  aggregator's name list and `needs` are untouched.
* **New failure modes:** the same extra segment; steps that need a permission the
  ladder does not declare (`id-token`, `security-events`) must stay in their own
  job or the migration blocks.
* **Ladder change:** none.

### What the ladder would need, and who decides

These are toolkit changes, not consumer changes, and this document proposes none
of them:

1. **A revision that a consumer can adopt for multi-job shapes** — the #689
   closer guard is on `channel/beta`, while 33 of the 36 consumer references in
   this fleet still pin `beta.4`. A re-pin wave is a release decision, and the
   first step of any multi-job migration.
2. **Artifact download inside a tier** (or the documented token recipe), if
   chained pipelines are to move as a whole rather than one job at a time.
3. **Per-tier `runs-on` / OS inputs**, if macOS or Windows is ever wanted. The
   provider arithmetic says it will not pay for itself.
4. **A hosted opt-in for private repositories**, if `k3s-self-healing` is to
   adopt without losing its hosted tier.

## 7. Recommendation

Migrate **one ladder per matrix leg** next — `victron-venus/inverter-climate`,
then the same shape wherever else a matrix holds the only required gate. It is
the only mechanism that needed no toolkit change, it is already proven in
production by `esphome-ble-sensor-patterns`, and it converts a queued leg from a
blocked pull request into a retry on another provider.

After that, per-job ladders are worth it for pipelines whose jobs are shell and
node only; they are not worth it for pipelines that build containers, hold an
artifact chain, or need a permission the ladder cannot grant. And no consumer
should adopt either multi-ladder shape until the ladder pin passes #689.

## 8. How this was measured

* Ladder constraints: read from `.github/workflows/runner-ladder.yml` at
  `e7396c5`; `queue-grace-minutes`, `hosted-priority-minutes`, the tier
  `continue-on-error` and the artifact inputs were read, not assumed.
* Naming: check runs read with `GET /repos/{owner}/{repo}/commits/{sha}/check-runs`
  for `4alvit/fastapi-mqtt-gateway` (nested call), `4alvit/esphome-ble-sensor-patterns`
  (matrix call, 76 runs), `4alvit/terraform-oracle-oci` (top-level call).
* Required checks: `GET /repos/{owner}/{repo}/rulesets` per repository. Private
  repositories without rulesets are recorded as having none readable.
* Shapes: each repository's `.github/workflows` parsed for jobs, `uses:` bodies,
  `strategy.matrix`, artifact edges and `runs-on` values.
* Prototype verification: the PR head's check runs, after the run completed.
