# Changelog

## [0.1.21] - Unreleased

### Added

- oci: the pinned scanner database refreshes itself on a schedule before its review deadline. `.github/workflows/scanner-database-refresh.yml` runs daily and by dispatch, resolves the moving `:2` digest, validates the downloaded database with the lock's own bounds, scans the locked native closure under the old and new databases with `--skip-db-update`, and opens a signed pull request only when the candidate adds no HIGH or CRITICAL finding; a candidate that adds one opens an issue naming the findings and the review they need. `SCANNER_DB_REVIEW_LEAD`, the severity table, the every-HIGH-blocks rule and `--skip-db-update` are unchanged.

### Changed

- release validation: a leg no runner was placed on is unevaluated on every channel, not only beta (#1021)
- browser gate: a leg no runner was placed on is unevaluated, not a failed browser check (#1011)
- release: a signing build still runs when the proof stands the quality gate down (#1011)
- docs: repoint current examples to rewritten commits (#1004)
- ci: render the toolkit pin at 20b6abe6 (#1003)
- ci: render the toolkit pin at 20b6abe6 (#1002)
- render the required-gate cancellation test from the aggregate's always set (#1001)
- ci: render the toolkit pin at aba06b77 (#1000)
- auto-merge: an absence is an absence, and the merger stops holding a merge on one (#996)
- guard: render the agent-configuration guard into trees with no release policy (#994)
- renderer: declare rendered maintained files in the tree's source inventory (#999)

### Fixed

- oci: the pinned scanner database moves to the 2026-12-31 dump and its review deadline moves with it. The scheduled refresh resolved `:2` to `sha256:29f8f63ce59dc4de4f49908dba808b1321ed9a61616200b20e5fc9897fe9fb83` (`trivy.db` `8fc6aee6ac06632189d18e6b1a30ded7aec23b5baca0c7223c8a9976ed11a135`, published 2026-12-31T07:08:14.143578721Z, next update 2027-01-01T07:08:14.1435781Z), scanned the locked native closure under both databases with `--skip-db-update`, and adds and removes no finding; the next review deadline is 2027-01-08T07:08Z.
- converge: a tree already at the target reports the lane its credential could not verify instead of dropping the note on the no-op path, so the wave's summary counts the unproven lanes of a settled estate
- oci: the pinned scanner database moves to the 2026-12-29 dump and the 32 new HIGH kernel advisories are the thirteenth review batch. The finite policy grows from 1031 to 1063; the package, its inventories and the exported conntrack boundary are unchanged, and the next deadline is 2027-01-06T13:11Z. Run 52557731530 scanned the locked amd64 closure under the candidate database, which adds 32 unfixed `linux-libc-dev 6.8.0-163.163` advisories, and qualification run 52766909917 re-observed them on both architectures; their CVEProject records and 144 referenced stable patches are SHA-256 bound, and no affected path is a packaged or exported header.
- oci: the pinned scanner database moves to the 2026-12-26 dump, the native closure moves to linux-libc-dev 6.8.0-163.163 and glibc 2.39-0ubuntu8.14, and the 44 new kernel advisories are the twelfth review batch. The 2026-12-23 lock's deadline arrived at 2026-12-26T13:12Z and `build_oci_tools.py validate` refused every tree that carried it; the new dump reports 313 reviewed advisories fixed in 6.8.0-163.163, so the closure moved to snapshot 20261226T000000Z, and the 44 unfixed advisories were reviewed on their CVEProject records and 216 referenced stable patches. The finite policy grows from 987 to 1031 and the next deadline is 2027-01-03T19:10Z.

### Upgrade

TODO(release-owner)

### Security

TODO(release-owner)

## [0.1.20] - 2026-12-23

Each entry is one line; the measurements, run ids and designs behind them are in [docs/changelog-details/0.1.20.md](docs/changelog-details/0.1.20.md).

### Added

- guard: the agent-configuration guard reaches the trees that carry no `.release-policy.json`. The hooks, the installer, the checker, the name list and the `.gitignore` block are the part of a render a policy cannot change, so `install_release.py <directory> --agent-guard-only` renders them alone for a tree that publishes nothing, `--vendored-check --check` judges them there instead of reporting nothing to compare, and the pin wave renders and re-proves them on every pass; both paths call `agent_guard_files`, and a test asserts the guard-only set is byte for byte the subset a policy render writes. A `.githooks/pre-commit` the tree wrote itself is withheld and named rather than replaced, because the toolkit's hook does not carry the secrets scan those trees run. The CI job is not delivered there: a policy-less tree renders no gate for it to run in.
- commit: a tree is refused a commit its push would fail, by two rendered hooks and one installer. `install_release.py` writes `.githooks/commit-msg` and `.githooks/pre-commit` from templates, `--check` refuses a hook that drifted, and `bash scripts/install-hooks.sh` points a clone at them; the message hook refuses a `Co-authored-by:` trailer or a tool attribution line (a pre-commit hook cannot: the trailer is appended while the commit is created), and the content hook invokes the tree's own checkers in CI's order — `workflow_contracts.py`, `actionlint_compat.py`, `check_locked_dependencies.py`, `cargo metadata --locked` per changed workspace, ruff/gofmt/cargo fmt/terraform fmt/biome on changed files, `install_release.py --check` when a rendered file moved, and the inventory contract when a file is added — naming every check it could not run rather than passing for it. 0.55 s on an ordinary commit, 1.5 s when a rendered file moved.
- runners: one registry declares every runner selection, and the workflows that carried a copy are written from it. `scripts/runner_selection.py` gains `SELECTIONS`, `LANE_SELECTIONS` and `undeclared()`: the ten workflows the profile renderer did not own — the ladder's gate, closer, preflight and rungs, the budget publisher, the automation lanes, the control lane and the ESP installer — are rendered from the same declaration as the other sixteen, `--check` names a workflow that differs from its declaration or an expression no declaration produces, and `tests/test_runner_selection_contract.py` reads the workflow tree rather than a list of names, so a workflow added later is covered the moment it carries an expression. Every rendered file is byte-identical and all 92 selections resolve to the same labels over 31 scenarios before and after.
- release: the authored version moves past a published base for the whole estate, once a day and on demand. `scripts/bump_released_versions.py` opens a `## [X.Y.Z] - Unreleased` cycle only when the base's release exists and is not a prerelease, takes the number from `scripts/release.py prepare-version --bump next-patch` and the date from the release API's `published_at`, carries the `automerge` label and nothing else, and refreshes its own open bump or opens nothing; `.github/workflows/post-release-version-bump.yml` runs it on a schedule and by dispatch.
- release: a stable release refuses the placeholder a new cycle is opened with. `release_control.require_release_owner_notes`, asked by `_publish_prepared`, stops a stable release that still carries the release-owner placeholder before the draft tag exists, while nightly, beta and rc keep publishing the marker.
- release: a platform whose version lives in `key=value` entries is an owned field, not a hand edit. `versioning.files` gains `format: properties`, which rewrites exactly one entry (`major_version`/`minor_version`/`build_version`, `versionName`/`versionCode`) and preserves every other byte, refuses a duplicate, missing, whitespace-padded or escaped key, and arrives with the `major`, `minor` and `patch` identity projections; `scripts/release.py` resolves the base through the same adapter.
- runners: a tier whose image is measured not to carry a tool the suite declares is now refused before it is offered the work. `scripts/runner_capabilities.py` gains `MISSING_TOOLS` and the ladder gains `platform-tools`, so a suite stating `platform-tools: clang++` stands a tier measured without Clang down with `outcome=deferred`; only a measured absence refuses anything.
- runners: two more providers on the shared ladder, and the machinery that keeps them inside their free allowances. Sengi and Ubicloud join between Blacksmith and run.cloud, named by `CI_RUNNER_SENGI_LABELS`/`CI_RUNNER_SENGI_BUDGET` and `CI_RUNNER_UBICLOUD_LABELS`/`CI_RUNNER_UBICLOUD_BUDGET`, a budget never enables a tier, and the hosted tier now attempts hosted compute on a private repository while its budget is not `exhausted`.
- runners: `scripts/runner_budget.py` and the scheduled `runner-budget.yml` measure each allowance from GitHub's own job records, so no provider key and no provider usage endpoint is needed. Minutes are converted per provider, a 90% threshold writes `exhausted` at the organisation and every repository, a measurement never overrules a person, and a monthly reset restores every lever in a job with no dependency on the measurement.
- runners: a tier is now skipped when it provably cannot run the job, and Blacksmith is refused where it does not exist. `scripts/runner_capabilities.py` declares each tier's operating system, architectures, Docker daemon and largest class with the source of every fact, the ladder takes the job's platform once (`platform-os`, `platform-arch`, `platform-cores`, `platform-memory-gb`, `platform-docker`), and the ledger records the jobs the scheduler actually ran on each provider.
- runners: a tier whose label set names no runner is refused before a job exists. `ladder-preflight` stands on the control lane, compares every configured tier's label set with the registered runners and reports `refused` with the label set, so every tier and the gate wait on a job that always starts; a managed provider is left to its own budget and an unreadable inventory answers `unknown`, which attempts the tier.
- runners: `CI_RUNNER_BLACKSMITH_BUDGET` stands the monthly Blacksmith minutes down the way `CI_RUNNER_CLOUD_BUDGET` stands the run.cloud credit down. `exhausted` skips the tier by its own condition so the skip publishes a row instead of a refused job, the gate reads the same value and names it, and a budget never enables a tier.
- runners: a private repository never falls back to hosted compute. Every event outside the trusted boundary refuses the job with an empty selection instead of starting `ubuntu-latest` on a private repository, deliberately without redirecting to the private pool, and the shared ladder skips its hosted tier there.
- smoke: prove the pool a run landed on instead of asserting one node fact. The reusable `runner-smoke.yml`, rendered from `scripts/runner_smoke.py`, compares the placement labels with what the job measures about itself, holds each answered pool to its published contract (hosted, ARC, managed cloud, the `jit-` broker), fails on a label that names no pool or two, and states through `requires-docker` what a pool cannot prove about itself.
- runners: a shared `stuck-queue-closer.yml` that ends the run instead of letting it hang. It closes a run only when nothing else is running or waiting, the run is older than `grace-minutes`, the stalled state has lasted `settle-seconds` and every queued job matches the caller's `watch-jobs`; `dry-run` reports the same set, an unreadable run only warns, and it stands on the ladder gate's own lane.
- runners: the jobs that only assert take the lane that answers, not the lane that is busy. The aggregate gate, the ladder's gate and the closer resolve hosted compute first while the allowance lasts and fall back to the control lane once it is spent, so no assertion waits on a work slot.
- runners: a tier that ran the suite and failed decides the verdict, and the ladder stops walking to find it again. A `Run suite` step that completed under a failed job is the verdict and a skipped one is not, so a failure on any tier turns the gate red naming that tier while a tier behind it stands down with `outcome=deferred`.
- runners: the hosted fallback reads the allowance instead of naming a label. `runner_tiers.hosted_term()` is the one place a hosted label is named and reads `CI_HOSTED_RUNNERS_ENABLED`, `CI_RUNNER_HOSTED_BUDGET` and its `CI_HOSTED_BUDGET` alias; a spent allowance on a private repository continues to the self-hosted tier and ends on `hosted-budget-exhausted` where no pool exists.
- renderer: an ancestry check that cannot see is no longer reported as "not an ancestor". `--record-revision` now separates exit 1 (not an ancestor) from exit 3 (`unknown`: it completes the history with `git fetch --unshallow`, then asks GitHub's compare API), and the converger carries `unknown` as `unproven`, which holds its tracking issue open without failing the tree.
- contracts: a workflow that runs when a pull request closes is not a pull-request validator. The gate reads the trigger document, so a `pull_request` workflow whose types are only closing types is exempt, one that also names `opened` or `synchronize` is a validator again, and a bare `pull_request:` is unchanged.
- caches: a pull request stops writing a second copy of the module tree, and a closed pull request's copy is deleted. `actions/setup-go` restores on every run and saves only off a pull request and only when the restore missed, keyed by a `go.sum` fingerprint, and `.github/workflows/cache-prune.yml` runs `scripts/prune_pull_request_caches.sh` on `pull_request: closed`; the cap is not raised.
- budget: the month's measurement survives an evicted cache, and is read without an API call. It is published to the ledger branch beside the ledger and read back with a `git fetch`, `runner_budget.py cache-resume` keeps whichever copy states the later `written_at`, the ledger publish goes through `--input` rather than a command argument, and only a 404 creates the branch.
- converge: the wave asks the estate's own auto-merge path to carry it. The converger writes the `automerge` label when it opens or updates a render pull request, a label the token may not write is carried in the run's report instead of failing the wave, and `auto-merge.yml` still merges only on every required context green with no admin bypass.
- audit: every open red is re-read and named as the tree's or the environment's. `scripts/audit_open_reds.py` reads the branch's ruleset, the run's jobs for a job queued with an empty `runner_name`, the same context at the base commit and the head, classifies each pull request `own-red`, `absent-context`, `starved`, `cancelled`, `inherited`, `pending`, `green` or `no-gate`, calls an unreadable gate `gate unknown` and fails rather than under-reporting; `.github/workflows/red-audit.yml` runs it twice a day on `contents: read`.
- auto-merge: a request is not a merge, and the run says which check is holding it. A request ends merged, or green on an observed `MERGED`, or red naming every remaining non-passing check and every required context with no check run on the head, with a queued job that has no runner named at once and `native-settle-minutes` (default 15) bounding the wait.
- runners: the closer ends a run whose sibling ladder is starved too. Another ladder's **queued** tier now counts as starved rather than as work in progress, while a tier that started is still work it must not interrupt, so a run whose every leg queues on labels no runner serves is closed instead of hanging with its `CI gate` never created.
- converge: the pin follows a promotion, not every commit. `toolkit-pin-converge.yml` targets the commit `channel/<name>` names, resolved before the checkout and named in the run's summary, refuses a channel that does not exist or cannot be read, and records `channel` beside `revision` (`--render-channel`), so a record without a channel reads as not yet re-rendered.
- drift gate: every mode that declares the check gets it, and every carrier can say where its pin lives. `render()` writes `toolkit-drift.yml` whenever the policy declares it, a `self-hosted` consumer gets the canonical job with its own triggers on the control lane, the gate reads `versioning`, else `provenance`, else the vendored lock's `source_sha` and refuses a lock naming two revisions, and a tree with no policy is reported rather than raising.
- renderer: the consumer's pinned-source digest table is written from the bytes this renderer vendored, and `--check` names it. For every table under `.github/scripts/` whose `SOURCE_PATH` names a rendered workflow, `scripts/vendor_workflows.py` records each pinned revision from `git show <revision>:<path>`, keeps every older entry, records the newest first, refuses a table it cannot read, and names the file, revision and digest `--check` would write.
- renderer: a consumer file that names an older revision is refused, and a bundle name split across Python literals counts. Generation and `--check` read the strings the consumer's own workflows, `.github/scripts/**` and `scripts/**` actually evaluate, and refuse a bundle this render does not write or a toolkit revision this tree does not pin.
- drift gate: the vendored bundles are compared on the pull request that moves the pin. `toolkit-drift.yml` ends with a `vendor_workflows.py --check` step beside `--vendored-check --check`, running where a lock exists and saying why a remotely pinned repository has nothing to compare; the toolkit's own copy of the gate does not carry the step.
- budget: the reach probe judges a personal account by what it can do. It creates and deletes its namespaced probe variable in one of the account's own repositories to prove the write, and warns only when a read is refused or a write fails.
- budget: the ledger is published, and a step can no longer name a script that is not there. The step runs `scripts/publish_runner_budget_ledger.sh` instead of a path this repository never had, and a test fails when any `bash <script>` a workflow names is not in the repository.
- budget: every pass states what its token governs before it measures. A `reach` job runs first and reports, per account, the owner endpoint's and variables listing's status and whether a write is permitted, proved by a probe variable that is never a lever; an account it cannot govern is a warning, and the job is `continue-on-error`.
- budget: a lever this token cannot read is reported, not guessed. A pass records each unread lever with its variable and reason, measures the month anyway, plans nothing for that provider, lists the unread levers in the job summary, and never writes over a value it could not read.
- budget: a lever that disagrees with the measurement is reported, not silently restored. A provider whose lever already reads `exhausted` under the threshold records a `held` decision naming the spend, the percentage and the lever it found, and writes nothing.
- runners: the gate's account names every reason a tier never started, and the hosted tier names the platform it could not serve. The gate evaluates each tier's own capability expression, rendered from `scripts/runner_capabilities.py` with a test refusing drift, and joins every applicable reason with a semicolon.
- versions: a sanctioned way to build a single-source tree outside a release. `version_state.py materialize` writes the authored base over every proven placeholder, refuses a tree that already carries a release, leaves counters alone and writes no `.release-inputs.json`; `version_fixture.materialized_inputs` delegates to it, so a fixture and a build stamp cannot disagree.
- renderer: leave a workflow the consumer's release policy pins where the policy puts it. A remote reference a `.release-policy.json` pins at its own revision is left exactly as written, a reference that names another revision is refused, and a vendored copy of one is refused (`Policy-pinned workflow must stay remote at its policy revision`).
- renderer: adopt a tree that has never carried a lock, from the calls its own callers already name. `scripts/vendor_workflows.py --adopt` reads each caller's own pin, renders every bundle at that revision, writes the lock from that render, replaces a hand-edited bundle with its pinned source and names it as replaced, declares a borrowed `toolkit-` prefix file in the lock's `local` map, and writes nothing until every reference resolves and deletes nothing.

### Fixed

- auto-merge: an absence is read as an absence, and the merger no longer holds a merge on a check that published nothing. A check closed `cancelled` whose own job record shows no `runner_name` and no step - or an outside provider that closed its own analysis and owns no run here - is named and carried past, while every published `FAILURE`, `ERROR`, `TIMED_OUT`, `ACTION_REQUIRED`, `STALE` and `STARTUP_FAILURE` still blocks and a head whose every check is an absence still merges on nothing. The run behind an absence is asked to run again for the record's sake, `--failed` falling back to the whole run when the cancelled attempt recorded no failed job, bounded by the same per-run attempt count and pass budget. 18 of the 38 default-branch reds on 2026-12-23 were this shape - SonarCloud cancelled on head after head since 2026-12-22T18:44Z - and each one held its tree's merge for no verdict.
- renderer: a render declares the maintained files it writes in the tree's source inventory. The six scripts and tests the drift wave rendered were tracked but absent from `source-files.json`, so the consumer's source-inventory contract failed; a consumer render now merges the rendered paths under `scripts/`, `tests/`, `fuzz/`, `.github/release-tests/`, `.github/workflow-tests/` and `.github/fuzz.json` into the existing list, and `--check` reports a missing entry as drift.
- release: the release-owner placeholder is refused as a line of its own, not as a substring. `require_release_owner_notes` matched `TODO(release-owner)` anywhere in the body, so `v0.1.20-rc.4` was refused as a stable because its changelog carried a sentence describing the guard; the check is now a whole line, and a body that names the marker in prose passes while a section left unwritten refuses.
- release: a source run GitHub concludes `failure` because a worker nobody placed was cancelled is read as its own gates' verdict. `validate_run` keeps the run's conclusion authoritative where it succeeded and, where it did not, reads the run's jobs: every job that took a step must have succeeded, each job with no runner and no step is named, unreadable or ambiguous evidence refuses, and `prepare` states `source run <id> published with N unevaluated job(s): …` in its summary, exports it as `source_unevaluated`, and the promoted chain repeats it in the release body beside the gate's own line.
- oci: the pinned scanner database moves to the 2026-12-23 dump and its review deadline moves with it. The 2026-12-20 lock's deadline arrived at 2026-12-23T13:09Z and `build_oci_tools.py validate` refused every tree that carried it, regardless of what the change touched; the new pin is scanned by both native lanes with `--skip-db-update`, it reports no HIGH or CRITICAL the 987 reviewed records do not already cover, and the next deadline is 2026-12-31T13:12Z.
- gate: a validator is a container of jobs, and the absence of a runner belongs to the job that had none. `quality-gate.yml`'s rendered aggregate and `scripts/unevaluated_legs.py` judge every job behind a validator on its own, so two hosted `macos-26` workers left in the queue no longer fail a validator whose other thirty-eight were placed and passed, and a job that took a step and did not succeed still fails its validator.
- release: the beta validation profile reads the absence of a runner as the absence of a
  runner, on the same three conditions as the channel gate. `scripts/unevaluated_legs.py`
  holds the reader, the name matching and the judgement once, `release_validation.check_results`
  records a validator that settled `cancelled`, `abandoned` or `timed_out` with `runner_name: ""`
  and no step as `unevaluated` and still refuses everything else, and the gate's step gains the
  run token, a job output and the summary line. The pipeline re-states that output through its
  own gate job so the publishing job can read it, and `release_versioned.candidate_provenance`
  writes `unevaluated: N (repo#job, …)` into the published release body beside its source and
  validation link, so an artefact that published past a leg nobody could run says what it did
  not check. The rendered `quality-gate.yml` keeps its own inline copy of the rule because its
  gate job has no checkout to import from; both carry their own contracts.
- gate: a leg no runner was ever placed on is recorded as `unevaluated` and counted, not refused, and a leg that ran still refuses. `check_promotion_checks.evaluated()` reads the job behind a `cancelled` or `timed_out` check: `runner_name: ""` with an empty step list is the absence of a runner, a step or a `failure` is a verdict, and an evidence it cannot tell apart refuses with what it could not distinguish. The rendered aggregate reads the run's own jobs, so a validator that ended `abandoned`, `cancelled` or `timed_out` with no runner passes instead of failing `CI gate`, and both surfaces publish `unevaluated: N (repo#job, …)` in the run summary, export it as `PROMOTION_UNEVALUATED`, and carry it on the channel tag's annotation. Measured at `6de791aa`: `checks / check-2 / … / Secret recovery (macos-26, 3.12|3.14)` settled `cancelled` with `runner_name: ""` after fifteen minutes queued, and `CI gate` failed only for that; `room-inventory-ios` at `8ebcaab3` recorded `abandoned` for the same shape after 59 minutes, while its sibling that ran eight steps stays a refusal.
- renderer: a bot lane is refused at render time when the profile it was rendered with is not the repository's visibility. `.release-policy.json` decides that profile, it is a copy of a fact GitHub owns, and four trees that went public on 2026-12-15 kept the private one: their `auto-approve.yml` and `auto-merge.yml` carried a job `if:` that requires `github.event.repository.private` and a `runner-labels` input that ends on `private-runner-not-configured`, so in a public repository the job was `skipped` on every event where it was not `startup_failure` — a lane that never started, which no rollup can show. `install_release.caller_lane_problems()` names both shapes and `require_callers_can_start()` refuses the render and its `--check`, in the file and job that carry them; `caller_lane_notes()` prints the one assumption no file can prove (a public `pull_request_target` lane starts only under an Actions event policy, blocked by default since 2026-12-02); and `converge_toolkit_pins.reconcile_visibility()` writes the profile from the census row, so the wave reads the repository instead of the copy. `converge_toolkit_pins.ensure_event_policy()` declares the other half, because `GET /repos/{o}/{r}/actions/policies` answers `total_count: 0` for every tree in the estate — including the ninety-nine public trees whose `pull_request_target` runs start today — so an allowance that is not a policy object is not recorded anywhere and nothing can observe it: the wave creates the policy for a public tree whose callers name the event, extends one that misses a caller, and names what it changed in the tree's own line. Across those four trees the seven days to 2026-12-23 hold 172 `startup_failure` runs and 444 `skipped` runs, and not one approval or merge.
- converge: a retargeted pin carries the version comment its new revision is. The wave rewrote the SHA and left the comment beside it, so `# v0.1.20-beta.187` would have sat beside a newer commit on the next run — `#957`'s defect (a comment claiming something the pin is not) with a version instead of a branch, written by our own automation. `source_revision.comment()` derives the answer instead of carrying the old one: the exact version tag on the target when it has one, else the tree's `SOURCE_VERSION`, and `retarget()` refuses a line whose comment it cannot derive, naming the file and the line, rather than writing a plausible string. A pin with no comment is left without one. Proven by running the wave over a scratch tree retargeted to a tagged and to an untagged revision and feeding the result to the pinned Renovate extractor: five toolkit pins, zero `unversioned-reference`, and `currentValue` equal to the derived version on every one.
- runners: the three automation sites still naming a hosted label now render from the shared ladder. `red-audit`'s audit and `toolkit-pin-converge`'s converge and summary take the `automation` profile, `esp-web-installer`'s build and deploy take the `release` profile, and `release-probe` — the pre-`#892` chain declared in #959 and carried by nothing else — is gone: a private repository whose month is spent reaches its own pool through `CI_RUNNER_LABELS` and, with no pool, ends on `hosted-budget-exhausted` instead of billing minutes it does not have. The ladder's control jobs and the budget publisher stay on hosted, because they are the jobs that measure the allowance.
- release: a channel profile adds validators, it does not replace them. `release-quality-gate.yml` no longer wraps the default `check-*`/`coverage-*` jobs in `inputs.channel != 'beta'`, `release_validation.expected_results` requires them on every channel, `validate_release_baseline` refuses a profile that alters one, and beta therefore proves at least what the mainline proves.
- gate: a validator answers the branch, not only the change. A `release` pipeline runs its validators on every scoped-in push, not only when preparation found a release to cut, so a merge that lands while a cycle is closed publishes a verdict on the tree it landed in instead of nothing.
- drift: a `self-hosted` consumer's rendered vendor drift check runs on a push to its default branch as well as on a pull request. That mode renders no gate and no release pipeline to ask the branch question later, so the check was the only place `main` could be answered and it never was. `tests/test_default_branch_validation.py` derives every rendered reporting workflow from what it does and asserts each one is reachable from a default-branch push.
- converge: a file that names the digest table is not a digest table. The classifier is now the assignment at line start (`DIGEST_TABLE_ASSIGNMENT`), so the renderer's own module that names the map inside a string is moved by substitution while a file that assigns the map but whose block does not read is still refused by name.
- gate: the dependency updater observes the estate, so its run is not evidence about the commit a promotion moves. `WORKFLOW_CLASSIFICATION` names `renovate.yml` `NOT_PAYLOAD` with its own reason, so the gate excludes it as it excludes the runner budget, the behind-head updater and the red audit; nothing about what refuses changed.
- contracts: the reader asks only the CI model a policy declares, and every refusal names the file, the key and the expected shape. `workflow_contracts.validate()` reads `single_entry_ci`: with it the validation workflows are the gate's callees, without it they are the entry points the repository registers itself, nothing universal is relaxed in either mode, `validate()` returns what it read, and a workflow reached through `uses:` still has to declare `workflow_call`.
- auto-merge: the transport double that proves the merger is delivered with it, and the pairing is derived rather than listed. `tests/test_merger_transport_pairing.py` reads every `gh` and `gh_api_optional` call out of the pinned merger, refuses any the transport has no rule for, and drives the merger against that transport twice — a spent hourly budget that must end at the budget gate and an ample one that must reach the first observation — so the `rate_limit` read the reviewed merger makes before it observes a candidate is answered by the render's own double. A consumer whose tree calls the merger receives the same file as `.github/workflow-tests/test_merger_transport_pairing.py`, where the rendered `CI configuration contracts` job runs it.
- source package: a shipped document must ship the file it links by relative path, and that is now refused in the always-run inventory step. `toolkit_source.inventory()` reads every link a shipped document declares through `check_docs.declared_links()` and refuses a relative target the manifest does not carry, naming the document and the target; an absolute link stays the declared exception, which is how a document is kept out of the package on purpose.
- renderer: a pinned-workflow digest is derived from the revision it names, and a table is never written by moving a key. Each entry is derived with `git show <revision>:<path>`, the tree's own pinned revision is recorded whether the render vendored it or the tree calls it remotely, a revision the checkout cannot produce keeps the digest it recorded, two digests under one unreadable revision are refused, and `converge_toolkit_pins.retarget` records the target's derived digest instead of moving keys.
- release: a refusal is reported, not a failed run. `blocking_of` holds only the states in which the pass did not do its job, `attention_of` carries the refusals into the run summary and the tracking issue, and a cycle that opens with no quoted subject says so in its pull request instead of quoting zero.
- scanner database: the pinned `trivy_db` moves to the 2026-12-20 `:2`, and the six advisories that refresh raises stop blocking every gate. The new pin is `sha256:c74f4ff4…` with its review deadline moved to 2026-12-28T13:09Z, the six `linux-libc-dev` KVM advisories were reviewed on their own CVE records and referenced patches against the exported header inventory and recorded as the eleventh review unit in `header-cve-evidence.json`, and `SCANNER_DB_REVIEW_LEAD`, the severity table and the every-HIGH-blocks rule are untouched.
- release: a publication that fails before its release object exists no longer spends the version. The tag is written once the draft exists and carries the verified asset set, a later failure removes the tag only while the ref still names this attempt's source, `claim_version` adopts an orphan tag that names the same source commit and finishes an unpublished draft, and every refusal names the state it found.
- review request: a request that could not be delivered is reported, never a verdict on the pull request. `coderabbit-review-reusable.yml` reports a refusal as one escaped `::warning::` naming the account it could not ask as and the reason and exits 0, with a skip and a delivered request as `::notice::` lines; every guard stays, no write changes, and the request is still a comment as `californiantiramisu`.
- fixtures: the base-read fixture proves its defect without shipping one. The published `.github/release-tests/fixtures/base_reads/` carries the clean consumer tree only, `tests/test_check_base_reads.py` writes both negatives into the temporary copy it makes, `retired_fixtures` deletes what a render no longer publishes, and the walk refuses a symlink anywhere in the fixture path.
- renderer: the published runtime arrives with the suite that proves it. `check_base_reads.py`, `release_proven_head.py` and `actionlint_compat.py` now render with their suites, `tests/fixtures/base_reads` travels with the contract that is its fixture, and `test_release_proven_head`'s shipped-workflow cases skip on a pipeline that never opted into the proof job.
- async_process: the process contracts wait for their condition instead of a wall clock. Each case starts its deadline once the condition it is about holds, the selector case drives the empty-selector state directly and counts the waits, and the two output-limit fixtures keep their whole-run 5 s hang limit.
- fuzz: the rendered consumer contract no longer arrives without the annotations a consumer's own scan needs. `import subprocess` carries `# nosec B404` naming the rule and why it is not a finding, the two credential-shaped findings are removed rather than exempted, the contract's assertions are unchanged, and `.template` sources stay out of this repository's own analysis.
- promotion gate: a caller's string is a path component, never a command-line word. Every value is matched with `fullmatch` against the shape of the path component it becomes and refused by name otherwise, and the reads are HTTP requests to `GITHUB_API_URL` with `Link` pagination instead of a subprocess, which removes the two `# nosec` exemptions on `subprocess.run`.
- recovery pipeline: a stage that exits while the last bytes move is a failure, not a pass. `pump()` reads the children's status once more after the loop, where the exit code that landed during the final drain is the one thing left to decide.
- renderer: the vendored GitHub CLI release lock is formatted the way a JavaScript consumer's formatter prints it. `.github/gh/release.json` is written at two-space indentation, which Biome prints unchanged, so no value, key or order moved, and `.github/containers/runner-artifacts.json` records the digest that moves with it.
- signer: the reviewed Cosign module lock moves past two HIGH `golang.org/x/net` findings, and the release pipeline can publish again. The lock selects x/net v0.64.0 and moves rekor to v1.6.6 rather than the deprecated `openpgp` module, `actions/setup-go/tools/golangci-v1/go.mod` and `tools/scorecard-scan/go.mod` move with it, the go-jose pin follows to v4.1.9, and the scan keeps the same severities, scanners and exit code.
- budget: the pass ceiling is divided between the accounts it measures, so a pass advances all of them instead of only the first. `--api-budget` is a pass ceiling split equally across the accounts (`account_budget`), each account's spend is counted from its own start, and a share below the reserve is raised to it.
- source archive: the archive states the revision it was built from, so a render taken inside one can record where it came from. `toolkit_source.py` writes `SOURCE_REVISION` beside `SOURCE_VERSION` from the checkout it packaged, acceptance compares it with that checkout's own commit, `scripts/source_revision.py` owns both sides, and `toolkit_revision()` prefers a checkout's own commit and falls back to the stated one.
- budget: the monthly pass converges, and an unread run is no longer read as a zero. Every verdict carries `unread`, `unread_runs` and the `upper` bound with a per-account `coverage` block and a `figure` whose `basis` is the provider's count where one exists, the backfill is ordered stably and resumed from a cursor beside the per-run costs (`cache` schema 4), `--max-runs` (now 4,000) records `truncated_repositories`, and a figure that disagrees while runs are unread is `floor` rather than an error.
- oci: the native closure is derived from the image, so one lock satisfies either hosted-image rotation. The closure is the packages that pin a closure version exactly, intersected with what the `actions/runner-images` toolset files, readmes and setup scripts say the image installs — four packages on ARM64, eight on AMD64 including the 32-bit multilib and clang runtimes — both locks own them on `20261216T000000Z`, and the install command was replayed on hosts shaped like the image on both rotations.
- docs: the documented-sample format check asks the interpreter for its formatter, not PATH. The lookup asks `sys.executable -m ruff` first, then PATH, and says the check did not run and names `requirements-generator.txt` when neither has one; the assertion is unchanged.
- fuzz: a preflight reports what actually failed, and runs where it cannot be sandboxed. The builder probes `sudo -n unshare --net` and then an unprivileged `unshare --net --map-root-user`, runs the command with the environment scrubbed and no namespace and says so where neither is permitted, refuses to start a release-mode campaign without a sandbox, and raises `Fuzz sandbox could not be entered` instead of a dependency verdict.
- runners: the rendered quality gate asks for the control lane instead of the work lane. `runner_selection.metadata_labels()` asks `CI_RUNNER_CONTROL_LABELS` first, then the metadata variables, then hosted compute, and the metadata role is no longer pool-eligible, so a gate cannot take the work slot its own run needs.
- drift gate: both rendered variants stand on the control lane, not only the standalone one. The lane lives in the canonical `docs/examples/toolkit-drift.yml` (`CI_RUNNER_CONTROL_LABELS`, hosted `ubuntu-24.04` when unset), so both variants carry it byte for byte and the standalone rewrite changes only the triggers.
- runners: the hosted rung declares the class the job's repository actually gets. `PRIVATE_CLASS = {"github-hosted": (2, 8)}` sits beside the public 4 vCPU / 16 GiB, the rendered condition carries both keyed on `github.event.repository.private`, the refusal states both classes, and the placement proof prints the memory and CPU model it landed on.
- budget: a Ubicloud label is priced at the class the account bills, not at the class its name suggests. The weights become the premium rate, the invoice read prices each line from the rate the line reports (`resource_family`, and the dearer of `cost / amount` and the table) with the rate and its source in `detail.rates`, and the cache schema moves with the arithmetic.
- runners: a capability ceiling is what the lit label serves, not what the provider's catalogue holds. `LIT_LABELS` records the label each tier is placed by and derives the ceiling from it, a test refuses a ceiling that is not the maximum of the lit labels, and the gate carries the same sentences in `CAPABILITY_LIMITS` rendered from that table.
- release: publish the module the `proven` job runs, and refuse a render that names a script it does not deliver. `scripts/release_proven_head.py` is published with the versioned runtime it belongs to, and `install_release.py` reads every `python3 scripts/<name>.py` a rendered workflow runs and refuses a module it neither publishes nor finds in the checkout (`Generated workflow calls an unpublished script`).
- runner ladder: a tier that stood aside records `deferred` and stays green. The record step exits 0 with the notice `an earlier tier already passed, so this tier did not run the suite`, a failed suite and a suite that never ran still exit 1, and the gate reads each tier's own `Run suite (<tier>)` step so a stand-aside is never reported as `succeeded on <tier>`.
- versions: the base-read contract reads the planner's command line, not only its Python calls. `scripts/check_base_reads.py` recognises `version_plan.py check-base`, the deprecated `--check-base`, `-m version_plan`, a wrapper path and the `sync` sibling, and flags a command line even in a file that consults `version_state`; `tests/fixtures/base_reads/legacy-cli/` is the consumer from the incident.
- runner ladder: the gate and the closer wait on a control lane, and a wait that never ends is reported instead of hanging. They name `CI_RUNNER_CONTROL_LABELS` and hosted compute when it is unset, never the private pool, and the gate gives up after `queue-grace-minutes` reporting `tier did not start within 60m` with the labels GitHub recorded on the starved job and whether a runner ever registered on them.
- runners: a refused job names why, instead of resolving to an empty label list. Both sites resolve to a label no runner carries — `private-runner-not-configured`, `untrusted-event-refused`, `hosted-runners-disabled` — because an empty selection is claimed by any self-hosted fleet, and the order of the real fallbacks is unchanged.
- runners: a matrix row that names a concrete image keeps it, pool labels or not. `_browser_matrix_selection`'s guard covers the whole chain instead of its first term, so a Windows or macOS row no longer resolves onto the Linux pool, and `typescript-ci.yml` is re-rendered from the corrected resolver.
- strict tls: accept any OpenSSL major from 3 up, so a newer runtime keeps its profile instead of losing it. The gate parses the advertised major version and refuses LibreSSL, BoringSSL and OpenSSL 1 or 2 by name; no security setting changed, and the suite requires an OpenSSL 3 and an OpenSSL 4 runtime to be accepted.
- runner ladder: a refused tier can no longer stall the ladder behind it. No tier and no gate `needs` another: each tier names the tiers ahead in `AHEAD_NAMES` and reads them from the job list under the same two bounds, and the gate polls every tier itself, so a refused tier costs the grace instead of the run.
- runner ladder: a spent run.cloud credit can no longer hang the gate or the fleet. The gate stands on the last tier the repository can start (`CI_RUNNER_MODE` pool, then Blacksmith, then run.cloud while `CI_RUNNER_CLOUD_BUDGET` is not `exhausted`, then hosted compute on a public repository) and accounts for every tier in its own output; `docs/RUNNERS.md` carries the variable and the one-write fleet flip.
- release: do not follow a vendored toolkit bundle as a consumer build adapter. `scripts/install_release.py` no longer walks a local reference that names a generated bundle at an immutable revision, while a consumer-authored local adapter that declares an unresolvable selector is still refused.
- workflows: give every reusable template job a ceiling. `typescript-ci.yml`'s `ci` job and `rust-ci.yml`'s `rust-ci` and `frontend` jobs now declare 30, 60 and 30 minutes, matching the sibling templates, and a new test refuses a reusable template job that can run without one.
- renderer: refuse a generated bundle that nothing names. Both modes name such a file and stop (`Unrecorded generated workflow: <path>`) after the caller scan and the overwrite guard have spoken, and leave it in place to be deleted deliberately or declared in the lock's `local` map.
- lock: always write the `local` map, so an empty one means "nothing is locally patched". The key is a schema member written on every render, an empty object when nothing is declared, and a declared bundle must still exist, must still be the one its caller references and must still not also appear in the generated files.
- renderer: record the toolkit revision the consumer runs, not one a human typed. `--record-revision` derives `versioning.toolkit_revision` from the pins in `.github/workflows/` and rewrites only that field, refusing a tree that still names two revisions, and the read-only check compares the record with the pins first.
- renderer: refresh `scripts/workflow_contracts.py` in a repository that runs it from its own CI graph. The render writes the contracts script whenever one of the repository's workflows calls it, so the multicriteria check runs there too and `--vendored-check` reports the drift.
- release: grant a rendered caller every scope its callee declares. The renderer widens each local call's job permissions to the union of the called workflow's declared scopes and refuses to write a caller that still cannot grant one; nothing is ever narrowed.
- renderer: always render a consumer's Sonar settings, and keep their organisation correct. The render writes `.sonarcloud.properties` for a consumer that has none, naming the owner of `policy.repository` rather than a victron constant, alongside the duplication exclusion, rewrites an existing organisation line that names another owner while keeping every other property, and the vendored `scripts/workflow_contracts.py` rejects any other owner's organisation key.
- release: the pass that opens a cycle resolves the lock its own write invalidates, or opens nothing. `scripts/bump_released_versions.py` re-resolves `uv.lock` when the fields it wrote include `pyproject.toml`, with the uv version the tree's own python lane pins, proves it with `uv lock --check` and refuses the cycle naming the lock when the version, the resolver or the resolution cannot be established.
- converge: a pin wave moves the tree's own digest table in the same pass, from the bytes it just wrote. `scripts/converge_toolkit_pins.py` reads a table's name from a `# toolkit-pin-table: <NAME>` marker instead of one literal, adds `tools/` to the surface it rewrites, and recomputes every file-keyed digest after all pin substitutions have landed, so a tree that hashes its own reviewed callers can no longer be reddened by construction on every wave; a table found outside that surface, a key that resolves to no file, and a declaration with no readable block are refused by name rather than skipped.
- auto-merge: a cancelled check is not a verdict. `check_state()` keeps `success`, `failure` and `skipped` as they were and carries `cancelled` as a third state that is neither: it can never make a head ready and is never reported as a failure. The gate asks the owning run to run its failed jobs again (`gh run rerun --failed`, two attempts, twenty seconds apart, never its own workflow) and then raises `CheckBlocked` naming the check, its run and attempt, the account that triggered it, the seconds it lived, whether a runner was ever assigned and that no verdict exists. A required check name nothing on the head produces is reported as missing context with the names asked for and the names that exist, instead of a wait that ends in a green pass that merged nothing.

### Changed

- renderer: a quality gate that composes a macOS acceptance lane no longer cancels a run in progress, because a superseded macOS leg spends its whole progress - its place in a hosted image's queue - and a re-request after the cancellation puts the same work at the back again. `install_release.py` reads the composed validators for a macOS image and renders `cancel-in-progress: false` for that gate; every head still runs its own gate whose `always()` closer requires each validator's own conclusion, so nothing is reported green for a head that did not run. A gate without a macOS lane keeps cancelling stale pull-request runs.
- commit: a co-author trailer is judged against one list of identities, and it is data. `templates/attribution-allowlist.txt` is rendered to `scripts/attribution-allowlist.txt` in every tree, read by `.githooks/commit-msg` and by the attribution checker that judges pull-request titles, bodies and every commit in a range, so the surfaces cannot disagree; the estate's own automation and its maintainer may carry a `Co-authored-by:` trailer (Capy's own commits pass again), an identity derived from history but not listed is refused (`freebuff-team`), and `generated-by`, `generated-with`, `assisted-by`, `authored-by`, `written-by` and `created-by` are refused whatever the trailer says, with `Signed-off-by` left alone because it certifies provenance rather than authorship. The list is derived from `git log --all` over the estate's own repositories and never from their forks, and `docs/PRE_COMMIT.md` states it with a test that keeps the two equal.
- inventory: the source inventory walk costs a quarter of what it did, and the commit hook asks it only when the answer needs walking. `toolkit_source.invoked_paths` memoizes each token's resolution and each file's answer for the run, blanks the action-path marker only in a file that states one, and scans only the lines that can hold a reference - the same answer as scanning 19 MB of prose for the 1.4 million tokens it discards - while `tests/test_source_inventory_references.py` takes one walk instead of two; the four inventory tests fall from 4.4 s to 2.6 s. The rendered `pre-commit` decides source-inventory completeness from the two files themselves (a new file in a directory where every tracked file is declared must be declared) at 1.2 s instead of 5.4 s, runs the full contract when `source-files.json` itself moves, and names a mixed directory as not judged, and it judges only those Cargo manifests that declare `[workspace]` or are the repository's own, so a fixture manifest that is not a build is named rather than refused.
- runner ladder: a tier is enabled by the labels that select it, never by a mode variable. The last rung now runs when `CI_RUNNER_LABELS` names a pool and skips when it does not, the gate and the closer select the private pool by the same variable, and `CI_RUNNER_MODE` keeps only its one remaining job of routing the hand-written `runs-on` expressions.
- runner ladder: try GitHub-hosted first, then run.cloud, then Blacksmith, then the private pool, which is the operator's order since 2026-12-14. The hosted tier is first with no `needs` edge, the later tiers read the hosted verdict from the job list under the same bounds and stand down with `outcome=deferred`, the gate names the earliest tier that passed, and a tier that cannot read the run runs its own suite; no consumer policy changes.
- toolkit: remove the retired compact distribution delta, its migration, layer builder, pin preflight and the ottplay-foss fixture. `--release-distribution-only` and the compact branch of `--vendored-check` are gone, and no consumer change is needed.
- renderer: exclude the vendored toolkit paths from a consumer's duplication analysis. The renderer merges one `sonar.cpd.exclusions` line naming exactly the Python files it generates into the consumer's Sonar configuration (`.sonarcloud.properties`, or `sonar-project.properties` when that is the file the repository uses), keeps every existing entry and property, and writes nothing into a repository that has no Sonar configuration.

### Upgrade

Consumers take this release by re-rendering: move `versioning.toolkit_revision`, any `runner_ladder.toolkit_ref` and every direct toolkit `@<sha>` caller to this release, then run `scripts/install_release.py`. The re-render writes `.githooks/commit-msg`, `.githooks/pre-commit` and `scripts/install-hooks.sh`, adds the agent-configuration ignore block to `.gitignore`, records an empty `local` map in the workflow lock, and delivers `.github/workflow-tests/test_merger_transport_pairing.py` to a tree whose workflows call the merger; `bash scripts/install-hooks.sh` is optional and points a clone at the rendered hooks. No new runner variable or workflow input is required: `CI_RUNNER_SENGI_LABELS`, `CI_RUNNER_UBICLOUD_LABELS` and their budgets are read only where a repository opts into those tiers, and `platform-tools` is stated only by a suite that needs a host tool a tier is measured to lack. A tree whose changelog cycle was opened by the version-bump pass carries the release-owner placeholder under `### Upgrade` and `### Security`; the release owner must replace both before a stable release, because the publisher now refuses a stable release that still carries it. Publishing this source release does not update consumer pins.

### Security

- gate: a job no runner was ever placed on is recorded as `unevaluated` and counted rather than refused, and a job that ran and did not succeed still fails its validator. `scripts/unevaluated_legs.py` holds the rule once for the channel gate, the beta validation profile and the rendered aggregate: a `cancelled`, `abandoned` or `timed_out` job with `runner_name: ""` and an empty step list is the absence of a runner, a job that took a step or returned `failure` is a verdict, and evidence that cannot be told apart refuses. The count is carried into the published release body, the run summary and the channel tag annotation. No rule was loosened: every placed tier that failed still decides the verdict, and the ladder no longer walks on to re-find it. (#983, #985, #991, #993)
- scanner database: the pinned `trivy_db` moves to the 2026-12-23 dump (`sha256:67390841…`) and its review deadline moves to 2026-12-31T13:12Z. Both native lanes scanned the new dump with `--skip-db-update` and reported no HIGH or CRITICAL advisory the 987 reviewed records across eleven batches do not already cover, so this refresh adds no disposition and no waiver; the severity table, the every-HIGH-blocks rule and the reviewed set are unchanged. (#990)
- agent configuration: a repository may no longer track an agent instruction file (`AGENTS.md`, `CLAUDE.md`, `AGENT.md`, `GEMINI.md`, `QWEN.md`, `CODEX.md`, `CONVENTIONS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules` or `.github/copilot-instructions.md`). The names are one data file, `scripts/agent-config-paths.txt` (rendered from `templates/agent-config-paths.txt`), read by the commit hook, the `No agent configuration` gate job and the render that writes the `.gitignore` block. A name the change introduces is refused at once; a name already tracked at the base is a warning until 2027-01-15 and a refusal after it. The rule judges repository paths and never file contents.
- merger transport test: the delivered pairing test removes its Bandit findings structurally rather than by exemption. It reads the pinned merger over HTTPS through a scheme check and an `http.client` connection instead of `urlopen`, loads the merger through `importlib` instead of the `exec` builtin, and names its synthetic credential and boolean values as module constants; no ignore entry, severity or scanner changed, and the test's assertions are unchanged. (#992)

## [0.1.19] - 2026-12-11

### Fixed

- tooling: ship a vendored surface that passes a consumer's zero-findings Bandit gate. `scripts/actionlint_compat.py` arrived in 0.1.17 with `import subprocess` and one `subprocess.run` call but no `# nosec` exemption, while the release gate in the consuming repositories rejects every unresolved finding, so `Python Security` and `checks / check-1 / Release Security` failed and `Release gate` blocked with `Release blocked: {'checks': 'failure'}` in victron-venus/dbus-mqtt-battery, dbus-tasmota-pv, dbus-virtual-battery and the two ladder-tier pull requests. The same review was missing on `scripts/async_process.py`, `scripts/release_push_scope.py`, `scripts/build_release_signer.py` and `tests/test_release_push_scope.py`, which are vendored into the same gate. Every site now names the rule it exempts and the reason: a fixed argument vector, never a shell. Two contracts keep it that way: one renders a consumer-shaped bundle and scans every file that consumer receives, so a newly vendored file cannot arrive with findings, and one asserts every exemption names at least one rule id, so a bare `# nosec` cannot silence every check on a line.
- renderer: write the vendored marker once. `consumer_python` inserted its `# Vendored release toolkit` block unconditionally, so a toolkit source that had already been rendered grew a second block on every further render. The marker is now removed before it is inserted, which keeps a re-render byte-identical, and a contract pins that behaviour.
- release: keep the release-control suite importable when a policy renders no versioned release. `tests/test_release_control.py` imports `test_versioned_release`, which the renderer writes only for a policy that declares `versioning`, so a consumer without that block imported a module it never received and its release-tooling check failed (4alvit/room-inventory-ios, `tests/test_release_control.py:1810`). The single test that needs the versioned ledger now skips when that module is absent instead of raising, and a renderer contract covers both shapes: an unversioned bundle runs its control suite, and a versioned policy still ships the module.
- renderer: keep declared `workflow_call` inputs on generated validator callers. Quality gate regenerates each caller job from policy alone, so a `with:` block a consumer had added by hand to `quality-gate.yml` disappeared on the next render and that repository's own workflow tests failed with `KeyError: 'with'` (inverter-climate `tests/test_documentation_scope.py`, ottplay-core `tests/test_release_scope.py` and `tests/test_runner_workflows.py`). A consumer now declares those inputs in `.release-policy.json` under `validation_inputs`, the renderer writes them into the caller, and an input the callee does not declare in its own `workflow_call` block fails the render instead of being silently dropped by GitHub.

### Upgrade

Consumers pick both fixes up through the documented re-render: move `versioning.toolkit_revision`, any declared `runner_ladder.toolkit_ref` and every direct toolkit `@<sha>` caller to this release, then run `scripts/install_release.py`. The nosec additions need no consumer change; the renderer fix needs a declaration. A consumer that keeps `with:` inputs on a validator adds them to `validation_inputs` before rendering, otherwise the render writes that caller without inputs, exactly as before this release. Publishing this source release does not update consumer pins.

### Security

The exempted sites keep their existing behavior: `actionlint_compat.py` invokes the operator's pinned linter with a fixed argument vector and `shell=False`, `async_process.py` lists only its own process group with a fixed `ps` argv, and `build_release_signer.py` and `release_push_scope.py` run fixed Go and Git argv against reviewed paths. Each exemption is rule-scoped and carries its reason, so the remaining Bandit rules stay active on those lines. `validation_inputs` accepts only printable scalar values whose names the called workflow declares, so the renderer cannot pass an input the callee would ignore.

## [0.1.18] - Unreleased

### Fixed

- runners: bind every ladder job to its own invocation. The gate, the run closer and the self-hosted priority wait resolved their tiers with a name suffix match, and one run lists a ladder per matrix leg and per validation entry, so a lookup bound to whichever ladder the API listed first. One real tier failure then reded every sibling gate with "every configured tier failed or was skipped" while that ladder's own tier had already succeeded, and the closer could cancel a run on a sibling's stuck tier. Each job now reads its own `job.check_run_id` from the job list, takes its caller chain from that job's name, and matches only tiers carrying the same chain; an ambiguous lookup without that context fails loudly instead of guessing. The job list is also read across every page, so a large run no longer reports tiers beyond the first 100 jobs as missing.
- release: keep the rendered release pipeline parseable by the consumer's linter. `concurrency.queue: max` stays the default, but a consumer declares `"release_concurrency": {"queue": "single"}` and the renderer then writes the reviewed `cancel-in-progress: false` block without the key. actionlint 1.7.12, the current release, reports `unexpected key "queue" for "concurrency" section` (rhysd/actionlint#654, #657), so every consumer that lints its workflows failed on the rendered pipeline even though GitHub accepts the key; the renderer must not hand a linter syntax its pinned version rejects. `scripts/actionlint_compat.py` existing is not enough on its own: a consumer's own lint step calls `actionlint` directly, and no rendered file can redirect it. Declaring `single` keeps the reviewed non-cancelling publication guard, and the operator guide documents restoring `max` once that lint step runs the wrapper.

### Upgrade

Consumers take both fixes by moving every toolkit reference to this commit: `versioning.toolkit_revision`, `runner_ladder.toolkit_ref` where the policy declares one, and any direct `runner-ladder.yml@<sha>` call in the consumer's own workflows (the renderer stamps the policy pin and never rewrites a hand-written caller). Updating only `versioning.toolkit_revision` keeps the old ladder ref and therefore the old gate, so the re-render has to cover all three. A consumer whose own workflow linter still rejects `concurrency.queue` must declare `"release_concurrency": {"queue": "single"}` before rendering, or its lint step reports `unexpected key "queue" for "concurrency" section`; the declaration changes only that rendered block, survives the closed-build adapter, and the operator guide records how to restore `max` once that lint step runs `scripts/actionlint_compat.py`. Publishing this source release does not update consumer pins.

### Security

The ladder reads only its own run's job list with the caller's existing `actions: read`. When a job cannot identify its own invocation it fails with an explicit error instead of reading another ladder's tiers, and the run closer still cancels only on that ladder's own verdict. The renderer change removes workflow syntax that the pinned linter rejects from the checked-in surface; `cancel-in-progress: false` and every publication, provenance and signature guard stay unchanged. This release adds no credentials, permissions or deployed-runner changes.

## [0.1.17] - 2026-12-11

### Changed

- release: add `install_release.py --vendored-check --check`, a read-only drift check that fits every consumer. It compares the reviewed compact consumer through the compact migration and every other consumer with its own full render, so a consumer no longer needs a per-repository allow list to check its vendored files. A consumer that records `versioning.toolkit_revision` is compared only from that revision; a check from another checkout fails and names both revisions, so an older pin cannot report another revision's drift. A partial bundle outside the reviewed compact boundary still fails closed: only the reviewed consumer keeps a partial bundle.
- consumers: accept `ci_execution: self-hosted` in the local client, the renderer and the
  fleet submission path. This mode keeps local validation as the merge gate and runs
  dependency validation on the isolated private pool. The renderer writes only
  `scripts/release.py` and `docs/release-workflow.md`, and a leftover `quality-gate.yml`
  fails the render. Workflow files are checked against the declared `validation_workflows`
  allow list: an undeclared file must be `workflow_dispatch` only, must name a `self-hosted`
  runner and must not call a reusable workflow, and a `workflow_call` file is accepted only
  while a declared workflow calls it.
- browser: remove a slow preferred Ubuntu archive mirror from any recognized regional endpoint, not only
  `azure.archive.ubuntu.com` and `us-east-2.ec2.archive.ubuntu.com`, so a hosted runner provisioned in
  another region also keeps only the image-provided HTTPS fallback for the WebKit dependency install.
- workflows: refuse the configuration shapes the strict reader rejects (#551): a plain or quoted
  value that continues on its own line, a sequence item at its key's column, a sequence item
  holding only an anchor or alias, and a multiline flow collection.
- workflows: refuse a flow collection that starts on the line after its key, which the strict
  reader reports as `expected key` (#556).
- release: treat a docker credential helper that answers valid JSON without a credential object as a missing login instead of crashing publication with `AttributeError`.
- release: stream release assets verbatim from the qualified `gh` (`--allow-escape-sequences`), so a text-like body no longer takes the buffering copy; the exact-size and SHA-256 checks still gate the staged file.
- release: reject an automatic push admission whose `prepare` job does not republish `build` from `steps.metadata.outputs.build`, which left the build and release gate reading an absent job output.
- tests: report an incomplete local test environment once with the hash-locked install command instead of one import error per module, warn when `python3` is older than 3.12 or the release-process contracts will skip, read pinned CA constraints through the host's openssl (including LibreSSL), and skip the release-process contracts on runtimes without the supervised runner.
- release: clear an owned process group when Darwin refuses the group signal for a group whose only remaining member is the exited leader, instead of reporting escaped descendants.
- dependency updates: hold fleet Python runtime images at their pinned interpreter in the shared preset, so only digest and patch refreshes of that interpreter arrive automatically and moving the interpreter stays a reviewed project change.
- release: publish a failed-only rerun from the earlier attempts of its own run: the collector keeps each artifact's newest attempt, package and fuzz receipts may come from an attempt at or before the current one, and a recorded successful job may be reported unchanged.
- release: use docker credential helpers when publishing containers (#518).
- preserve evidence when the recovery snapshot fails (#516).
- describe evidence recovery waits and limits as implemented (#515).
- Wait for evidence artifacts to be indexed before the named read-back (#512).
- Refresh the coherent Ubuntu glibc lock for native OCI builds (#509).
- harden release deadlines and consumer migration (#508).
- clarify final publication read boundary.
- retry streamed asset HTTP 5xx responses.
- fix release runtime compatibility across Linux and macOS.
- preserve verified release migration layers.

### Fixed

- release: keep a Docker Hub namespace auth key on `docker.io`. containers/image matches a namespace key literally, so an entry written as `index.docker.io/<namespace>`, or a helper keyed that way, never covered `docker.io/<namespace>`; the publisher now reads and writes the namespace key on the reference host and still accepts a registry-only alias (#631).
- native OCI: keep the lock's Ubuntu snapshot as the reviewed `.deb` origin and use the official
  archive only as a per-package transport fallback after a transient snapshot 5xx, still gated by
  the locked size and SHA-256. The archive no longer carries a superseded detail revision such as
  `libsframe1 2.42-4ubuntu2.10`, so `Release push` on `main` failed with `HTTP 404` once a single
  snapshot error switched the entire install to the archive; that sticky switch is gone, and an
  archive 404 now fails closed with the snapshot named as the only remaining origin. A package that
  exhausts both origins is deferred and retried in four backoff rounds (30/60/120/240 seconds) inside
  one shared 30-minute budget, and a TLS/certificate failure now aborts the install immediately
  instead of being deferred and retried as if the snapshot were only unavailable. A snapshot that is
  unreachable at the transport level now also reaches the hash-verified archive, and a reset or
  truncated response is retried like a transient 5xx instead of aborting the download.
- approval: resolve the verified `github-actions[bot]` fallback for a same-repository PR owned by `BOT_PAT` before looking up `APPROVAL_PAT`, so a configured but stale second secret is reported and ignored instead of failing an otherwise approvable bot PR with `Bad credentials`; a working `APPROVAL_PAT` is still used first and bot-authored PRs outside the fallback still require it.
- docs: state that `runner-labels` is a JSON array passed as a `string` and that a self-hosted metadata pool needs `gh api --slurp`, which the Ubuntu 2.45 package lacks.

### Upgrade

Consumers receive the downloader fix through an explicit reviewed source update. Full current-toolkit adoption retains its qualified Go 1.27.3 runtime; a targeted backport to an older qualified runtime must record that adaptation and pass its own checks. Publishing this source release does not update consumer pins, credentials or deployed runners.

### Security

Download retries apply only to read-only archive GET requests; release-creation writes still occur once. Exact source, tag, ledger, manifest and checksum checks remain required, together with the existing HTTPS/FIPS and archive-size bounds. This release adds no credentials or repository permissions and does not change deployed runners.

## [0.1.16] - 2026-11-05

### Fixed

- Apply the caller's ordinary browser report retention to failed and cancelled targets as well. A failed target no longer always retains its evidence for 14 days, so repeated failures cannot exhaust the account's shared artifact quota; the default stays 14 days and release qualification still retains reports for 14 days.

- Let a consumer declare a generated bundle that carries a reviewed local patch in the workflow lock (`local`), so the vendoring script leaves it byte-identical instead of refusing to run. An undeclared local reference still fails, and a bundle cannot be both generated and locally patched.

- Bind live release execution to the official current-job check-run identity when aggregate Actions metadata remains queued. Preserve exact attempt/source/runner checks, prerequisite gates, the five-minute deadline and strict completed-RC validation; ambiguous-create readback rechecks the current job independently.

- Allow the reusable browser scope gate ten minutes for a cold Node 22 tool-cache download on private runners. Preserve the pinned runtime, coverage assertions and browser-test timeout.

- Recheck the exact release tag after final confirmation, and match repository-name casing consistently when reconciling an ambiguous release creation.
- Allow at most three total GitHub CLI artifact download attempts for transient HTTP responses within one 60-second deadline, with bounded backoff and `Retry-After` handling. Preserve HTTPS/FIPS, archive limits, checksum validation and terminal transport/body errors.
- Simplify the successful-response and transient-status test helpers without changing retry behavior or test assertions.

### Upgrade

Consumers receive the downloader fix through an explicit reviewed source update. Full current-toolkit adoption retains its qualified Go 1.27.3 runtime; a targeted backport to an older qualified runtime must record that adaptation and pass its own checks. Publishing this source release does not update consumer pins, credentials or deployed runners.

### Security

Download retries apply only to read-only archive GET requests; release-creation writes still occur once. Exact source, tag, ledger, manifest and checksum checks remain required, together with the existing HTTPS/FIPS and archive-size bounds. This release adds no credentials or repository permissions and does not change deployed runners.

## [0.1.15] - 2026-11-04

### Added

- Allow consumers to retain successful ordinary browser reports for 1–14 days. The default remains 14 days; failed jobs and release qualification still retain reports for 14 days.

### Fixed

- Reconcile a lost or ambiguous versioned release-creation response within the original publish call, using an exact random marker and bounded read-only draft checks. Continue the existing manifest and asset-verification flow only when every source, plan, run, ledger and draft identity agrees.
- Ship the release-creation regression tests in source archives and generated versioned clients. Preserve exact historical inventory-only migrations without installing response reconciliation through that unrelated update path.
- Report fixed, bounded node-guard failure categories without rendering exception payloads. Preserve the existing refusal, expiry and recovery behavior.

### Changed

- Update reviewed workflow references and the locked Renovate runtime to 44.215.0.
- Clarify the architecture-specific coverage and outbound-audit limitations of hosted macOS checks.

### Upgrade

Copied versioned release clients need a reviewed generator update from the accepted immutable Toolkit source. Central Renovate updates dependency pins but does not regenerate these Python helpers. Consumer source adoption can proceed from an accepted Git SHA independently of this release tag. Existing in-flight release cutoffs and runtime qualification remain separate.

### Security

Release-creation writes still occur once. Missing, contradictory, duplicated or unrecognized readback fails closed; cross-run draft adoption remains unsupported. Existing tag, ledger, current-source, manifest, upload and final-publication checks remain required. This release does not change credentials, repository permissions or deployed runners.

## [0.1.14] - 2026-11-04

### Fixed

- Pin the three native macOS Python-tooling checks to standard macOS 26 Intel runners after repeated ARM64 runner acquisition failures. Keep both secret-recovery checks on explicit macOS 26 ARM64 because the pinned cryptography package no longer publishes Intel wheels. Preserve all five checks, Python versions, assertions and dependency hashes; each result covers only its executed architecture.
- Run source checks on the trusted default branch after release preparation fails, preserving prepared-channel precedence and keeping publication blocked by the failure.
- Accept Docker export layers that exactly match the corresponding verified OCI blob, including gzip-compressed layers. Preserve layer order, content digests, exact sizes, configuration checks and archive limits; retain support for uncompressed layers.
- Validate the complete release-note body, including the exact candidate or final-build provenance, before reserving a sequence or build number. Notes that exceed the UTF-8 byte limit now fail before creating a plan; bodies exactly at the limit remain publishable.

### Upgrade

Adopt a reviewed immutable toolkit revision or refresh the copied versioned release client to receive this fix. Existing valid release notes and publication text remain unchanged. Publishing this source release does not update consumer pins or deployed services.

### Security

The existing 125,000-byte limit, source-bound changelog checks and release authorization remain enforced. This change moves oversized-note rejection before persistent allocation and adds no permissions, credential access or publication bypass.

## [0.1.13] - 2026-11-04

### Fixed

- Retry body-free GitHub GET/HEAD requests after transient 502, 503 or 504 responses with bounded attempts under the existing scan deadline. Preserve final errors and incomplete-scan rejection; mutation requests are never retried.
- Acquire accepted native builder archives from an explicitly pinned stable toolkit release without depending on expired Actions artifacts. Preserve the original image, filesystem and qualification checks; missing or changed assets fail without fallback.
- Bind transport selection and its digest to one immutable input snapshot throughout acquisition, preparation and two-architecture publication. Reject changes before successful receipts, imports or publication commit.
- Reduce native runner snapshot boundaries by grouping the existing allowlisted Go/browser inputs and compiling all three Go tools in one unprivileged RUN. Clean module/build caches before committing that layer, retaining the existing tests, output binaries and notices.
- Record bounded builder and Go-directory storage observations and exact cleanup steps. Preserve the original build failure when diagnostics, final disk checks or import cleanup also fail; unresolved cleanup remains a failure.
- Assemble the final runner through read-only pinned stage mounts in one RUN, retaining payload paths, modes, override order and installation checks while avoiding repeated copies of the browser-equipped root filesystem. Keep the final listener qualification unprivileged.
- Apply the same snapshot reduction to the private child image: stage its existing six input files separately and combine installation and wrapper replacement, preserving the inherited CA and runtime configuration.
- Allow up to 180 seconds only for verified owned BuildKit state-volume removal after native image export. Preserve the 60-second container/instance deadlines, 30-second readbacks, non-forced volume deletion and fatal timeout behavior.

### Upgrade

Use the reviewed transport lock together with the unchanged original builder identity lock. The runner manifest and consumer receipt bind both separately. The retained release route requires exact release, tag, source and asset identities; it does not resolve the latest release or publish new image bytes. Final runner qualification and activation remain separate.

The storage changes require a fresh artifact-only runner build and full scan. Source tests do not establish that the worker has enough disk space. The accepted native builder, two-CPU/4-GiB limits and 2-GiB free-space floor remain unchanged.

### Security

Release storage does not replace the original archive, root filesystem and qualification verification. Only reviewed immutable asset identities are accepted; changed transport inputs abort the operation. The downloader retains bounded reads and read-only access, without new credentials, registry writes or deployment permissions.

## [0.1.12] - 2026-11-03

### Added

- Consume the accepted native BuildKit and runc artifacts in the existing runner image workflow, with exact source, archive, image, filesystem and qualification checks. Preserve bounded full proof reports separately from image archives.
- Retain the original amd64 and arm64 OCI archives, Docker exports and qualification evidence in toolkit releases. Record image qualification separately from toolkit release provenance; include every payload in checksums and the existing version-input receipt.
- Map the two immutable image archives to architecture-specific builder repositories through the existing verified stable publisher, without rebuilding, relabeling or creating a multiarch index.

### Upgrade

Use reviewed source and an explicitly accepted stable release. Original image and release identities are different and remain recorded separately. Retained release assets require a subsequent exact release-asset transport lock before expiry-bound Actions consumers can use them. Final runner image qualification and activation are separate steps.

### Security

Builder acquisition is bounded, rejects expired or changed inputs and preserves original licenses. Publication runs on a disposable hosted worker without executing the images; registry writes retain existing RC/stable provenance, destination and no-overwrite checks. No deployment or household access is added.

## [0.1.11] - 2026-11-03

### Fixed

- Reject required build-receipt filenames longer than 200 ASCII characters during policy validation, matching final asset staging and identifying invalid inventories before builds begin.
- Keep inventory-only migrations compatible with the filename check through a separately hashed validation layer. Preserve accepted historical source states, exact reversal, idempotence, and rejection of unknown or partially migrated files.
- Keep status-shaped lines inside partial release-asset and Actions ZIP bodies from being mistaken for HTTP denials. Inspect the validated response header without copying the partial body so permitted whole-read retries can recover.
- Release each failed buffered response before waiting or allocating the next attempt, avoiding overlapping capture buffers during recovery. Treat explicit authorization and Unauthorized diagnostics as terminal even when accompanied by EOF or timeout text.
- Handle disabled native auto-merge in the default shared workflow by requiring stable head/base/check/review observations, an independent current-head approval and successful CI, then submitting an ordinary protected merge. Explicit native mode reports a disabled setting; unknown capability metadata fails closed.

### Upgrade

Use a reviewed toolkit refresh or the inventory-only migration for recognized source states to receive this validation change in copied consumers. Existing valid receipt inventories retain their names and publication requirements. The binary-read correction requires a reviewed release-client refresh or targeted backport; the inventory-only migration does not change the download engine. Adopt an immutable updated shared-workflow reference to receive the auto-merge capability handling.

### Security

The receipt filename correction rejects invalid configuration earlier; it does not add privileges or change approval policy. Existing source, producer, checksum and complete-asset checks remain required. Real HTTP denials, authentication, certificate and rate-limit failures continue to fail closed, and publication writes are not retried. Read recovery still allows at most three total attempts. The shared workflow never changes repository settings or uses administrator merge; existing server-side review, check and freshness rules remain enforced.

## [0.1.10] - 2026-11-03

### Fixed

- Recover metadata, buffered release-asset and Actions ZIP reads from recognized transient transport failures and HTTP 500, 502, 503 or 504 responses. Retry only read-only GET requests, at most three times, with 30-second metadata and 120-second buffered-download attempt limits. Discard failed responses instead of appending partial bytes.
- Reject copied successful validation jobs on release reruns. Check their source, attempt and execution intervals against the exact attempt start; a new job ID or attempt number cannot make earlier CI or browser verdicts fresh.
- Preserve multiple pending manual and scheduled releases in generated workflows and the toolkit's own publisher, up to [GitHub's 100-run queue limit](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency#example-queueing-multiple-pending-runs). Running releases remain protected from cancellation.

### Changed

- Pin the optional ARC controller candidate to 0.15.1, retain scale-set charts at 0.15.0, and record controller chart, archive and image identities separately. Record the four bounded reconciliation settings explicitly.
- Support the exact 0.15.0 and 0.15.1 controller user-agent values during the private-worker rollback window, while retaining duplicate, substitution and unexpected-variable rejection.
- Document controller recovery using a durable record of the deployed Helm revision, owned Deployment and Kubernetes context. Keep controller readiness and a completed canary as separate rollout checks.
- Refresh the locked Renovate runtime, GitHub Actions and reusable-workflow references.

### Upgrade

Adopt a reviewed immutable toolkit revision explicitly. Existing copied release clients and generated workflows need a reviewed installer refresh to receive the GET recovery, rerun validation and release queue changes. This source package does not update consumer pins, register runners or deploy the ARC controller. Qualify any controller rollout separately using the documented admission, capacity, canary and rollback checks.

### Security

Authentication, certificate, missing-resource and rate-limit failures are not retried. Writes remain single attempts; streamed downloads retain their existing time, size, disk-space and digest limits. Rerun validation fails closed on missing or inconsistent job and step timing; first-attempt behavior remains unchanged. Candidate source, provenance, version, complete asset inventory and payload checks remain required. The controller admission change allows only the two exact reviewed user-agent values and does not broaden worker permissions.

## [0.1.9] - 2026-11-02

### Fixed

- Reassess 211 changed upstream advisory records against their previous canonical contents and the retained runner-image source evidence. Update only reviewed advisory identities; keep the existing source, component, prerequisite and complete-scan acceptance checks.
- Retain explicit evidence of severity, CVSS, title, date and reference changes, including materially revised CVSS vectors. A changed description or affected source path still requires a new review.

### Upgrade

Adopt a reviewed immutable toolkit revision explicitly when building runner images. This source package does not update existing consumer pins, register runners or deploy images. Its release qualification and each image producer run have separate exact-source identities; a source package release does not substitute for image or site/runtime acceptance.

### Security

This release updates reviewed applicability metadata, not upstream dependency versions. Existing component/source proofs must continue to establish non-applicability for every retained finding. New or unexplained advisory changes remain blocked by the full scan gate; no module-wide or rule-wide suppression is added.

## [0.1.8] - 2026-10-27

### Changed

- Separate standalone fuzz candidate evidence from release evidence that requires a frozen publication plan.
- Add opt-in historical Firefox qualification, quota-aware review scheduling and bounded runner resource profiles. Default runner selection and required application checks remain explicit consumer choices.
- Ship native runner-image build, dependency and browser preparation helpers with artifact provenance, architecture checks and source-archive validation.
- Add a read-only capacity preflight that accounts for assigned requests, init containers, runtime overhead and namespace quotas. Unsupported or incomplete resource evidence cannot produce a passing result; available resources do not establish scheduling or runtime acceptance.

### Fixed

- Use OSV's current Python enricher identifier so vulnerability scans inspect declared requirements without inventing a separate resolved dependency graph. Preserve actual findings, errors and the existing Scorecard reporting policy.
- Reject incomplete current-attempt package sets when `versioning.required_build_receipts` declares the expected producers. The dedicated `--release-inventory-only` migration adds this check to known runtimes while preserving earlier receipt-identity checks and historical promotion policy.
- Bind release package receipts and Actions artifact selection to the exact producer run attempt, including native assembly inputs. A partial rerun cannot publish earlier-attempt packages; complete reruns retain source, version, signature and payload checks.
- Use the provisioned Ubuntu fallback package mirror for hosted browser workers while preserving the existing planning/browser budgets and required compatibility checks.
- Preserve usable version metadata when migrating immutable workflow references to the canonical atomic Renovate updater, including coupled fuzz workflow and runtime pins.
- Upload release assets through the existing draft release ID, with one bounded write and complete byte readback. Wait within one fixed deadline for current-run gate metadata without accepting skipped, failed or mismatched checks.
- Validate source-bound Upgrade and Security guidance before reserving release versions. Preserve existing immutable version reservations and publication checks.
- Retain required aggregate checks after workflow cancellation so incomplete dependencies reach their failure assertions.
- Correct runner-image evidence, pinned browser prerequisites and VFS runtime source bindings; deployment still requires separate qualification.

### Upgrade

This source package does not deploy runner images or update consumer workflow pins. Adopt a reviewed immutable toolkit revision explicitly. Existing vendored publisher clients require the corresponding reviewed file update, and native image changes require artifact and workload qualification before activation. Keep the persistent release-version ledger and the previous qualified runtime for rollback.

Refresh release producers, collectors and shared fuzz workflow pins together with the installer. Before publication starts, use **Re-run all jobs** only when the allocator and policy permit reusing the reservation. After publication begins or its outcome is uncertain, inspect tags, releases and assets before reserving a new policy-authorized run. Never reset the ledger or overwrite an immutable release to retry; earlier-attempt packages cannot fill a current-attempt gap.

### Security

Update the containerd build overlay to cilium/ebpf 0.22.0 with matching dependency and source hashes. Runner tooling builds use an unprivileged account and bind acceptance to the actual image payload. Remove the unused legacy Docker Distribution client. Update the locked scanner's x/net dependency to 0.62.0 and its required companion modules for the HTML parser fixes. Other runner dependency upgrades and image acceptance remain separately tracked; source publication is not a claim that every runner dependency finding is resolved.

Consumers must retain least-privilege permissions, reviewed immutable workflow pins and trusted runner isolation. Publishing this source package does not rotate credentials or authorize changes to running services.

## [0.1.7] - 2026-10-24

### Security

- Ship the maintained Cosign module overlay with go-chi/chi/v5 5.4.0, replacing the version affected by GHSA-j6qf-3m9c-vwj3. The source distribution includes these canonical generator inputs. No claim is made that the Cosign CLI exposes the affected HTTP middleware.

### Upgrade

Use this source package when regenerating signed-release consumers. Existing immutable workflow pins and copied files require an explicit reviewed update; publishing the package does not change runner routing, credentials, or deployed services.

## [0.1.6] - 2026-10-20

### Changed

- Reserve 250m CPU for native LAN CI workers to improve startup under contention; the CPU limit and isolation settings remain unchanged.
- Add explicit Linux browser scope and unavailable-runner handling while retaining the separate release qualification requirements.
- Extend opt-in ARC configuration with reviewed listener placement, physical-capacity budgets, held reserve inventories and recovery guidance. Add bounded multi-profile NUC configuration and isolated gVisor candidate build artifacts.
- Support optional closed build workers for qualified published tags, including named environment secrets, nightly rebuilds and promotion receipts bound to the publisher's time window.

### Fixed

- Prevent the macOS output-limit regression fixture from blocking on a full pipe before its simulated process wait, while retaining the output-limit assertion.
- Preserve native ARC listener failure exit codes and bound admission checks without treating runner registration as accepted runtime capacity.
- Read all paginated jobs after partial workflow reruns and validate every Scorecard result before upload.
- Keep workflow/helper pins aligned and preserve consumer policy formatting during explicit runner adoption.
- Document both shipped dependency locks needed to run the source distribution's generator and secret-adapter contracts.

### Upgrade

The source package version remains independent of consumer workflow pins. Review and adopt an immutable commit explicitly; publishing this candidate does not change existing runner routing, release policies or credentials.

### Security

Runner pools and candidate runtimes retain their existing admission holds. Source packaging, repository CI and beta publication do not establish isolation, storage, concurrency or workload acceptance, and do not authorize infrastructure activation.

## [0.1.5] - 2026-10-18

### Changed

- Route Dependabot approval metadata through the trusted default branch, including manual recovery. Select the official `GITHUB_TOKEN` for Dependabot and retain the existing bot credential for maintainer-authored changes.
- Add opt-in disposable worker profiles with bounded CPU and scratch storage, including disk, tmpfs and exclusive bind configurations. Preserve local runner images while pools are idle and wait for sandbox containerd before starting Docker.
- Include an optional, single-repository NUC KVM CI profile with fixed resource limits and admission guards. It remains unqualified until the intended host, image, network and unchanged application jobs pass their separate checks; source publication does not activate it.
- Validate resource maps and scratch limits against the Kubernetes CEL schema, and verify the visible filesystem before admitting tmpfs work.
- Enable guest `sudo` for installers inside the dedicated gVisor runtime, preserving the host capability, filesystem and network boundaries.
- Document Terraform-owned routing, staged qualification, quota waits and return to standard runner capacity.
- Update the pinned Renovate runtime to 44.166.0 and align the internal setup and fuzz workflow references.

### Fixed

- Handle macOS process-group signal denial when a secret-control tool exits during an output-limit check. Preserve the redacted failure, bound process cleanup, and always close its pipes and selector, including when termination fails.
- Install the pinned GitHub CLI in private runner images so metadata workflows can use `gh api --paginate --slurp`. Support bounded offline archive installation with the same artifact, executable and runtime checks; deployment still requires separate image qualification.

### Upgrade

The source package version is independent of consumer workflow pins. Adopt a reviewed immutable commit explicitly, keep the previous pin for rollback, and validate each selected worker profile before activation. Publishing this source release does not switch existing runner routing or qualify a cluster deployment.

### Security

Approval recovery reads trusted PR metadata without executing pull-request code and preserves the distinction between the Dependabot token and the existing review bot. Worker profiles remain opt-in; repository CI and source-package acceptance do not replace isolation, storage, concurrency or workload acceptance on the intended host. No credentials or installation-specific configuration are included in the source archive.

## [0.1.4] - 2026-10-17

- Add explicit private runner selection and repository-scoped, disposable ARC
  worker profiles with bounded capacity, isolated metadata execution and native
  Docker cgroup admission. Include both switch directions and retirement guidance.
- Distribute the complete reusable-workflow closure from immutable commits into
  private callers, retaining provenance hashes and rejecting source collisions.

- Add operator-controlled GitHub secret delivery with explicit organization and
  repository ownership, preserved organization visibility, pinned source bytes,
  sealed-box encryption and durable journals for partial or uncertain writes.

- Report whether an HCP secret plan has changes without exposing Terraform
  output, and document convergence checks before consumer cutover.

- Allow 35 minutes for each browser target, covering cold toolchain and browser
  setup plus application acceptance and evidence upload. Planner, release-verdict
  and application test timeouts are unchanged.
- Add an offline synthetic recovery drill and independently checkpointed catalog
  verification, with operator instructions and a recovery-exercise diagram.
- Reject unsafe path ancestors and dangling HCP state links; bound external
  process groups and reject incomplete input delivery.
- Add an opt-in strict OpenSSL 3 transport profile for owned Python HTTPS calls,
  preserving stricter platform defaults and rejecting credential redirects.
- Document project governance, complete source-release security scope and
  OpenSSF evidence with an official live assessment badge.

- Make Ed448 signing-preflight regression tests deterministic with an explicitly
  public test key, retaining real signing, verification and tamper rejection.
- Allow 15 minutes for browser planning, including cold Node 22 installation on
  newly created runners. Browser execution and release-verdict budgets are unchanged.
- Add an age-encrypted recovery catalog, explicit OCI secret publication with
  revision and concurrency checks, and immutable verified private-file delivery.
- Add isolated local Terraform roots for OCI topology and HCP write-only
  variables; include recovery, rotation and partial-failure runbooks.
- Test real encryption recovery on Linux and macOS with Python 3.12 and 3.14.
  Adoption is opt-in: existing consumers and their credentials are unchanged.


- Honor configured Git commit signing in automatic version-preparation PRs,
  failing before publication if the requested signature cannot be created.
- Install both shipped dependency locks before source-archive acceptance so the
  secret adapter contracts run in the isolated test environment.
- Qualify the native GitHub CLI and patched Cosign release tooling; validate the
  current Scorecard report and explicit Ubuntu 26.04 browser targets.
- Preserve literal HCP variable descriptions and explicitly bind repository
  Dependabot secret delivery to its configured destination.

### Upgrade

Download the source archive and run its documented acceptance checks. Workflow
consumers retain their existing immutable pins until a separate reviewed update.
Secret-control adoption is explicit: preserve an independently recoverable key,
verify the encrypted backup and review exact destinations before publication.
Existing services and infrastructure are not deployed by this source release.

### Security

Secret delivery now validates destination ownership, ciphertext provenance and
partial-write receipts. The TLS and release-signing changes retain verification
and fail closed on mismatched evidence. Archive acceptance includes the real
secret-adapter contracts. No deployment, device or remote backup acceptance is
claimed by these source checks.

## [0.1.3] - 2026-10-16

- Accept explicitly selected Intel macOS runners in the complete browser release
  matrix while preserving all 35 targets, the five required targets and exact
  browser-generation pins.
- Treat ARM and Intel macOS runners as the same operating-system slot when
  detecting duplicate coverage; reject Intel targets on a non-x64 runner.

### Upgrade

Consumer workflow pins remain unchanged until explicitly updated. A consumer
that requires Intel for a browser generation must review its inventory override
and qualify the same application scenarios on that runner. Regenerating the
default inventory does not preserve custom runner choices automatically.

### Security

This corrects release admission for an already supported runner label without
allowing duplicate macOS entries to replace missing Linux or Windows coverage.
Candidate identity, complete browser evidence and existing release gates remain
required. No deployment or physical-device compatibility is implied.

## [0.1.2] - 2026-10-14

- Require positive engine execution counts and retained instrumentation evidence
  for Python seed replay and RC campaigns; reject setup-only false passes.
- Validate required seed corpora and Go module files before campaigns, and retain
  bounded generated Go corpus snapshots with measured counts and sizes.
- Bound source Go regression retention across packages, excluding links, saved
  diagnostics and vendored dependencies, and reserve the internal preflight name.
- Reject explicitly malformed optional toolkit workflow configurations instead
  of silently treating falsey values as absent.
- Add selective, bounded Python fuzz preflight to ordinary CI while keeping
  time-budgeted mutation campaigns exclusive to public-repository RCs.
- Enforce matching immutable fuzz workflow references and preserve generated
  workflow and source-package contracts.

### Upgrade

Download the source archive and follow `docs/self-release.md` to install the
shipped locked dependencies and validate the extracted source. Consumer workflow
pins remain independent of this source-package version. Consumers adopting this
runtime must keep their policy, wrapper and runtime references consistent and
include valid seed corpora; existing invalid configurations now fail early.

### Security

Schema 2 campaign reports bind actual executions, coverage and retained preflight
proof to the candidate source. Required seed corpora reject links and truncation,
and Go module selection remains confined to the repository. This closes evidence
validation gaps without weakening ordinary CI or claiming untested deployment
and device compatibility.

## [0.1.1] - 2026-10-13

- Add versioned source candidates with deterministic archives, an explicit source
  inventory, version receipts and contract tests against the extracted source.
- Require bounded Linux Atheris campaigns for RCs over the owned OCI metadata
  and version-policy parsers; record evidence for the exact candidate source.
- Reject JSON numbers that overflow finite floating-point representation before
  accepting OCI metadata, preserving canonical JSON round trips.
- Keep source distribution versions independent of consumer workflow commit pins.

### Upgrade

Download the candidate source archive and follow `docs/self-release.md` to install
its locked development dependencies and rerun the extracted-source tests. Existing
consumers keep their immutable workflow commits until explicitly updated; source
candidate versions are independent of those workflow references.

### Security

The OCI metadata reader now rejects overflowing JSON numbers. RCs additionally
record bounded, isolated Linux campaigns over the metadata and version-policy
parsers. Review the evidence attached to the exact candidate tag before adopting
it. These software checks do not certify hardware integrations or deployed systems.

## 0.1.0 - 2026-09-12

- First tagged source release of the reusable GitHub Actions workflows.
- Document the additional native Venus OS checks required for service installers:
  BusyBox compatibility, persistent paths, repeat installs, offline dependencies,
  bounded logging and target Python/architecture compatibility.

Passing host CI does not establish device compatibility. This repository provides
CI workflows, not a GX runtime package. Consumers pinned to an immutable commit
remain on that commit until explicitly updated.
