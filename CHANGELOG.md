# Changelog

## [0.1.20] - Unreleased

### Added

- drift gate: every mode that declares the check gets it, and every carrier can say where its pin lives. The gate was rendered only for a hosted consumer, so the seventeen repositories that vendor the toolkit and lack it could not be reached by the mechanism the fleet uses: eight have `ci_execution: self-hosted`, where the render wrote no gate to call, and nine keep no `.release-policy.json` at all, where the gate's first step had no record to read. `render()` now writes `toolkit-drift.yml` whenever the policy declares it, and a `self-hosted` consumer gets the canonical job with its own triggers (`pull_request` on the default branch and `workflow_dispatch`) because that mode renders no quality gate to call it — the `on:` block and the one-line runner differ, and the runner becomes the control lane (`CI_RUNNER_CONTROL_LABELS`, hosted `ubuntu-24.04` when unset) because a self-hosted repository's budget can stand hosted compute down and a gate that waits must not hold a work slot; every job, step, timeout and permission is unchanged. The gate's revision step reads the revision the repository actually keeps: `versioning`, else `provenance`, else the `source_sha` the vendored `.github/ci-toolkit-workflows.lock.json` records, and it refuses a lock that names two revisions instead of guessing between them. A tree with no policy has no render to compare, so `--vendored-check` states that and exits 0 rather than raising `FileNotFoundError` — the bundle comparison is the whole check there, and it runs either way. Declaring the gate in a self-hosted policy is no longer `Declared workflow is missing` on its first render, because the render supplies the file; an undeclared gate is still not written, and a policy that declares any other file the render does not supply is still refused. The bundle generator no longer mistakes the gate for one of its own: `check_unrecorded_bundles` refused any `toolkit-*.yml` the lock did not record, and a generated bundle's name is the one thing that carries the revision it was rendered from, so a `toolkit-drift.yml` beside a lock is left alone while a genuine orphan bundle is still refused — without it, every one of the seventeen would have gone red on the first pull request that added the gate.

- renderer: the consumer's pinned-source digest table is written from the bytes this renderer vendored, and `--check` names it. A consumer's own suite holds a tenth record of the pin — a sha256 of the pinned workflow source keyed by revision (`PINNED_SOURCE_HASHES` in `test_renovate_merge_base.py`) — that no renderer knew about, so a wave that moved every revision the generator tracks left it describing the revision before: fifteen simultaneous ladder runs went red on the next push, not on the pull request that moved the pin. For every table under `.github/scripts/` whose `SOURCE_PATH` names a workflow this render vendored, `scripts/vendor_workflows.py` now records the entry for each pinned revision from the very bytes `git show <revision>:<path>` returned — the bytes the bundle was rendered from, never a hand-computed digest — keeping every older entry and recording the newest first, so a re-render is a no-op and the history the suite reads is preserved. A table it cannot read is refused instead of skipped (a nested map, a value that is not a digest, no single `SOURCE_PATH`), because a table nothing writes is a table that drifts, and `--check` now names the file, the revision and the digest a regeneration would record instead of the bare regeneration line.
- renderer: a consumer file that names an older revision is refused, and a bundle name split across Python literals counts. `robinhood`'s `scripts/ci-policy.py` decides which bundle each job calls, and no renderer or `--check` reached it: after the pin wave it still named `toolkit-auto-merge-3fda9932….yml` while the tree carried `ac435cf0`. Generation and `--check` now read the consumer's own CI surface — its workflows, `.github/scripts/**` and `scripts/**` — through the strings each file actually evaluates, so a name built as `"toolkit-auto-merge-" "3fda….yml"` is seen as the compiler joins it, and refuse a bundle this render does not write or a toolkit revision this tree does not pin. The allowed values are derived from the render and from the policy it read (the bundles rendered, the bundles the lock declares as locally patched, every `toolkit_ref` the policy pins, the revision it records), never from a list of revisions that used to be true, so a gate that derives its names from the caller and the lock passes and one that copied a revision does not. Generated bundles are skipped by name: they are this generator's own output, already governed by the lock and the caller scan.
- drift gate: the vendored bundles are compared on the pull request that moves the pin. The canonical `toolkit-drift.yml` now ends with a `vendor_workflows.py --check` step beside `--vendored-check --check`, so a bundle, a lock or a digest table the pin left behind fails the wave's own pull request instead of the consumer's suite on the following push. It runs where a `.github/ci-toolkit-workflows.lock.json` exists and prints why a remotely pinned repository has nothing vendored to compare, because bundle distribution is opt-in and the lock is the opt-in. The toolkit's own copy of the gate does not carry the step: this repository is the source every bundle is rendered from, not a distribution of them.
- budget: the reach probe judges a personal account by what it can do. A user account has no organisation variables at all, so `per-repository only` is the complete answer for `4alvit`, not a gap — but the first version counted it as unreachable and warned that the pass could not govern an account whose token was fine, and a permanent warning that is normally false is one people learn to skip. The probe now creates and deletes its namespaced variable in one of the account's own repositories to prove the write, and warns only when a read is refused or a write fails.
- budget: the ledger is published, and a step can no longer name a script that is not there. Both jobs called `bash .github/scripts/publish-ledger.sh`, a path this repository never had, so the first two real passes measured the month, decided nothing, and then died at `No such file or directory` at the last step — the ledger was never written to its branch. The step now runs `scripts/publish_runner_budget_ledger.sh`, and a test reads every `bash <script>` out of the workflow and fails if the file it names is not in the repository.
- budget: every pass states what its token governs before it measures. A fine-grained token is bounded by its resource owner and nothing about it says which owners it covers, so a pass could spend twenty minutes measuring and then fail at the first lever it could not read. A `reach` job now runs first and prints, for `4alvit`, `ha-homelab`, `victron-venus` and `open-ott-play`, the owner endpoint's status, the variables listing's status and whether a write is permitted — proved by creating and deleting one namespaced probe variable that is never a lever, with the status recorded and no value read out or printed. An owner it cannot govern is named as a warning and its levers are left as they are; the job is `continue-on-error` because reporting reach must never cost the measurement that follows.
- runners: the gate's account names every reason a tier never started, and the hosted tier names the platform it could not serve. A `platform-os: windows` run on 2026-12-15 (49671719017) produced a full account in which `sengi` and `ubicloud` each named windows as the capability they could not serve, while `github-hosted` — the first tier, and the one whose condition the account could not read — reported itself `absent`, and a tier that was both out of allowance and unable to serve the platform reported only the allowance. Both now read as what they are: the gate evaluates each tier's own capability expression once per run (repeated on its lane because that lane has no checkout, and a test refuses any drift from `scripts/runner_capabilities.py`) and joins every applicable reason with a semicolon.
- budget: a lever this token cannot read is reported, not guessed. Reading an organisation's variables needs `admin:org`, which the workflow's own token does not carry; the first real scheduled pass measured all 30 repositories and then died on the first lever read (`GET /orgs/victron-venus/actions/variables/CI_RUNNER_HOSTED_BUDGET: HTTP 403 You must be an org admin`), losing the measurement with it. A pass now records each unread lever with its variable and the reason, measures the month anyway, plans nothing for that provider, and lists the unread levers in the job summary — a permission that is missing reads as a permission that is missing, never as a lever that is unset, and a value the pass could not read is never written over blind.
- budget: a lever that disagrees with the measurement is reported, not silently restored. A provider whose lever already reads `exhausted` but whose measured spend is under the threshold now records a `held` decision naming both figures — the spend, the percentage and the lever it found — and writes nothing. The two can be true at once: an allowance spent before this month, a limit GitHub bills differently, or a lever set by hand from the account's own count. A pass that restored such a tier would spend an allowance the operator knows is gone; a pass that hid it would leave the disagreement unread. `victron-venus`'s Blacksmith minutes are exactly that case, and the first live pass reports it.
- runners: a tier whose label set names no runner is refused before a job exists. A run whose only remaining jobs are queued on a label no runner serves never closes, and with `cancel-in-progress: false` it then holds its concurrency group until somebody cancels it by hand while the board reads green (`ha-homelab/automations` run 49640011067 and its neighbours). `ladder-preflight` stands on the control lane, compares every configured tier's label set with the repository's and the organisation's registered runners, and reports `refused` with the label set for a pool that names nothing; every tier and the gate wait on that one job, which always starts and serves no work job, so a tier that cannot start is no longer the thing keeping a run alive. A managed provider registers nothing until it claims a job, so its tiers are left to their own budgets, and a token that cannot read the inventory answers `unknown`, which attempts the tier: this refuses what it can prove and never what it cannot see. The gate's account names the refusal beside the tier it belongs to.
- runners: a tier is now skipped when it provably cannot run the job, and Blacksmith is refused where it does not exist. `scripts/runner_capabilities.py` declares what each tier can serve — operating system, architectures, whether it publishes a Docker daemon, and its largest class — with the source of every fact beside it, and each tier's condition carries the expression that module renders, so one table governs the ladder instead of a condition copied per workflow. The ladder takes the job's platform once (`platform-os`, `platform-arch`, `platform-cores`, `platform-memory-gb`, `platform-docker`), defaults to Linux x86-64 with no size requirement so an existing caller is unchanged, and a tier with no published ceiling is still attempted rather than refused on a guess. Blacksmith provisions runners only inside an organisation, so its tier now refuses a user-owned repository outright — a stray label there would create a job nothing can take — and the budget job never writes a Blacksmith lever onto one. The hosted lever is named `CI_RUNNER_HOSTED_BUDGET` like the others, with `CI_HOSTED_BUDGET` still read as the older name and written alongside it, so a repository holding the old one cannot disagree with a measured block. The ledger also records the jobs the scheduler actually ran on each provider and the last one it ran, so a spent allowance is read from reality rather than from a variable somebody set, and a lever left spent with no job behind it is visible as exactly that.
- runners: two more providers on the shared ladder, and the machinery that keeps them inside their free allowances. The order is now github-hosted, blacksmith, sengi, ubicloud, runcloud, self-hosted — the two credit pools behind blacksmith's monthly minutes because their allowances are larger, both ahead of run.cloud because they are free until spent, and the private pool still last because it is capacity-limited and must be conserved. `CI_RUNNER_SENGI_LABELS` and `CI_RUNNER_UBICLOUD_LABELS` name the pools and `CI_RUNNER_SENGI_BUDGET`/`CI_RUNNER_UBICLOUD_BUDGET` stand them down exactly as the Blacksmith lever does, and a budget never enables a tier. The hosted tier became the one lever that depends on the caller: a public repository's standard runners are free and unlimited so `CI_HOSTED_BUDGET` can never stand them down there, while a private repository runs hosted compute only while that budget is not `exhausted` — previously it never attempted the tier at all. A tier ahead of another is still read from the job list under one bounded wait, the gate names every tier and its reason in ladder order, and no existing condition was loosened.
- runners: `scripts/runner_budget.py` and the scheduled `runner-budget.yml` measure each allowance from GitHub's own job records — the labels a job was placed on, when it started and when it finished — so no provider key and no provider usage endpoint is needed, and the measurement is exact for an organisation and for a personal account alike. Minutes are grouped by label family and converted per provider: a sengi credit is one Basic 2-vCPU minute, so Premium costs three times Basic at the same size; Ubicloud bills linearly from 2 vCPU, so a 4-vCPU minute consumes two; and hosted minutes count only for private repositories, because the same minutes are free on a public one. At 90% (a variable) the job writes `exhausted` at the organisation **and** every repository, because GitHub resolves a repository value ahead of an organisation one and a single-level block is what a repository override defeats; a provider under the threshold is left alone, since a measurement must never overrule a person; and a reset at 00:00 UTC on the first of the month restores every lever, in a job with no dependency on the measurement so a failed pass cannot leave the fleet closed for a month. `runner-budget.json` on the `ci-runner-budget-ledger` branch records the usage, the decision and the reason, so the history is auditable without reading logs, and `runner-tier-proof.yml` proves a new tier's placement in one job before the fleet is pointed at it.
- versions: a sanctioned way to build a single-source tree outside a release. A plan exists only inside a release run, but a validation build compiles the same tree, and a compiler can refuse the placeholder: `inverter-desktop` builds a Rust crate whose `src-tauri/build.rs` fails on `0.0.0-state`, so a tree that is correct by policy was unbuildable locally, and the repository wrote its own `scripts/materialize_base.py` to get past it. That script is the logic every consumer of the pattern eventually needs, and it was written once in the wrong place. `version_state.py materialize` is now that command: it writes the authored base over every proven placeholder, refuses a tree that already carries a release, leaves counters alone because only a frozen plan allocates a build number, and writes no `.release-inputs.json` because a local stamp is not a release receipt. It reads the same rewritten bytes `version_fixture.materialized_inputs` returns, which now delegates to the state layer, so a fixture and a build stamp cannot disagree about what a materialised tree is. The release path is unchanged: `stamp` still writes the frozen plan, and nothing here allocates an identity.
- renderer: leave a workflow the consumer's release policy pins where the policy puts it. `scripts/install_release.py` writes the fuzz and coverage call as a remote reference at the revision `.release-policy.json` records, and the consumer's vendored `scripts/workflow_contracts.py` requires the wrapper, the runtime and the policy to name one revision (`Fuzz workflow, runtime and policy toolkit_ref must match`). The generator followed every remote reference it found, so re-rendering or adopting a tree that configures fuzzing vendored that call, and the same tree's own contracts check then refused the result — which is what blocked twelve of the sixteen unadopted trees from being recorded at all. A reference to a workflow the policy pins is now left exactly as written, a reference that names another revision is refused, and a vendored copy of one is refused (`Policy-pinned workflow must stay remote at its policy revision: fuzz.yml`), because a second record of the policy's revision is the drift that check exists to catch. The freeze and coverage configuration, the policy file and every other rendered workflow are untouched.
- renderer: adopt a tree that has never carried a lock, from the calls its own callers already name. Sixteen toolkit consumers carry generated `toolkit-<workflow>-<source-SHA>.yml` bundles and no `ci-toolkit-workflows.lock.json`, so `scripts/vendor_workflows.py` refused every one of them on its first local reference (`Untracked generated workflow reference`) and could not render them at all — the pipeline that fixes a workflow once was switched off for two thirds of the estate, which is how five divergent smoke bodies and a hardcoded bundle filename came to exist. `--adopt` is the one deliberate way into the ledger: it reads each caller's own pin (the generated file name, the `# Source:` header above the file, or a remote `uses:` line), renders every bundle from the toolkit at that revision, and writes the lock from that render rather than from the files it found. A bundle copied and never edited is captured byte for byte; a hand-edited bundle is replaced with its pinned source and named as replaced instead of being recorded as the tree's state; a consumer file that only borrows the `toolkit-` prefix names no toolkit source and is declared in the lock's `local` map, byte-identical and never rewritten; and every call, generated file, hash and declaration lands in the lock, so the same tree answers `--check` with `changed 0` and a second run is a no-op. Adoption refuses rather than guesses — a tree that already has a lock (it is adopted; re-render it), a reference to a workflow the toolkit does not publish at that revision, a revision the clone does not hold, a reference to a file that is not there, a bundle whose name and source disagree, and a tree whose callers name one workflow at two revisions, because two pins for one workflow is a decision nobody has made. It writes nothing until every reference has resolved and deletes nothing. Generation and `--check` keep refusing an unaccounted local reference, so an unadopted tree still fails loudly instead of being rendered around. The caller scan also skips a generated bundle by name, so a tree without a lock is read for the workflows that call the toolkit rather than for the bundles it has already vendored.
- smoke: prove the pool a run landed on instead of asserting one node fact. The vendored `runner-smoke.yml` required `-gvisor` in `platform.release()` on every run, which is true of the sandboxed ARC pool and of nothing else — so a repository pointed at the per-job broker, at a managed cloud pool or at a hosted runner produced a red smoke run on a pool that was working, and the failure named neither the pool that answered nor what it had promised. The fleet's copies had also drifted into five distinct bodies, because each repository owned its file. The assertion now lives once, in the reusable `runner-smoke.yml` rendered from `scripts/runner_smoke.py`, and it reads two independent sources: the placement labels the dispatch was routed with (the pool the repository is pointed at) and what the job measures about itself (kernel, runner environment, runner and pod identity, service-account mount, Docker daemon, accepted worker image payload). A disagreement fails before any contract check, because a job placed outside its declaration was not placed by the reviewed selection. Each answered pool is then held to what it publishes: hosted, ARC and managed cloud pools need a native architecture, a non-root user and a working native Docker daemon whose bounded-container limits are honoured; an ARC pool is recognized by its scale-set runner name as well as by its sandbox, and its `ci` profile must still show the gVisor kernel while the `arm64` profile must show its native one; and the broker is proved by its own identity — a `jit-` runner name, a `jit-<job>` pod name, no mounted service-account token, no Docker daemon, and the accepted worker image payload with a fingerprinted guard CA. `requires-docker` states the one thing a pool cannot prove about itself: a repository whose CI runs Docker fails on the broker with that sentence instead of a confusing daemon error, so a repository cannot silently move to a pool that cannot run its CI. A label that names no pool, or two pools, fails with the label list printed rather than falling back; a label shape the detector does not know is declared with the dispatch `pool` input. Every run uploads `runner-smoke.json` even when it fails and writes the same table to the run summary. `docs/RUNNER_SMOKE.md` records the label shapes, the contracts and the dispatcher a consumer keeps.
- runners: a private repository never falls back to hosted compute. The hosted default now applies to public repositories only: for a private one, every event outside the trusted boundary (a fork pull request, a merge-queue entry, a dispatch of a topic branch) refuses the job with an empty selection instead of starting `ubuntu-latest`. An exhausted or unpaid hosted budget can therefore no longer break a private repository, where such a job is refused before any step runs and publishes neither a log nor a verdict. The refusal is deliberately not a redirect to the private pool: that pool sits on the private network, so an unreviewed fork head must never land there. The shared ladder skips its hosted tier on a private repository and its gate and closer reuse the run.cloud pool when one is configured, the private pool otherwise, because a provider that can refuse them at startup would leave the run unexplained.
- runners: `CI_RUNNER_BLACKSMITH_BUDGET` stands the monthly Blacksmith minutes down the way `CI_RUNNER_CLOUD_BUDGET` stands the run.cloud credit down. Blacksmith's only lever was its label variable, so a spent month had no honest state: the tier's job was created, asked for a label set with no capacity left, and either queued for the whole run or failed without saying why. The variable reads `available` (or absent) and `exhausted`, exactly like the cloud credit; `exhausted` skips the tier by its own condition so the skip publishes a row instead of a refused job, and the gate reads the same value, names `CI_RUNNER_BLACKSMITH_BUDGET=exhausted` in its per-tier account, and no longer selects the gate's or the closer's own runner from a pool it knows is spent. A budget never enables a tier — `CI_RUNNER_BLACKSMITH_LABELS` still has to name the pool — and the order, membership and inputs of the ladder are unchanged.

- runners: a shared `stuck-queue-closer.yml` that ends the run instead of letting it hang. A job that never gets a runner stays `queued` indefinitely — `timeout-minutes` does not apply before a runner assigns the job — and every job that `needs` it waits forever, so one starved job holds its PR checks, its concurrency group and its release queue. Reusable workflows cannot override a caller's `runs-on`, so no shared file can route that job elsewhere; the closer instead converts the hang into a finished run with a named reason. It ends a queued job only when nothing else in the run is running or waiting, the run is older than `grace-minutes` (default 30, above a loaded hosted queue), the stalled state has lasted `settle-seconds`, and every job still queued matches the caller's `watch-jobs` regex, whose default (`^$`) matches nothing. GitHub exposes no job-level cancel - `POST /actions/jobs/{id}/force-cancel` answers 404 - so the run is the only lever and the close is all or nothing: a queued job the caller did not name stops the closer and is reported instead of being cancelled with the rest. `dry-run` reports the same set without closing it, and an unreadable run only warns, so a brief API outage cannot block a merge. It runs on the pool the ladder's own gate uses - `CI_CLOSER_LABELS` when set, otherwise the configured `run.cloud` tier, otherwise the private pool on a private repository and the hosted runner only on a public one - because a closer that shared the starved pool could not report the starvation it exists for. The job publishes its own check, which nothing requires.

### Fixed

- renderer: the vendored GitHub CLI release lock is formatted the way a JavaScript
consumer's formatter prints it, so re-rendering no longer reddens their lint. `#827`
rewrote `.github/gh/release.json` with one-space indentation; the renderer copies that
file verbatim into every consumer, and a consumer that formats its JSON — `ottplay-foss`
runs `biome check .` over the tree — reports `Formatter would have printed the following
content` for it and exits 1, so `Lint, types, and core playback tests`, `CI gate` and
`Release gate` failed on `dca1290e` where the parent revision was green. The file is now
written at two-space indentation, which is what Biome 2.6.8 with the consumer's own
`biome.json` prints: `biome check` reports `No fixes applied`, the bytes are 1392 rather
than 1322, and `json.load` of both is equal, so no value, key or order moved. The lock's
producer and consumer both read it with `json.load`, so the whitespace is the only thing
that changes; consumers pick it up when they are re-rendered onto a revision carrying it.
The runner image bakes the file and `.github/containers/runner-artifacts.json` records its
digest, so that record moves with it in the same change — 1322 bytes and
`3140a636…` before, 1392 bytes and `27a84cf0…` after — because a manifest that describes
the previous bytes is a control that cannot pass.
- signer: the reviewed Cosign module lock moves past two HIGH `golang.org/x/net` findings, and the release pipeline can publish again. `checks / check-1 / Full-source security scan / Trivy Scan` reported `golang.org/x/net v0.62.0` for CVE-2026-97044 (GO-2026-7051, unbounded CPU in IDNA hostname conversion) and CVE-2026-97047 (GO-2026-7052, unbounded CPU in `ReverseProxy` trailer forwarding), both fixed in v0.64.0, and exited 1 in every `Release push` from `8b4c4f83` through `75e39f62`, so `CI gate` and `Release gate` failed with it. The lock now selects v0.64.0, and x/net v0.64.0 requires x/crypto v0.60.0, which removes the `openpgp` packages rekor v1.5.3 imported from `pkg/pki/pgp` — so `go get` alone does not build: it fails with `cannot find module providing package golang.org/x/crypto/openpgp`. Split it back out as `golang.org/x/crypto/openpgp v0.1.0-deprecated` and the build compiles, but that module carries GO-2026-5932 ("unmaintained, unsafe by design"), so the lock moves rekor to v1.6.6, the current release, which no longer imports those packages; go-jose/v4, go-openapi/swag and their transitive updates follow from it. Nothing else changes: `go mod download` leaves both files byte-identical, `go mod verify` reports `all modules verified`, `go build -mod=readonly ./cmd/cosign` produces a binary and `cosign version` runs, and an OSV query over every module in the lock returns 5 advisories before (x/net twice, chi, x/crypto's deprecated openpgp, docker-credential-acr-env) and 1 after, the last of which Trivy does not report. The same advisory was reported against two more of the toolkit's own module locks — `actions/setup-go/tools/golangci-v1/go.mod` and `tools/scorecard-scan/go.mod`, both `golang.org/x/net v0.62.0` — so those move to v0.64.0 as well; neither imports `openpgp`, neither needed anything else, and both tools build from the bumped locks under Go 1.27.5 (`golangci-lint v1.64.8`, and `go test ./...` green in the scanner). The qualification's exact go-jose pin follows the lock to v4.1.9, and the scan stays as strict as it was: same severities, scanners and exit code, no ignore entry, no severity moved. Consumers inherit the fixed bundle only when they are re-rendered onto a revision carrying it.

- budget: the pass ceiling is divided between the accounts it measures, so a pass advances all of them instead of only the first. One token carries the whole pass and `measure_account` compared the client's running total against `--api-budget`, so the first account in the list spent the ceiling and every account behind it was left with its listing and nothing else. The first real pass after the resumable backfill landed (run 49879174417) shows it exactly: `victron-venus` read 848 runs and moved its cursor to `2026-12-04T04:29:07Z`, while `ha-homelab`, `open-ott-play` and `4alvit` each read **0** and reported a month that had not moved — 17,612 to 18,095 unread on `4alvit` is new runs landing, not progress. `--api-budget` is now a pass ceiling split equally across the accounts (`account_budget`), and each account's spend is counted from its own start rather than from a client counter that never resets, so every account gets a turn in one window and `unread_runs` falls on all four. A share below the reserve is raised to it, because an account that cannot read a lever cannot plan one.

- source archive: the archive states the revision it was built from, so a render taken inside one can record where it came from. `#813` made the renderer refuse to record a render it cannot attribute, which is right for a consumer tree — but an extracted source archive is not a checkout, `git rev-parse` answers nothing there, and the archive is exactly the shape a consumer unpacks: the packager's own acceptance run (`build / package`, run 49876658141) went red on 63 render tests with `ValueError: Cannot record a render without the revision it came from`, every one of them a consumer render taken in a tree that could not name itself. Removing the record is not an option, because the read side now depends on it — a consumer's private-boundary check admits render output only where the record's revision matches the revision that tree pins — and making the record optional for a tree without a revision would license exactly the unattributed record that check refuses. The archive now carries `SOURCE_REVISION` beside `SOURCE_VERSION`, written by `toolkit_source.py` from the checkout it packaged and compared by acceptance with that checkout's own commit, so an archive cannot name a commit other than the one it was built at, and a build that cannot name its own commit refuses instead of shipping one that states nothing. `scripts/source_revision.py` owns both sides — the name the archive writes and the name a render reads — and `toolkit_revision()` prefers a checkout's own commit, falls back to the stated one, and still answers nothing for a tree that states neither. `source-files.json` gains the module and its test.

- budget: the monthly pass converges, and an unread run is no longer read as a zero. The ledger was a single partial backfill — `complete: false`, 17,612 to 21,988 unread runs per account — that could never converge, because each pass failed its own divergence guard: `ha-homelab github-hosted reads 0 minutes from GitHub's job records and 192.0 minutes from the provider`, a partial read treated as a counter-claim against a complete provider figure. So every budget built on the ledger was a floor. Three things change. **Coverage is data**: every verdict carries `unread`, `unread_runs` and the `upper` bound its figure could reach, every account carries a `coverage` block (runs read, runs unread, runs in flight, truncated listings, the cursor, the bounds), and a figure differing from the provider's by more than the divergence factor while runs are unread is `agreement: "floor"` — reported by `floors()` as a notice with the counts, never an error — while a read that covers the whole window and still disagrees still fails the pass. An in-flight run is re-read every pass and is not unread, which is what kept `complete` false forever after every completed run had been read. **The backfill converges**: work items are ordered stably (oldest first, then repository and run id), a pass reads until it has spent `--api-budget` calls and stops cleanly, and the position is written as a cursor beside the per-run costs (`cache` schema 4, with schema 3 files lifted rather than discarded so today's progress survives) — the next pass resumes after it and resets it once the window is read, and the cache is saved after every account so one account's failure no longer discards another's. `--max-runs` (now 4,000) records `truncated_repositories` instead of silently cutting a listing, and a cache entry from a previous month is no longer summed into this one's spend. **The provider's figure is preferred**: each verdict publishes one `figure` with its `basis` (`provider` where a provider count exists and is complete by definition, else `job-records` with its unread count and bound), beside the job-record `used` and the provider's `provider_used`. The run summary says how many of the month's runs were read, how many remain, the error bound per tier and where the backfill resumes.

- oci: the native closure is derived from the image, so one lock satisfies either hosted-image rotation. The ARM64 lane failed on roughly half its workers for a day — the same commit passing at `76c6877e` and failing at `1d077a8e` and `3eae04fd` — with `E: Packages need to be removed but remove is disabled` at the itemized install, because both rotations of the image are served at once: `noble` and `noble-updates` serve identical bytes at `20261211T000000Z` and `20261216T000000Z` while `noble-security` published `gcc-13 13.3.0-6ubuntu2~24.04.2`, `gcc-14 14.2.0-4ubuntu2~24.04.2` and `binutils 2.42-4ubuntu2.12`. Every `gcc-1x-*` package pins `gcc-1x-base` exactly, so a pin that moves the bases breaks whatever the image installed from the same sources, and `--no-download` cannot stage the upgrades it would need; whichever half the pin matches, the other fails. A first attempt extended the closure with the packages a failing job named, and the next job named four more — adding `gfortran-12` brought `gcc-12-base` in and orphaned the image's `g++-12` and `libstdc++-12-dev` — while the complete mechanical rule is 119 packages and 861 MB on ARM64, 231 and 1.47 GB on AMD64. The extension is therefore derived from the image, through all three places it says what it installs: the `actions/runner-images` toolset files name the apt roots, the readmes name the compilers installed on top, and the image's own setup scripts install past both. Intersecting that set with what pins a closure version exactly gives four packages on ARM64 — `g++-12`, `libstdc++-12-dev`, `libobjc4`, `libobjc-13-dev`, 13–14 MB — and eight on AMD64, those four plus `lib32gcc-s1`, `lib32stdc++6`, `libclang-rt-16-dev` and `libclang-rt-18-dev`, the 32-bit multilib pay and the clang runtime dev packages that no toolset file and no readme line mentions but which the first hosted AMD64 run named in its plan (`62 upgraded, 1 newly installed, 4 to remove`, `E: Packages need to be removed but remove is disabled`). Both locks own them on `20261216T000000Z` (ARM64 47 → 75 records, AMD64 49 → 81) and the CI install command was replayed on hosts shaped like the image — the AMD64 shape including multilib and the clang runtimes, because that is what the amd64 image carries — on both rotations: `0 to remove` on every row, converging to the same state. What the closure still reads from the host is apt's dependency graph, so an image that begins preinstalling through a setup script a package that pins a base version is the fourth input and would break this lane the same way; the plan line is how that one is found, not the manifest. Installing outside the worker's package database is the structural answer and is recorded with its trigger and cost as the lane's next step.
- docs: the documented-sample format check asks the interpreter for its formatter, not PATH, so the package acceptance run can actually perform it. `test_rendered_docs_format` located ruff with `shutil.which` and fell back to `python3 -m ruff`; `toolkit_source.py` starts the acceptance suite as `venv/bin/python -m unittest` with the runner's PATH, where the hash-locked ruff 0.17.7 is installed and importable but never on PATH, so the fallback reached the hosted toolcache interpreter, which has no ruff — and the check reported `A documented sample that a consumer formats is not ruff-format clean` for documents the formatter itself reports clean (`58 files already formatted`). `Release push` was red from the run that first carried the check (`c8358241`, 49704589764) through `3eae04fd`, and the archive test failed beside it only because it re-runs that suite from the extracted tree. The lookup now asks `sys.executable -m ruff` first — the same interpreter `scripts/ci.sh` and the contract-tests job lint through — then PATH, and says the check did not run and names `requirements-generator.txt` when neither has one, so a missing formatter is never read as an unformatted sample. The assertion is unchanged, and `tests/test_rendered_docs_format.py` proves both halves: the formatter is found with an empty PATH, and an unformatted sample still fails the check.
- fuzz: a preflight reports what actually failed, and runs where it cannot be sandboxed. `preflight_python` wrapped every command in `sudo -n unshare --net`, which a JIT-pool runner refuses: a job started with the `no new privileges` flag cannot escalate, so `sudo` exited before `pip check` ran and the preflight reported `Fuzz dependency environment failed pip check` with the wrapper's diagnostic left in the run's temporary directory — seven repositories and three pull requests across four organisations were red for an environment that was never checked (`victron-venus/dbus-pump` run 49720500776, artifact `fuzz-preflight-1`: `setup-1.log` reads `Successfully installed atheris-3.1.0` and `pip-check-0.log` holds only `sudo: The "no new privileges" flag is set`). The builder now probes the wrapper it will actually use (`sudo -n unshare --net --setgid=… --setuid=…`) and then an unprivileged `unshare --net --map-root-user`, which needs no privilege at all; a runner that permits neither runs the command with the environment scrubbed and no namespace, saying so in the command log and in `preflight-report.json`, while a release-mode campaign refuses to start and names the sandbox rather than producing evidence that claims isolation it did not have. A refused wrapper now raises `Fuzz sandbox could not be entered: <wrapper diagnostic>` instead of a dependency verdict, and every preflight failure carries the command's own last output, so a dependency conflict still reads as one and a sandbox failure no longer can.
- runners: the rendered quality gate asks for the control lane instead of the work lane. The gate's two always-run jobs, `Change scope` and `CI gate`, resolve the metadata role, whose chain named `CI_RUNNER_LABELS` and never `CI_RUNNER_CONTROL_LABELS` at any revision — so a carrier published `["self-hosted","jit-ci-<repository>"]` for the job that owns the run verdict while its broker admits only `jit-control-<repository>`, and nothing started (`alvit-meet`: `pool ci-alvit-meet starts nothing for 2 waiting jobs, reason=class-budget coverage=0 pool=0/1 class=work=4/4`, the gate job's recorded labels `["self-hosted","jit-ci-alvit-meet"]` against a policy declaring `jit-control-alvit-meet`). `runner_selection.metadata_labels()` now asks `CI_RUNNER_CONTROL_LABELS` first — the lane the ladder's own gate and closer already stand on, behind the same trusted-event boundary — then the metadata variables, then hosted compute, and the metadata role is no longer pool-eligible at all: a gate that can take a work slot deadlocks with the tier of its own run that needs one. Proven on `4alvit/alvit-meet` run 49817932982, where `Change scope` completed on `runner_name=jit-broker-153492154046-fb72a8` with labels `self-hosted,jit-control-alvit-meet`. `tests/test_runner_tiers.py` refuses any rendered metadata job that does not consult the control lane and resolves the work pool when it does, and `tests/test_runner_ladder.py` holds the ordering and the role's pool ineligibility.
- drift gate: both rendered variants stand on the control lane, not only the standalone one. `standalone_drift_workflow()` rewrote `runs-on` for a `self-hosted` consumer that renders no gate to call it, while the `workflow_call` variant a quality-gate carrier calls kept `runs-on: ubuntu-latest` — so on `alvit-meet`, `house-fiber-atlas`, `claude-harness`, `ruview-home-sensing`, `speeddial-private` and `home-floorplan-3d` the check could not start (hosted minutes exhausted: the job fails at scheduling with a billing annotation and reports a red check with `runner_name: ""`), and each carriage's CI gate concluded on a job that never ran. The lane now lives in the canonical `docs/examples/toolkit-drift.yml` (`CI_RUNNER_CONTROL_LABELS`, hosted `ubuntu-24.04` when unset), so both variants carry it byte for byte and the standalone rewrite changes only the triggers; proven by `check-0 / Vendored release files match the recorded toolkit` starting on `runner_name=jit-broker-153492155127-3779b4` in the same run. `tests/test_toolkit_drift_gate.py` refuses a bare hosted label in the `workflow_call` variant and requires that the two variants' jobs are identical.
- runners: the hosted rung declares the class the job's repository actually gets. `github-hosted` carried no size ceiling because GitHub's standard class depends on repository visibility — so a `platform-cores: 8` request passed the first rung and landed on the 4-vCPU machine a public repository is given, while every rung behind it had just refused that same request by name (run 49741794469: `sengi`, `ubicloud`, `blacksmith` and `self-hosted` refused, `github-hosted` served it and passed). The ceiling is now declared twice in one place, `PRIVATE_CLASS = {"github-hosted": (2, 8)}` beside the public 4 vCPU / 16 GiB, and the rendered condition carries both keyed on `github.event.repository.private`, because that is the fact the workflow already has at run time. `sized()`, `allows()` and `refuses()` take the visibility and answer from it, the refusal states both classes (`its lit label ubuntu-24.04 serves 4 cores / 16 GiB on a public repository and 2 cores / 8 GiB on a private one`), and the gate's `CAPABILITY` carries the same expression. The placement proof also prints the memory and CPU model it landed on, so a label's class is measured rather than assumed next time.
- budget: a Ubicloud label is priced at the class the account bills, not at the class its name suggests. `ubicloud-standard-4` is a label and premium routing is an account setting — Ubicloud's pricing page says a new account runs premium by default and that a job "is billed by the minute based on the type of runner you're using" — so a placement dispatched as `ubicloud-standard-4` landed on `VM Family: premium` (run 49741176864, 4 vCPU) while the weight table charged the standard rate. At $0.002 a minute against the standard $0.00125, that under-counted every real minute by 60% and the 90% block fired after the allowance was already spent, which is the one direction that matters. The weights are now the premium rate (2 vCPU = 1.6, 4 = 3.2, 8 = 6.4, 16 = 12.8, 30 = 24) and the threshold carries no margin for it, and the invoice read prices each line from the rate the line reports: `resource_family` states the class (`premium-4`) and, where an item carries both `cost` and `amount`, `cost / amount` is what the provider charged per minute and the dearer of the two readings is used — a `standard-4`-labelled line billed at $0.004 is priced as the premium machine it turned out to be, and the rate and its source land in the reading's `detail.rates`. The cache schema moves with the arithmetic, so no cached cost survives the correction.
- runners: a capability ceiling is what the lit label serves, not what the provider's catalogue holds. `scripts/runner_capabilities.py` declared sengi's 8 vCPU / 32 GiB and Ubicloud's 30 / 120 — the largest classes those providers publish — while every organisation lights `sengi-basic-4-ubuntu-2404` and `ubicloud-standard-4`, so `platform-cores: 8` passed both capability gates and landed the job on a 4-vCPU machine the lane had said it could serve. `LIT_LABELS` now records the label each tier is placed by and the ceiling is derived from it (4 vCPU / 16 GiB for both tiers, 4 for Blacksmith), a test refuses a ceiling that is not the maximum of the lit labels, and the refusal names the machine behind the label: `the job asks for 8 cores, and ubicloud serves linux on x64/arm64 with a Docker daemon; its lit label ubicloud-standard-4 serves 4 cores / 16 GiB`. The gate has no checkout on its lane, so it carries those sentences in `CAPABILITY_LIMITS`, rendered from the same table, and a test refuses drift. Lighting a larger label is a change to that table in the same commit.
- release: publish the module the `proven` job runs, and refuse a render that names a script it does not deliver. #776 added `scripts/release_proven_head.py` and rendered a `proven` job that runs `python3 scripts/release_proven_head.py`, but the module was in no published list, so a versioned consumer that re-rendered at the revision carrying it received a job calling a file it does not have — 27 repositories could not take `92a9eeaf` for that reason, reproduced on `victron-venus/dbus-pump` and `4alvit/fastapi-mqtt-gateway`, and no consumer in the estate carried the file. The module is now published with the versioned runtime it belongs to. The guard is the part that lasts: `install_release.py` reads every `python3 scripts/<name>.py` a rendered workflow runs and refuses the render when that module is neither published by it nor already in the checkout (`Generated workflow calls an unpublished script: … (named by …)`), so an artifact that is correct and undelivered fails at the render instead of at a consumer's first run. The check runs on consumer renders, and its on-disk allowance is measured rather than assumed: without that allowance a render refuses `scripts/install_release.py` and `scripts/check_trivy_ignore_expiry.py`, which the toolkit runs beside its own workflows and no publication list should carry, and without the consumer scope the toolkit's own render is refused for those same files. 22 of the 31 policies in the estate render the `proven` job, so this was latent across most of the fleet rather than one repository.
- runner ladder: a tier that stood aside records `deferred` and stays green. The record step of every tier behind the first exited 1 on a deferral, so a tier that correctly left the suite to one that already passed published a **failing check** — `Validate automation contracts / Runner ladder (blacksmith)` in `ha-homelab/automations` run 49630793718 shows every suite step `skipped` and `Record tier outcome` `failure`, and the same shape was read as bookkeeping on `victron-venus/dbus-pump`. Job-level `continue-on-error` keeps the run green, so the cost was a red row on the pull request of every repository where a higher tier is available, for the pass that caused the stand-aside. A stand-aside has no verdict of its own to give and `deferred` states exactly that, so the step now exits 0 with the notice `an earlier tier already passed, so this tier did not run the suite`. Nothing is weakened: a tier whose suite ran and failed still exits 1, and so does one that reaches the recorder with no suite verdict for any other reason (`skipped` because its preparation failed, `cancelled`). Because that green is indistinguishable from a pass in the job list, the gate now reads each tier's own `Run suite (<tier>)` step and names the earliest tier that actually ran a suite, so a stand-aside can never be reported as `succeeded on <tier>`. `tests/test_runner_ladder.py` holds all four cases — green on a deferral, red on a failed suite, red on a suite that never ran, and the gate's account on a green stand-aside.
- versions: the base-read contract reads the planner's command line, not only its Python calls. `scripts/check_base_reads.py` recognised `read_base_version(` and `check_base_versions(`, so a repository-owned wrapper that ran `python3 scripts/version_plan.py check-base` — the legacy reader as a subcommand — passed the contract untouched while the default branch died on `Committed base source must contain strict X.Y.Z`: measured today, `check-base` fails in `inverter-desktop`, `inverter-gateway`, `inverter-climate` and `dbus-pump`, and `inverter-climate/scripts/ci.sh` still runs it. The scanner now recognises every spelling the planner is invoked in: `version_plan.py check-base`, the deprecated `--check-base`, `-m version_plan`, a wrapper path such as `"$(dirname "$0")/version_plan.py" check-base`, and the `sync` sibling that `apply_release_plan.py` replaced. Stricter in one more way: a command line is flagged even in a file that consults `version_state`, because a defensive branch can read the policy and an argument vector cannot, so no shape of `check-base` is correct in a single-source tree. `tests/fixtures/base_reads/legacy-cli/` is a consumer from the incident — its own `check-base` call genuinely fails — and the suite requires the scanner red on it, then corrects the two call sites and requires the same tree green.
- runner ladder: the gate and the closer wait on a control lane, and a wait that never ends is reported instead of hanging. The gate selected `CI_RUNNER_LABELS` first on a private repository, so it stood on the same pool as the self-hosted tier it supervises: in `4alvit/github-deploy-webhook` run 49587947342 and `4alvit/home-assistant-k3s` run 49587957232 the `Dependency validation` gate held one of the fleet's two work slots while the `Runner ladder (self-hosted)` job of its own run waited for one of the same slots, and neither could ever start. Both runs were cancelled to free the fleet. The gate and the closer now name `CI_RUNNER_CONTROL_LABELS` — the broker's control class, `["self-hosted","jit-control-<repository>"]`, metered against `max_concurrent_control` and excluded from the work capacity sum — and hosted compute when the variable is unset: a lane that serves no work job and always starts, never the private pool, never another tier's labels, never a mode pin, and never `[]`. In the same change the gate is bounded: while nothing has passed and every remaining tier is queued it gives up after `queue-grace-minutes` (60, unchanged) and reports `tier did not start within 60m` as the run's outcome, with the labels GitHub recorded on the starved job and whether a runner ever registered on them — "no runner registered on those labels" is a scheduling defect and "a runner registered on those labels and never took the job" is a broker defect, read from the runner inventory when the token may read it and from a recent job on the same labels when it may not. A gate that gives up is red: `max_concurrent_total` is untouched, `CI_RUNNER_MODE` decides nothing, and no consumer variable has to change for the ladder to keep working. `tests/test_runner_ladder.py` adds the control-lane contract and the register-never / register-then-timeout pair.
- runners: a refused job names why, instead of resolving to an empty label list. `runner_selection.private_refusal()` rendered `(github.event.repository.private == true && '[]')`, and the hosted-budget fallback rendered `(vars.CI_HOSTED_RUNNERS_ENABLED == 'false' && '[]' …)`. An empty selection is not a refusal GitHub enforces: the job is created with no label filter, so any organisation-wide self-hosted fleet claims it and the run reports that fleet's own message. A private repository with nothing configured came back as `Blacksmith didn't run this job because Blacksmith services are paused`, which names the provider's spend limit and nothing about the configuration. Both sites now resolve to a label no runner carries — `private-runner-not-configured` when a private repository has no pool, `untrusted-event-refused` when it has one but the event is outside the trusted boundary, `hosted-runners-disabled` when the hosted fallback is withdrawn. The ordering of the real fallbacks is unchanged, and `tests/test_runner_selection.py` now evaluates every rendered dispatch expression across private, public, fork and dispatch events and fails on any empty result. The older `vars.<role>_LABELS || '[]'` shape, which produced the same empty list in every consumer pinned at or below `2cdf603f`, is gone from this tree; consumers stop running it when they re-pin.

- runners: a matrix row that names a concrete image keeps it, pool labels or not. `_browser_matrix_selection` rendered `matrix.os == 'ubuntu-latest' && <chain> || format('["{0}"]', matrix.os)`, and `&&` binds tighter than `||`, so only the chain's first term sat inside the guard: a repository that sets `CI_RUNNER_LABELS` resolved a Windows or macOS matrix row onto the Linux pool. Both `runner_tiers` and the function's own docstring say a row is an explicit choice no pool can serve, so the guard now covers the whole chain and the row keeps its image; the one row a pool may serve is still the one the guard names. `typescript-ci.yml` is re-rendered from the corrected resolver.

- strict tls: accept any OpenSSL major from 3 up, so a newer runtime keeps its profile instead of losing it. `scripts/tls_profile.py` gated the opt-in strict transport profile on `ssl.OPENSSL_VERSION.startswith("OpenSSL 3.")`, a literal prefix test rather than a version floor. A host that upgraded to OpenSSL 4 — strictly newer, with the same security-level semantics, TLS 1.2 floor and static-RSA prohibition the profile enforces — was refused with `RuntimeError: Strict TLS requires OpenSSL 3`, so `VENUS_STRICT_TLS=1` failed closed on a *better* library and every download path that selected it stopped working. The gate now parses the advertised major version and requires it to be at least 3, which keeps the refusal for the runtimes the profile genuinely cannot trust: LibreSSL, BoringSSL and anything advertising OpenSSL 1 or 2, with the offending version named in the error. No security setting changed — the security level is still raised to at least 3 without lowering a stricter platform default, the minimum protocol version is still TLS 1.2, and the static-RSA suites are still removed. The suite's fail-closed test now asserts four refused runtimes instead of one, and a new case requires an OpenSSL 3 and an OpenSSL 4 runtime to be accepted, so the floor cannot silently tighten again.

- runner ladder: a refused tier can no longer stall the ladder behind it. `ladder-blacksmith` and `ladder-self-hosted` carried `needs: [ladder-runcloud]` and the gate carried `needs: [ladder-runcloud]`, so a run.cloud job that never got a runner — a spent credit refuses it before its first step and leaves it queued with no log — held every tier behind it and the gate itself for the whole run. No tier now `needs` another, and the gate no longer `needs` one either: each tier names the tiers ahead in `AHEAD_NAMES` and reads them from the job list under the same two bounds it already used for the hosted tier (a 10-minute queue grace for an attempt that never starts, `hosted-priority-minutes` for a running one), and the gate polls every tier itself. A refused tier is passed through for the price of the grace instead of the run, which is what makes a budget flip safe for runs already in flight and not only for new ones. The order is unchanged — hosted, run.cloud, Blacksmith, private — and so are the tier membership, the inputs and every consumer policy.

- runner ladder: a spent run.cloud credit can no longer hang the gate or the fleet. The gate owns the run result and stood on the run.cloud pool, which bills one shared credit rather than being a provider that always starts: an exhausted or unpaid budget refuses a job before its first step and leaves it queued with no log, so the gate could never publish a verdict for a run whose tiers had all finished. The gate and the closer now stand on the last tier the repository can start — the private pool when `CI_RUNNER_MODE` selects one, then Blacksmith, then the run.cloud tier while its credit lasts, and hosted compute only on a public repository — read from the tiers' own conditions, so a caller cannot have one without the other. `CI_RUNNER_CLOUD_BUDGET` is the run.cloud mirror of `CI_HOSTED_BUDGET`: `available` or absent lets the tier try, `exhausted` skips it by its own condition instead of through a refused job, and the gate reads the same value. The gate also accounts for every tier in its own output, on the first poll and again with the verdict: the tier that ran the suite, each tier that stood down with the variable that decided it, and any tier that never got a runner, so a run that is waiting names the tier and the reason instead of showing an empty queue. `docs/RUNNERS.md` carries the variable, its two values and the one-write fleet flip.

- release: do not follow a vendored toolkit bundle as a consumer build adapter. `scripts/install_release.py` walks every local `uses:` reachable from `release-build.yml` to scope a consumer's upload and download names to the release attempt, and it refuses a toolkit-owned dynamic selector it cannot resolve (`Dynamic release artifact selector needs explicit lineage`). Adoption turns a remote `typescript-ci.yml@<sha>` call into a local `toolkit-typescript-ci-<sha>.yml` reference, so the renderer began walking the vendored copy of the toolkit workflow and refusing its browser-evidence selectors — the recorded-toolkit check failed on the first consumer that adopts it (open-ott-play/ottplay-core#215). A local reference that names a generated bundle at an immutable revision is a copy of an upstream workflow, not a consumer adapter: it is no longer walked and its selectors stay exactly as rendered, while a consumer-authored local adapter that declares an unresolvable selector is still refused.
- workflows: give every reusable template job a ceiling. `scripts/workflow_contracts.py` refuses a job that declares `runs-on` and no `timeout-minutes` inside a locally called workflow, but it could never fire while those calls were remote; `typescript-ci.yml`'s `ci` job and `rust-ci.yml`'s `rust-ci` and `frontend` jobs had none, so the first consumer to adopt the generated bundle failed its own CI configuration contracts (`an explicit timeout is required`) — 4alvit/iot-project-builder-profile#239. They now declare 30, 60 and 30 minutes, matching the sibling templates (`python-ci.yml` and `go-ci.yml` already declared 30), and a new test refuses a reusable template job that can run without one. A job without a ceiling runs to GitHub's six-hour maximum, so this caps an overrun; it changes no command, input, permission or runner selection.
- renderer: refuse a generated bundle that nothing names. `--check` described the tree only through what the lock records and what a caller references, so a `toolkit-<workflow>-<source-SHA>.yml` left behind by an earlier render, a revert or a hand copy was invisible: `claude-harness` kept `toolkit-auto-merge-413248b9…yml` after its caller was re-rendered to `3fda9932…`, nothing pointed at it, no lock entry verified it, and the check still answered `changed 0`. Both modes now name such a file and stop (`Unrecorded generated workflow: <path>`) after the caller scan and the overwrite guard have spoken for everything they can see, and they leave the file in place: this is drift to be deleted deliberately, or declared in the lock's `local` map when it carries a reviewed correction, not debris to be swept. A tree whose generated files all resolve is unaffected, so the fifteen consumers recorded in their locks re-render byte for byte.
- lock: always write the `local` map, so an empty one means "nothing is locally patched". The generator wrote that key only when the consumer still had a locally patched bundle, so re-vendoring the last override into a generated file dropped the key: `4alvit/claude-harness` on `main` marks every runner red in `test_local_bundles_are_declared_and_referenced`, which reads the map and asserts it is non-empty. The renderer treated an empty mapping as nothing to write while the consumer's contract treated a missing mapping as a dropped declaration, and neither could tell "no overrides" from "the overrides vanished". The key is now a schema member written on every render, an empty object when nothing is declared; a declared bundle must still exist, must still be the one its caller references, and must still not also appear in the generated files.
- renderer: record the toolkit revision the consumer runs, not one a human typed. `versioning.toolkit_revision` was written by hand, so every Renovate bump of a `uses:` reference separated it from the revision whose files the repository actually holds — 42 of the 69 policy-carrying repositories record a revision they do not run, and `--vendored-check` then refuses to compare at all (`468`). A new `--record-revision` mode derives the value from the pins in `.github/workflows/` themselves — a remote `uses:` reference or a generated bundle's own revision — and rewrites only that field, refusing a tree that still names two revisions because no single record is true for it. The read-only check now compares the record with the pins first and names both revisions for a re-record, instead of trusting a literal that the dependency update moved. Consumers keep the rest of their policy byte for byte.
- renderer: refresh `scripts/workflow_contracts.py` in a repository that runs it from its own CI graph. The copy was written only for a single-entry consumer, so `open-ott-play/ottplay-core` kept the contract script it was rendered with and never received the multicriteria check: its `core.yml` and `core-release-validation.yml` run the script directly. The render now writes the contracts script whenever one of the repository's workflows calls it, so that check runs there too and `--vendored-check` reports the drift.
- release: grant a rendered caller every scope its callee declares. A called workflow can never widen what its caller grants, and GitHub refuses to start a pipeline whose caller omits a scope the callee declares: the run ends as `startup_failure` with no jobs and no log, so nothing reports why. The rendered `release-pipeline.yml` granted `build` only `contents: read` (plus `actions: read`) while a signing `release-build.yml` declares `id-token: write` for keyless signing, so every release pipeline of a repository that signs candidates stopped starting after a re-render. The renderer now widens each local call's job permissions to the union of the called workflow's declared scopes and refuses to write a caller that still cannot grant one; nothing is ever narrowed.
- renderer: always render a consumer's Sonar settings, and keep their organisation correct. `sonar_configuration` returned `{}` when a consumer had no `.sonarcloud.properties`, so the `sonar.cpd.exclusions` line that fixed victron-venus/dbus-pump#190 — green on every repository check, failed at the quality gate on 6.9% duplication against the 3% ceiling — never reached the 29 toolkit consumers in 4alvit, ha-homelab and open-ott-play that carry no file, and a stale `sonar.organization` survived every re-render because the merge kept every line but the exclusion. Automatic analysis takes the project from its own binding and ignores the organisation line, so nothing reported it, but the same file is what a scanner-based analysis reads: victron-venus/inverter-dashboard-go#343 copies it to `sonar-project.properties` and scans with it, and nine projects in the victron organisation have never analysed because their repositories moved to 4alvit. The render now writes `.sonarcloud.properties` for a consumer that has none, naming the organisation that owns the repository — the owner of `policy.repository`, not a victron constant — alongside the duplication exclusion, and rewrites an existing organisation line that names another owner while keeping every other property. The vendored `scripts/workflow_contracts.py` rejects any other owner's organisation key, naming the file, the line and both values, and the toolkit's own Sonar fixture now derives its organisation from the repository instead of hardcoding `victron-venus`.

### Changed

- runner ladder: a tier is enabled by the labels that select it, never by a mode variable. The last rung was gated on `CI_RUNNER_MODE` being `self-hosted` or `k3s` while every other tier decided from its own condition, so the mode was a pin rather than an order: a repository that set it to `github` had a `CI_RUNNER_LABELS` pool it could never reach, and a repository that set it to `self-hosted` read as choosing one tier over the three above it. The rung now runs when `CI_RUNNER_LABELS` names a pool and skips when it does not, exactly as the run.cloud and Blacksmith tiers skip on their own labels; the gate and the closer select the private pool by the same variable, and the gate's account of a tier that never started names `CI_RUNNER_LABELS` instead of the mode. `CI_RUNNER_MODE` keeps its one remaining job — routing the hand-written `runs-on` expressions that read it — and decides no ladder tier at all. A repository that already runs the ladder is unaffected: its last rung starts on the same variable it always ran on, and no consumer variable has to be written for it to keep working.
- runner ladder: try GitHub-hosted first, then run.cloud, then Blacksmith, then the private pool, which is the operator's order since 2026-12-14. The shared ladder documented and ran the reverse — run.cloud first, hosted second — and because both later tiers only waited for run.cloud, every public repository also ran its suite a second time on Blacksmith in parallel with the hosted attempt. The order is held by three mechanisms and all three moved together: the hosted tier is now first with no `needs` edge, so a hosted attempt that can stay queued holds nothing behind it; the run.cloud, Blacksmith and private tiers each read the hosted verdict from the job list under the same bounds the private tier already used (a 10-minute queue grace for an attempt that never gets a runner, `hosted-priority-minutes` for a running one), stand down with `outcome=deferred`, and publish `deferred` so the tier behind them is skipped outright instead of starting a machine; and the gate and the closer list the tiers in the new order, so the gate's `succeeded on <tier>` names the earliest tier that passed. A tier that cannot read the run now runs its own suite instead of dead-ending on the API, so a transient failure or a caller that grants no `actions` scope cannot lose a verdict. No consumer policy changes: the call site, the check name and every input stay as they were, and the tier that wins is the one the order names.
- toolkit: remove the retired compact distribution delta, its migration, layer builder, pin preflight and the ottplay-foss fixture. The delta governed only open-ott-play/ottplay-foss and was already disabled there, so no consumer or test used it. `--release-distribution-only` and the compact branch of `--vendored-check` are gone; every consumer is rendered and checked with the full renderer, and no consumer change is needed.
- renderer: exclude the vendored toolkit paths from a consumer's duplication analysis. SonarCloud automatic analysis reads a consumer's own `.sonarcloud.properties`, so a re-pin lands the same toolkit bytes next to the code they mirror and the gate reports them as duplicated new code: victron-venus/dbus-pump#190 was green on every repository check and failed the SonarCloud quality gate at 6.9% duplication on new code against a 3% ceiling. The renderer now merges one `sonar.cpd.exclusions` line naming exactly the Python files it generates — the vendored `scripts/*.py` and both exported test suites — into the consumer's Sonar configuration (`.sonarcloud.properties`, or `sonar-project.properties` when that is the file the repository uses), keeps every existing entry and property, and writes nothing into a repository that has no Sonar configuration. A consumer's own scripts stay analyzed.

### Upgrade

Consumers take this fix by re-rendering: move `versioning.toolkit_revision`, any `runner_ladder.toolkit_ref` and every direct toolkit `@<sha>` caller to this commit, then run `scripts/install_release.py`. A repository that signs candidates gains the `id-token: write` grant its signing adapter already declared, so its release pipeline starts again; nothing else needs a declaration. A consumer with a Sonar configuration gains the duplication exclusion in the same re-render, merged into the file it already uses, and an organisation line that names another owner is corrected to the repository's own. A consumer without one now receives a generated `.sonarcloud.properties` naming the organisation that owns it, so `scripts/install_release.py --check` reports that file as drift until it is committed. The same re-render writes the new signer module lock, so a consumer that builds the patched signer moves with it. It also writes the workflow lock's empty `local` map for a consumer with no locally patched bundle, so a consumer test may require that key instead of asserting the map is non-empty. Publishing this source release does not update consumer pins.

### Security

- signer: move the reviewed Cosign module lock past CVE-2026-85280. Trivy reports `github.com/go-openapi/swag/yamlutils` v0.26.1 in `.github/cosign/go.mod` as HIGH: uncontrolled resource consumption through YAML anchor and alias expansion in `YAMLToJSON`, fixed in v0.27.1. On `main` the `checks / check-1 / Full-source security scan / Trivy Scan` job failed with exit code 1 because of it, so `CI gate` and `Release gate` failed too. The lock now pins `swag/yamlutils`, `swag/conv`, `swag/jsonutils`, `swag/typeutils` and the new `swag/pools` module at v0.27.1; nothing else changes, `go mod download` leaves both files byte-identical, `go mod verify` passes and the patched Cosign builds from the locked files. The scan stays as strict as it was: the same severities, scanners and exit code, with no ignore entry.

A rendered caller grants only what its called workflows declare: the renderer computes each local call's permissions from the callee's own `workflow_call` block, adds nothing beyond that union, and fails the render instead of writing a caller that cannot grant a scope. The fix restores the grants a real signing pipeline requires; it never widens a job past what the callee already declares, and GitHub still rejects a run whose caller omits one.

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
