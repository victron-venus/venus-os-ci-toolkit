# Keeping a runner allowance honest

Three providers now give the fleet a free monthly allowance: Blacksmith's 3,000
minutes, sengi's 3,000 credits, Ubicloud's 1,250 minutes, and the private plan's
included hosted minutes. Each of them fails quietly when it runs out — the job
queues or is refused before its first step, and the run then says nothing about
why. [The budget job](../.github/workflows/runner-budget.yml) exists to stand a
tier down *before* that happens, and to put it back when the month renews.

## Where the number comes from

GitHub already knows what we ran. Every job records the label set it was placed
on, the second it started, the second it finished, and the runner that took it.
`scripts/runner_budget.py` reads exactly that:

1. enumerate every repository in the account (an organisation through
   `/orgs/{org}/repos`, a personal account through `/user/repos`, which is the
   only listing that can see that account's private repositories);
2. for each repository, list this month's runs and, for each run, its jobs;
3. round each job up to a whole minute, exactly as the provider does;
4. group the minutes by label family and convert them to the unit the allowance
   is written in.

That measurement is exact from our side, it works for a personal account as well
as an organisation, and it depends on nothing but the scheduler. It is also only
one side of the month: a provider may count a job differently, or count usage
GitHub never recorded, so where a provider publishes its own figure this pass
reads that too and records both. See [the provider's own
count](#the-providers-own-count) for the rule that decides between them.

Two caveats are worth stating plainly.

- Both sides round a job **up** to a whole minute, so the two figures are
  comparable rather than identical to the second. A safety margin belongs in the
  threshold, never in the arithmetic.
- **`ubicloud-standard-*` is a label, not a class.** Premium billing is a routing
  setting on the account, not a different label: Ubicloud's pricing page says a
  new account runs premium by default, that "you are billed by the minute based
  on the type of runner you're using", and premium lists $0.002 a minute at 2
  vCPU against the standard $0.00125 — 1.6 times at every size. So the weight is
  the **premium** rate (`2` vCPU = 1.6, `4` = 3.2, `8` = 6.4, `16` = 12.8, `30` =
  24 allowance minutes) and the threshold carries no margin for this at all. A
  weight taken from the standard rate under-counted every real minute by 60%,
  which spends the allowance before the block fires.
  Measured, not inferred: run 49741176864 asked for `ubicloud-standard-4` and the
  runner's own setup log reported `Label: ubicloud-standard-4`, `VM Family:
  premium`, 4 vCPU, project `pjdtvfzf7v126k6vah4f5ax5td`.

## The provider's own count

GitHub's job records are what this pass can always get. They are not what the
provider billed. So each tier that publishes a usage count is read as well, and
the pass records two figures per tier: `used` from GitHub's job records and
`provider.used` from the provider, with the endpoint it read and the instant it
answered.

**Either figure at the threshold decides, and the ledger publishes the
provider's.** A provider that counted more than we could see is a fact about the
month — a job GitHub recorded as one minute and the provider as two, a machine size
we weighted wrong, usage from a lane no repository of ours names — and averaging it
away would spend an allowance that is already gone. Both directions apply: the
provider cannot loosen a block the job records call for, and the job records cannot
loosen one the provider calls for. The two figures are `agree` within a minute or
2% of each other, `floor` where the job-record side is a partial read, and
`disagree` otherwise — reported as the disagreement it is, at the top of the
summary.

Each tier's verdict then carries one `figure`: the number a consumer should read,
with the source it came from. Where the provider publishes its own count that
number is `basis: "provider"` and complete by definition — `provider.used` and
`used` are still recorded side by side, so a reader sees both — and where none is
readable the job-record figure is published as `basis: "job-records"` with its
`unread` flag, its `unread_runs` count and its `upper` bound. That is the rule a
budget publisher needs: **a figure is not trustworthy because it is a number, only
because its source covers the month.**

| tier | what is published | what it takes | where it is read |
| --- | --- | --- | --- |
| Ubicloud | REST (Beta): `GET /project/{project_id}/billing/invoice/current` — month-to-date line items with `resource_type`, `resource_family` (the machine size), `amount`, `duration` and `cost` | `UBICLOUD_API_TOKEN` (project personal access token, created on the project's **Tokens** page in `console.ubicloud.com`) and `UBICLOUD_PROJECT_ID` (`pj…`) | `scripts/runner_budget.py`, weighted by size from `resource_family` |
| Blacksmith | no HTTP usage API; the CLI is the documented programmatic path — `blacksmith usage --start-time … --format json` ("billable minutes, billing minutes, runtime minutes, estimated cost") | `BLACKSMITH_ORG_TOKEN` (`blacksmith org-token create --label …`, organisation admin only) with the CLI installed on the runner, and `BLACKSMITH_ORG` | the same script, through the CLI |
| GitHub-hosted | documented REST: `GET /organizations/{org}/settings/billing/usage?year=&month=` (a user account on `/users/{login}/…`) — per-repository, per-SKU minute rows | the pass's own token, `admin:org` or the account owner | the same script, private repositories only — see below |
| sengi | **nothing**: `api.sengi.run` documents two reads only, the audit log and the team list. Credits, the spending cap and the invoices are dashboard pages | — | nothing to read; the tier is recorded `unverified` |

Three facts about the Ubicloud read that the code depends on:

- runner usage lands as one line item per machine size with
  `resource_type: GitHubRunnerMinutes`, so the minutes are summed from those
  items only — an invoice also carries VMs and storage;
- a record billed by amount carries its **minutes** in `amount` and a duration of
  `1`, which is why the read takes the larger of the two and never assumes the
  smaller unit;
- `resource_family` states the size **and the class** (`standard-2`,
  `premium-4`), so a 4-vCPU standard minute counts as two of the 2-vCPU minutes
  the allowance is written in and a premium one as 3.2. The class is taken from
  the family first, then from the rate the line reports: where an item carries
  both `cost` and `amount`, `cost / amount` is what the provider actually charged
  per minute and the dearer of the two readings is used, so a
  `standard-4`-labelled line billed at $0.004 is priced as the premium machine it
  turned out to be. The rate used for each family is published in the reading's
  `detail.rates`, with `source: invoice` or `published`. A line item whose size
  this pass cannot place is refused rather than weighted as one, and an invoice
  that is *entirely* such items is `unverified` with the sizes named.

A credential belongs to one project or organisation, so each is paired with the
account it measures: `UBICLOUD_ACCOUNT` and `BLACKSMITH_ORG`. A pass never reads
one account's provider figure against another account's repositories, and a
credential whose owning account is unset is reported rather than assumed — a
block written from the wrong account's month is worse than no cross-check.

The Blacksmith read needs its CLI on the runner, and this workflow does not
install one: the only documented install is a `curl | sh` script, and a pass that
pipes an unpinned installer into a shell to save a cross-check is a worse trade
than an `unverified` line. Install it at a verified revision on the lane that runs
the pass, add the token, and the read starts working with no code change.

`UBICLOUD_API_URL` exists for a self-hosted Ubicloud, which answers on its own
host; the ledger records the endpoint it actually read.

### When a provider cannot be read

No documented endpoint, no credential, an HTTP error, a CLI that refuses, an
answer in a shape that names none of its documented totals — each of these is
recorded as `unverified` **with the reason**, and the pass carries on and decides
on the GitHub figure. Three rules keep that honest:

- an unverified provider is never read as zero. A credential that is missing must
  not look like a month with no usage, because that is exactly the spend this
  exists to catch;
- a provider that reports 0 while GitHub recorded usage is `unverified`, not
  `agree`, so a provider that has not counted the month yet cannot vouch for it;
- the summary and the ledger state, per tier, which sources were read and whether
  they agreed. An unread provider is a line in the report, not a silence.

### GitHub-hosted: private repositories only

The per-product endpoint this pass first reached for, `GET
/orgs/{org}/settings/billing/actions`, no longer exists — it answers `HTTP 410 This
endpoint has been moved`. The documented replacement is
`GET /organizations/{org}/settings/billing/usage` (a user account answers on
`/users/{login}/…`), read with the pass's own token and filtered by `year` and
`month`: the unfiltered form carries one arbitrary repository per row instead of a
breakdown, so summing it produces a plausible, wrong answer.

That report includes **free** public-repository minutes as ordinary rows whose
dollars are discounted to zero — on `victron-venus` in December 2026 it reports
152,403 Actions Linux minutes at a net of `$0.00`, because those repositories are
public. Counting them would stand the hosted rung down for spending nothing, which
is the trap described under [what a minute costs](#what-a-minute-costs-per-provider).
So the figure counts **private repositories only**, matching how the GitHub job
records are counted, and the ledger and summary state how many minutes and how many
repositories were excluded as free:

- every row's `repositoryName` is matched against the visibility this pass already
  read from the account's repository listing — the report names no visibility;
- minutes are weighted by SKU exactly as `HOSTED_WEIGHT` weights the job records
  (Linux 1, Windows 2, macOS 10), and a SKU whose multiplier is not published — a
  larger-runner class, say — is refused rather than counted as a Linux minute;
- the free minutes excluded are recorded with their repository count, so a reader
  can see the exclusion was deliberate.

### When two readers blame different months

A block is a decision; a wide disagreement is a defect. When both figures for a
tier are readable, the job-record side covers **the whole month**, and one figure
is at least **twice** the other — including the case of nothing on one side and a
count on the other — the pass prints an error naming both figures and fails, even
when neither figure is over the threshold. The ledger is written and every block
is applied first: the evidence is published, and the failure says the arithmetic
needs a person rather than the month needs a lever. A factor that wide means one
of the two readers is reading the wrong thing.

**A partial read is a floor, not a counter-claim.** A run that was never listed
contributes *unknown* minutes, not zero, so a job-record figure summed from part
of the month can sit far under the provider's count without contradicting it. The
guard therefore reads coverage before it reads the gap:

| job-record side | the two figures | what the pass says |
| --- | --- | --- |
| covers every run of the window | agree | `agree` |
| covers every run of the window | differ by 2× or more | `disagree` — error, the pass fails |
| some runs unread | agree | `agree` |
| some runs unread | differ by 2× or more | `floor` — notice, the guard does not fire |

Before this distinction existed the guard fired on every run: `ha-homelab
github-hosted` read 0 minutes from job records against the provider's 192.0 while
21,988 runs of the month were unread, so every pass failed on its own backfill and
could never converge. An unread run is now carried as `unread_runs` on the figure,
a `coverage` block on the account, and a `floor` agreement on the cross-check row
— the distinction lives in the ledger's data, not only in the arithmetic.

## How the month converges

A month is a backfill, not a single read: 60,000 runs is more than one pass of
GitHub's hourly quota, so the pass is built to make bounded progress and resume.

- **A stable order.** Every run of the window the cache does not already carry is
  a work item, sorted oldest first and, inside one second, by repository and run
  id. Nothing about the order depends on how much has been read, so two passes
  agree about where they are.
- **A bound, divided.** An account reads until it has spent its share of
  `--api-budget` REST calls (4,000 by default, split equally between the accounts
  the pass measures, minus a reserve for the lever reads and writes that follow)
  and stops cleanly. Overflowing the quota loses the pass; stopping short leaves
  the rest to the next one. The share matters because one token carries the whole
  pass: with the ceiling available to each account in full, the first account in
  the list spends it all and every account behind it reports a month that never
  moved — measured on run 49879174417, where `victron-venus` read 848 runs and
  `ha-homelab`, `open-ott-play` and `4alvit` read none across 4,526 calls.
- **A cursor.** The position it stopped at is written beside the per-run costs, in
  the cache the workflow carries between runs:
  `{"since": …, "after": ["created_at", "repository", "run id"], "unread_runs": n}`.
  The next pass resumes after it instead of re-deriving the same partial window,
  and the cursor resets to `after: null` once the window is fully read, so the
  sweep after a complete one starts again from the oldest run and picks up
  whatever landed since. The cache is saved after every account, so one account's
  failure no longer discards another's progress.
- **Two copies of that cache, and the newer one wins.** `actions/cache` is the
  convenient copy and the fragile one: a repository's cache pool is capped (10 GB
  by default), eviction deletes by last access date, and this entry — 0.2 MB, read
  a handful of times a day, in a pool that is 93.6 % Go toolchain — is the first
  thing a full pool removes. Measured on 2026-12-17: one pass logged
  `Cache not found for input keys: runner-budget-cache-…` and restarted the month's
  walk, which costs about a week of coverage at the pass's own ceiling rather than
  one pass's minutes. The measurement is therefore published to the ledger branch
  as well (`runner-budget-cache.json`, beside `runner-budget.json`), it is read
  back with a `git fetch` rather than a REST call — so a refused API window cannot
  take it away either — and `runner_budget.py cache-resume` keeps whichever copy
  says it was written later (`written_at`, which is a stamp and never part of the
  arithmetic). Nothing usable is a cold start, exactly as before.
- **And the pool stops being filled by pull requests.** A cache is scoped to the
  ref that saved it, so a key `main` already holds is still a miss inside
  `refs/pull/<n>/merge`, and `actions/setup-go`'s own cache saved a full duplicate
  of the module tree on every pull-request run: measured on 2026-12-18, two merged
  pull requests held 1 386 MB + 830 MB each beside `main`'s identical copies, and
  five closed pull requests held 5 683 MB of the 10 425 MB pool. The shared wrapper
  (`actions/setup-go`) now restores on every run and saves only off a pull request
  and only when the restore missed, keyed by a fingerprint of every `go.sum` in the
  checkout; `.github/workflows/cache-prune.yml` deletes a closed pull request's
  copies through `scripts/prune_pull_request_caches.sh` — one ref, by id, only for a
  closed pull request, bounded, every refusal named. The 10 GB cap is not raised:
  the pool was duplication, not need.
- **A count of what is left.** `unread_runs` is the number of this month's runs
  nobody has looked at. `in_flight_runs` counts the ones still running: they are
  re-read every pass and are *not* unread, because treating them as unread is what
  kept `complete` permanently false while every completed run had been read.
  `truncated_repositories` names any repository whose listing hit `--max-runs`
  (4,000), because a listing that stopped at its bound is a run count nobody read.
- **An error bound.** For every tier, `bounds` is the floor plus the dearest run
  this pass has read, multiplied by the runs still unread: every unread run could
  have cost what the dearest one cost. The ledger and the run summary both carry
  it, so a reader never sees a bare number without its distance from the whole
  month.

The run summary states all of it per account — `N of this month's runs read (M
this pass); K still unread`, whether the figures below are floors or measurements,
the error bound per tier, and where the backfill resumes.

## What a minute costs, per provider

A minute is not a unit of size, so the arithmetic differs by provider. Every
multiplier below is a published rate, not an estimate.

| provider | allowance | unit | one Basic-2 minute costs | larger sizes |
| --- | --- | --- | --- | --- |
| sengi | 3,000 | credits | 1 credit | Basic 4 = 2, Basic 8 = 4; Premium is 3× Basic at the same size (3, 6, 12) |
| Ubicloud | 1,250 | minutes | 1 minute | `standard-{4,8,16,30}` cost `{2,4,8,15}` 2-vCPU minutes; `-arm` sizes the same |
| Blacksmith | 3,000 | minutes | 1 minute | `blacksmith-{4,8,16,32}vcpu-…` cost `{2,4,8,16}` 2-vCPU minutes — Blacksmith bills $0.004 a minute at 2 vCPU and $0.008 at 4, so the rate is linear in vCPU |
| GitHub-hosted | 2,000 | minutes | 1 minute (private repositories only) | `windows` 2×, `macos` 10× |

GitHub-hosted is counted for **private repositories only**. Standard runners on a
public repository are free and unlimited, so counting them would stand a tier
down for spending nothing — and the hosted tier's own condition says the same
thing, which is why `CI_HOSTED_BUDGET` is ignored on a public repository.

So 3,000 sengi credits is 3,000 minutes at 2 vCPU Basic, 1,500 at 4 and 750 at 8,
and a third of each on Premium. The sengi billing month is UTC and unused credits
do not carry over; so is Ubicloud's month, and so is the reset.

## What it decides

`measure` writes two things and `reset` writes one:

- **Block.** When a provider's usage is at or over the threshold — 90% by
  default, `--threshold` or the dispatch's `threshold_percent` to move it — the
  job writes `exhausted` to that provider's lever at the organisation level *and*
  at every repository in the account. The usage that crosses may be either figure:
  the minutes summed from GitHub's job records or the provider's own count, and
  the reason names both when both are readable. Both levels are written, because
  GitHub resolves a repository value ahead of an organisation one: a block
  written only at the top is defeated by any repository that carries its own
  lever.
- **Hold.** A provider under its threshold is left exactly as it is. A
  measurement never restores a lever, because a person may have stood that
  provider down deliberately and a scheduled job must not overrule them.
- **Held, and named as a disagreement.** When the lever already reads
  `exhausted` but this pass measured the provider *under* its threshold, the pass
  records that as its own decision with both figures in the reason — the measured
  spend, the percentage and the lever it found — and writes nothing. The two can
  both be true: an allowance spent before this month, a plan limit GitHub bills
  differently, or a lever somebody set from the account's own count (the
  `victron-venus` Blacksmith minutes of December 2026 are the worked example).
  A silent pass that unblocked such a tier would spend an allowance the operator
  knows is gone; a pass that hid it would leave the disagreement unread.
- **Restore.** At 00:00 UTC on the first of the month — the reset job, which has
  no dependency on the measurement and so runs even when the measurement failed —
  every lever goes back to `available` at every level. It sets an absolute value
  rather than clearing one, so running it twice changes nothing.

Every pass opens by stating what its token governs: for each of the four owners
(`4alvit`, `ha-homelab`, `victron-venus`, `open-ott-play`) it prints the owner
endpoint's status, the variables listing's status and whether a write is
permitted — proved by creating and deleting one namespaced probe variable
(`CI_RUNNER_BUDGET_PROBE`, never a lever), with the status alone recorded and no
value ever read out or printed. A personal account has no organisation variables
at all, so for `4alvit` the reach is proved by writing that probe variable in one
of its own repositories: per-repository is the complete answer there, and only a
refused read or a refused write is reported as an owner the pass cannot govern. A fine-grained token is bounded by its resource
owner and nothing about it says so, so a pass states its reach at the start
instead of discovering it at 90% of the way through; an owner it cannot govern is
named as a warning and its levers are left exactly as they are.

A personal account has no organisation scope at all, so every lever there is
written per repository. An account with no `admin:org` on the token fails loudly
on its first organisation write rather than reporting a block it never applied.

Reading an organisation's variables needs that same permission, so a pass behind
a token that lacks it records the lever as **unread** — the variable, the reason
and the provider — measures the month anyway, and plans nothing for that
provider. It is never mistaken for a lever that is unset, and a value the pass
could not read is never written over blind. The job summary lists each one, so a
missing permission reads as a missing permission rather than as a quiet month.

## The ledger

`runner-budget.json` records the month, the measured usage per provider, the
percentage, the decision and the reason for it, so the history is auditable
without reading a log. It lives on the `ci-runner-budget-ledger` branch, written
by that job alone: a scheduled job never pushes to the default branch. Every
account also carries the `coverage` of its job-record figures — how much of the
month they rest on — so a reader of the file can tell a measurement from a floor
without knowing anything about the pass that wrote it.

```json
{
  "schema": 1,
  "months": {
    "2026-12": {
      "accounts": {
        "victron-venus": {
          "scope": {"kind": "org", "name": "victron-venus"},
          "applied": true,
          "repositories": 30,
          "complete": false,
          "unread_runs": 17612,
          "coverage": {
            "complete": false, "unread_runs": 17612, "in_flight_runs": 2,
            "read_runs": 4376, "read_this_pass": 4000,
            "window": {"since": "2026-12-01T00:00:00Z", "until": "2026-12-16T01:17:44Z"},
            "cursor": {"since": "2026-12-01T00:00:00Z",
                       "after": ["2026-12-09T22:41:03Z", "victron-venus/inverter-gateway", "5371"],
                       "unread_runs": 17612},
            "truncated_repositories": [],
            "bounds": {"sengi": 2988.0, "ubicloud": 640.0, "github-hosted": 812.0}
          },
          "providers": {
            "sengi": {"unit": "credits", "allowance": 3000, "used": 2712,
                      "unweighted_minutes": 2404, "percent": 90.4,
                      "unread": true, "unread_runs": 17612, "upper": 2988.0,
                      "figure": {"value": 2712, "unit": "credits", "basis": "job-records",
                                 "complete": false, "unread": true, "unread_runs": 17612,
                                 "upper": 2988.0},
                      "provider": {"status": "unverified", "used": null,
                                   "source": {"kind": "none",
                                              "documented": "https://sengi.run/docs/enterprise"},
                                   "reason": "Sengi publishes no usage, billing or credit endpoint…"},
                      "provider_used": null, "provider_percent": null, "delta": null,
                      "agreement": "unverified", "decided_by": "github",
                      "decided_used": 2712, "decided_percent": 90.4,
                      "threshold_percent": 90.0, "decision": "block"}
          },
          "cross_check": [
            {"provider": "github-hosted", "unit": "minutes", "github": 0, "provider_used": 192.0,
             "status": "read", "agreement": "floor", "delta": 192.0, "decision": "hold",
             "decided_by": null, "unread": true, "unread_runs": 17612, "upper": 812.0,
             "preferred": "provider", "read_at": "2026-12-16T01:17:44Z"},
            {"provider": "ubicloud", "unit": "minutes", "github": 30, "provider_used": 1200,
             "status": "read", "agreement": "disagree", "delta": 1170, "decision": "block",
             "decided_by": "provider", "unread": false, "unread_runs": 0, "upper": null,
             "preferred": "provider",
             "endpoint": "https://api.ubicloud.com/project/pj…/billing/invoice/current",
             "read_at": "2026-12-16T03:18:04Z", "reason": ""}
          ],
          "decisions": [
            {"provider": "sengi", "lever": "CI_RUNNER_SENGI_BUDGET",
             "action": "block", "value": "exhausted", "writes": 31,
             "reason": "2712 of 3000 credits measured, 90.40% of the credits allowance, at or over the 90.0% threshold; that figure is a floor, because 17612 run(s) of this month are unread, so the spend is at least this and a block from it can only be early"}
          ]
        }
      }
    }
  }
}
```

## What each tier can serve

A tier is a machine, and a machine is not universal: a macOS suite offered to a
Linux-only pool lands elsewhere and fails there, an arm64 suite offered to an
amd64 pool fails the same way, and a job asking for more than a provider's
largest class queues or thrashes. None of that is a provider outage, so none of it
is something the ladder should learn by attempting the tier.
[`scripts/runner_capabilities.py`](../scripts/runner_capabilities.py) is the one
declaration, and the ladder's `if:` on every tier carries the expression it
renders — a test fails when the two disagree.

| tier | os | arches | docker | largest declared class | source |
| --- | --- | --- | --- | --- | --- |
| `github-hosted` | linux | x64 | yes | 4 vCPU / 16 GiB public, 2 vCPU / 8 GiB private | the ladder's hosted job requests `ubuntu-24.04`, and GitHub's standard class for that request depends on the repository: the condition carries both, keyed on `github.event.repository.private` |
| `blacksmith` | linux | x64 | yes | 4 vCPU, memory unproven | the fleet's label is `blacksmith-4vcpu-ubuntu-2604`; Blacksmith publishes macOS and arm64 offerings this fleet has never qualified |
| `sengi` | linux | x64 | yes | 4 vCPU / 16 GiB | its known-good label `sengi-basic-4-ubuntu-2404`; sengi publishes 2, 4 and 8 vCPU, and the fleet lights the 4 |
| `ubicloud` | linux | x64, arm64 | yes | 4 vCPU / 16 GiB | its known-good label `ubicloud-standard-4`; Ubicloud publishes 2 to 30 vCPU, and the fleet lights the 4 |
| `runcloud` | linux | x64, arm64 | yes | not declared | the fleet runs `runcloud-standard-4` and the arm64 lane `runcloud-arm64-h7`; no size catalogue is published |
| `self-hosted` | linux | x64 | **no** | 4 cores / 6 GiB | measured on the nuc (HOME-79), and the broker publishes no Docker daemon — `docs/RUNNER_SMOKE.md` |

A caller states the requirement once, in the ladder's inputs: `platform-os`,
`platform-arch`, `platform-cores`, `platform-memory-gb`, `platform-docker`,
`platform-tools`. The default is Linux x86-64 with no size requirement, which
every tier serves — so a repository that states nothing keeps exactly the
four-tier attempt it had before. An undeclared ceiling is not a ceiling of zero:
a provider whose classes nobody has recorded is still attempted, because the
attempt is where the fact gets measured.

`platform-tools` is that same rule applied to the tools a suite needs rather than
to its machine. It takes a comma-separated list, and `MISSING_TOOLS` in
`scripts/runner_capabilities.py` records a tool a tier's **image** is measured not
to carry — the way `docker` records a daemon a lane does not publish. A tier with
no record is still offered the job, so an unmade measurement never refuses work a
machine can run; only a measured absence does. Today the private pool is the one
tier with such a record, and it is Clang: its image installs `build-essential`, so
`c++` is g++ and `clang++` is absent, which
`victron-venus/esphome-jbd-bms-mqtt` run 50444928739 measured from inside a job —
`AssertionError: unexpectedly None : Install clang++ for C++ static analysis`
after the same suite passed on `github-hosted`. A suite that needs Clang now
states `platform-tools: clang++` and is handed to a tier that can compile what it
declares instead of failing on the one that cannot.

One lane has two classes and the workflow knows which one it gets. GitHub answers
an `ubuntu-24.04` request with 4 vCPU / 16 GiB on a public repository and 2 vCPU /
8 GiB on a private one, so `PRIVATE_CLASS` declares the second beside the first
and the rendered condition carries both —
`((github.event.repository.private != true && platform-cores <= 4 && platform-memory-gb <= 16) || (github.event.repository.private == true && platform-cores <= 2 && platform-memory-gb <= 8))`.
A single ceiling would have been wrong in one direction or the other: 4 alone
offers a private repository a machine GitHub will not give it, and 2 alone
refuses a job a public repository can run.

**A ceiling is what the lit label serves, not what the provider's catalogue
holds.** `LIT_LABELS` in `scripts/runner_capabilities.py` records the label each
tier's ladder job is placed by, and the ceiling is derived from it: a provider's
largest class is a machine nobody asked for, so a ceiling taken from it said yes
to `platform-cores: 8` and landed the job on a 4-vCPU runner. Lighting a larger
label is a change to that table in the same commit that sets the variable. A
refusal names the machine behind the label — `the job asks for 8 cores, and
ubicloud serves linux on x64/arm64 with a Docker daemon; its lit label
ubicloud-standard-4 serves 4 cores / 16 GiB` — because a reason that quotes only
the requirement leaves the reader to find the lane themselves.

One tier is not a capability question at all. **Blacksmith provisions runners
only inside an organisation**, so the ladder refuses it for a user-owned
repository whatever its variables say, and the measurement job never writes a
Blacksmith lever onto one.

## Where the pass runs

The measurement and the reset take hosted compute by default, through
`CI_RUNNER_BUDGET_LABELS`. That default is a correctness requirement, not a
preference: a pass that ran on a provider it measures could be skipped by the
lever it is about to write, and the month would then go unmeasured. The variable
exists for an operator who wants the pass somewhere else, and that somewhere must
be a lane none of the measured levers can close.

## Running it by hand

The workflow dispatches with a dry run by default, which measures and reports
without writing anything:

```sh
gh workflow run runner-budget.yml --repo victron-venus/venus-os-ci-toolkit \
  -f accounts=victron-venus -f dry_run=true
```

The allowance override proves a crossing without waiting for one — an empty value
measures the month and blocks nothing:

```sh
python3 scripts/runner_budget.py measure --accounts victron-venus \
  --allowance sengi=10 --apply
```

## Proving a tier before the fleet is pointed at it

A tier's label is a claim: that a runner carries it and that it serves a job at
all. [The tier proof](../.github/workflows/runner-tier-proof.yml) measures that
claim in one job on exactly those labels, printing the runner name, the labels
GitHub recorded and the architecture. Dispatched with no labels it calls the
ladder instead, and `skip_hosted` makes the hosted tier refuse the job before its
suite — a provider refusal, which is the shape the ladder falls through, and not
a suite failure, which is a verdict about the commit that stops the walk — so the
fall-through to the tiers behind it is visible in one run.
