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
as an organisation, and it depends on nothing but the scheduler. A provider that
publishes a usage endpoint is a cross-check at best, never the source: the figure
that decides a block is the figure GitHub will bill.

Two caveats are worth stating plainly.

- Both sides round a job **up** to a whole minute, so the two figures are
  comparable rather than identical to the second. A safety margin belongs in the
  threshold, never in the arithmetic.
- Ubicloud's premium machines keep the `ubicloud-standard-*` label and bill 1.6
  times the standard rate, so an account with premium enabled consumes 1.6 times
  the ledger's figure. The 90% threshold carries that margin; turning premium off
  in the account settings removes the difference.

## What a minute costs, per provider

A minute is not a unit of size, so the arithmetic differs by provider. Every
multiplier below is a published rate, not an estimate.

| provider | allowance | unit | one Basic-2 minute costs | larger sizes |
| --- | --- | --- | --- | --- |
| sengi | 3,000 | credits | 1 credit | Basic 4 = 2, Basic 8 = 4; Premium is 3× Basic at the same size (3, 6, 12) |
| Ubicloud | 1,250 | minutes | 1 minute | `standard-{4,8,16,30}` cost `{2,4,8,15}` 2-vCPU minutes; `-arm` sizes the same |
| Blacksmith | 3,000 | minutes | 1 minute | one size today |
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

- **Block.** When a provider's measured usage is at or over the threshold — 90%
  by default, `--threshold` or the dispatch's `threshold_percent` to move it — the
  job writes `exhausted` to that provider's lever at the organisation level *and*
  at every repository in the account. Both levels, because GitHub resolves a
  repository value ahead of an organisation one: a block written only at the top
  is defeated by any repository that carries its own lever.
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
by that job alone: a scheduled job never pushes to the default branch.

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
          "providers": {
            "sengi": {"unit": "credits", "allowance": 3000, "used": 2712,
                      "unweighted_minutes": 2404, "percent": 90.4,
                      "threshold_percent": 90.0, "decision": "block"}
          },
          "decisions": [
            {"provider": "sengi", "lever": "CI_RUNNER_SENGI_BUDGET",
             "action": "block", "value": "exhausted", "writes": 31,
             "reason": "2712 of 3000 credits measured, 90.40% of the credits allowance, at or over the 90.0% threshold"}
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
| `github-hosted` | linux | x64 | yes | not declared | the ladder's hosted job requests `ubuntu-24.04`; GitHub's standard class differs between public and private repositories, so a ceiling would be a guess |
| `blacksmith` | linux | x64 | yes | 4 vCPU, memory unproven | the fleet's label is `blacksmith-4vcpu-ubuntu-2604`; Blacksmith publishes macOS and arm64 offerings this fleet has never qualified |
| `sengi` | linux | x64 | yes | 8 vCPU / 32 GiB | `sengi-{basic,premium}-{2,4,8}-ubuntu-2404`, with 8/16/32 GiB |
| `ubicloud` | linux | x64, arm64 | yes | 30 vCPU / 120 GiB | `ubicloud-standard-{2,4,8,16,30}` and `-arm` variants |
| `runcloud` | linux | x64, arm64 | yes | not declared | the fleet runs `runcloud-standard-4` and the arm64 lane `runcloud-arm64-h7`; no size catalogue is published |
| `self-hosted` | linux | x64 | **no** | 4 cores / 6 GiB | measured on the nuc (HOME-79), and the broker publishes no Docker daemon — `docs/RUNNER_SMOKE.md` |

A caller states the requirement once, in the ladder's inputs: `platform-os`,
`platform-arch`, `platform-cores`, `platform-memory-gb`, `platform-docker`. The
default is Linux x86-64 with no size requirement, which every tier serves — so a
repository that states nothing keeps exactly the four-tier attempt it had before.
An undeclared ceiling is not a ceiling of zero: a provider whose classes nobody
has recorded is still attempted, because the attempt is where the fact gets
measured.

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
ladder instead, and `skip_hosted` makes the hosted tier refuse the suite so the
fall-through to the tiers behind it is visible in one run.
