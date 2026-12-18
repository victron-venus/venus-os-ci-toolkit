#!/usr/bin/env python3
"""Keep every runner provider inside its free monthly allowance.

GitHub already knows what this fleet ran: every job records the labels it was
placed on, the second it started and the second it finished. That is one figure,
and it is the one this module can always get. Where a provider publishes its own
count, the pass reads it too and records both figures side by side, because a
provider that has billed more than our job records show is a fact about the
month, not an opinion to average away.

    | figure   | what it is                                        |
    | ---      | ---                                               |
    | github   | the minutes this pass summed from job records     |
    | provider | the minutes the provider's own ledger reports     |

The two decide together, and they decide the same way round: whichever is
higher stands the tier down. Nothing here can loosen a block.

A provider whose usage cannot be read — no documented endpoint, no token, an
error, an answer in a shape this module does not recognise — is recorded as
`unverified` with the reason, and the pass carries on and decides on the GitHub
figure. It is never read as zero, because a missing credential that looked like
an empty month would hide exactly the spend this exists to catch.

What turns each tier's own read on. None of these is configured here today, so
every tier reports `unverified` and GitHub's job records decide on their own:

* **Ubicloud** — `UBICLOUD_API_TOKEN` (a project personal access token, created on
  the project's *Tokens* page at console.ubicloud.com), `UBICLOUD_PROJECT_ID`
  (`pj…`) and `UBICLOUD_ACCOUNT` (the owner whose repositories run there). The
  read is the documented `GET /project/{id}/billing/invoice/current`.
* **Blacksmith** — `BLACKSMITH_ORG_TOKEN` and `BLACKSMITH_ORG`, with the CLI
  installed on the runner. The token is minted by `blacksmith org-token create
  --label …`, which needs an organisation admin and nothing else.
* **sengi** — nothing turns it on: `api.sengi.run` documents an audit log and a
  team list and no usage, billing or credit endpoint, so the credits, the
  spending cap and the invoices are dashboard pages. The tier reports
  `unverified` with that link rather than reading a page a person has to scrape.
* **GitHub-hosted** — no credential of its own; it is read with `GH_TOKEN` from
  the documented billing usage report, private repositories only.

    python3 scripts/runner_budget.py measure --accounts victron-venus
    python3 scripts/runner_budget.py measure --accounts 4alvit --apply
    python3 scripts/runner_budget.py reset --accounts victron-venus,4alvit

`measure` sums this UTC month's minutes per provider by label family, converts
them to the unit the allowance is written in — a sengi credit costs one Basic
2-vCPU minute, so a job's credits are its minutes times its vCPU and Premium
multipliers — and, at the threshold, writes `exhausted` at the organisation and
the repository level. `reset` restores every lever to `available`.

The month is a bounded, resumable backfill. A pass reads until it has spent its
REST budget, records the position in a cursor beside its per-run costs, and the
next pass resumes there, so successive hourly passes converge on the whole month
instead of re-deriving the same partial window. What is still unread is carried as
`unread_runs` and named in the ledger as the floor it makes of every figure.

An unread run is unknown minutes, not zero. That distinction is the difference
between a pass that converges and one that fails forever: a partial read can sit
far under a provider's own count without contradicting it, so the divergence guard
reads coverage before it reads the gap and only fires where the job-record side
covers the whole window.

Three facts decide the arithmetic, and each is a published rate rather than a
guess:

* A provider rounds a job up to a whole minute, and so does this module, so the
  two figures are comparable. The safety margin belongs in the threshold, never
  in the arithmetic.
* A minute is not a unit of size. Ubicloud bills linearly from 2 vCPU, so a
  4-vCPU minute consumes two of the 2-vCPU minutes its allowance counts; sengi
  Basic doubles per vCPU step and Premium is three times Basic at the same size.
* GitHub counts a private-repository hosted minute and nothing else: standard
  runners on a public repository are free and unlimited, so counting them would
  stand a tier down for spending nothing.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = 1
# The cache stores what one run cost, so a change to the weights or to the cost
# arithmetic makes every cached entry wrong. It carries its own version for that
# reason: a corrected multiplier must never be masked by a stale measurement.
#
# Version 4 adds the backfill cursor beside the per-run costs. Version 3 files are
# lifted rather than discarded, because the runs they already measured are still
# measured: a schema bump that threw away a half-read month would undo the very
# progress this file exists to carry.
CACHE_SCHEMA = 4
LIFTED_CACHE_SCHEMA = 3
LEDGER = "runner-budget.json"
# What one pass leaves unspent at the end of its reads, for the lever reads, the
# plan and the writes that follow. A pass that spent its whole budget on job
# listings fails after measuring, and its own account-level levers are what the
# next step cannot read.
READ_RESERVE = 50

# What each allowance is written in. A sengi credit is one Basic 2-vCPU minute;
# the other providers publish minutes.
ALLOWANCES = {
    "sengi": {"allowance": 3000, "unit": "credits"},
    "ubicloud": {"allowance": 1250, "unit": "minutes"},
    "blacksmith": {"allowance": 3000, "unit": "minutes"},
    "github-hosted": {"allowance": 2000, "unit": "minutes"},
    # run.cloud bills a dollar credit and no published rate turns it into
    # minutes, so the month is measured and recorded but held rather than
    # blocked: a threshold over a number nobody published is a guess wearing a
    # budget's clothes.
    "runcloud": {"allowance": None, "unit": "minutes"},
}
# The tiers whose allowance is spent by private repositories only, because the
# same minutes are free and unlimited on a public one.
PRIVATE_ONLY = ("github-hosted",)
LEVERS = {
    "sengi": "CI_RUNNER_SENGI_BUDGET",
    "ubicloud": "CI_RUNNER_UBICLOUD_BUDGET",
    "blacksmith": "CI_RUNNER_BLACKSMITH_BUDGET",
    "github-hosted": "CI_RUNNER_HOSTED_BUDGET",
    "runcloud": "CI_RUNNER_CLOUD_BUDGET",
}
# `CI_HOSTED_BUDGET` is the name the ladder carried before the hosted lever was
# named like the others, and repositories still hold it. The index and the tier
# both read it and this module writes it alongside the canonical name, so a
# leftover hand-set value can never disagree with a measured one.
ALIASES = {"github-hosted": ("CI_HOSTED_BUDGET",)}
# Blacksmith provisions runners only inside an organisation, so a user-owned
# repository has no such tier and must never be handed its label — a stray
# variable there would queue forever with nothing able to take the job.
ORGANISATION_ONLY = ("blacksmith",)
LABEL_VARIABLES = {
    "sengi": "CI_RUNNER_SENGI_LABELS",
    "ubicloud": "CI_RUNNER_UBICLOUD_LABELS",
    "blacksmith": "CI_RUNNER_BLACKSMITH_LABELS",
    "runcloud": "CI_RUNNER_CLOUD_LABELS",
}
PROVIDERS = ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud")

# A sengi Basic minute at 2 vCPU is one credit and the rate is linear in vCPU
# from there. Premium is $0.003 against Basic's $0.001 at the same size, so it
# costs three times as much and therefore three credits a minute.
SENGI_WEIGHT = {"basic": {"2": 1, "4": 2, "8": 4}, "premium": {"2": 3, "4": 6, "8": 12}}
# Blacksmith bills $0.004 a minute at 2 vCPU and $0.008 at 4 — linear in vCPU, so
# a size costs half its vCPU count in the 2-vCPU minutes the allowance counts.
BLACKSMITH_WEIGHT = {"2": 1, "4": 2, "8": 4, "16": 8, "32": 16}
# Ubicloud bills $0.00125 a minute at 2 vCPU, $0.0025 at 4 and $0.005 at 8 on the
# standard class: linear in vCPU, so a standard size costs half its vCPU count in
# 2-vCPU minutes. Premium bills $0.002, $0.004, $0.008 — 1.6 times that at every
# size — and a premium account keeps the `ubicloud-standard-*` label, because
# premium is a routing setting rather than a label: Ubicloud's pricing page says
# premium is what a new account runs by default and that a job "is billed by the
# minute based on the type of runner you're using". A label therefore names no
# class, and these figures are the dearer class on purpose. A budget that
# under-counts spends the allowance before it blocks; one that over-counts blocks
# a tier early, which is visible, recoverable and the only direction that is safe.
UBICLOUD_WEIGHT = {"2": 1.6, "4": 3.2, "8": 6.4, "16": 12.8, "30": 24}
# What one standard 2-vCPU minute costs, which is the unit the allowance is
# written in, and the premium class's multiple of it. Both are used to price an
# invoice line from the rate that line reports.
UBICLOUD_STANDARD_MINUTE_USD = 0.00125
UBICLOUD_PREMIUM_FACTOR = 1.6
# GitHub's own multipliers for a private-repository hosted minute.
HOSTED_WEIGHT = {"windows": 2, "macos": 10}
SENGI = re.compile(r"sengi-(basic|premium)-(\d+)(?:-[a-z0-9][a-z0-9.-]*)?\Z")
UBICLOUD = re.compile(r"ubicloud-standard-(\d+)(?:-arm)?(?:-ubuntu-\d+)?\Z")
BLACKSMITH = re.compile(r"blacksmith-(\d+)vcpu-[a-z0-9][a-z0-9.;=-]*\Z")
# Any other Blacksmith machine — macOS, an ARM class, a size nobody published — is
# a machine this pass cannot price, which is a defect to report rather than a pool
# to leave out of the month.
BLACKSMITH_ANY = re.compile(r"blacksmith-[a-z0-9][a-z0-9.;=-]*\Z")
RUNCLOUD = re.compile(r"runcloud-[a-z0-9][a-z0-9.-]*\Z")
HOSTED = re.compile(r"(ubuntu|windows|macos)-[a-z0-9][a-z0-9.-]*\Z")

# Where each provider's own count of the month can be read, and what reading it
# takes. Every entry below was read from the provider's published documentation
# on 2026-12-16; `documented` is the page a reader can check, and an entry that
# says `none` says plainly that no usage endpoint is published rather than
# pointing at a dashboard to scrape.
PROVIDER_SOURCES = {
    "ubicloud": {
        "kind": "http",
        "documented": "https://ubicloud.com/docs/api-reference/billing/get-the-current-invoice",
        "env": "UBICLOUD_API_TOKEN",
        "created": "console.ubicloud.com, the project's Tokens page, as a project personal "
                   "access token",
        "owner": "UBICLOUD_ACCOUNT",
        "project": "UBICLOUD_PROJECT_ID",
    },
    "blacksmith": {
        "kind": "command",
        "documented": "https://docs.blacksmith.sh/blacksmith-cli/usage",
        "env": "BLACKSMITH_ORG_TOKEN",
        "created": "`blacksmith org-token create --label <name>` as an organisation admin; the "
                   "token is printed once",
        "owner": "BLACKSMITH_ORG",
    },
    "sengi": {
        "kind": "none",
        "documented": "https://sengi.run/docs/enterprise",
        "reason": "Sengi publishes no usage, billing or credit endpoint: its project API keys "
                  "read the audit log and the team list only, and the free credits, the "
                  "spending cap and the invoices are dashboard pages, so there is nothing to "
                  "read without scraping one",
    },
    # Not read yet, and each for a reason that is a fact rather than a gap in this
    # pass. `github-hosted` has no second figure because the per-product endpoint
    # is gone and its replacement cannot tell billed minutes from free ones;
    # `runcloud` bills a dollar credit whose balance is readable but whose
    # allowance this pass does not have, so a minute count has nothing to be
    # compared against.
    "github-hosted": {
        "kind": "github",
        "documented": "https://docs.github.com/en/rest/billing/usage",
        "env": "GH_TOKEN",
    },
    "runcloud": {
        "kind": "none",
        "documented": "https://docs.run.cloud/cli/latest",
        "reason": "run.cloud reads a per-sandbox billed cost and a credit balance "
                  "(`runcloud credits --json`), but this tier's allowance is a dollar credit "
                  "with no published rate into minutes, so a minute count has nothing to be "
                  "measured against and the month is recorded unmetered",
    },
}
# Ubicloud writes a runner's billed minutes under this resource type, and the
# machine it ran on is the line item's `resource_family` — the size, not the
# job, and the only place the class is stated rather than assumed. A record
# billed by amount carries its minutes in `amount` and a duration of 1
# (`BillingRecord#duration`), which is why both are read and the larger of the
# two is taken: whichever reading a deployment uses, the figure is not
# under-counted.
UBICLOUD_RUNNER_TYPE = "GitHubRunnerMinutes"
# The money fields the current-invoice document publishes, recorded as raw
# readings so a spend can be quoted in dollars beside the minutes it blocks on.
UBICLOUD_INVOICE_MONEY = ("status", "begin", "end", "invoice_number", "currency",
                          "subtotal", "discount", "credit", "tax", "total",
                          "projected_total", "charge_currency", "charge_amount_cents")
# What a field named like a spending cutoff is looked for by: `billing/invoice/
# current` is documented to carry an amount, and whether it also carries the
# project's limit is what the first real read is asked to say.
UBICLOUD_LIMIT_WORDS = ("limit", "cap", "budget", "quota", "threshold")
BLACKSMITH_USAGE = "blacksmith usage --format json"
BEARER = "Bearer "
UBICLOUD_FAMILY = re.compile(r"(standard|premium)-(\d+)(?:-arm)?\Z")
DEFAULT_UBICLOUD_API = "https://api.ubicloud.com"
# Two readers of the same month may differ at the edges — a job GitHub recorded and
# the provider rounded differently — but a factor this wide means one of them is
# reading the wrong thing, so the pass says so and fails rather than publishing a
# pair of numbers nobody should trust.
DIVERGENCE = 2.0
# The names `blacksmith usage` documents its totals under. The CLI's JSON is not
# documented field by field, so the pass reads the totals it names and declares
# `unverified` rather than guessing when none of them is there.
BLACKSMITH_TOTALS = ("billable_minutes", "total_billable_minutes", "billing_minutes",
                     "total_billing_minutes", "total_minutes", "minutes")

MISSING = "HTTP 404"


class Failure(Exception):
    """A measurement or a write that cannot be completed or cannot be trusted."""


class RateLimited(Failure):
    """The API refused every further call until its window resets.

    A refusal is not a slow answer, and waiting inside a pass for it is worse
    than stopping: the pass holds no state a sleep can protect, the cache already
    carries what it read, and a scheduled job that sits silent for an hour looks
    exactly like a hung pass. So the pass stops the way it stops at its own API
    budget — cleanly, with the runs it did not reach named — and says how long the
    window asks a caller to wait.
    """

    def __init__(self, wait_seconds, detail):
        self.wait_seconds = max(0, int(wait_seconds))
        self.detail = detail
        super().__init__("%s; the window reopens in %ds" % (detail, self.wait_seconds))


def ledger_path(value):
    """A ledger path this tool is allowed to touch.

    `--ledger` and `--cache` are command-line paths, so they are resolved and
    confined to the checkout this runs in and the runner's own temporary
    directory: a scheduled job has no business writing a ledger anywhere else,
    and a path that leaves both is refused rather than followed.
    """
    candidate = Path(value).expanduser().resolve()
    roots = [Path.cwd().resolve()]
    if os.environ.get("RUNNER_TEMP"):
        roots.append(Path(os.environ["RUNNER_TEMP"]).resolve())
    if not any(candidate == root or root in candidate.parents for root in roots):
        raise Failure("refusing to write %s: it is outside %s"
                      % (candidate, ", ".join(str(root) for root in roots)))
    return candidate


def family(label):
    """The provider a label names and what one minute on it costs, or None.

    A label that names no measured family is skipped rather than counted under
    the nearest one: a job on an unknown pool is a pool nobody budgeted for, and
    counting it as somebody else's spend would block the wrong provider.
    """
    label = str(label or "").strip().lower()
    match = SENGI.match(label)
    if match:
        tier, cpu = match.group(1), match.group(2)
        weight = SENGI_WEIGHT[tier].get(cpu)
        if weight is None:
            raise Failure("sengi label names no published size: %s" % label)
        return "sengi", weight
    match = UBICLOUD.match(label)
    if match:
        weight = UBICLOUD_WEIGHT.get(match.group(1))
        if weight is None:
            raise Failure("ubicloud label names no published size: %s" % label)
        return "ubicloud", weight
    match = BLACKSMITH.match(label)
    if match:
        weight = BLACKSMITH_WEIGHT.get(match.group(1))
        # A label that names a machine without a published size is a defect, not a
        # machine to guess at: charging a 16-vCPU month as one minute would hide it.
        if weight is None:
            raise Failure("blacksmith label names no published size: %s" % label)
        return "blacksmith", weight
    if BLACKSMITH_ANY.match(label):
        raise Failure("blacksmith label names no published size: %s" % label)
    if RUNCLOUD.match(label):
        return "runcloud", 1
    match = HOSTED.match(label)
    if match:
        return "github-hosted", HOSTED_WEIGHT.get(match.group(1), 1)
    return None


def job_cost(labels, minutes):
    """What one job cost, per provider, from its labels and its whole minutes."""
    cost = {}
    for label in labels:
        named = family(label)
        if named is None:
            continue
        provider, weight = named
        # A job carries one placement label per family, so the dearest reading of
        # its own labels is what it consumed: two sizes in one family cannot both
        # have been the machine it ran on.
        cost[provider] = max(cost.get(provider, 0), weight * int(minutes))
    return cost


def whole_minutes(started, completed):
    """A job's minutes, rounded up the way the provider rounds them.

    A job that never started billed nothing and one still running has no final
    figure yet: both return 0, so the next pass measures the run rather than
    recording a value that will grow.
    """
    if not started or not completed:
        return 0
    began, ended = _instant(started), _instant(completed)
    if ended <= began:
        return 0
    return max(1, int(math.ceil((ended - began).total_seconds() / 60.0)))


def _instant(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def month_of(moment=None):
    return (moment or datetime.now(timezone.utc)).strftime("%Y-%m")


def month_start(moment=None):
    return (moment or datetime.now(timezone.utc)).strftime("%Y-%m-01T00:00:00Z")


def unverified(provider, reason, *, endpoint=None, detail=None):
    """A provider figure that could not be read, and the reason a person can act on."""
    source = PROVIDER_SOURCES.get(provider) or {}
    return {"provider": provider, "status": "unverified", "used": None,
            "unit": ALLOWANCES.get(provider, {}).get("unit", "minutes"),
            "source": {"kind": source.get("kind", "none"),
                       "documented": source.get("documented"),
                       "endpoint": endpoint, "at": None},
            "reason": reason, "detail": detail or {}}


def _answered(at=None):
    return at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hosted_weight(sku):
    """What one billing minute of a hosted SKU costs, or None when that is unpublished.

    GitHub's included minutes are charged by operating system — Linux once,
    Windows twice, macOS ten times — and a larger-runner SKU carries a multiplier
    this module does not have, so it is refused rather than counted as a Linux
    minute.
    """
    name = str(sku or "").strip().lower()
    if "macos" in name:
        return HOSTED_WEIGHT["macos"]
    if "windows" in name:
        return HOSTED_WEIGHT["windows"]
    if "linux" in name and "core" not in name:
        return 1
    return None


def hosted_minutes(items, private_names):
    """The month's hosted minutes for private repositories, and the free part left out.

    A public repository's standard minutes are free and unlimited: GitHub discounts
    them to zero and they never touch the included allowance, so counting them
    would stand the rung down for spending nothing. The report names a repository
    but not its visibility, so the visibility is the one this pass already read
    from the repository listing.
    """
    minutes, by_sku, free_minutes, free_repositories = 0.0, {}, 0.0, set()
    unknown = set()
    for item in items:
        if str(item.get("unitType") or "").strip().lower() != "minutes":
            continue
        name = str(item.get("repositoryName") or "").split("/")[-1]
        quantity = float(item.get("quantity") or 0)
        if name not in private_names:
            free_minutes += quantity
            free_repositories.add(name or "(no repository)")
            continue
        weight = hosted_weight(item.get("sku"))
        if weight is None:
            unknown.add(str(item.get("sku") or "(none)"))
            continue
        minutes += quantity * weight
        by_sku[str(item.get("sku"))] = round(by_sku.get(str(item.get("sku")), 0) + quantity, 2)
    return minutes, by_sku, free_minutes, free_repositories, unknown


def ubicloud_rate(klass, cores):
    """What one minute of a billed class costs, in the allowance's 2-vCPU minutes."""
    return cores / 2.0 * (UBICLOUD_PREMIUM_FACTOR if klass == "premium" else 1.0)


def ubicloud_minutes(invoice):
    """The billed runner minutes a Ubicloud invoice reports, in allowance units.

    A `GitHubRunnerMinutes` line item is billed by amount, so its `amount` is its
    minutes and its `duration` is 1; the size and class are its `resource_family`,
    and a 4-vCPU minute is two of the 2-vCPU minutes the allowance is written in.

    The class is taken from the family first (`premium-4` is a premium machine),
    and then from the rate the line itself reports: a line carrying both `cost`
    and `amount` states what the provider charged per minute, so a
    `standard-4`-labelled line billed at $0.004 is priced as the premium machine
    that label turned out to be. The dearer of the two readings is used, because
    a budget that under-counts spends the allowance before it blocks.
    """
    minutes, sizes, unplaced, rates = 0.0, {}, [], {}
    for item in invoice.get("items") or []:
        if str(item.get("resource_type") or "") != UBICLOUD_RUNNER_TYPE:
            continue
        size = str(item.get("resource_family") or "")
        match = UBICLOUD_FAMILY.search(size)
        if not match:
            unplaced.append(size or "(none)")
            continue
        cores = match.group(2)
        if cores not in UBICLOUD_WEIGHT:
            unplaced.append(size)
            continue
        weight = ubicloud_rate(match.group(1), int(cores))
        source = "published"
        billed = max(float(item.get("amount") or 0), float(item.get("duration") or 0))
        cost = float(item.get("cost") or 0)
        if billed and cost > 0:
            # The provider's own dollars per minute, converted into the unit the
            # allowance is written in; never less than the class's published rate.
            weight = max(weight, round(cost / billed / UBICLOUD_STANDARD_MINUTE_USD, 4))
            source = "invoice"
        minutes += billed * weight
        sizes[size] = round(sizes.get(size, 0) + billed, 2)
        rates[size] = {"minutes": sizes[size], "weight": weight, "source": source}
    return minutes, sizes, unplaced, rates


def github_hosted_reading(client, account, kind, private_names, *, at=None, month=None):
    """This month's hosted minutes GitHub itself reports for private repositories.

    The per-product endpoint (`/orgs/{org}/settings/billing/actions`) was withdrawn
    and answers HTTP 410; the documented replacement is the billing usage report,
    which is read with the pass's own token and filtered by `year` and `month`
    because the unfiltered form carries one arbitrary repository per row rather
    than a breakdown.
    """
    period = month or month_of()
    year, _, number = period.partition("-")
    path = ("/organizations/%s/settings/billing/usage" if kind == "org"
            else "/users/%s/settings/billing/usage") % account
    path += "?year=%s&month=%d" % (year, int(number))
    try:
        payload = client.request("GET", path)
    except Failure as error:
        return unverified("github-hosted", "the billing usage report answered: %s" % error,
                          endpoint=path)
    items = payload.get("usageItems") or []
    minutes, by_sku, free_minutes, free_repositories, unknown = hosted_minutes(items,
                                                                              private_names)
    if unknown and not minutes:
        return unverified("github-hosted", "the report carries minute SKUs whose multiplier is "
                                           "not published: %s" % ", ".join(sorted(unknown)),
                          endpoint=path, detail={"unknown_skus": sorted(unknown)})
    return {"provider": "github-hosted", "status": "read", "used": round(minutes, 2),
            "unit": ALLOWANCES["github-hosted"]["unit"],
            "source": {"kind": "github", "documented": PROVIDER_SOURCES["github-hosted"]["documented"],
                       "endpoint": path, "at": _answered(at)},
            "reason": "",
            "detail": {"skus": by_sku, "period": period,
                       "private_repositories": len(private_names),
                       "free_minutes_excluded": round(free_minutes, 2),
                       "free_repositories_excluded": len(free_repositories),
                       "unknown_skus": sorted(unknown)}}


def _invoice_money(invoice):
    """The money the invoice itself names, and what its lines cost.

    The allowance is written in minutes and the invoice in dollars, so both are
    kept: the dollars are the month as billed, the minutes are what stands the
    tier down, and a reader can put the two beside the job records.

    `total` is not the spend. It is what is left to charge after any credit, so
    a month wholly covered by the monthly credit reports `total: 0` and
    `charge_amount_cents: 0` while carrying real usage — quoting it would report
    zero spend for the busiest month of the year. `spent_usd` is the month as
    billed (`subtotal`, or the sum of the line costs when no subtotal is
    published), and that is the figure to quote.
    """
    money = {key: invoice[key] for key in UBICLOUD_INVOICE_MONEY
             if invoice.get(key) is not None}
    items = invoice.get("items") or []
    runner = [item for item in items
              if str(item.get("resource_type") or "") == UBICLOUD_RUNNER_TYPE]
    money["runner_items"] = len(runner)
    money["runner_cost"] = round(sum(float(item.get("cost") or 0) for item in runner), 4)
    money["item_cost"] = round(sum(float(item.get("cost") or 0) for item in items), 4)
    money["spent_usd"] = round(float(money.get("subtotal") or money["item_cost"]), 4)
    return money


def _invoice_limits(invoice, depth=5):
    """Every field the invoice names that reads as a spending cutoff, if any.

    Whether the provider publishes the cap beside the spend is a question only a
    real read answers, so the answer is recorded rather than assumed: an empty
    mapping says this document carries no cutoff, and a named one says the pass
    can read the limit instead of inferring it from an allowance we chose.
    """
    found = {}

    def walk(value, path, left):
        if not left:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                where = "%s.%s" % (path, key) if path else str(key)
                if any(word in str(key).lower() for word in UBICLOUD_LIMIT_WORDS):
                    if not isinstance(item, (dict, list)):
                        found[where] = item
                        continue
                walk(item, where, left - 1)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, "%s[%d]" % (path, index), left - 1)

    walk(invoice, "", depth)
    return found


def ubicloud_reading(token, project, *, api=None, at=None, timeout=30, opener=None):
    """The month Ubicloud has billed this project, from its current invoice.

    The endpoint is documented REST (`GET /project/{project_id}/billing/invoice/
    current`) and the token is a project personal access token. `UBICLOUD_API_URL`
    exists because a self-hosted Ubicloud answers on its own host.
    """
    api = (api or os.environ.get("UBICLOUD_API_URL") or DEFAULT_UBICLOUD_API).rstrip("/")
    endpoint = "%s/project/%s/billing/invoice/current" % (api, project)
    request = urllib.request.Request(endpoint, headers={
        "Authorization": BEARER + token, "Accept": "application/json"})
    fetch = opener or (lambda prepared: urllib.request.urlopen(prepared, timeout=timeout))
    try:
        with fetch(request) as response:
            invoice = json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")[:300]
        return unverified("ubicloud", "the invoice endpoint answered HTTP %s: %s"
                          % (error.code, body), endpoint=endpoint)
    except (OSError, http.client.HTTPException) as error:
        return unverified("ubicloud", "the invoice endpoint did not answer: %s" % error,
                          endpoint=endpoint)
    except ValueError as error:
        return unverified("ubicloud", "the invoice endpoint answered nothing this pass can "
                                      "read: %s" % error, endpoint=endpoint)
    minutes, sizes, unplaced, rates = ubicloud_minutes(invoice)
    if unplaced and not sizes:
        return unverified("ubicloud",
                          "the invoice carries %d runner line item(s) and none of them names a "
                          "published size: %s" % (len(unplaced), ", ".join(sorted(set(unplaced)))),
                          endpoint=endpoint, detail={"unplaced_sizes": sorted(set(unplaced))})
    return {"provider": "ubicloud", "status": "read", "used": round(minutes, 2),
            "unit": ALLOWANCES["ubicloud"]["unit"],
            "source": {"kind": "http", "documented": PROVIDER_SOURCES["ubicloud"]["documented"],
                       "endpoint": endpoint, "at": _answered(at)},
            "reason": "",
            "detail": {"sizes": sizes, "rates": rates,
                       "unplaced_sizes": sorted(set(unplaced)),
                       "project": project,
                       "invoice": _invoice_money(invoice),
                       "limits": _invoice_limits(invoice)}}


def blacksmith_minutes(payload):
    """The billing total a `blacksmith usage` answer names, and which name it was.

    The CLI documents the totals it reports — billable, billing and runtime
    minutes — and not the keys it reports them under, so this reads the
    documented totals by name and takes the largest of the ones present: the
    provider counting more than GitHub is what must stand a tier down.
    """
    found = {}
    scopes = [payload] + [payload.get(key) for key in ("totals", "summary", "usage")]
    for scope in scopes:
        if not isinstance(scope, dict):
            continue
        for key in BLACKSMITH_TOTALS:
            value = scope.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                found[key] = float(value)
    if not found:
        return None, None, {}
    named = max(found, key=lambda key: found[key])
    return found[named], named, found


def blacksmith_reading(token, organisation, *, at=None, run=None, timeout=120):
    """The organisation's month from the documented Blacksmith CLI.

    Blacksmith publishes no HTTP usage API, only `blacksmith usage`; the token is
    an organisation token and the CLI takes it non-interactively through
    `auth login --api-token -`, which is the flow its documentation names.
    """
    command = "blacksmith"
    invoke = run or _invoke
    if not shutil.which(command) and run is None:
        return unverified("blacksmith", "the blacksmith CLI is not installed on this runner, so "
                                        "its documented `blacksmith usage` cannot be read",
                          endpoint=BLACKSMITH_USAGE)
    login = [command, "auth", "login", "--api-token", "-", "--non-interactive",
             "--organization", organisation]
    usage = [command, "usage", "--start-time", month_start(), "--format", "json"]
    try:
        invoke(login, token + "\n", timeout)
        finished = invoke(usage, None, timeout)
    except Failure as error:
        return unverified("blacksmith", str(error), endpoint=BLACKSMITH_USAGE)
    try:
        payload = json.loads(finished or "{}")
    except ValueError as error:
        return unverified("blacksmith", "`blacksmith usage` answered nothing this pass can read: "
                                        "%s" % error, endpoint=BLACKSMITH_USAGE,
                          detail={"output": (finished or "")[:400]})
    total, named, found = blacksmith_minutes(payload)
    if total is None:
        keys = sorted(payload) if isinstance(payload, dict) else []
        return unverified("blacksmith", "`blacksmith usage` answered in a shape that names none "
                                        "of its documented minute totals (read: %s)"
                          % (", ".join(keys) or "nothing"), endpoint=BLACKSMITH_USAGE,
                          detail={"keys": keys, "totals_read": found})
    return {"provider": "blacksmith", "status": "read", "used": round(total, 2),
            "unit": ALLOWANCES["blacksmith"]["unit"],
            "source": {"kind": "command", "documented": PROVIDER_SOURCES["blacksmith"]["documented"],
                       "endpoint": BLACKSMITH_USAGE, "at": _answered(at)},
            "reason": "",
            "detail": {"read_from": named, "totals_read": found, "organisation": organisation}}


def _invoke(argv, stdin, timeout):
    """Run one documented CLI, and turn a refusal into the sentence a reader needs."""
    try:
        finished = subprocess.run(argv, input=stdin, capture_output=True, text=True,
                                  timeout=timeout, check=False)  # noqa: S603 - argv is literal
    except OSError as error:
        raise Failure("`%s` could not be run: %s" % (" ".join(argv[:2]), error)) from error
    except subprocess.TimeoutExpired as error:
        raise Failure("`%s` did not answer within %ss"
                      % (" ".join(argv[:2]), timeout)) from error
    if finished.returncode != 0:
        tail = (finished.stderr or finished.stdout or "").strip().splitlines()[-3:]
        raise Failure("`%s` exited %d: %s" % (" ".join(argv[:2]), finished.returncode,
                                              " | ".join(tail)[:300] or "no output"))
    return finished.stdout


def sengi_reading():
    """Sengi publishes no usage endpoint, and this says so rather than guessing."""
    return unverified("sengi", PROVIDER_SOURCES["sengi"]["reason"])


def provider_reading(provider, account, *, environ=None, at=None, opener=None, run=None,
                     client=None, kind="org", private_repositories=()):
    """One tier's own figure for one account, or why there is not one.

    A provider token belongs to one project or organisation, so it is only read
    for the account it belongs to: cross-checking `ha-homelab` against an
    Ubicloud project that measures `victron-venus` would block one account on
    another account's month. `owner` names the variable that says which account
    a credential is for, and an unset owner is reported rather than assumed.
    """
    environ = os.environ if environ is None else environ
    source = PROVIDER_SOURCES.get(provider)
    if source is None:
        return unverified(provider, "no provider publishes a usage count for this tier")
    if source["kind"] == "none":
        return sengi_reading() if provider == "sengi" else unverified(provider, source["reason"])
    if source["kind"] == "github":
        # The pass's own token reads this one, so there is no provider credential
        # to pair with an account: the report is the account's by construction.
        if client is None:
            return unverified(provider, "no GitHub client, so the billing usage report cannot "
                                        "be read")
        return github_hosted_reading(client, account, kind, set(private_repositories), at=at)
    owner, token, refusal = _credential(provider, account, environ)
    if refusal:
        return refusal
    if source["kind"] == "command":
        return blacksmith_reading(token, owner, at=at, run=run)
    project = (environ.get(source.get("project") or "") or "").strip()
    if not project:
        return unverified(provider, "no project: %s is unset, and the invoice endpoint needs it"
                          % source["project"])
    return ubicloud_reading(token, project, at=at, opener=opener,
                            api=environ.get("UBICLOUD_API_URL"))


def _credential(provider, account, environ):
    """The owner and token one tier's credential names, or the refusal to state.

    A token belongs to one project or organisation, so the account it measures has
    to be named beside it: a pass that assumed would cross-check one account's
    month against another account's repositories and block the wrong one.
    """
    source = PROVIDER_SOURCES[provider]
    owner = (environ.get(source["owner"]) or "").strip()
    if not owner:
        return None, None, unverified(provider, "%s is unset, so this pass cannot say which "
                                                "account %s measures and does not guess"
                                       % (source["owner"], source["env"]))
    if owner != account:
        return None, None, unverified(provider, "%s belongs to %s, so it cannot cross-check %s"
                                       % (source["env"], owner, account))
    token = (environ.get(source["env"]) or "").strip()
    if not token:
        return owner, None, unverified(
            provider, "no access token configured: %s is unset, and one is created at %s"
            % (source["env"], source["created"]))
    return owner, token, None


def readings_for(providers, account, repositories=(), **options):
    """Every provider figure this pass can read for one account, by tier."""
    private = {entry["full_name"].split("/")[-1] for entry in repositories
               if entry.get("private")}
    return {provider: provider_reading(provider, account, private_repositories=private,
                                       **options) for provider in providers}


def verdicts_from(used, minutes, threshold_percent, allowances=None, jobs=None, last=None,
                  readings=None, coverage=None):
    """Turn per-provider totals into the published verdict on each provider.

    `jobs` and `last` are what the scheduler recorded rather than what a variable
    claims: a provider with a spent lever and no job this month was stood down by
    hand, and a provider with jobs and an unspent lever is really running. The
    decision is always made from `used`, never from a lever somebody set.

    `readings` is the provider's own count of the same month, where one could be
    read. The two figures decide together and both decide the same way: either
    one at the threshold stands the tier down, because a provider that counted
    more than GitHub did is a fact about the month and not a disagreement to
    average away. A reading that could not be taken leaves the decision on the
    GitHub figure and is published beside it as `unverified`.

    `coverage` says how much of the month the job-record figure rests on:
    `{"complete": bool, "unread_runs": int, "bounds": {provider: figure}}`. A run
    that was never read contributes unknown minutes, not zero, so an incomplete
    figure is published as the floor it is — `unread` on the verdict, and
    `figure.basis` naming the source a consumer should prefer.
    """
    table = allowances or ALLOWANCES
    covered = coverage or {"complete": True, "unread_runs": 0}
    unread_runs = int(covered.get("unread_runs") or 0)
    complete = bool(covered.get("complete", unread_runs == 0))
    out = {}
    for provider, entry in table.items():
        allowance = entry.get("allowance")
        unit = entry.get("unit", "minutes")
        measured = used.get(provider, 0)
        percent = round(100.0 * measured / float(allowance), 2) if allowance else None
        reading = _usable(provider, (readings or {}).get(provider), unit, measured)
        out[provider] = {
            "unit": unit,
            "allowance": allowance,
            "used": measured,
            "unweighted_minutes": minutes.get(provider, 0),
            "jobs": (jobs or {}).get(provider, 0),
            "last_job": (last or {}).get(provider),
            "percent": percent,
            "threshold_percent": threshold_percent,
            # The job-record figure's own coverage: a run that was never listed is
            # unknown minutes, and a count of them is what says so.
            "unread": not complete,
            "unread_runs": unread_runs,
            "upper": (covered.get("bounds") or {}).get(provider),
        }
        out[provider].update(_decision(measured, percent, reading, allowance,
                                       threshold_percent, unread=not complete,
                                       upper=out[provider]["upper"]))
        out[provider]["figure"] = _figure(out[provider])
    return out


def _figure(verdict):
    """The one figure a consumer should read, and which side of the check it is.

    The two readings stay separate everywhere: `used` is this pass's own sum of
    the month's job records and `provider_used` is the provider's count, and
    `figure` names the one a reader should quote with `basis` saying which side
    it came from and the other left beside it.

    The dearer of the two is quoted, because a budget that under-counts spends
    the allowance before it blocks, and a provider reading is a measurement of
    the whole month only where it is not contradicted by the job records that
    saw more. Where a provider measured, its figure carries no bound and its
    completeness is stated; where none did, the job-record floor is published
    with the coverage attached, so a reader can tell a measurement from a floor.
    """
    provider_used = verdict.get("provider_used")
    if provider_used is not None and provider_used >= (verdict.get("used") or 0):
        return {"value": provider_used, "unit": verdict["unit"], "basis": "provider",
                "complete": True, "unread": False, "unread_runs": 0, "upper": None}
    return {"value": verdict["used"], "unit": verdict["unit"], "basis": "job-records",
            "complete": not verdict.get("unread"),
            "unread": bool(verdict.get("unread")),
            "unread_runs": verdict.get("unread_runs") or 0,
            "upper": verdict.get("upper")}


def _usable(provider, reading, unit, measured):
    """One provider's reading, with a zero that contradicts the month refused.

    A provider that counted nothing while GitHub recorded usage is not an empty
    month, it is a figure this pass cannot use: reading it as zero would be the
    one direction a cross-check must never take.
    """
    if reading is None:
        return {"provider": provider, "status": "not-offered", "used": None, "unit": unit,
                "source": {}, "reason": "", "detail": {}}
    if reading.get("status") == "read" and reading.get("used") == 0 and measured:
        return unverified(provider, "the provider reported 0 %s while GitHub recorded %s %s "
                                    "here, so its count is not read as an empty month"
                          % (unit, measured, unit))
    return reading


def _decision(measured, percent, reading, allowance, threshold_percent, *, unread=False,
              upper=None):
    """Both figures for one tier, and the decision they make together.

    Either figure at the threshold stands the tier down, and the answer records
    which of them did it and how far apart the two are.

    `unread` marks a job-record figure that rests on part of the month. It is
    reported beside both counts and beside the decision, because a block written
    from a floor is still the safe direction while a *comparison* made from one is
    not — that is the whole difference between a run nobody listed and a run that
    cost nothing.
    """
    provider_used = reading.get("used") if reading.get("status") == "read" else None
    provider_percent = (round(100.0 * provider_used / float(allowance), 2)
                        if allowance and provider_used is not None else None)
    crossings = []
    if percent is not None and percent >= float(threshold_percent):
        crossings.append("github")
    if provider_percent is not None and provider_percent >= float(threshold_percent):
        crossings.append("provider")
    from_provider = (provider_percent is not None and percent is not None
                     and provider_percent >= percent)
    if not allowance:
        decision = "unmetered"
    else:
        decision = "block" if crossings else "hold"
    if crossings and from_provider:
        decided_used, decided_percent = provider_used, provider_percent
    else:
        decided_used, decided_percent = measured, percent
    return {"provider": reading,
            "provider_used": provider_used,
            "provider_percent": provider_percent,
            "delta": round(provider_used - measured, 2) if provider_used is not None else None,
            "agreement": _agreement(provider_used, measured, unread=unread),
            "upper": upper,
            "decision": decision,
            "decided_by": "+".join(crossings) or None,
            "decided_used": decided_used,
            "decided_percent": decided_percent}


def _agreement(provider_used, measured, *, unread=False):
    """Whether the two figures say the same thing, and `unverified` is not `agree`.

    The bar is loose on purpose: the two sides round whole minutes from different
    clocks, so a minute of drift is agreement. Everything else is reported as the
    disagreement it is, with both numbers, rather than smoothed into one.

    `floor` is the third answer, and the one this module got wrong for as long as
    the pass existed: a figure summed from a month that is only partly read can
    sit under the provider's count without contradicting it, because the minutes it
    is missing are unknown rather than zero. It is recorded as a floor, not as
    agreement — the provider still counted more than this pass did — and not as a
    disagreement either.
    """
    if provider_used is None:
        return "unverified"
    bar = max(1.0, 0.02 * max(float(provider_used), float(measured)))
    if abs(float(provider_used) - float(measured)) <= bar:
        return "agree"
    return "floor" if unread else "disagree"


def cross_check(verdicts):
    """The two figures per tier, disagreements first: the headline, not a footnote."""
    rows = []
    for provider, verdict in verdicts.items():
        reading = verdict.get("provider") or {}
        if reading.get("status") == "not-offered":
            continue
        source = reading.get("source") or {}
        rows.append({"provider": provider,
                     "unit": verdict.get("unit"),
                     "github": verdict.get("used"),
                     "provider_used": reading.get("used"),
                     "status": reading.get("status"),
                     "agreement": verdict.get("agreement"),
                     "delta": verdict.get("delta"),
                     "decision": verdict.get("decision"),
                     "decided_by": verdict.get("decided_by"),
                     # What a job-record figure could not see, so a reader can
                     # tell a measurement from a floor without doing arithmetic.
                     "unread": bool(verdict.get("unread")),
                     "unread_runs": verdict.get("unread_runs") or 0,
                     "upper": verdict.get("upper"),
                     "preferred": (verdict.get("figure") or {}).get("basis"),
                     "endpoint": source.get("endpoint"),
                     "documented": source.get("documented"),
                     "read_at": source.get("at"),
                     # What a provider figure left out, so a person can see the
                     # free usage was excluded on purpose rather than missed.
                     "free_minutes_excluded": (reading.get("detail") or {}).get(
                         "free_minutes_excluded"),
                     "free_repositories_excluded": (reading.get("detail") or {}).get(
                         "free_repositories_excluded"),
                     "reason": reading.get("reason")})
    order = {"disagree": 0, "unverified": 1, "floor": 2, "agree": 3}
    return sorted(rows, key=lambda row: (order.get(row["agreement"], 4), row["provider"]))


def plan(verdicts, current, scope, providers=PROVIDERS, unread=()):
    """The writes the verdicts call for, and why each one happens.

    A block is the only decision this ever writes. Restoring a spent lever is the
    reset's job and no measurement may undo a person's decision to stand a
    provider down, so a provider under its threshold keeps whatever value it has.
    """
    planned = []
    for provider in providers:
        verdict = verdicts.get(provider)
        if not verdict or provider in unread:
            continue
        spent = "%s of %s %s" % (verdict["decided_used"], verdict["allowance"], verdict["unit"])
        if verdict["decision"] != "block":
            if current.get(provider) == "exhausted":
                # A lever a person set by hand outlives this measurement: it is
                # reported as the disagreement it is, never restored, because the
                # account's own count and GitHub's job records can differ while
                # both are true (an allowance spent before this month, a plan
                # limit, a person's decision).
                planned.append({
                    "provider": provider, "lever": LEVERS[provider], "action": "held",
                    "value": "exhausted",
                    "scope": {"kind": scope["kind"], "name": scope["name"],
                              "levels": scope["levels"]},
                    "writes": 0,
                    "reason": "%s measured, %.2f%% of the %s allowance, under the %s%% "
                              "threshold, and the lever reads exhausted: that is somebody's "
                              "stand-down, so this pass reports it and leaves it in place%s"
                              % (spent, verdict["decided_percent"], verdict["unit"],
                                 verdict["threshold_percent"], _both_figures(verdict)),
                })
            continue
        if provider in ORGANISATION_ONLY and scope["kind"] != "org":
            planned.append({
                "provider": provider, "lever": LEVERS[provider], "action": "unavailable",
                "value": "exhausted", "scope": {"kind": scope["kind"], "name": scope["name"],
                                                "levels": 0},
                "writes": 0,
                "reason": "%s is organisation-scoped and %s is a %s account, so the tier "
                          "has no meaning there" % (provider, scope["name"], scope["kind"]),
            })
            continue
        already_spent = current.get(provider) == "exhausted"
        planned.append({
            "provider": provider,
            "lever": LEVERS[provider],
            "action": "hold" if already_spent else "block",
            "value": "exhausted",
            "scope": {"kind": scope["kind"], "name": scope["name"],
                      "levels": scope["levels"]},
            "writes": 0 if already_spent else scope["levels"],
            "reason": "%s measured, %.2f%% of the %s allowance, at or over the %s%% threshold%s%s"
                      % (spent, verdict["decided_percent"], verdict["unit"],
                         verdict["threshold_percent"], _both_figures(verdict),
                         _floor_note(verdict)),
        })
    return planned


def _floor_note(verdict):
    """Why a block written from a partial read is still the safe direction."""
    if not verdict.get("unread") or not verdict.get("unread_runs"):
        return ""
    return ("; that figure is a floor, because %d run(s) of this month are unread, so the "
            "spend is at least this and a block from it can only be early"
            % verdict["unread_runs"])


def divergences(reports):
    """Tiers whose two figures disagree by a factor, whether or not either blocks.

    A block is a decision; this is a defect. The two are not the same question, so
    a pair that is comfortably under the threshold and still an order of magnitude
    apart is reported as loudly as one that crosses.

    A job-record figure summed from part of the month is not one of these pairs —
    see `floors`, which reports the differences this guard must not act on.
    """
    rows = []
    for account, report in sorted(reports.items()):
        units = {name: verdict.get("unit")
                 for name, verdict in (report.get("providers") or {}).items()}
        for row in report.get("cross_check") or []:
            factor, defect = _divergence(row)
            if not defect:
                continue
            rows.append({"account": account, "provider": row["provider"],
                         "unit": units.get(row["provider"]),
                         "github": row.get("github"), "provider_used": row.get("provider_used"),
                         "factor": factor, "decision": row.get("decision")})
    return rows


def floors(reports):
    """Differences the guard sees and must not act on, because one side is a floor.

    This is the distinction the pass has to keep straight: a run that was never
    listed contributes *unknown* minutes, so a partial read sitting far under the
    provider's own count is not that read contradicting the provider — it is the
    provider reporting minutes this pass has not measured yet. Firing on it means
    the pass fails on every run and never converges, which is exactly why every
    budget this ledger feeds was a floor.

    They are returned rather than dropped: a reader of the summary should see that
    the two counts differ, how wide the gap is, and how many runs the job-record
    side is missing.
    """
    rows = []
    for account, report in sorted(reports.items()):
        for row in report.get("cross_check") or []:
            if not row.get("unread") or row.get("status") != "read":
                continue
            if max(row.get("github") or 0, row.get("provider_used") or 0) <= 0:
                continue
            factor, _defect = _divergence(row)
            if factor is not None and factor < DIVERGENCE:
                continue
            rows.append({"account": account, "provider": row["provider"],
                         "github": row.get("github"), "provider_used": row.get("provider_used"),
                         "unit": row.get("unit"), "factor": factor,
                         "unread_runs": row.get("unread_runs") or 0,
                         "upper": row.get("upper")})
    return rows


def _divergence(row):
    """How far apart one tier's two figures are, and whether that is a defect.

    `None` as the factor is the widest disagreement there is — nothing on one side
    and a count on the other — and two silent readers agree about nothing.

    A pair whose job-record side is a floor has a factor and is not a defect: the
    missing runs are unknown minutes, not a counter-claim, and no partial read can
    contradict a figure the provider measured over the whole month.
    """
    measured, reported = row.get("github"), row.get("provider_used")
    if row.get("status") != "read" or measured is None or reported is None:
        return None, False
    high, low = max(float(measured), float(reported)), min(float(measured), float(reported))
    if high <= 0:
        return None, False
    if low <= 0:
        return None, not bool(row.get("unread"))
    factor = round(high / low, 2)
    return factor, factor >= DIVERGENCE and not row.get("unread")


def _both_figures(verdict):
    """Both counts, when both were read: a block decided by one names the other."""
    provider_used = verdict.get("provider_used")
    if provider_used is None:
        return ""
    if verdict.get("decided_by") == "provider":
        return ("; the provider reports %s %s (%.2f%%) against %s %s (%.2f%%) from GitHub's "
                "job records, and a provider that counts more stands the tier down"
                % (provider_used, verdict["unit"], verdict["provider_percent"],
                   verdict["used"], verdict["unit"], verdict["percent"]))
    return ("; the provider reports %s %s (%.2f%%) against %s %s (%.2f%%) from GitHub's job "
            "records" % (provider_used, verdict["unit"], verdict["provider_percent"],
                         verdict["used"], verdict["unit"], verdict["percent"]))



def restore(scope, providers=PROVIDERS):
    """The writes that put every lever back: the reset, in one shape.

    `providers` narrows it for a person restoring one allowance. The monthly job
    restores all of them, which is what makes a month boundary a clean slate.
    """
    return [{"provider": provider, "lever": LEVERS[provider], "action": "restore",
             "value": "available", "writes": scope["levels"],
             "scope": {"kind": scope["kind"], "name": scope["name"],
                       "levels": scope["levels"]},
             "reason": "the first of the month resets every allowance"}
            for provider in providers]


class Client:
    """The smallest REST surface this needs, with the token in one place."""

    def __init__(self, token, api=None, timeout=30):
        self.token = token
        self.api = (api or os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
        self.timeout = timeout
        self.calls = 0
        self._login = ""

    def request(self, method, path, payload=None):
        body = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(
            self.api + path, data=body, method=method,
            headers={"Authorization": BEARER + self.token,
                     "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28",
                     "Content-Type": "application/json"})
        self.calls += 1
        for attempt in (1, 2):
            try:
                with self.open(request) as response:
                    raw = response.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as error:
                detail = error.read().decode("utf-8", "replace")[:400]
                remaining = error.headers.get("x-ratelimit-remaining", "")
                reset = error.headers.get("x-ratelimit-reset", "")
                retry_after = error.headers.get("retry-after", "")
                # A refused window is a stop, not a slow answer. The primary
                # budget publishes when it reopens; a secondary limit does not,
                # so its own `Retry-After` is used and "an hour" is assumed only
                # when the refusal names no figure at all.
                exhausted = remaining.strip() == "0" and reset.isdigit()
                secondary = "rate limit" in detail.lower() or "abuse" in detail.lower()
                if error.code in (403, 429) and (exhausted or secondary):
                    wait = int(reset) - int(time.time()) + 5 if exhausted else 0
                    if retry_after.isdigit():
                        wait = int(retry_after)
                    raise RateLimited(wait, "%s %s: HTTP %s %s"
                                      % (method, path, error.code, detail)) from error
                raise Failure("%s %s: HTTP %s %s" % (method, path, error.code, detail)) from error
        raise Failure("%s %s: still rate limited after waiting" % (method, path))

    # What a network does to a long pass: a dropped connection, a TLS handshake
    # that times out, a resolver with nothing to say. None of them is an answer
    # from GitHub, and one of them used to end a whole month's measurement.
    TRANSIENT = (urllib.error.URLError, http.client.HTTPException, TimeoutError,
                 ConnectionError)

    def open(self, request, attempts=4):
        """urlopen, retrying only what a wire does and a server did not decide.

        An HTTP status is left to the caller, which knows which codes mean wait
        and which mean stop; this retries transport failures alone, with a
        doubling pause, and refuses at the end rather than looping.
        """
        pause = 2
        for attempt in range(1, attempts + 1):
            try:
                return urllib.request.urlopen(request, timeout=self.timeout)
            except urllib.error.HTTPError as error:
                # A 5xx is the server saying it did not decide, which is the same
                # class as a dropped connection; every other status is an answer.
                if error.code < 500 or attempt == attempts:
                    raise
                print("::warning title=Retrying::%s (HTTP %s); attempt %d of %d"
                      % (request.full_url, error.code, attempt, attempts))
                time.sleep(pause)
                pause *= 2
            except self.TRANSIENT as error:
                if attempt == attempts:
                    raise Failure("GET %s: %s after %d attempts"
                                  % (request.full_url, error, attempts)) from error
                print("::warning title=Retrying::%s (%s); attempt %d of %d"
                      % (request.full_url, error, attempt, attempts))
                time.sleep(pause)
                pause *= 2
        raise Failure("GET %s: gave up" % request.full_url)

    def pages(self, path, params=None):
        """Every page of one listing, following `Link: rel=next`."""
        url = path
        query = urllib.parse.urlencode(params or {})
        if query:
            url += "?" + query
        while url:
            self.calls += 1
            # `Link: rel=next` arrives as an absolute URL, so prefixing the API
            # base to it asks for `https://api.github.comhttps://api.github.com/...`
            # — a hostname nothing resolves, which is how a page-two read looked
            # like a network failure.
            request = urllib.request.Request(
                url if url.startswith("http") else self.api + url,
                headers={"Authorization": BEARER + self.token,
                         "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": "2022-11-28"})
            try:
                with self.open(request) as response:
                    payload = json.load(response)
                    link = response.headers.get("Link", "")
            except urllib.error.HTTPError as error:
                detail = error.read().decode("utf-8", "replace")[:400]
                raise Failure("GET %s: HTTP %s %s" % (url, error.code, detail)) from error
            yield payload
            url = next((part.split(";")[0].strip()[1:-1] for part in link.split(",")
                        if 'rel="next"' in part), "")

    def login(self):
        if not self._login:
            self._login = self.request("GET", "/user")["login"]
        return self._login

    def account_repositories(self, account):
        """Every repository in an account, with the visibility this measures by.

        An organisation lists through its own endpoint. A person has no
        organisation: their private repositories are visible only through
        `/user/repos`, so a token that does not own the account is refused rather
        than measured against its public half.
        """
        try:
            listed = []
            for page in self.pages("/orgs/%s/repos" % account, {"per_page": 100, "type": "all"}):
                listed.extend(page)
        except Failure as error:
            if MISSING not in str(error):
                raise
            if self.login() != account:
                raise Failure("%s is a user account this token does not own, so its private "
                              "repositories cannot be enumerated" % account) from error
            listed = []
            for page in self.pages("/user/repos", {"per_page": 100, "affiliation": "owner"}):
                listed.extend(page)
        return [{"full_name": repo["full_name"], "private": bool(repo.get("private"))}
                for repo in listed]

    def runs_since(self, full_name, since, max_runs):
        """One repository's runs created this month, bounded."""
        listed, page = [], 1
        while True:
            payload = self.request(
                "GET", "/repos/%s/actions/runs?per_page=100&page=%d&created=%s"
                % (full_name, page, urllib.parse.quote(">=" + since)))
            batch = payload.get("workflow_runs") or []
            listed.extend(batch)
            if len(listed) >= max_runs or len(batch) < 100:
                return listed[:max_runs]
            page += 1

    def is_public(self, full_name):
        """Whether a named repository is public, so a narrowed run counts hosted
        minutes the way the tier bills them."""
        return not bool(self.request("GET", "/repos/%s" % full_name).get("private"))

    def jobs(self, full_name, run_id):
        listed = []
        for page in self.pages("/repos/%s/actions/runs/%s/jobs" % (full_name, run_id),
                               {"per_page": 100, "filter": "all"}):
            listed.extend(page.get("jobs") or [])
        return listed

    def get_variable(self, scope, name):
        path = ("/orgs/%s/actions/variables/%s" if scope["kind"] == "org"
                else "/repos/%s/actions/variables/%s") % (scope["name"], name)
        try:
            return self.request("GET", path).get("value")
        except Failure as error:
            if MISSING in str(error):
                return None
            raise

    def set_variable(self, scope, name, value):
        """Write one lever, creating it where the scope does not carry it yet."""
        collection = ("/orgs/%s/actions/variables" if scope["kind"] == "org"
                      else "/repos/%s/actions/variables") % scope["name"]
        payload = {"name": name, "value": value}
        if scope["kind"] == "org":
            # A new organisation variable has to say who can see it or it defaults
            # to a private visibility the repositories would then not read.
            payload["visibility"] = "all"
        try:
            self.request("PATCH", collection + "/" + name, payload)
        except Failure as error:
            if MISSING not in str(error):
                raise
            self.request("POST", collection, payload)
        return value


def totals(cache, repositories, since=None, until=None):
    """The month's spend, its whole minutes, its job count and its last job.

    A provider whose allowance is a private-repository allowance counts only
    private jobs, which is the whole difference between a hosted minute that is
    free and one that is billed.

    `since`/`until` bound the days that count. The cache outlives the month it was
    written for, so an entry measured for November must not be summed into
    December's spend — an over-count blocks a tier early, which is visible and
    wrong rather than visible and safe.
    """
    used = dict.fromkeys(ALLOWANCES, 0)
    minutes = dict.fromkeys(ALLOWANCES, 0)
    jobs = dict.fromkeys(ALLOWANCES, 0)
    last = {}
    for repo in repositories:
        for entry in (cache.get(repo["full_name"]) or {}).values():
            add_entry(entry, used, minutes, jobs, last, since=since, until=until)
    return used, minutes, jobs, last


def in_window(entry, since=None, until=None):
    """Whether one cached run was created inside the window being measured."""
    day = entry.get("day") or ""
    if since and day and day < str(since)[:10]:
        return False
    if until and day and day > str(until)[:10]:
        return False
    return True


def add_entry(entry, used, minutes, jobs, last, since=None, until=None):
    """Fold one cached run into the month's totals, or skip what it cannot bill."""
    if entry.get("cost") is None or not in_window(entry, since=since, until=until):
        return
    for provider, amount in entry["cost"].items():
        if provider not in used:
            continue
        if provider in PRIVATE_ONLY and not entry.get("private"):
            continue
        used[provider] += amount
        minutes[provider] += (entry.get("minutes") or {}).get(provider, 0)
        jobs[provider] += (entry.get("jobs") or {}).get(provider, 0)
        finished = (entry.get("last") or {}).get(provider) or ""
        if finished > (last.get(provider) or ""):
            last[provider] = finished


def read_runs(cache, repositories, since=None, until=None):
    """How many of the window's runs this ledger already carries a figure for."""
    return sum(1 for repo in repositories
               for entry in (cache.get(repo["full_name"]) or {}).values()
               if in_window(entry, since=since, until=until) and entry.get("cost") is not None)


def worst_run(cache, repositories, since=None, until=None):
    """The dearest single run per provider among the runs this pass has read.

    This is what turns a floor into a bound: every run still unread could have cost
    what the dearest read run cost, so the month's figure is at least the sum and
    at most the sum plus that much again for each one still missing.
    """
    worst = {}
    for repo in repositories:
        for entry in (cache.get(repo["full_name"]) or {}).values():
            if entry.get("cost") is None or not in_window(entry, since=since, until=until):
                continue
            for provider, amount in entry["cost"].items():
                if provider not in ALLOWANCES:
                    continue
                if provider in PRIVATE_ONLY and not entry.get("private"):
                    continue
                if amount > worst.get(provider, 0):
                    worst[provider] = amount
    return worst


def _measure_run(client, full_name, run, private, unmetered):  # NOSONAR - one run's jobs, read top to bottom
    """One run's jobs, as the total per provider that the cache keeps."""
    run_id = str(run.get("id"))
    cost, minutes, counts, latest = {}, {}, {}, {}
    for job in client.jobs(full_name, run_id):
        spent = whole_minutes(job.get("started_at"), job.get("completed_at"))
        if not spent:
            continue
        labels = [str(label) for label in job.get("labels") or []]
        found = job_cost(labels, spent)
        if not found:
            unmetered.append({"repository": full_name, "run": run_id,
                              "job": job.get("name"), "labels": labels,
                              "reason": "label names no budgeted provider"})
            continue
        for provider, amount in found.items():
            cost[provider] = cost.get(provider, 0) + amount
            minutes[provider] = minutes.get(provider, 0) + spent
            counts[provider] = counts.get(provider, 0) + 1
            finished = job.get("completed_at") or ""
            if finished > (latest.get(provider) or ""):
                latest[provider] = finished
    return run_id, {"day": (run.get("created_at") or "")[:10], "private": private,
                    "cost": cost, "minutes": minutes, "jobs": counts, "last": latest}


def measured_repositories(client, named, repositories):
    """What this pass measures: the repositories it was told to, or the account's.

    A narrowed pass names repositories, and their visibility decides whether
    hosted minutes are billed. A whole-account pass takes the list the account
    resolved, which already carries it — asking the API again for a visibility
    it has just read is one call per repository for nothing.
    """
    if named:
        return [{"full_name": name, "private": not client.is_public(name)} for name in named]
    return [{"full_name": entry["full_name"], "private": bool(entry.get("private"))}
            for entry in repositories]


def account_budget(total, accounts):
    """How much of one pass's REST ceiling each account may spend.

    A pass measures several accounts with one token and one hourly window, so a
    per-account ceiling equal to the whole pass budget is not a ceiling at all: the
    first account in the list spends every call, every later account is left with
    nothing but its own listing, and the pass then reports a month no smaller for
    any of them. Measured on run 49879174417 — the first real pass after the
    backfill landed: `victron-venus` read 848 runs, and `ha-homelab`,
    `open-ott-play` and `4alvit` read none, each of them spending its 4,000-call
    allowance on a listing and a cursor of `None`.

    So the ceiling is divided, and the reserve for the lever reads and writes is
    taken once per account rather than out of the shared figure.
    """
    try:
        count = max(1, int(accounts))
        share = max(1, int(total) // count)
    except (TypeError, ValueError):
        return READ_RESERVE + 1
    return max(READ_RESERVE + 1, share)


def measure_account(client, *, threshold_percent, since, cache, allowances,  # NOSONAR - one pass, read top to bottom
                    max_runs, workers=8, api_budget=4000, repositories=None, readings=None,
                    cursor=None, until=None):
    """One account's month: every completed job of every run, by label family.

    The month is a backfill, not a single read, and it is built to converge:

    * **A stable order.** Every run of the window that the cache does not already
      carry becomes a work item, sorted oldest first and, inside one second, by
      repository and run id. Nothing about the order depends on how much of the
      month has been read, so two passes agree about where they are.
    * **A bound.** An account reads until it has spent `api_budget` calls and stops
      cleanly, leaving the rest of the window to the next one: a first backfill
      over a busy organisation asks for more than one hour's GitHub quota, and
      crashing into the quota loses the pass instead of ending it.
    * **A cursor.** The position it stopped at is written beside the per-run costs
      (`cursor: {since, after, unread_runs}`) and the next pass resumes from it
      rather than re-deriving the same partial window. It is reset to `after: null`
      once the window is fully read, so the sweep after a complete one starts again
      from the oldest run and picks up whatever has landed since.
    * **A count of what is left.** `unread_runs` is the number of this month's
      runs nobody has looked at; `in_flight_runs` counts the ones still running,
      which are re-read every pass and are *not* unread; `truncated_repositories`
      names any repository whose listing hit its own bound, because a listing that
      stopped at 4,000 runs is a run count nobody read.

    A partial month can only under-report, and this module only ever writes
    `exhausted`, so a partial pass delays a block and can never cause one. The
    difference it must never make is on the *other* side of the cross-check: an
    unread run is unknown minutes, not zero, so the coverage travels with the
    figure and `floors` keeps the divergence guard off it.
    """
    if repositories is None:
        raise Failure("measure_account needs the repository list the account resolved")
    unmetered, failed = [], []
    work, truncated, in_flight = [], [], 0
    for repo in sorted(repositories, key=lambda entry: entry["full_name"]):
        known = cache.setdefault(repo["full_name"], {})
        runs = client.runs_since(repo["full_name"], since, max_runs)
        if len(runs) >= max_runs:
            truncated.append({"repository": repo["full_name"], "listed": len(runs),
                              "bound": max_runs,
                              "why": "the listing stopped at its own bound, so this "
                                     "repository's run count is a floor as well"})
        for run in runs:
            run_id = str(run.get("id"))
            finished = run.get("status") == "completed"
            if finished and run_id in known:
                continue
            if not finished:
                # A run that is still going cannot be summed yet, so it is read
                # again on the next pass; it is not a run nobody has looked at.
                in_flight += 1
            work.append({"repository": repo["full_name"], "private": repo["private"],
                         "run": run,
                         "key": [run.get("created_at") or "", repo["full_name"], run_id]})
    work.sort(key=lambda item: tuple(item["key"]))
    start = 0
    after = (cursor or {}).get("after")
    if cursor and cursor.get("since") == since and after:
        # Resume where the last pass stopped. The cached runs before it would be
        # skipped anyway; starting here is what keeps a bounded pass from spending
        # its budget walking a prefix it already has.
        start = sum(1 for item in work if tuple(item["key"]) <= tuple(after))
    limit = max(1, api_budget - READ_RESERVE)
    # What this account may spend, not what the client has ever spent: one client
    # carries the whole pass, so a cumulative counter here would mean the first
    # account in the list consumed every account's allowance and the rest read
    # nothing while reporting a month that had not moved.
    opened = client.calls
    batch = max(1, int(workers))
    index, blocked, read_this_pass = start, None, 0
    rate_limited = None
    while index < len(work) and client.calls - opened < limit:
        chunk = work[index:index + batch]
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(chunk)) as pool:
            futures = [(position, item, pool.submit(_measure_run, client, item["repository"],
                                                    item["run"], item["private"], unmetered))
                       for position, item in enumerate(chunk, start=index)]
            for position, item, future in futures:
                try:
                    run_id, entry = future.result()
                except RateLimited as refusal:
                    # Refused by the API, not by our own budget: stop the pass
                    # here, exactly as the ceiling stops it, and say how long the
                    # window asks a caller to wait. Sleeping inside the pass would
                    # look like a hang and would still spend the same window.
                    blocked = position if blocked is None else blocked
                    rate_limited = refusal
                    print("::warning title=Rate limited::%s; stopped this pass at %s run %s. "
                          "The cursor keeps the position and the next pass resumes there."
                          % (refusal, item["repository"], item["run"].get("id")))
                    break
                except Exception as error:  # one unreadable run is not the month
                    if blocked is None:
                        blocked = position
                    failed.append({"repository": item["repository"],
                                   "run": str(item["run"].get("id")),
                                   "reason": str(error).splitlines()[0][:200]})
                    print("::warning title=Run unread::%s run %s could not be read (%s); "
                          "it stays unread and the next pass tries it again"
                          % (item["repository"], item["run"].get("id"),
                             str(error).splitlines()[0][:120]))
                    continue
                cache.setdefault(item["repository"], {})[run_id] = entry
                read_this_pass += 1
        if rate_limited is not None:
            # The refusal is not this run's failure: every call after it would be
            # refused too, so the pass stops in front of the run it could not read.
            failed.append({"repository": item["repository"],
                           "run": str(item["run"].get("id")),
                           "reason": "rate limit: %s" % str(rate_limited).splitlines()[0][:200]})
            break
        index += len(chunk)
    # Everything from the first run this pass could not read is still unread, and
    # the cursor stops in front of it: a run that failed is not a run that is done.
    resume = index if blocked is None else blocked
    remaining = len(work) - resume
    if remaining and blocked is None:
        print("::warning title=Partial pass::stopped after %d API calls with %d run(s) of this "
              "month not yet read; the cursor carries the position into the next pass"
              % (client.calls, remaining))
    next_cursor = ({"since": since, "after": (work[resume - 1]["key"] if resume else None),
                    "unread_runs": remaining}
                   if remaining else {"since": since, "after": None, "unread_runs": 0})
    used, minutes, jobs, last = totals(cache, repositories, since=since, until=until)
    bounds = {provider: round(used[provider] + remaining * worst, 2)
              for provider, worst in worst_run(cache, repositories, since=since,
                                               until=until).items() if remaining}
    coverage = {"complete": remaining == 0 and not truncated,
                "unread_runs": remaining,
                "in_flight_runs": in_flight,
                "read_runs": read_runs(cache, repositories, since=since, until=until),
                "read_this_pass": read_this_pass,
                "truncated_repositories": truncated[:50],
                "stopped": ({"reason": "rate-limit",
                             "wait_seconds": rate_limited.wait_seconds,
                             "detail": str(rate_limited).splitlines()[0][:300]}
                            if rate_limited is not None else None),
                "window": {"since": since, "until": until or _answered()},
                "cursor": next_cursor,
                "bounds": bounds}
    return {"verdicts": verdicts_from(used, minutes, threshold_percent, allowances, jobs, last,
                                      readings=readings, coverage=coverage),
            # A label that names no budgeted provider is a fact about the fleet,
            # not a figure: it is reported beside the usage, never added to it.
            "unmetered": unmetered[:50],
            "repositories": len(repositories),
            "complete": coverage["complete"],
            "unread_runs": remaining,
            "coverage": coverage,
            "cursor": next_cursor,
            "failed_runs": failed[:50],
            "api_calls": client.calls}


def scope_for(client, account, kind=None):
    """How this account's levers are written, and at how many levels.

    An organisation has an organisation-level variable and a repository-level
    one per repository. A user account has no organisation scope at all, so every
    repository carries its own; both are written because GitHub resolves a
    repository value ahead of an organisation one.
    """
    determined = kind or ("org" if _is_organisation(client, account) else "user")
    return {"kind": determined, "name": account, "levels": 2 if determined == "org" else 1}


def _is_organisation(client, account):
    try:
        client.request("GET", "/orgs/%s" % account)
        return True
    except Failure as error:
        if MISSING in str(error):
            return False
        raise


def apply_plan(client, scope, planned, repositories, dry_run):
    """Write every planned action at every level that can override it."""
    written = []
    for action in planned:
        if action["action"] == "unavailable" or not action["writes"]:
            written.append(action)
            continue
        names = (action["lever"],) + ALIASES.get(action["provider"], ())
        if dry_run:
            action["writes"] = 0
            action["dry_run"] = True
            written.append(action)
            continue
        count = 0
        for name in names:
            if scope["kind"] == "org":
                client.set_variable(scope, name, action["value"])
                count += 1
            for repo in repositories:
                client.set_variable({"kind": "repo", "name": repo["full_name"]},
                                    name, action["value"])
                count += 1
        action["writes"] = count
        written.append(action)
    return written


def read_levers(client, scope, providers):
    """Each provider's lever as it stands, and the ones this token cannot see.

    Reading an organisation's variables needs `admin:org`, which the workflow's
    own token does not carry. A pass that cannot read a lever measures anyway and
    says which lever it could not see: a missing read must not cost the month's
    measurement, and it must not be mistaken for a lever that is unset.
    """
    current, unread = {}, []
    for provider in providers:
        try:
            values = [client.get_variable(scope, name)
                      for name in (LEVERS[provider],) + ALIASES.get(provider, ())]
        except Failure as error:
            unread.append({"provider": provider, "lever": LEVERS[provider],
                           "reason": str(error)})
            print("::warning title=Lever unread::%s at %s could not be read (%s); this "
                  "pass measures, reports it, and does not act on it"
                  % (LEVERS[provider], scope["name"], str(error).splitlines()[0][:200]))
            continue
        spent = [value for value in values if (value or "").strip() == "exhausted"]
        current[provider] = spent[0] if spent else (values[0] or "")
    return current, unread


def cache_read(path):
    """The per-run measurement and the backfill cursor, carried between passes.

    A cache written under another arithmetic is discarded rather than reused: the
    entries are costs, and a cost computed with a superseded multiplier would keep
    a wrong figure for every run this month without anything looking broken.

    A cache at the *previous* schema is lifted instead of discarded, because the
    only thing that changed is the cursor beside it: the runs it measured are
    still measured, and throwing them away would restart a half-read month.
    """
    if not path:
        return {}
    path = ledger_path(path)  # NOSONAR - the same confinement the ledger gets, on the path itself
    if not path.is_file():
        return {}
    stored = json.loads(path.read_text())  # NOSONAR - confined by ledger_path() above
    if not isinstance(stored, dict):
        return {}
    if stored.get("schema") == LIFTED_CACHE_SCHEMA:
        print("::notice title=Cached costs lifted::the cache now carries the backfill cursor "
              "beside the per-run costs, so the runs it already measured are kept")
        return {account: {"repos": repos, "cursor": None}
                for account, repos in (stored.get("repos") or {}).items()}
    if stored.get("schema") != CACHE_SCHEMA:
        print("::notice title=Cached costs discarded::the cache was written under another "
              "arithmetic, so this pass measures every run again")
        return {}
    return stored.get("accounts") or {}


def cache_write(path, cache):
    """Write the measurement, and state when it was written.

    `written_at` is not part of the arithmetic and never decides a figure: it is
    how two copies of the same cache are told apart. The workflow carries this
    file twice — once in `actions/cache`, which a full repository cache pool
    evicts first because it is the coldest and smallest entry, and once on the
    ledger branch, which nothing evicts — and resuming from the older of the two
    would re-read runs that are already measured. Measured on 2026-12-17: one
    eviction restarted the month's walk and the pass spent its whole budget
    re-deriving runs it had held the day before.
    """
    path = ledger_path(path)  # NOSONAR - the same confinement the ledger gets
    path.write_text(json.dumps({"schema": CACHE_SCHEMA, "written_at": _answered(),  # NOSONAR - confined
                                "accounts": cache}, sort_keys=True) + "\n")


def cache_stamp(path):
    """When the cache at this path was written, and whether it is one of ours.

    A file at this schema but without the stamp predates it, so it is older than
    anything stamped — which is exactly the order a caller needs. A file this
    module cannot use is not a candidate at all, and says so with `False` rather
    than with an empty instant.
    """
    try:
        stored = json.loads(Path(path).read_text())  # NOSONAR - confined by the caller
    except (OSError, ValueError):
        return "", False
    if not isinstance(stored, dict) or stored.get("schema") not in (CACHE_SCHEMA,
                                                                    LIFTED_CACHE_SCHEMA):
        return "", False
    return str(stored.get("written_at") or ""), True


def cache_resume(out, candidates):
    """Copy the newest copy of the measurement to `out`, and say which and why.

    Two copies of one measurement exist because each can fail on its own: the
    actions cache is the first thing a full cache pool evicts, and the branch
    publish is a REST call that a refused window can refuse too. Resuming from the
    older of the two would re-read runs that are already measured — so the choice
    is made on the instant the file states about itself, never on which one
    happened to arrive. Nothing usable is not a failure: it is a cold start, which
    is what the pass did before either copy existed.
    """
    usable = []
    for label, path in candidates:
        when, ours = cache_stamp(path)
        if ours:
            usable.append((when, label, path))
    if not usable:
        print("::notice title=No measurement to resume::neither copy carries one, so this pass "
              "starts the month's walk from the oldest run")
        return 0
    usable.sort()
    when, label, path = usable[-1]
    shutil.copyfile(path, ledger_path(out))
    print("Resuming from %s (%s, %d bytes)."
          % (label, when or "written before the stamp", Path(path).stat().st_size))
    for older in usable[:-1]:
        print("Ignored the %s copy (%s)." % (older[1], older[0] or "written before the stamp"))
    return 0


def ledger_read(path):
    if not Path(path).is_file():
        return {"schema": SCHEMA, "months": {}}
    document = json.loads(Path(path).read_text())
    if document.get("schema") != SCHEMA:
        raise Failure("%s is written at schema %s, not %s" % (path, document.get("schema"), SCHEMA))
    document.setdefault("months", {})
    return document


def ledger_write(path, document):
    Path(path).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")


def month(document, name):
    return document["months"].setdefault(name, {"accounts": {}})


def main(argv=None):  # NOSONAR - a command line reads as a list, not as six helpers
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("measure", "sum this month and act on the threshold"),
                            ("reset", "put every lever back on the first of the month")):
        command = subparsers.add_parser(name, help=help_text)
        command.add_argument("--accounts", required=True,
                             help="comma-separated organisations and user accounts")
        command.add_argument("--ledger", default=LEDGER)
        command.add_argument("--threshold", type=float, default=90.0,
                             help="percentage of the allowance that stands a provider down")
        command.add_argument("--apply", action="store_true",
                             help="write the variables; without this nothing is written")
        command.add_argument("--cache", default="",
                             help="per-run measurement carried between passes")
        command.add_argument("--max-runs", type=int, default=4000,
                             help="runs listed per repository and pass; a listing that "
                                  "reaches this bound is reported as a floor")
        command.add_argument("--workers", type=int, default=8,
                             help="job listings read at once")
        command.add_argument("--api-budget", type=int, default=4000,
                             help="REST calls one pass may spend, shared equally by the "
                                  "accounts it measures; each stops at its share and leaves "
                                  "the rest of its month to the next pass")
        command.add_argument("--repository", action="append", default=[],
                             help="measure only this owner/name instead of the whole account")
        command.add_argument("--provider", action="append", default=[],
                             help="act on this provider only, instead of every one")
        command.add_argument("--allowance", action="append", default=[],
                             help="override an allowance: provider=value or account:provider=value")
        command.add_argument("--since", default="", help="ISO instant; defaults to the UTC month start")
        command.add_argument("--no-provider-usage", action="store_true",
                             help="decide on GitHub's job records alone, recording every "
                                  "provider figure as unverified")
    # Resuming needs no token and no account: it reads two files the workflow has
    # already put on disk and keeps the newer one.
    resume = subparsers.add_parser("cache-resume",
                                   help="resume from the newest copy of the measurement")
    resume.add_argument("--out", required=True,
                        help="the path the pass reads its measurement from")
    resume.add_argument("--candidate", action="append", default=[], metavar="LABEL=PATH",
                        help="a copy of the measurement and where it came from")
    options = parser.parse_args(argv)

    if options.command == "cache-resume":
        candidates = []
        for entry in options.candidate:
            label, _, path = entry.partition("=")
            candidates.append((label or path, path))
        return cache_resume(options.out, candidates)

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise Failure("GH_TOKEN is unset: measuring and writing both need a token")
    client = Client(token)
    options.ledger = str(ledger_path(options.ledger))
    if options.cache:
        options.cache = str(ledger_path(options.cache))
    document = ledger_read(options.ledger)  # NOSONAR - options.ledger came through ledger_path()
    cache = cache_read(options.cache)
    allowances = {provider: dict(entry) for provider, entry in ALLOWANCES.items()}
    for override in options.allowance:
        target, _, value = override.partition("=")
        account_name, _, provider = target.rpartition(":")
        if provider not in allowances:
            raise Failure("no such provider in the allowance table: %s" % provider)
        if account_name and account_name not in [a.strip() for a in options.accounts.split(",")]:
            continue
        allowances[provider]["allowance"] = None if value.lower() in ("", "none") else float(value)

    providers = tuple(options.provider) or PROVIDERS
    unknown = [name for name in providers if name not in PROVIDERS]
    if unknown:
        raise Failure("no such provider: %s" % ", ".join(unknown))

    names = [one.strip() for one in options.accounts.split(",") if one.strip()]
    # One token, one window, several accounts: the pass ceiling is divided between
    # them, or the first account in the list spends it all and the others report a
    # month that never moved.
    per_account = account_budget(options.api_budget, len(names))
    reports, failures = {}, []
    for account in names:
        state = cache.setdefault(account, {"repos": {}, "cursor": None})
        state.setdefault("repos", {})
        try:
            scope = scope_for(client, account)
            repositories = client.account_repositories(account)
            if options.command == "reset":
                planned = restore(scope, providers)
                report = {"accounts": {}, "repositories": len(repositories)}
            else:
                narrowed = measured_repositories(client, options.repository, repositories)
                # The provider's own count is read for the account it belongs to
                # only, and before the plan: the two figures decide together.
                readings = ({provider: unverified(provider, "provider usage was not read: "
                                                            "--no-provider-usage")
                             for provider in providers}
                            if options.no_provider_usage
                            else readings_for(providers, account, repositories=repositories,
                                              client=client, kind=scope["kind"]))
                measured = measure_account(
                    client, threshold_percent=options.threshold,
                    since=options.since or month_start(), cache=state["repos"],
                    allowances=allowances, max_runs=options.max_runs,
                    workers=options.workers, api_budget=per_account,
                    repositories=narrowed, readings=readings, cursor=state.get("cursor"))
                state["cursor"] = measured["cursor"]
                # The cursor and this account's runs are saved before the next
                # account is read: a pass that dies later has still banked this
                # one's progress, which is the whole point of a resumable backfill.
                if options.cache:
                    cache_write(options.cache, cache)
                current, unread = read_levers(client, scope, providers)
                planned = plan(measured["verdicts"], current, scope, providers,
                               unread={entry["provider"] for entry in unread})
                report = {"providers": measured["verdicts"],
                          "cross_check": cross_check(measured["verdicts"]),
                          "unmetered": measured["unmetered"],
                          "repositories": measured["repositories"],
                          "complete": measured["complete"],
                          "unread_runs": measured["unread_runs"],
                          "coverage": measured["coverage"],
                          "failed_runs": measured["failed_runs"],
                          "api_calls": measured["api_calls"],
                          "unread_levers": unread}
            report["scope"] = {"kind": scope["kind"], "name": scope["name"]}
            report["decisions"] = apply_plan(client, scope, planned, repositories,
                                             dry_run=not options.apply)
            report["applied"] = bool(options.apply)
            month(document, month_of())["accounts"][account] = report
            reports[account] = report
        except Failure as error:
            # One account's read failing is not the other three's month: what was
            # measured is published, and the pass still fails below so the failure
            # is not a silent line in a log.
            failures.append("%s: %s" % (account, str(error).splitlines()[0][:300]))
            print("::error title=Account unread::%s could not be measured (%s); the other "
                  "accounts are measured and their progress is kept"
                  % (account, str(error).splitlines()[0][:200]))

    if options.cache:
        cache_write(options.cache, cache)
    ledger_write(options.ledger, document)  # NOSONAR - confined by ledger_path()
    print(json.dumps(reports, indent=2, sort_keys=True))
    _report_floors(floors(reports))
    _refuse_divergence(divergences(reports))
    if failures:
        raise Failure("%d account(s) could not be measured: %s"
                      % (len(failures), "; ".join(failures)))
    return 0


def _report_floors(rows):
    """State every pair the guard saw and excused, with what is missing from it.

    A floor under the provider's count is the normal shape of a backfill in
    progress. It is printed as a notice rather than passed over, because a reader
    who sees two counts apart by a factor deserves to see why that is not a defect.
    """
    for row in rows:
        print("::notice title=Floor, not a contradiction::%s %s reads %s %s from GitHub's job "
              "records and %s %s from the provider (%s); %d run(s) of this month are unread, so "
              "the job-record figure is a floor and cannot contradict the provider. The guard "
              "did not fire."
              % (row["account"], row["provider"], row["github"], row["unit"],
                 row["provider_used"], row["unit"],
                 "a factor of %.2f apart" % row["factor"] if row["factor"] is not None
                 else "nothing here against a count there", row["unread_runs"]))


def _refuse_divergence(rows):
    """Fail the pass when its two readers are not describing the same month.

    The ledger is written and every block applied before this runs: the figures are
    published either way, and a wide disagreement means one reader is broken rather
    than that the month is fine.
    """
    for row in rows:
        print("::error title=Sources disagree::%s %s reads %s %s from GitHub's job records and "
              "%s %s from the provider (%s)"
              % (row["account"], row["provider"], row["github"], row["unit"],
                 row["provider_used"], row["unit"],
                 "a factor of %.2f apart" % row["factor"] if row["factor"] is not None
                 else "nothing here against a count there"))
    if rows:
        raise Failure("%d tier(s) report figures more than %gx apart: %s"
                      % (len(rows), DIVERGENCE,
                         ", ".join("%s %s" % (row["account"], row["provider"]) for row in rows)))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as failure:
        print("::error title=Runner budget::%s" % failure)
        sys.exit(1)
