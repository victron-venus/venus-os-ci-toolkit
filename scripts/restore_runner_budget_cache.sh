#!/usr/bin/env bash
# Resume this month's per-run measurement from the copy the ledger branch keeps.
#
# The workflow carries the measurement twice: `actions/cache`, which is convenient
# and fragile, and the ledger branch, which is neither. The cache is fragile for a
# reason nobody chose: a repository's cache pool is capped (10 GB by default), and
# once it is full GitHub evicts by last access date — so the publisher's 0.2 MB
# entry, read a handful of times a day, is the coldest thing in a pool that is
# 93.6% Go toolchain, and it goes first. Measured on 2026-12-17: one pass logged
# `Cache not found for input keys: runner-budget-cache-…` and restarted the month's
# walk, which costs a week of coverage rather than one pass's minutes.
#
# Which copy to keep is `runner_budget.py cache-resume`'s decision, not this
# script's, because both can be present and one of them can be older: a branch
# publish the API refused, or a cache save that succeeded after it. It never fails
# the pass — a restore that cannot happen is exactly today's behaviour, a cold
# start.
#
#   restore_runner_budget_cache.sh <cache-path> <branch> [the-actions-cache-copy]
set -euo pipefail

cache="${1:?the path to write the measurement to}"
branch="${2:?the branch that carries it}"
other="${3:-}"
repository="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is unset}"
name="$(basename "$cache")"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

durable="$scratch/$name"
# A plain `git fetch` of one branch is not a REST call, so this costs no API quota
# and cannot be refused by a rate limit — which is the property the step exists
# for: a pass must not need the API to find out what it already knows. A fetch that
# fails leaves no candidate and the pass carries on.
if git -c credential.helper= \
       -c "http.https://github.com/.extraheader=Authorization: Bearer ${GH_TOKEN:-}" \
       fetch --quiet --depth 1 --no-tags origin "$branch" 2>/dev/null \
   && git show "FETCH_HEAD:$name" > "$durable" 2>/dev/null \
   && [[ -s "$durable" ]]; then
  :
else
  rm -f "$durable"
fi

python3 "$(dirname "$0")/runner_budget.py" cache-resume --out "$cache" \
  --candidate "ledger branch=$durable" \
  --candidate "actions cache=$other"
