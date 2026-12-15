#!/usr/bin/env bash
# Publish the runner-budget ledger to the branch that keeps its history.
#
# The ledger is a record, not a working file: it lives on its own branch so a
# scheduled job never pushes to the default branch and never leaves a commit for
# a person to merge. That branch is written by this script alone, so a
# fast-forward is always the whole change and a conflicting update means a
# second pass ran; this step refuses rather than overwriting it.
#
#   publish_runner_budget_ledger.sh <ledger-file> <branch>
set -euo pipefail

ledger="${1:?the ledger file to publish}"
branch="${2:?the branch to publish it on}"
repository="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is unset}"
name="$(basename "$ledger")"

if [[ ! -f "$ledger" ]]; then
  echo "::error title=No ledger::nothing was written to $ledger, so there is nothing to publish"
  exit 1
fi

# The branch has to exist before a file can be created on it.
if ! gh api "/repos/$repository/git/ref/heads/$branch" >/dev/null 2>&1; then
  base="$(git rev-parse HEAD)"
  gh api -X POST "/repos/$repository/git/refs" \
    -f ref="refs/heads/$branch" -f sha="$base" >/dev/null
  echo "Created $branch at $base."
fi

existing="$(gh api "/repos/$repository/contents/$name?ref=$branch" --jq .sha 2>/dev/null || true)"
if [[ -n "$existing" ]]; then
  decode() {
    gh api "/repos/$repository/contents/$name?ref=$branch" --jq .content | base64 --decode
  }
  if [[ "$(decode | sha256sum | cut -d' ' -f1)" = "$(sha256sum < "$ledger" | cut -d' ' -f1)" ]]; then
    echo "The ledger on $branch already carries this measurement."
    exit 0
  fi
fi

month="$(python3 -c 'import json,sys; print(max(json.load(open(sys.argv[1])).get("months") or {"":""}))' "$ledger")"
# The contents API takes the file as one base64 line, not as a path.
encoded="$(base64 < "$ledger" | tr -d '\n')"
arguments=(-X PUT "/repos/$repository/contents/$name"
           -f message="runner budget: record the $month measurement of $GITHUB_RUN_ID"
           -f branch="$branch"
           -f content="$encoded")
if [[ -n "$existing" ]]; then
  arguments+=(-f sha="$existing")
fi
gh api "${arguments[@]}" >/dev/null
echo "Published $name to $branch."
