#!/usr/bin/env bash
# Delete the caches a closed pull request owns, and nothing else.
#
# A cache is scoped to the ref it was saved on, so a pull-request run saves under
# `refs/pull/<n>/merge`. That scope is exact: an identical key that `main` already
# holds is still a miss there, so every go job on a pull request saves a second copy
# of the same module and build tree — measured in this repository on 2026-12-18, two
# merged pull requests held 1 386 MB + 830 MB each, verbatim copies of the two
# entries `main` carried, and five closed pull requests together held 5 683 MB of a
# 10 425 MB pool that is capped at 10 GB.
#
# Nothing reclaimed them: a pull-ref cache is left to the seven-day rule or to an
# eviction, and eviction deletes by last access, so the smallest, most valuable
# entry (the runner-budget measurement) is what a full pool takes first. This is the
# missing reclaim, and it is deliberately narrow:
#
#   * only `refs/pull/<n>/merge`, and only for a pull request the API says is closed;
#   * deleted by cache id, never by key, because a key also exists on `main`;
#   * bounded per pass, and every refusal is named rather than swallowed.
#
#   prune_pull_request_caches.sh <pull-request-number>
set -euo pipefail

pr="${1:?the pull request whose caches should go}"
repository="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is unset}"
limit="${PRUNE_LIMIT:-50}"
dry_run="${DRY_RUN:-false}"

if [[ ! "$pr" =~ ^[0-9]+$ ]]; then
  echo "::error title=Refusing to prune::'$pr' is not a pull request number"
  exit 1
fi
ref="refs/pull/$pr/merge"
# The one ref this may ever touch. Written as a check on the value rather than as a
# comment, because a ref that arrived from an event payload is still an argument.
case "$ref" in
  refs/pull/*/merge) ;;
  *) echo "::error title=Refusing to prune::$ref is not a pull-request merge ref"; exit 1 ;;
esac

# A pull request that is still open owns its cache and is using it. The event says
# `closed`, but the event is also what a dispatch lies about, so the state is read.
state="$(gh api "/repos/$repository/pulls/$pr" --jq .state 2>/dev/null || true)"
if [[ "$state" != "closed" ]]; then
  echo "::notice title=Not pruning::pull request $pr reads '${state:-unreadable}', not closed, so its caches stay"
  exit 0
fi

listed="$(mktemp)"
trap 'rm -f "$listed"' EXIT
# `gh` adds `-f` fields as query parameters and encodes them itself, so the ref never
# has to be quoted by hand into a URL — but a `-f` field also switches `gh api` to
# POST, which this endpoint answers with 404. The verb is therefore stated.
gh api -X GET "/repos/$repository/actions/caches" -f ref="$ref" -f per_page=100 \
  --jq '.actions_caches[] | "\(.id)\t\(.size_in_bytes)\t\(.ref)\t\(.key)"' > "$listed" || {
    echo "::error title=Refusing to prune::the cache listing for $ref could not be read, so nothing was deleted"
    exit 1
  }

count=0
deleted=0
would_delete=0
while IFS=$'\t' read -r id bytes ref_seen key; do
  [[ -n "${id:-}" ]] || continue
  count=$((count + 1))
  # Defence in depth: the listing was asked for one ref, and a row that names another
  # is refused rather than trusted. That is the whole guardrail — a `refs/heads/main`
  # row here would delete the cache every job in the repository restores.
  if [[ "$ref_seen" != "$ref" ]]; then
    echo "::warning title=Refused a row::cache $id reads ref '$ref_seen' and not '$ref', so it was left alone"
    continue
  fi
  if [[ "$count" -gt "$limit" ]]; then
    echo "::warning title=Bounded::more than $limit caches on $ref; the rest are left for the next pass"
    break
  fi
  if [[ "$dry_run" == "true" ]]; then
    echo "would delete $key ($((bytes / 1000000)) MB, id $id)"
    would_delete=$((would_delete + 1))
    continue
  fi
  if gh api -X DELETE "/repos/$repository/actions/caches/$id" >/dev/null 2>&1; then
    echo "deleted $key ($((bytes / 1000000)) MB, id $id)"
    deleted=$((deleted + 1))
  else
    # A bounded, named refusal: the run says which cache it could not delete and
    # carries on, because one undeletable entry must not strand the rest.
    echo "::warning title=Delete refused::cache $id ($key on $ref) could not be deleted"
  fi
done < "$listed"

if [[ "$dry_run" == "true" ]]; then
  echo "::notice title=Nothing deleted::a dry run would delete $would_delete of $count cache(s) on $ref for closed pull request $pr"
else
  echo "::notice title=Caches pruned::$deleted of $count cache(s) on $ref deleted for closed pull request $pr"
fi
