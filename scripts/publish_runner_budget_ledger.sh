#!/usr/bin/env bash
# Publish a runner-budget file to the branch that keeps its history.
#
# Two files live there and this publishes either: the ledger, which is history, and
# the per-run measurement, which is what the next pass resumes from. They are
# records, not working files, so they live on their own branch where a scheduled
# job never writes to the default branch and never leaves a commit for a person to
# merge. That branch is written by this script alone, so a fast-forward is always
# the whole change and a conflicting update means a second pass ran; this step
# refuses rather than overwriting it.
#
#   publish_runner_budget_ledger.sh <file> <branch>
set -euo pipefail

source_file="${1:?the file to publish}"
branch="${2:?the branch to publish it on}"
repository="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is unset}"
name="$(basename "$source_file")"

if [[ ! -f "$source_file" ]]; then
  echo "::error title=Nothing to publish::$source_file was never written, so there is nothing to publish"
  exit 1
fi

# The branch has to exist before a file can be created on it. A probe that was
# refused is not a branch that is missing: on 2026-12-18T19:44 a pass lost the
# record it had just measured because every call was answering HTTP 403, this
# probe among them, so the create answered `Reference already exists (HTTP 422)`
# and the step died on a branch that had been there for weeks. Only a 404 is a
# missing branch; anything else is a refusal and is reported as one.
probe="$(mktemp)"
trap 'rm -f "$probe"' EXIT
if ! gh api "/repos/$repository/git/ref/heads/$branch" >/dev/null 2>"$probe"; then
  if ! grep -q "HTTP 404" "$probe"; then
    echo "::error title=Cannot reach $branch::the branch probe was refused, so nothing was published"
    sed -n '1,3p' "$probe"
    exit 1
  fi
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
  if [[ "$(decode | sha256sum | cut -d' ' -f1)" = "$(sha256sum < "$source_file" | cut -d' ' -f1)" ]]; then
    echo "$name on $branch already carries this measurement."
    exit 0
  fi
fi

# The body goes through stdin, not through an argument: a whole month of per-run
# costs is a few megabytes once base64-encoded, and a runner refuses an argument
# that size long before GitHub refuses the request.
python3 - "$source_file" "$name" "$branch" "$existing" "${GITHUB_RUN_ID:-unknown}" <<'PY_PUBLISH' \
  | gh api -X PUT "/repos/$repository/contents/$name" --input - >/dev/null
import base64, json, sys

path, name, branch, sha, run_id = sys.argv[1:6]
with open(path, "rb") as handle:
    document = json.load(handle)
    handle.seek(0)
    content = base64.b64encode(handle.read()).decode()
if name == "runner-budget.json":
    months = document.get("months") or {"": ""}
    message = "runner budget: record the %s measurement of %s" % (max(months), run_id)
else:
    message = "runner budget: carry the per-run measurement of %s" % run_id
payload = {"message": message, "branch": branch, "content": content}
if sha:
    payload["sha"] = sha
print(json.dumps(payload))
PY_PUBLISH
echo "Published $name to $branch ($(wc -c < "$source_file") bytes)."
