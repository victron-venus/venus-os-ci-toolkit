#!/usr/bin/env bash
# Name the module files a Go cache belongs to, for the cache key.
#
# A module cache is a superset: Go fetches what is missing and ignores what it does
# not need, so the key only has to move when a `go.sum` moves. Hashing every
# `go.sum` in the checkout — sorted, with its path, so a file moving counts — gives
# a key that is stable across commits that change no dependencies, which is what
# makes the cache restore on every run and save only when something really changed.
#
# It lives in a script rather than in a `hashFiles()` expression because a composite
# action's `hashFiles` resolves against a working directory this action does not own,
# and a key that silently hashed nothing would restore one repository's modules into
# another repository's build.
set -euo pipefail

listing="$(mktemp)"
trap 'rm -f "$listing"' EXIT
find . -name go.sum -not -path './.git/*' -not -path '*/vendor/*' | LC_ALL=C sort > "$listing"
files="$(grep -c . "$listing" || true)"

hash_input="go=${GO_VERSION_INPUT:-}"
while IFS= read -r file; do
  hash_input="${hash_input}"$'\n'"${file}"$'\n'"$(cat "$file")"
done < "$listing"

if command -v sha256sum >/dev/null 2>&1; then
  hash="$(printf '%s' "$hash_input" | sha256sum | cut -c1-32)"
else
  hash="$(printf '%s' "$hash_input" | shasum -a 256 | cut -c1-32)"
fi

{
  echo "hash=${hash}"
  echo "files=${files}"
} >> "${GITHUB_OUTPUT:?GITHUB_OUTPUT is unset}"
