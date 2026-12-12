#!/usr/bin/env bash
# Install the actionlint release the toolkit checks against, verified by digest.
# The pinned release and both architecture digests live here, in the toolkit, so a
# version bump reaches every consumer without a consumer commit.
set -euo pipefail

version="1.7.12"
destination="${RUNNER_TEMP:-/tmp}"

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) archive="actionlint_${version}_linux_amd64.tar.gz"
                digest="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8" ;;
  Linux/aarch64|Linux/arm64) archive="actionlint_${version}_linux_arm64.tar.gz"
                digest="325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6" ;;
  *) echo "entry: actionlint is only installed on Linux runners" >&2; exit 1 ;;
esac

target="$destination/$archive"
curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
  "https://github.com/rhysd/actionlint/releases/download/v${version}/${archive}" --output "$target"
printf '%s  %s\n' "$digest" "$target" | sha256sum --check --strict
tar -xzf "$target" -C "$destination" actionlint
printf '%s\n' "$destination" >> "$GITHUB_PATH"
echo "entry: actionlint $version installed from $archive"
