# The release set, and the repositories that are deliberately not in it

A repository is a **release target** when its `.release-policy.json` says
`"mode": "release"` and its default branch carries the versioned pipeline
`install_release.py` renders. Everything else is either validation-only by its own
policy, outside the toolkit altogether, or retired. This page exists because
"this repository has no stable release" and "this repository cannot have one" are
different facts, and a sweep that reads workflow file names instead of policies
confuses them — three of the six repositories in the 2026-12-22 sweep were
counted as broken publishers while their policy had already retired publishing.

## How to recount it

Read the thing itself: the policy for the mode, the releases API for the last
stable. Never a workflow's name, and never a report.

```sh
for org in 4alvit victron-venus ha-homelab open-ott-play; do
  gh repo list "$org" --limit 200 --json nameWithOwner,isArchived,isFork \
    --jq '.[] | [.nameWithOwner,(.isArchived|tostring),(.isFork|tostring)] | @tsv'
done
gh api repos/OWNER/REPO/contents/.release-policy.json | jq -r .content | base64 -d | jq -r .mode
gh api repos/OWNER/REPO/releases/latest --jq '.tag_name + " " + .published_at'
```

`releases/latest` answers for stable only: GitHub ignores prereleases there, so a
repository with a long beta or nightly history still reports its last stable, and
a repository with none answers `404`. Bounding the answer to the newest page of
`releases` instead reports a false "no stable ever" for any repository that
publishes more than a page of nightlies.

## State at 2026-12-22

- **118 repositories** across the four organisations; **114 live**, **4 archived**.
- **51 live repositories are release targets**; **50 of them have a published
  stable**, and **20 published a stable on 20–21 December 2026**.
- `4alvit/room-inventory-ios` is a release target whose channel has not published a
  stable yet: it is on betas and nightlies only.
- **27 live repositories are validation-only** by their own policy — CI gate and
  validators, no beta/RC/stable artifacts, including this toolkit and every
  `terraform-*` governance repository.
- **35 live repositories carry no policy at all**: organisation profiles, guides,
  private operations and recovery repositories, and the two repositories recorded
  below.

## The register of named non-targets

Each entry names the evidence that proves it and the command that re-reads that
evidence. An entry leaves this register only by a reviewed change to the
repository it names.

### `victron-venus/dbus-evcharger` — retired, superseded

Archived on purpose, and superseded rather than abandoned: the repository
description reads *"Archived: Mercedes vehicle and charger telemetry is
maintained in victron-venus/dbus-ev."*, the retirement is recorded as
`victron-venus/dbus-evcharger#44` (*"chore: retire standalone charger in favor of
dbus-ev"*), and its successor is live and publishing — `victron-venus/dbus-ev`
published `v0.2.21-beta.5` on 2026-12-22. Its last stable, `v0.1.4` (2026-09-12),
stays as history; no stable will follow it. Nothing asks for it back: every issue
in the repository is closed. Consumer repositories still name it, but only as one
half of an MQTT topic family (`N/<portal>/evcharger/<i>/Ac/Power`) that either
service publishes, never as a pinned dependency.

```sh
gh api repos/victron-venus/dbus-evcharger --jq '{archived,description}'
gh api repos/victron-venus/dbus-evcharger/issues/44 --jq '.state,.title'
gh api repos/victron-venus/dbus-ev/releases/latest --jq '.tag_name + " " + .published_at'
```

### `4alvit/k3s` — an upstream fork that must stay an outlier

A fork of `k3s-io/k3s` that tracks upstream, with **no releases and no tags of its
own**. Its `.github/workflows` is upstream's set, name for name: the same 20 files,
including `build-k3s.yaml`, `release.yml`, `epic.yaml`, `updatecli.yaml` and
`updatecli_k8s.yaml`. A beta/RC/stable channel rendered into it would collide with
upstream's own version numbers — `v1.3x.y+k3s1` — and would replace the workflows
that maintain the fork's relationship to upstream. This is a permanent exclusion,
not a queue entry.

```sh
gh api repos/4alvit/k3s --jq '{fork,parent:.parent.full_name}'
diff <(gh api repos/k3s-io/k3s/contents/.github/workflows --jq '.[].name' | sort) \
     <(gh api repos/4alvit/k3s/contents/.github/workflows --jq '.[].name' | sort)   # no output
gh api 'repos/4alvit/k3s/releases?per_page=1' --jq length                            # 0
```

### `4alvit/travel-documents-ios` — was hand-cut, now on the pipeline

Until 2026-12-22 this repository had no `.release-policy.json` and no publisher: its
`v0.1.0` and `v0.1.1` releases were cut by hand through its own
`docs/github-releases.md`, whose gates made the channel depend on a person — a beta
needed a recorded launch smoke of the exact downloaded ZIP, and an RC needed the
real Files batch import plus six simulated authentication/privacy cases on the
exact candidate source.

It is now migrated to the estate's iOS adapter (`4alvit/room-inventory-ios` as the
reference, `4alvit/travel-documents-ios#109`) and needs no exception: the launch
smoke became an automated acceptance that downloads the published RC, verifies the
release identity, manifest hash, source commit, producer run and every asset
against both the manifest and `SHA256SUMS`, and then installs and launches that
exact payload. **One gate remains a person's**: the batch-import and
authentication/privacy cases still run through `release-qualification.yml` against
a CI artifact and their `xcresult` needs review. The old runbook (`docs/github-releases.md`) stays in the tree and **remains the
emergency path** until this pipeline has published one beta, one rc and one stable
through it — a hand-cut release is still permitted while the new channel is
unproven, and only after that may the runbook be deleted in a reviewed change.

The lesson it leaves behind is worth more than the entry: "has no releases" and
"has a channel nobody has moved" are different states, and only the policy and the
releases API tell them apart.

### The `terraform-*` governance repositories — validation-only by class

`terraform-github-4alvit`, `terraform-github-open-ott-play`,
`terraform-github-ha-homelab`, `terraform-github-victron`,
`terraform-cloudflare-alvit`, `terraform-oracle-oci`,
`terraform-oracle-oci-alvit`, `terraform-portainer-synology` and
`terraform-synology-alvit` all declare `"mode": "validation-only"`. A governance
repository has no application payload to version: what it produces is applied
state, and the artifact worth pinning is the reviewed plan. Stub release entry
points left over from the pre-versioning generation were removed from
`terraform-github-victron` on 2026-12-22 (`#190`); the other eight never carried
any.

```sh
for repo in terraform-github-4alvit terraform-github-open-ott-play \
            terraform-github-ha-homelab terraform-github-victron \
            terraform-cloudflare-alvit terraform-oracle-oci \
            terraform-oracle-oci-alvit terraform-portainer-synology \
            terraform-synology-alvit; do
  printf '%s ' "$repo"
  gh api "repos/4alvit/$repo/contents/.release-policy.json" 2>/dev/null \
    | jq -r .content | base64 -d | jq -r .mode
done
```

## Repositories with no policy are not silent failures

A live repository with no `.release-policy.json` is outside the toolkit by
construction — an organisation profile, a guide, a private operations repository or
a recovery archive. It publishes nothing because it is not an application, and it
needs no channel. The distinction that matters for a sweep is between that state
and a repository whose policy *does* select release mode while nothing publishes:
the second is a defect, and this register is not where it goes.
