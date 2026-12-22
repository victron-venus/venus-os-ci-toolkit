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

### `4alvit/travel-documents-ios` — a hand-run channel, outside the toolkit

No `.release-policy.json`, no rendered pipeline: its channel is the procedure in
`docs/github-releases.md`, executed by hand, and it is gated on evidence that no
rendered pipeline produces. Beta requires a recorded launch smoke of the exact
downloaded Release ZIP; RC requires the real Files batch-import scenario and six
simulated authentication/privacy cases on the exact candidate source; a final
release reuses the accepted RC payload. Its last movement was `v0.1.1` on
2026-11-07, beneath `v0.1.1-rc.1` and `v0.1.1-beta.1`.

It is a release target whose next candidate is a decision, not a repair, and the
pipeline cannot supply its gates: while this repository stays outside the toolkit,
no rendered workflow may be described as qualifying it. Moving the channel means
either running that procedure for the next base version or migrating the
repository to the toolkit's iOS adapter — `4alvit/room-inventory-ios` — as a
reviewed change of its own.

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
