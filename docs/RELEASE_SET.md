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

## Wired, gated and building — waiting on channel activation

These three repositories carry the versioned pipeline and have proved it end to
end on their own default branch. They are not release targets yet, and the reason
is not in the repository: **channel activation has not been applied**.

| repository | pipeline evidence |
| --- | --- |
| `4alvit/github-deploy-webhook` | run 50970736324 at `74b9edf3` — `Proven quality gate` and `build / package` succeeded, `stable` skipped |
| `victron-venus/esphome-jbd-bms-mqtt` | run 50970753403 at `424be523` — `Proven quality gate` and `build / package` succeeded, `fuzz` and `stable` skipped |
| `4alvit/travel-documents-ios` | first run 50975706815 at `f1d68598` failed on its tracked Xcode project and a committed `release-dist/` (repaired in that repository's `#111`); run 51016936038 at `116cecd1` passed `Proven quality gate` — the whole iOS suite, CodeQL, recovery, accessibility and iPad privacy — with its build leg starved (`cancelled`, `runner_name: ""`, `steps: 0`), so that run's failure was the queue's; nightly 51028092890 at the same commit passed the gate again and **failed in `Build committed preview assets` with exit code 1**, so the packaging path is proved locally on Xcode 27.2 twice end to end and **unproven on hosted macOS with Xcode 26.2** |

Each run stopped where activation has not been applied: they build, gate and
retain artifacts, and publish nothing.

The failure's mechanism is reproducible off CI, and it is not a 26.2 difference
after all: stamping the frozen plan writes `MARKETING_VERSION` and
`CURRENT_PROJECT_VERSION` into `project.yml`, XcodeGen bakes those settings into
`Tripfolio.xcodeproj/project.pbxproj`, and the release adapter's clean-checkout
rule then refuses the project it has just regenerated. Verified by hand: change
the two settings, regenerate, and `project.pbxproj` appears as modified. That is
why the reference repository ignores its generated project, and it means the fix
is to stop tracking this one **and** generate it in the four jobs that read it
(CodeQL's Swift build, the recovery adapter's scheme check, the accessibility and
iPad jobs), not to widen what the payload scan permits. The log for that job is
not retrievable — `actions/jobs/<id>/logs` returns nothing and the check carries
only the exit code — so the run itself could not be read; the mechanism was
reproduced locally instead.

A `cancelled` job is not always a verdict. `travel-documents-ios`'s build leg
carries `runner_name: ""` and an empty step list, which is the signature of a job
that never reached a runner — and a macOS leg in a pipeline has no ladder tier to
fall over to, so a hosted-minute shortage parks it rather than failing it. Read
those two fields before reading the run's conclusion.

**The state that blocks them, exactly.** `RELEASE_CHANNELS_ENABLED` and the
`release` environment for each repository are created by
`release-standards.tf` in `terraform-github-4alvit` and
`terraform-github-victron` from the checked-in
`release-activation.auto.tfvars.json`. The activation changes are merged
(`terraform-github-4alvit#216`, `#217`, `#218`; `terraform-github-victron#191`),
but **the apply cannot run**: those workspaces live in the HCP Terraform
organisation `alvit-infrastructure`, which is unreachable from the authoring
device, whose only HCP credential reads `victron-venus` and `open-ott-play` and
answers `404` for the third organisation. The token request for it was declined.

**Why nothing was switched on by hand.** `RELEASE_CHANNELS_ENABLED` has exactly
one writer. A value set through the API or the UI would be reverted the next time
anyone applies that workspace, and the channel would disarm silently — no red
run, no failed check, only a pipeline that stops publishing one day. A channel
that waits, with a named reason, is a smaller defect than a lever with two
writers.

So a sweep that finds these three without a stable release should read this page
before reading their workflows: the pipeline is proved, and the lever is missing.

## Repositories with no policy are not silent failures

A live repository with no `.release-policy.json` is outside the toolkit by
construction — an organisation profile, a guide, a private operations repository or
a recovery archive. It publishes nothing because it is not an application, and it
needs no channel.

It does receive the agent-configuration guard: the commit hook, the installer,
`scripts/check_agent_config.py`, the name list it reads and the managed `.gitignore`
block. Those are the part of a render no policy changes, so they are rendered for a
tree without one (`install_release.py <directory> --agent-guard-only`) and re-proved
on every wave by the same `--vendored-check --check` that verifies every other tree.
What such a tree does not receive is the gate: with no policy there is no automatic
workflow to declare, so the checker is in the tree for that tree's own CI to call.
[The guard](AGENT_CONFIG.md) says all of this, including which trees keep a commit
hook they wrote themselves.

The distinction that matters for a sweep is between that state and a repository whose
policy *does* select release mode while nothing publishes: the second is a defect, and
this register is not where it goes.

### The two carriers that will stay outside the release standard, and why each has no policy

Neither publishes an artifact, which is why neither will adopt a `.release-policy.json`:
a policy is the declaration of a release channel and of the gate that guards it, and
one written here would describe a pipeline the repository does not have. They are
still trees an agent commits to, so both receive the
[agent-configuration guard](AGENT_CONFIG.md) — the hook, the checker, the name list
and the ignore block — and neither receives a gate. A gap that is only described in
one file is a gap nobody closes, so they are counted here by name:

| repository | what it is | why it has no policy |
| --- | --- | --- |
| `4alvit/terraform-github-ha-homelab` | Terraform configuration for the `ha-homelab` organisation's repository settings, executed in HCP Terraform | it publishes no artifact and runs no build of its own; the plan runs in HCP, so a release channel and a rendered gate would describe a pipeline it does not have. It still carries the toolkit's workflows as pinned callers, which is why every wave retargets its bundles. |
| `ha-homelab/home-assistant-private` | Home Assistant configuration, deployment guidance and integration contracts for a private installation | it is configuration deployed into a running Home Assistant container, not an application artifact: there is nothing to version, publish or attest. Its tests run from `tests/`, not from a gate the toolkit renders. |

`4alvit/robinhood` was on this list as well — application code whose bundle every wave
retargeted and whose tree no render reached — and it has adopted a policy, so the
commit hook and a gate that runs the
[agent-configuration check](AGENT_CONFIG.md) are both enforceable there. The rest of
the policy-less trees are application code in the same position and are the next
candidates for a policy, in the order of what they would gain from a gate.
