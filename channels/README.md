# Channels

A channel is a movable annotated tag `channel/<name>` that names the toolkit revision
consumers execute. The consumer pins `entry.yml` at a commit SHA; the channel is what
moves under it, so a toolkit release no longer needs a consumer commit.

`channel/stable` is the production channel. `channel/beta` is a preview with no support
promise. `channel/prototype` is exempt from the main-ancestry rule on purpose: it exists
to be exercised before a merge, and the control that replaces ancestry there is the
consumer's `allowed_revisions`, which `entry/resolve.py` refuses to run without. A tag is the only authority: `entry/resolve.py` reads
the tag object, the commit it peels to, and the manifest in that commit, and rejects
anything the consumer's `.release-policy.json` does not allow.

## What protects a channel today

Three controls decide a promotion, and nobody has to approve one:

1. **The tag ruleset.** A repository ruleset on `refs/tags/channel/*` refuses creation,
   update, deletion and non-fast-forward for every actor outside its bypass. The bypass is
   the organization admin role, because the promotion token belongs to the owner
   (`channel_release_bypass` in `4alvit/terraform-github-victron` narrows it to an app).
2. **The promotion workflow.** `.github/workflows/channel-promote.yml` is the only workflow
   that moves a channel: it refuses a revision that is not on `main`, a preview version on
   `stable`, a commit whose check runs or commit statuses are not all successful, and a
   manifest that disagrees with `SOURCE_VERSION`. It also refuses to run when the ruleset or
   the `channel-release` environment is missing.
3. **The manifest.** `channels/<name>.json` in the tagged commit must name that channel and
   the `SOURCE_VERSION` the commit carries; `entry/resolve.py` re-checks both on every
   consumer run and refuses the tag when either disagrees.

The `channel-release` environment gates the promotion workflow without adding an approval
step: it has no required reviewer, `can_admins_bypass` is false, and its deployment branch
policy admits only `main`. An administrator therefore cannot bypass the environment, and no
reviewer has to sign off before a promotion starts.

What those controls do **not** do:

- They do not require a human to approve a promotion. Any actor who may dispatch the
  workflow can promote a commit that passes the checks above, and this repository grants
  that to every collaborator with write access.
- They do not stop an organization admin. That role is the ruleset's bypass actor, so an
  organization admin can move a tag directly, outside the workflow and its checks.
- They do not authenticate the tagger. `trusted_taggers` compares a name the pusher
  chooses, and no tag signature is verified (`require_signed_tag` is not implemented).

The workflow pushes the tag with the `RELEASE_TOKEN` repository secret; without it, the
first step fails, because every gate reads the API with that token. The account behind the
secret must be an organization admin so that the push clears the ruleset bypass.

## Moving a channel

1. Merge the toolkit change to `main` and let its checks pass on that commit.
2. Record the promoted version in `channels/<name>.json` on `main` (a reviewed PR):
   `{"channel": "<name>", "version": "<SOURCE_VERSION>", "released_at": "<ISO-8601>", "promote_run": "<run URL>", "notes": "<what changed>"}`.
3. Run *Channel promote* with the channel and the full commit SHA. Every check run and every
   commit status at that commit is read — except the promotion's own check runs, because the
   run doing the reading is still in progress and a refused promotion would otherwise leave a
   failed `Promote <channel>` check run that disqualifies its own target — so a failed or
   still-running check anywhere else on that commit blocks the promotion.
4. It re-creates the annotated tag at that commit with a message naming the version, the
   manifest and the promotion run, then pushes it. Consumers pick it up on their next run.

`channel-guard.yml` re-verifies every channel tag every six hours and on every `channel/*`
tag push: annotation, tagger, `SOURCE_VERSION`, the manifest, and main ancestry (a
`prototype` channel is exempt from ancestry only).

## If a channel moves unexpectedly

`channel-guard.yml` fails and opens an issue. Consumers do not wait for that: the next
run's `entry/resolve.py` refuses the tag when it is lightweight, tagged by an identity
outside `trusted_taggers`, not reachable from `main`, or outside the consumer's
allow-list. A consumer that must not take any change uses `allowed_revisions` (freeze
mode), which is checked before the channel allow-list and is the only case where a
toolkit release still needs a consumer commit.
