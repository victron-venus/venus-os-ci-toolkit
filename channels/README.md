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

## Moving a channel

Only `.github/workflows/channel-promote.yml` moves a channel. It is `workflow_dispatch`
only, runs behind the `channel-release` environment (required reviewer), and needs
`RELEASE_TOKEN`, whose account is the only bypass actor on the tag ruleset. A human
cannot push `channel/*` directly.

1. Merge the toolkit change to `main` and let the required checks pass on that commit.
2. Record the promoted version in `channels/<name>.json` on `main` (a reviewed PR):
   `{"channel": "<name>", "version": "<SOURCE_VERSION>", "released_at": "<ISO-8601>", "promote_run": "<run URL>", "notes": "<what changed>"}`.
3. Run *Channel promote* with the channel and the full commit SHA. The workflow refuses
   a commit that is not on `main`, whose required checks are not green, whose
   `SOURCE_VERSION` has a preview suffix when promoting `stable`, or whose manifest does
   not name that version.
4. It re-creates the annotated tag at that commit with a message naming the version, the
   manifest and the promotion run, then pushes it. Consumers pick it up on their next run.

Tag protection: a repository ruleset on `refs/tags/channel/*` restricts updates and
deletions to the release identity and lets that identity bypass the rule. Creation by
anyone else is refused. `channel-guard.yml` re-verifies every production channel every six hours; a prototype
channel is reported and skipped.

## If a channel moves unexpectedly

`channel-guard.yml` fails and opens an issue. Consumers do not wait for that: the next
run's `entry/resolve.py` refuses the tag when it is lightweight, tagged by an identity
outside `trusted_taggers`, not reachable from `main`, or outside the consumer's
allow-list. A consumer that must not take any change uses `allowed_revisions` (freeze
mode), which is checked before the channel allow-list and is the only case where a
toolkit release still needs a consumer commit.
