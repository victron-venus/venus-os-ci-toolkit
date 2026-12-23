# The stable entry point: pin the pointer, not the payload

Every consumer pins shared CI by immutable commit SHA and vendors copies of the
toolkit's Python helpers. That makes a toolkit change a re-pin wave: one commit per
consumer repository, in four organisations, plus a byte-compare failure for every
consumer that has not taken the new copy yet. Tonight that wave was 26 pull requests
and six broken default branches.

This document defines the replacement. A consumer pins **one** reference — this
repository's `entry.yml` at a full commit SHA — and never changes it for a toolkit
release. On every run the entry point resolves the revision that will execute from a
**channel tag**, verifies that revision against an allow-list the consumer declares in
its own `.release-policy.json`, and only then runs it.

## 1. The shape of the fix

Two different things were being pinned as if they were one:

* **the pointer** — the reference a consumer holds, which decides what runs;
* **the payload** — the toolkit code that runs.

GitHub resolves `uses:` statically. A reusable workflow cannot call another reusable
workflow at a ref that moves, so the pointer must be a commit SHA forever. What can
move is code the entry point *executes*: scripts, checkers, the actionlint release,
the contract rules. That is the payload, and it is what the 26-repository waves were
actually changing.

So:

| Thing | Pinned by | Moves with a toolkit release? |
| --- | --- | --- |
| `entry.yml` job graph (jobs, triggers, permissions, declared secrets) | consumer, one SHA | **No** — GitHub cannot resolve it dynamically |
| `entry/resolve.py`, `entry/contracts.py`, `entry/install-actionlint.sh`, `scripts/*`, contract rules, actionlint version | channel tag, verified per run | **Yes** |
| Vendored `workflow_contracts.py` / `actionlint_compat.py` copies | deleted | **Yes**, by the composite action |
| `auto-approve-reusable.yml` and `auto-merge.yml` — the implementations that approve and land code | consumer, the same constant SHA, called directly | **No, deliberately** |

The entry point carries the validation payload only (`verify`, `contracts`). It needs
`contents: read`, declares no secrets, and does not nest another workflow. A genuinely new
job shape is a new entry-point version adopted deliberately, not a wave.

### The split is deliberate: payload-mobile for validation, pinned for automation

The entry point does not carry the automation at all. A consumer that approves and merges
calls `auto-approve-reusable.yml` and `auto-merge.yml` **directly**, at the same constant
SHA it pins the entry point to. The channel decides what *validation and build* code runs; it
never decides what approves or lands a pull request, and a broken channel cannot stop the
automation that keeps pull requests moving.

That is a decision, not an unfinished migration. Those two workflows hold the consumer's
`BOT_PAT` and can approve a head and merge it. Making them fluid would put the most
dangerous code in the repository behind the one mechanism whose failure is hardest to see —
a tag that moved — in exchange for saving a re-pin on changes that are rare and that a
reviewer should look at anyway.

It is also forced by GitHub: **a called reusable workflow cannot declare a permission the
caller does not grant.** An entry point that contained the approval and merge jobs would
make every consumer — including one that only runs validation — grant `pull-requests: write`
before the call would even start. Keeping them out is what lets a validation-only consumer
stay at `contents: read`.

What a compromised channel can reach, and what it cannot:

| A channel moved by someone who is not the release identity | Reaches |
| --- | --- |
| `entry/*.py`, `scripts/*`, contract rules | **Yes, if accepted.** That code runs inside the consumer's job: it can read the workspace, write `$GITHUB_ENV` and `$GITHUB_PATH` for later steps, alter artifacts, make validation pass or fail, and use that job's `GITHUB_TOKEN` and any secret the job exports. It is arbitrary code in the calling job, bounded by that job's permissions. |
| `auto-approve-reusable.yml`, `auto-merge.yml` | **No** — resolved from the pinned SHA, not from the channel |
| The consumer's `BOT_PAT` | **No** — the token is forwarded to the pinned automation, not to channel code |
| A merge decision | **No** — the merge implementation reads the required checks from GitHub and the approval from a reviewer identity, not from the entry's validation |
| A new pin, a new job, a new secret | **No** — those are job-graph changes and need a reviewed consumer commit |

The verifier still runs first and the `contracts` job `needs: resolve`, so a tag the
allow-list refuses stops the payload job before it is scheduled. Because the payload runs
inside a job, give it the narrowest job you can: `contents: read`, no secrets, and the
action as the last step, or in its own job.

The cost is honest: a change to the automation programs still needs a re-pin across the
repositories that call them. That wave is small (a handful of repositories, not 26), rare,
and about exactly the code where a slow, reviewed adoption is the right speed.

## 2. Invariants

1. **One pin value.** Every workflow in a consumer that references the toolkit — the entry
   point, its composite action, and the automation workflows — names exactly
   `toolkit.entry_revision`. The verifier parses the
   consumer's workflow YAML — quoted values, step-level `uses:`, and `uses :` included — and
   fails when any reference names another revision, so a hand-edited pin cannot skip review.
2. **Fail closed.** No policy, no `toolkit` block, a non-object policy, an unknown key, an
   empty `trusted_taggers`, a missing channel tag, an unannotated tag, an untrusted tagger,
   a commit outside `main`, a missing manifest, a missing `SOURCE_VERSION`, or a revision
   outside the allow-list all end the run. There is no fallback to the pinned copy and no
   warning-only path.
3. **The tag is the only authority for the payload.** The channel tag object is read, not
   just the commit it points to; the commit it peels to must equal the checked-out `HEAD`,
   be reachable from `main` (unless the consumer is in freeze mode), and agree with
   `channels/<channel>.json` and `SOURCE_VERSION` in its own tree. Absence of either file is
   a rejection, not a skipped check.
4. **The verified revision is what runs.** `resolve` publishes `revision` as a job output;
   every job that executes payload checks that SHA out explicitly and re-asserts `HEAD`
   before running anything. A tag that moves after `resolve` cannot change what runs.
5. **The consumer's trust decision lives in the consumer's repository, at its trusted
   revision.** On `pull_request` the policy is read from the base commit, not from the pull
   request's merge commit. The bootstrap exception — the event tree's policy when the base
   has none at all — is recorded in the run summary as `Policy source`.
6. **Only the promotion workflow moves a tag.** `channel-promote.yml`, behind the
   `channel-release` environment, with a token whose account can bypass the
   `refs/tags/channel/*` ruleset. It refuses to run at all when either control is missing.
   No reviewer approves a promotion: the gates are its checks, the manifest at the promoted
   commit, and `main` ancestry.
7. **Nothing executes unreviewed code.** Every accepted revision is a commit on `main` that
   passed the toolkit's required checks, or — for a frozen consumer — a commit the consumer
   named explicitly in a reviewed file.

## 3. Trust boundary

The entry point executes toolkit code. Before any of it runs:

```
consumer workflow (pinned SHA)
        │
        ├─ checkout consumer tree @ event ref ────────► .github/workflows/*   (callers)
        ├─ checkout consumer policy @ base commit ────► .release-policy.json  (trusted, reviewed)
        └─ checkout toolkit @ channel/<name> ─────────► .toolkit-entry
                                                       │
                        entry/resolve.py ──────────────┤
                          1. tag object is annotated   │
                          2. tagger ∈ trusted_taggers  │
                          3. peeled commit == HEAD     │
                          4. commit reachable from main│
                          5. manifest + SOURCE_VERSION agree
                          6. channel ∈ allowed_channels│
                          7. revisions ∈ allowed_revisions (when non-empty)
                                                       ▼
                              accept → revision is a job output
                                        → the payload job checks out that SHA
                                        → asserts HEAD == revision → runs
                              reject → exit 2..6, nothing executes
```

The revision that was accepted is printed, written to the job summary, and emitted as the
`revision` job output. Every later job uses that output, not the tag.

**Who may move the channel.** `.github/workflows/channel-promote.yml` is `workflow_dispatch`
only, runs behind the `channel-release` environment, and needs `RELEASE_TOKEN`, whose account
must be able to bypass the tag ruleset. The environment holds no required reviewer, so a
promotion needs no approval: the workflow refuses to run when that ruleset or that
environment does not exist, so it cannot create a channel it cannot protect. It also refuses
a commit that is not on `main`, whose check runs are not all
successful and completed, whose commit statuses are not clean, whose `SOURCE_VERSION` carries
a preview suffix when promoting `stable`, or whose `channels/<channel>.json` does not name
that version. A check run is a condition of the promotion only if the workflow that produced
it verifies the payload being promoted, and `scripts/check_promotion_checks.py` classifies
every workflow the repository carries, each with its reason: the workflows that build, test,
scan, lint or validate the tree are payload checks, and the ones that observe the estate
instead - this workflow's own runs (the one doing the reading is still in progress and a
refusal would disqualify its own target), the convergence wave, the runner-budget publisher,
the behind-head updater, the dependency updater, the red audit and the two auto-merge
automations - are not. A
workflow the table does not name is a payload check, and the run names it as unclassified, so
an unknown workflow can block a promotion but never be silently excluded from one. The gate
reads the `.github/workflows/` listing at the revision being promoted, not a remembered list.
Every other check run is a condition: a refusal names each offending check and states how many
it refused and how many it excluded from how many workflows. Two dispatches for one channel
are serialised by `concurrency`.

**A leg no runner was placed on is not a red.** A check run that settled `cancelled` - or
`timed_out` - with no runner assigned and no step recorded evaluated nothing, so it is not a
verdict about the commit: in the week to 2026-12-23, 126 of 428 macOS legs settled exactly
that way. `check_promotion_checks.evaluated()` reads the job behind the check run, never the
job's name, and only that shape lets a promotion proceed. A `failure`, a job that took a step
before it settled, a check another app published, a job the API would not answer and a runner
assigned with no step recorded all still refuse, and the last three name what they could not
tell apart. A pass then names every leg it did not evaluate and counts it -
`unevaluated: N (repo#job, …)` in the run summary and on the channel tag's annotation - so
"did not run" is never published as "passed". The rendered `quality-gate.yml` aggregate reads
the same evidence, so a validator that ended `abandoned`, `cancelled` or `timed_out` with no
runner passes the gate instead of failing `CI gate`.

**The tagger check is advisory.** `trusted_taggers` compares `%(taggername)`, a field the
pusher chooses when it creates the tag; git does not authenticate it. An empty list is
rejected, because "trust nobody named" must not silently mean "trust everybody". The control
that makes the check real is the `refs/tags/channel/*` ruleset, or a signature — not
implemented here. See §12 for what is deployed today.

**If it moves unexpectedly.** `channel-guard.yml` re-verifies every channel every six hours
and on every `channel/*` tag push, fails, and opens one issue (deduplicated). Consumers do
not wait for it: the next run of `entry/resolve.py` refuses the tag on its own. The schedule
is the reliable detector — a `push` run loads the guard from the tagged commit, so a tag
moved onto a tree without it produces no usable run.

## 4. The allow-list format

`.release-policy.json` gains one block:

```json
{
  "toolkit": {
    "entry": "victron-venus/venus-os-ci-toolkit/.github/workflows/entry.yml",
    "entry_revision": "0123456789abcdef0123456789abcdef01234567",
    "channel": "stable",
    "allowed_channels": ["stable"],
    "allowed_revisions": [],
    "require_annotated_tag": true,
    "require_main_ancestry": true,
    "trusted_taggers": ["alvit"]
  }
}
```

| Key | Meaning | Default |
| --- | --- | --- |
| `entry` | The entry-point path the callers use; must be exactly `<repository>/.github/workflows/entry.yml` | required |
| `entry_revision` | The one SHA every caller must name | required |
| `channel` | The channel this repository resolves; must equal the `channel` the caller passes | required |
| `allowed_channels` | Channels this repository accepts | required, non-empty |
| `allowed_revisions` | Freeze list. When non-empty, the resolved SHA must be in it | `[]` |
| `require_annotated_tag` | Refuse lightweight tags, which carry no tagger | `true` |
| `require_main_ancestry` | Refuse a revision that is not on the toolkit's `main` | `true` |
| `trusted_taggers` | Tag identities this repository accepts. Advisory (see §3); an empty list is rejected | required, non-empty |

Unknown keys are rejected, so a typo such as `allowed_revision` fails the run instead of
silently widening trust.

Decision table. The checks run in this order: tag identity, main ancestry, channel, revision
list.

| `allowed_revisions` | `require_main_ancestry` | Accepted when | Still needs a consumer commit on release |
| --- | --- | --- | --- |
| `[]` | `true` | channel tag is annotated, trusted, on `main`, and in `allowed_channels` | **no** |
| `[sha, …]` | either | resolved SHA is in the list, and every tag check above still applies | **yes**, deliberately |

`require_main_ancestry: false` with an empty `allowed_revisions` is rejected as
misconfiguration: the freeze list is the compensating control for leaving `main`. A frozen
channel that points outside `main` therefore fails with the allow-list exit code, not the
ancestry one.

## 5. Release and channel procedure

1. Merge the toolkit change to `main`; its checks must be green at that commit.
2. Add or update `channels/<channel>.json` in a reviewed PR:
   `{"channel": …, "version": "<SOURCE_VERSION>", "released_at": …, "promote_run": …, "notes": …}`.
3. Run **Channel promote** with the channel and the full SHA. It first refuses to run without
   the tag ruleset and the `channel-release` environment, then re-checks main ancestry,
   check-run conclusions and completion, commit statuses, the version suffix rule and the
   manifest, and only then force-updates the annotated `channel/<name>` tag.
4. Consumers pick the change up on their next run. No consumer commit, no re-pin PR.

Rolling back is the same procedure with the previous SHA, which is why the promote
workflow takes a SHA rather than "the latest tag".

## 6. Nested reusable workflows

The entry point calls nothing. A consumer that wraps both in one workflow would be nesting
reusable workflows, and a nested call gets **no** implicit context — this is what it has to
declare, and why this design avoids it:

* **Secrets are not inherited.** Each hop must declare the secret in
  `on.workflow_call.secrets` and forward it explicitly in the nested call's `secrets:`
  block. `entry.yml` declares `BOT_PAT` and `APPROVAL_PAT` and forwards each to the
  nested workflow that uses it. `secrets: inherit` also works, but then the entry cannot
  document or bound what it passes, so this design forwards explicitly.
* **A secret the entry does not declare is dropped silently.** That is why
  `entry_revision` is checked against the callers and why the policy names the entry
  path: a consumer cannot quietly widen the entry's inputs.
* **Permissions are a ceiling, and exceeding it is a startup failure.** A called workflow
  can only reduce the caller's permissions, and a callee job that declares more than the
  caller grants makes the whole workflow fail before any job starts — with no annotation and
  no log. That is why the entry point declares only `contents: read` and no secrets: an
  entry that nested the approval workflow would force every caller to grant
  `pull-requests: write` merely to be allowed to start.
* **`env`, `vars` and inputs are not forwarded.** Each hop re-declares them with the
  same types. A `boolean` input cannot be passed a string.
* **`github.event` is the caller's event.** That is what makes `pull_request_target`
  callers work through the entry, and it also means a `pull_request_target` caller keeps
  running the *base branch's* copy of its own workflow file until the change is merged.

What breaks for a consumer that passes secrets directly: nothing, because the entry point
takes none. Its automation callers keep their `secrets:` block exactly where it is, and its
validation caller grants `contents: read`.

## 7. Scanners

| Check | What it inspects | What it says about this design |
| --- | --- | --- |
| OSSF Scorecard `Pinned-Dependencies` | `uses:` references | Every `uses:` in the consumer and in the entry point stays a 40-hex SHA, including `actions/checkout`. The channel is a `checkout` `with: ref:` value, not an action reference, so it is neither flagged nor suppressed. |
| StepSecurity "pin actions to a full-length commit SHA" | `uses:` references | Same: satisfied, because the only mutable value is data, not an action. |
| zizmor `unpinned-uses` | `uses:` references | Same. |
| zizmor `template-injection` / Scorecard `Dangerous-Workflow` | `${{ }}` inside `run:` | The entry passes every input through `env:` and never interpolates it into a shell line. |
| Scorecard `Token-Permissions` | workflow permissions | The entry declares `contents: read` per job and `pull-requests: write` only where the nested automation needs it. |

The honest part: a scanner cannot see the channel, so the guarantee it used to give
(`Pinned-Dependencies`) is not the guarantee this design relies on. The replacement is
explicit — `entry/resolve.py` on every run and `channel-guard.yml` every six hours —
and both are stronger than a pin for the property that matters, because they check the
*identity and review state* of the revision, not just that a string looks immutable.
Nothing is suppressed: no scanner configuration, no `# noqa`, no rule disabled.

## 8. The vendored helpers

Today a consumer carries `scripts/workflow_contracts.py`, `scripts/actionlint_compat.py`
and the `install_release.py --vendored-check` byte comparison that keeps them equal to
`versioning.toolkit_revision`.

Replacement: `actions/toolkit-entry`, pinned at the same constant SHA as the entry
point. The consumer's shim is:

```yaml
      - uses: victron-venus/venus-os-ci-toolkit/actions/toolkit-entry@<constant sha>
        with:
          mode: contracts
          channel: stable
```

The payload runs inside the calling job, so give that job `contents: read`, no secrets, and
make the action its last step (or give it its own job).

What stops being byte-compared:

* the two `.py` copies and their `source-files.json` entries;
* the `--vendored-check` comparison for those files (release payload files keep their
  own byte comparison — this change is scoped to the checkers);
* the consumer-side test that asserted the copies matched.

What replaces the guarantee:

1. **No copy exists**, so drift is impossible by construction rather than detected after
   the fact.
2. The executed revision is the one `entry/resolve.py` accepted, recorded in the job
   summary and as the `revision` output of the step.
3. The checker itself is the toolkit's own tested copy, so a rule change and the test
   that proves it ship together.
4. A consumer that must freeze pins `allowed_revisions`, which is stricter than a byte
   comparison: it names the exact code that may run.

## 9. Migrating one repository

Using `open-ott-play/ottplay-lg` as the worked example:

1. Land `.release-policy.json` with the `toolkit` block on the default branch first. Until
   it is there, a `pull_request` run has no trusted policy: it fails closed unless the caller
   sets `policy-fallback: head`, which is recorded as a bootstrap source in the summary and
   should be removed once the policy is merged.
2. Replace every validation `uses: …/venus-os-ci-toolkit/.github/workflows/<impl>.yml@<sha>`
   with `uses: …/venus-os-ci-toolkit/.github/workflows/entry.yml@<sha>` plus `with: task: …`.
   Keep the automation callers pointed at `auto-approve-reusable.yml` and `auto-merge.yml`,
   and set their `@` ref to the same SHA. Keep the caller's own `on:` and `permissions:` —
   those are the caller's, not the toolkit's.
3. Replace a copied `toolkit-drift.yml` with the `actions/toolkit-entry` step, `mode: verify`.
4. Delete `scripts/workflow_contracts.py`, `scripts/actionlint_compat.py`, their
   `source-files.json` lines and the byte-compare test; add the action step with
   `mode: contracts`.
5. Run the repository's own checks, then let the new workflow run on the branch.
6. After merge, toolkit releases no longer touch this repository.

## 10. Failure modes

| Situation | Detected by | Exit | Mitigation |
| --- | --- | --- | --- |
| Channel tag deleted | `resolve.py` | 3 | Run fails; the promote workflow recreates it from a known SHA |
| Tag rewritten by hand (lightweight, or untrusted tagger) | `resolve.py` | 3 | Tag ruleset refuses the write; guard opens an issue |
| Tag points at an unmerged branch | `resolve.py` ancestry | 4 | Only reachable on a prototype channel, which requires a freeze list |
| Revision not in the consumer's list | `resolve.py` | 5 | Advance the policy in a reviewed consumer PR (freeze-mode consumers only) |
| Policy missing, non-object, typo'd, or with an unknown key | `resolve.py` | 2 | Fail closed; the message names the file and key |
| Caller or action pinned to a different SHA than the policy | `resolve.py` caller scan | 2 | Fix the caller or the policy; the run names both SHAs |
| Toolkit checkout is not the repository the policy names | `resolve.py` | 2 | Refuse a fork checked out under an upstream claim |
| Manifest or `SOURCE_VERSION` absent at the revision | `resolve.py` | 3 | The channel must declare a release; commit both before promoting |
| Tag moves between `resolve` and the payload job | payload job assertion | 1 | The job checks out the verified SHA and re-asserts `HEAD` |
| Git/network failure while resolving | `resolve.py` | 6 | Distinct code so an outage is not read as a trust failure |
| Toolkit `main` force-pushed | ancestry check | 4 | Fails loudly; re-promote from the new history |
| Consumer grants fewer permissions than the entry declares | GitHub, before the job | — | The startup error names the missing permission |
| A secret the entry does not declare | GitHub drops it silently | — | `entry_revision` + policy check bound the entry; declared secrets are listed in the PR |
| actionlint download unavailable | `install-actionlint.sh` | 1 | Digest-verified download; a missing release is a red run, not a skipped check |

## 11. What this does not do

* It does not make the entry's **job graph** mutable. That is a GitHub limitation, not a
  design choice; the graph is deliberately generic so it does not need to change.
* It does not make `approve` and `merge` payload-mobile. That is a decision: the automation
  that approves and lands code stays on the pinned SHA, so a channel move cannot reach it
  (§1, "The split is deliberate").
* It does not migrate the other 25 repositories. Their pins stay where they are until
  each one takes this change.
* It does not remove `versioning.toolkit_revision`. Release payload files still compare
  byte for byte; only the checker scripts move to the action.
* It does not verify a cryptographic signature on the channel tag. `trusted_taggers` is
  advisory, the ruleset is the real control, and `require_signed_tag` is the obvious next
  increment.

## 12. Deployment status

What exists in this change, and what has to be applied before `channel/stable` is created:

| Control | State in this repository |
| --- | --- |
| `entry.yml`, `channel-promote.yml`, `channel-guard.yml` | **On `main`** since `be947e2` (#661). The guard's six-hourly schedule and the promotion workflow run from there. |
| `refs/tags/channel/*` ruleset | **Applied out of band.** Ruleset `29378002` is active on the repository and refuses create, update, delete and non-fast-forward past the `OrganizationAdmin` bypass. `4alvit/terraform-github-victron#146` carries the same object as configuration, but HCP Terraform is suspended, so that configuration has never been planned or applied: the live object was created through the API and the Terraform file is its record, not its author. |
| `channel-release` environment | **Applied out of band.** Same creation: no required reviewer, `can_admins_bypass` false, one deployment branch policy for `main`. `channel-promote.yml` refuses to run without it. |
| `RELEASE_TOKEN` repository secret | Required. Every gate reads the API through it and the tag push needs it, so no promotion can run without it; the owning account must be an organization admin to clear the ruleset bypass. |
| `CHANNEL_TRUSTED_TAGGERS` / `CHANNEL_ANCESTRY_EXEMPT` repository variables | Optional; the workflows default to `alvit` and `prototype`. |

With the ruleset applied, a channel is no longer movable by every write-level actor: a
promotion is what is left, and it is decided by the checks and the manifest at the promoted
commit rather than by an approval. Two limits remain, and both are structural rather than
pending work: any collaborator who may dispatch a workflow can promote a commit that passes
those checks, and an organization admin can move a tag directly, because that role is the
ruleset's bypass. A consumer that must not take an unexpected revision uses
`allowed_revisions`.
