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
| `approve` and `merge` — the implementations that approve and land code | entry's commit SHA, resolved by GitHub | **No, deliberately** |

The job graph is designed to be a superset of the consumers it serves (`verify`,
`contracts`, `approve`, `merge`), so it does not need to grow for the changes that
caused the waves. A genuinely new job shape is a new entry-point version adopted
deliberately, not a wave.

### The split is deliberate: payload-mobile for validation, pinned for automation

`entry.yml`'s `approve` and `merge` jobs do not execute code from the channel. They call
`auto-approve-reusable.yml` and `auto-merge.yml` with a relative `uses:`, which GitHub
resolves to the entry's own commit — the same SHA the consumer pinned. The channel decides
what *validation and build* code runs; it never decides what approves or lands a pull
request.

That is a decision, not an unfinished migration. Those two workflows hold the consumer's
`BOT_PAT` and can approve a head and merge it. Making them fluid would put the most
dangerous code in the repository behind the one mechanism whose failure is hardest to see —
a tag that moved — in exchange for saving a re-pin on changes that are rare and that a
reviewer should look at anyway.

What a compromised channel can reach, and what it cannot:

| A channel moved by someone who is not the release identity | Reaches |
| --- | --- |
| `entry/resolve.py`, `entry/contracts.py`, `scripts/*` | **Yes, if accepted** — it can make validation lie or fail, which is denial of service or a false green on checks |
| `auto-approve-reusable.yml`, `auto-merge.yml` | **No** — resolved from the pinned SHA, not from the channel |
| The consumer's `BOT_PAT` | **No** — the token is forwarded to the pinned automation, not to channel code |
| A merge decision | **No** — the merge implementation reads the required checks from GitHub and the approval from a reviewer identity, not from the entry's validation |
| A new pin, a new job, a new secret | **No** — those are job-graph changes and need a reviewed consumer commit |

The verifier still runs first and both automation jobs `needs: resolve`, so a tag the
allow-list refuses stops the whole run before the automation is scheduled. A channel
compromise that `resolve` *accepts* (a tag moved by a trusted tagger onto a main commit) is
the residual case, and it is bounded by the table above: it can degrade or falsify
validation, and it cannot approve, merge or touch a token.

The cost is honest: a change to the automation programs still needs a re-pin across the
repositories that call them. That wave is small (a handful of repositories, not 26), rare,
and about exactly the code where a slow, reviewed adoption is the right speed.

## 2. Invariants

1. **One pointer.** A consumer's workflows reference `entry.yml` (or
   `actions/toolkit-entry`) at exactly one revision, and that revision equals
   `toolkit.entry_revision` in `.release-policy.json`. `entry/resolve.py` fails the run
   when a caller names another revision, so a hand-edited pin cannot skip review.
2. **Fail closed.** No policy, no `toolkit` block, an unknown key, a missing channel
   tag, an unannotated tag, an untrusted tagger, a commit outside `main`, or a revision
   outside the allow-list all end the run. There is no fallback to the pinned copy and
   no warning-only path.
3. **The tag is the only authority for the payload.** The channel tag object is read,
   not just the commit it points to; the commit it peels to must equal the checked-out
   `HEAD`, be reachable from `main`, and agree with `channels/<channel>.json` and
   `SOURCE_VERSION` in its own tree.
4. **Only a reviewed release moves a tag.** `.github/workflows/channel-promote.yml`,
   behind the `channel-release` environment, with a token whose account is the only
   bypass actor on the `refs/tags/channel/*` ruleset.
5. **The consumer's trust decision lives in the consumer's repository.** The allow-list
   is reviewed like code and read from the consumer's checkout, never from the toolkit.
6. **Nothing executes unreviewed code.** Every accepted revision is a commit on `main`
   that passed the toolkit's required checks, or — for a frozen consumer — a commit the
   consumer named explicitly in a reviewed file.

## 3. Trust boundary

The entry point executes toolkit code. Before any of it runs:

```
consumer workflow (pinned SHA)
        │
        ├─ checkout consumer @ event ref ─────────────► .release-policy.json  (trusted, reviewed)
        └─ checkout toolkit  @ channel/<name> ───────► .toolkit-entry
                                                       │
                        entry/resolve.py ──────────────┤
                          1. tag object is annotated   │
                          2. tagger ∈ trusted_taggers  │
                          3. peeled commit == HEAD     │
                          4. commit reachable from main│
                          5. manifest/version agree    │
                          6. channel ∈ allowed_channels│
                          7. revisions ∈ allowed_revisions (when non-empty)
                                                       ▼
                                        accept → run entry/*.py from .toolkit-entry
                                        reject → exit 2..6, nothing executes
```

The revision that was accepted is printed, written to the job summary, and emitted as
the `revision` output, so a run always says which payload it used.

**Who may move the channel.** Only the promotion workflow, which itself refuses a
commit that is not on `main`, whose check runs are not all successful, whose
`SOURCE_VERSION` carries a preview suffix when promoting `stable`, or whose
`channels/<channel>.json` does not name that version. The tag ruleset makes the release
identity the only actor that can create, update or delete `refs/tags/channel/*`.

**If it moves unexpectedly.** `channel-guard.yml` runs every six hours and on every
`channel/*` tag push, re-derives the same facts for the production channels (`stable`,
`beta`), fails, and opens an issue. `prototype` is exempt from main ancestry because it
exists to be exercised before a merge; the consumer's freeze list is the control that
replaces ancestry there, and `entry/resolve.py` refuses `require_main_ancestry: false`
without one. Consumers do
not wait for it: the next run of `entry/resolve.py` refuses the tag on its own.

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
| `entry` | The entry-point path the callers use; must live in the toolkit repository | required |
| `entry_revision` | The one SHA every caller must name | required |
| `channel` | The channel this repository resolves; must equal the `channel` the caller passes | required |
| `allowed_channels` | Channels this repository accepts | required, non-empty |
| `allowed_revisions` | Freeze list. When non-empty, the resolved SHA must be in it | `[]` |
| `require_annotated_tag` | Refuse lightweight tags, which carry no tagger | `true` |
| `require_main_ancestry` | Refuse a revision that is not on the toolkit's `main` | `true` |
| `trusted_taggers` | Tag identities this repository accepts; empty skips the check | `[]` |

Unknown keys are rejected, so a typo such as `allowed_revision` fails the run instead of
silently widening trust.

Decision table:

| `allowed_revisions` | `require_main_ancestry` | Accepted when | Still needs a consumer commit on release |
| --- | --- | --- | --- |
| `[]` | `true` | channel tag is annotated, trusted, on `main`, and in `allowed_channels` | **no** |
| `[sha, …]` | either | resolved SHA is in the list (all other tag checks still apply) | **yes**, deliberately |

`require_main_ancestry: false` with an empty `allowed_revisions` is rejected as
misconfiguration: the freeze list is the compensating control for leaving `main`.

## 5. Release and channel procedure

1. Merge the toolkit change to `main`; the required checks must be green at that commit.
2. Add or update `channels/<channel>.json` in a reviewed PR:
   `{"channel": …, "version": "<SOURCE_VERSION>", "released_at": …, "promote_run": …, "notes": …}`.
3. Run **Channel promote** with the channel and the full SHA. It re-checks main
   ancestry, check-run conclusions, the version suffix rule and the manifest, then
   force-updates the annotated `channel/<name>` tag.
4. Consumers pick the change up on their next run. No consumer commit, no re-pin PR.

Rolling back is the same procedure with the previous SHA, which is why the promote
workflow takes a SHA rather than "the latest tag".

## 6. Nested reusable workflows

`entry.yml` calls `auto-approve-reusable.yml` and `auto-merge.yml`. A nested reusable
workflow gets **no** implicit context:

* **Secrets are not inherited.** Each hop must declare the secret in
  `on.workflow_call.secrets` and forward it explicitly in the nested call's `secrets:`
  block. `entry.yml` declares `BOT_PAT` and `APPROVAL_PAT` and forwards each to the
  nested workflow that uses it. `secrets: inherit` also works, but then the entry cannot
  document or bound what it passes, so this design forwards explicitly.
* **A secret the entry does not declare is dropped silently.** That is why
  `entry_revision` is checked against the callers and why the policy names the entry
  path: a consumer cannot quietly widen the entry's inputs.
* **Permissions are a ceiling.** The nested workflow can only reduce the caller's
  permissions. The consumer's job must grant at least what `entry.yml` declares
  (`contents: read`, `pull-requests: write`); otherwise the run fails before the job
  starts. Consumers that granted these at job level keep working unchanged.
* **`env`, `vars` and inputs are not forwarded.** Each hop re-declares them with the
  same types. A `boolean` input cannot be passed a string.
* **`github.event` is the caller's event.** That is what makes `pull_request_target`
  callers work through the entry, and it also means a `pull_request_target` caller keeps
  running the *base branch's* copy of its own workflow file until the change is merged.

What breaks for a consumer that passes secrets directly: it must move its
`secrets:` block from the implementation workflow to `entry.yml`, keep the same secret
names, and grant the same permissions. Nothing else about the call site changes.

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

What stops being byte-compared:

* the two `.py` copies and their `source-files.json` entries;
* the `--vendored-check` comparison for those files (release payload files keep their
  own byte comparison — this change is scoped to the checkers);
* the consumer-side test that asserted the copies matched.

What replaces the guarantee:

1. **No copy exists**, so drift is impossible by construction rather than detected after
   the fact.
2. The executed revision is the one `entry/resolve.py` accepted, recorded in the job
   summary and as the `revision` output of the run.
3. The checker itself is the toolkit's own tested copy, so a rule change and the test
   that proves it ship together.
4. A consumer that must freeze pins `allowed_revisions`, which is stricter than a
   byte comparison: it names the exact code that may run.

## 9. Migrating one repository

Using `open-ott-play/ottplay-lg` as the worked example:

1. Add the `toolkit` block to `.release-policy.json` (create the file if the repository
   has none).
2. Replace every `uses: …/venus-os-ci-toolkit/.github/workflows/<impl>.yml@<sha>` with
   `uses: …/venus-os-ci-toolkit/.github/workflows/entry.yml@<sha>` plus `with: task: …`
   and the inputs the implementation took. Keep the caller's own `on:` and
   `permissions:` — those are the caller's, not the toolkit's.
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
| Policy missing, typo'd, or with an unknown key | `resolve.py` | 2 | Fail closed; the message names the file and key |
| Caller pinned to a different SHA than the policy | `resolve.py --check-callers` | 2 | Fix the caller or the policy; the run names both SHAs |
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
* It does not verify a cryptographic signature on the channel tag. The tagger identity
  and the ruleset are the control; `require_signed_tag` is the obvious next increment and
  is not implemented here.
