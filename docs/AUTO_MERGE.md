# Native auto-merge for protected CI gates

The reusable `auto-merge.yml` waits for stable successful checks by default.
It reads the repository's `allow_auto_merge` setting after verifying PR eligibility.
When enabled, the existing native request behavior is unchanged. When disabled,
the default mode instead requires a same-repository PR, at least one successful
independent check, all observed checks completed without failure, successful
explicitly named checks, and an independent trusted approval of the current head.
The base, head, checks and reviews must stay unchanged across the final observations.
It then issues an ordinary protected merge with `--match-head-commit`, never
`--admin`. Existing GitHub review, status-check and freshness rules still apply.
Unknown, missing or denied capability metadata fails closed; verify repository
visibility and token access to [merge settings](https://docs.github.com/en/rest/repos/repos#get-a-repository).

## Three states, not two

A conclusion is not always a verdict. `success`, `failure` and `skipped` keep their
meaning, and a check that concluded `cancelled` - or a job that was queued, given no
runner and closed with no step recorded - is a fourth thing: it evaluated nothing.
Reading it as a pass is the same lie as skipping a test, so it can never make a head
ready; reading it as a failure names a verdict the provider never published, so it is
never reported as a failed check either.

The gate handles it in three steps. It asks the owning run to run its failed jobs
again, `gh run rerun --failed`, at most two attempts twenty seconds apart and never
for this workflow's own job. A fresh attempt either reports - and the ordinary rules
apply to it - or it is cancelled again. Then the gate stops waiting and reports a
named blocker: which check, its run and attempt, the account that triggered it, how
many seconds it lived, whether a runner was ever assigned, and that no verdict exists.
A third-party check with no Actions run behind it is named at once, because there is
nothing to re-request. Re-requesting is bounded on purpose: a tier that never assigns
a runner will not assign one on the third try, and a person has to see that.

The other half of the same defect is a required name that no check produces. The
rendered gate names its jobs `check-0 / ...`, so a caller that kept the short spelling
from an older gate waits for a name nothing will ever report, and a pass that ends
green having merged nothing looks exactly like a pass with nothing to merge. A
required name that only exists as the tail of a longer observed name is stale by
construction and is reported as missing context naming both lists; an absent name
that no observed spelling explains gets one confirmation read and is then reported the
same way. A check that is still running is always a wait, never a report.

The fallback does not create branch protections or infer a project's required CI
from check names. Keep the repository's existing required checks and review rules;
use explicit `required-status-checks` to strengthen the default observed-check gate.
Unprotected repositories should still configure reviewed mode with exact check
names. A final metadata race remains subject to GitHub's server-side protection.
Withdrawal-only mode does not read or depend on native merge capability.
Explicit native mode fails with a configuration error when the setting is disabled;
it never silently changes the requested mode.

Set `native-auto-merge: true` only after every required PR validator is included in
`quality-gate.yml` and the repository requires `CI gate` with strict branch freshness.
This mode verifies the effective GitHub branch rules, re-reads PR eligibility and the
head commit, requests native auto-merge, and exits without occupying a waiting runner.
GitHub still enforces reviews, required checks and other branch rules. External
checks (such as SonarCloud and code scanning results) must also be required branch
checks and listed in `required-status-checks` before opting in.

Call it from `pull_request_target` with a pinned toolkit commit, explicit `BOT_PAT`,
and no PR checkout. Listen to `unlabeled`, `edited`, and `converted_to_draft` as well
as the normal PR events. Do not filter out label removal or draft transitions in the
caller: the reusable workflow disables an existing auto-merge request when eligibility
is withdrawn. Approval remains a separate workflow: Dependabot uses `GITHUB_TOKEN`;
human PRs use the independent bot's `BOT_PAT`.

## Strict freshness and the head nobody advances

`strict_required_status_checks_policy: true` requires a head that contains the default
branch head. One merge therefore strands every other open head at once, and a bot head
has nobody to advance it: the auto-merge request GitHub is holding cannot fire, so the
pull request waits on a gate that already passed. On 2026-12-18,
`victron-venus/inverter-monitoring#292` was approved, green, `MERGEABLE` and holding a
native request, and did not merge because `main` advanced at 16:32:23Z; it landed at
16:52:37Z only after a branch update a human made by hand at 16:46:44Z. This was
invisible for months because the owner's own merge pass uses `--admin` and never
needed the bot path.

`.github/workflows/behind-head-updater.yml` runs `scripts/update_behind_heads.py` on a
ten-minute schedule and by dispatch. It reads every repository in an organisation,
takes only heads that are bot-authored, carry the `automerge` label, and read as
`MERGEABLE` + `BEHIND` with a suite that has settled, re-reads each of those, and
updates its branch with `expected_head_sha`. It never merges, approves, force-pushes
or asks for an admin merge, so the merge still arrives under the same protection:
the update re-requests the suite, and the standing request fires when it is green.

It refuses, by name and without writing: a `CONFLICTING` or `DIRTY` head, an `UNKNOWN`
mergeability, a head that is already current, a draft, a head whose checks are still
running (advancing it would discard the run it is waiting for) or have settled red, a
pull request authored by anything but the bot accounts, a repository the token cannot
push to, and the owner's held working tree. One pass advances at most `limit` heads
and advances each head at most once, so a second pass over the same state is a no-op.

A merge queue would batch the re-runs instead of repeating them, and GitHub offers one
for public organisation repositories on any plan. It is not the choice here because it
is a change per repository: every consumer's required checks - `CI gate`, `CodeQL` and
the SonarCloud status among them - must also run and report on `merge_group`, so a
single consumer that does not would stall the queue for that branch entirely. The
updater needs no consumer change and holds no authority beyond the branch update the
strict rule already demands.

The example caller sends label removal, draft conversion and retargeting away
from the default branch to a separate `withdrawal-only: true` job. It listens to
`pull_request_target`, which also runs for conflicted PRs, and verifies the default
workflow ref. The mode is incompatible with native, reviewed and single-pass
merge modes: it only considers the event's PR and can disable an existing request;
it cannot enable auto-merge, approve, merge or scan other PRs. Returning to the
default branch still wakes the normal positive evaluator.

Each withdrawal event has its own concurrency group, including while pending.
Later unrelated labels or edits cannot cancel or replace the only copy of that
evidence. Ordinary positive evaluations still coalesce; the cancellation-only job
has a five-minute timeout instead of holding a check-waiting runner.

The cancellation-only path binds the webhook repository, PR number, author, head,
base and fork identity to fresh API metadata. The request must strictly predate
the event's PR update time. A second metadata read must confirm the same head,
base, author and request, with eligibility still withdrawn. Missing timestamps,
equal-second ambiguity, a restored label, a changed identity or a newer manual
request leave the request untouched. Cancellation also needs an explicit
withdrawal event with current `automerge` opt-in, the matching label-removal event,
or the same request previously observed while eligible. An already running
positive evaluator cannot claim a different request (including one created after
it observed no request), and an older queued positive event cannot revoke a
manual request merely because the label remains. GitHub has no atomic
read-and-cancel operation, so a final concurrent metadata change remains possible.

GitHub's current `pull_request_target` behavior uses the base repository's
**default-branch workflow**, even when the PR targets another branch. The earlier
warning that an off-default target alone selected another workflow context was
incorrect; see [GitHub's event documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request_target)
and [security guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target).
The shared workflow performs metadata queries only, with no checkout, cache
restore, dependency installation or PR-code execution. Keep that boundary and
pin it to a reviewed full SHA. The positive merge route still requires the
default target; off-default events can only request cancellation. Installing both
the new shared pin and caller routing addresses the cases tracked by
[issue #330](https://github.com/victron-venus/venus-os-ci-toolkit/issues/330).

`single_entry_ci: true` in `.release-policy.json` installs required CI configuration
contracts. Callable validators keep `workflow_call` (and optional manual dispatch),
while Quality gate or Release pipeline owns automatic triggers. Dependency Review
belongs in the gate; non-PR events report it as not applicable without skipping its job.
Keep specialized independent PR validation in the legacy merge mode until it is also
covered by a required gate. This migration does not change release approval policy.

### What fires the updater

`behind-head-updater.yml` runs on two events and a dispatch, not on a schedule. The
`*/10 * * * *` entry it shipped with produced **zero** scheduled events in its entire
history; the only run it ever had was a dispatch, and this repository produced 3 scheduled
events in 72 hours against 21 expected. A pass that is right and never fires advances no
head.

- `workflow_run` on `Toolkit pin convergence` completing: a wave opens the estate's render
  pull requests and lands them into ~30 default branches within the hour, and that merge is
  what strands every other open head in those repositories.
- `push` to `main`: this repository's main moves several times an hour, so the clock is
  made of real events rather than a promise.
- `workflow_dispatch`, with `dry-run`.

**The one gap that stays.** A merge into a *consumer* default branch is unobservable from
this repository: `workflow_run` fires only for runs of workflows defined where the listener
lives, and the run that merged is in the consumer. Closing it needs a `repository_dispatch`
sent by whatever lands the merge - the rendered `auto-merge.yml` after a successful merge,
or the merge loop itself. Neither is in place, so between a merge and the next event this
repository sees, a stranded head waits.

## Reviewed merge for repositories without protected branch rules

A private repository may have no branch protection on its current GitHub plan.
For these repositories, `reviewed-merge: true` provides an opt-in bot gate while
retaining the same checks used by the default mode's disabled-native fallback. It is mutually exclusive
with `native-auto-merge: true` and requires an explicit, nonempty
`required-status-checks` list of exact check names.

The shared workflow reads metadata only. It requires a ready same-repository PR
targeting the default branch, a trusted author and the **`automerge`** label.
Every named check must finish with `SUCCESS`; missing, pending, skipped or neutral
required checks block the merge. All other observed checks must also finish
without failure. An independent approval from `4alvit` or `californiantiramisu`
must reference the current head commit, and no reviewer's latest decisive review
may request changes. All review pages are read; a later comment alone does not
retract an approval or changes request.

Checks, review decisions and the head must remain stable across two observations
and a final refresh. The merge uses `--match-head-commit` and never `--admin`.
This mode merges directly after verification; it does not leave a queued native
auto-merge request on an unprotected branch. The caller should listen to the same
PR metadata events as native mode, preserve the no-forks boundary, pin this
workflow to a reviewed full SHA, and forward only `BOT_PAT`. Adding `automerge`
opts a PR in; removing it or converting the PR to a draft withdraws eligibility.
The workflow waits at most 120 minutes. If validation or review takes longer,
remove and re-add the label after the checks finish to retry.

This is a bot policy, **not server-enforced branch protection**. It cannot stop a
maintainer's separate manual merge or make check/review/label reads atomic with
GitHub's merge operation. A last-moment review or check change can occur after the
final refresh; the head guard prevents merging a different commit, not all such
metadata races. Enable proper branch rules and use protected native mode when
available. Never remove existing branch protections to use this mode.


## Release the runner between reviewed evaluations

For a consumer with scarce metadata runners, set both `reviewed-merge: true`
and `reviewed-single-pass: true`. This opt-in evaluates every eligible open PR
once, using GitHub's paginated PR list. Pending, missing or failed validation and
missing reviews defer that PR without sleeping; other candidates are still
examined. The job has a five-minute timeout. API, authentication and malformed
identity errors fail visibly instead of being reported as a successful check.
GitHub's `mergeStateStatus` must be recognized: `CLEAN`, `HAS_HOOKS` and
`UNSTABLE` permit a candidate to proceed to the existing check, review and
identity gates; they do not replace those gates. A failed check or missing
review still defers that PR. Known blocked, behind, dirty, draft and unknown
states defer it as well. An unsuccessful merge command is never retried within
the same evaluation. The evaluator performs one read-only reconciliation; if
identity, eligibility, checks, review or mergeability changed, that candidate
is deferred and the queue continues. An unchanged mergeable candidate remains
a visible failure after other candidates are examined. Metadata/read failures,
including authentication failures during reconciliation, stop immediately.
A successful queue evaluation therefore does not mean every candidate merged.
Existing consumers keep their polling behavior until explicitly migrated.

The caller must provide future wakeups; otherwise a deferred PR will remain open:

- Keep `pull_request_target` state/label events, with a same-repository head and
  trusted-author guard. For a privileged self-hosted caller, do not add
  `pull_request` or `pull_request_review`: their workflow context can include PR
  changes. Manual reviews can be picked up by the recovery schedule.
- Use `workflow_run: {types: [completed], workflows: [...]}` with the exact names
  of both the CI and approval workflows. A review made with `GITHUB_TOKEN` may not
  create another workflow run through `pull_request_review`.
- Add `status` for external commit statuses. `check_run: {types: [completed]}` can
  help with external checks, but GitHub suppresses some check events associated
  with Actions commits; it is not a replacement for `workflow_run`.
- Add `workflow_dispatch` and a recovery schedule, such as every fifteen minutes,
  in the opted-in caller to recover missed external events. Do not install a
  fleet-wide scheduled poll as part of an unrelated consumer update.

Use one repository-wide concurrency group for this caller with
`cancel-in-progress: false`. Each invocation evaluates all eligible PRs, so
coalescing queued events does not discard an individual PR's evaluation. Allow
non-PR wakeups through an explicit event allowlist and a
`github.ref == format('refs/heads/{0}', github.event.repository.default_branch)`
guard. Keep the caller's same-repository/trusted-author check on PR-target
events. The reusable workflow resolves current PR identities itself and enforces
its author, label, default-base,
non-draft and same-repository rules. Event head SHAs and event PR lists are only
wakeups, never authorization. Keep this workflow on the default branch, pin the
reusable code, and never check out PR code or execute downloaded artifacts in it.
Do not include this merge workflow itself in the `workflow_run` list.

This mode also requires the **current default-branch commit to be an ancestor of
the PR head**. If another PR has merged, update the branch and rerun CI before it
can merge. The base, head, checks and review decisions must remain stable across
three fresh observations; the ancestry check is repeated before the merge. An
old cancelled auto-merge check is excluded only after its repository, workflow,
Actions job and GitHub Actions CheckRun identity are verified through GitHub's
API. A similarly named check from another workflow or app remains mandatory.
The current invocation need not have a check on the PR, which is normal for
`workflow_run`, `status` and scheduled events.

The existing limitation still applies: GitHub offers no atomic transaction for
these metadata reads and the subsequent merge. `--match-head-commit` guards the
head; a last-moment base, review or check change after the final read requires
server-enforced branch rules to eliminate completely.

### Official GitHub Actions reviewer

Reviewed mode keeps the existing `4alvit` and `californiantiramisu` independent
reviewer policy by default. Two separate options align it with repositories that
already permit the shared approval workflow's official `GITHUB_TOKEN` paths:

- `allow-dependabot-actions-review: true` accepts `github-actions[bot]` only for a
  genuine GitHub bot identity `dependabot[bot]` in a same-repository PR.
- `allow-owned-bot-actions-review: true` separately accepts that reviewer for the
  existing `californiantiramisu` fallback. Enable it only where that fallback is
  part of the repository's intended approval policy.

Both require reviewed mode. The REST reviewer identity must be exactly
`github-actions[bot]` with type `Bot`, and its latest decisive review must approve
the current head. Dismissals and any outstanding changes requests still block.
Neither option admits Actions approval of a `4alvit`-authored PR or another bot's
PR. Human-authored PRs continue to require the independent bot/PAT review.

This trusts workflows allowed to issue Actions reviews in that repository,
matching GitHub's **Allow GitHub Actions to create and approve pull requests**
setting. The review does not prove which specific workflow produced it. Keep
workflow modification permissions and branch-writer trust consistent with that
policy; the merge workflow still uses `BOT_PAT`.

See GitHub's [workflow event reference](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)
and [GITHUB_TOKEN event behavior](https://docs.github.com/en/actions/concepts/security/github_token)
when choosing the consumer's wakeups. Completion workflows must exist on the
default branch and remain within GitHub's workflow chaining limits.


## Metadata runner selection

Both `auto-merge.yml` and `auto-approve-reusable.yml` accept `runner-labels`, a
JSON array that defaults to `["ubuntu-latest"]`. A private consumer can select an
existing dedicated trusted runner, for example
`["self-hosted","Linux","X64","trusted-metadata"]`. The runner must
already provide `python3` and `gh`; neither workflow checks out source or installs
packages. Set labels in the trusted base workflow, never from PR title, body,
branch name or another contributor-controlled value. Keep the token confined to
the metadata job, and preserve the repository's own exact workflow policy.
Both Python entrypoints run in isolated mode (`-I`) so a leftover checkout,
`PYTHONPATH`, or user site directory cannot replace their standard-library
imports. The runner host and its preinstalled Python/`gh` executables must still
be trusted; this does not isolate metadata jobs from a compromised persistent host.
This option does not provision a runner, change GitHub billing, or grant runner
access across repositories. A waiting merge job occupies a runner slot, so label
a PR for merge after its CI has completed when using a single dedicated runner,
or opt into the nonblocking reviewed evaluation above. Public repositories keep
the existing runner trust boundary: completion/status wakeups use hosted runners;
this change does not extend public self-hosted routing to those events.


## Recover an unavailable approval runner

`auto-approve-reusable.yml` accepts optional `pull-request-number` and
`expected-head` inputs only for an explicit `workflow_dispatch` caller. The head
must be the full 40-character lowercase commit SHA. Recovery retains the normal
trusted-author, default-base, open/non-draft and independent-reviewer checks and
also requires a same-repository head on both metadata reads. A different or
changed head is never approved. This interface adds approval only, not merge.

Manual dispatch has no PR author in its event payload. Recovery first reads the
PR metadata, then uses `GITHUB_TOKEN` for Dependabot or the configured independent
PAT for other trusted authors. A missing installation token never falls back to
a PAT for a Dependabot review. The final metadata read also verifies the author
has not changed before submitting the exact-head approval.

Use a reviewed dispatchable caller with the exact pinned toolkit revision and a
trusted runner; never execute PR source in the metadata job. A recovery caller
should validate its dispatched commit through its ordinary CI gate before the
review job and require `github.sha == inputs.expected-head`. For example, an
existing private repository CI workflow can expose optional recovery inputs and
run the metadata-only approval job after its gate succeeds. Existing automatic
PR-event callers keep their behavior when these inputs are omitted.

This is intended to repair a broken base approval runner without extracting its
secret, changing billing, or claiming a failed old run succeeded. Verify the
actual bot review references the requested head, then merge only after the normal
checks pass. After migration, run the ordinary approval workflow on another ready
PR to verify the new runner path. A dispatch from an unreviewed branch is not an
acceptable bootstrap procedure.

## Dependabot event context

Dependabot `pull_request` runs cannot read repository Actions secrets. The shared
caller examples route its metadata jobs through `pull_request_target` only when
the base is the repository default branch; they never check out or execute PR
code. Approval still uses the automatic `GITHUB_TOKEN`, while merge automation
receives the explicitly forwarded `BOT_PAT`. Other trusted same-repository
writers retain their existing `pull_request` path.

Update the caller condition as well as the pinned reusable revision. A pin-only
update cannot change event selection. See [GitHub's Dependabot Actions restrictions](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-on-actions).
