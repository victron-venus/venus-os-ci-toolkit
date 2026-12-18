# The red audit

`scripts/audit_open_reds.py` reads every open pull request in the estate and says, for
each one, whether the red on its head is the tree's or the environment's. It reads; it
never writes.

`.github/workflows/red-audit.yml` is driven by an event, because a cron in this estate is
not a promise: measured over 72 hours this repository produced 3 scheduled events against
21 expected, the converger's daily entry fired five hours fifty-five minutes late and
failed, and `behind-head-updater.yml` (`*/10 * * * *`, 144 a day expected) has produced one
run in its entire history - a dispatch.

The event is a wave finishing. `workflow_run` on `Toolkit pin convergence` completed fires
the moment the estate's render pull requests are opened, which is when 105 heads appear at
once; it is the only estate-wide change this repository can observe from inside itself,
because everything else that reddens a head is a push in a repository this one cannot
subscribe to. A push to `main` covers a toolkit change and costs nothing. `schedule` is a
slow backstop and is deliberately not the mechanism, and the dispatch is what covers the
rest. Every entry reads this repository's default branch and never runs on a pull request.

## Why a rollup is not a verdict

On 2026-12-18 a sweep of 28 open pull requests read 12 `red-real`, 7 `pending-starved`,
4 `conflict` and 5 that were never auto-merge candidates at all. Ten of the 12 `red-real`
were already red on the branch they build on, so the diff could not be judged by that
check at all. Four different objects carried those four answers, and the rollup carries
none of them:

| what a reader needs | where it lives |
| --- | --- |
| which names are *required* | `GET /repos/{r}/rules/branches/{b}` - the ruleset, not the rollup, not branch protection |
| is a job starved or slow | `GET /repos/{r}/actions/runs/{id}/jobs` - `runner_name` and the step list. The check-run object carries neither |
| is the red inherited | the same context at the pull request's **base** commit |
| is a required name produced at all | a required context with no check run *and* no status on the head |

## The seven words

| word | meaning | who can clear it |
| --- | --- | --- |
| `own-red` | a required context fails on the head and passes, or does not exist, at the base | a person: fix it and push |
| `absent-context` | a required context has no producer on the head | the gate or the head's workflow set - no push clears it |
| `starved` | a required context is a job queued with no runner and no steps | a runner for the labels the job was born with, or force-cancel and re-dispatch |
| `cancelled` | a required context was cancelled | a re-run: a cancellation is not a verdict |
| `inherited` | every red context fails identically at the base | the default branch, before the branch can be judged |
| `pending` | a required context is still running | time |
| `green` | every required context passes | nothing |

A repository whose branch carries no `required_status_checks` rule is `no-gate`. That is
a fact about protection and it is not a pass.

## What it refuses

* **A gate it cannot read.** A private repository of a free user account answers HTTP 403
  `Upgrade to GitHub Pro or make this repository public to enable this feature` to both
  the rules endpoint and branch protection. The repository is reported `gate unknown`
  with the platform's own words. A refusal is never reported as `no-gate`, because
  `no-gate` is a statement about protection and a 403 is a statement about permission.
* **A read that did not answer HTTP 200** while judging a head. That pull request is
  `unread`, and one `unread` fails the run, because a partial read under-reporting reds
  is the one error this pass must not make.
* **A truncated listing.** A repository reporting 100 open pull requests on one branch is
  refused rather than called a sweep.
* **The owner's held working tree** (`open-ott-play/ottplay-lg`). It is named in the
  script and never read at all - not the rules, not the pull requests.

## What a word is, and is not

Every word describes the gate a **non-bypassing identity** sees, and nothing here is built
on a bypass. Every ruleset in this estate carries `bypass_actors` admitting
`OrganizationAdmin` and `RepositoryRole 5` with `always`, so an organisation admin merges
past every one of them: `victron-venus/dbus-pump#233` merged at 17:50:21Z with its required
`CI gate` reading `failure` on the head. That merge was a deliberate admin wave merge, not
a defect - but it means a word here is a statement about the gate and never a claim that a
merge is impossible.

## The guardrail

The client in the script has one method, `get`, and no argument that could name another
verb. There is no `method=` parameter, no `subprocess`, and no `gh` call anywhere in the
module. It cannot merge, label, comment, approve, request a review, re-run, cancel, edit a
ruleset or write a variable - and it is given a token that can do every one of those,
which is exactly why the capability has to be absent from the code rather than
discouraged in a comment.

`tests/test_audit_open_reds.py` asserts that every recorded call is a `GET`, that the
module holds no write verb, that the client exposes no method which can name one, that
the workflow holds `contents: read` on both the workflow and the job, and that the
workflow carries no merge, ruleset or lever command. It also has one test per refusal
above and one per word in the table, because a classifier that is right about six of
seven states is a classifier an operator learns to distrust.

## Cost

One hosted job, about two minutes. Reads per pass: one account listing per account, one
rules read per repository, one pull-request listing per repository, and four reads per
pull request judged (head check runs, head statuses, base check runs, base statuses), plus
one jobs read for each pending context. A pass that judges 40 pull requests is roughly
250 calls, under 5% of a 5,000/hour token; twice a day is under 20 calls an hour on
average. Each commit is read once per pass, so a repository with three open heads on one
base does not pay three times for the base.

`--limit` bounds how many pull requests a pass will judge and the summary says how many
it left unread, so a large estate cannot silently become a truncated report.

## Using it

```
python3 scripts/audit_open_reds.py                       # read the estate, report, exit 0
python3 scripts/audit_open_reds.py --only victron-venus/dbus-pump
python3 scripts/audit_open_reds.py --fail-on own-red,absent-context
```

Without `--fail-on` the pass reports and exits 0, so a permanently red default branch
does not turn a nightly report into a red that everybody learns to skip. It exits 1 when
the estate could not be read at all, and 2 on a refusal of its own arguments.

The run writes the same table into its job summary and keeps `red-report.json` as an
artifact.
