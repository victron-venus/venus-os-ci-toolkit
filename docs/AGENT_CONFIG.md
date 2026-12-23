# No agent instruction file in a repository

An agent instruction file — `AGENTS.md`, `CLAUDE.md` and the rest — is **local
configuration**, not source. In this estate one real file governs every tool: it
lives outside every repository with the other nine names linked to it, and the global
excludes file hides all of them from `git add` on the machine it is set on.

A committed copy is a different thing in two ways at once. It publishes, to everyone
who can read the repository, rules that were written for one machine; and it is a
second copy of a contract, which is the defect this toolkit spends most of its checks
on — the copy agrees with the original only until the original moves. So none of
these names is committed anywhere, and three separate surfaces say so, because each
one alone has a gap.

| surface | refuses | gap it covers |
| --- | --- | --- |
| `.githooks/pre-commit` | the **staging** of a new one, naming the file and the global excludes file | costs nothing at the moment the mistake is made |
| the `No agent configuration` gate job — and, in a `self-hosted` tree that renders no gate, the same job inside its drift run | any listed name **tracked in the tree the change results in**, naming the file and the commit | a clone that never ran `scripts/install-hooks.sh`, and an agent that commits through the API |
| the rendered `.gitignore` block | nothing directly — it hides all nine names plus `.github/copilot-instructions.md`, so `git add` never sees them | a contributor who has never seen this machine, and has no global excludes file |

The middle row needs a gate to run in. A tree with no `.release-policy.json` renders
none, so its guard is the other two rows — the hook and the ignore block — plus the
checker for that tree's own CI to call.
[A tree with no `.release-policy.json`](#a-tree-with-no-release-policyjson) is the whole of
that case.

## One list, four readers

The names are **data**: `templates/agent-config-paths.txt` in the toolkit, rendered to
`scripts/agent-config-paths.txt` in every tree. The commit hook reads it, the CI
check reads it, the render composes the `.gitignore` block from it, and adding a name
is a change to that file alone. A tree that carries no list says so and refuses to
judge rather than passing everything.

| name | matched as |
| --- | --- |
| `AGENTS.md`, `CLAUDE.md`, `AGENT.md`, `GEMINI.md`, `QWEN.md`, `CODEX.md`, `CONVENTIONS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules` | a file name, at any depth |
| `.github/copilot-instructions.md` | that whole repository-relative path |

Matching is case-insensitive: a filesystem that ignores case treats `Agents.md` and
`AGENTS.md` as one file, so a case-sensitive list would be a rule the machine does
not have.

## A tree with no `.release-policy.json`

Most of the estate is on the release standard and renders the guard with everything
else. Some trees are not: an organisation profile, a guide, a private operations or
recovery repository, a governance repository that applies Terraform in HCP. They call
the toolkit's workflows with pins the wave keeps current, and until now that was all
they got — no hook, no checker, no ignore block — because `install_release.py` renders
only a tree carrying a `.release-policy.json`.

The guard is the one part of that render a policy cannot change: the hooks are copies
of the toolkit's templates, the checker and the name list are copies of its sources,
and the ignore block is composed from those names plus the tree's own `.gitignore`.
So it is rendered for such a tree directly, by
`install_release.py <directory> --agent-guard-only`, and the wave that keeps the pin
current runs it and verifies it with the same `--vendored-check --check` it runs on
every other tree. Both paths call one function, `agent_guard_files`, and a test asserts
the guard-only set is byte for byte the subset a policy render writes — a second
assembly would be a second rule, and the point of one list with four readers is that
there is only ever one.

What arrives there is the hook, the installer, the checker, the name list and the
ignore block. What does not arrive is the CI job: a policy-less tree renders no gate
for it to run in, and an automatic workflow a policy does not declare fails the render
everywhere else. The checker sits in the tree for that tree's own CI to name, and the
hook refuses the commit either way.

### A commit hook the tree wrote itself

A commit hook the toolkit did not write is **not replaced**. `ha-homelab`'s scenario
repositories, `zac93-esp32` and `outpace-acestream` each carry a `.githooks/pre-commit`
of their own, and five of the six run a secrets scan the toolkit's hook does not have.
Deleting that gate to install this one is a weakened check, whatever it buys. So each
guard hook file the tree already tracks is withheld and named on the render's own
output, the rest of the guard is delivered, and the hook still needs the tree's own
agent-configuration stage — a stage the tree can copy from the rendered hook's first
check, which reads the same `scripts/agent-config-paths.txt` the render just delivered.

## It is a rule about paths, never about text

Nothing that merely *says* one of these names is refused. A document explaining the
rule, a changelog entry, a pull request that names the file it is removing, a test
fixture that lists them and this list itself all pass, because the check reads
repository paths and never file contents.

The one thing that does not pass is a committed file **named** one of them, in any
directory, including a test fixture directory: an agent reads `AGENTS.md` and
`CLAUDE.md` in the directories it descends into, so a committed fixture with that
name is a committed instruction file whatever it was written for. A fixture that
needs the name writes it into a temporary directory at run time, or names the file
something else.

Deleting one is always allowed, and the commit hook does not mention it: the removal
is the repair, not the defect.

## A name the repository already tracks

Two facts keep the rule from punishing a tree that is being repaired.

- **A name that was already tracked at the base of the change** is a **warning** until
  `GRACE_UNTIL` (`2027-01-15`, in `scripts/check_agent_config.py`) and a refusal after
  it. The trees whose histories still carry one are being rewritten now, and a pin
  render that lands before the rewrite must not redden a tree nobody damaged.
- **A name the change introduces** is refused immediately, grace or not. The date
  therefore bounds an inherited defect and never licenses a new one.

The commit hook makes the same distinction from the other side: it refuses the
staging of a new one and prints a notice for an inherited one, because modifying a
copy while it is being removed is how a stale rule comes back.

## A copy a tree means to keep

Some trees legitimately contain one: a vendored dependency that ships its own
`CLAUDE.md`, a fork whose upstream tracks an `.agents/AGENTS.md`, an inventory that
captures another repository's source. A tree declares that in
`.github/agent-config-exceptions.txt`, which it owns — no render can know which tree
carries one, and a hidden default would make the exception invisible:

```
# path<TAB>reason
vendor/	vendored release: a file inside a vendored release is the release itself, and removing it breaks the vendor drift check
```

- **The exemption is a property of the path, never a date.** A date that expires into
  a red is deferred breakage: an upstream fork's untouched file would turn the check
  red for a repository that could never have passed it, and the only escapes from
  that are a weakened check or a divergence from upstream.
- **A line with a trailing `/` covers that directory and everything under it; any
  other line names exactly one file.** Nothing may cover the whole tree — `*`, `/`,
  `.` and an empty path are refused — so an exception can never become a
  repository-wide allow.
- **The reason says why this tree cannot act**, in prose: *upstream fork*, *vendored
  release*, *captured inventory*. A reason that is a date, a number or a ticket key is
  refused, because that records when somebody last looked rather than why the copy is
  not the tree's to remove.
- **An exception applies in the tree that declares it and nowhere else.** The file
  lives in that repository's own `.github/`, so it cannot excuse a path in another.
- **An exception naming a path the tree no longer tracks is refused**: state a check
  exempts has to be cleared by the tree that made it.

## What CI judges

`scripts/check_agent_config.py` reads the tree at `HEAD` — the checkout a pull
request, a merge group and a default-branch push all produce — and never the diff. A
file that is already tracked and that no pull request touched is still a file the
repository publishes, so a check shaped like the diff would call that clean. It names
the file, the commit, and which of the two it is:

```
::error::agent-config: refused AGENTS.md tracked in 4a1c9f2e7b3d: this change tracks it. An agent instruction file is local configuration, never a committed one
::warning::agent-config: warning: AGENTS.md tracked in 4a1c9f2e7b3d: tracked before this change; refused after 2027-01-15
```

The base of the change comes from the event: `pull_request.base.sha`,
`merge_group.base_sha`, or `before` on a push. A dispatch names none, so the parent of
`HEAD` is used, and a base that cannot be read at all is reported and every match is
then judged as introduced — strict, and said out loud rather than guessed at.

In a `self-hosted` tree the render writes the job into the drift workflow those
trees already declare, rather than into a file of its own: an automatic workflow a
policy does not declare fails the render, and the drift run is already triggered on
the pull request and the push this check needs. A `local` tree runs no GitHub
workflow at all — the render archives any it finds — so there the checker is
delivered for its own `local_checks` to name, and nothing else can answer a push.

The job is in the gate's **always-run** set. That is not tidiness: an instruction file
is a document, and a documentation-only scope would otherwise skip the one job that
can see it.

## Cost

Measured on this device on 2026-12-22, interleaved: 120 runs of the hook without the
stage and 120 with it, on one index with a changed `README.md`, so nothing but this
stage runs.

| | median | mean |
| --- | --- | --- |
| the whole hook, before | 118.0 ms | |
| the whole hook, after | 116.8 ms | |
| **this stage, paired difference** | **+2.8 ms** | **+3.6 ms** |

The stage reads a 20-line list once and compares each staged path against it in
pure bash — no process per file, and `git ls-tree` only for a path that already
matched a name, which a normal commit never has. The hook's floor in a tree with
nothing else to check is the arithmetic above; on a warm Python checkout that runs
the whole ladder it is the 0.45–0.55 s `docs/PRE_COMMIT.md` already states.
<!-- cost:end -->

## What this does not cover

- A repository with no `.release-policy.json` receives the hook, the installer, the
  checker, the name list and the ignore block, and **no CI job**: it renders no gate
  for the job to run in, so the checker is there for that tree's own CI to call and
  nothing calls it until the tree does. `docs/RELEASE_SET.md` records that state.
- A tree that carries a `.githooks/pre-commit` of its own keeps it, and with it the
  task of adding the agent-configuration stage: the render withholds the hook rather
  than replace a gate the toolkit's hook does not carry.
- A clone that never ran `scripts/install-hooks.sh` is not protected at commit time.
  The CI job is, which is why it exists.
- A `local` tree (which renders no GitHub workflow and runs its checks from
  `local_checks`) gets the checker but nothing that calls it unless the tree names
  `python3 scripts/check_agent_config.py` there. The hook still refuses a commit.
- A vendored or upstream copy is not refused when the tree declares it. Whether a
  repository should keep one is a decision for its owner, recorded in the exception
  file with the reason and a date.

## Related

- [Commit hooks](PRE_COMMIT.md) — the hook this rule runs in, and what else it checks.
- [No co-authors, no AI attribution](ATTRIBUTION.md) — the other rule that is one data
  file with several readers.
