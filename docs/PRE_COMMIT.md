# Commit hooks: the checks a push would fail, before the push

Each rendered tree carries two commit hooks and the installer that switches them
on. They refuse a commit for what CI would refuse it for, cheapest first, and they
stop at the first refusal so the message names one cause rather than six.

```sh
bash scripts/install-hooks.sh
```

That is the whole installation, and it is the one step no workflow can take for
you: git reads `core.hooksPath` from the clone's own configuration, so a clone
that never ran the installer commits unguarded. The setting is written to the
clone's shared config, so one run guards every worktree of that clone. On a
machine with several checkouts of the same repository, each checkout needs its
own run — or a fresh clone, which has none of them.

`.githooks/pre-commit` and `.githooks/commit-msg` are **rendered** by
`scripts/install_release.py`, like every other generated file, and `--check`
refuses a tree whose hooks drifted from the toolkit's. Do not hand-edit them; the
template is `templates/pre-commit.sh`, `templates/commit-msg.sh` and
`templates/install-hooks.sh` in the toolkit.

## Why the message check is a separate hook

`pre-commit` runs before git has finished the commit message, so a trailer that a
commit wrapper appends while creating the commit is not in the file `pre-commit`
sees. `commit-msg` is handed the finished message, which is the only place a
`Co-authored-by:` trailer can be caught reliably. Both hooks are rendered and both
are installed by the same command.

| hook | refuses |
| --- | --- |
| `commit-msg` | a `Co-authored-by:` or `Co-developed-by:` trailer naming an identity outside the allowlist below; a `Generated-by:`, `Assisted-by:` or `Tool-authored-by:` trailer; a `Generated with …` line; a `Claude:`, `Copilot:`, `Codebuff:` and similar tool-session line; a `written by an AI` line |
| `pre-commit` | everything below |

### Who may be a co-author

The rule is an **allowlist, not a ban on automation**: this estate's own bot
accounts and its maintainer may carry a co-author trailer, and a trailer naming
anyone else is refused without compromise — an unrecognised co-author is a stranger
on the commit, whether it is another team's agent, an unknown human or a tool that
signs itself `freebuff-team`. Attribution trailers and attribution lines are refused
whatever else the message says: an allowed bot co-author is not a licence to claim a
model wrote the change.

The list is **data, and lives in one place**: `scripts/attribution-allowlist.txt`,
rendered with this tree. The hook reads it and so does `scripts/check_attribution.py`,
which judges pull-request titles, bodies and every commit in a range — one list, two
readers, so the surfaces cannot disagree. It was derived from `git log --all` over
this estate's own repositories and never from their upstream forks, where a trailer
belongs to another project's history; the table below is the same list spelled out
for a reader, and a test refuses a tree where it and the file disagree.

<!-- allowlist:start -->
| identity | what it is |
| --- | --- |
| `capy-ai[bot]` | the agent that works in these repositories |
| `renovate[bot]`, `renovate-bot`, `Renovate CI` | the shared dependency-update automation |
| `dependabot[bot]`, `dependabot-preview[bot]` | GitHub's dependency updates |
| `github-actions[bot]`, `github-actions` | GitHub's own automation |
| `pre-commit-ci[bot]`, `codecov[bot]`, `sonarcloud[bot]`, `step-security-bot` | the CI services this estate runs |
| `copilot` | GitHub Copilot's co-author trailer |
| `alvit`, `4alvit` | the maintainer |
| `Toolkit pin render`, `4alvit (toolkit pin render)` | the pin waves, signing with his account |

Addresses accepted by themselves, because a bot's display name varies by
installation: `230910855+capy-ai[bot]@users.noreply.github.com`,
`29139614+renovate[bot]@users.noreply.github.com`,
`49699333+dependabot[bot]@users.noreply.github.com`,
`41898282+github-actions[bot]@users.noreply.github.com`,
`223556219+copilot@users.noreply.github.com`,
`272257197+4alvit@users.noreply.github.com`, `4alvit@users.noreply.github.com`,
`alvit.work+4alvit@gmail.com`.
<!-- allowlist:end -->

To add an identity, derive it from history the same way — `git log --all` in the
estate's own repositories, never from a fork — and add it to
`templates/attribution-allowlist.txt` in the toolkit; the render delivers it, and
this table follows in the same commit because the test compares them. Trailer keys
are the same set on every surface: `co-authored-by`, `co-authored`,
`co-developed-by` and `co-developed` are judged against the allowlist;
`generated-by`, `generated-with`, `assisted-by`, `authored-by`, `written-by`,
`created-by` and `tool-authored-by` are refused outright. `Signed-off-by` is not
judged at all — it certifies provenance, not authorship.

Comment lines are ignored, so a commit body that *discusses* those trailers is not
refused — a refusal over prose would block the commit that removes one. A commit
whose co-author is allowed passes: Capy's own commits on a machine that appends a
`Co-authored-by: capy-ai[bot]` trailer go through, which is the intended state, and
`templates/commit-msg.sh` says so in the installer's own output.

## What `pre-commit` runs, in the order CI rejects it

Every check invokes a checker the tree already owns. None of them is re-implemented
in the hook, and none is approximated: where a checker is missing, or too slow to
belong in a commit, the hook says which check it skipped and exits 0 having said so.

| # | check | the existing checker it invokes | what CI runs it as |
| --- | --- | --- | --- |
| 0 | agent configuration files | `scripts/agent-config-paths.txt`, the names read rather than listed again here | the gate's `No agent configuration` job, which runs `scripts/check_agent_config.py`; a `self-hosted` tree, which renders no gate, carries the same job in its drift run |
| 1 | workflow, action and pin-comment contracts | `scripts/workflow_contracts.py` | the gate's `CI configuration contracts` job |
| 2 | workflow syntax | `scripts/actionlint_compat.py`, else `actionlint` | the same job's lint step |
| 3 | lockfile sync | `scripts/check_locked_dependencies.py`; `cargo metadata --locked --offline` for every changed Cargo workspace root (a manifest that declares `[workspace]`, or the repository's own) | `uv sync --locked`, then the language build |
| 4 | formatting and lint on changed files only | the tree's `.venv` ruff, else `ruff`; `gofmt -l`; `cargo fmt --check`; `terraform fmt -check`; `biome check` | the language job |
| 5 | rendered-file drift | `scripts/install_release.py --check`, or the toolkit checkout at the revision the tree records | the `Toolkit vendor drift` job |
| 6 | source inventory completeness | the tree's own inventory: a new file in a directory the tree ships wholesale must be declared; the full contract tests run when `source-files.json` itself moves | the release-tooling job |

Measured on a warm macOS checkout: the whole hook is 0.45-0.55 s on a commit that
touches a Python file, ~1.2 s when it adds a file under a wholesale-shipped
directory, and ~1.5 s when a rendered file changed, because check 5 renders the
tree. Check 0 adds 2.8 ms to that (median of 120 paired runs on 2026-12-22, on an
index with nothing else to check).

Checks 1, 2, 4 and 6 read the **working tree**, not the staged bytes: a partially
staged file can be refused for a line the commit does not carry. Stage the file
whole, or commit the rest.

### Agent configuration

Check 0 is the one that reads **data** rather than a checker, and it is first because
it is the cheapest and because a push cannot survive it: an agent instruction file is
local configuration and none of its names is ever committed. The names live in
`scripts/agent-config-paths.txt`, rendered from `templates/agent-config-paths.txt`,
and the same file is read by the CI check and composed into the `.gitignore` block
the render merges into every tree. A new one is refused and named, with the global
excludes file to add it to; a name the repository **already** tracks is not silently
ignored — it is named as inherited, because a copy being removed is not a copy to
keep editing. [No agent instruction file in a repository](AGENT_CONFIG.md) has the
rule in full, the exception file a tree uses for a vendored copy, and the grace
window an inherited one gets.

## What it deliberately does not do

- **It does not check the whole tree.** Config, lint and format checks receive the
  changed files only, because a hook that costs ten seconds gets bypassed. CI still
  runs the whole-tree form.
- **It does not run `mypy`.** A whole-tree type check is seconds, not milliseconds;
  the gate runs it.
- **It does not run the whole inventory contract.** That contract walks every
  declared file and parses every shipped test — 19 MB, about two seconds — which is
  a commit's entire budget. What the hook decides is the part that needs no walk:
  when every tracked file in a directory is already declared, a new file there must
  be declared too. A directory whose inventory is *mixed* (some files deliberately
  kept out of the archive) is not judged by the hook and is named as such; the
  contract in CI judges it. The contract does run in full when `source-files.json`
  itself changes, which is the commit where it is most likely to be wrong.
- **It does not run the Renovate extractor.** The `# vX` family is judged by
  `tests/renovate_grouping.mjs`, which needs a full Renovate package installed in
  `RUNNER_TEMP`; that cannot run in a commit. What the hook does check is the
  pin-comment contract that exists in-tree: every pin is a full SHA, it agrees with
  `.github/action-pins.json`, and a CodeQL SHA carries a release comment naming one
  release. A comment naming a version the pin is not, on an action outside that
  contract, is caught by the contract suite and by the reviewer.
- **It does not refuse a commit with no checks at all** in a tree that carries
  neither a policy nor a delivered checker. It names each skipped check on stderr.

## Reading a skip

A commit that passes prints every check it did not run:

```
pre-commit: passed, 1 check(s) not run:
  - workflow syntax: actionlint is not installed on this machine (CI runs it)
```

A skipped check is not a pass. Install the tool if the check matters on this
machine; the list is meant to get shorter, not to be ignored.

## Which trees carry it

The render writes both hooks and the installer into every tree with a
`.release-policy.json` — release targets and validation-only trees alike, in every
`ci_execution` mode. A repository with no policy renders nothing else at all, but it
is still a tree an agent commits to, so the hooks and the agent-configuration checker
are rendered there on their own (`install_release.py <directory> --agent-guard-only`)
and re-proved on every wave. One case is left alone: a tree that already tracks a
`.githooks/pre-commit` it wrote itself keeps that hook, and the render says so by name
instead of replacing a check it does not carry — [the guard](AGENT_CONFIG.md) explains
why.
