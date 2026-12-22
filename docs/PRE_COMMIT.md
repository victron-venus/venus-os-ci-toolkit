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
| `commit-msg` | a `Co-authored-by:`, `Co-developed-by:`, `Generated-by:`, `Assisted-by:` or `Tool-authored-by:` trailer; a `Generated with …` line; a `Claude:`, `Copilot:` and similar tool-session line; a `written by an AI` line |
| `pre-commit` | everything below |

Comment lines are ignored, so a commit body that *discusses* those trailers is not
refused — a refusal over prose would block the commit that removes one.

## What `pre-commit` runs, in the order CI rejects it

Every check invokes a checker the tree already owns. None of them is re-implemented
in the hook, and none is approximated: where a checker is missing, or too slow to
belong in a commit, the hook says which check it skipped and exits 0 having said so.

| # | check | the existing checker it invokes | what CI runs it as |
| --- | --- | --- | --- |
| 1 | workflow, action and pin-comment contracts | `scripts/workflow_contracts.py` | the gate's `CI configuration contracts` job |
| 2 | workflow syntax | `scripts/actionlint_compat.py`, else `actionlint` | the same job's lint step |
| 3 | lockfile sync | `scripts/check_locked_dependencies.py`; `cargo metadata --locked --offline` for every changed Cargo workspace root (a manifest that declares `[workspace]`, or the repository's own) | `uv sync --locked`, then the language build |
| 4 | formatting and lint on changed files only | the tree's `.venv` ruff, else `ruff`; `gofmt -l`; `cargo fmt --check`; `terraform fmt -check`; `biome check` | the language job |
| 5 | rendered-file drift | `scripts/install_release.py --check`, or the toolkit checkout at the revision the tree records | the `Toolkit vendor drift` job |
| 6 | source inventory completeness | the tree's own inventory: a new file in a directory the tree ships wholesale must be declared; the full contract tests run when `source-files.json` itself moves | the release-tooling job |

Measured on a warm macOS checkout: the whole hook is 0.45-0.55 s on a commit that
touches a Python file, ~1.2 s when it adds a file under a wholesale-shipped
directory, and ~1.5 s when a rendered file changed, because check 5 renders the
tree.

Checks 1, 2, 4 and 6 read the **working tree**, not the staged bytes: a partially
staged file can be refused for a line the commit does not carry. Stage the file
whole, or commit the rest.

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
`ci_execution` mode. A repository with no policy receives nothing from the render,
so it has no hook until it gains a policy; `docs/RELEASE_SET.md` names that gap.
