# No co-authors, no AI attribution

A change says what it changed and what proves it. It does not hand authorship to a
second person, a tool or a model. This document is the policy, the exact shapes the
check refuses, and how to tell a written attribution from a quoted one.

## The rule

- A `Co-authored-by:` trailer is allowed only for this estate's own automation:
  `capy-ai[bot]`, `renovate[bot]`, `dependabot[bot]`, `github-actions[bot]`,
  `pre-commit-ci[bot]`, `codecov[bot]`, `sonarcloud[bot]`, `step-security-bot`, `copilot`
  and the toolkit's own pin render. Any other co-author — `freebuff-team`, an unknown name,
  anything pointing outside this estate — is refused without compromise.
- No credit to an AI, a model or an assistant in a commit message, a pull request title
  or body, or a changelog entry: no `Generated with …`, no "written by", no assistant
  signature. A permitted bot trailer does not licence this.

The allow-list is `templates/attribution-allowlist.txt`, rendered to
`scripts/attribution-allowlist.txt` beside the checker, and it is the only place an
identity is added. The commit hook and this check read the same file, so neither can
accept an identity the other refuses; a tree without the file refuses to judge rather
than passing every co-author. A line holding `@` is an address, matched against the
whole `<...>` part; any other line is a display name, matched against the whole name
before it. Both are compared in full and case-insensitively.

## Where it is enforced

| Surface | Check | When |
| --- | --- | --- |
| A commit message | the estate's `commit-msg` hook | before the commit exists, on the machine that writes it |
| A commit message | `No attribution` job in the required gate | every pull request, merge group and default-branch push |
| A pull request title and body | the same job | every pull request |

The gate job is `scripts/check_attribution.py`, rendered into every consumer by
`scripts/install_release.py` and run as `python3 scripts/check_attribution.py` with the
event that woke the gate. A commit created through an API never passes a local hook, so
the job reads every commit message in the range as well as the metadata: the range is
the only place that message can be seen.

Consumers that render no gate (`ci_execution: local` or `self-hosted`) still receive
the script and have no job to run it; their commit messages are covered by the hook
alone.

## What is refused

A line is judged only when it stands at the first column, unquoted and unindented, as
git writes a trailer. Two families are refused:

- **Trailer keys** — `Co-authored-by`, `Co-authored`, `Co-developed-by`,
  `Co-developed`, `Generated-by`, `Generated-with`, `Assisted-by`, `Authored-by`,
  `Written-by`, `Created-by`, followed by `:` and a non-empty value that names an
  identity outside the allow-list. The identity is the name part before `<`; a value
  that is only an address is read from the address.
- **Attribution sentences** — `generated`/`written`/`authored`/`created`/`produced`/
  `made` followed by `with` or `by` and then a named tool (`claude`, `chatgpt`,
  `copilot`, `cursor`, `codex`, `gemini`) or an author class (`an AI`, `a model`,
  `an assistant`, `an LLM`); and the 🤖 signature emoji.

`Signed-off-by:` is deliberately not in the list: it certifies provenance rather than
attributing authorship.

## What is not refused

This is a rule about what a change says, not about the words it may quote. A
documentation change that explains the trailer syntax, a pull request that argues about
attribution, and a review comment that quotes a refused line all pass. A line is never
judged when it is:

- inside a fenced code block (``` or ~~~), or indented as code;
- a blockquote (`>`), a list item (`-`, `*`, `+`, `1.`) or a table row (`|`);
- a heading (`#`);
- prose that names the token mid-sentence, as in "no commit may carry a
  `Co-authored-by:` trailer".

## When the check refuses

The refusal names the surface, the line number, the rule and the text it refused:

```
attribution: refused pull request body line 12 (co-author trailer): Co-authored-by: Someone <someone@example.invalid>
attribution: 1 refused line(s) in 1 surface(s)
```

The same line is posted as a GitHub `::error::` annotation, so it appears on the pull
request without opening the job log. Fix the line. If the refusal is wrong, say so in
the pull request and quote the text rather than editing the check: the check is the
rule, and a refusal that is silently weakened cannot be noticed later.

## Reading it as a maintainer

- The job is in the gate's always-run set. A documentation-only pull request is exactly
  where a quoted trailer must be told apart from a written one, so the check cannot be
  scoped away by `change_scope`.
- The check fails closed on what it cannot read: text above its bound, an unreadable
  event file or a git range it cannot resolve is reported as a failure, never as a pass.
- An event with no message surface (`workflow_dispatch` on a release) is reported as
  having nothing to judge. It is not counted as a pass, and the commits it releases were
  gated by the pull request that produced them.
