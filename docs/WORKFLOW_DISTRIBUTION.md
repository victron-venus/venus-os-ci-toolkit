# Caller-local reusable workflow distribution

Runner selection remains explicit: `CI_RUNNER_MODE=github` uses GitHub-hosted
workers; `self-hosted` (or its compatibility alias `k3s`) selects the configured
ephemeral pools. There is no billing poller, automatic retry or `auto` mode.
The caller's `CI_RUNNER_LABELS`, `CI_RUNNER_AUTOMATION_LABELS` and
`CI_RUNNER_RELEASE_LABELS` keep the existing routing contract. Platform-specific
and private-network jobs need their own qualified profile.

GitHub documents self-hosted reusable workflow access within one owner. Some
cross-owner calls work, but a caller-local distribution avoids depending on that
behavior or broadening runner access. Keep one authoritative toolkit source;
generate its job definitions into the consumer. Composite actions remain pinned
upstream because they execute inside an already assigned job.

## Generate and verify

With a local checkout containing the exact source commits and the generator's
locked dependencies installed:

```sh
python scripts/vendor_workflows.py /path/to/consumer --toolkit-repository /path/to/toolkit
python scripts/vendor_workflows.py /path/to/consumer --toolkit-repository /path/to/toolkit --check
```

The generator follows every toolkit reusable workflow dependency, including
relative calls and explicit references to other immutable toolkit commits.
It writes `toolkit-<workflow>-<full-source-SHA>.yml` files directly under the
consumer's `.github/workflows/`, rewrites job calls to local paths, and removes
independent triggers from distributed definitions. Job names, permissions,
secrets, checks and pinned action steps are preserved. Other external nested
reusable workflows are refused for explicit review.

`.github/ci-toolkit-workflows.lock.json` records each original source reference
and generated content hash. Commit this lock and the generated files together.
The lock always carries a `local` map, an empty object when nothing is locally
patched, so a consumer test can tell a tree with no overrides from a generator
that dropped the declarations it was handed. Do not edit the generated files:
regeneration and `--check` reject content drift, untracked collisions and
symlinks. Old generated files are removed only when their hash still matches the
lock and no caller uses them.

A `toolkit-<workflow>-<source-SHA>.yml` file that the lock does not record and
that no caller names — the residue of an earlier render, a revert or a hand copy
— is refused by both modes with `Unrecorded generated workflow: <path>`, and it
is named rather than deleted. The caller and overwrite checks can only speak for
a bundle something points at; this one speaks for the file nothing does. Delete
it deliberately, or add it to the lock's `local` map if it carries a reviewed
correction.

A caller that needs a reviewed correction inside a generated bundle keeps that
bundle local: it is neither pinned upstream nor tracked as generated. Declare it
in the lock's `local` map as `{"<caller>": {"<job id>": "<generated path>"}}` and
the generator verifies the declaration and leaves the file byte-identical instead
of refusing the run. An undeclared local reference still fails, and a path cannot
be both generated and locally patched. Remove that declaration once the
correction is upstreamed and the caller points at a pinned source again, keeping
every other declaration in the map, and delete the bundle only when no caller
declares it any more; the regenerated lock then carries `"local": {}` once no
declaration remains.

A toolkit workflow the consumer's release policy pins is not distributed this
way. `scripts/install_release.py` writes the fuzz and coverage call as a remote
reference at the revision `.release-policy.json` records, and the consumer's
vendored `scripts/workflow_contracts.py` requires the wrapper, the runtime and
the policy to name one revision. The generator therefore leaves such a reference
exactly as written, refuses one that names another revision, and refuses a
vendored copy of that workflow: the policy is where that revision lives, and a
second record of it is the drift the contracts check exists to catch.

For an upgrade, change the **caller job's** local `uses` back to the reviewed
upstream reference with its new full SHA, then regenerate. The generator updates
the lock, follows the new complete dependency graph and retires unused copies.
Review that diff and run the consumer's own tests before merging. Existing local
references regenerate from their recorded original sources without a network
request. A changed distribution has its own consumer commit; its SHA is not the
upstream source SHA.

## The consumer's pinned-source digest table

A consumer can hold another record of the pin: a table of sha256 digests of the
pinned workflow source, keyed by revision, enforced by its own test suite
(`PINNED_SOURCE_HASHES` in `.github/scripts/test_renovate_merge_base.py`). No
renderer wrote that table, so a wave that moved every revision this generator
knows about left it describing the revision before, and the repository went red
on the next push — the suite compares the digest it records with the bytes GitHub
serves at the revision the caller pins.

The renderer writes it. For every table under `.github/scripts/` whose
`SOURCE_PATH` names a workflow this render vendored *or this tree pins remotely* —
a `uses:` at a full SHA, which no bundle of the render describes — the entry for
each pinned revision is recorded from the very bytes `git show <revision>:<path>`
returned, not a digest computed by hand and not the value the entry it replaces
carried:

```python
PINNED_SOURCE_HASHES = {
    "ac435cf0038e3f886abe660ec34c8d769ce0d505": (
        "53dc50326a17ec12b2033d70a8d2552c25c92c9a39ae9f4ce00f6ad3751c933"
    ),
}
```

The newest revision is recorded first and every older entry is kept in place, so
the table stays the history the suite reads. A table the renderer cannot read — a
nested map, a value that is not a digest, no single `SOURCE_PATH` — is refused
rather than skipped, because a table nothing writes is a table that drifts.
`--check` names the file, the revision and the digest a regeneration would
record, so a pull request that moves the pin cannot pass while the table still
describes the one before it.

A key here is a revision whose *bytes* the value describes, not a statement about
which revision the tree runs, so nothing moves one without the other. The pin
converger renders a tree at its target and records that revision from `git show
<target>:<path>`; substituting the revision through the file instead — which is
what a plain pin wave does to a caller, the policy and a marked literal — left
every historical entry under one key with the digests of the revisions they
replaced, and the suite, reading whichever entry came last, reported
`Pinned Toolkit workflow hash differs`. A revision this checkout cannot produce
keeps the digest the table recorded for it, because a stale entry is better than
an invented one, and two different digests under one revision it cannot check are
refused rather than reduced to one of them.

### A table the tree names itself, keyed by the files it carries

A consumer can keep a table of a different shape: the sha256 of its own reviewed
workflow files, keyed by file name, so a byte change to `auto-merge.yml` or
`auto-approve.yml` stops the tree until a person re-records it
(`METADATA_CALLERS` in `tools/check_workflows.py` of `ha-homelab/ruview-home-sensing`).
Both of those files carry the toolkit revision in their `uses:` line, so every pin
wave invalidated that record by construction: the wave moved the caller and never
looked at the file that hashes it, so the render could not be green on the strength
of its own diff.

Such a table declares its name on a line of its own, so the wave reads the name
from the tree rather than guessing at one literal:

```python
# toolkit-pin-table: METADATA_CALLERS
METADATA_CALLERS = {
    "auto-approve.yml": "3bdb3e05377380c86aa6ec4554395fb76ce6633f251065324acc52f16eedf32f",
    "auto-merge.yml": "d35edf06cad269ed654df4d6dc5755195156a63e211fa7ae77377b22a0fa1a1f",
}
```

A pin wave then writes the two halves in one pass and in that order: every pin
substitution lands first, and only then is each digest read from the bytes the file
now carries. A value carried across from before the pin moved would name bytes the
tree no longer has, which is the defect this exists for. The key is resolved against
the tree root and then beside its workflows; a key that resolves to no file, or
climbs out of the repository, is refused by name rather than given a digest nothing
read.

`tools/` is part of the surface a pin wave rewrites, beside `scripts/`, `tests/` and
`.github/scripts/`, which is where a tree's own checker lives. A digest table found
anywhere in those directories and *outside* that surface is refused, never skipped:
a wave that moves the pin and leaves the record hashing the bytes it moved reddens
the tree on its next push, and nothing on the pull request that moved the pin would
say so.

## A consumer file that names the pin itself

Some consumers keep their own gate: a policy module that decides which bundle a
job calls, or a hand-written caller that kept a remote reference. No renderer
writes those files, so they hold the revision in a place a pin wave has to
remember, and grepping `uses:` lines does not find every one of them — a Python
gate can name a bundle as concatenated literals (`"toolkit-auto-merge-"
"3fda….yml"`), which the compiler joins and a text scan never sees.

Both generation and `--check` therefore read the consumer's own CI surface — its
workflows, `.github/scripts/**` and `scripts/**` — through the strings each file
actually evaluates, and refuse one that names a bundle this render does not
write, or a toolkit revision the tree does not pin:

```
Consumer file names a toolkit revision this tree does not carry:
scripts/ci-policy.py -> toolkit-auto-merge-3fda993253a0beafb8310bf2dc9f7065be05e48e.yml.
This tree pins ac435cf0038e3f886abe660ec34c8d769ce0d505: derive the name from the
caller the renderer writes and the policy it reads, so the file describes what
the tree carries
```

The allowed values are derived from the render and from the policy it read: the
bundles it renders, the bundles the lock declares as locally patched, every
`toolkit_ref` the policy pins and the revision it records. There is no list of
revisions that used to be true, so a gate that derives its names from the caller
and the lock passes, and one that copied a revision does not. Generated bundles
are skipped by name: they are this generator's own output, which the lock and the
caller scan already govern.

## Adopt a tree that has never been adopted

A consumer that carries `toolkit-<workflow>-<source-SHA>.yml` files and no
`ci-toolkit-workflows.lock.json` cannot be rendered at all: the generator refuses
the first local reference it cannot account for (`Untracked generated workflow
reference`), because nothing in the tree says which source that file came from.
That is not a tree that is wrong; it is a tree that was never adopted. `--adopt`
is the one deliberate way in, and it is not a relaxation of the caller check:

```sh
python scripts/vendor_workflows.py /path/to/consumer --toolkit-repository /path/to/toolkit --adopt
```

Adoption reads the ledger out of the tree instead of assuming it. Every caller's
own reference already names its pin — in the generated file name, in the
`# Source:` header the generator writes above it, or in a remote `uses:` line —
and every one of them is rendered from the toolkit at that revision. The lock is
then written from that render, not from the files it found, so:

- a bundle the caller copied and never edited is captured byte for byte;
- a bundle someone edited by hand is replaced with its pinned source and named
  as replaced, rather than recorded as the tree's state;
- a file that uses the toolkit prefix but names no toolkit source is declared in
  the lock's `local` map and left byte-identical, because it is the consumer's
  own workflow;
- the lock records every call, generated file, content hash and local
  declaration, and `--check` answers `changed 0` on the same tree afterwards.

Adoption refuses instead of guessing. It refuses a tree that already has a lock
(that tree is adopted; re-render it), a reference to a workflow the toolkit does
not publish at that revision, a revision the local clone does not hold, a
reference to a file that is not there, a bundle whose name and source disagree,
and a tree whose callers name one workflow at two revisions — two pins for one
workflow is a decision nobody has made, and recording either one would freeze
it. It deletes nothing and writes nothing until every reference has resolved.

Commit the lock, the rendered bundles and the rewritten callers together, then
review the diff — the callers move to local paths, which is the distribution
this generator maintains.


For a qualified private repository, set its three label variables to JSON arrays
containing the actual ARC scale-set name for each role. Do not append generic
`self-hosted/Linux/X64` labels to an ARC selector unless that exact configuration
has been explicitly qualified. Keep these labels unchanged when changing mode.

First identify the variables' owner. For Terraform-managed variables, change
the mode in the owning Terraform source or protected inputs, then review and
apply the plan through its existing workspace. A direct GitHub edit creates
drift that the next apply can overwrite. The commands below are for unmanaged
variables or an explicitly temporary override that will be reconciled with its
owner; see the [routing and ownership contract](PRIVATE_EPHEMERAL_RUNNERS.md#routing-contract).

```sh
gh variable set CI_RUNNER_MODE --repo OWNER/REPOSITORY --body self-hosted
gh variable set CI_RUNNER_MODE --repo OWNER/REPOSITORY --body github
```

The switch affects new scheduling; it does not move running or queued jobs.
Finish or cancel obsolete runs deliberately and start a fresh run. Preserve
labels while using GitHub-hosted workers, so switching back needs no guessing.
Personal-account repositories need repository variables; organizations may use
selected-repository organization variables, unless repository overrides exist.

For self-hosted mode, prove a real job starts, uploads an artifact and disappears
with its runner pod. Idle worker count must return to zero. Controller/listener
pods remain running. A successful local generator check is not runtime admission.
Use separate CI, metadata and release credentials and networks; never replace a
required platform or silently move a private deployment to a hosted machine.

Retired persistent runner Deployments, registration bootstraps and self-healing
manifests must stay retired. Switching to `github` does not restore them, and
switching to `self-hosted` selects only the new ephemeral pools. See
[runner routing](RUNNERS.md) and the consumer's private operational runbook.

Reference: [GitHub reusable workflow runner scope](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations).
