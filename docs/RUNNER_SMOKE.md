# Proving which pool a smoke run landed on

`runner-smoke.yml` answers one question per repository: *does the pool this
repository is pointed at still provide what this repository's CI promises?* It
is a reusable workflow in this toolkit, and a consumer keeps only a dispatcher.

## Why the assertion changed

The vendored smoke file asserted `-gvisor` in `platform.release()` on every
run. That is a fact about one node class, not about a pool. It passed only on
the sandboxed ARC pool, so pointing a repository at the per-job broker, at a
managed cloud pool or at a GitHub-hosted runner turned a healthy pool into a
red smoke run, and the failure said nothing about where the job had actually
run. Those files had also drifted into five distinct bodies across the fleet
because each repository owned its own copy.

Smoke now reads two things that do not share a source:

- **the requested pool** — the placement labels the dispatch was routed with,
  which is the pool the repository is pointed at;
- **the observed pool** — measured from inside the job: the kernel, the runner
  environment, the runner and pod names, the service-account mount, the Docker
  daemon and the accepted worker image payload.

A pool is recognized by positive evidence, never by the absence of another
pool's marker: a `-gvisor` kernel *or* an ARC scale-set runner name is the
sandboxed pool, `jit-` runner and pod names are the broker, and a managed
self-hosted pool that carries neither name shape and does publish Docker is the
cloud tier. A self-hosted runner that matches nothing fails rather than being
folded into the nearest pool.

A disagreement between them fails before any contract check, because a job that
landed somewhere other than its declaration was not placed by the reviewed
runner selection.

## Label shapes and the pool each one names

| Requested label | Pool | What the pool must provide |
| --- | --- | --- |
| `ubuntu-*`, `windows-*`, `macos-*` | `github-hosted` | native architecture, non-root user, working native Docker daemon and a honoured bounded-container configuration |
| `private-<scale-set-hash>-<profile>` | `arc` | an ARC scale set: native architecture, non-root user, working Docker daemon; the `ci` profile additionally promises the `-gvisor` sandbox, the `arm64` profile promises its native kernel |
| `jit-<pool-name>` | `broker` | per-job broker identity: unsandboxed kernel, `jit-` runner name, `jit-<job>` pod name, no mounted service-account token, no Docker daemon, the accepted worker image payload with its guard CA fingerprint |
| `runcloud-*`, `runs-on-*`, `blacksmith-*`, `sengi-*`, `ubicloud-*` | `cloud` | managed self-hosted pool: unsandboxed native kernel, native Docker daemon |

`self-hosted` on its own names no pool. A label that names no pool, or labels
that name two pools, fail the run with the label list printed — a label that
selects nothing is a defect, not configuration.

A pool whose label shape is new is declared with the `pool` input on the
dispatch rather than guessed at, and the detector then holds it to that pool's
contract.

## The Docker requirement a pool cannot prove about itself

`requires-docker` (default `true`) states whether the calling repository's CI
runs Docker. The sandboxed, hosted and cloud pools always publish a daemon, so
the input only decides the broker verdict:

- `requires-docker: false` — the broker contract is asserted, including that it
  publishes no daemon.
- `requires-docker: true` — the run fails with *this repository's CI needs
  Docker; the broker pool publishes no Docker daemon, so this repository cannot
  move to it*.

Set it to `false` only for a repository whose workflows never call `docker`.

## The consumer dispatcher

Each consuming repository keeps one small dispatchable file that calls the
toolkit workflow at an immutable commit. It follows the repository's own runner
selection through `vars`, so smoke rides the same pool as real CI, and the
`runner-labels` input lets an operator prove a specific pool before the label
variable moves:

```yaml
name: Runner smoke
on:
  workflow_dispatch:
    inputs:
      runner-labels:
        description: JSON array of placement labels; empty follows the CI pool
        required: false
        type: string
permissions:
  contents: read
concurrency:
  group: runner-smoke
  cancel-in-progress: false
jobs:
  smoke:
    uses: victron-venus/venus-os-ci-toolkit/.github/workflows/runner-smoke.yml@<commit>
    with:
      runner-labels: ${{ inputs.runner-labels }}
      requires-docker: false
```

Run it three ways:

1. **No input** — the pool the repository's CI pool variable names, i.e. the
   regression gate.
2. **`runner-labels` set to the pool that is about to take over** — the
   qualification run, taken before the variable moves, on a branch.
3. **`pool` set as well**, only for a label shape the detector does not know.

Every run uploads `runner-smoke.json` (all evidence, every check and the
verdict) even when it fails, and writes the same table to the run summary.

## Failure modes the run names explicitly

| Verdict line | What it means |
| --- | --- |
| `requested labels name exactly one known pool` | the placement variable names no pool, or names two |
| `observed pool is the pool the dispatch asked for` | the job landed on a different pool than the labels declared |
| `pool publishes a Docker daemon` / `Docker daemon is native Linux…` | a pool that promises Docker does not have a usable daemon |
| `bounded Docker configuration applied` / `bounded Docker command completed natively` | the daemon ignores the limits the job sets |
| `runner is registered by the broker` / `pod carries the broker's own jit-<job> name` | the broker's identity, so a broker verdict cannot be claimed by another pool |
| `accepted worker image payload is present and executable` / `…fingerprinted guard CA` | the job is running the accepted worker image, or something replaced it |
| `repository Docker requirement fits the broker pool` | this repository needs Docker and the broker cannot provide it |
