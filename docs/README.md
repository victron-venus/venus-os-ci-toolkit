# Documentation index

These documents describe the reusable workflows, actions, runner images, secret
control plane and release process that make up the CI toolkit.

## Which document to read

| If you are here to… | Read |
| --- | --- |
| adopt the toolkit in a repository, or move its pin | [Consumer guide](CONSUMER_GUIDE.md) |
| understand which checks a diff selects | [Checks selected by changed files](CHANGE_SCOPE.md) |
| know what a commit or pull request may not say | [No co-authors, no AI attribution](ATTRIBUTION.md) |
| keep an agent instruction file out of a repository | [No agent instruction file in a repository](AGENT_CONFIG.md) |
| publish coverage for a repository | [Shared coverage publication](COVERAGE.md) |
| find out why a job landed on a particular runner | [Optional self-hosted routing](RUNNERS.md), then [which shapes the ladder serves](RUNNER_LADDER_SHAPES.md) |
| read or set the hosted allowance | [Runner budget](RUNNER_BUDGET.md) |
| decide whose red an open check is | [The red audit](RED_AUDIT.md) |
| cut a release, or check what a release may publish | [Application release operations](APPLICATION_RELEASES.md) |
| recover an operator secret | [Secret control plane](SECRETS.md), then [Recovery runbook](SECRETS_RECOVERY.md) |
| change or validate these documents | [Documentation checks](DOCUMENTATION_CHECKS.md) |
| stop a commit that a push would fail | [Commit hooks](PRE_COMMIT.md) |
| know whether a repository is a release target at all | [The release set](RELEASE_SET.md) |

## Get started

| Document | Description |
| --- | --- |
| [Consumer guide](CONSUMER_GUIDE.md) | How to pin, update and validate reusable workflows from this toolkit. |
| [Architecture, security evidence and roadmap](project-assurance.md) | Overview of the components, the assurance case and planned work. |
| [Toolkit source candidates](self-release.md) | Publishing versioned toolkit source with an explicit file inventory. |

## Choose and run workflows

| Document | Description |
| --- | --- |
| [Checks selected by changed files](CHANGE_SCOPE.md) | The single change classifier and the jobs it selects. |
| [No co-authors, no AI attribution](ATTRIBUTION.md) | The trailer and AI-credit prohibition, the gate job that refuses it, and the quoted forms that must pass. |
| [No agent instruction file in a repository](AGENT_CONFIG.md) | Why `AGENTS.md` and its eight siblings are never committed, the three surfaces that refuse one, the exception file for a vendored copy, and the grace window for an inherited one. |
| [Native auto-merge for protected CI gates](AUTO_MERGE.md) | Reusable `auto-merge.yml` behaviour and its stability requirements. |
| [The red audit: whose red is this?](RED_AUDIT.md) | Re-reading every open red and naming it as the tree's or the environment's, from the rules, the jobs and the base commit. |
| [CodeRabbit review requests](CODERABBIT.md) | Advisory CodeRabbit review integration and its pinned caller. |
| [Review policy with a CodeRabbit quota exception](REVIEW_POLICY.md) | Optional policy that keeps a quota outage from blocking merges. |
| [The stable entry point: pin the pointer, not the payload](STABLE_ENTRY_POINT.md) | One pinned entry point, a verified channel tag and an allow-list, so a toolkit release needs no consumer commit. |
| [Consumer-local reusable workflow distribution](WORKFLOW_DISTRIBUTION.md) | Distributing callers while keeping runner selection explicit. |
| [Dependency updates](DEPENDENCY_UPDATES.md) | Centrally scheduled updates of actions and reusable workflows. |
| [The release set and its named non-targets](RELEASE_SET.md) | Which repositories are release targets, how to recount them, and the evidence behind each permanent exclusion. |
| [Shared coverage publication](COVERAGE.md) | Collecting coverage once in the test job and publishing it. |
| [Static-analysis review notes](STATIC_ANALYSIS.md) | Scope and review guidance for static-analysis findings. |
| [Browser and operating-system acceptance](BROWSER_COMPATIBILITY.md) | Opt-in browser matrix in the TypeScript CI workflow. |
| [Reviewed test-only automatic pushes](automatic-release-test-paths.md) | The narrow allowlist that permits automatic test-source pushes. |

## Runners and images

| Document | Description |
| --- | --- |
| [Optional self-hosted routing](RUNNERS.md) | Routing jobs to self-hosted runners; points to the recovery index for reinstalls. |
| [ARC recovery and reuse](ARC_RECOVERY.md) | Entry point for restoring or preparing the runner control plane. |
| [Synthetic ARC recovery examples](examples/arc-recovery/README.md) | Invented owners and nodes that grant no access and contain no secrets. |
| [Runner budget](RUNNER_BUDGET.md) | The hosted allowance, its levers and how a spent month stands a tier down. |
| [Which CI shapes the runner ladder serves](RUNNER_LADDER_SHAPES.md) | Per-repository verdicts for matrix, multi-job and platform CI, with the cost of each mechanism. |
| [Proving which pool a smoke run landed on](RUNNER_SMOKE.md) | The reusable smoke workflow: label shapes, per-pool contracts, the Docker requirement and the dispatcher a consumer keeps. |
| [Private ephemeral runners](PRIVATE_EPHEMERAL_RUNNERS.md) | Private ephemeral runner setup and its base toolchain. |
| [Isolated runner templates on k3s](ottplay-k3s-runners.md) | Unapplied reference templates for a private runner pool. |
| [Browser prerequisites in the reserve image](RUNNER_BROWSERS.md) | Why branded browser packages are installed in the image. |
| [Runner GStreamer backport](RUNNER_GSTREAMER_BACKPORT.md) | Retained GStreamer packages in the browser image. |
| [Hosted runner image artifacts](RUNNER_IMAGE_ARTIFACTS.md) | How the builder image comes from the accepted artifact chain. |
| [Runner image security refresh](RUNNER_IMAGE_SECURITY.md) | Rebuilding the runner image from the canonical base recipe. |
| [Reviewed gVisor VFS candidate build](gvisor-vfs-candidate-build.md) | Manual, quarantined candidate build from public source. |

## Secret control plane

| Document | Description |
| --- | --- |
| [Secret control plane](SECRETS.md) | Keeping reusable code public while operator data stays recoverable. |
| [Bootstrap the private operator environment](SECRETS_BOOTSTRAP.md) | Encryption identity, catalog and delivery bootstrap. |
| [Practice recovery with synthetic data](SECRETS_DRILL.md) | The offline drill to run before choosing production key custody. |
| [Use an encrypted catalog](SECRETS_HOWTO.md) | Command walkthrough for a reviewed toolkit checkout. |
| [Deliver recovered secrets to GitHub Actions](SECRETS_GITHUB.md) | Catalog schema 2 and organization/repository secret delivery. |
| [Rotation and outage runbooks](SECRETS_OPERATIONS.md) | Day-two operations, rotation and outage handling. |
| [Recovery runbook](SECRETS_RECOVERY.md) | Restoring an operator environment after loss. |
| [Synthetic catalog example](examples/secret-control/README.md) | Illustrative catalog data with no real destinations or values. |

## Releases and delivery

| Document | Description |
| --- | --- |
| [Application release operations](APPLICATION_RELEASES.md) | Runbook for public repositories with a `.release-policy.json`. |
| [Release detail: 0.1.20](changelog-details/0.1.20.md) | Long-form record behind the 0.1.20 release notes: measurements, rejected designs and the tests that hold each decision. |
| [Fleet rollout: gated CI and release channels](FLEET_ROLLOUT.md) | Shared rollout procedure for CI gates and channels. |
| [Closed builds in the public release workflow](closed-builds.md) | Opt-in local worker for a reviewed closed build. |
| [Verify a signed release](release-signatures.md) | Signature verification for repositories that enable release signing. |
| [Patched release signer and verifier](release-signer.md) | Exported signer/verifier binary contract. |
| [Compact stable distribution manifests](release-distribution.md) | Opt-in compact stable metadata for byte promotion. |
| [Qualified GitHub CLI for release operations](release-github-cli.md) | The exact `gh` build installed by release jobs. |
| [Release helper TLS profile](RELEASE_TLS_PROFILE.md) | Verified TLS profile used by release helpers. |
| [Verified vendor delivery](VENDOR_DELIVERY.md) | Calling verified vendor delivery after producer builds. |
| [Browser installation for ESP firmware](ESP_WEB_INSTALLER.md) | Turning public factory firmware into a browser installer. |

## Containers and provenance

| Document | Description |
| --- | --- |
| [Native multi-platform OCI packaging](NATIVE_OCI.md) | Versioned container helpers for multi-platform archives. |
| [Source-built OCI tool qualification](OCI_TOOL_QUALIFICATION.md) | Building candidate BuildKit and runc from pinned source. |
| [Prepare qualified OCI tools for publication](OCI_TOOL_PROMOTION.md) | Promotion and image testing of qualified OCI tools. |
| [Consume the qualified native builder](ACCEPTED_BUILDER_CONSUMER.md) | Importing the accepted builder images without rebuilding. |
| [Repeatable OCI payloads with detached build evidence](detached-provenance.md) | Separating runnable bytes from truthful build evidence. |

## Operations reference

| Document | Description |
| --- | --- |
| [Public source and operator configuration](OPERATOR_CONFIG.md) | What the checked-in `fleet.json` snapshot does and does not contain. |
| [Local nightly checks](LOCAL_NIGHTLY.md) | Running the nightly checks against selected local checkouts. |
| [RC fuzzing: dated public rollout snapshot](https://github.com/victron-venus/venus-os-ci-toolkit/blob/6a1186393f1b241df547c5df74150c85617ff6bc/docs/rc-fuzzing-results.md) | Historical 2026-10-17 release evidence, retained outside source packages. |
| [Documentation checks](DOCUMENTATION_CHECKS.md) | The shared `scripts/check_docs.py` checker: links, anchors, SVG, index coverage, fences, mermaid and version agreement. |
| [Commit hooks](PRE_COMMIT.md) | The rendered `.githooks` pair: `bash scripts/install-hooks.sh` once per clone, the CI checker each hook invokes, and what it names as skipped. |

Shared repository policy: [release-workflow.md](release-workflow.md), [runner-preflight.md](runner-preflight.md), [VERSIONING.md](VERSIONING.md) and [rc-fuzzing.md](rc-fuzzing.md) are generated or shared boilerplate maintained in [victron-venus/venus-os-ci-toolkit](https://github.com/victron-venus/venus-os-ci-toolkit).

## Evidence and archive

The `RUNNER_ADVISORY_REVIEW_*.json` records beside this index are the reviewed
per-image advisory evidence the runner image acceptance test asserts, and
`RUNNER_SCAN_APPLICABILITY.json` is the scope note that reads with them. They are
dated evidence, not current guidance: nothing in them is edited after the build
that produced it, so a search hit on one of these names is a record of what was
accepted on that date.

[archive/legacy-workflows](archive/legacy-workflows) holds the retired
publisher and dispatcher implementations (`release.yml.txt`,
`docker-build.yml.txt`, `nightly.yml.txt`). The entry points that replaced them
fail with a migration message and point at these files, so the history is kept
out of the working set without being lost.
