# Prepare qualified OCI tools for publication and image testing

`scripts/prepare_oci_promotion.py` stages the exact two-architecture candidates
from one successful source/runtime workflow. It neither compiles nor executes
the candidates and does not publish a release, build an image or deploy anything.
The checked-in `promotion.json` binds the fresh artifacts from
[run 49940768691](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/49940768691),
source `43718659f2c5873e9988763f968309051bcc26b3`. Both native source/security
and actual runtime jobs passed on AMD64 and ARM64. Independent audits of the
original evidence archives verified the production package graphs, raw scanner
reports, installed inputs, seccomp/device restrictions and BuildKit confinement.
Staging and the existing reviewed image recipe are enabled for these exact
artifacts. Their actual outputs still need separate acceptance; this does not
approve publication or deployment. The earlier v0.34.1 artifacts and the
`25d4f9fb` lock are not reused.

## Current source refresh

The source locks now target BuildKit 0.34.2 and Buildx 0.38.2. BuildKit's patch
release fixes the resolver-cache panic affecting 0.34.1
([GHSA-2fqp-xg6f-v7gj](https://github.com/moby/buildkit/security/advisories/GHSA-2fqp-xg6f-v7gj));
the updated upstream sources also carry newer containerd, compression and fsutil
dependencies. Not every advisory repeated in release notes affects the previous
versions; applicability must be checked against the advisory ranges and source.

The first native image attempt,
[41774287612](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/41774287612),
failed before image assembly because its Buildx binary scanner reported the
deprecated OpenPGP package and vulnerable `x/net` HTML code. That attempt remains
failed. The replacement locks pin `x/net` 0.62.0 and the corrected `x/crypto`
module layout, while preserving the existing `go-archive` fix and retained
namesgenerator source and notices. The current lock moves the whole tool closure
to Go 1.27.5 and `x/net` 0.64.0 at `43718659`, so the advisory ranges cleared by
those versions no longer apply to the accepted binaries.

[Source-only preparation 41775119688](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/41775119688)
resolved and verified both full upstream trees without building binaries. Its
independently reviewed production closures contain no deprecated OpenPGP imports;
the separate deprecated module remains in the broader module graph. An explicit
production-package guard now rejects its reintroduction. This source evidence
does not substitute for clean scans of the actual replacement binaries.

The retained historical qualification used Go 1.26.10 for Buildx and 1.27.3 for
BuildKit/runc; runc remains 1.5.2. The pending OpenTelemetry refresh uses new
derivative labels and Go 1.27.5 and is not covered by those receipts; see
[the preparation and qualification gate](OCI_TOOL_QUALIFICATION.md#pending-opentelemetry-security-refresh).
The native inputs additionally pin matching zlib development headers so older
hosted images can install the reviewed runtime without removing Python/MySQL
development packages. The installer retains its no-download/no-remove policy;
the added package is included in the installed inventory and vulnerability scan.
Qualify the actual new image before publication.

For each architecture the reviewed lock must contain candidate and runtime
artifact IDs, SHA-256 digests and compressed sizes, plus all four binary hashes.
It also binds the complete source commit, source-input manifest hash and run ID.
The preparer checks the actual GitHub run, both required jobs per architecture,
artifact metadata and downloaded bytes, runtime/confinement results, candidate
metadata, source-security gate and binary hashes. Changed, missing or expired
inputs are fatal. A replacement run needs a new reviewed lock.

The manual `Stage qualified OCI tool bytes` workflow runs only on the default branch when its
`reviewed_commit` input matches the full workflow commit. It uses a disposable
GitHub-hosted Linux worker, a 15-minute limit and read-only contents/actions
permissions. Dispatch it after reviewing that exact recipe commit:

```sh
gh workflow run oci-tool-staging.yml --ref main \
  -f reviewed_commit=FULL_REVIEWED_RECIPE_COMMIT
```

Its only staging command runs as the ordinary runner user:

```sh
python3 scripts/prepare_oci_promotion.py
```

The new `$RUNNER_TEMP/oci-promotion/` contains the original candidate archives,
an index with archive and binary hashes, and `amd64/` and `arm64/` builder contexts.
Each staging context contains the three accepted operational binaries and the
image recipe. Image qualification separately adds the freshly tested cgroup
reader and notices before the context is buildable. The original archives retain `oci-probe`, evidence and license
notices. Candidate metadata, including `release: false`, is preserved; later
publication must use a separate reviewed acceptance index. An existing output
directory is never reused.

`oci-staged-index` contains only the small acceptance index for independent
review of the actual inner archive hashes. `oci-staged-bytes` retains the
original archives and prepared contexts on GitHub for subsequent qualification;
do not download that bulk artifact merely to inspect the index. No candidate
program is executed, no Docker build is started and no release is published by
this workflow. Artifacts expire after 14 and 7 days respectively; replacement
inputs require fresh qualification and lock review.

## Builder image acceptance remains required

The manual `oci-builder-qualification.yml` workflow remains gated by
`builder-qualification.json` and an exact reviewed default-branch commit. It
uses separate disposable native AMD64 and ARM64 workers. It first revalidates
the accepted artifacts, builds the existing source-locked Buildx client with
Go 1.26.10, and builds the small cgroup reader with Go 1.27.3. Both new binaries
must pass their inventory and vulnerability checks before they are used.

The scan directory uses byte-identical copies with explicit mode `0755`.
Trivy's Go binary analyzer requires executable files; `shutil.copyfile` alone
does not preserve those permissions. This caused
[attempt 41781949282](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/41781949282)
to stop before assembly with `Incomplete builder tool scan`, even though the
separate Go checks passed. An empty or partial Trivy inventory remains fatal;
do not bypass that check or treat the failed attempt as image acceptance.

The reader accepts no arguments and only reads `/proc/1/cgroup`. Its unit tests
cover a 64 KiB limit, read errors, incomplete input and short/error writes.
Hosted executable checks compare its output with that fixed file and reject
an alternate-path argument. The later container check exercises the same
argument rejection and preserves host PID/start-time correlation.

The accepted standalone BuildKit assembles a COPY-only image under an owned
transient systemd service. The service has a 2-CPU quota, 4 GiB memory limit,
zero swap allowance, 256-task limit and a 10-minute lifetime; actual cgroup
limits and process identity are checked during assembly. The ordinary-user
BuildKit client has a bounded command deadline and connects only through the
owned Unix socket. An OCI archive and a Docker archive come from the same
solve and source timestamp; Docker-export layers are explicitly uncompressed
so their bytes can be compared directly with OCI DiffIDs. The verifier checks every OCI blob, uncompressed layer digest, final
binary and notice before scanning the image. It checks that the Docker
archive has the same configuration and uncompressed layers before importing
it; importer support for arbitrary OCI tar files is not assumed.
Trivy receives this verified Docker archive before import. Its archive reader
accepts Docker tar files and OCI layout directories, but not the OCI tar export.
Attempt 41783797057 reached this boundary and failed before any image scan
verdict; switching formats preserves the already verified configuration and
layer bytes, without extracting or rebuilding them.

Only then does the workflow start the image with Buildx's `docker-container`
driver. It proves the real RUN process inherits the existing CPU/memory
limits, verifies native platform selection, pulls the pinned test base over
registry TLS, and exercises multi-stage builds, persistent cache mounts and
OCI export. It removes only the identified builder container, state volume,
assembly service and imported image reference. Failures retain evidence.
The two cache checks change `EXPECT_PREVIOUS` from `0` to `1`, forcing the RUN
instruction to execute again. Do not add `--no-cache`: BuildKit intentionally
prunes the referenced cache mounts with that option. Attempt 41785948130 passed
the image scans and resource checks but exposed this contradictory test flag.
The second invocation must read the marker written by the first; a missing
marker still fails qualification.
The final image includes upstream, Go, native-package and project notices
from the original accepted archive and reviewed source.

`oci-builder-evidence-{amd64,arm64}` contains review evidence;
`oci-builder-image-{amd64,arm64}` retains the original successful archives on
GitHub. No registry write or release permission is granted. Both native jobs
and independent evidence review are required before a separate publication.

`builder.Dockerfile` is a native rootful candidate with an explicit runc path,
native snapshotter and OCI worker. It uses the base already pinned by the
Headlamp recipe for CA certificates and basic runtime files. It does not promise
support for rootless mode, emulation, Git contexts, CNI, or arbitrary frontend
extensions. These are outside the current native local-context consumers.

Before publishing or adopting the image, review its build invocation and run on
both native architectures: a full final-filesystem scan; actual copied-binary
hash checks; Buildx `docker-container` handshake; registry TLS; local multi-stage
builds and cache mounts; OCI export; resource-limit proof; failure handling and
cleanup of the exact owned container/volume. Preserve the existing runner-image
executor's CPU, memory, disk, identity and cgroup contracts. Record actual image
digests only after those checks; do not infer them from the binary hashes.

Publication of staged tool archives and accepted builder images is a separate
reviewed operation. Full public/private runner images and Headlamp/cloudflared
images then need their own scans and runtime acceptance before activation.
Toolkit issue 261 and k3s-self-healing issue 276 stay open for those downstream
requirements.

## Scoped acceptance of rootful privilege

The final `USER 0:0` in `.github/oci-tools/builder.Dockerfile` is a true positive
for Trivy `DS-0002` and Sonar `docker:S6471`. Its privilege is intentional: this
rootful BuildKit worker creates mount namespaces, mounts and cgroups and invokes
runc. Changing only `USER` would break that implementation; a rootless design
needs separately qualified RootlessKit, bootstrap and cgroup behavior.

Accept this risk only for disposable GitHub-hosted native image qualification
using trusted, reviewed local contexts. This decision does not authorize a
long-lived privileged service, untrusted pull-request builds, household
deployment or access to household credentials. The image still requires full
filesystem scanning, exact-binary verification, resource and isolation probes,
owned-resource cleanup and independent review before publication or adoption.
Compromise of this privileged daemon can compromise its disposable host;
cgroup/resource limits and cleanup are not a container-escape security boundary.

The inline Trivy disposition applies only to that explicit `USER` instruction
and expires on 2027-03-31. It was renewed on 2026-12-04: reassessment found the
worker still rootful, because a rootless design needs the separately qualified
RootlessKit, bootstrap and cgroup behaviour described above and no current
local-context consumer requires it. The renewal runs until the publication or
adoption decision for this builder image, which is its review boundary.
`scripts/check_trivy_ignore_expiry.py` fails once any inline or `.trivyignore`
disposition has less than 14 days left or carries no `exp:` at all, so the next review is scheduled instead of arriving as
a red gate on an unrelated change. A twice-weekly scheduled run on the default branch
(`.github/workflows/disposition-expiry.yml`) surfaces an expiry and fails five days
before the pinned Trivy database's review deadline, even when no pull request is open. It also refuses a disposition dated more than two years
away, because a waiver that far out would never come back for review; `--max-days 0` lifts that
cap for a deliberate exception. All other checks and Dockerfiles remain in
scope. Sonar's individual finding is accepted as an intentional risk, never
marked fixed or false positive. Reassess this decision when execution scope
changes.
The original findings are retained in [PR 367](https://github.com/victron-venus/venus-os-ci-toolkit/pull/367)
and its first full-source scan, run `41770467501`.

## Preserve accepted builder images through the existing release adapter

The accepted builder lock names run `49947099214`, attempt 1, image source
`c80c3c7e191ad0d32c605ebb7968b5315e9c0974`; its transport is `actions` mode
while those artifacts are retained, so the release adapter described below is
how the same bytes become durable, and re-staging it is a separate reviewed
step. The published package described in this section preserves the earlier
run `41787720088`, image source
`d42d0f0e7976a34d99a6b85f5d424bb148ffc909`. This image source is independent of
the toolkit release commit and version. `accepted-builder-provenance.json`
records both identities, the checked-in lock hash, original Actions artifact
IDs and digests, image manifests/configs, DiffIDs and every retained asset hash.

For each of `amd64` and `arm64`, the package retains three original files:

- `oci-builder-linux-<architecture>.oci.tar`
- `oci-builder-linux-<architecture>.docker.tar`
- `oci-builder-linux-<architecture>.evidence.zip`

The adapter acquires architectures sequentially on a disposable hosted worker,
rechecks successful qualification provenance, expiry, exact ZIP and inner
archive bytes, image configuration, filesystem and evidence. It does not compile,
import, run, relabel or merge images. It requires 4 GiB free initially, retains a
2 GiB reserve and bounds acquisition/verification to 20 minutes. The existing
45-minute release job timeout remains. Original source packaging and verification
run first; the final `SHA256SUMS` and existing version-input receipt cover all
payloads. Before checksum replacement, a failed staging attempt preserves the
original source package and removes its own new files. Atomic checksum
replacement commits the complete set. If later scratch cleanup fails, that
error still fails the job, but the consistent payload/checksum set is retained;
the failed job is never treated as successful publication.

The existing protected RC-to-stable path promotes these bytes unchanged. Only
the two OCI archives are mapped by `.release-policy.json` to
`ghcr.io/victron-venus/oci-builder-amd64` and
`ghcr.io/victron-venus/oci-builder-arm64`. After accepting the stable release,
use the existing `publish_verified.py containers --tag v<version>` dry run,
then the separately authorized `--execute` operation without `--latest`.
It preflights both version tags and copies with `--all --preserve-digests`.
Use a verified repository-plus-manifest digest in consumers. If publication
partially succeeds or returns an ambiguous result, inspect both destinations
before recovery; do not overwrite completed tags or blindly repeat publication.

Retaining files does not automatically change the runner consumer transport.
The Actions-only lock still rejects expired qualification artifacts. A subsequent
reviewed transport lock must bind exact release ID, tag/source, asset IDs,
sizes and hashes and revalidate the original accepted-image contract. Do not
resolve `latest`, accept arbitrary URLs or silently fall back to another image.
Complete original-byte retention before November 11, 2026 UTC and stable
publication within the existing release-evidence authorization window. Registry
publication does not authorize runner activation or household deployment.
