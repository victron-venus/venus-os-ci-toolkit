# Source-built OCI tool qualification

This lane builds candidate **BuildKit 0.34.2 and runc 1.5.2** from pinned public
upstream source, with Go 1.27.3 and reviewed module updates. It does not use Docker,
Buildx or an existing BuildKit daemon to bootstrap either tool. It does not change
the toolkit release policy, publish a production binary, install a household
service or include private application sources.

**Status:** implementation under review. At source `86de20e`, both native targets
compiled, targeted tests passed, and source/binary Go scans were clean. The native
package gate observed 385 findings on the exact Linux header package at that
commit; the reviewed finite applicability guard below now covers all 1063 observed
IDs. Fresh hosted validation must still pass the strict installed-file and
security gates. No privileged runtime
qualification has run. Use the exact workflow run and its evidence to assess a
candidate; source validation alone does not qualify runtime behavior.

## Inputs and stages

The source of truth is [sources.json](../.github/oci-tools/sources.json), its
source-bound go.mod/go.sum/module graphs, and architecture-specific native locks.
The original upstream lock hashes and the regenerated vendor-tree hash bind the
module changes to a particular archive. CI rejects drift rather than refreshing
the locks automatically.

```mermaid
flowchart LR
    S[Public commit archives + source-bound locks] --> B[Native direct Go/C builds]
    C[Hash-pinned Ubuntu C packages] --> B
    B --> U[Targeted unit + archive tests]
    U --> V[Binary + source + native dependency scans]
    V --> A[Short-lived candidate artifact]
    A --> R[Exact-commit review + manual dispatch]
    R --> K[Fresh hosted VM: seccomp + cgroup + BuildKit tests]
    K --> E[Evidence for a separate release decision]
```

The two native targets are `ubuntu-24.04`/amd64 and `ubuntu-24.04-arm`/arm64.
Neither job falls back to shared or household runners. Compilation and unit tests
run without root. Native package installation and the finite metadata repair
described below are the only sudo operations in the source job. Packages come
from the Ubuntu snapshots identified in the [AMD64](../.github/oci-tools/native-amd64.json)
and [ARM64](../.github/oci-tools/native-arm64.json) locks, with individually pinned
versions, download sizes and SHA-256 digests. The compiler, libc, binutils,
Linux headers and libseccomp dependency closure are explicit. Installation permits
no missing-package download or package removal; a host incompatibility must be
resolved in the recipe rather than silently accepted.
Verified `.deb` files are staged under canonical apt cache names in an isolated
archive directory. This lets `--no-download` install the reviewed files without
consulting the host's shared archive cache.

Downloads retry only HTTP 500/502/503/504 and connection-level transport failures
(reset, refused, timeout, truncated response); an exhausted transport failure is
reported as an outage, not as a local or integrity error. Source and scanner
downloads make five attempts per origin with 2/4/8/16-second backoff. The existing socket timeout and
CI job deadline still apply. The snapshot named by the lock is the reviewed native
package origin. When it keeps answering with a transient 5xx or is unreachable at the transport
level, the official Ubuntu archive may serve the same package as a transport-only fallback:
`archive.ubuntu.com/ubuntu` for amd64 or `ports.ubuntu.com/ubuntu-ports` for arm64.
The locked filename, size and SHA-256 still gate that download, so a different
revision is refused rather than installed and the fallback cannot change what the
build consumes. The archive retains only the current revision of each package, so
a superseded pin returns 404 there and the install fails closed with the snapshot
named as its only remaining origin. The fallback is chosen per package and is
never remembered, so a later package always tries the reviewed snapshot first.
A package that exhausts both origins is deferred and fetched again after the rest
of the closure: four further rounds with 30/60/120/240-second pauses, bounded by
one shared 30-minute retry deadline, so an outage that clears is survived while a
snapshot that stays down still fails the job inside the 60-minute job deadline.
Every round keeps the same reviewed origins and the same locked size and SHA-256;
if a file is still unavailable the install fails closed with that package and its
last error named. Native requests validate the canonical snapshot and package path
before connecting; redirects must retain the same HTTPS origin. Authentication,
TLS, rate-limit, missing-file and integrity errors stop immediately and are never
deferred: a certificate failure is a trust decision, not an outage to wait out, and
it never moves the request to another origin. Source and
scanner downloads likewise have one origin. Each attempt stages private temporary
bytes and links the final filename only after verification; existing files are
never overwritten. Logs identify the package basename so a persistent upstream
failure is traceable.

runc uses CGO and static external linking. The tags match the pinned BuildKit
Dockerfile's runc build (`apparmor seccomp netgo cgo static_build osusergo`), rather
than the separate runc Makefile defaults that add libpathrs. **Seccomp remains
enabled.** This uses Ubuntu/glibc, not the upstream Dockerfile's Alpine/musl; it is
not a bit-for-bit reproduction of the upstream binary. ELF inspection rejects
dynamic dependencies. The downstream version is marked `victron.security.1`.

RootlessKit, CNI, QEMU, external Dockerfile frontends and containerd are outside this
first rootful OCI-worker qualification. None is downloaded implicitly to make a
test pass.

## What the checks establish

- Source archives pass the existing bounded, path-safe extraction checks. Module
  resolution must equal the reviewed full graph, and regenerated vendor bytes must
  match the reviewed hash. The Go toolchain may not download a replacement.
- Targeted upstream tests cover BuildKit file operations, Dockerfile parsing and
  signature utilities; runc specification conversion, configuration and capability
  handling. These are not the complete upstream integration suites.
- Additional archive tests exercise normal file/symlink/hardlink extraction and
  attempted parent, symlink and hardlink escapes while monitoring an outside
  sentinel. A safely confined path is acceptable; an outside write is not.
- Source and binary `govulncheck` reports, full Trivy binary/native-package reports,
  package inventories and CycloneDX SBOMs are retained. Trivy must inventory all
  four executable artifacts; an empty or partial scan cannot pass. Unfixed high
  and critical findings are still failures. Scanner identities and database
  metadata accompany the reports.
- JSON-mode `govulncheck` may exit successfully after reporting vulnerabilities.
  The gate parses its complete v1.0.0 stream, verifies the source/binary mode,
  symbol scan level and SBOM target, and assesses findings explicitly. Source
  SBOM roots identify packages; binary SBOM roots identify the main module, as
  defined by the pinned scanner. Exact binary paths, hashes and build information
  are separately retained so that the two BuildKit commands remain distinguishable.
  Source
  call traces and binary symbol presence fail as affected; module/package-only
  findings remain pending review. Missing inventory, malformed evidence and
  interrupted scans fail closed. A bare config message is not a clean scan.
- `GO-2026-5932` affects the old `golang.org/x/crypto/openpgp` package. The maintained
  ProtonMail package is distinct. Production/test package graphs and exact binary
  analysis distinguish these; module presence alone is not evidence that the old
  package is executed. BuildKit pins upstream's exact
  `v0.58.1-0.20261009181718-2f1f834330b2` fix: the immediate child of `v0.58.0`
  moves deprecated OpenPGP into a separate module without changing the maintained
  cryptographic implementations. Full-module resolution still lists the separate
  deprecated module as an indirect input; `openpgp-module-why.txt` records why.
  It must remain absent from the actual target package closures and clean
  source/binary scans. There is **no automatic vulnerability exemption**.
  Any finding must be assessed against the actual binary before a narrow,
  evidence-backed disposition is reviewed. See the [Go advisory](https://pkg.go.dev/vuln/GO-2026-5932).
- All candidates retain upstream, Go, used module and native-package license or
  copyright notices. This is an internal CI artifact, not a production release.

The privileged stage starts from fresh disposable hosted workers. It verifies the
source commit, architecture, input manifest and binary hashes against the passing
source/security stage. A baseline container must execute the same static probe
that the restricted container uses. The latter must see `EPERM` for `getppid`
(seccomp), must be denied `/dev/zero` (cgroup v2 device filter), and must still
open `/dev/null`. Both specifications explicitly declare the same `/dev/zero`
node (1:5): pinned runc's `createDevices` then removes that device's implicit
allow rule, leaving the explicit baseline/restricted policies in control.
The unrestricted baseline must successfully open that exact node before its
denial counts. Missing cgroup v2 is a failure, not a skip.

The restricted policy permits `mknod` using separate character (`c`) and block
(`b`) rules. Do not replace those with `type: a, access: m`: in the pinned
[cgroups emulator](https://github.com/opencontainers/cgroups/blob/v0.1.0/devices/devices_emulator.go#L239-L260),
any `a` rule resets the whole policy, regardless of its access mask. An allow
rule of that type silently undoes the initial deny-all. Runtime run
[`41767479918`](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/41767479918)
exposed this fixture error on both architectures: baseline and seccomp succeeded,
but the device-denial check failed, so BuildKit was not exercised. That run is
**not runtime acceptance**. Each subsequent runtime artifact also preserves the
exact submitted baseline and restricted configurations for diagnosis.

The candidate BuildKit then uses its explicitly named candidate runc, an isolated
root/socket, native snapshotter and disabled containerd worker. A scratch image
exercises ADD extraction, links, a real RUN instruction and local export, without
pulling an image or a frontend. Another ADD attempts a host-side traversal while
an outside sentinel is checked, using 64 parent components to exceed the native
snapshot directory depth. The bounded, no-follow sentinel observation is saved on failure and timeout;
a timeout remains fatal even if writing evidence also fails.
Results and exit codes are recorded honestly:
safe confinement and rejection are distinguished, and no blanket claim about
all upstream security tests is made.

The pinned [go-archive locality guard](https://github.com/moby/go-archive/blob/v0.3.0/archive.go#L907-L916)
rejects the traversal fixture with `invalid entry name`. Accept this wording only
in the final `buildctl` error and only when it names the exact 64-parent archive
entry created by the test. A different invalid filename, an echoed phrase or a
later unrelated failure is insufficient. Runtime run
[`41769103223`](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/41769103223)
passed both container modes and the positive build on both architectures; it
rejected the traversal, preserved the sentinel and kept the daemon responsive,
but failed because the original diagnostic matcher did not recognize this
wording. Its workflow conclusion remains a failure.

## Running the lane

### Hosted zlib development package compatibility

The native inputs pin `zlib1g-dev` to the same version and architecture as
`zlib1g`. Some hosted Ubuntu images include older development headers even when
other packages are current. Updating only the runtime can make apt propose
removing those headers and dependent Python/MySQL development packages.

Run [`41777908155`](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/41777908155)
encountered this on AMD64 after the preceding PR CI had passed on another worker.
The installer correctly stopped at `--no-remove`, before compiling or executing
the candidate. This is not runtime acceptance. The matching header package is
now an explicit native root on both architectures, downloaded from the same
signed Ubuntu snapshot and checked by its locked hash. It joins the actual
installed-package inventory, notices and full native vulnerability scan.
Keep `--no-remove` and `--no-download`; do not work around a package conflict by
allowing removals or resolving an unpinned package from a live repository.

### Hosted glibc package compatibility

On hosted AMD64, the earlier glibc lock caused apt to propose removing
`libc6-i386` and four dependent packages. The installer stopped at `--no-remove`
before compilation in both
[run 44526011844](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/44526011844)
and [run 44580320708](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/44580320708).

The Ubuntu snapshot `20261118T000000Z` provides `libc6`, `libc6-dev` and
`libc-dev-bin` at `2.39-0ubuntu8.12` on AMD64 and ARM64. The AMD64 lock also
includes `libc6-i386` at that version because it requires the exact `libc6`
version. Canonical's signed package indexes match the sizes and SHA-256 values
of all 87 other package records. The locks retain `linux-libc-dev 6.8.0-149.149`,
its byte-level evidence and the finite reviewed header policy; the header package
was later refreshed to `6.8.0-151.151` from the same snapshot and then to
`6.8.0-155.155`, as described in the header security refreshes below.
[Canonical security notice](https://ubuntu.com/security/notices/USN-9065-1).

Keep `--no-download` and `--no-remove`. Accept the refresh after both hosted
architectures pass native installation, compilation and security checks on the
reviewed commit. Runtime and promotion still require their existing gates.

### Finite Linux header applicability

The [reviewed policy](../.github/oci-tools/header-disposition.json) binds a finite
set of 1063 observed CVEs (the original 385, a 45-ID extension, a 2-ID extension, a
106-ID extension, a 155-ID extension, a 42-ID extension, a 13-ID extension, a
100-ID extension, an 80-ID extension, a 5-ID extension, a 48-ID extension, a
6-ID extension, a 44-ID extension and a 32-ID extension)
to Ubuntu 24.04 `linux-libc-dev` version `6.8.0-163.163`
after the explicit input revalidation below, with separate amd64/arm64 archive
hashes, sizes, complete member inventories and
installed-file hashes. It is **inactive while `reviewed` is false**. It is not a
package-wide suppression or a claim that header files cannot contain vulnerable
inline code: for example, exported `linux/swab.h` contains inline operations.

The [per-ID evidence](../.github/oci-tools/header-cve-evidence.json) records official
Linux CNA source URLs, response hashes, affected paths and kernel fix references
for every observed ID. The determination rests on those specific vulnerable
implementations being absent from this userspace component. It relies on the
published affected-component metadata and reviewed patches; it is not a new audit
of all kernel code. The older [Canonical explanation](https://lists.ubuntu.com/archives/kernel-team/2024-February/148886.html)
provides context, not the verdict for newer CVEs.

The original 385 findings are declared as an explicit `base_review` unit beside
the extension batches, and the production loader now requires every record to
belong to exactly one reviewed unit, so an entry cannot be added without a
declared review basis. Every record must also enumerate at least one normal
affected path, and no such path may be an exported UAPI path or a packaged
header. `CVE-2026-80668` is the single reviewed exception: its patch only adds
`NF_CT_EXPECT_DEAD` inside an existing `__KERNEL__` branch, and the exact
exported header bytes are verified by the installed-file check.

The second extension reviewed the two HIGH advisories that reached the Ubuntu scanner
database after the 45-ID batch: `CVE-2026-99312`
([KVM x86 INIT MMU reset](https://www.cve.org/CVERecord?id=CVE-2026-99312), affected
`arch/x86/kvm/x86.c`) and `CVE-2026-99317`
([ALSA hwdep DSP load serialization](https://www.cve.org/CVERecord?id=CVE-2026-99317),
affected `include/sound/hwdep.h` and `sound/core/hwdep.c`). Both raw CNA records are
SHA-256 bound in the evidence file, and all eight referenced stable patches were
fetched and hashed. None of the affected paths is a packaged exported header in
either locked inventory, and no referenced patch changes `include/uapi` or
`arch/*/include/uapi`, so these are kernel-implementation defects absent from this
userspace component. The batch binds its own hosted gate artifacts, and any later
CNA, patch or package drift requires a fresh review.

One case, `CVE-2026-80668`, does touch an exported UAPI path. All five of its
pinned stable references have hashed patch entries, including the
[upstream patch](https://github.com/torvalds/linux/commit/b8b09dc2bf35a00d4e0556b5d6308c7b917ebda2)
and the [stable patch](https://github.com/gregkh/linux/commit/61ca26e1a45965590f7e477c4d6f711162642e1c);
each changes the same nine source paths and enumerates them in the evidence. They
add `NF_CT_EXPECT_DEAD` inside an existing `__KERNEL__` branch, alongside the actual
kernel timer/refcount/garbage-collection fix. The exported 4,588-byte header in
both locked packages has SHA-256
`f96c03a170825a42f0a417efe70d77f05dd4265d7855eb05ba8024a58cc938f8`;
it contains neither that branch marker nor that kernel-only flag. Both archive
and installed-byte checks verify this boundary. They do not infer that C headers
were unused by runc. The normal verbose build command and Go dependency evidence
retain the CGO input names/flags; libc, libseccomp and compiler inputs still have
their own full security checks.

Before installation, the inspector verifies the locked deb hash/size and records
all ar members, tar types, modes, owners, links, directories and control files.
These packages contain only `control`/`md5sums` metadata, no maintainer scripts,
and 990/962 regular data files with 53 directories per architecture. Any link,
special member, duplicate/non-normal path, executable payload or unexpected
control file fails. After installation, the complete `dpkg-query -L` membership,
file UID/GID, permissions, sizes and SHA-256 values must match. Every inventoried
directory, including the installation root, must also match its expected UID/GID
and mode. Component-wise no-follow
opens reject substituted parent directories and final symlinks.

The tested hosted images supplied five package-related paths with mode `0777`:
`/usr/share`, `/usr/share/doc`, `/usr/share/doc/linux-libc-dev`, and that package's
`changelog.Debian.gz` and `copyright`. The source lane restores only these exact
paths to their archived modes (`0755` directories, `0644` files), top-down, before
full installed-file verification. It requires the exact expected owners, types,
and either the documented starting mode or already-correct mode. The two notice
files must each have exactly one hard link and match their archived bytes.
It opens each path without following
symlinks, checks and changes the same descriptor with `fchmod`, and logs every
action including partial progress on failure. There is no recursive repair,
ownership change, or permission exception in the final verification.

After explicit policy review, each matching finding can receive a separate
`not_affected` assessment. A finding that later reports a non-empty
`FixedVersion` is not exempted and stays blocking until it is reviewed again. Raw Trivy JSON, severity counts and CycloneDX inputs
remain intact. Unknown CVEs, package/version/source/architecture drift, changed
bytes, missing receipts, and HIGH/CRITICAL findings on other native packages or
on binaries remain blocking. The exact package inventory must be in the finding's
own `os-pkgs` result with `Type: ubuntu`; an inventory in a different result cannot
authorize the disposition. A failed security gate cannot produce a candidate
bundle. The native dependency scan does not assess or clear the booted host
kernel; runtime and host-kernel review remain separate.

To reproduce an archive check without installing it, obtain the exact deb URL
from `native-<arch>.json`, verify its size/SHA-256, and call
`oci_header_disposition.inspect_deb(path, package)` with that lock entry.
Compare both returned inventories to `linux-libc-dev-archive-<arch>.json` and
`linux-libc-dev-files-<arch>.json`. On the disposable hosted worker, the normal
`native` action additionally performs the installed-file verification and saves
both receipts. Refreshing a public CNA URL may return revised content: a hash
change requires explicit review, never an automatic extension of this policy.

### Source and runtime execution

Pull requests touching this lane run source/unit/security qualification only.
When `locks_reviewed` is false, they instead run only nonprivileged dependency
preparation on a hosted worker and upload `oci-prepared-locks`. No native packages
are installed and no candidate is compiled or executed in that state. Review the
generated full graph, vendor hash and lock diff, then commit them with
`locks_reviewed=true` to admit source qualification. Preparation never changes
that flag itself. This also avoids large dependency caches on a developer's Mac.
Local lightweight contract checks are:

```sh
python3 scripts/build_oci_tools.py validate
python3 -m unittest discover -s tests -p test_oci_tools.py -v
```

After review of the recipe, source locks and the source-stage results, a maintainer
may dispatch `oci-tool-qualification.yml` on that exact branch/commit, with
`qualify_runtime=true` and `reviewed_commit` set to the full 40-character commit.
The workflow and Python gate both reject a different commit or event. No scheduled
or pull-request event enables privileged candidate execution. The source and
security checks rerun before the privileged jobs; an earlier success is not
substituted for the dispatched commit.

For the initial rollout, a new workflow may need to be merged onto the default
branch before manual dispatch is available. GitHub's
[manual execution documentation](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)
requires default-branch presence. A successful source-only bootstrap merge is
not runtime acceptance: privileged execution stays disabled by default. Review
the resulting full merged commit, then authorize and dispatch that exact commit;
the fresh source/security and candidate-hash checks still apply. Do not weaken
the event, commit or artifact gates to work around workflow registration.

Candidate tarballs expire after seven days; evidence expires after fourteen.
Download necessary review evidence before expiry. Both successful and failed
source jobs upload the available reports. No publication permission or registry
credential is requested by this workflow.

## Pending OpenTelemetry security refresh

The source candidate uses Go 1.27.5 and OpenTelemetry 1.48.0 to address
[GHSA-49pp-h3pg-v763](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-49pp-h3pg-v763),
[GHSA-fjhj-hvgg-j937](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-fjhj-hvgg-j937)
and [GHSA-g3pw-h497-xqr9](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-g3pw-h497-xqr9).
The BuildKit lock digests, module inventory and vendor digest were regenerated
from the pinned upstream tree with Go 1.27.5. The candidate keeps the
`victron.security.2` identity, and old binary receipts cannot qualify these new
module inputs. A fresh hosted preparation and native build/security qualification
remain required; an unreviewed candidate still selects preparation only, and
regression tests reject native/build/scan/bundle operations while
`locks_reviewed=false`.

The accepted builder, promotion records, runtime image pins and cluster routing
remain the retained operational inputs. The adopted full graphs and vendor hashes must now be rechecked against the
actual new source during both native architecture builds and security scans.
Publication, image assembly, nonroot smoke, cold/warm resource observations and
runtime promotion require their own fresh receipts. A changed source hash or a
successful lock-preparation job is not evidence that those later gates passed.

## Patched userspace header input

The native closure now pins published Ubuntu `linux-libc-dev` 6.8.0-149.149 on
both AMD64 and ARM64. The previous exact source scan reported 233 additional
HIGH/CRITICAL kernel-package findings with this published fixed version.
Both official archive checksums and the unchanged snapshot downloader were
verified before choosing the patched input; no other native package, snapshot,
origin, installation constraint or scanner rule changes.

The 12 common exported-header deltas were reviewed as declarations,
structs/unions, enums/constants, comments and include order, with no added kernel
implementation or inline function bodies. These are real input changes, so no
byte/ABI equivalence is claimed. The original 385 finite per-CVE records and
reasons remain immutable; the exported conntrack boundary remains identical.
The source-bound policy records the input revalidation and adds zero new
non-applicability entries. Actual fresh native builds, binary/source/library
scans and runtime checks remain required. This changes compiler input packages,
not the running host kernel, and makes no claim that a host kernel was patched.

For the Cgo-enabled runc build, the helper creates a new private 0700 `GOCACHE`
under the owned stage and refuses an existing path before running any Go command.
Its provenance binds that fresh cache to the native-input manifest hash.
`setup-go` cache restoration remains disabled; ambient compiled Cgo objects from
an older header/library closure cannot qualify the new input. This does not
change the separate module checksum/verification requirements.

## Second header security refresh: 6.8.0-151.151

The native closure now pins published Ubuntu `linux-libc-dev` 6.8.0-151.151 on both
AMD64 and ARM64 from the unchanged snapshot `20261118T000000Z`. The previous exact
source scan reported 137 HIGH/CRITICAL findings on `linux-libc-dev 6.8.0-149.149`
whose published fixed version is `6.8.0-151.151`; every other native finding is an
unfixed kernel advisory already covered by the finite reviewed policy. The package
files exist at both the snapshot and the official archive with identical checksums,
so the downloader and its origins were unchanged at that refresh.

Both common exported-header deltas (`usr/include/linux/nexthop.h`,
`usr/include/linux/pci_regs.h`) were reviewed as declarations, structs/unions,
enums/constants, comments and include order, with no added kernel implementation or
inline function bodies; the changelog file also changed. The full package file and
archive inventories were regenerated from the verified `.deb` inputs and the 748
finite CNA records, their reasons and the exact exported conntrack boundary are
retained byte-for-byte. The reviewed bindings, archive hashes and per-CVE review
batches now name the new package; no vulnerability was suppressed and no new
non-applicability entry was added. This changes compiler input packages, not the
booted host kernel, and makes no claim that a host kernel was patched.

After that pin, the remaining blocking report was the 106 HIGH/CRITICAL kernel
advisories with no published fix, none of which the previous finite policy had
reviewed. Their CVEProject CNA records were fetched and SHA-256 bound, every
programFile was compared with both locked package inventories, and all 720
directly referenced stable patch files were fetched, hashed and checked for
exported UAPI changes. No record names a packaged exported header and no patch
touches `include/uapi` or an architecture UAPI path, so the third review batch
adds these 106 finite dispositions with no other policy change.

A later Ubuntu scanner database refresh added 155 further HIGH/CRITICAL kernel
advisories to the same `6.8.0-151.151` package, none of them with a published
fixed version and none of them covered by the three earlier batches. Ubuntu 24.04
`noble-updates` and `noble-security` still publish `6.8.0-151.151` as the newest
`linux-libc-dev`, so no package pin can clear them. Their CVEProject CNA records
were fetched and SHA-256 bound, every programFile was compared with both locked
package inventories, and all 973 unique directly referenced stable patch files
were fetched, hashed and checked for exported UAPI changes. Each of those patches
enumerates at least one normal source path (1210 path entries in total). The
production evidence loader rejects any patch with a missing, empty, repeated or
non-normal path list before a finding can be classified, and the batch validator
then applies the UAPI check. No record names a packaged exported
header and no patch touches `include/uapi` or an architecture UAPI path, so the
fourth review batch adds these 155 finite dispositions, bound to the hosted
gate artifacts of OCI native Trivy run 47008848273 on commit `56c4606`, with no
other policy change.

Another scanner database refresh added 42 further HIGH/CRITICAL kernel advisories
(4 CRITICAL, 38 HIGH) to the same `6.8.0-151.151` package, published on
2026-11-30, again with no fixed version: 37 are still `needs-triage` and 5 are
`needed` in the Ubuntu tracker, and `noble-updates`/`noble-security` publish no
newer `linux-libc-dev`, so no package pin can clear them. Their CVEProject CNA
records were fetched and SHA-256 bound, every programFile was compared with both
locked package inventories, and all 290 unique directly referenced stable patch
files were fetched, hashed and checked for exported UAPI changes. No record names
a packaged exported header and no patch touches `include/uapi` or an architecture
UAPI path, so the fifth review batch adds these 42 finite dispositions, bound to
the hosted gate artifacts of OCI native Trivy run 47209702777, with no other
policy change.

A sixth batch reviewed the 13 HIGH advisories published on 2026-12-03 for the
same `6.8.0-151.151` package, again with no fixed version. Each raw CNA record
was SHA-256 bound, every programFile was compared with both locked
inventories, and all 74 referenced stable patches were fetched, hashed and
checked for exported UAPI changes. No record names a packaged exported header
and no patch touches `include/uapi` or an architecture UAPI path, so these 13
finite dispositions are bound to the hosted gate artifacts of OCI native Trivy
run 47512458631, with no other policy change.

A seventh batch reviewed the 100 HIGH/CRITICAL kernel advisories (9 CRITICAL, 91
HIGH) that the pinned scanner database reports for the same `6.8.0-151.151`
package, with CNA publication dates from 2026-11-10 to 2026-12-03. Ubuntu 24.04
`noble-security` now publishes `linux-libc-dev 6.8.0-155.155`, but the Ubuntu
security tracker still marks the noble `linux` source package `Vulnerable` for
every one of these advisories, so no newer package is a fixed version and no
package pin can clear them. Their CVEProject CNA records were fetched and
SHA-256 bound, every programFile was compared with both locked package
inventories, and all 599 referenced stable patch files were fetched, hashed and
checked for exported UAPI changes. No record names a packaged exported header
and no patch touches `include/uapi` or an architecture UAPI path, so the seventh
review batch adds these 100 finite dispositions, bound to the hosted gate
artifacts of OCI native Trivy run 48425497230 on commit `a01780f`, with no
other change to the package, snapshot or scanner rule.

An eighth batch reviewed the 80 HIGH/CRITICAL advisories (2 CRITICAL, 78 HIGH) that the
refreshed pinned scanner database (updated 2026-12-11T19:05Z, next update
2026-12-12T19:05Z) newly reports for the same `6.8.0-151.151` package, with CNA
publication dates from 2026-11-28 to 2026-12-11. Ubuntu still publishes no fixed
`linux-libc-dev` for these advisories. Their CVEProject CNA records were fetched and
SHA-256 bound, every programFile was compared with both locked package inventories,
and all 411 referenced stable patch files were fetched, hashed and checked for
exported UAPI changes. No record names a packaged exported header and no patch
touches `include/uapi` or an architecture UAPI path, so these 80 finite dispositions
are bound to the hosted gate artifacts of the native Trivy run that first reported
them, with no other policy change.

The same database refresh published `6.8.0-155.155` as the fixed version for six
of those 80 advisories, so the package refresh below installs that revision and
those six findings disappear. The other 74 remain unfixed kernel advisories and
stay covered by the finite policy.

## Third header security refresh: 6.8.0-155.155

The refreshed scanner database reported `linux-libc-dev 6.8.0-155.155` as the fixed
version for six reviewed advisories, and glibc `2.39-0ubuntu8.13` as the fixed
version for `CVE-2026-136270` on `libc6`, `libc6-dev`, `libc-dev-bin` and
`libc6-i386`. The gate keeps fixed-version findings blocking, so the native
closure moved to snapshot `20261211T000000Z`, which publishes both revisions.

Only the intended records changed: the four glibc packages on AMD64 and three on
ARM64 moved to `2.39-0ubuntu8.13`, and `linux-libc-dev` moved to `6.8.0-155.155`
on both architectures. Every other locked record was re-downloaded from the new
snapshot and confirmed byte-identical, so the snapshot move cannot swap an
unrelated input. The header package inventories were regenerated from the
verified `.deb` files: both architectures keep 990/962 regular data files, and the
only changed member is the packaged Debian changelog. No exported header bytes
moved between `6.8.0-151.151` and `6.8.0-155.155`, so the 928 finite dispositions,
their review units and the exported conntrack boundary carry over unchanged; the
input revalidation records the empty exported-header diff and names the eighth
batch. No vulnerability was suppressed and no scanner rule changed.

Fresh hosted native installation, compilation, binary/source/native scans and
runtime qualification remain required for the new input closure.

## Fourth scanner database refresh: 2026-12-14

The pinned scanner dump moved to `sha256:a4a80585aeac24de362ea8f7fe2e8a79c148bf5582cabccd97d46e04ac1788f5`
(downloaded `trivy.db` `57e6caa9dbfd6b5c7798539d93dd685660978f8952a08fa71ef52f3df7dc5033`,
published 2026-12-14T19:30:08Z, next update 2026-12-15T19:30:08Z). It reports five
HIGH/CRITICAL Xen advisories for the unchanged `linux-libc-dev 6.8.0-155.155`
package, all with no fixed version, so the native gate refused the run
(OCI native Trivy run 49401499035, both architectures, the same five IDs):

| Advisory | Severity | CVEProject CNA record SHA-256 | CNA `programFiles` |
| --- | --- | --- | --- |
| `CVE-2026-145923` | HIGH | `fddf76779e06588106aa7d61eb39e203474904dba9d992241d692a2d9e92e166` | `drivers/xen/events/events_base.c` |
| `CVE-2026-145924` | CRITICAL | `8a6e45026daaddee7f7e06c512eec0fb4894021bb1a1e903940a5fef3e0a97a4` | `drivers/xen/xen-pciback/conf_space.c` |
| `CVE-2026-145925` | HIGH | `8069f87f6327defa49d3485a05707b39c8d1cfc7491c4975ea2b542aa3598ae3` | `drivers/net/xen-netback/common.h`, `interface.c`, `netback.c` |
| `CVE-2026-145926` | HIGH | `fa5713e3e175e760edc5b0c35e572a47453b18c4adc6ed13e660884984d4d24e` | `drivers/net/xen-netback/hash.c`, `interface.c` |
| `CVE-2026-145927` | HIGH | `a8e419ecaf65af85b813c2b10be514729345c1d3bacb32350bf68f451a6a9256` | `drivers/block/xen-blkback/xenbus.c` |

Every CNA record was fetched from the CVEProject list and SHA-256 bound, and all 30
referenced stable patches (six per advisory) were fetched from the `gregkh/linux`
mirror with their own URLs, SHA-256 digests and enumerated path lists in the
[per-ID evidence](../.github/oci-tools/header-cve-evidence.json). Neither the
`programFiles` paths nor the patched paths appear in the locked `linux-libc-dev`
inventory of either architecture (990 regular data files on amd64, 962 on arm64):
the affected implementations are Xen backend and event-channel driver source that
this userspace package does not ship, and the two `.h` entries above are
driver-internal headers under `drivers/`, not exported `include/uapi` interfaces. No
referenced patch touches `include/uapi` or an architecture UAPI path, so none of the
five changes an exported header.

The ninth review batch therefore adds these five finite dispositions, bound to the
gate evidence of that run: `oci-source-evidence-amd64` (artifact 16813626786,
`output/evidence/security/gate.json`
`9a1bad0b26a641fe3bd9e68497a1985cdeefd3240272137b8d727c55a1c6fa7d`, `native-trivy.json`
`8e6390b1fa2d4bf110f16d16ff56c116d2bd041c7d36b4f8bac178ee48b26ea0`) and
`oci-source-evidence-arm64` (artifact 16813422139, `gate.json`
`51b0a8f4e024dd9c220fa4200bdc0cd1664d8748b281c25c50702055f4a45aa4`, `native-trivy.json`
`ed69f2282f28b749ffe4af55f107f7be8fd742a99cafe0d02fd34c9a56e9e076`). The package, its
inventories, the snapshot and the scanner rules are unchanged; no finding was
suppressed. The same refresh **dropped `CVE-2026-98890`** (HIGH), which the previous
dump reported for this package: the new dump no longer lists it, so it left the
observed set and its disposition is no longer counted.

Scan the package inventory, not an SBOM purl. Ubuntu kernel advisories are keyed on
the `linux` source package, while the exported-header component is the binary
`linux-libc-dev` package, so an SBOM comparison that pairs a `linux-libc-dev` purl
with these advisories finds none of them and under-reports exactly the class of
finding this lane has to clear. The authority for what the gate sees is the native
Trivy scan of the installed package inventory: the five advisories above appear in
that scan on both architectures and are absent from a purl-only view.

## Fifth scanner database refresh: 2026-12-17

The pinned scanner dump moved to `sha256:563cebbf4e99aefc61fbf663a645765686919bb2eaa9b141830d13ec1be2830e`
(downloaded `trivy.db` `d563217f3507c7eeb92b7c56ea3a55543e6da4bbd9d43f4b6d872feb88cc9e0e`,
published 2026-12-17T19:10:02Z, next update 2026-12-18T19:10:02Z). It reports 48
HIGH/CRITICAL Linux kernel advisories for the unchanged `linux-libc-dev 6.8.0-155.155`
package, every one with no fixed version, so the native gate refused the run
(OCI native Trivy run 50158617780, both architectures, the same 48 IDs):

| Advisory | Severity | CVEProject CNA record SHA-256 | CNA `programFiles` |
| --- | --- | --- | --- |
| `CVE-2026-145930` | HIGH | `70441cd3eb371679cd51dc0cf822a85787b682df785b092e48e8708944259135` | `net/tls/tls_sw.c` |
| `CVE-2026-145931` | HIGH | `d007540ad3bd25972e2be5df9c1f9d9d12cdaaf95e1e482e6b38d1c50bc834f6` | `fs/ntfs3/attrib.c` |
| `CVE-2026-145951` | HIGH | `07c120072265e6d6b9df24ea42e93003be3f28fa3ab87a28aef847dc3c19d026` | `net/ipv4/udp_offload.c` |
| `CVE-2026-145964` | HIGH | `d5bfee1700efd72d3dc1ef2114acf36231c3bc3232af67e5f57b73d811da47cf` | `fs/9p/vfs_inode_dotl.c` |
| `CVE-2026-145992` | HIGH | `02d56374ed197a0e9b5fe8e512b1d7f96f8e6eb6542bb063b6ee08df6eafcd46` | `drivers/usb/renesas_usbhs/mod_host.c` |
| `CVE-2026-145997` | HIGH | `983d61642929c012ef67f42c160b0a4ed5b73feb85653f806eeaadd413444507` | `drivers/usb/dwc2/hcd.c` |
| `CVE-2026-146010` | HIGH | `40879e106a03b6b8b0e24bc00a12a969a5ab5eb4e76bfaa8c58f7137802a044a` | `net/mptcp/subflow.c` |
| `CVE-2026-146014` | HIGH | `ad3567befdab01345f4792a172f8b28aafe28b49361b5d659df97dc41b9b708e` | `net/mptcp/protocol.c` |
| `CVE-2026-146025` | HIGH | `6e926974be9ba88b7d5fa61dcb1c6af87430f4f2998ac7d5291737067e14a966` | `drivers/target/iscsi/iscsi_target.c`, `drivers/target/iscsi/iscsi_target_erl0.c`, `drivers/target/iscsi/iscsi_target_erl0.h`, `drivers/target/iscsi/iscsi_target_login.c`, `include/target/iscsi/iscsi_target_core.h` |
| `CVE-2026-146027` | HIGH | `e0132ac527f931b97624b877467ef9763ab9e47964c3dbfebb04da6886506a8c` | `include/net/xfrm.h`, `net/xfrm/xfrm_compat.c`, `net/xfrm/xfrm_state.c` |
| `CVE-2026-146036` | HIGH | `7dd6a6b7f268bd0e82f2c090096e6d2cee93e8f46962d82f08d0b52e4ba80515` | `net/core/skbuff.c` |
| `CVE-2026-146038` | HIGH | `46dad094163a23b121539724a2a8387dc1e2b8b01acac5b222d12fe7c7d42641` | `include/linux/skbuff_ref.h`, `net/core/skbuff.c` |
| `CVE-2026-146050` | HIGH | `b482a5bb481fa9e4e23bbaf686b0872553460eb07503974e7a80d00dfc6cdf5d` | `drivers/target/target_core_sbc.c` |
| `CVE-2026-146062` | HIGH | `3c19100ba22640f25f789909df33049ecc8879a11207825b3612ab2e798e6e9f` | `drivers/firewire/core-topology.c` |
| `CVE-2026-146063` | HIGH | `94d18bb5915b9646b97f72ac04c9b742dbcf9c7f9325d32e51cd05c47aa37e17` | `include/linux/bpf_lsm.h`, `kernel/bpf/bpf_inode_storage.c`, `security/bpf/hooks.c` |
| `CVE-2026-146079` | HIGH | `d6f9e05c1bffe9291ca5ea2a95fdcd59dd9ddae0365e167a90de77b8caaf7848` | `drivers/gpu/drm/xe/xe_guc_submit.c` |
| `CVE-2026-146082` | HIGH | `ddfa6efebd1e0d6e27dc9667f80aaddf316c677d7d172407788511b2bb6c03f6` | `drivers/gpu/drm/xe/xe_migrate.c` |
| `CVE-2026-146083` | HIGH | `357096480b184d2d9297ffe356622bd1159af07d88e09733aa528a09f9bf9fd3` | `net/core/dev.c` |
| `CVE-2026-146090` | HIGH | `a8056dbe9b363cd3fe402937d8e79b90a3afaddf4b4610a750f53de7f5011fb6` | `net/tipc/link.c` |
| `CVE-2026-146105` | HIGH | `2c80164ee607b7960be9645a0bb9175bfd0d11c542edd1141534623f269a20bf` | `drivers/nvme/host/auth.c` |
| `CVE-2026-146107` | HIGH | `bba875fb8bbc84301c3d683f29d92755b764bf6f8e73916da38fef55a43edc66` | `drivers/nvme/target/fc.c` |
| `CVE-2026-146116` | HIGH | `47d36ce2239b8e8b1e27ec99a97a0ab3911e738f310e8e19d4d950d57627befb` | `net/xfrm/xfrm_device.c`, `net/xfrm/xfrm_state.c` |
| `CVE-2026-146117` | HIGH | `603bc6b8fa07b518d61a9df5524ec4a8a0540f0b3b30e3bb80d92908931eb7bd` | `include/net/xfrm.h`, `net/xfrm/xfrm_state.c` |
| `CVE-2026-146123` | HIGH | `417e1a696ccf07533986e3044f39f0fb099c43338090e117801c2508ae42b161` | `fs/ext4/file.c` |
| `CVE-2026-146131` | HIGH | `1af4440d7e16532f5f55934552ac271930f314e78982055ff126e1c2ad457165` | `net/mac802154/scan.c` |
| `CVE-2026-146132` | HIGH | `18f0c4d54fc2e9dd412c2363eb8b136a5431bfad6a79cebde1a4b3a88e98328c` | `net/mac802154/scan.c` |
| `CVE-2026-146140` | HIGH | `89503960057ead790ef512e7beb473ff84bde2fac3717942e45ee6a737d4b99b` | `net/bluetooth/rfcomm/sock.c` |
| `CVE-2026-146141` | HIGH | `46b3fe35f23cc95c10eba09d104918ce4c49590eea4643f6ceff9059df1d770c` | `net/bluetooth/rfcomm/tty.c` |
| `CVE-2026-146151` | HIGH | `a39b5fe5edad5986b0c9fee10550d694a86058e784974437ae0e01eb71386e90` | `net/xfrm/xfrm_policy.c`, `net/xfrm/xfrm_state.c` |
| `CVE-2026-146152` | HIGH | `0526269f16f2b7be4bf3ab0959bbf862ca5d6afc01b9115a66758ef2f27fba89` | `net/xfrm/xfrm_policy.c` |
| `CVE-2026-146153` | HIGH | `9c888cc655a802bcf420670854bfbe50d4b1d0d676667845175d95d885510835` | `net/xfrm/xfrm_user.c` |
| `CVE-2026-146163` | HIGH | `123f9065092da36c0a0dd524fc6c98b542b11161adff8d108d3cbbe6233c34bc` | `net/mptcp/protocol.c`, `net/mptcp/protocol.h`, `net/mptcp/subflow.c` |
| `CVE-2026-146166` | HIGH | `e7046a7ce10f7078e9966e88210591307d8603ced003fe6b4586282b6ad24c96` | `net/ipv4/inet_connection_sock.c` |
| `CVE-2026-146167` | HIGH | `47c103fc198417416227c8ee8119eda1f036bdd5de8b8c2fe28f6a3102effc16` | `net/ipv4/inet_timewait_sock.c` |
| `CVE-2026-146174` | HIGH | `a31158037e37365d33635a5faba69961b7aeab1da5f0adbd613dbc86fc4dddb7` | `drivers/usb/usbip/vhci_rx.c` |
| `CVE-2026-146177` | CRITICAL | `0949d2ae497b71611371597bf5b20b902f35f1fbc9249163b996504edb2a707c` | `net/core/skbuff.c` |
| `CVE-2026-146178` | HIGH | `f244a8f7d49f7867e49053e4912678a3322516ab4112637f8f16ac281b87777d` | `net/core/skbuff.c` |
| `CVE-2026-146180` | HIGH | `29dc871a0bc3104065dd2bff3b65e4f7a76f11507ff984b0da8636854747caf1` | `include/linux/migrate.h`, `mm/migrate_device.c` |
| `CVE-2026-146195` | HIGH | `e5a16a7e85ef168c7f99de17cf99088a088b42f3046555530c0fc281f19033e4` | `mm/hugetlb.c` |
| `CVE-2026-146197` | HIGH | `f35150650b2bd591df8e23419cd997218a9b80c031a7ec0537feb8073cc1c41f` | `fs/hugetlbfs/inode.c` |
| `CVE-2026-146199` | HIGH | `8888b8b4c62a59d296931a61590cabcd2e97de8bade413d0e65789387c4b8a5a` | `kernel/fork.c` |
| `CVE-2026-146206` | HIGH | `be070f4b31f92b6a6ebdb8600154d5520885e647c8774ea8e2007d4fe14446ce` | `net/openvswitch/actions.c` |
| `CVE-2026-146209` | HIGH | `a725cc45c623ed33659f905a8dbc118dd177a7088fbe21d2445e8ffe0f0fe530` | `net/key/af_key.c` |
| `CVE-2026-146212` | HIGH | `ec1144ee6351c8d1001e0aeb06c4c675c3b3a5fc8b81a6b945e0a79d1d4b6f6e` | `drivers/nvme/target/zns.c` |
| `CVE-2026-146213` | HIGH | `b008c52581c2292b1cab369ab7502d767d27f443e5b8fddc01dfa424b2ca3ad4` | `drivers/nvme/target/tcp.c` |
| `CVE-2026-146224` | HIGH | `d6e46f94613bffcf780159b2a97037273361b34501e7a805387941d3b07ecde9` | `arch/arm64/kvm/vgic/vgic.c` |
| `CVE-2026-146226` | HIGH | `ed6f622e4c8624bc675409752c5d83d9f76640ba481b0900c4cac7d4fa70339b` | `drivers/irqchip/irq-gic-v3-its.c` |
| `CVE-2026-146227` | HIGH | `6005e589be86e570109af1cb7c6513092ef247876a20c1be8ea2de315ccf1813` | `arch/arm64/kvm/vgic/vgic-its.c` |

Every CNA record was fetched from the CVEProject list and SHA-256 bound, and all 232
referenced stable patches were fetched from the `gregkh/linux` mirror with their own
URLs, SHA-256 digests and enumerated path lists in the
[per-ID evidence](../.github/oci-tools/header-cve-evidence.json). Neither the
`programFiles` paths nor the patched paths appear in the locked `linux-libc-dev`
inventory of either architecture (990 regular data files on amd64, 962 on arm64):
every affected implementation is kernel source this userspace package does not ship.
No referenced patch touches `include/uapi` or an architecture UAPI path, so none of
the 48 changes an exported header, and no header byte moved between the fourth
refresh and this one.

The tenth review batch therefore adds these 48 finite dispositions, bound to the gate
evidence of that run: `oci-source-evidence-amd64` (artifact 17167235412, `gate.json`
`e18d7ddc68e35d826bea6961c880eefe34b658a9fde09a781b74a6a2dace64c0`, `native-trivy.json` `cf3717e3181a807ff9ec68af1d183aedf69d6b474cd01a670ee556e7ef380937`) and `oci-source-evidence-arm64`
(artifact 17166998658, `gate.json` `9d377ea6e02094036f93ca3e64442db1c5b42253786192e70759b919ce21f368`, `native-trivy.json`
`004d6f6e08fbb0feaa6cb32278d723dc26d88d3de569d911b34dec5ddd51a9a2`). The package, its inventories, the snapshot and the scanner rules
are unchanged; no finding was suppressed and no package version was changed.

Every entry in this batch states the date it must be re-reviewed by, `2027-03-17`, and
the loader now refuses a disposition whose date has arrived or is within fourteen days
of arriving, along with one dated beyond a two-year cap as a permanent waiver with a
date attached. A batch with no expiry is the same failure as a pinned dump with no
review deadline, with better manners: the reason this refresh exists is that a five-day
deadline lapsed and reddened every pull request in the repository. The entries reviewed
before this rule carry no date and are still held by the run-level review above; the
next batch after this one starts with the mechanism already in place.

The runner-image lane is **not** covered by this batch and must not be read as covered:
it carries its own finite per-CVE advisory map for the headers in its own image, and a
later scan of that image against a dump containing these 48 needs its own reviewed
additions there.

The same dump also **promoted two `golang.org/x/net` advisories from UNKNOWN to HIGH**
for the component module graphs: `CVE-2026-97044` and `CVE-2026-97047`, both fixed in
`0.64.0`, against `v0.59.0` in the buildkit graph and `v0.55.0` in the runc graph.
They carry a fixed version, so the header disposition cannot cover them and they are
not suppressed. The shipped binaries do not link that module - four other `x/net`
HIGHs were already HIGH under the previous dump and the binary gate passes on them -
so they do not block this refresh, and they are recorded here as a dependency update
to take rather than a finding to exempt.

The fourth refresh also dropped `CVE-2026-98890` from the observed set; this dump
removes nothing: every advisory the previous database reported is still reported.

## Sixth scanner database refresh: 2026-12-23

The review deadline of the 2026-12-20 dump — `NextUpdate` plus the seven-day horizon,
with the five-day lead — fell on 2026-12-28T13:09Z, so `build_oci_tools.py validate`
began refusing **every** tree carrying that lock at 2026-12-23T13:09Z. A red that
trips on a calendar rather than on a change stops every pull request in the repository,
including ones that never touch this lane, which is why the refresh is staged as its
own change: pin first, then let the lane measure what the new dump reports.

The pinned dump moved to
`sha256:6739084145db81dc3cdaafe58ffabaa4792f7e1db6e5c21f58c65111c6c50664`
(downloaded `trivy.db` `c3bc8083e725762978768d10ad632162ddec673b77f76b210dc241a851835e57`,
published 2026-12-23T13:12:32Z, next update 2026-12-24T13:12:32Z), and both native
lanes scanned with it: OCI native qualification
[`51365948245`](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/51365948245),
`Native source and security (amd64)` and `(arm64)`, each downloading that digest and
running with `--skip-db-update`.

Neither architecture reported a HIGH or CRITICAL advisory the reviewed set does not
already cover for the unchanged packages, so this refresh adds **no new dispositions,
no waiver and no batch**: the 987 reviewed CNA records across eleven batches stand
unchanged, and nothing is suppressed that was not dispositioned before. The two
`golang.org/x/net` advisories the 2026-12-17 dump promoted remain a dependency update
to take, not a finding to exempt, and are untouched by this database.

The next review deadline is 2026-12-31T13:12Z, and the warning band opens on
2026-12-26T13:12Z.

## Seventh scanner database refresh: 2026-12-26

The review deadline of the 2026-12-23 dump — `NextUpdate` plus the seven-day horizon,
with the five-day lead — fell on 2026-12-31T13:12Z, so `build_oci_tools.py validate`
began refusing every tree carrying that lock at 2026-12-26T13:12Z. The pinned dump
moved to
`sha256:a75e56e7065ff83503986f9c006b777d2ab9d6acbdc9826d6f6ead06622bd378`
(downloaded `trivy.db` `c4d7be53b0e10d19462f551b1b2517e8c389dbb6c956ecb6967800571a65ad35`,
published 2026-12-26T19:10:49Z, next update 2026-12-27T19:10:49Z). The next review
deadline is 2027-01-03T19:10Z, and the warning band opens on 2026-12-29T19:10Z.

The new dump reported 313 reviewed advisories as fixed in `linux-libc-dev
6.8.0-163.163` and glibc `2.39-0ubuntu8.14`, and added 44 new HIGH/CRITICAL kernel
advisories (4 CRITICAL, 40 HIGH) with no published fix for the locked package. The
gate keeps fixed-version findings blocking, so the native closure moved to snapshot
`20261226T000000Z` and the header package to `6.8.0-163.163`; the 44 new advisories
are the twelfth review batch below.

## Fourth header security refresh: 6.8.0-163.163

The 2026-12-26 scanner database reported `linux-libc-dev 6.8.0-163.163` as the fixed
version for 313 reviewed advisories, and glibc `2.39-0ubuntu8.14` as the fixed
version for the glibc advisories. The gate keeps fixed-version findings blocking, so
the native closure moved to snapshot `20261226T000000Z`, which publishes both
revisions.

Only the intended records changed: `libc-dev-bin`, `libc6`, `libc6-dev` and
`libc6-i386` on AMD64 and `libc-dev-bin`, `libc6` and `libc6-dev` on ARM64 moved to
`2.39-0ubuntu8.14`, and `linux-libc-dev` moved to `6.8.0-163.163` on both
architectures. Every other locked record was re-downloaded from the new snapshot and
confirmed byte-identical, so the snapshot move cannot swap an unrelated input. The
header package inventories were regenerated from the verified `.deb` files: both
architectures keep 990/962 regular data files, with no header added or removed. Four
exported headers changed identically on both architectures (`linux/bpf.h`,
`linux/firewire-cdev.h`, `linux/iommufd.h`, `linux/pci_regs.h`) and the amd64-only
`x86_64-linux-gnu/asm/kvm_para.h` changed; the exported conntrack boundary is
unchanged. The 987 finite dispositions, their review units and reasons carry over
unchanged; the input revalidation records the exported-header delta and names the
twelfth batch. No vulnerability was suppressed and no scanner rule changed.

Fresh hosted native installation, compilation, binary/source/native scans and
runtime qualification remain required for the new input closure.

## Twelfth review batch: 44 advisories

The 2026-12-26 scanner database adds 44 HIGH/CRITICAL kernel advisories (4 CRITICAL,
40 HIGH) for `linux-libc-dev 6.8.0-163.163`, none with a published fixed version.
Their CVEProject CNA records were fetched and SHA-256 bound, every programFile was
compared with both locked package inventories, and all 216 referenced stable patch
files were fetched, hashed and checked for exported UAPI changes. No record names a
packaged exported header and no patch touches `include/uapi` or an architecture UAPI
path, so the twelfth review batch adds these 44 finite dispositions, bound to the
hosted gate artifacts of OCI native Trivy run 52023566061 on commit `315fb266`, with
`review_due` 2027-03-26. The finite policy grows from 987 to 1031.



## Eighth scanner database refresh: 2026-12-29

The pinned dump moved to `sha256:7155850a6830be335cd4ef6e9dfdd9e6c76001415cdca0c462a4681208355b36`
(downloaded `trivy.db` `65d94bc47631b45c41782598d1e67e0122a87202244307d2031dc10524c4f2c3`,
published 2026-12-29T13:11:29Z, next update 2026-12-30T13:11:29Z). The scheduled
scanner-database-refresh workflow scanned the locked native closure on amd64 under
the old and the new database with `--skip-db-update` (run
[`52557731530`](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/52557731530)).
The candidate adds 32 HIGH/CRITICAL findings for `linux-libc-dev 6.8.0-163.163`,
all without a published fix, and it publishes no fixed header package revision: the
package, its inventories and the native closure stay unchanged. The next review
deadline is 2027-01-06T13:11Z, and the warning band opens on 2026-12-31T13:11Z.

## Thirteenth review batch: 32 advisories

The 2026-12-29 scanner database adds 32 HIGH kernel advisories for
`linux-libc-dev 6.8.0-163.163`, none with a published fixed version. Their
CVEProject CNA records were fetched and SHA-256 bound, every programFile was
compared with both locked package inventories, and all 144 referenced stable patch
files were fetched, hashed and checked for exported UAPI changes. No record names a
packaged exported header and no patch touches `include/uapi` or an architecture UAPI
path, so the thirteenth review batch adds these 32 finite dispositions, bound to
the hosted gate evidence of OCI native qualification run 52766909917 on commit
`36042413`, with `review_due` 2027-03-30. The finite policy grows from 1031 to
1063.

## Ninth scanner database refresh: 2026-12-31

The previous pin's review deadline was 2027-01-06T13:11Z. The pinned scanner database moved from `sha256:7155850a6830be335cd4ef6e9dfdd9e6c76001415cdca0c462a4681208355b36` (`trivy.db` `65d94bc47631b45c41782598d1e67e0122a87202244307d2031dc10524c4f2c3`, published 2026-12-29T13:11:29.613541533Z, next update 2026-12-30T13:11:29.613541102Z) to `sha256:29f8f63ce59dc4de4f49908dba808b1321ed9a61616200b20e5fc9897fe9fb83` (`trivy.db` `8fc6aee6ac06632189d18e6b1a30ded7aec23b5baca0c7223c8a9976ed11a135`, published 2026-12-31T07:08:14.143578721Z, next update 2027-01-01T07:08:14.1435781Z). The scheduled scanner-database refresh workflow ([run](https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/53162443446)) scanned the locked native closure on amd64 under both databases with `--skip-db-update` and diffed the findings.

The candidate adds and removes no finding; it adds no HIGH or CRITICAL finding the reviewed set does not already cover, so no disposition, waiver or batch is added and the reviewed CNA records stand unchanged. The next review deadline is 2027-01-08T07:08Z, and the warning band opens on 2027-01-02T07:08Z.

## Native closure re-lock for the refreshed ARM64 hosted image

The `ubuntu-24.04-arm` image built on 2026-12-07 began preinstalling
`libmysqlclient-dev` and `libzstd-dev`. `libzstd-dev` requires `libzstd1` at
exactly its own version, and the image's copy names the security revision
`1.5.5+dfsg2-2ubuntu0.1` that was published after the `20261118T000000Z`
snapshot. The locked closure still named `1.5.5+dfsg2-2build1.1`, so apt planned
a downgrade and the removal of the two development packages that require the
newer runtime. The installer stopped at `--no-remove` before compiling anything,
as designed: `E: Packages need to be removed but remove is disabled.`

`--no-remove` and `--no-download` stay. Instead the execution input was reviewed
against the image that actually runs it. Nine packages moved in both
architectures between the two snapshots: the `binutils` family from
`2.42-4ubuntu2.10` to `2.42-4ubuntu2.11` and `libzstd1` from
`1.5.5+dfsg2-2build1.1` to `1.5.5+dfsg2-2ubuntu0.1`. The matching `libzstd-dev`
joins the closure at the same version, so the pair is upgraded together and the
exact-version dependency the image carries is satisfied instead of removed.
Each new record came from the signed `20261208T000000Z` snapshot, its index size
and SHA-256 were compared with the downloaded bytes, and every other locked
record was re-downloaded from that snapshot and confirmed byte-identical, so the
snapshot move cannot swap an unrelated input. `linux-libc-dev` stays
`6.8.0-151.151` with the same archive digest, which keeps the reviewed header
inventory and every finite disposition bound to it. No apt fallback, implicit
upgrade, package removal, wildcard or scanner rule changed.

## Native closure owned against both hosted-image rotations: 20261216T000000Z

The `ubuntu-24.04-arm` lane failed intermittently for a day: the same commit passed
on one worker and failed on the next (`76c6877e` 06:45Z success, `1d077a8e` 03:22Z
failure, `3eae04fd` 14:52Z failure), always at the itemized install with
`E: Packages need to be removed but remove is disabled.` Both rotations of the
hosted image are served at once. Reading the same packages out of the snapshot
indexes shows only one thing moved: `noble` and `noble-updates` serve identical
bytes at `20261211T000000Z` and `20261216T000000Z`, while `noble-security`
published `gcc-13 13.3.0-6ubuntu2~24.04.2`, the `gcc-14` runtime at
`14.2.0-4ubuntu2~24.04.2` and `binutils 2.42-4ubuntu2.12`. Workers rebuilt after
that publication carry the new revisions; workers from the older rotation carry
`~24.04.1`, and both keep taking jobs.

A date alone cannot fix that, and neither can a closure that pins only what the
build compiles against. `libgcc-s1`, `libstdc++6` and every `gcc-1x-*` package pin
`gcc-13-base` and `gcc-14-base` to an *exact* version, so any closure that moves
those bases breaks whatever the image installed from the same sources, and
`--no-download` cannot stage the upgrades it would need. Whichever half the pin
matches, the other half fails.

### The extension is derived from the image, not from a failure log

The first attempt extended the closure with the packages a failing job named, and
the next job named four more — `g++-12`, `libstdc++-12-dev`, `libobjc4`,
`libobjc-13-dev` — because adding `gfortran-12` brought `gcc-12-base` into the
closure and orphaned the image's own `gcc-12` packages. Chasing that list is a loop:
the complete mechanical rule — every index package that depends exactly on
anything in the closure — is 119 packages and 861 MB on ARM64, 231 and 1.47 GB on
AMD64, because it pulls cross-architecture binutils, multilib, gnat and gccgo.

The reviewed input is therefore the image itself. `actions/runner-images` publishes
what each hosted image installs, in **three** places, and all three are derivation
inputs:

1. `images/ubuntu/toolsets/toolset-2404.json` and its `-arm64` twin name the apt
   roots.
2. `Ubuntu2404-Readme.md` / `Ubuntu2404-Arm64-Readme.md` name the compilers
   installed on top (`GNU C++ 12.4.0, 13.3.0, 14.2.0`, `GNU Fortran` the same
   three, `Clang 16.0.6, 17.0.6, 18.1.3`).
3. The image's **own setup scripts** install packages that neither of the first two
   names. On AMD64 that is `lib32gcc-s1`, `lib32stdc++6`, `libclang-rt-16-dev` and
   `libclang-rt-18-dev` — the 32-bit multilib pay and the two clang runtime dev
   packages — and `lib32gcc-s1` pins `gcc-14-base` exactly, so the closure has to
   own the whole set or the plan removes it.

Resolving that set against the snapshot and keeping only the members that pin a
closure version exactly gives **four packages on ARM64** — `g++-12`,
`libstdc++-12-dev`, `libobjc4`, `libobjc-13-dev`, 13–14 MB — and **eight on
AMD64**, those four plus the four above. They join the roots, so the extension
reproduces from the lock file alone.

Both locks own that set on `20261216T000000Z`, together: ARM64 47 → 75 records,
AMD64 49 → 81. Every record is read from the snapshot's own indexes — name,
version, pool path, size and SHA-256, nothing inferred — and every `.deb` was
downloaded from that snapshot and matched against its locked size and digest (75
and 81 files, zero mismatches).

### The acceptance test: the image's own package set, both rotations, both architectures

The CI command (`apt-get --no-download --no-install-recommends --allow-downgrades
--no-remove <staged debs>`) was replayed on hosts shaped like the image, not like a
convenience: each host installed the image's compiler set first
(`gcc/g++/gfortran-12,13,14`, `clang-16,17,18`, `clang-tidy-16,17,18`) from the
rotation under test, and `dpkg-query` confirmed the rotation before the replay. The
AMD64 hosts carry the multilib and clang-runtime set as well, because that is what
the amd64 image installs — the row below without it is a narrower host than the
image, kept because it shows what a closure that does not own the third input does
there: it installs all four as new packages rather than removing them.

| architecture | host rotation | host before | install plan | host after |
| --- | --- | --- | --- | --- |
| ARM64 | newer | `~24.04.2`, `binutils .12`, `libstdc++-12-dev ~24.04.2` | `0 upgraded, 6 newly installed, 0 to remove`, exit 0 | unchanged |
| ARM64 | older | `~24.04.1`, `binutils .11`, `libobjc4 ~24.04.1`, `libstdc++-12-dev ~24.04.1` | `54 upgraded, 0 newly installed, 0 to remove`, exit 0 | `~24.04.2`, `.12` |
| AMD64, image shape | newer | `~24.04.2`, `binutils .12`, `lib32gcc-s1 ~24.04.2`, `libclang-rt-16-dev 1:16.0.6-23ubuntu4` | `0 upgraded, 6 newly installed, 0 to remove`, exit 0 | unchanged |
| AMD64, image shape | older | `~24.04.1`, `binutils .11`, `lib32gcc-s1 ~24.04.1`, `libclang-rt-18-dev 1:18.1.3-1ubuntu1` | `57 upgraded, 0 newly installed, 0 to remove`, exit 0 | `~24.04.2`, `.12` |
| AMD64, no multilib | newer | `~24.04.2`, `binutils .12`, `libstdc++-12-dev ~24.04.2` | `0 upgraded, 11 newly installed, 0 to remove`, exit 0 | unchanged |

The older-rotation AMD64 host *without* multilib could not be built for this
table: on a bare `ubuntu:24.04` base the `20261211T000000Z` snapshot cannot satisfy
the compiler set's dependencies without the older staged set, so the shape step
stops before any replay runs. The image-shaped older row is built from that older
staged set instead — which is what a worker on that rotation already carries — and
that is the row that governs.

Both rotations converge on the same state with nothing removed, which is the
property that was missing: the worker's rotation stops being an input. The image
shape is the row that matters on AMD64 — the narrower host answered `0 to remove`
for a lock that still removed four packages there, which is why the shape has to
follow the third input and not the convenient one.

**What it still reads from the host:** apt's dependency graph over the installed
set. The closure satisfies every package the hosted image installs, through all
three inputs above — but an image that begins preinstalling through a **setup
script** a package that pins a base version is a new input, and this lane will
fail in exactly this way when that happens. The AMD64 multilib set is that case
already met once: it is in no toolset file and no readme line, and it was found
because a failing plan named it. A host that starts preinstalling past the manifest
is the fourth input, and the way to find it is the plan line, not the manifest.
Installing outside the worker's own package database removes the dependency; it
also changes what this lane's evidence means, because the build would describe a
root rather than the machine that produced it. That is recorded as the lane's next
step, with its trigger and its cost, and not started.

`--no-remove` and `--no-download` stay. No apt fallback, implicit upgrade, package
removal, wildcard or scanner rule changed.

## Pinned scanner database## Pinned scanner database

Trivy publishes its vulnerability database under the moving `:2` tag about every
six hours. Ubuntu kept `linux-libc-dev` at `6.8.0-151.151` as the newest
`noble-security` package for several weeks, so every refresh that added
advisories to that exact version turned the native gate red on an unrelated
commit and demanded another reviewed batch. The database is therefore a reviewed input like the
toolchain and the native packages: `trivy_db` in
[sources.json](../.github/oci-tools/sources.json) names one manifest digest, the
SHA-256 of `trivy.db`, and the exact database `Version`, `UpdatedAt` and
`NextUpdate` metadata.

The scan downloads only that digest and runs with `--skip-db-update`; a changed
tag, a substituted blob or metadata drift fails before any report is produced.
The pinned identity and the observed metadata are retained with the scan
evidence in `trivy-db-lock.json`.

A refresh is a deliberate, reviewed change. To keep the pin from freezing
silently, every action refuses a lock once its review deadline is at most five
days away (`SCANNER_DB_REVIEW_LEAD` in `scripts/build_oci_tools.py`), and
reports a lock already past that deadline as overdue for scheduled review. The
deadline is seven days after `NextUpdate` (`SCANNER_DB_REVIEW_HORIZON`), so a
pin may trail its own `NextUpdate` by only two days before the gate fails it,
not a week. Treat that failure as the review trigger, not as an outage: pick up
the current upstream database and record the new evidence in the same change.
Six days before the deadline the validation
prints a workflow warning for the same date instead. That band is only a day
wide, so a Monday/Thursday run can step over it: treat the warning as an early
chance to schedule the renewal, not as a guaranteed signal. The five-day
failure window stays wider than the four days between the twice-weekly
scheduled runs, so no deadline passes unannounced.

The lock is also checked as one coherent record: `UpdatedAt` must precede
`NextUpdate`, the two may be at most two days apart (upstream publishes every few
hours and sets `NextUpdate` about a day ahead), and `UpdatedAt` may not be in the
future. Without those bounds a mistyped timestamp could describe a database that
was never published and postpone this review indefinitely.

Resolve the digest that the `:2` tag currently addresses, download it, and
record what it adds before editing the lock:

```console
$ digest=$(gh api '/users/aquasecurity/packages/container/trivy-db/versions?per_page=20' \
    -q '[.[] | select(.metadata.container.tags | index("2"))][0].name')
$ rm -rf /tmp/trivy-db && trivy image --cache-dir /tmp/trivy-db --download-db-only \
    --db-repository "ghcr.io/aquasecurity/trivy-db@$digest"
$ sha256sum /tmp/trivy-db/db/trivy.db && cat /tmp/trivy-db/db/metadata.json
```

Then run the native lane with the new database, review every new HIGH/CRITICAL
finding as another batch, and update `trivy_db` together with that evidence. A
database bump is not a reason to exempt findings or to relax `--skip-db-update`.

The scheduled
[`scanner-database-refresh.yml`](../.github/workflows/scanner-database-refresh.yml)
workflow runs the same procedure when the pin enters the warning band (six days
before the review deadline, or a dispatched `lead-days`). It resolves the `:2`
digest, downloads and validates the candidate with the same metadata bounds,
scans the locked native closure under both databases with `--skip-db-update`,
and opens a signed pull request only when the candidate adds no HIGH or CRITICAL
finding. A candidate that adds a HIGH or CRITICAL finding is not accepted
automatically: the workflow opens or updates an issue naming the new findings
and the review they need, and says so in the run summary. The gate itself is
unchanged: `SCANNER_DB_REVIEW_LEAD`, the severity table, the every-HIGH-blocks
rule and `--skip-db-update` still decide every action.

## Updating inputs and diagnosing failures

Prepare changes in a disposable source directory, outside primary repositories:
verify the exact commit archive, record original locks, apply the explicitly
selected module versions with Go 1.27.5, then run `go mod tidy`, `go mod verify`,
`go mod vendor` and `go list -mod=readonly -m -json all`. The recipe's
`locked_modules()` removes machine paths, and `tree_digest()` binds vendor paths
and file contents independently of timestamps. Review the complete lock diff and
regenerate `inputs.json` source bindings. Do not copy only the top-level version
numbers while retaining an older vendor tree.

- **Dependency/API failures:** inspect the native build log; never remove seccomp,
  change tags or bypass test packages simply to obtain a green result.
- **Native install mismatch:** review the new hosted image and the entire locked
  package closure. No apt fallback or implicit upgrade is allowed. If apt reports
  missing archives despite successful downloads, check the isolated archive path
  and epoch-encoded filenames; passing local `.deb` paths alone does not satisfy
  `--no-download`.
- **Security failure:** inspect full per-binary/per-package reports, module graph,
  exact ELF build information and scanner/database identity. A module-level alert
  is not permission to suppress its packages globally.
- **Runtime failure:** compare the baseline and restricted probes, kernel identity
  and BuildKit log. No system daemon or global network policy needs changing.
- **Missing evidence or drift:** rerun the reviewed source lane. Do not reuse a
  binary whose source, architecture or SHA-256 does not match.

Production packaging, signed release publication, a rootless configuration,
application builds and household rollout each require their own reviewed scope.
