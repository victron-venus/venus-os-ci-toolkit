# Private ephemeral runners

The canonical base toolchain and its dependency-patch verification are documented
in [Runner image security refresh](RUNNER_IMAGE_SECURITY.md). A refreshed base
requires full image and real-job qualification before an existing pool adopts it.

The opt-in [image qualification canary](../deploy/arc-private/QUALIFICATION_CANARY.md)
tests one exact site image without creating an ARC pool or changing Actions
routing. It keeps the existing node guard and exclusive sandbox isolation and
requires an explicit operator identity; production JIT admission remains intact.

The private image installs official GitHub CLI 2.106.0 at `/usr/local/bin/gh`,
using the archive and executable hashes in `.github/gh/release.json` and the
existing `scripts/install_release_gh.py` offline archive mode. Its build checks
`gh api --paginate --slurp` without an API call: the inherited Ubuntu CLI 2.45
lacks this option, which the approval, merge and CodeRabbit metadata workflows
require. The public base and private derivative have separate build recipes and
digest identities. A CLI-only overlay on an existing private image must record
its exact parent digest and verified CLI payload;
that derived image is not a rebuild of all current source and needs its own
image identity and actual automation validation before promotion.

Private repositories select their execution environment explicitly. There is no
billing probe, automatic paid fallback or hosted bootstrap job. The default fleet
setting is `CI_RUNNER_MODE=self-hosted`; set it to `github` to use GitHub-hosted
minutes. Public repositories keep their independent GitHub-hosted setting.

```mermaid
sequenceDiagram
    participant W as Repository workflow
    participant G as GitHub queue
    participant A as ARC listener/controller
    participant P as Disposable runner pod
    W->>G: Job targets repository/profile scale set
    G->>A: Queued job (outbound long polling)
    A->>P: Create pod and JIT registration
    P->>G: Claim one job
    P->>G: Logs, checks and explicit artifact uploads
    P->>P: Finish action post steps
    A->>P: Delete completed pod
    Note over A,P: minRunners=0; no idle worker remains
```

## Routing contract

`CI_RUNNER_MODE` accepts `github` or `self-hosted` (`k3s` is a compatibility alias
where supported by the shared selector). Each repository gets distinct JSON
label variables: `CI_RUNNER_LABELS`, `CI_RUNNER_AUTOMATION_LABELS`, optional
`CI_RUNNER_ARM64_LABELS`; `CI_RUNNER_RELEASE_LABELS`
selects its reviewed release/deployment profile. Labels are deterministic hashes
of the complete repository name and the profile, preventing accidental sharing
between owners. Reusable workflow definitions are generated into each private
consumer repository to avoid cross-owner self-hosted runner resolution limits;
the toolkit remains the single maintained source.

Before switching, identify whether Terraform manages the repository's Actions
variables. For a managed repository, change `CI_RUNNER_MODE` in its Terraform
source to `github` or `self-hosted`, review the plan and apply it through the
workspace that owns those variables. Keep the profile labels unchanged when
switching modes. Verify the resulting value in GitHub before starting a new run.
Changing only the live GitHub variable creates drift: a later Terraform apply
can restore the mode declared in source.

For a repository whose variables are not managed by Terraform, switch to
GitHub-hosted directly:

```sh
gh variable set CI_RUNNER_MODE --repo OWNER/PRIVATE_REPOSITORY --body github
```

Switch an unmanaged repository back to its installed, qualified ephemeral pool:

```sh
gh variable set CI_RUNNER_MODE --repo OWNER/PRIVATE_REPOSITORY --body self-hosted
```

An emergency direct change to a managed variable must be reconciled with its
Terraform source and workspace, or explicitly restored to the declared value.
Do not leave that override as the documented permanent configuration.

This changes subsequent job evaluation; it does not migrate an already-running
job. Inspect queued and running jobs before cancelling or starting replacements;
do not blindly rerun deployment jobs. A deployment that requires a
private LAN endpoint cannot run on GitHub-hosted without separate secure network
access. Do not silently map ARM, Windows, macOS, KVM or LAN work to generic x64 CI.

## Profiles and storage

An opt-in [standard CI tmpfs candidate](../deploy/arc-private/TMPFS_CANDIDATE.md)
uses 2 GiB of in-guest Docker storage with a 3 GiB memory request / 6 GiB limit
on the existing shared handler. It remains unqualified until the documented
runtime and application checks pass; disk storage remains the default.

- **ci:** gVisor, Docker inside the sandbox, no private-network access.
- **automation:** separate gVisor workers for trusted metadata/bot work; Docker
  remains available for workflows such as Renovate.
- **release:** separate gVisor workers for privileged release work, with no LAN
  access. Release jobs requiring a reviewed internal endpoint use the LAN profile.
- **lan:** a native unprivileged runner with only reviewed per-repository `/32`
  TCP destinations added to its egress policy. No Kubernetes token is mounted.
- **arm64:** native ARM64 runner with disposable Docker sidecar; privileged Docker
  is confined to this explicitly trusted architecture profile. It has no host
  socket, host path, persistent registration or Kubernetes service account token.
  Its Docker daemon refuses unbounded cgroups and keeps child containers below
  the pod (or a stricter container scope); the retained 1200-byte MTU accommodates
  the private overlay. Qualify image pulls and resource limits on the native node.

One pod runs one GitHub job, including action post steps. Cross-job state travels
through explicit artifacts or caches, not a shared workspace/PVC. Each pool has
`minRunners: 0`, `maxRunners: 1`; namespace quotas bound aggregate demand. Jobs may
queue when node capacity is exhausted. A four-hour pod deadline bounds stranded
workers; workflows should also set suitable job timeouts.

ARC 0.15.0 handles an API `exceeded quota:` response by retrying pod creation
after 30 seconds, without counting it as a failed worker. After ten minutes it
recreates the waiting ephemeral registration before its JIT configuration
expires. This is separate from its retry limit for workers that actually crash.
The controller-only 0.15.1 candidate disables client-side retries for
controller service calls, requeues throttled calls using `Retry-After` (or a
bounded fallback), and caps ordinary error backoff. This includes the JIT
configuration request path; it is a focused recovery candidate, not proof that
every stuck registration is caused by rate limiting. See the official
[0.15.1 controller implementation](https://github.com/actions/actions-runner-controller/blob/gha-runner-scale-set-0.15.1/controllers/actions.github.com/ephemeralrunner_controller.go),
[rate-limit issue](https://github.com/actions/actions-runner-controller/issues/4699)
and [fix](https://github.com/actions/actions-runner-controller/pull/4726).
Install and qualify one pool first, then expand in bounded batches: a fleet-wide
burst can otherwise create many waiting registrations, and quota protection
does not guarantee a particular queue order or waiting time. Include a real
quota-wait-and-recovery check when changing capacity policy.

The proposed standard CI request is 1900m CPU, with the existing 4-CPU limit.
This scheduling candidate is not yet runtime-qualified. It applies to both
disk and tmpfs standard CI; the heavy override remains unchanged. The
RuntimeClass adds 100m CPU per pod, so one standard worker consumes the entire
unchanged 2-CPU request budget. A second standard worker must wait even though
the quota still allows two pods and 8.2 CPU of limits. The higher request gives
CI a larger relative CPU share when the node is busy; the limit alone does not
reserve CPU or guarantee execution speed or available node capacity.
Automation, release and native profiles keep their separate resource budgets.
After changing requests, qualify one cold worker before expanding the rollout
and repeat the quota-wait-and-recovery check. See Kubernetes documentation on
[requests and limits](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/)
and [pod overhead](https://kubernetes.io/docs/concepts/scheduling-eviction/pod-overhead/).

Native LAN workers request 250m CPU and retain the 2-CPU limit. The higher request
gives them a larger relative CPU share on a busy node; it does not guarantee a
startup time or resolve network timeouts. The unchanged 500m namespace request
budget admits at most two such workers, while each repository pool remains
limited to one job. Qualify a fresh worker from zero pods, record listener-to-worker
handoff timing, and verify artifact upload and cleanup before accepting the
capacity change. ARM64 workers retain their separate 50m request.

Large build suites can declare `ci_resource_class: "heavy"` in the private
inventory. This requests 1500m CPU (1600m including runtime overhead), reserves
13 GiB and limits the worker to 16 GiB, covering a former
large runner plus Docker sidecar in one sandbox. The shared CI namespace permits
one heavy worker or one standard worker, never a mixture while the heavy worker
is present. Node scheduling must still have the requested memory and CPU free;
the class does not guarantee performance or bypass capacity checks.
Reassess the class when large suites move out of a repository. Omitting
`ci_resource_class` restores the standard worker without changing its route or
isolation. Drain superseded queued workflows before reducing resources so old
heavy jobs cannot claim the smaller replacement.

## Provisioning

Keep the real private inventory and generated values outside Git. The example
`deploy/arc-private/inventory.example.json` contains fictitious names only. The
renderer requires explicit private visibility and digest-pinned worker images:

Build the private sandbox image from the repository root. The derivative keeps
the installed guard CA and toolchains, adds the document/test utilities, and
bakes the current checked-in bootstrap. Older bases that copied the runner at
startup are normalized at build time. A historical image tag is not evidence
that its baked bootstrap matches the current source.
The Dockerfile-specific `deploy/arc-private/Dockerfile.dockerignore` admits only
the exact build inputs from that root context. Local inventories, Git history,
credentials and certificate files are excluded; the public guard CA is inherited
from the pinned base image and must match the selected node's guard.

```sh
docker build --platform linux/amd64 --file deploy/arc-private/Dockerfile \
  --build-arg BASE_IMAGE=REGISTRY/BASE@sha256:DIGEST \
  --tag REGISTRY/PRIVATE_SANDBOX:VERSION .
```

Verify that the selected base platform and resulting image manifest are
`linux/amd64`, matching the sandbox RuntimeClass and worker node. Do not infer
the target architecture from the build host; native ARM64 profiles use their
separate image and policy.
Preload the resulting digest on every eligible sandbox node, then run the
sandbox qualification probe before installing pools; sandbox workers use
`imagePullPolicy: Never`.

### Local image retention and recovery

Zero idle workers also means that the sandbox image can be unused between jobs.
Keep its tag and digest reference pinned in the node's CRI image metadata so
kubelet image garbage collection does not remove the only local copy. A digest
in the pod specification guarantees image identity; it does not itself prevent
garbage collection. This applies to the sandbox image using `Never`; native
profiles use their separate digest-pinned registry image with `IfNotPresent`.

After importing a verified OCI archive, or exporting a build directly into the
node's `k8s.io` containerd namespace, create and label both references:

For the CA-only site converter's nested-index archives, first follow
[runtime transport preparation](RUNNER_IMAGE_ARTIFACTS.md#prepare-a-runtime-transport-for-containerd).
Verify the imported record's target equals the selected runtime manifest before
tagging it: tagging an index reference does not change its target digest. The
tag used below must already name the intended verified image.

```sh
set -eu
# Obtain this digest from the verified image manifest/build metadata,
# not from the checksum of the archive file.
SANDBOX_TAG=localhost/private-sandbox:VERSION
SANDBOX_REF=localhost/private-sandbox@sha256:DIGEST

# Archive recovery only; skip when the build is already in this content store.
(cd /private/operator && sha256sum --check sandbox.oci.tar.sha256) &&
  sudo k3s ctr -n k8s.io images import /private/operator/sandbox.oci.tar
sudo k3s ctr -n k8s.io images tag "$SANDBOX_TAG" "$SANDBOX_REF"
for SANDBOX_IMAGE in "$SANDBOX_TAG" "$SANDBOX_REF"; do
  sudo k3s ctr -n k8s.io images label "$SANDBOX_IMAGE" \
    io.cri-containerd.image=managed io.cri-containerd.pinned=pinned
done

sudo k3s crictl inspecti "$SANDBOX_REF" | \
  jq -e '.status.pinned == true and (.status.id | length > 0)'
```

Check the manifest digest, both image references and `pinned: true` through CRI
before enabling a pool. Save this evidence with the private operator inventory.
Labels live in containerd metadata and do not depend on a running worker or a
registry connection. Confirm they remain present after the next normally
scheduled node/runtime restart; do not restart a shared runtime just to test
retention. Pinning protects kubelet garbage collection, not explicit operator
deletion, `ctr` pruning or loss of the node's data disk; see the
[containerd maintainer's explanation](https://github.com/containerd/containerd/discussions/12156).

Keep a protected OCI archive, its archive checksum and its manifest digest
outside Git, on storage that survives replacement of the runner node. These
permit restoration of the exact image without a registry connection. Retain
the reviewed build inputs as well, but do not assume a rebuild has identical
bytes: unpinned package versions can produce a new digest. A rebuilt image needs
review, runtime qualification and an explicit inventory image-pin update before
jobs use it. On a rebuilt node, restore
the current node-guard configuration and CA, import the image, reapply the
labels, verify CRI visibility and run the sandbox qualification probe before
resuming jobs. `Never` intentionally fails if the exact local image is missing;
neither ARC nor a pod restart downloads or reconstructs it. Do not include this
image in an unconditional self-healing image-prune task.

### Rendering pools

The sandbox starts its own containerd before Docker, with the same private data
directories and disabled CRI plugins as Docker's managed daemon. Each startup
stage uses a 180-second readiness budget, with a six-second cap per
attempt; an exited daemon fails immediately and startup failure stops both
children. This accommodates cold startup on a busy node without changing worker
isolation. Docker's built-in supervisor otherwise has a fixed 15-second startup
deadline in [the installed 29.8.2 source](https://github.com/moby/moby/blob/8af9fe3a36bab3e039862a2ab1cef1880c9b4d03/daemon/internal/containerd/server/supervisor/remote_daemon.go#L26-L32).
The bootstrap uses Docker's documented [standalone containerd socket](https://docs.docker.com/reference/cli/dockerd/#run-containerd-standalone);
it never connects to a host Docker or containerd service. Diagnose failed startup
with the pod's `/tmp/containerd.log` and `/tmp/dockerd.log`.
Docker readiness requires a successful local Unix-socket `/_ping` response with
the exact body `OK`, bypassing HTTP proxies. It avoids the CLI plugin discovery
performed by `docker info`; the separate qualification still builds and runs a
container and tests a PostgreSQL published port.

The default private sandbox `disk` mode selects Docker `overlay2` on one fresh
disk-backed `docker-data` emptyDir mounted only at `/var/lib/docker`. The mount is limited to
16Gi within the existing per-pod ephemeral-storage limits (20Gi standard,
30Gi heavy CI); these are kubelet
accounting and eviction limits, not synchronous filesystem quotas or guaranteed
ENOSPC boundaries. No data is reused between jobs. Public reserve templates keep
their volume-free VFS configuration.

The explicit private tmpfs modes instead mount bounded guest tmpfs over that
same emptyDir and select the containerd image store with the `overlayfs`
snapshotter. Their exact storage, inode, CPU and memory tuples and qualification
limits are defined in [Private tmpfs candidates](../deploy/arc-private/TMPFS_CANDIDATE.md).
These opt-in modes do not change public reserve or native profiles, and source
support does not establish runtime or application acceptance.

This follows the pinned gVisor release's support for a
[9p or tmpfs overlay upper filesystem](https://github.com/google/gvisor/blob/release-20260928.0/pkg/sentry/fsimpl/overlay/overlay.go#L239-L256).
The default `root:self` configuration leaves ordinary bind submounts as 9p;
private admission rejects `dev.gvisor.*` annotations that could change that
behavior. Bootstrap checks that the underlying Docker mount reports 9p. A tmpfs
mode then mounts guest tmpfs and verifies the visible filesystem type, byte
capacity and inode limit before starting either daemon. VFS copies each parent
layer, which can make cold multilayer images much slower. Full runtime qualification
includes deletion/opaque-directory layers and PostgreSQL; source support alone
does not establish compatibility. A separately recorded workload-scoped pilot
may evaluate unchanged application jobs, but must preserve any failed canonical
capability result and must not qualify untested profiles or capabilities.
Admission allows only this single emptyDir and mount. It rejects credential
volumes and ConfigMap environment references. The sole Secret environment
exception matches ARC 0.15's job-scoped `ACTIONS_RUNNER_INPUT_JITCONFIG`, key
`jitToken`, Secret name equal to Pod name and an explicit EphemeralRunner
controller owner reference. This is a structural check; CEL cannot verify the
referenced Secret's actual owner. Controller RBAC governs its creation. GitHub
App credential Secrets never match this exception.

Kubernetes 1.31's [advisory CEL type checker](https://github.com/kubernetes/apiserver/blob/v0.31.4/pkg/cel/common/schemas.go#L113-L123)
omits `resource.Quantity` properties whose OpenAPI schema has no single type.
The scratch rule uses `dyn` only at
that `emptyDir.sizeLimit` boundary, then requires presence, string type and the
exact value `16Gi`. [Runtime admission](https://github.com/kubernetes/apiserver/blob/v0.31.4/pkg/admission/plugin/cel/filter.go#L107-L127)
still checks the actual unstructured Pod value. Qualification must confirm both a warning-free policy and real
server dry-run acceptance/rejection, including missing and oversized limits.

The dedicated `victron-reserve` runtime enables `allow-suid` so the non-root
runner can use guest `sudo`, including Playwright's Linux dependency installer.
The pinned [gVisor release defaults this flag to false](https://github.com/google/gvisor/blob/release-20260928.0/runsc/config/flags.go#L126),
which makes a correctly installed setuid `sudo` fail even without `nosuid` or
`NoNewPrivs`. This setting applies to future public reserve and private sandbox
pods using that runtime; native LAN/ARM profiles retain their separate policy.
Elevation stays inside the existing sandbox, whose bootstrap and Docker daemon
already run as guest root. It grants no host capabilities, host mounts or API
credentials, and the node network fence still applies to every sandbox process.
OCI no-new-privileges continues to block elevation when explicitly requested.
Install the reviewed `runsc.toml` at the existing shim `ConfigPath`, then qualify
a fresh pod; changing this shim-read file does not require restarting containerd.

An optional [private exclusive-bind contingency](../deploy/arc-private/EXCLUSIVE_CONTINGENCY.md)
is prepared separately. It is unqualified and disabled by default; it requires
a new private handler, a maintenance restart and host-readback acceptance.
Do not enable it by changing this shared/public runtime configuration.


```sh
python3 deploy/arc-private/render.py \
  --inventory /private/operator/inventory.json \
  --sandbox-image REGISTRY/SANDBOX@sha256:DIGEST \
  --native-image REGISTRY/NATIVE@sha256:DIGEST \
  --node-ip PRIVATE_NODE_IP \
  --listener-node CONTROL_NODE \
  --output /private/operator/rendered
```

The output includes foundations, one ARC Helm values document per pool, an index,
and the exact repository variable values. Rendering performs no deployment.
`--listener-node` places lightweight listeners independently from workers and
defaults to `mp` for compatibility. Select a healthy node with GitHub and cluster
API access; moving listeners does not change worker architecture or placement.

The shared controller has its own placement in
[`controller-values.yaml`](../deploy/runner-reserve/controller-values.yaml):
it runs on the `amd64` node `h5`, independently of listeners and worker pools.
Keep this node schedulable and monitor memory pressure. A controller pinned to
an unavailable node cannot reconcile ephemeral runners or clean up completed
pods. When moving it, check destination capacity and existing workloads, apply
the same placement to the Helm release, and verify controller availability and
runner cleanup. A direct Deployment patch alone does not persist the Helm
configuration; do not change pool limits or worker placement as part of this move.

#### Moving listeners off an unavailable node

A listener pinned to a dead node keeps its scale set unable to dispatch work:
the Pod stays `Terminating` or `Pending` and the pool reports no registered
workers while GitHub jobs stay `queued`. Moving listeners is a small,
reversible change that leaves worker placement, worker images and pool limits
untouched.

1. Compare desired and live placement. Each `AutoscalingRunnerSet` carries the
   listener selector in `spec.listenerTemplate.spec.nodeSelector`, and the
   controller copies it into an `AutoscalingListener` and its Pod in
   `runner-reserve-system`. List only those Pods; worker Pods follow their own
   RuntimeClass and node selector and are never part of this move.
2. Change the desired state first, not the live object. Set `listener_node` on
   the affected inventory rows or pass `--listener-node NODE`, re-render and
   release through Helm. A direct field patch is overwritten by the next
   release, and a `helm upgrade --reuse-values` alone keeps the old selector.
3. Expect an apply conflict. A previously patched selector is owned by
   `kubectl-patch`, so server-side apply fails with a conflict on
   `.spec.listenerTemplate.spec.nodeSelector`. Confirm that this is the only
   conflicting field before repeating the release with `--force-conflicts`.
4. Listener Pod names are stable per scale set, so a template change does not
   replace an existing Pod. After the release, delete the listener Pods that
   still sit on the unavailable node and confirm the replacements are `Running`
   on the new node. Force deletion (`--grace-period=0`) is acceptable only for
   listener Pods whose node is known to be gone, never for workers.
5. Prove the move with one real workflow run on an affected pool, not with Pod
   status alone. If the destination cannot run a pool's worker - a RuntimeClass
   or admission policy pins it elsewhere - move that repository to hosted
   runners instead of relocating its listener.
6. Moving listeners does not fix a missing worker runtime, an exhausted node or
   a routing mismatch; keep the checks in
   [`ARC_RECOVERY.md`](ARC_RECOVERY.md) in that order.

### Bounded controller-only update to ARC 0.15.1

The reviewed candidate updates only the shared controller from chart/image
0.15.0 to 0.15.1. The `gha-runner-scale-set` chart remains at 0.15.0; do not
change runner pools, their placement or limits, CRDs, the controller service
account, or worker images in the same maintenance. The official 0.15.1 chart
changelog says this patch release does not require replacing the existing
0.15.0 CRDs. The candidate `controller-values.yaml` records the upstream chart
defaults for reconciliation concurrency, together with placement, security
context, resources and log settings. These are desired candidate values, not
a readback of the live release.
`versions.json` separately pins controller and scale-set chart versions and
digests, the controller chart archive checksum and the multi-platform
controller image digest.

The admission guard for private NUC workers accepts only the generated ARC
user-agent values for 0.15.0 and 0.15.1 during the rollback window. It still
rejects duplicates, `valueFrom` substitutions, arbitrary versions and
additional environment variables. Regenerate the site-specific guard from its
protected inventory, review it, and apply the updated policy and binding before
upgrading the controller; otherwise ARC 0.15.1-created worker Pods will be
rejected. The checked-in source change does not update a live admission policy.

Before the maintenance, confirm that no jobs are actively running across any
pool served by this shared controller, capture the current Helm revision and
values, and confirm the NUC is the only intended canary worker. Compare all four
concurrency values with the candidate; stop for review if they differ. Keep
`syn` out of placement and qualification.
Select an already existing persistent user state directory (`XDG_STATE_HOME`
or `~/.local/state`) for the recovery record before starting; do not use temporary
storage. The commands below stop if that directory is absent.
Use the pinned local chart archive so the upgrade consumes the reviewed OCI
artifact:

```sh
state_root="${XDG_STATE_HOME:-$HOME/.local/state}"
test -d "$state_root" || { printf 'Use an existing persistent user state directory.\n' >&2; exit 1; }
operation_dir="$(mktemp -d "$state_root/arc-controller.XXXXXXXX")" || exit 1
operation_context="$(kubectl config current-context)" || exit 1
test -n "$operation_context" || exit 1
release_status="$(helm status victron-reserve-controller --kube-context "$operation_context" \
  --namespace runner-reserve-system --output json)" || exit 1
rollback_revision="$(printf '%s\n' "$release_status" | \
  python3 -I -c 'import json, sys; status = json.load(sys.stdin); assert status["info"]["status"] == "deployed", "Rollback requires a deployed release"; print(status["version"])')" || exit 1
test "$rollback_revision" -gt 0 || exit 1
release_deployments="$(kubectl --context "$operation_context" get deployments \
  --namespace runner-reserve-system \
  --selector app.kubernetes.io/instance=victron-reserve-controller --output json)" || exit 1
controller_deployment="$(printf '%s\n' "$release_deployments" | \
  python3 -I -c '
import json, re, sys
items = json.load(sys.stdin)["items"]
assert len(items) == 1, "Expected exactly one release Deployment"
metadata = items[0]["metadata"]
annotations = metadata.get("annotations", {})
assert annotations.get("meta.helm.sh/release-name") == "victron-reserve-controller"
assert annotations.get("meta.helm.sh/release-namespace") == "runner-reserve-system"
name = metadata["name"]
assert re.fullmatch(r"[a-z0-9]([-a-z0-9.]*[a-z0-9])?", name)
print(name)')" || exit 1
python3 -I - "$operation_dir" "$operation_context" "$rollback_revision" "$controller_deployment" <<'PY_RECORD' || exit 1
import json, os, pathlib, sys
root = pathlib.Path(sys.argv[1])
record = {"context": sys.argv[2], "release": "victron-reserve-controller",
          "namespace": "runner-reserve-system", "revision": int(sys.argv[3]),
          "deployment": sys.argv[4]}
assert record["revision"] > 0
fd = os.open(root / "rollback.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as stream:
    json.dump(record, stream)
    stream.write("\n")
    stream.flush()
    os.fsync(stream.fileno())
for directory in (root, root.parent):
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
PY_RECORD
printf 'Retain this operation record path for rollback: %s\n' "$operation_dir/rollback.json"
chart_dir="$(mktemp -d)" || exit 1
helm pull \
  oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set-controller \
  --version 0.15.1 --destination "$chart_dir" || exit 1
printf '%s  %s\n' \
  '248807b8ff55fd1a5cc7bb5250558092a162637cfb875ba041eddeeaa51cd747' \
  "$chart_dir/gha-runner-scale-set-controller-0.15.1.tgz" | shasum -a 256 -c - || exit 1
helm upgrade victron-reserve-controller --kube-context "$operation_context" \
  "$chart_dir/gha-runner-scale-set-controller-0.15.1.tgz" \
  --namespace runner-reserve-system \
  --reuse-values \
  --values deploy/runner-reserve/controller-values.yaml || exit 1
kubectl --context "$operation_context" rollout status "deployment/$controller_deployment" \
  --namespace runner-reserve-system --timeout=180s || exit 1
```

The pinned archive should report OCI digest
`sha256:c2497a6dedaaa723322abfe9ea2f5a81b9b8fbb90b38e45d7835b6c7629a3aae`
when pulled. `--reuse-values` preserves release-only values; the checked-in
file explicitly carries the four candidate concurrency defaults. The pre-upgrade
comparison prevents these defaults from silently changing existing limits. Check
the ready controller image and its selected `linux/amd64` digest on `h5`, then inspect controller events and logs for JIT configuration
requeue/progress. Run one NUC-only canary and confirm its ephemeral runner gets
a JIT Secret, starts, completes the job and is cleaned up. Do not infer recovery
from a successful rollout alone.

If the controller does not become ready or the canary regresses, open a new
shell if necessary and use the operation record path printed before the upgrade.
Set `operation_record` below to that exact path. The reader checks the selected
kubeconfig context and release identity before using the captured revision and
Deployment, including a release-only name override; do not substitute a historical
revision or guess a Deployment name.

```sh
operation_record='/replace/with/the/printed/operation/rollback.json'
operation_context="$(kubectl config current-context)" || exit 1
rollback_values="$(python3 -I - "$operation_record" "$operation_context" <<'PY_RECORD'
import json, re, sys
with open(sys.argv[1]) as stream:
    record = json.load(stream)
assert set(record) == {"context", "release", "namespace", "revision", "deployment"}
assert record["context"] == sys.argv[2] and record["context"]
assert record["release"] == "victron-reserve-controller"
assert record["namespace"] == "runner-reserve-system"
assert type(record["revision"]) is int and record["revision"] > 0
assert re.fullmatch(r"[a-z0-9]([-a-z0-9.]*[a-z0-9])?", record["deployment"])
print(record["revision"], record["deployment"])
PY_RECORD
)" || exit 1
rollback_revision="${rollback_values%% *}"
controller_deployment="${rollback_values#* }"
helm rollback victron-reserve-controller --kube-context "$operation_context" "$rollback_revision" \
  --namespace runner-reserve-system || exit 1
kubectl --context "$operation_context" rollout status "deployment/$controller_deployment" \
  --namespace runner-reserve-system --timeout=180s || exit 1
```

The dual-version admission guard supports this rollback. Keep both allowed
user-agent values until the new controller has passed the canary and the
rollback window is deliberately closed. Remove the private temporary chart
directory after recording the deployment result. Retain the small local operation
record until that rollback window is closed. Do not delete a pending
EphemeralRunner or restart the shared controller as a substitute for checking
JIT request behavior.

Install foundations first, then Helm `gha-runner-scale-set` 0.15.0 with the existing
`runner-reserve-system/victron-reserve-controller` service account. Install the
updated node guard before creating private gVisor jobs: it explicitly recognizes
`arc-private-ci`, `arc-private-automation` and `arc-private-release` while retaining the public reserve
fence and excluding native private profiles.

Create a dedicated GitHub App with repository **Administration: write** and
**Metadata: read**, installed only on the private consumer repositories. In each
used namespace the controller reads `private-runner-app-OWNER`, containing
`github_app_id`, `github_app_installation_id` and `github_app_private_key`. App
credentials are never mounted into worker pods. All pools use repository-scoped
GitHub configuration URLs, including repositories owned by organizations.

Keep App secrets out of command arguments, shell history, rendered values, logs
and Git. Use a secure file/stdin secret provisioning path. Do not inject the
operator's PAT into worker images. App installation and the first real workflow
run are required before claiming the pool is operational.

## Verification and retirement

Before retiring a static runner, verify a real job starts from zero worker pods,
uploads an artifact, runs post steps and returns to zero. Exercise a failing job,
cancellation and timeout as well. Verify ARM architecture and Docker separately;
verify only the approved LAN endpoint is reachable. Confirm the runner pod cannot
read the App secret or a Kubernetes token.

Then remove the old GitHub registration, delete its Deployment/bootstrap secret,
and commit retirement to the owning deployment and self-healing repositories.
An admission guard must reject retired runner pods even if an old controller is restored;
scaling to zero alone is insufficient. Preserve unrelated application workloads,
the Codex bridge and recovery data. Never reuse a persistent runner registration
for an ephemeral pool.

ARC controller/listener processes remain running to receive work; only workers
scale to zero. Artifacts must upload before job termination, and unexpected node
failure can lose files that have not yet uploaded. Retain controller/listener
logs externally. Periodic automation schedules still create work and therefore
may wake temporary runners even with no code changes.

References: [ARC concepts](https://docs.github.com/en/actions/concepts/runners/actions-runner-controller),
[scale-set deployment](https://docs.github.com/en/actions/how-tos/manage-runners/use-actions-runner-controller/deploy-runner-scale-sets),
[reusable workflow access](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations).
