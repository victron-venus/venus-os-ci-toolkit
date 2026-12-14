# Qualify a site runner image without enabling a runner pool

The private ARC renderer can produce one temporary, credential-free qualification
Pod, a fixed non-preempting PriorityClass, and one exact allowance in **every**
admission policy that can single that Pod out — today the NUC worker contract and
the capacity identity gate that only lets the reserve controller create NUC
workers. This is an operator-controlled image acceptance step, not a new ARC pool.
Omitting `--qualification-canary-plan` preserves the existing rendered
configuration. Pool values, repository Actions variables, JIT rules and public
runner defaults do not change when the option is present either.

The candidate must already have passed the source-built image scans and the site
derivation checks described in [Runner image artifacts](../../docs/RUNNER_IMAGE_ARTIFACTS.md).
An image digest alone is not evidence that its site CA, bootstrap, network fence
and storage work together. Conversely, a successful Pod does not waive image
scan findings or authorize deployment of that image to production pools.

## Private operator plan

Keep the plan and renderer output outside Git with mode `0600`; they identify a
private repository scope and the operator's Kubernetes username. Use the existing
operator inventory and complete NUC plan. Select an existing **standard CI** scope
with `tmpfs-2gi`, not a heavy or automation profile. Obtain `creator_username`
from the authenticated operator's `kubectl auth whoami` result; do not use a
service-account, node or anonymous identity.

This example uses placeholder data and cannot be deployed as written:

```json
{
  "schema": 1,
  "name": "qualification-private",
  "namespace": "arc-private-ci",
  "service_account": "reserve-worker",
  "scope": "example/standard",
  "profile": "ci",
  "node": "nuc",
  "runtime_class": "victron-private-nuc-kvm",
  "image": "registry.example/qualified@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  "bootstrap_profile": "private",
  "creator_username": "cluster-operator@example.invalid"
}
```

The optional `cpu_profile` accepts only `standard` (the default) or `low-share`.
Existing plan files remain valid and retain the original resource budget. Set
`"cpu_profile": "low-share"` explicitly to qualify the same complete probe with
a smaller CPU reservation. Arbitrary CPU values are not accepted. This choice
applies only to the temporary canary; production pool resource profiles stay
unchanged.

Add `--qualification-canary-plan /private/path/qualification.json` and
`--qualification-admission-policies /private/path/policies.json` to the existing
reviewed renderer command; the second option is required with the first and the
renderer refuses to run without it. `policies.json` is the operator's own capture
of the target cluster's admission policies, taken in the same maintenance window:

```sh
kubectl --context "$CONTEXT" get validatingadmissionpolicies -o json > /private/path/policies.json
```

A dump issued with `--output json` may also be a directory of single-object files.
The renderer reads policies only, ignores bindings, and rejects duplicate names
and malformed objects rather than guessing.

The new `qualification-canary.json` contains the Pod. The separate
`qualification-priority-class.json` contains `victron-qualification`, with
priority zero, `preemptionPolicy: Never` and `globalDefault: false`. One
`qualification-admission-<policy>.json` is written for every cluster policy that
can single the probe out (see below), and `qualification-admission-coverage.json`
records how each policy was classified. In `foundations.json` the only changed
policies are `victron-private-nuc-kvm-workers` and the guest gate
`private-ephemeral-workers`, both named in that coverage file. Compare with output
from the same command without the option: all pool definitions, network policy,
node guard and routing must be identical.
Do not apply a whole rendered directory as a shortcut for this qualification.

Only one exact canary is authorized at a time. Qualify public and private site
images **sequentially**, using a distinct name and digest for each plan:

- `public` uses the public image's `overlay2` bootstrap and contains no
  `RUNNER_PRIVATE_*` inputs.
- `private` uses `ci-tmpfs-2gi`, `overlayfs` and the existing exact downward API
  memory/profile references. The 2 GiB tmpfs lives inside the sandbox, not in a
  Kubernetes memory-backed volume.

Both modes use the fixed `start-runner.sh` entry point with
`RUNNER_RESERVE_QUALIFICATION=1`. No JIT configuration, GitHub secret, Kubernetes
token, arbitrary command, host volume or extra container is accepted. CREATE
requires the exact operator identity. UPDATE requires an already matching
`oldObject` identity, allowing kubelet status updates without letting another
Pod become a canary. DELETE remains outside these admission rules for cleanup;
normal Kubernetes authorization still applies.

## Gate coverage

The NUC worker contract was never the only gate. On the live cluster
`nuc-ci-capacity-arc-identity` also matches `runtimeClassName ==
victron-private-nuc-kvm` and denies CREATE unless the caller is
`system:serviceaccount:runner-reserve-system:victron-reserve-controller`. It
exists because NUC CI workers must be sealed ARC EphemeralRunners so the capacity
controller can charge them; an operator-created probe has no such owner, so that
policy rejects it before the worker contract is even consulted. A canary rendered
without that allowance is structurally impossible, and the refusal an operator
sees comes from the capacity gate, not from the policy this document used to
describe.

The renderer therefore selects gates by reading the policies, never by name. A
policy is a gate when it admits `pods` CREATE (in any API group wildcard or `""`
group, `pods` or `*` resource) and its spec contains one of the probe's
distinctive literals: the Pod name, namespace, service account, reserve identity
(`system:serviceaccount:<namespace>:<service_account>`), runtime class, image
digest, PriorityClass, the `qualification-` name prefix, the operator's own
username, or any label key/value, node-selector key/value, container name and
environment name the Pod carries. A `matchResources` `namespaceSelector` or
`objectSelector` also counts, because a selector can pick the probe out without
naming anything. Short generic tokens are ignored, so a policy
is selected by evidence, not by coincidence. A future gate that names the
namespace, the runtime class, a worker label or the probe image is covered
automatically; adding one requires no renderer change.

A selected policy keeps its `matchConditions`, `variables` and every validation
untouched. The first match condition gains `&& !(<exact canary identity>)`; a
policy with no match conditions gains a single `not-qualification-canary`
condition. The gate is therefore lifted from exactly one object — the complete
identity, label set, image, runtime class, service account and node selector —
and from nothing else, so every other create path is judged by exactly the rules
it was judged by before. The NUC worker contract is the one exception: it keeps
its scope and receives canary-specific alternatives for the resource tuple,
environment and lifecycle, because it is the contract that makes the probe safe.
Nothing widens the creator identity or the capacity accounting of any other
create.

`qualification-admission-coverage.json` lists every policy considered. `covered:
true` means `narrowed` (the worker contract), `excluded` (a cluster copy, emitted
for the operator to apply), or `rendered` (covered by the emitted
`foundations.json`). `covered: false` records `not-admitted` for policies that
cannot intercept a Pod CREATE and `not-referenced` for policies that name nothing
about the probe. Read this file before applying: the selection is textual, so a
gate that stops the probe without naming any of the literals above cannot be
discovered by the renderer and has to be found by that review.

## Acceptance and rollback

Before applying anything, review the exact emitted policy and Pod; validate them
against the cluster's actual Kubernetes API with server-side dry runs and inspect
the policy's type-checking status. The CEL unit tests below do not replace that
integration check. A Pod dry run against the unchanged policies is expected to
reject the qualification environment: the NUC worker contract denies an unknown
image, and `nuc-ci-capacity-arc-identity` denies any CREATE that is not the reserve
controller. The reviewed allowances must be installed in the authorized maintenance
step before either refusal can clear.

Kubernetes Priority admission obtains the preemption policy from the selected
PriorityClass. An explicit `preemptionPolicy: Never` without a corresponding class
is rejected before validating admission policies run. First server-dry-run the
emitted PriorityClass. Create it only if it is absent and that creation has been
approved; record its returned UID. If it already exists, verify its exact name,
value zero, `Never` policy and non-default status; do not replace or modify it.
The canary policy requires that exact class and the priority zero resolved by
the API server. There is no configurable priority or class-name override.
See [non-preempting PriorityClass](https://kubernetes.io/docs/concepts/scheduling-eviction/pod-priority-preemption/#non-preempting-priorityclass).

A matching `observedGeneration` and empty type-check warnings do not by themselves
prove that a Pod request will use the updated admission policy. Treat the exact
positive Pod server dry run as a separate readiness check. Hash its body once
and submit those same bytes on stdin (`-f -`) for every probe. Bound this phase to
30 seconds from the first probe, with each call limited to at most 5 seconds and
the remaining total budget. Only the expected rejection from the preceding image
policy may be retried within that window. Stop on transport, authorization,
schema or unrelated policy errors; retain every response and restore the
previous policy if readiness fails. This does not authorize a runtime retry.

After the positive dry run succeeds, verify all planned negative cases are
denied by the intended admission policy. A wrong-namespace case needs the same
service-account name to exist in its selected namespace: an earlier missing
service-account error does not test the policy. Compare all protected fields in
the accepted Pod response with the reviewed plan, then refresh absence and
capacity checks before creating the one authorized Pod.

Ensure the candidate image is already present by digest on the selected node,
the existing node guard has healthy TLS and the node has sufficient free disk,
CPU and memory. The Pod keeps `imagePullPolicy: Never`, the gVisor RuntimeClass,
existing scoped egress and cross-namespace exclusive NUC anti-affinity. It cannot
preempt existing jobs and waits for active workers to finish. No service or runner
is restarted by rendering this plan.

The `standard` budget requests 500m CPU; `low-share` requests 100m. Both retain
the 2 CPU limit, 3/6 GiB memory and 1/20 GiB ephemeral storage (request/limit),
16 GiB disk scratch, and the existing RuntimeClass overhead. Including that
100m CPU overhead, the scheduler must have 600m or 200m available respectively.
The CPU reservation controls scheduling and the relative share during contention;
it is not a measured minimum or a guarantee that the probe will finish. The
unchanged 2 CPU ceiling allows bounded bursts for nested Docker, image unpacking,
BuildKit and PostgreSQL startup. The probe performs no full project compilation.

Use `low-share` only after checking current reservations, queued CI and node
capacity. It runs the same TLS, isolation, toolchain, offline npm, BuildKit,
Compose and PostgreSQL checks. No test, per-step deadline or admission condition
is skipped. `activeDeadlineSeconds` remains 600 and termination grace 15 seconds.
Capture the selected CPU profile, image digest, rendered inputs, Pod status,
elapsed time, CPU usage/throttling and qualification log before cleanup; do not
record credentials. A failed or timed-out qualification is not acceptance. A
successful low-share probe does not establish general CI capacity or worst-case
performance while other services are busy.

### Snapshot, apply and restore

Capture the exact objects the render touches before changing anything. Both
lists are in `qualification-admission-coverage.json`: every `covered: true`
`cluster` entry needs its own snapshot, and `foundations.json` replaces the two
rendered policies. Snapshot each one with its spec digest:

```sh
for name in $(jq -r '.policies[] | select(.covered and .source == "cluster") | .name' qualification-admission-coverage.json); do
  kubectl --context "$CONTEXT" get validatingadmissionpolicy "$name" -o json > "snapshot-$name.json"
  jq -S .spec "snapshot-$name.json" | sha256sum
done
```

Record every digest together with the object UID. For `victron-private-nuc-kvm-workers`
and `private-ephemeral-workers` the snapshot is the live cluster object, not the
`foundations.json` copy: the diff against it is what proves the rendered change.
A snapshot that does not parse, or a live object that differs from what the coverage
file was rendered against, stops the procedure: re-dump and re-render rather than
reconciling by hand.

Apply only the reviewed objects: the rendered `foundations.json` policies and each
`qualification-admission-*.json`, each one server-side dry run first, then
`kubectl replace -f`. Diff the dry run against the live object and confirm the only
difference is the qualification allowance. Do not apply any other rendered file,
and do not create the Pod until every covered gate is live.

After each attempt, delete only that exact Pod, then restore every snapshot. A
plain `kubectl replace -f snapshot-<name>.json` reintroduces the recorded
`metadata.resourceVersion`, which is stale as soon as the allowance landed: the
API rejects it with `409 Conflict` and the allowance stays installed. Fetch the
live object, confirm its UID and that its spec is the amended one this render
produced, put the snapshot's spec onto that current object and replace that:

```sh
name=nuc-ci-capacity-arc-identity
kubectl --context "$CONTEXT" get validatingadmissionpolicy "$name" -o json > "current-$name.json"
jq -S .spec "current-$name.json" | sha256sum      # the allowance that was applied
jq -s '.[0].metadata.resourceVersion as $rv | .[1] | .metadata.resourceVersion = $rv' \
  "current-$name.json" "snapshot-$name.json" > "restore-$name.json"
kubectl --context "$CONTEXT" replace -f "restore-$name.json"
```

A conflict on that replace means something else touched the object: re-read, re-diff
and stop instead of retrying blind. Then prove the restore by comparison rather than
by assumption:

```sh
kubectl --context "$CONTEXT" get validatingadmissionpolicy <name> -o json | jq -S .spec | sha256sum
```

That digest must equal the one recorded before the change; `metadata.resourceVersion`
and `metadata.generation` legitimately differ after a replace, the spec must not.
Re-render with the same inputs and no canary options and confirm its
`foundations.json` policies also match the restored live objects. Then confirm the
candidate name and image are rejected again by an unchanged
server-side dry run of the same Pod bytes. Leave production pool images, Actions
routing and JIT issuance unchanged. Promotion, if approved later, is a separate
reviewed configuration change.

CREATE admission is not the last gate. The NUC binding policy admits a
`pods/binding` only for a Pod holding a capacity grant issued by the capacity
controller, so the probe is scheduled only after that controller seals it. A
Pending probe whose Pod was accepted is a capacity or scheduling observation, not
an admission failure; confirm the grant and the actual node assignment before
judging the qualification.
If this attempt created the temporary PriorityClass, remove it only after the
owned Pod is gone and no other Pod references the class, using the recorded UID
as a deletion precondition. Preserve a pre-existing class and stop for ownership
review if its UID or specification changed. Rendering never creates or deletes
cluster resources automatically.

## Host readiness endpoint and IPv4 options

The node guard reserves the `inet victron_ci_guard_ipv4` table in its own network
namespace. Before opening its TCP listener, it installs and verifies a filter
for its exact configured IPv4 address and TCP port 19999. That endpoint drops
IPv4 packets with IP options (`ip hdrlength > 5`). Ordinary TCP options, including
timestamps, window scaling and SACK, are separate from IP options and remain
unchanged. Other addresses, ports, IPv6 and the existing worker bridge rules are
not broadened or blocked by this additional filter. Do not use this endpoint
for connections that require IPv4 options.

The dedicated table is independent of worker count. Its expected identity comes
from the guard's own atomic nft transaction and must match a fresh readback;
subsequent checks retain the existing configured firewall-check interval. The
table remains installed when the guard stops. If checking or repairing this
protection fails, admission is revoked and the listener is stopped, rather than
relying on an HTTP rejection after TCP processing. The guard owns only its two
named tables; do not allocate these names to another firewall manager. It does
not flush the full ruleset or edit the host's firewall configuration files.

Both supplied node-guard units use `Restart=always` with `RestartSec=3`, so the
clean listener exit after a protection failure requests a service restart,
subject to systemd start-rate limits. Each new process must verify the filter
again before listening. A deliberate service stop is not automatically undone.
These are source-unit guarantees; verify the installed unit and any drop-ins
before relying on them. See the existing
[guard lifecycle prerequisites](NUC_KVM_CANDIDATE.md#host-and-network-prerequisites).

Retaining the table across process exit is intentional: never remove it during
ordinary restart, repair failure or temporary shutdown. Its rules do not survive
destruction of the network namespace or host reboot; startup verification must
recreate them. Only after the guard is permanently retired, restart/activation
paths are disabled, dependent workers are drained and the listener is confirmed
absent may an operator separately remove this exact owned
`inet victron_ci_guard_ipv4` table in its verified namespace. Confirm ownership
and its recorded rule identity first; stop on unexpected contents. Do not delete
the separate worker `bridge victron_ci_reserve` table or flush other tables as
part of that cleanup. This document performs or authorizes none of those actions.

This is a partial reduction of the
[CVE-2026-98432](https://ubuntu.com/security/CVE-2026-98432) attack surface, not a
kernel fix or deployment acceptance. The local INPUT hook follows IPv4 fragment
reassembly and precedes the vulnerable TCP request processing. Earlier IPv4
option parsing, other listening ports, other network namespaces and previously
created socket/request state are outside this filter's guarantee. Periodic
readback cannot eliminate the interval after privileged external rule removal;
trusted host administration and persistent rule ownership remain prerequisites.
An unresponsive process or nft command can also delay detection. TLS, gVisor and
readiness rejection do not themselves repair the host kernel.

Before relying on this mitigation, separately verify the deployed guard source,
the listener's network namespace, the exact installed rule, normal TLS access
and rejection of option-bearing/fragmented test traffic in an approved isolated
environment. Preserve the hold for a supported fixed running host kernel or a
separately approved, evidenced risk decision. Source tests neither change the
live firewall nor authorize a service restart, runner activation or a waiver of
that host acceptance requirement.

## Repeatable software checks

```sh
python3 tests/test_runner_qualification.py -v
cd tests/cel
go test -count=1 -mod=readonly ./...
```

The Python checks verify output isolation, all 43 fixture pools, node-guard
discovery, and that a gate which names the probe is covered while an unrelated
policy is left alone. The separate locked Go module evaluates the **emitted
expressions** with the CEL interpreter against positive production and all
combinations of both bootstrap modes and CPU profiles,
malformed inputs, identity changes, JIT mixing and UPDATE escapes, plus one suite
per emitted cluster allowance: the exact canary is accepted there while a
different name, image, runtime class or marker is still denied and the original
production path is unchanged. Compile errors
fail the test; they cannot count as successful negative cases. These are dynamic
CEL fixtures, not a Kubernetes API server or a claim of hardware acceptance.
