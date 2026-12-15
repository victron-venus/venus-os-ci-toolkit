#!/usr/bin/env python3
"""Render repository-scoped ephemeral ARC pools. Rendering never deploys resources."""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import re
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('reserve_pool', ROOT.parent / 'runner-reserve/render_pool.py')
RESERVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RESERVE)
PROFILES = ('ci', 'automation', 'release', 'lan', 'arm64')
NUC_PROFILES = ('ci', 'automation', 'release')
OPPORTUNISTIC_PROFILES = ('ci', 'automation')
PINNED = re.compile(r'^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$')
SCOPE = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')
RUNNER_HOME = '/home/runner'
TOOL_CACHE = '/opt/hostedtoolcache'
PRIVATE_ADMISSION = 'private-ephemeral-workers'
HOSTNAME_LABEL = 'kubernetes.io/hostname'
SHARED_RUNTIME = 'victron-reserve'
EXCLUSIVE_RUNTIME = 'victron-private-exclusive'
SANDBOX_RUNTIMES = (SHARED_RUNTIME, EXCLUSIVE_RUNTIME)
NUC_RUNTIME = 'victron-private-nuc-kvm'
# The broker's container lane runs a Pod of the same gVisor runtime class that is
# not an ARC worker: no EphemeralRunner, no ARC identity labels and the broker's
# own ServiceAccount. It lives in its own namespace because the Pod needs the
# namespace's Pod Security level to admit the daemon the ARC worker also runs,
# while the broker's own namespace stays `restricted`. Exactly this namespace and
# this runtime class are delegated to the broker container policy that
# k3s-self-healing records in `deployments/10-private-runners/nuc-capacity`;
# every other namespace keeps the complete contract below.
BROKER_NAMESPACE = 'jit-runner-broker-containers'
SCOPE_LABEL = 'private-runners.github.io/scope'
ARCH_LABEL = 'kubernetes.io/arch'
ADMISSION_API = 'admissionregistration.k8s.io/v1'
ADMISSION_POLICY_KIND = 'ValidatingAdmissionPolicy'
FOUNDATIONS_FILE = 'foundations.json'
JSON_SUFFIX = '.json'
RUNTIME_CLASS_MATCH = 'has(object.spec.runtimeClassName) && object.spec.runtimeClassName == '
PROFILE_LABEL = 'private-runners.github.io/profile'
SERIAL_LABEL = 'private-runners.github.io/serial-domain'
CONCURRENCY_LABEL = 'private-runners.github.io/concurrency'
QUALIFICATION_LABEL = 'private-runners.github.io/qualification'
QUALIFICATION_CPU_REQUESTS = {'standard': '500m', 'low-share': '100m'}
QUALIFICATION_PRIORITY_CLASS = 'victron-qualification'
QUALIFICATION_COVERAGE_FILE = 'qualification-admission-coverage.json'
QUALIFICATION_POLICY_PREFIX = 'qualification-admission-'
QUALIFICATION_NAME_PREFIX = 'qualification-'
QUALIFICATION_WORKER_POLICY = NUC_RUNTIME + '-workers'
POLICY_NAME = re.compile(r'^[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?$')
DOCKER_DATA = '/var/lib/docker'
DOCKER_SCRATCH_SIZE = '16Gi'
# Embed the checked startup code; native workers have no ConfigMap dependency.
NATIVE_DOCKER_BOOT = (ROOT / 'native-docker.sh').read_text()
NATIVE_BOOT = '''set -euo pipefail
umask 077
test -n "${ACTIONS_RUNNER_INPUT_JITCONFIG:-}"
test ! -e /home/runner/.runner
cp -R /actions-runner/. /home/runner/
mkdir -p /home/runner/_work /opt/hostedtoolcache
cd /home/runner
if [ -n "${DOCKER_HOST:-}" ]; then
  for attempt in $(seq 1 90); do
    docker info >/dev/null 2>&1 && break
    test "$attempt" != 90 || exit 1
    sleep 1
  done
fi
# Jobs need normal checkout modes so Docker COPY works for non-root image users.
# The pod filesystem is disposable and never shared with another job.
umask 022
# ARC's ephemeral JIT configuration disables self-update. Run the listener as
# PID 1 so its failures reach ARC; run.sh maps several listener failures to 0.
exec ./bin/Runner.Listener run
'''


AUTOMATION_PRIORITY_CLASS = 'victron-private-automation-nonpreempting'
AUTOMATION_PRIORITY_VALUE = 100


class NucKvmConfig(NamedTuple):
    """One explicitly selected private CI scope; placement/resources are fixed."""
    scope: str
    image: str
    node_ip: str


class NucKvmTarget(NamedTuple):
    """One explicitly selected repository/profile pair."""
    scope: str
    profile: str


# The heavy CI tier is the only tier whose memory has to match the node that
# hosts it. A plan may lower it to the working set an operator measured.
HEAVY_MEMORY = ('13Gi', '16Gi')
MEMORY_QUANTITY = re.compile(r'[1-9][0-9]*(?:[.][0-9]+)?(?:Ki|Mi|Gi|Ti)')
# The image holds no memory pair of its own: this declaration travels with the
# sealed render and the wrapper compares the admitted pair to it exactly.
MEMORY_CONTRACT_ENV = 'RUNNER_PRIVATE_MEMORY_CONTRACT'
STORAGE_MODE_ENV = 'RUNNER_PRIVATE_DOCKER_STORAGE'


def memory_bytes(text):
    """Bytes for an integer Mi/Gi quantity, for request/limit ordering."""
    return int(float(text[:-2]) * {'Ki': 1024, 'Mi': 1024 ** 2,
                                   'Gi': 1024 ** 3, 'Ti': 1024 ** 4}[text[-2:]])


def heavy_ci_memory(data):
    """Read the optional measured heavy pair; default to the rendered tier."""
    value = data.get('heavy_ci_memory')
    if value is None:
        return HEAVY_MEMORY
    if isinstance(value, (list, tuple)) and len(value) == 2:
        request, limit = value
    elif isinstance(value, dict) and set(value) == {'request', 'limit'}:
        request, limit = value['request'], value['limit']
    else:
        raise ValueError('heavy_ci_memory requires exactly request and limit')
    if not all(isinstance(item, str) and MEMORY_QUANTITY.fullmatch(item) for item in (request, limit)):
        raise ValueError('heavy_ci_memory requires integer Mi or Gi quantities')
    if memory_bytes(request) >= memory_bytes(limit):
        raise ValueError('heavy_ci_memory requires a request below its limit')
    return (request, limit)


def private_modes(heavy=HEAVY_MEMORY):
    """The one declaration of every private Docker storage mode's memory pair.

    The wrapper inside the runner image keeps no copy of these values, so a
    storage mode cannot disagree with the sealed index behind the operator's
    back: the heavy mode is whatever pair the index declares, and the rendered
    worker carries that exact pair as MEMORY_CONTRACT_ENV.
    """
    return {
        'ci-tmpfs-2gi': ('ci', '3Gi', '6Gi'),
        'ci-heavy-tmpfs-6gi': ('ci', heavy[0], heavy[1]),
        'ci-bounded-heavy-v1-tmpfs-6gi': ('ci', '9Gi', '12Gi'),
        'automation-tmpfs-3gi': ('automation', '5Gi', '6Gi'),
    }


def memory_contract(request, limit):
    """The admitted pair as byte counts, the form the image compares as text."""
    return f'{memory_bytes(request)}:{memory_bytes(limit)}'


def declared_memory(mode, heavy, request, limit):
    """Whether one worker's pair is the pair its explicit storage mode declares."""
    declared = private_modes(heavy).get(mode)
    if declared is None:
        raise ValueError('Private storage mode has no declared memory contract: ' + mode)
    _, declared_request, declared_limit = declared
    if limit != declared_limit:
        return False
    if mode == 'ci-tmpfs-2gi':
        # Standard CI keeps its reviewed opt-in and may reserve up to its own
        # limit; the full-memory CI scope uses exactly that headroom.
        return memory_bytes(declared_request) <= memory_bytes(request) <= memory_bytes(limit)
    return request == declared_request


class NucKvmPlan(NamedTuple):
    """Complete NUC target set with explicitly scoped image/resource choices."""
    targets: tuple[NucKvmTarget, ...]
    image: str
    node_ip: str
    light_ci_scopes: tuple[str, ...] = ()
    low_share_ci_scopes: tuple[str, ...] = ()
    bounded_heavy_ci_scopes: tuple[str, ...] = ()
    bounded_heavy_image: str | None = None
    full_memory_ci_scopes: tuple[str, ...] = ()
    opportunistic_cpu_targets: tuple[NucKvmTarget, ...] = ()
    nonpreempting_automation_scopes: tuple[str, ...] = ()
    heavy_ci_memory: tuple[str, str] = HEAVY_MEMORY
    previous_image: str | None = None


class MpSandboxPlan(NamedTuple):
    """Targets that keep the reviewed reserve worker on the guest node."""
    targets: tuple
    image: str
    node_ip: str


def load_mp_sandbox_plan(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {'targets', 'image', 'node_ip'}:
        raise ValueError('MP sandbox plan requires exactly targets, image and node_ip')
    targets = data['targets']
    if (not isinstance(targets, list) or not targets
            or any(not isinstance(target, dict) or set(target) != {'scope', 'profile'}
                   for target in targets)):
        raise ValueError('Each MP sandbox target requires exactly scope and profile')
    plan = MpSandboxPlan(tuple(sorted(NucKvmTarget(**target) for target in targets)),
                         data['image'], data['node_ip'])
    if len(set(plan.targets)) != len(plan.targets):
        raise ValueError('Duplicate MP sandbox target')
    if not isinstance(plan.image, str) or not PINNED.fullmatch(plan.image):
        raise ValueError('MP sandbox image must be digest pinned')
    if not isinstance(plan.node_ip, str):
        raise ValueError('MP sandbox plan requires a node address')
    ipaddress.IPv4Address(plan.node_ip)
    return plan


def validate_mp_sandbox(rows, plan, sandbox_runtime, sandbox_image, node_ip, nuc_plan):
    """The guest lane is the base sandbox lane, not a second runtime contract."""
    if plan is None:
        return None
    if sandbox_runtime != SHARED_RUNTIME:
        raise ValueError('MP sandbox targets require the unchanged shared runtime')
    if plan.image != sandbox_image or plan.node_ip != node_ip:
        raise ValueError('MP sandbox image and node_ip must equal the render inputs')
    if nuc_plan is None:
        raise ValueError('MP sandbox targets must be moving out of an explicit NUC KVM plan')
    declared = {row['name']: row['profiles'] for row in rows}
    for target in plan.targets:
        check_guest_target(target, declared, rows, nuc_plan)
    return plan


def check_guest_target(target, declared, rows, nuc_plan):
    """One guest target must be declared, ci/automation, selected and reviewed."""
    if target.scope not in declared or target.profile not in declared[target.scope]:
        raise ValueError('MP sandbox target profile must be declared in its inventory row')
    if target.profile not in ('ci', 'automation'):
        raise ValueError('MP sandbox targets are limited to ci and automation')
    if target not in nuc_plan.targets:
        raise ValueError('MP sandbox target is not selected by the NUC KVM plan')
    storage = (validate_ci_storage if target.profile == 'ci' else validate_automation_storage)(
        next(row for row in rows if row['name'] == target.scope))
    if storage not in ('tmpfs-2gi', 'tmpfs-3gi', 'disk'):
        raise ValueError('MP sandbox target needs a reviewed storage profile')


class QualificationCanary(NamedTuple):
    """One temporary, credential-free probe; never an ARC pool or route."""
    name: str
    namespace: str
    service_account: str
    scope: str
    profile: str
    node: str
    runtime_class: str
    image: str
    bootstrap_profile: str
    creator_username: str
    cpu_profile: str = 'standard'


def load_qualification_canary(path):
    data = RESERVE.read_operator_json(path)
    fields = set(QualificationCanary._fields)
    required = fields - {'cpu_profile'}
    if (not isinstance(data, dict) or not (required | {'schema'}) <= set(data)
            or set(data) - fields - {'schema'}
            or type(data['schema']) is not int or data['schema'] != 1):
        raise ValueError('Qualification plan requires schema 1 and one complete exact tuple')
    result = QualificationCanary(**{key: data[key] for key in fields if key in data})
    if not isinstance(result.cpu_profile, str) or result.cpu_profile not in QUALIFICATION_CPU_REQUESTS:
        raise ValueError('Qualification CPU profile must be standard or low-share')
    return result


def load_admission_policies(path):
    """Read the cluster's current policy objects as the API returns them; never a summary."""
    path = Path(path)
    files = sorted(item for item in (path.iterdir() if path.is_dir() else [path])
                   if item.is_file() and item.suffix == JSON_SUFFIX)
    if not files:
        raise ValueError('Qualification requires the cluster ValidatingAdmissionPolicy dump')
    policies = {}
    for file in files:
        data = json.loads(file.read_text(), object_pairs_hook=_unique_object)
        documents = data['items'] if isinstance(data, dict) and data.get('kind') == 'List' else [data]
        for item in documents:
            if not isinstance(item, dict) or item.get('kind') != ADMISSION_POLICY_KIND:
                continue
            name = (item.get('metadata') or {}).get('name')
            if not isinstance(name, str) or not POLICY_NAME.fullmatch(name):
                raise ValueError('Admission policy dump requires every policy to carry a DNS name')
            if not isinstance(item.get('spec'), dict):
                raise ValueError('Admission policy dump requires every policy to carry a spec')
            if name in policies and policies[name] != item:
                raise ValueError('Admission policy dump repeats a policy name with different content')
            policies[name] = item
    if not policies:
        raise ValueError('Admission policy dump contains no ValidatingAdmissionPolicy')
    return [policies[name] for name in sorted(policies)]


def load_nuc_kvm_plan(path):
    """Read a strict plan, never an incremental patch or resource override."""
    data = json.loads(path.read_text(), object_pairs_hook=_unique_object)
    require_plan_shape(data)
    targets = plan_targets(data)
    selections = {key: plan_scope_list(data, key) for key in SCOPE_SELECTIONS}
    bounded_image = bounded_heavy_image(data, selections['bounded_heavy_ci_scopes'])
    return NucKvmPlan(targets, data['image'], data['node_ip'],
                      tuple(selections['light_ci_scopes']), tuple(selections['low_share_ci_scopes']),
                      tuple(selections['bounded_heavy_ci_scopes']), bounded_image,
                      tuple(selections['full_memory_ci_scopes']), plan_targets(data, 'opportunistic_cpu_targets'),
                      tuple(selections['nonpreempting_automation_scopes']), heavy_ci_memory(data),
                      previous_image(data))


# Validated in this order so the first reported problem stays the most specific.
SCOPE_SELECTIONS = ('nonpreempting_automation_scopes', 'light_ci_scopes', 'low_share_ci_scopes',
                    'full_memory_ci_scopes', 'bounded_heavy_ci_scopes')
PLAN_MESSAGES = {
    'light_ci_scopes': 'light_ci_scopes must be an explicit list of repository scopes',
    'low_share_ci_scopes': 'low_share_ci_scopes must be an explicit list of repository scopes',
    'bounded_heavy_ci_scopes': 'bounded_heavy_ci_scopes must be an explicit list of repository scopes',
    'full_memory_ci_scopes': 'full_memory_ci_scopes must be an explicit list of repository scopes',
    'nonpreempting_automation_scopes':
        'nonpreempting_automation_scopes requires an explicit list of repository scopes',
}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate key in NUC KVM plan')
        result[key] = value
    return result


def require_plan_shape(data):
    """Accept exactly the documented keys and explicit target structure."""
    required = {'targets', 'image', 'node_ip'}
    if (not isinstance(data, dict) or not required <= set(data)
            or set(data) - required - set(SCOPE_SELECTIONS)
            - {'bounded_heavy_image', 'opportunistic_cpu_targets', 'heavy_ci_memory', 'previous_image'}):
        raise ValueError('NUC KVM plan requires targets, image and node_ip, with optional scoped selections')
    if not isinstance(data['targets'], list) or not data['targets']:
        raise ValueError('NUC KVM plan requires an explicit nonempty target list')
    if any(not isinstance(target, dict) or set(target) != {'scope', 'profile'}
           for target in data['targets']):
        raise ValueError('Each NUC KVM target requires exactly scope and profile')


def plan_targets(data, key='targets'):
    """Parse one explicit scope/profile target list, rejecting partial entries."""
    entries = data.get(key, []) if key != 'targets' else data['targets']
    if key != 'targets' and (not isinstance(entries, list)
                             or any(not isinstance(target, dict) or set(target) != {'scope', 'profile'}
                                    for target in entries)):
        raise ValueError('opportunistic_cpu_targets requires an explicit list of scope/profile pairs')
    return tuple(NucKvmTarget(**target) for target in entries)


def plan_scope_list(data, key):
    """Read one optional selection as a list of literal repository scopes."""
    scopes = data.get(key, [])
    if not isinstance(scopes, list) or any(not isinstance(scope, str) for scope in scopes):
        raise ValueError(PLAN_MESSAGES[key])
    return scopes


def bounded_heavy_image(data, scopes):
    """Bounded heavy scopes and their distinct image must be given together."""
    if ('bounded_heavy_ci_scopes' in data) != ('bounded_heavy_image' in data):
        raise ValueError('Bounded heavy scopes and image must be specified together')
    if 'bounded_heavy_image' in data and (not scopes or data['bounded_heavy_image'] is None):
        raise ValueError('Bounded heavy selection must not be empty')
    return data.get('bounded_heavy_image')


def index_rows(index):
    """The inventory rows of a sealed index document or a private inventory."""
    if 'repositories' in index:
        return index['repositories']
    return [item.get('row', {}) for item in index.get('targets', [])]


def validate_heavy_routes(rows, pair=HEAVY_MEMORY):
    """A declared heavy pair must be served by a heavy route in the same selection."""
    if pair == HEAVY_MEMORY:
        return pair
    if not any(isinstance(row, dict) and row.get('ci_storage') == 'tmpfs-6gi-heavy'
               and row.get('ci_resource_class') == 'heavy' for row in rows):
        raise ValueError('heavy_ci_memory requires a heavy CI route in the same selection')
    return pair


def previous_image(data):
    """The image a re-pin is leaving, admitted beside the new pin until narrowed."""
    value = data.get('previous_image')
    if value is None:
        return None
    if not isinstance(value, str) or not PINNED.fullmatch(value):
        raise ValueError('previous_image must be one digest-pinned image')
    return value


def validate_nuc_kvm(rows, config, sandbox_runtime, node_ip):
    if config is None:
        return None
    plan, legacy = nuc_plan(config)
    validate_plan_identity(plan)
    validate_plan_selections(plan)
    validate_plan_address(plan, sandbox_runtime, node_ip)
    validate_plan_inventory(rows, plan, legacy)
    return normalized_plan(plan)


def nuc_plan(config):
    """Accept the legacy three-field config or one complete typed plan."""
    if isinstance(config, NucKvmConfig):
        if not all(isinstance(x, str) for x in config):
            raise ValueError('NUC KVM requires a typed scope, image and node address')
        return NucKvmPlan((NucKvmTarget(config.scope, 'ci'),), config.image, config.node_ip), True
    if isinstance(config, NucKvmPlan):
        return config, False
    raise ValueError('NUC KVM requires a typed config or complete plan')


def validate_plan_identity(plan):
    """The image, node address and explicit target list are all required."""
    if (not isinstance(plan.image, str) or not PINNED.fullmatch(plan.image)
            or not isinstance(plan.node_ip, str)):
        raise ValueError('NUC KVM requires a digest-pinned image and node address')
    if (not isinstance(plan.targets, tuple) or not plan.targets or not all_typed_targets(plan.targets, NUC_PROFILES)):
        raise ValueError('NUC KVM requires explicit typed CI, automation or release targets')
    if len(set(plan.targets)) != len(plan.targets):
        raise ValueError('Duplicate NUC KVM target')
    validate_image_flip(plan)


def validate_image_flip(plan):
    """A re-pin may admit exactly the previous digest beside the current one."""
    previous = plan.previous_image
    if previous is None:
        return
    if not isinstance(previous, str) or not PINNED.fullmatch(previous):
        raise ValueError('previous_image must be one digest-pinned image')
    if previous == plan.image or previous == plan.bounded_heavy_image:
        raise ValueError('previous_image must differ from every image this plan renders')


def all_typed_targets(targets, profiles):
    return all(isinstance(target, NucKvmTarget)
               and isinstance(target.scope, str) and SCOPE.fullmatch(target.scope)
               and isinstance(target.profile, str) and target.profile in profiles
               for target in targets)


def typed_scopes(scopes):
    return (isinstance(scopes, tuple)
            and all(isinstance(scope, str) and SCOPE.fullmatch(scope) for scope in scopes)
            and len(set(scopes)) == len(scopes))


def validate_plan_selections(plan):
    """Every optional selection must be typed, unique and already selected."""
    validate_selection(plan, 'nonpreempting_automation_scopes',
                       'Every priority scope must already be a selected NUC automation target', 'automation')
    validate_selection(plan, 'light_ci_scopes',
                       'Every light CI scope must already be a selected NUC CI target', 'ci')
    validate_selection(plan, 'low_share_ci_scopes',
                       'Every low-share CI scope must already be a selected NUC CI target', 'ci')
    if set(plan.light_ci_scopes) & set(plan.low_share_ci_scopes):
        raise ValueError('Light concurrency and low-share exclusive CI cannot overlap')
    validate_opportunistic(plan)
    validate_bounded_heavy(plan)
    validate_selection(plan, 'full_memory_ci_scopes',
                       'Every full-memory scope must already be a selected NUC CI target', 'ci')
    if set(plan.full_memory_ci_scopes) & (set(plan.light_ci_scopes) | set(plan.bounded_heavy_ci_scopes)):
        raise ValueError('Full-memory CI requires exclusive standard CI, not light or bounded heavy')


def validate_selection(plan, key, subset_message, profile):
    """One optional selection list: typed unique scopes that name selected targets."""
    scopes = getattr(plan, key)
    if not typed_scopes(scopes):
        raise ValueError(key + ' requires unique typed repository scopes')
    if any(NucKvmTarget(scope, profile) not in plan.targets for scope in scopes):
        raise ValueError(subset_message)


def validate_opportunistic(plan):
    targets = plan.opportunistic_cpu_targets
    if (not isinstance(targets, tuple) or not all_typed_targets(targets, OPPORTUNISTIC_PROFILES)):
        raise ValueError('opportunistic_cpu_targets requires typed CI or automation scope/profile pairs')
    if len(set(targets)) != len(targets):
        raise ValueError('Duplicate opportunistic CPU target')
    if any(target not in plan.targets for target in targets):
        raise ValueError('Every opportunistic CPU target must already be a selected NUC target')
    if {target.scope for target in targets} & set(plan.light_ci_scopes):
        raise ValueError('Opportunistic CPU targets cannot share a scope with light concurrency')
    if any(target.profile == 'ci' and target.scope in plan.low_share_ci_scopes for target in targets):
        raise ValueError('Opportunistic and low-share CPU selections cannot overlap for the same CI target')


def validate_bounded_heavy(plan):
    """Bounded heavy scopes need their own distinct, digest-pinned image."""
    if not typed_scopes(plan.bounded_heavy_ci_scopes):
        raise ValueError('bounded_heavy_ci_scopes requires unique typed repository scopes')
    if bool(plan.bounded_heavy_ci_scopes) != (plan.bounded_heavy_image is not None):
        raise ValueError('Bounded heavy scopes and image must be specified together')
    if not plan.bounded_heavy_ci_scopes:
        return
    if (not isinstance(plan.bounded_heavy_image, str)
            or not PINNED.fullmatch(plan.bounded_heavy_image)
            or plan.bounded_heavy_image == plan.image):
        raise ValueError('Bounded heavy requires its distinct digest-pinned derivative image')
    if any(NucKvmTarget(scope, 'ci') not in plan.targets for scope in plan.bounded_heavy_ci_scopes):
        raise ValueError('Every bounded heavy scope must already be a selected NUC CI target')
    if set(plan.bounded_heavy_ci_scopes) & set(plan.light_ci_scopes):
        raise ValueError('Bounded heavy cannot use light concurrency')


def validate_plan_address(plan, sandbox_runtime, node_ip):
    """The guard address must be unicast and separate from the shared runtime."""
    address = ipaddress.IPv4Address(plan.node_ip)
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        raise ValueError('NUC guard requires a unicast node address')
    if str(address) == node_ip or sandbox_runtime != SHARED_RUNTIME:
        raise ValueError('NUC must be separate from the existing shared node/runtime')


def validate_plan_inventory(rows, plan, legacy):
    """Each target must match exactly one explicitly private inventory row."""
    for target in plan.targets:
        selected = [row for row in rows if row['name'] == target.scope]
        if len(selected) != 1 or selected[0].get('visibility') != 'private':
            raise ValueError('NUC KVM scope must exist exactly once as private inventory')
        row = selected[0]
        if target.profile not in row['profiles']:
            raise ValueError('NUC KVM target profile must be declared in its inventory row')
        if target.profile == 'ci':
            validate_ci_target(plan, target, row, legacy)
        elif target.profile == 'automation' and validate_automation_storage(row) != 'tmpfs-3gi':
            raise ValueError('NUC KVM automation requires explicit tmpfs-3gi')


def validate_ci_target(plan, target, row, legacy):
    """Standard, light, low-share, full-memory and bounded heavy CI storage pairs."""
    mode = (row.get('ci_resource_class', 'standard'), validate_ci_storage(row))
    if legacy and mode != ('standard', 'tmpfs-2gi'):
        raise ValueError('Legacy NUC KVM supports only explicit standard CI tmpfs-2gi')
    if mode not in (('standard', 'tmpfs-2gi'), ('heavy', 'tmpfs-6gi-heavy')):
        raise ValueError('NUC KVM CI requires standard tmpfs-2gi or heavy tmpfs-6gi-heavy')
    if target.scope in plan.light_ci_scopes and mode != ('standard', 'tmpfs-2gi'):
        raise ValueError('Light concurrency supports only standard CI with tmpfs-2gi')
    if target.scope in plan.bounded_heavy_ci_scopes and mode != ('heavy', 'tmpfs-6gi-heavy'):
        raise ValueError('Bounded heavy requires an explicitly heavy CI inventory row')
    if target.scope in plan.full_memory_ci_scopes and mode != ('standard', 'tmpfs-2gi'):
        raise ValueError('Full-memory CI requires standard CI with tmpfs-2gi')
    # Low-share keeps the exclusive worker contract and changes only CPU
    # reservation; both validated storage/resource pairs retain their full
    # memory, disk and tmpfs budgets.


def normalized_plan(plan):
    """Canonical, sorted form of every explicitly selected target and scope."""
    return NucKvmPlan(tuple(sorted(plan.targets)), plan.image, plan.node_ip,
                      tuple(sorted(plan.light_ci_scopes)), tuple(sorted(plan.low_share_ci_scopes)),
                      tuple(sorted(plan.bounded_heavy_ci_scopes)), plan.bounded_heavy_image,
                      tuple(sorted(plan.full_memory_ci_scopes)),
                      tuple(sorted(plan.opportunistic_cpu_targets)),
                      tuple(sorted(plan.nonpreempting_automation_scopes)), plan.heavy_ci_memory,
                      plan.previous_image)


def name(scope, profile):
    return 'private-' + hashlib.sha256(scope.encode()).hexdigest()[:12] + '-' + profile


def validate_listener_node(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z0-9](?:[-a-z0-9.]{0,61}[a-z0-9])?', value):
        raise ValueError('Listener node must be a valid hostname label')
    return value


def validate_profiles(row):
    if row.get('ci_resource_class', 'standard') not in ('standard', 'heavy'):
        raise ValueError('Unknown CI resource class')
    profiles = row['profiles']
    if not isinstance(profiles, list) or not profiles or any(p not in PROFILES for p in profiles):
        raise ValueError('Unsupported or empty worker profile')
    if len(set(profiles)) != len(profiles):
        raise ValueError('Duplicate worker profile')
    if {'lan', 'release'} <= set(profiles):
        raise ValueError('Choose one release route: sandbox release or LAN')
    validate_ci_storage(row)
    validate_automation_storage(row)


def validate_ci_storage(row):
    storage = row.get('ci_storage', 'disk')
    if storage not in ('disk', 'tmpfs-2gi', 'tmpfs-6gi-heavy'):
        raise ValueError('Unknown private CI storage mode')
    if storage == 'tmpfs-2gi' and (
            'ci' not in row['profiles'] or row.get('ci_resource_class', 'standard') != 'standard'):
        raise ValueError('The 2Gi tmpfs candidate supports only standard CI')
    if storage == 'tmpfs-6gi-heavy' and (
            row.get('visibility') != 'private' or 'ci' not in row['profiles']
            or row.get('ci_resource_class') != 'heavy'):
        raise ValueError('The 6Gi tmpfs candidate requires explicitly private heavy CI')
    return storage


def validate_automation_storage(row):
    storage = row.get('automation_storage', 'disk')
    if storage not in ('disk', 'tmpfs-3gi'):
        raise ValueError('Unknown private automation storage mode')
    if storage == 'tmpfs-3gi' and (
            row.get('visibility') != 'private' or 'automation' not in row['profiles']):
        raise ValueError('The 3Gi tmpfs candidate requires explicitly private automation')
    return storage


def validate_lan(row):
    for destination in row.get('lan_egress', []):
        network = ipaddress.ip_network(destination['cidr'])
        if network.version != 4 or network.prefixlen != 32:
            raise ValueError('LAN destinations must be exact IPv4 /32 hosts')
        if type(destination['port']) is not int or not 1 <= destination['port'] <= 65535:
            raise ValueError('Invalid LAN TCP port')
    if 'lan' in row['profiles'] and not row.get('lan_egress'):
        raise ValueError('LAN profile requires explicit destinations')


def validate_inventory(inventory):
    rows = inventory['repositories']
    seen = set()
    for row in rows:
        scope = row['name']
        if not SCOPE.fullmatch(scope) or scope in seen or row.get('visibility') != 'private':
            raise ValueError('Inventory requires unique explicitly private owner/repository scopes')
        seen.add(scope)
        validate_profiles(row)
        validate_lan(row)
        if 'listener_node' in row:
            validate_listener_node(row['listener_node'])
    return rows


def values(row, profile, sandbox_image, native_image, node_ip, arm_node='h7', listener_node='mp',
           sandbox_runtime=SHARED_RUNTIME):
    storage, automation_storage = values_inputs(row, profile, sandbox_image, native_image, sandbox_runtime)
    result = reserve_values(row, profile, sandbox_image, node_ip, listener_node)
    labels = result['template']['metadata']['labels']
    labels[SCOPE_LABEL] = name(row['name'], 'scope')
    labels[PROFILE_LABEL] = profile
    spec = result['template']['spec']
    spec['restartPolicy'] = 'Never'
    spec['serviceAccountName'] = 'reserve-worker' if profile in SANDBOX_PROFILES else 'private-worker'
    spec['containers'][0]['resources'] = workload_resources(profile)
    if profile in SANDBOX_PROFILES:
        heavy = profile == 'ci' and row.get('ci_resource_class') == 'heavy'
        sandbox_worker(result, profile, heavy, storage, automation_storage, sandbox_runtime)
    else:
        native_worker(result, profile, native_image, arm_node)
    return result


SANDBOX_PROFILES = ('ci', 'automation', 'release')


def values_inputs(row, profile, sandbox_image, native_image, sandbox_runtime):
    """Validate the storage, runtime, profile and pinned images for one worker."""
    storage = validate_ci_storage(row)
    automation_storage = validate_automation_storage(row)
    if (storage != 'disk' or automation_storage != 'disk') and sandbox_runtime != SHARED_RUNTIME:
        raise ValueError('The tmpfs candidate requires the unchanged shared runtime')
    if sandbox_runtime not in SANDBOX_RUNTIMES:
        raise ValueError('Unknown private sandbox runtime')
    if profile not in row['profiles'] or not all(PINNED.fullmatch(i) for i in (sandbox_image, native_image)):
        raise ValueError('Declared profile and digest-pinned images required')
    return storage, automation_storage


def reserve_values(row, profile, sandbox_image, node_ip, listener_node):
    """Reuse the reviewed reserve bootstrap, runtime and worker isolation contract."""
    scope = row['name']
    fake_inventory = {'organizations': [], 'repositories': [{'name': scope}],
                      'profiles': {profile: name(scope, profile)}}
    result = RESERVE.pool_values(scope, profile, sandbox_image, 'mp', node_ip, fake_inventory)
    result.update({'runnerScaleSetName': name(scope, profile),
                   'scaleSetLabels': [name(scope, profile)],
                   'githubConfigSecret': 'private-runner-app-' + scope.split('/')[0].lower()})
    listener_spec = result['listenerTemplate']['spec']
    listener_spec['securityContext'] = {'seccompProfile': {'type': 'RuntimeDefault'}}
    listener_spec['nodeSelector'] = {
        HOSTNAME_LABEL: validate_listener_node(row.get('listener_node', listener_node))}
    listener_spec['containers'][0]['resources'] = {'requests': {'cpu': '5m', 'memory': '32Mi'},
                                                   'limits': {'cpu': '100m', 'memory': '192Mi'}}
    return result


def workload_resources(profile):
    """Default worker resources before any profile-specific override."""
    if profile == 'ci':
        request_cpu, request_memory, limit_cpu = '1900m', '1Gi', '4'
    else:
        request_cpu = '50m'
        request_memory = '1Gi' if profile == 'automation' else '512Mi'
        limit_cpu = '1'
    return {'requests': {'cpu': request_cpu, 'memory': request_memory, 'ephemeral-storage': '1Gi'},
            'limits': {'cpu': limit_cpu,
                       'memory': {'ci': '6Gi', 'automation': '4Gi'}.get(profile, '2Gi'),
                       'ephemeral-storage': '20Gi'}}


def sandbox_worker(result, profile, heavy, storage, automation_storage, sandbox_runtime):
    """Apply the sandbox runtime, Docker scratch and exact tmpfs opt-in mode."""
    spec = result['template']['spec']
    spec['runtimeClassName'] = sandbox_runtime
    spec['volumes'] = [{'name': 'docker-data', 'emptyDir': {'sizeLimit': DOCKER_SCRATCH_SIZE}}]
    spec['containers'][0]['volumeMounts'] = [{'name': 'docker-data', 'mountPath': DOCKER_DATA}]
    if heavy:
        # Covers native build/test suites formerly split between a large runner
        # and Docker sidecar. Namespace limits admit only one heavy worker and
        # reject a concurrent standard worker while it is present.
        spec['containers'][0]['resources'] = {
            'requests': {'cpu': '1500m', 'memory': HEAVY_MEMORY[0], 'ephemeral-storage': '2Gi'},
            'limits': {'cpu': '3', 'memory': HEAVY_MEMORY[1], 'ephemeral-storage': '30Gi'}}
    mode = tmpfs_mode(profile, storage, automation_storage)
    runner = spec['containers'][0]
    if mode == 'ci-tmpfs-2gi':
        runner['resources']['requests']['memory'] = '3Gi'
    elif mode == 'automation-tmpfs-3gi':
        runner['resources']['requests']['memory'] = '5Gi'
        runner['resources']['limits']['memory'] = '6Gi'
    runner['env'].append({'name': 'RUNNER_DOCKER_STORAGE_DRIVER',
                          'value': 'overlayfs' if mode else 'overlay2'})
    if mode:
        runner['env'] += private_storage_env(mode)


def tmpfs_mode(profile, storage, automation_storage):
    """Return the exact private Docker storage mode this worker opts into."""
    if profile == 'ci' and storage == 'tmpfs-2gi':
        return 'ci-tmpfs-2gi'
    if profile == 'ci' and storage == 'tmpfs-6gi-heavy':
        return 'ci-heavy-tmpfs-6gi'
    if profile == 'automation' and automation_storage == 'tmpfs-3gi':
        return 'automation-tmpfs-3gi'
    return None


def private_storage_env(mode):
    return [
        {'name': 'RUNNER_PRIVATE_DOCKER_STORAGE', 'value': mode},
        {'name': 'RUNNER_PRIVATE_NAMESPACE', 'valueFrom': {'fieldRef': {'fieldPath': 'metadata.namespace'}}},
        {'name': 'RUNNER_PRIVATE_PROFILE', 'valueFrom': {'fieldRef': {
            'fieldPath': "metadata.labels['private-runners.github.io/profile']"}}},
        *[{'name': 'RUNNER_PRIVATE_MEMORY_' + suffix, 'valueFrom': {'resourceFieldRef': {
            'containerName': 'runner', 'resource': resource + '.memory', 'divisor': '1'}}}
          for suffix, resource in [('LIMIT', 'limits'), ('REQUEST', 'requests')]],
    ]


def native_worker(result, profile, native_image, arm_node):
    """Replace the sandbox worker with the native, disposable-filesystem worker."""
    spec = result['template']['spec']
    result['template']['metadata']['labels'].pop(RESERVE.LABEL)
    spec.pop('runtimeClassName')
    if profile == 'arm64':
        node, arch = arm_node, 'arm64'
    else:
        node, arch = 'mp', 'amd64'
    spec['nodeSelector'] = {HOSTNAME_LABEL: node, ARCH_LABEL: arch}
    spec['securityContext'] = {'runAsUser': 1001, 'runAsGroup': 121, 'fsGroup': 121,
                               'seccompProfile': {'type': 'RuntimeDefault'}}
    security = {'runAsNonRoot': True, 'allowPrivilegeEscalation': False,
                'readOnlyRootFilesystem': True, 'capabilities': {'drop': ['ALL']}}
    # A fresh per-pod emptyDir mount, not a host temporary file.
    mounts = {'home': RUNNER_HOME, 'tools': TOOL_CACHE, 'tmp': '/tmp'}  # nosec B108
    runner = {'name': 'runner', 'image': native_image, 'imagePullPolicy': 'IfNotPresent',
              'command': ['/bin/bash', '-c'], 'args': [NATIVE_BOOT], 'securityContext': security,
              'env': [{'name': 'HOME', 'value': RUNNER_HOME},
                      {'name': 'RUNNER_TOOL_CACHE', 'value': TOOL_CACHE},
                      {'name': 'AGENT_TOOLSDIRECTORY', 'value': TOOL_CACHE},
                      {'name': 'ImageOS', 'value': 'ubuntu24'}],
              'resources': {'requests': {'cpu': '250m' if profile == 'lan' else '50m',
                                         'memory': '256Mi', 'ephemeral-storage': '512Mi'},
                            'limits': {'cpu': '2', 'memory': '3Gi', 'ephemeral-storage': '12Gi'}},
              'volumeMounts': [{'name': k, 'mountPath': v} for k, v in mounts.items()]}
    spec['containers'] = [runner]
    spec['volumes'] = [{'name': k, 'emptyDir': {'sizeLimit': '12Gi' if k == 'home' else '2Gi'}}
                       for k in mounts]
    if profile == 'arm64':
        native_docker_sidecar(spec, runner, native_image)


def native_docker_sidecar(spec, runner, native_image):
    """Trusted private arm64 keeps native Docker support without host access."""
    runner['env'].append({'name': 'DOCKER_HOST', 'value': 'unix:///docker-socket/docker.sock'})
    runner['volumeMounts'].append({'name': 'docker-socket', 'mountPath': '/docker-socket'})
    spec['initContainers'] = [{
        'name': 'docker', 'restartPolicy': 'Always', 'image': native_image,
        'command': ['/bin/bash', '-c'],
        'args': [NATIVE_DOCKER_BOOT],
        'securityContext': {'privileged': True, 'runAsUser': 0, 'runAsGroup': 0},
        'resources': {'requests': {'cpu': '50m', 'memory': '512Mi', 'ephemeral-storage': '512Mi'},
                      'limits': {'cpu': '1', 'memory': '2Gi', 'ephemeral-storage': '16Gi'}},
        'volumeMounts': [{'name': 'docker-socket', 'mountPath': '/docker-socket'},
                         {'name': 'docker-data', 'mountPath': '/docker-data'},
                         {'name': 'home', 'mountPath': RUNNER_HOME}]}]
    spec['volumes'] += [{'name': 'docker-socket', 'emptyDir': {'sizeLimit': '64Mi'}},
                        {'name': 'docker-data', 'emptyDir': {'sizeLimit': '16Gi'}}]


def sandbox_quota(profile, automation_tmpfs=False):
    # ARC keeps listeners in its controller namespace. This bounds aggregate
    # worker demand, including RuntimeClass overhead, across all repositories.
    budget = {'ci': ('8200m', '17Gi'), 'automation': ('2200m', '9Gi'), 'release': ('2200m', '5Gi')}[profile]
    if profile == 'ci':
        request_memory = '14Gi'
    elif profile == 'automation' and automation_tmpfs:
        request_memory = '6Gi'
    else:
        request_memory = '3Gi'
    return {'pods': '2', 'requests.cpu': '2000m' if profile == 'ci' else '1000m',
            'requests.memory': request_memory,
            'limits.cpu': budget[0], 'limits.memory': budget[1],
            'requests.ephemeral-storage': '3Gi', 'limits.ephemeral-storage': '40Gi'}


def private_sandbox_foundation(source, sandbox_runtime=SHARED_RUNTIME, automation_tmpfs=False,
                               heavy=HEAVY_MEMORY):
    item = copy.deepcopy(source)
    meta = item['metadata']
    if item['kind'] == 'ValidatingAdmissionPolicy':
        meta['name'] = PRIVATE_ADMISSION
        item['spec']['matchConstraints']['namespaceSelector']['matchLabels'] = {
            'runner-reserve.github.io/admission': 'private-worker'}
        item['spec']['validations'] = private_scratch_validations(item['spec']['validations'], heavy)
        if sandbox_runtime == EXCLUSIVE_RUNTIME:
            for rule in item['spec']['validations']:
                if rule['message'] == 'gVisor is mandatory':
                    rule['expression'] = (
                        RUNTIME_CLASS_MATCH + json.dumps(EXCLUSIVE_RUNTIME))
            item['spec']['validations'].extend([
                {'expression': "has(object.spec.restartPolicy) && object.spec.restartPolicy == 'Never'",
                 'message': 'Exclusive bind mounts require one container lifetime'},
                {'expression': "object.spec.containers.all(c, (!has(c.terminationMessagePath) || c.terminationMessagePath == '/dev/termination-log') && (!has(c.terminationMessagePolicy) || c.terminationMessagePolicy == 'File'))",
                 'message': 'Exclusive workers use the verified termination log path'},
            ])
    elif item['kind'] == 'ValidatingAdmissionPolicyBinding':
        meta['name'] = PRIVATE_ADMISSION
        item['spec']['policyName'] = PRIVATE_ADMISSION
    elif item['kind'] == 'Namespace':
        meta['name'] = meta['name'].replace('runner-reserve-', 'arc-private-')
        meta['labels']['app.kubernetes.io/part-of'] = 'private-ephemeral-runners'
        meta['labels']['runner-reserve.github.io/admission'] = 'private-worker'
    else:
        meta['namespace'] = meta['namespace'].replace('runner-reserve-', 'arc-private-')
        if item['kind'] == 'ResourceQuota':
            item['spec']['hard'] = sandbox_quota(meta['namespace'].removeprefix('arc-private-'), automation_tmpfs)
    return item


def exclusive_runtime_resources(private_policy):
    """Keep this class private even if a Pod bypasses the namespace label selector."""
    guard = copy.deepcopy(private_policy)
    guard['metadata']['name'] = 'private-exclusive-runtime-use'
    guard['spec']['matchConstraints'].pop('namespaceSelector')
    guard['spec']['matchConditions'] = [{
        'name': 'exclusive-runtime',
        'expression': RUNTIME_CLASS_MATCH + json.dumps(EXCLUSIVE_RUNTIME)}]
    guard['spec']['validations'].insert(0, {
        'expression': "request.namespace in ['arc-private-ci', 'arc-private-automation', 'arc-private-release']",
        'message': 'The exclusive runtime is restricted to private sandbox namespaces'})
    runtime = {
        'apiVersion': 'node.k8s.io/v1', 'kind': 'RuntimeClass',
        'metadata': {'name': EXCLUSIVE_RUNTIME}, 'handler': EXCLUSIVE_RUNTIME,
        'overhead': {'podFixed': {'cpu': '100m', 'memory': '128Mi'}},
        'scheduling': {'nodeSelector': {HOSTNAME_LABEL: 'mp',
                                        ARCH_LABEL: 'amd64'}}}
    binding = {
        'apiVersion': ADMISSION_API,
        'kind': 'ValidatingAdmissionPolicyBinding',
        'metadata': {'name': 'private-exclusive-runtime-use'},
        'spec': {'policyName': 'private-exclusive-runtime-use', 'validationActions': ['Deny']}}
    return [runtime, guard, binding]


def private_tmpfs_validation(heavy=HEAVY_MEMORY):
    """Exact opt-in tuples; dynamic Quantity access also supports Kubernetes 1.31."""
    modes = private_modes(heavy)

    def memory(mode):
        request, limit = modes[mode][1:]
        return (f"dyn(c.resources).requests['memory'] == '{request}' && "
                f"dyn(c.resources).limits['memory'] == '{limit}'")

    def cpu(request, limit):
        return ("'cpu' in dyn(c.resources).requests && 'cpu' in dyn(c.resources).limits && "
                "type(dyn(c.resources).requests['cpu']) == string && "
                "type(dyn(c.resources).limits['cpu']) == string && "
                f"dyn(c.resources).requests['cpu'] == '{request}' && "
                f"dyn(c.resources).limits['cpu'] == '{limit}'")

    def context(mode, profile):
        return (f"e.value == '{mode}' && object.metadata.namespace == 'arc-private-{profile}' && "
                f"object.metadata.labels['private-runners.github.io/profile'] == '{profile}' && "
                "c.env.exists(b, b.name == 'RUNNER_DOCKER_STORAGE_DRIVER' && has(b.value) && "
                "!has(b.valueFrom) && b.value == 'overlayfs')")

    cases = [
        context('ci-tmpfs-2gi', 'ci') + ' && ' + memory('ci-tmpfs-2gi') + ' && ' + cpu('1900m', '4'),
        context('ci-heavy-tmpfs-6gi', 'ci') + ' && ' + memory('ci-heavy-tmpfs-6gi')
        + ' && ' + cpu('1500m', '3'),
        context('automation-tmpfs-3gi', 'automation') + ' && ' + memory('automation-tmpfs-3gi')
        + ' && ' + cpu('50m', '1'),
    ]
    return (
        "object.spec.containers.all(c, !has(c.env) || ("
        "size(c.env.filter(e, e.name == 'RUNNER_PRIVATE_DOCKER_STORAGE')) <= 1 && "
        "c.env.all(e, e.name != 'RUNNER_PRIVATE_DOCKER_STORAGE' || ("
        "has(e.value) && !has(e.valueFrom) && object.spec.runtimeClassName == 'victron-reserve' && "
        "has(object.metadata.labels) && 'private-runners.github.io/profile' in object.metadata.labels && "
        "has(c.resources) && has(dyn(c.resources).requests) && has(dyn(c.resources).limits) && "
        "type(dyn(c.resources).requests) == map && type(dyn(c.resources).limits) == map && "
        "'memory' in dyn(c.resources).requests && 'memory' in dyn(c.resources).limits && "
        "type(dyn(c.resources).requests['memory']) == string && "
        "type(dyn(c.resources).limits['memory']) == string && ("
        + ' || '.join('(' + case + ')' for case in cases) + ')))))')


def private_scratch_validations(validations, heavy=HEAVY_MEMORY):
    """Permit only one disposable disk mount, preserving the public no-volume rule."""
    for rule in validations:
        if rule['message'] == 'Host, persistent and credential volumes are forbidden':
            rule['expression'] = (
                "has(object.spec.volumes) && size(object.spec.volumes) == 1 && "
                "object.spec.volumes.all(v, v.name == 'docker-data' && has(v.emptyDir) && "
                "(!has(v.emptyDir.medium) || v.emptyDir.medium == '') && "
                "has(dyn(v.emptyDir).sizeLimit) && type(dyn(v.emptyDir).sizeLimit) == string && "
                "dyn(v.emptyDir).sizeLimit == '16Gi')")
            rule['message'] = 'Only the bounded private Docker emptyDir is allowed'
    # Kubernetes 1.31 omits Quantity maps from its advisory CEL schema.
    # Dynamic access retains explicit presence, map, string and exact-value guards.
    validations.extend([
        {'expression': private_tmpfs_validation(heavy),
         'message': 'The tmpfs candidate requires its exact private profile and resource tuple'},
        {'expression': "object.spec.containers.all(c, has(c.volumeMounts) && size(c.volumeMounts) == 1 && c.volumeMounts.all(m, m.name == 'docker-data' && m.mountPath == '/var/lib/docker' && !has(m.subPath) && !has(m.subPathExpr) && !has(m.mountPropagation) && (!has(m.readOnly) || !m.readOnly)))",
         'message': 'Docker scratch cannot be redirected, shared or mounted elsewhere'},
        {'expression': "object.spec.containers.all(c, has(c.env) && size(c.env.filter(e, e.name == 'RUNNER_DOCKER_STORAGE_DRIVER')) == 1 && c.env.exists(e, e.name == 'RUNNER_DOCKER_STORAGE_DRIVER' && has(e.value) && e.value == (c.env.exists(m, m.name == 'RUNNER_PRIVATE_DOCKER_STORAGE') ? 'overlayfs' : 'overlay2') && !has(e.valueFrom)))",
         'message': 'Private storage modes require their exact Docker backend'},
        {'expression': "!has(object.metadata.annotations) || object.metadata.annotations.all(k, !k.startsWith('dev.gvisor.'))",
         'message': 'Worker annotations cannot override sandbox filesystem policy'},
    ])
    return validations


def native_foundations(profile, network_policy):
    ns = 'arc-private-' + profile
    resources = [
        {'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': ns, 'labels': {
            'app.kubernetes.io/part-of': 'private-ephemeral-runners',
            'pod-security.kubernetes.io/enforce': 'privileged' if profile == 'arm64' else 'baseline'}}},
        {'apiVersion': 'v1', 'kind': 'ServiceAccount', 'metadata': {'name': 'private-worker', 'namespace': ns},
         'automountServiceAccountToken': False},
        {'apiVersion': 'v1', 'kind': 'ResourceQuota', 'metadata': {'name': 'private-budget', 'namespace': ns},
         'spec': {'hard': {'pods': '8', 'requests.cpu': '500m', 'requests.memory': '4Gi',
                           'limits.cpu': '12', 'limits.memory': '20Gi',
                           'requests.ephemeral-storage': '4Gi', 'limits.ephemeral-storage': '80Gi'}}}]
    base = copy.deepcopy(network_policy)
    base['metadata'] = {'name': 'private-worker-isolation', 'namespace': ns}
    base['spec']['egress'] = [r for r in base['spec']['egress'] if r['ports'][0]['port'] != 19999]
    resources.append(base)
    return resources


def lan_policy(row):
    return {'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
            'metadata': {'name': name(row['name'], 'lan'), 'namespace': 'arc-private-lan'},
            'spec': {'podSelector': {'matchLabels': {SCOPE_LABEL: name(row['name'], 'scope')}},
                     'policyTypes': ['Egress'], 'egress': [
                         {'to': [{'ipBlock': {'cidr': d['cidr']}}],
                          'ports': [{'port': d['port'], 'protocol': 'TCP'}]} for d in row['lan_egress']]}}


def foundations(rows, sandbox_image, node_ip, sandbox_runtime=SHARED_RUNTIME, heavy=HEAVY_MEMORY):
    if sandbox_runtime not in SANDBOX_RUNTIMES:
        raise ValueError('Unknown private sandbox runtime')
    # Separate policy/image identity preserves the public reserve boundary.
    rendered = RESERVE.foundations(['ci', 'automation', 'release'], sandbox_image, node_ip)
    automation_tmpfs = any(validate_automation_storage(row) == 'tmpfs-3gi' for row in rows)
    resources = [private_sandbox_foundation(item, sandbox_runtime, automation_tmpfs, heavy)
                 for item in rendered['items']]
    if sandbox_runtime == EXCLUSIVE_RUNTIME:
        private_policy = next(item for item in resources if item['kind'] == 'ValidatingAdmissionPolicy')
        resources.extend(exclusive_runtime_resources(private_policy))
    network = next(r for r in resources if r['kind'] == 'NetworkPolicy')
    for profile in ('lan', 'arm64'):
        if any(profile in r['profiles'] for r in rows):
            resources.extend(native_foundations(profile, network))
    resources.extend(lan_policy(row) for row in rows if 'lan' in row['profiles'])
    return {'apiVersion': 'v1', 'kind': 'List', 'items': resources}


def nuc_serial_affinity(light=False):
    """Light CI may share; every other NUC worker excludes every peer."""
    selector = {'matchLabels': {SERIAL_LABEL: 'nuc-kvm'}}
    if light:
        # NotIn matches absent labels, including pre-existing exclusive workers.
        selector['matchExpressions'] = [
            {'key': CONCURRENCY_LABEL, 'operator': 'NotIn', 'values': ['light']}]
    return {'podAntiAffinity': {'requiredDuringSchedulingIgnoredDuringExecution': [{
        'labelSelector': selector,
        'namespaceSelector': {}, 'topologyKey': HOSTNAME_LABEL}]}}


def nuc_serial_validation(light=False):
    """Require the complete affinity shape, including the all-namespace selector."""
    return (
        'has(object.metadata.labels) && '
        + json.dumps(SERIAL_LABEL) + ' in object.metadata.labels && '
        'object.metadata.labels[' + json.dumps(SERIAL_LABEL) + "] == 'nuc-kvm' && "
        'has(object.spec.affinity) && !has(object.spec.affinity.nodeAffinity) && '
        '!has(object.spec.affinity.podAffinity) && has(object.spec.affinity.podAntiAffinity) && '
        '(!has(object.spec.affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution) || '
        'size(object.spec.affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution) == 0) && '
        'has(object.spec.affinity.podAntiAffinity.requiredDuringSchedulingIgnoredDuringExecution) && '
        'size(object.spec.affinity.podAntiAffinity.requiredDuringSchedulingIgnoredDuringExecution) == 1 && '
        'object.spec.affinity.podAntiAffinity.requiredDuringSchedulingIgnoredDuringExecution.all(t, '
        't.topologyKey == ' + json.dumps(HOSTNAME_LABEL) + ' && '
        'has(t.labelSelector) && has(t.labelSelector.matchLabels) && '
        't.labelSelector.matchLabels == ' + json.dumps({SERIAL_LABEL: 'nuc-kvm'}) + ' && '
        + ('has(t.labelSelector.matchExpressions) && size(t.labelSelector.matchExpressions) == 1 && '
           't.labelSelector.matchExpressions.all(e, e.key == ' + json.dumps(CONCURRENCY_LABEL)
           + ' && e.operator == "NotIn" && has(e.values) && e.values == ["light"])'
           if light else
           '(!has(t.labelSelector.matchExpressions) || size(t.labelSelector.matchExpressions) == 0)')
        + ' && '
        'has(t.namespaceSelector) && '
        '(!has(t.namespaceSelector.matchLabels) || size(t.namespaceSelector.matchLabels) == 0) && '
        '(!has(t.namespaceSelector.matchExpressions) || size(t.namespaceSelector.matchExpressions) == 0) && '
        '(!has(t.namespaces) || size(t.namespaces) == 0) && '
        '(!has(t.matchLabelKeys) || size(t.matchLabelKeys) == 0) && '
        '(!has(t.mismatchLabelKeys) || size(t.mismatchLabelKeys) == 0))')


def nuc_kvm_value(value, config):
    """Change only a selected worker; keep route, listener and bootstrap."""
    spec = value['template']['spec']
    spec['runtimeClassName'] = NUC_RUNTIME
    spec['nodeSelector'] = {HOSTNAME_LABEL: 'nuc', ARCH_LABEL: 'amd64'}
    spec['schedulerName'] = 'default-scheduler'
    labels = value['template']['metadata']['labels']
    profile, scope_label = labels[PROFILE_LABEL], labels[SCOPE_LABEL]
    light = profile == 'ci' and scope_label in selected_scope_labels(config.light_ci_scopes)
    low_share = profile == 'ci' and scope_label in selected_scope_labels(config.low_share_ci_scopes)
    spec['affinity'] = nuc_serial_affinity(light)
    labels[SERIAL_LABEL] = 'nuc-kvm'
    if profile == 'automation' and scope_label in selected_scope_labels(config.nonpreempting_automation_scopes):
        spec['priorityClassName'] = AUTOMATION_PRIORITY_CLASS
        spec['preemptionPolicy'] = 'Never'
    if light:
        labels[CONCURRENCY_LABEL] = 'light'
        value['maxRunners'] = 2
    runner = spec['containers'][0]
    runner['image'] = config.image
    if profile == 'ci':
        nuc_ci_resources(runner, config, scope_label, light, low_share)
    opportunistic = {(name(target.scope, 'scope'), target.profile)
                     for target in config.opportunistic_cpu_targets}
    if (scope_label, profile) in opportunistic:
        runner['resources']['requests']['cpu'] = '25m'
    set_env_value(runner['env'], 'RUNNER_RESERVE_NODE_IP', config.node_ip)
    private_memory_contract(runner, config)


def selected_scope_labels(scopes):
    """Worker scope labels for one explicit selection list."""
    return {name(scope, 'scope') for scope in scopes}


def set_env_value(env, key, value):
    for entry in env:
        if entry['name'] == key:
            entry['value'] = value


def env_value(env, key):
    return next((entry['value'] for entry in env
                 if entry['name'] == key and 'value' in entry), None)


def private_memory_contract(runner, config):
    """Emit the sealed declaration the image compares the admitted pair against."""
    mode = env_value(runner['env'], STORAGE_MODE_ENV)
    if mode is None:
        return
    request = runner['resources']['requests']['memory']
    limit = runner['resources']['limits']['memory']
    if not declared_memory(mode, config.heavy_ci_memory, request, limit):
        raise ValueError('Private storage mode memory differs from its declared pair: ' + mode)
    entry = {'name': MEMORY_CONTRACT_ENV, 'value': memory_contract(request, limit)}
    runner['env'] = [item for item in runner['env'] if item['name'] != MEMORY_CONTRACT_ENV] + [entry]


def nuc_ci_resources(runner, config, scope_label, light, low_share):
    """Apply the exact standard, light, low-share, full-memory or heavy CI tier."""
    if light:
        request_cpu, limit_cpu = '200m', '1'
    elif low_share:
        request_cpu, limit_cpu = '100m', '2'
    else:
        request_cpu, limit_cpu = '600m', '2'
    runner['resources']['requests']['cpu'] = request_cpu
    runner['resources']['limits']['cpu'] = limit_cpu
    if runner['resources']['requests']['memory'] == HEAVY_MEMORY[0]:
        runner['resources']['requests']['memory'], runner['resources']['limits']['memory'] = config.heavy_ci_memory
    if scope_label in selected_scope_labels(config.full_memory_ci_scopes):
        runner['resources']['requests']['memory'] = '6Gi'
    if scope_label in selected_scope_labels(config.bounded_heavy_ci_scopes):
        runner['image'] = config.bounded_heavy_image
        runner['resources']['requests']['memory'] = '9Gi'
        runner['resources']['limits']['memory'] = '12Gi'
        set_env_value(runner['env'], 'RUNNER_PRIVATE_DOCKER_STORAGE', 'ci-bounded-heavy-v1-tmpfs-6gi')


def nuc_environment_validation(expected):
    """Bind bootstrap inputs, ARC 0.15 metadata and the separately checked JIT ref."""
    clauses = []
    for env in expected:
        key = json.dumps(env['name'])
        if 'value' in env:
            check = 'has(e.value) && !has(e.valueFrom) && e.value == ' + json.dumps(env['value'])
        elif 'fieldRef' in env['valueFrom']:
            field = json.dumps(env['valueFrom']['fieldRef']['fieldPath'])
            check = ("!has(e.value) && has(e.valueFrom) && has(e.valueFrom.fieldRef) && "
                     f"e.valueFrom.fieldRef.fieldPath == {field} && "
                     "(!has(e.valueFrom.fieldRef.apiVersion) || e.valueFrom.fieldRef.apiVersion == 'v1')")
        else:
            resource = json.dumps(env['valueFrom']['resourceFieldRef']['resource'])
            check = ("!has(e.value) && has(e.valueFrom) && has(e.valueFrom.resourceFieldRef) && "
                     "e.valueFrom.resourceFieldRef.containerName == 'runner' && "
                     f"e.valueFrom.resourceFieldRef.resource == {resource} && "
                     "has(dyn(e.valueFrom.resourceFieldRef).divisor) && "
                     "dyn(e.valueFrom.resourceFieldRef).divisor == '1'")
        clauses.append(f"size(c.env.filter(e, e.name == {key})) == 1 && "
                       f"c.env.all(e, e.name != {key} || ({check}))")
    # ARC 0.15.0 and 0.15.1 resourcebuilder.go append these literal metadata
    # fields with the JIT reference. Keep the exact current and rollback
    # user-agent values during the controller-only upgrade window. They are
    # optional for authored Pod dry-runs, but cannot be duplicated, redirected
    # through valueFrom or repurposed by a caller.
    metadata = {
        'GITHUB_ACTIONS_RUNNER_EXTRA_USER_AGENT': (
            'actions-runner-controller/0.15.0',
            'actions-runner-controller/0.15.1',
        ),
        'ACTIONS_RUNNER_RETURN_VERSION_DEPRECATED_EXIT_CODE': '1',
    }
    for name, value in metadata.items():
        key = json.dumps(name)
        allowed_values = value if isinstance(value, tuple) else (value,)
        value_check = ' || '.join(
            'e.value == ' + json.dumps(allowed) for allowed in allowed_values)
        clauses.append(f"size(c.env.filter(e, e.name == {key})) <= 1 && "
                       f"c.env.all(e, e.name != {key} || "
                       f"(has(e.value) && !has(e.valueFrom) && ({value_check})))")
    names = [e['name'] for e in expected] + ['ACTIONS_RUNNER_INPUT_JITCONFIG'] + list(metadata)
    return ('object.spec.containers.all(c, has(c.env) && c.env.all(e, e.name in '
            + json.dumps(names) + ') && ' + ' && '.join('(' + x + ')' for x in clauses) + ')')


def nuc_target_validation(target, value, scopes=None, concurrency=False):
    """Keep identity, resources and bootstrap environment in one allowed branch."""
    runner = value['template']['spec']['containers'][0]
    namespace = json.dumps('arc-private-' + target.profile)
    scope_check = (' == ' + json.dumps(name(target.scope, 'scope')) if scopes is None
                   else ' in ' + json.dumps([name(scope, 'scope') for scope in scopes]))
    light = value['template']['metadata']['labels'].get(CONCURRENCY_LABEL) == 'light'
    concurrency_check = ''
    if concurrency:
        key = json.dumps(CONCURRENCY_LABEL)
        concurrency_check = ((key + ' in object.metadata.labels && object.metadata.labels['
                              + key + '] == "light" && ') if light else
                             '!(' + key + ' in object.metadata.labels) && ')
    return (
        'request.namespace == ' + namespace + ' && object.metadata.namespace == ' + namespace + ' && '
        'has(object.metadata.labels) && '
        + json.dumps(SCOPE_LABEL) + ' in object.metadata.labels && '
        + json.dumps(PROFILE_LABEL) + ' in object.metadata.labels && '
        'object.metadata.labels[' + json.dumps(SCOPE_LABEL) + ']' + scope_check + ' && '
        'object.metadata.labels[' + json.dumps(PROFILE_LABEL) + '] == '
        + json.dumps(target.profile) + ' && '
        + concurrency_check +
        'object.spec.containers.all(c, has(c.resources) && '
        'has(dyn(c.resources).requests) && has(dyn(c.resources).limits) && '
        'dyn(c.resources).requests == ' + json.dumps(runner['resources']['requests']) + ' && '
        'dyn(c.resources).limits == ' + json.dumps(runner['resources']['limits']) + ') && '
        + nuc_environment_validation(runner['env']))


def nuc_targets_validation(values_by_target):
    """Share a branch only when every non-scope contract field is identical."""
    groups = {}
    concurrency = any(CONCURRENCY_LABEL in value['template']['metadata']['labels']
                      for value in values_by_target.values())
    for target in sorted(values_by_target):
        value = values_by_target[target]
        runner = value['template']['spec']['containers'][0]
        key = json.dumps([target.profile, runner['resources'], runner['env'],
                          value['template']['metadata']['labels'].get(CONCURRENCY_LABEL)], sort_keys=True)
        groups.setdefault(key, []).append(target)
    branches = []
    for targets in groups.values():
        first = targets[0]
        scopes = [target.scope for target in targets] if len(targets) > 1 else None
        branches.append('(' + nuc_target_validation(first, values_by_target[first], scopes, concurrency) + ')')
    return ' || '.join(branches)


def nuc_scoped_image_validation(values_by_target, previous_image=None, image=None):
    """Bind each image to its exact namespace/profile/scope, never a global allowlist.

    During a re-pin the group that carries the new image also accepts the
    previous digest, so neither apply order creates a denial window.
    """
    groups = {}
    for target, value in sorted(values_by_target.items()):
        image_value = value['template']['spec']['containers'][0]['image']
        groups.setdefault((target.profile, image_value), []).append(name(target.scope, 'scope'))
    branches = []
    for (profile, image_value), scopes in groups.items():
        allowed = [image_value]
        if previous_image is not None and image_value == image:
            allowed.append(previous_image)
        pinned = ('object.spec.containers[0].image == ' + json.dumps(image_value) if len(allowed) == 1
                  else 'object.spec.containers[0].image in ' + json.dumps(allowed))
        branches.append('(' + ' && '.join([
            'request.namespace == ' + json.dumps('arc-private-' + profile),
            'object.metadata.namespace == ' + json.dumps('arc-private-' + profile),
            'object.metadata.labels[' + json.dumps(PROFILE_LABEL) + '] == ' + json.dumps(profile),
            'object.metadata.labels[' + json.dumps(SCOPE_LABEL) + '] in ' + json.dumps(scopes),
            pinned,
        ]) + ')')
    return ('size(object.spec.containers) == 1 && object.spec.containers[0].name == "runner" && '
            'has(object.metadata.labels) && ' + json.dumps(PROFILE_LABEL) + ' in object.metadata.labels && '
            + json.dumps(SCOPE_LABEL) + ' in object.metadata.labels && (' + ' || '.join(branches) + ')')


def nuc_kvm_foundations(document, config, values_by_target):
    """Delegate only this runtime to a global exact contract, never a name exception."""
    items = document['items']
    private = next(x for x in items if x['kind'] == 'ValidatingAdmissionPolicy'
                   and x['metadata']['name'] == PRIVATE_ADMISSION)
    scopes_by_namespace = nuc_scopes_by_namespace(config)
    guard = nuc_worker_guard(private, config, values_by_target)
    runtime, aliases, binding_guard = nuc_guard_documents(guard, scopes_by_namespace)
    for policy in (guard, aliases, binding_guard):
        items += [policy, admission_binding(policy['metadata']['name'])]
    items += [runtime, *nuc_isolation_networks(items, config, scopes_by_namespace)]
    if config.nonpreempting_automation_scopes:
        items += automation_priority_documents(guard, config)


def nuc_scopes_by_namespace(config):
    """Selected worker scope labels grouped by their private namespace."""
    scopes_by_namespace = {}
    for target in config.targets:
        scopes_by_namespace.setdefault('arc-private-' + target.profile, []).append(name(target.scope, 'scope'))
    return scopes_by_namespace


def admission_binding(policy_name):
    return {
        'apiVersion': ADMISSION_API, 'kind': 'ValidatingAdmissionPolicyBinding',
        'metadata': {'name': policy_name}, 'spec': {
            'policyName': policy_name, 'validationActions': ['Deny']}}


def nuc_runtime_match():
    """Match the current or previous NUC runtime class in one request expression."""
    runtime_match = RUNTIME_CLASS_MATCH + json.dumps(NUC_RUNTIME)
    old_runtime_match = ("oldObject != null && has(oldObject.spec.runtimeClassName) && "
                         "oldObject.spec.runtimeClassName == " + json.dumps(NUC_RUNTIME))
    return runtime_match, f'({runtime_match}) || ({old_runtime_match})'


def nuc_scope_matches(config):
    """One exact namespace/label match per selected target, for current and old objects."""
    scope_matches = []
    for target in config.targets:
        namespace = json.dumps('arc-private-' + target.profile)
        selected_scope = json.dumps(name(target.scope, 'scope'))
        for obj in ('object', 'oldObject'):
            scope_matches.append(
                f'(request.namespace == {namespace} && {obj} != null && '
                f'has({obj}.metadata.labels) && {json.dumps(SCOPE_LABEL)} in {obj}.metadata.labels && '
                f'{obj}.metadata.labels[{json.dumps(SCOPE_LABEL)}] == {selected_scope})')
    return scope_matches


def nuc_worker_guard(private, config, values_by_target):
    """Copy the private policy into the global NUC worker contract."""
    guard = copy.deepcopy(private)
    guard['metadata']['name'] = NUC_RUNTIME + '-workers'
    guard['spec']['matchConstraints'].pop('namespaceSelector')
    runtime_match, runtime_in_request = nuc_runtime_match()
    selected_in_request = ' || '.join(nuc_scope_matches(config))
    # One delegation, by namespace and runtime class only. The broker container
    # lane is a Pod of this class with no ARC identity at all, so no worker
    # validation can describe it; it is admitted by its own sealed policy, which
    # is applied before this guard and states the whole Pod. Nothing else moves:
    # a Pod in this namespace without this runtime class, and a Pod of this
    # runtime class in any other namespace, still matches every rule below.
    broker_delegation = (f'(request.namespace == {json.dumps(BROKER_NAMESPACE)} && '
                         f'has(object.spec.runtimeClassName) && '
                         f'object.spec.runtimeClassName == {json.dumps(NUC_RUNTIME)})')
    guard['spec']['matchConditions'] = [{
        'name': 'nuc-runtime-or-selected-scope',
        'expression': f'(({runtime_in_request}) || ({selected_in_request})) && !({broker_delegation})'}]
    # PodStatusStrategy resets spec/ownerReferences, but leaves labels mutable.
    # Run the complete contract on status writes, not only ordinary Pod updates.
    guard['spec']['matchConstraints']['resourceRules'].append({
        'apiGroups': [''], 'apiVersions': ['v1'], 'operations': ['UPDATE'], 'resources': ['pods/status']})
    nuc_private_fallbacks(private, config, runtime_in_request)
    nuc_rewrite_validations(guard, config, values_by_target, runtime_match)
    guard['spec']['validations'].extend(nuc_lifecycle_validations(config))
    return guard


def nuc_private_fallbacks(private, config, runtime_in_request):
    """Existing mp workers retain every original rule and lose only NUC fallbacks."""
    private['spec']['matchConditions'] = [{'name': 'not-nuc-runtime',
                                           'expression': f'!({runtime_in_request})'}]
    for target in config.targets:
        # Do not condition this denial on the caller-controlled profile label.
        namespace = json.dumps('arc-private-' + target.profile)
        selected_scope = json.dumps(name(target.scope, 'scope'))
        label = "'" + SCOPE_LABEL + "'"
        private['spec']['validations'].append({
            'expression': f"!has(object.metadata.labels) || !({label} in object.metadata.labels) "
                          f'|| object.metadata.labels[{label}] != {selected_scope} '
                          f'|| request.namespace != {namespace}',
            'message': 'The selected NUC scope cannot fall back to an mp worker in this namespace'})


def nuc_rewrite_validations(guard, config, values_by_target, runtime_match):
    """Replace the shared sandbox rules that the NUC contract must tighten."""
    for rule in guard['spec']['validations']:
        if rule['message'] == 'gVisor is mandatory':
            rule['expression'] = runtime_match
        elif rule['message'] == 'Only the reviewed pinned worker image is allowed':
            if config.bounded_heavy_ci_scopes or config.previous_image is not None:
                rule['expression'] = nuc_scoped_image_validation(
                    values_by_target, config.previous_image, config.image)
            else:
                rule['expression'] = ("size(object.spec.containers) == 1 && object.spec.containers[0].name == 'runner' && "
                                      "object.spec.containers[0].image == " + json.dumps(config.image))
        elif rule['message'] == 'The tmpfs candidate requires its exact private profile and resource tuple':
            # Dynamic Quantity maps retain the Kubernetes 1.31 advisory workaround.
            rule['expression'] = nuc_targets_validation(values_by_target)
            rule['message'] = 'NUC workers require one exact scope, namespace, profile, resource and environment tuple'


def nuc_lifecycle_validations(config):
    """The fixed NUC lifecycle, placement, scheduling and bootstrap rules."""
    if config.light_ci_scopes:
        concurrency_key = json.dumps(CONCURRENCY_LABEL)
        concurrency_check = (f' && (({concurrency_key} in oldObject.metadata.labels) == ('
                             f'{concurrency_key} in object.metadata.labels)) && (!('
                             f'{concurrency_key} in oldObject.metadata.labels) || '
                             f'object.metadata.labels[{concurrency_key}] == '
                             f'oldObject.metadata.labels[{concurrency_key}])')
        scheduling = nuc_light_scheduling()
        scheduling_message = 'NUC workers require bounded light concurrency or exclusive execution'
    else:
        concurrency_check = ''
        scheduling = nuc_serial_validation()
        scheduling_message = 'NUC workers require cross-namespace serialization'
    return [
        {'expression': "request.operation != 'UPDATE' || (oldObject != null && "
                       "has(oldObject.metadata.labels) && has(object.metadata.labels) && "
                       + nuc_preserved_labels() + concurrency_check
                       + " && (!has(oldObject.spec.nodeName) || oldObject.spec.nodeName == '' || "
                       "(has(object.spec.nodeName) && object.spec.nodeName == oldObject.spec.nodeName)))",
         'message': 'NUC updates preserve scope, profile, worker identity and the bound node'},
        {'expression': "has(object.spec.nodeSelector) && object.spec.nodeSelector == "
                       + json.dumps({HOSTNAME_LABEL: 'nuc', ARCH_LABEL: 'amd64'})
                       + " && has(object.spec.schedulerName) && object.spec.schedulerName == 'default-scheduler' && ("
                       "(request.operation == 'CREATE' && (!has(object.spec.nodeName) || object.spec.nodeName == '')) || "
                       "(request.operation == 'UPDATE' && oldObject != null && ("
                       "((!has(oldObject.spec.nodeName) || oldObject.spec.nodeName == '') && "
                       "(!has(object.spec.nodeName) || object.spec.nodeName == '')) || "
                       "(has(oldObject.spec.nodeName) && oldObject.spec.nodeName == 'nuc' && "
                       "has(object.spec.nodeName) && object.spec.nodeName == oldObject.spec.nodeName))))",
         'message': 'NUC KVM cannot select another node or scheduler'},
        {'expression': scheduling, 'message': scheduling_message},
        {'expression': "has(object.spec.restartPolicy) && object.spec.restartPolicy == 'Never' && "
                       "has(object.spec.activeDeadlineSeconds) && object.spec.activeDeadlineSeconds == 14400 && "
                       "has(object.spec.terminationGracePeriodSeconds) && object.spec.terminationGracePeriodSeconds == 30 && "
                       "has(object.spec.enableServiceLinks) && !object.spec.enableServiceLinks",
         'message': 'NUC workers keep the bounded single-job lifecycle'},
        {'expression': "has(dyn(object.spec).overhead) && dyn(object.spec).overhead == {'cpu': '100m', 'memory': '128Mi'}",
         'message': 'NUC worker overhead must match its RuntimeClass'},
        {'expression': "object.spec.containers.all(c, c.imagePullPolicy == 'Never' && "
                       "has(c.securityContext.runAsUser) && c.securityContext.runAsUser == 0 && "
                       "has(c.securityContext.capabilities) && c.securityContext.capabilities.add == ['ALL'] && "
                       "(!has(c.securityContext.capabilities.drop) || size(c.securityContext.capabilities.drop) == 0) && "
                       "(!has(c.terminationMessagePath) || c.terminationMessagePath == '/dev/termination-log') && "
                       "(!has(c.terminationMessagePolicy) || c.terminationMessagePolicy == 'File'))",
         'message': 'NUC workers keep the pinned-image and sandbox bootstrap contract'},
    ]


def nuc_preserved_labels():
    return ' && '.join(
        f'{json.dumps(key)} in oldObject.metadata.labels && '
        f'{json.dumps(key)} in object.metadata.labels && '
        f'object.metadata.labels[{json.dumps(key)}] == oldObject.metadata.labels[{json.dumps(key)}]'
        for key in (SCOPE_LABEL, PROFILE_LABEL, 'runner-reserve.github.io/role', SERIAL_LABEL))


def nuc_light_scheduling():
    """Allow either bounded light concurrency or strict cross-namespace exclusion."""
    concurrency_key = json.dumps(CONCURRENCY_LABEL)
    light_check = (concurrency_key + ' in object.metadata.labels && object.metadata.labels['
                   + concurrency_key + '] == "light"')
    light_scheduling = nuc_serial_validation(light=True)
    scheduling = nuc_serial_validation()
    return (f'has(object.metadata.labels) && ((({light_check}) && ({light_scheduling})) || '
            f'(!({concurrency_key} in object.metadata.labels) && ({scheduling})))')


def nuc_guard_documents(guard, scopes_by_namespace):
    """The runtime class, alias policy and scheduler-binding guard for this runtime."""
    runtime = {
        'apiVersion': 'node.k8s.io/v1', 'kind': 'RuntimeClass',
        'metadata': {'name': NUC_RUNTIME}, 'handler': NUC_RUNTIME,
        'overhead': {'podFixed': {'cpu': '100m', 'memory': '128Mi'}},
        'scheduling': {'nodeSelector': {HOSTNAME_LABEL: 'nuc', ARCH_LABEL: 'amd64'}}}
    names = json.dumps([NUC_RUNTIME, 'harness-pr-repair-nuc'])
    aliases = {
        'apiVersion': ADMISSION_API, 'kind': 'ValidatingAdmissionPolicy',
        'metadata': {'name': NUC_RUNTIME + '-class'}, 'spec': {
            'failurePolicy': 'Fail', 'matchConstraints': {'resourceRules': [{
                'apiGroups': ['node.k8s.io'], 'apiVersions': ['v1'],
                'operations': ['CREATE', 'UPDATE'], 'resources': ['runtimeclasses']}]},
            'matchConditions': [{'name': 'nuc-class-or-handler',
                                 'expression': f'object.metadata.name in {names} || object.handler == {json.dumps(NUC_RUNTIME)}'}],
            'validations': [{'expression': f'object.metadata.name in {names} && object.handler == {json.dumps(NUC_RUNTIME)} && '
                             'has(object.overhead) && has(dyn(object.overhead).podFixed) && dyn(object.overhead).podFixed == '
                             + json.dumps(runtime['overhead']['podFixed']) + ' && has(object.scheduling) && '
                             'object.scheduling.nodeSelector == ' + json.dumps(runtime['scheduling']['nodeSelector'])
                             + ' && (!has(object.scheduling.tolerations) || size(object.scheduling.tolerations) == 0)',
                             'message': 'Only the ARC and exact Harness NUC classes may use the fixed handler, node and overhead'}]}}
    # Binding objects have no parent Pod spec available to CEL. Protect the
    # affected namespaces, including legacy bindings, without label selectors.
    binding_guard = {
        'apiVersion': ADMISSION_API, 'kind': 'ValidatingAdmissionPolicy',
        'metadata': {'name': NUC_RUNTIME + '-binding'}, 'spec': {
            'failurePolicy': 'Fail', 'matchConstraints': {'resourceRules': [{
                'apiGroups': [''], 'apiVersions': ['v1'], 'operations': ['CREATE'],
                'resources': ['pods/binding', 'bindings']}]},
            'matchConditions': [{'name': 'selected-private-namespaces',
                                 'expression': 'request.namespace in ' + json.dumps(sorted(scopes_by_namespace))}],
            'validations': [{'expression': "request.userInfo.username == 'system:kube-scheduler'",
                             'message': 'Only the default scheduler may bind Pods in NUC worker namespaces'}]}}
    return runtime, aliases, binding_guard


def nuc_isolation_networks(items, config, scopes_by_namespace):
    """Exclude selected scopes from their old policy and isolate them in a NUC policy."""
    nuc_networks = []
    for namespace, scopes in sorted(scopes_by_namespace.items()):
        network = next(x for x in items if x['kind'] == 'NetworkPolicy'
                       and x['metadata']['namespace'] == namespace)
        nuc_network = copy.deepcopy(network)
        selected_scopes = sorted(set(scopes))
        network['spec']['podSelector'] = {'matchExpressions': [
            {'key': SCOPE_LABEL, 'operator': 'NotIn', 'values': selected_scopes}]}
        nuc_network['metadata']['name'] = NUC_RUNTIME + '-isolation'
        nuc_network['spec']['podSelector'] = {'matchExpressions': [
            {'key': SCOPE_LABEL, 'operator': 'In', 'values': selected_scopes}]}
        for rule in nuc_network['spec']['egress']:
            if any(port['port'] == 19999 for port in rule.get('ports', [])):
                rule['to'] = [{'ipBlock': {'cidr': config.node_ip + '/32'}}]
        nuc_networks.append(nuc_network)
    return nuc_networks


def automation_priority_documents(guard, config):
    """Opt-in non-preempting automation priority and its exact guard documents."""
    selected = ("request.namespace == 'arc-private-automation' && has(object.metadata.labels) && "
                + json.dumps(PROFILE_LABEL) + " in object.metadata.labels && object.metadata.labels["
                + json.dumps(PROFILE_LABEL) + "] == 'automation' && " + json.dumps(SCOPE_LABEL)
                + " in object.metadata.labels && object.metadata.labels[" + json.dumps(SCOPE_LABEL)
                + "] in " + json.dumps(sorted(name(scope, 'scope') for scope in config.nonpreempting_automation_scopes)))
    exact = ('has(object.spec.priorityClassName) && object.spec.priorityClassName == '
             + json.dumps(AUTOMATION_PRIORITY_CLASS)
             + ' && has(object.spec.priority) && object.spec.priority == ' + str(AUTOMATION_PRIORITY_VALUE)
             + ' && has(object.spec.preemptionPolicy) && object.spec.preemptionPolicy == "Never"')
    # Existing Pods keep their exact original priority tuple on status/spec
    # UPDATE. A new template never changes an already admitted/running Pod.
    preserved = ' && '.join(
        '(has(object.spec.' + field + ') == has(oldObject.spec.' + field + ')) && '
        '(!has(object.spec.' + field + ') || object.spec.' + field + ' == oldObject.spec.' + field + ')'
        for field in ('priorityClassName', 'priority', 'preemptionPolicy'))
    guard['spec']['validations'].append({
        'expression': ('(request.operation == "CREATE" && (((' + selected + ') && (' + exact + ')) || (!('
                       + selected + ') && (!has(object.spec.priorityClassName) || object.spec.priorityClassName != '
                       + json.dumps(AUTOMATION_PRIORITY_CLASS) + ')))) || (request.operation == "UPDATE" && '
                       'oldObject != null && (' + preserved + '))'),
        'message': 'Only explicitly selected automation workers receive the fixed non-preempting priority'})
    priority_name = json.dumps(AUTOMATION_PRIORITY_CLASS)
    priority_guard = {
        'apiVersion': ADMISSION_API, 'kind': 'ValidatingAdmissionPolicy',
        'metadata': {'name': AUTOMATION_PRIORITY_CLASS}, 'spec': {
            'failurePolicy': 'Fail', 'matchConstraints': {'resourceRules': [{
                'apiGroups': ['scheduling.k8s.io'], 'apiVersions': ['v1'],
                'operations': ['CREATE', 'UPDATE'], 'resources': ['priorityclasses']}]},
            'matchConditions': [{'name': 'exact-automation-priority-class',
                'expression': 'object.metadata.name == ' + priority_name
                + ' || (oldObject != null && oldObject.metadata.name == ' + priority_name + ')'}],
            'validations': [{'expression': 'object.metadata.name == ' + priority_name
                + ' && object.value == ' + str(AUTOMATION_PRIORITY_VALUE)
                + ' && (!has(object.globalDefault) || !object.globalDefault)'
                + ' && has(object.preemptionPolicy) && object.preemptionPolicy == "Never"',
                'message': 'Automation preference has an exact bounded value, never preempts and is not global default'}]}}
    return [automation_priority_class(), priority_guard, admission_binding(AUTOMATION_PRIORITY_CLASS)]


GUEST_LABEL_TAIL = ' in object.metadata.labels && object.metadata.labels['
GUEST_LABEL_KEY = GUEST_LABEL_TAIL + json.dumps(SCOPE_LABEL) + ']'


def mp_sandbox_foundations(document, plan):
    """Pin each selected scope to the reviewed reserve tuple on the guest node."""
    private = next(x for x in document['items'] if x['kind'] == 'ValidatingAdmissionPolicy'
                   and x['metadata']['name'] == PRIVATE_ADMISSION)
    scopes_by_namespace = {}
    for target in plan.targets:
        scopes_by_namespace.setdefault('arc-private-' + target.profile, set()).add(
            name(target.scope, 'scope'))
    label_clause = json.dumps(SCOPE_LABEL) + GUEST_LABEL_KEY
    selected = ' || '.join(
        '(request.namespace == ' + json.dumps(namespace) + ' && object != null && has(object.metadata.labels) && '
        + label_clause + ' in ' + json.dumps(sorted(scopes)) + ')'
        for namespace, scopes in sorted(scopes_by_namespace.items()))
    private['spec']['validations'].append({
        'expression': ('!(' + selected + ') || '
                       '(has(object.spec.runtimeClassName) && object.spec.runtimeClassName == '
                       + json.dumps(SHARED_RUNTIME) + ' && '
                       'has(object.spec.nodeSelector) && object.spec.nodeSelector == '
                       + json.dumps({HOSTNAME_LABEL: 'mp', 'kubernetes.io/arch': 'amd64'}) + ' && '
                       'object.spec.containers.all(c, c.image == ' + json.dumps(plan.image) + ') && '
                       'object.spec.containers.all(c, c.env.exists(e, e.name == "RUNNER_RESERVE_NODE_IP" && '
                       'e.value == ' + json.dumps(plan.node_ip) + ')))'),
        'message': 'Selected guest scopes keep the reviewed reserve runtime, guest node and guard address'})
    return private


def automation_priority_class():
    """Opt-in scheduling preference; Never does not change kubelet eviction ordering."""
    return {'apiVersion': 'scheduling.k8s.io/v1', 'kind': 'PriorityClass',
            'metadata': {'name': AUTOMATION_PRIORITY_CLASS}, 'value': AUTOMATION_PRIORITY_VALUE,
            'globalDefault': False, 'preemptionPolicy': 'Never',
            'description': 'Explicit automation scheduling preference, without scheduler preemption; not fair queueing.'}


def qualification_priority_class():
    """A fixed non-preempting class required by Kubernetes Priority admission."""
    return {
        'apiVersion': 'scheduling.k8s.io/v1', 'kind': 'PriorityClass',
        'metadata': {'name': QUALIFICATION_PRIORITY_CLASS},
        'value': 0, 'globalDefault': False, 'preemptionPolicy': 'Never',
        'description': 'Temporary runner image qualification at normal priority without preemption.',
    }


def qualification_pod(config, plan, rows, selected_values):
    """Build one fixed probe from an existing standard CI isolation profile."""
    if not isinstance(config, QualificationCanary) or any(not isinstance(v, str) for v in config):
        raise ValueError('Qualification requires a typed, complete canary tuple')
    if config.cpu_profile not in QUALIFICATION_CPU_REQUESTS:
        raise ValueError('Qualification CPU profile must be standard or low-share')
    target = NucKvmTarget(config.scope, config.profile)
    if (plan is None or config.profile != 'ci' or target not in selected_values
            or config.namespace != 'arc-private-ci' or config.service_account != 'reserve-worker'
            or config.node != 'nuc' or config.runtime_class != NUC_RUNTIME
            or config.bootstrap_profile not in ('public', 'private')):
        raise ValueError('Qualification requires an existing NUC standard CI target and fixed isolation identity')
    row = next(row for row in rows if row['name'] == config.scope)
    if row.get('ci_resource_class', 'standard') != 'standard' or validate_ci_storage(row) != 'tmpfs-2gi':
        raise ValueError('Qualification requires the standard CI tmpfs-2gi storage contract')
    if (not re.fullmatch(r'qualification-[a-z0-9](?:[-a-z0-9]{0,48}[a-z0-9])?', config.name)
            or len(config.name) > 63):
        raise ValueError('Qualification Pod name must be a bounded qualification-prefixed DNS label')
    if (not PINNED.fullmatch(config.image)
            or config.image in {value['template']['spec']['containers'][0]['image']
                                for value in selected_values.values()}):
        raise ValueError('Qualification requires a distinct, digest-pinned candidate image')
    if (not config.creator_username or len(config.creator_username) > 256
            or re.search(r'[\x00-\x20\x7f]', config.creator_username)
            or config.creator_username == 'system:anonymous'
            or config.creator_username.startswith(('system:serviceaccount:', 'system:node:'))):
        raise ValueError('Qualification requires an explicit operator identity, not a workload identity')
    pod = copy.deepcopy(selected_values[target]['template'])
    pod.update(apiVersion='v1', kind='Pod')
    pod['metadata'].update(name=config.name, namespace=config.namespace)
    labels = pod['metadata']['labels']
    labels.pop(CONCURRENCY_LABEL, None)
    labels[QUALIFICATION_LABEL] = config.bootstrap_profile
    spec = pod['spec']
    spec['affinity'] = nuc_serial_affinity()
    spec['activeDeadlineSeconds'] = 600
    spec['terminationGracePeriodSeconds'] = 15
    spec['priorityClassName'] = QUALIFICATION_PRIORITY_CLASS
    spec['preemptionPolicy'] = 'Never'
    runner = spec['containers'][0]
    runner['image'] = config.image
    runner['resources'] = {
        'requests': {'cpu': QUALIFICATION_CPU_REQUESTS[config.cpu_profile],
                     'memory': '3Gi', 'ephemeral-storage': '1Gi'},
        'limits': {'cpu': '2', 'memory': '6Gi', 'ephemeral-storage': '20Gi'}}
    if config.bootstrap_profile == 'public':
        runner['env'] = [env for env in runner['env'] if not env['name'].startswith('RUNNER_PRIVATE_')]
        next(env for env in runner['env'] if env['name'] == 'RUNNER_DOCKER_STORAGE_DRIVER')['value'] = 'overlay2'
    runner['env'].append({'name': 'RUNNER_RESERVE_QUALIFICATION', 'value': '1'})
    return pod


def qualification_identity(config, pod, obj='object'):
    """Identity is not a permission: common isolation and probe checks still apply."""
    labels = json.dumps(pod['metadata']['labels'], sort_keys=True)
    selector = json.dumps(pod['spec']['nodeSelector'], sort_keys=True)
    return ' && '.join([
        f'{obj} != null',
        f'request.namespace == {json.dumps(config.namespace)}',
        f'{obj}.metadata.namespace == {json.dumps(config.namespace)}',
        f'{obj}.metadata.name == {json.dumps(config.name)}',
        f'has({obj}.metadata.labels) && {obj}.metadata.labels == {labels}',
        f'has({obj}.spec.runtimeClassName) && {obj}.spec.runtimeClassName == {json.dumps(config.runtime_class)}',
        f'{obj}.spec.serviceAccountName == {json.dumps(config.service_account)}',
        f'has({obj}.spec.nodeSelector) && {obj}.spec.nodeSelector == {selector}',
        f'size({obj}.spec.containers) == 1 && {obj}.spec.containers[0].name == "runner"',
        f'{obj}.spec.containers[0].image == {json.dumps(config.image)}',
    ])


def qualification_mentions(config, obj='object'):
    """Keep malformed probes and UPDATE escapes inside the global admission guard."""
    key = json.dumps(QUALIFICATION_LABEL)
    return (f'{obj} != null && ({obj}.metadata.name == {json.dumps(config.name)} || '
            f'(has({obj}.metadata.labels) && {key} in {obj}.metadata.labels) || '
            f'{obj}.spec.containers.exists(c, c.image == {json.dumps(config.image)}) || '
            f'{obj}.spec.containers.exists(c, has(c.env) && '
            'c.env.exists(e, e.name == "RUNNER_RESERVE_QUALIFICATION")))')


def canary_identity_literals(config, pod):
    """Distinctive values that let a policy single out this canary; short tokens are not evidence."""
    labels = pod['metadata']['labels']
    selector = pod['spec']['nodeSelector']
    runner = pod['spec']['containers'][0]
    values = {config.name, config.namespace, config.service_account, config.runtime_class,
              config.image, QUALIFICATION_PRIORITY_CLASS, config.creator_username,
              QUALIFICATION_NAME_PREFIX,
              f'system:serviceaccount:{config.namespace}:{config.service_account}',
              *labels, *labels.values(), *selector, *selector.values(), runner['name'],
              *(env['name'] for env in runner['env'])}
    return tuple(sorted(value for value in values if len(value) >= 8))


POLICY_LITERAL = re.compile(r'"([^"\n]+)"|\'([^\'\n]+)\'')


def nested_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from nested_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from nested_strings(item)


def policy_literals(policy):
    literals = set()
    for text in nested_strings(policy.get('spec')):
        literals.update(quoted or single for quoted, single in POLICY_LITERAL.findall(text))
    return literals


def policy_admits_pod_create(policy):
    """A policy can only stop the canary if it covers Pod CREATE."""
    constraints = ((policy.get('spec') or {}).get('matchConstraints') or {})
    for rule in constraints.get('resourceRules') or []:
        groups = rule.get('apiGroups') or []
        resources = rule.get('resources') or []
        operations = rule.get('operations') or []
        pod_objects = any(item in resources for item in ('pods', '*', '*/*'))
        if (('' in groups or '*' in groups) and pod_objects
                and ('CREATE' in operations or '*' in operations)):
            return True
    return False


def policy_selector_evidence(policy):
    """A matchConstraints selector can pick a namespace or Pod without naming anything."""
    constraints = (policy.get('spec') or {}).get('matchConstraints') or {}
    return [key for key in ('namespaceSelector', 'objectSelector') if constraints.get(key)]


def canary_mentions(config, pod, policy):
    """Selection is textual on purpose: a gate that names any canary identity is covered."""
    literals = sorted(set(canary_identity_literals(config, pod)) & policy_literals(policy))
    return literals or policy_selector_evidence(policy)


def qualification_exclusion(config, pod, policy):
    """Keep the whole gate in force and only lift it from the exact, complete canary."""
    spec = policy['spec']
    conditions = spec.get('matchConditions')
    exclusion = '!(' + qualification_identity(config, pod) + ')'
    if not conditions:
        spec['matchConditions'] = [{'name': 'not-qualification-canary', 'expression': exclusion}]
        return policy
    if (not isinstance(conditions, list)
            or not all(isinstance(item, dict) and isinstance(item.get('expression'), str)
                       for item in conditions)):
        raise ValueError('The admission policy contract changed; qualification requires explicit review')
    conditions[0]['expression'] = '(' + conditions[0]['expression'] + ') && ' + exclusion
    return policy


def qualification_allowance(config, pod, policy, source='cluster', rendered=frozenset()):
    """Cover one gate exactly once, from the rendered foundations or from the cluster copy."""
    name = policy['metadata']['name']
    if name in rendered:
        return None
    if not policy_admits_pod_create(policy):
        return {'name': name, 'source': source, 'covered': False, 'rule': 'not-admitted'}
    mentions = canary_mentions(config, pod, policy)
    if not mentions:
        return {'name': name, 'source': source, 'covered': False, 'rule': 'not-referenced'}
    qualification_exclusion(config, pod, policy)
    return {'name': name, 'source': source, 'covered': True, 'rule': 'excluded', 'mentions': mentions}


def qualification_foundations(document, config, pod):
    """Add a single temporary alternative; never relax the normal ARC/JIT branch."""
    policies = [item for item in document['items']
                if item['kind'] == ADMISSION_POLICY_KIND and policy_admits_pod_create(item)]
    guard = next((item for item in policies
                  if item['metadata']['name'] == QUALIFICATION_WORKER_POLICY), None)
    if guard is None:
        raise ValueError('The production admission contract changed; qualification requires explicit review')
    spec = guard['spec']
    spec['variables'] = [{'name': 'qualificationCanary', 'expression': qualification_identity(config, pod)}]
    mentioned = (f'({qualification_mentions(config)}) || '
                f'({qualification_mentions(config, "oldObject")})')
    condition = spec['matchConditions'][0]
    condition['expression'] = f"({condition['expression']}) || ({mentioned})"
    runner = pod['spec']['containers'][0]
    resource_check = ('object.spec.containers.all(c, has(c.resources) && '
                      'has(dyn(c.resources).requests) && has(dyn(c.resources).limits) && '
                      'dyn(c.resources).requests == ' + json.dumps(runner['resources']['requests']) + ' && '
                      'dyn(c.resources).limits == ' + json.dumps(runner['resources']['limits']) + ')')
    names = json.dumps([env['name'] for env in runner['env']])
    environment_check = (nuc_environment_validation(runner['env']) + ' && '
                         'object.spec.containers.all(c, size(c.env) == ' + str(len(runner['env']))
                         + ' && c.env.all(e, e.name in ' + names + '))')
    alternatives = {
        'Only the reviewed pinned worker image is allowed': 'true',
        'NUC workers require one exact scope, namespace, profile, resource and environment tuple':
            f'({resource_check}) && ({environment_check})',
        'NUC workers keep the bounded single-job lifecycle':
            'object.spec.restartPolicy == "Never" && object.spec.activeDeadlineSeconds == 600 && '
            'object.spec.terminationGracePeriodSeconds == 15 && '
            'has(object.spec.enableServiceLinks) && !object.spec.enableServiceLinks',
    }
    found = set()
    for rule in spec['validations']:
        if rule['message'] in alternatives:
            found.add(rule['message'])
            rule['expression'] = ('variables.qualificationCanary ? (' + alternatives[rule['message']]
                                  + ') : (' + rule['expression'] + ')')
    if found != set(alternatives):
        raise ValueError('The production admission contract changed; qualification requires explicit review')
    spec['validations'].extend([
        {'expression': '(!(' + mentioned + ')) || variables.qualificationCanary',
         'message': 'Qualification name, image, marker and mode require the complete exact canary identity'},
        {'expression': '!variables.qualificationCanary || (('
                       '(request.operation == "CREATE" && oldObject == null && '
                       'request.userInfo.username == ' + json.dumps(config.creator_username) + ') || '
                       '(request.operation == "UPDATE" && (' + qualification_identity(config, pod, 'oldObject') + '))) && '
                       '(!has(object.metadata.ownerReferences) || size(object.metadata.ownerReferences) == 0) && '
                       '(!has(object.metadata.finalizers) || size(object.metadata.finalizers) == 0) && '
                       '(!has(object.metadata.generateName) || object.metadata.generateName == "") && '
                       '(!has(object.metadata.annotations) || size(object.metadata.annotations) == 0) && '
                       '(!has(object.spec.imagePullSecrets) || size(object.spec.imagePullSecrets) == 0) && '
                       '(!has(object.spec.securityContext) || ('
                       '!has(object.spec.securityContext.runAsUser) && !has(object.spec.securityContext.runAsGroup) && '
                       '!has(object.spec.securityContext.runAsNonRoot) && !has(object.spec.securityContext.fsGroup) && '
                       '!has(object.spec.securityContext.fsGroupChangePolicy) && '
                       '!has(object.spec.securityContext.supplementalGroups) && !has(object.spec.securityContext.sysctls) && '
                       '!has(object.spec.securityContext.seLinuxOptions) && !has(object.spec.securityContext.windowsOptions) && '
                       '!has(object.spec.securityContext.seccompProfile) && !has(object.spec.securityContext.appArmorProfile))) && '
                       '!has(object.spec.dnsConfig) && '
                       '(!has(object.spec.hostAliases) || size(object.spec.hostAliases) == 0) && '
                       '(!has(object.spec.dnsPolicy) || object.spec.dnsPolicy == "ClusterFirst") && '
                       'has(object.spec.priorityClassName) && object.spec.priorityClassName == '
                       + json.dumps(QUALIFICATION_PRIORITY_CLASS) + ' && '
                       'has(object.spec.priority) && object.spec.priority == 0 && '
                       'has(object.spec.preemptionPolicy) && object.spec.preemptionPolicy == "Never" && '
                       'object.spec.containers.all(c, '
                       '(!has(c.ports) || size(c.ports) == 0) && '
                       '(!has(c.volumeDevices) || size(c.volumeDevices) == 0) && '
                       '(!has(c.stdin) || !c.stdin) && (!has(c.tty) || !c.tty) && '
                       '(!has(c.securityContext.procMount) || c.securityContext.procMount == "Default") && '
                       '!has(c.securityContext.seLinuxOptions) && !has(c.securityContext.windowsOptions)))',
         'message': 'Only the operator creates the credential-free bounded probe; updates preserve its identity'},
    ])
    coverage = [{'name': QUALIFICATION_WORKER_POLICY, 'source': 'rendered', 'covered': True,
                 'rule': 'narrowed'}]
    for policy in policies:
        if policy is not guard:
            coverage.append(qualification_allowance(config, pod, policy, source='rendered'))
    return coverage


CEL_OPERATOR_AFTER_SUBSCRIPT = re.compile(r'(?:in|as|map|type)\b')


def empty_subscripts(expression):
    """Offsets where a subscript starts an operator instead of its key.

    CEL compiles `labels[ in ["a"]]` nowhere, so a polish that drops the key from
    a `x in labels && labels[key] in [...]` pair has to fail here, in the render,
    and not at the API server on somebody's cluster.
    """
    offsets, index, quote = [], 0, None
    while index < len(expression):
        char = expression[index]
        if quote is not None:
            if char == '\\':
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in '"\'':
            quote = char
        elif char == '[':
            rest = expression[index + 1:].lstrip()
            if not rest or rest[:1] in (']', ',', ')') or CEL_OPERATOR_AFTER_SUBSCRIPT.match(rest):
                offsets.append(index)
        index += 1
    return offsets


def admission_expressions(document):
    """Every CEL expression a rendered policy document carries, with its rule."""
    if isinstance(document, list):
        for item in document:
            yield from admission_expressions(item)
    elif isinstance(document, dict):
        if document.get('kind') == ADMISSION_POLICY_KIND and isinstance(document.get('spec'), dict):
            rules = list(document['spec'].get('validations') or []) + list(document['spec'].get('matchConditions') or [])
            for entry in rules:
                if isinstance(entry, dict) and isinstance(entry.get('expression'), str):
                    yield document['metadata']['name'], entry.get('message', ''), entry['expression']
        for value in document.values():
            if isinstance(value, (dict, list)):
                yield from admission_expressions(value)


def require_compilable_admission(output):
    """Refuse a render whose policy expression cannot compile."""
    for name, message, expression in admission_expressions(output):
        offsets = empty_subscripts(expression)
        if offsets:
            raise ValueError('Rendered admission expression has an empty subscript: ' + name
                             + ' at offset ' + str(offsets[0]) + ': ' + message)


def render(inventory, sandbox_image, native_image, node_ip, listener_node='mp',
           sandbox_runtime=SHARED_RUNTIME, nuc_kvm: NucKvmConfig | NucKvmPlan | None = None,
           qualification: QualificationCanary | None = None,
           mp_sandbox: MpSandboxPlan | None = None,
           admission_policies=None):
    rows = validate_inventory(inventory)
    ipaddress.IPv4Address(node_ip)
    validate_listener_node(listener_node)
    plan = validate_nuc_kvm(rows, nuc_kvm, sandbox_runtime, node_ip)
    # A guest target is an explicit removal from the NUC selection: it keeps the
    # base reserve worker, its own guard branch and the unchanged sandbox image.
    mp_plan = validate_mp_sandbox(rows, mp_sandbox, sandbox_runtime, sandbox_image, node_ip, plan)
    if mp_plan is not None:
        excluded = set(mp_plan.targets)
        plan = plan._replace(
            targets=tuple(t for t in plan.targets if t not in excluded),
            light_ci_scopes=tuple(s for s in plan.light_ci_scopes if NucKvmTarget(s, 'ci') not in excluded),
            low_share_ci_scopes=tuple(s for s in plan.low_share_ci_scopes
                                      if NucKvmTarget(s, 'ci') not in excluded),
            bounded_heavy_ci_scopes=tuple(s for s in plan.bounded_heavy_ci_scopes
                                          if NucKvmTarget(s, 'ci') not in excluded),
            full_memory_ci_scopes=tuple(s for s in plan.full_memory_ci_scopes
                                        if NucKvmTarget(s, 'ci') not in excluded),
            opportunistic_cpu_targets=tuple(t for t in plan.opportunistic_cpu_targets
                                            if t not in excluded))
        # An emptied selection keeps no NUC guard at all; every pool is a guest pool.
        plan = validate_nuc_kvm(rows, plan, sandbox_runtime, node_ip) if plan.targets else None
    heavy = plan.heavy_ci_memory if plan is not None else HEAVY_MEMORY
    output = {FOUNDATIONS_FILE: foundations(rows, sandbox_image, node_ip, sandbox_runtime, heavy)}
    index, routing = [], {}
    selected_values = {}
    for row in rows:
        scope = row['name']
        variables = {'CI_RUNNER_MODE': 'self-hosted'}
        for profile in row['profiles']:
            release = name(scope, profile)
            values_name = release + JSON_SUFFIX
            output[values_name] = values(row, profile, sandbox_image, native_image, node_ip,
                                         listener_node=listener_node, sandbox_runtime=sandbox_runtime)
            target = NucKvmTarget(scope, profile)
            if plan is not None and target in plan.targets:
                nuc_kvm_value(output[values_name], plan)
                selected_values[target] = output[values_name]
            index.append({'repository': scope, 'profile': profile, 'namespace': 'arc-private-' + profile,
                          'release': release, 'values': values_name})
            variable = {'ci': 'CI_RUNNER_LABELS', 'automation': 'CI_RUNNER_AUTOMATION_LABELS',
                        'release': 'CI_RUNNER_RELEASE_LABELS',
                        'lan': 'CI_RUNNER_RELEASE_LABELS', 'arm64': 'CI_RUNNER_ARM64_LABELS'}[profile]
            variables[variable] = json.dumps([release])
        routing[scope] = variables
    output.update({'index.json': index, 'repository-variables.json': routing})
    if plan is not None:
        nuc_kvm_foundations(output[FOUNDATIONS_FILE], plan, selected_values)
    if mp_plan is not None:
        mp_sandbox_foundations(output[FOUNDATIONS_FILE], mp_plan)
    if qualification is not None:
        if admission_policies is None:
            raise ValueError('Qualification requires the cluster admission policy dump')
        pod = qualification_pod(qualification, plan, rows, selected_values)
        rendered = qualification_foundations(output[FOUNDATIONS_FILE], qualification, pod)
        rendered_names = frozenset(entry['name'] for entry in rendered)
        coverage = list(rendered)
        for policy in admission_policies:
            amended = copy.deepcopy(policy)
            entry = qualification_allowance(qualification, pod, amended, rendered=rendered_names)
            if entry is not None:
                coverage.append(entry)
            if entry is not None and entry['rule'] == 'excluded':
                output[QUALIFICATION_POLICY_PREFIX + entry['name'] + JSON_SUFFIX] = amended
        output['qualification-canary.json'] = pod
        output['qualification-priority-class.json'] = qualification_priority_class()
        output[QUALIFICATION_COVERAGE_FILE] = {
            'schema': 1,
            'canary': {'name': qualification.name, 'namespace': qualification.namespace,
                       'runtime_class': qualification.runtime_class, 'image': qualification.image},
            'identity_literals': list(canary_identity_literals(qualification, pod)),
            'policies': sorted(coverage, key=lambda entry: entry['name']),
        }
    require_compilable_admission(output)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', type=Path, required=True, help='Private operator inventory; never publish repository names')
    parser.add_argument('--sandbox-image', required=True)
    parser.add_argument('--native-image', required=True)
    parser.add_argument('--node-ip', required=True)
    parser.add_argument('--listener-node', default='mp', help='Node for lightweight listeners; worker placement is unchanged')
    parser.add_argument('--sandbox-runtime', choices=SANDBOX_RUNTIMES, default=SHARED_RUNTIME,
                        help='Exclusive is an unqualified contingency requiring separate private handler maintenance')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--nuc-kvm-scope', help='Opt in exactly one existing private standard CI scope')
    parser.add_argument('--nuc-kvm-image', help='Qualified NUC image including its guard CA, pinned by digest')
    parser.add_argument('--nuc-kvm-node-ip', help='NUC address covered by its guard TLS certificate')
    parser.add_argument('--nuc-kvm-plan', type=Path,
                        help='Strict full-state JSON plan with targets, image and node_ip; not an incremental patch')
    parser.add_argument('--mp-sandbox-plan', type=Path,
                        help='Guest-node targets removed from the NUC plan; keeps the reserve worker')
    parser.add_argument('--qualification-canary-plan', type=Path,
                        help='Opt in one exact operator-only, credential-free probe; production pools are unchanged')
    parser.add_argument('--qualification-admission-policies', type=Path,
                        help='Live ValidatingAdmissionPolicy dump (JSON) the canary must also pass; required with the plan')
    args = parser.parse_args()
    nuc_args = (args.nuc_kvm_scope, args.nuc_kvm_image, args.nuc_kvm_node_ip)
    if args.nuc_kvm_plan is not None and any(x is not None for x in nuc_args):
        parser.error('--nuc-kvm-plan is mutually exclusive with the three legacy --nuc-kvm-* arguments')
    if any(x is not None for x in nuc_args) and not all(x is not None for x in nuc_args):
        parser.error('All three --nuc-kvm-* arguments are required together')
    if ((args.qualification_canary_plan is None) != (args.qualification_admission_policies is None)):
        parser.error('--qualification-admission-policies is required with --qualification-canary-plan')
    try:
        if args.nuc_kvm_plan is not None:
            nuc_kvm = load_nuc_kvm_plan(args.nuc_kvm_plan)
        elif all(x is not None for x in nuc_args):
            nuc_kvm = NucKvmConfig(*nuc_args)
        else:
            nuc_kvm = None
        qualification = (load_qualification_canary(args.qualification_canary_plan)
                         if args.qualification_canary_plan is not None else None)
        admission_policies = (load_admission_policies(args.qualification_admission_policies)
                              if args.qualification_admission_policies is not None else None)
        mp_sandbox = (load_mp_sandbox_plan(args.mp_sandbox_plan)
                      if args.mp_sandbox_plan is not None else None)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    inventory = json.loads(args.inventory.read_text())
    if isinstance(nuc_kvm, NucKvmPlan):
        validate_heavy_routes(index_rows(inventory), nuc_kvm.heavy_ci_memory)
    documents = render(inventory, args.sandbox_image, args.native_image,
                       args.node_ip, args.listener_node, args.sandbox_runtime, nuc_kvm, qualification,
                       mp_sandbox, admission_policies)
    args.output.mkdir(parents=True, exist_ok=False, mode=0o700)
    for filename, document in documents.items():
        target = args.output / filename
        target.write_text(json.dumps(document, indent=2) + '\n')
        target.chmod(0o600)
    print(f'Rendered {len(documents["index.json"])} repository-scoped pools; no deployment or routing changed')


if __name__ == '__main__':
    main()
