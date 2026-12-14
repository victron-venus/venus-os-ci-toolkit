"""Offline rendering checks and fixtures for the real, separately locked CEL evaluator."""
import copy
import importlib.util
from itertools import product
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('qualification_arc', ROOT / 'deploy/arc-private/render.py')
arc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(arc)
IMAGE = 'registry.example/qualified@sha256:' + 'd' * 64
PRODUCTION_IMAGE = 'registry.example/production@sha256:' + 'c' * 64
OPERATOR = 'cluster-operator@example.invalid'
ROW = {'name': 'example/standard', 'visibility': 'private',
       'profiles': ['ci', 'automation', 'release'], 'ci_storage': 'tmpfs-2gi'}
POLICY_FIXTURE = ROOT / 'tests/fixtures/qualification-admission-policies.json'
POLICIES = arc.load_admission_policies(POLICY_FIXTURE)
RESERVE_ACCOUNT = 'system:serviceaccount:arc-private-ci:reserve-worker'


def canary(mode='private', cpu_profile='standard'):
    return arc.QualificationCanary('qualification-' + mode, 'arc-private-ci', 'reserve-worker',
                                   ROW['name'], 'ci', 'nuc', arc.NUC_RUNTIME, IMAGE, mode, OPERATOR, cpu_profile)


def render(probe=None, rows=None, targets=None, policies=POLICIES):
    rows = copy.deepcopy(rows or [ROW])
    targets = targets or (arc.NucKvmTarget(ROW['name'], 'ci'),)
    plan = arc.NucKvmPlan(targets, PRODUCTION_IMAGE, '192.0.2.2')
    return arc.render({'repositories': rows}, 'registry.example/shared@sha256:' + 'a' * 64,
                      'registry.example/native@sha256:' + 'b' * 64, '192.0.2.1',
                      nuc_kvm=plan, qualification=probe, admission_policies=policies)


def policy(documents, name):
    return documents[arc.QUALIFICATION_POLICY_PREFIX + name + '.json']


def coverage(documents):
    return {entry['name']: entry for entry in documents[arc.QUALIFICATION_COVERAGE_FILE]['policies']}


def guard(documents):
    return next(x for x in documents['foundations.json']['items']
                if x['kind'] == 'ValidatingAdmissionPolicy'
                and x['metadata']['name'] == arc.NUC_RUNTIME + '-workers')


def context(pod, actor=OPERATOR, operation='CREATE', old=None):
    pod = copy.deepcopy(pod)
    # RuntimeClass admission supplies overhead before validation. This fixture
    # does not claim to model Kubernetes' typed schema or every defaulting step.
    pod['spec']['overhead'] = {'cpu': '100m', 'memory': '128Mi'}
    # Kubernetes defaults an omitted PodSecurityContext to an empty object.
    pod['spec'].setdefault('securityContext', {})
    # Priority admission resolves the fixed non-preempting PriorityClass.
    if pod['spec'].get('priorityClassName') == arc.QUALIFICATION_PRIORITY_CLASS:
        pod['spec']['priority'] = 0
    return {'object': pod, 'oldObject': copy.deepcopy(old),
            'request': {'namespace': pod['metadata']['namespace'], 'operation': operation,
                        'userInfo': {'username': actor}}}


def set_at(value, path, replacement):
    for key in path[:-1]:
        value = value[key]
    value[path[-1]] = copy.deepcopy(replacement)


def cel_fixtures():
    """Evaluate emitted CEL, not a handwritten equivalent Python predicate."""
    suites = []
    for mode, cpu_profile in product(('public', 'private'), ('standard', 'low-share')):
        documents = render(canary(mode, cpu_profile))
        pod = documents['qualification-canary.json']
        base = context(pod)
        cases = [{'name': 'operator creates exact ' + mode, 'context': base, 'allow': True}]

        def changed(name, path, value):
            item = copy.deepcopy(base)
            set_at(item, path, value)
            cases.append({'name': name, 'context': item, 'allow': False})

        obj, spec, container = ('object',), ('object', 'spec'), ('object', 'spec', 'containers', 0)
        mutations = [
            ('other authenticated creator', ('request', 'userInfo', 'username'), 'other@example.invalid'),
            ('ARC cannot create probe', ('request', 'userInfo', 'username'),
             'system:serviceaccount:arc-systems:arc-controller'),
            ('PR service account cannot create probe', ('request', 'userInfo', 'username'),
             'system:serviceaccount:arc-private-ci:reserve-worker'),
            ('other name', obj + ('metadata', 'name'), 'qualification-other'),
            ('other image', container + ('image',), PRODUCTION_IMAGE),
            ('other runtime', spec + ('runtimeClassName',), 'runc'),
            ('other service account', spec + ('serviceAccountName',), 'default'),
            ('API identity', spec + ('automountServiceAccountToken',), True),
            ('host network', spec + ('hostNetwork',), True),
            ('host PID', spec + ('hostPID',), True),
            ('host IPC', spec + ('hostIPC',), True),
            ('other command', container + ('command',), ['/bin/sh']),
            ('command arguments', container + ('args',), ['-c', 'true']),
            ('envFrom', container + ('envFrom',), [{'secretRef': {'name': 'not-allowed'}}]),
            ('host privilege', container + ('securityContext', 'privileged'), True),
            ('pod identity override', spec + ('securityContext', 'runAsUser'), 1000),
            ('pod sysctl', spec + ('securityContext', 'sysctls'), [{'name': 'kernel.shm_rmid_forced', 'value': '1'}]),
            ('unmasked proc', container + ('securityContext', 'procMount'), 'Unmasked'),
            ('host volume', spec + ('volumes',), [{'name': 'docker-data', 'hostPath': {'path': '/'}}]),
            ('redirected mount', container + ('volumeMounts', 0, 'mountPath'), '/host'),
            ('mount propagation', container + ('volumeMounts', 0, 'mountPropagation'), 'Bidirectional'),
            ('subPath', container + ('volumeMounts', 0, 'subPath'), 'shared'),
            ('sidecar', spec + ('containers',), pod['spec']['containers'] * 2),
            ('init container', spec + ('initContainers',), copy.deepcopy(pod['spec']['containers'])),
            ('ephemeral container', spec + ('ephemeralContainers',), copy.deepcopy(pod['spec']['containers'])),
            ('host port', container + ('ports',), [{'containerPort': 8080, 'hostPort': 8080}]),
            ('pull secret', spec + ('imagePullSecrets',), [{'name': 'not-allowed'}]),
            ('owner reference', obj + ('metadata', 'ownerReferences'),
             [{'apiVersion': 'actions.github.com/v1alpha1', 'kind': 'EphemeralRunner',
               'name': pod['metadata']['name'], 'uid': 'synthetic-owner', 'controller': True}]),
            ('finalizer', obj + ('metadata', 'finalizers'), ['example.invalid/keep']),
            ('annotation', obj + ('metadata', 'annotations'), {'dev.gvisor.spec.mount': '/host'}),
            ('other node', spec + ('nodeSelector', arc.HOSTNAME_LABEL), 'other-node'),
            ('direct binding', spec + ('nodeName',), 'nuc'),
            ('other scheduler', spec + ('schedulerName',), 'other-scheduler'),
            ('longer deadline', spec + ('activeDeadlineSeconds',), 601),
            ('longer grace', spec + ('terminationGracePeriodSeconds',), 30),
            ('restarts', spec + ('restartPolicy',), 'Always'),
            ('preemption', spec + ('preemptionPolicy',), 'PreemptLowerPriority'),
            ('raised priority', spec + ('priority',), 1),
            ('different priority', spec + ('priority',), -1),
            ('other priority class', spec + ('priorityClassName',), 'other-class'),
            ('missing priority class', spec + ('priorityClassName',), ''),
            ('more CPU', container + ('resources', 'limits', 'cpu'), '3'),
            ('less memory reservation', container + ('resources', 'requests', 'memory'), '1Gi'),
            ('more memory', container + ('resources', 'limits', 'memory'), '8Gi'),
            ('more disk', container + ('resources', 'limits', 'ephemeral-storage'), '21Gi'),
            ('no serialization', spec + ('affinity',), {}),
            ('wrong scope', obj + ('metadata', 'labels', arc.SCOPE_LABEL), 'private-other-scope'),
            ('wrong profile', obj + ('metadata', 'labels', arc.PROFILE_LABEL), 'release'),
            ('light concurrency', obj + ('metadata', 'labels', arc.CONCURRENCY_LABEL), 'light'),
            ('wrong marker', obj + ('metadata', 'labels', arc.QUALIFICATION_LABEL), 'other'),
        ]
        for name, path, value in mutations:
            changed(name, path, value)
        for cpu in ('0', '99m', '100m', '101m', '499m', '500m', '501m', '2', 100):
            if cpu != pod['spec']['containers'][0]['resources']['requests']['cpu']:
                changed('wrong CPU request ' + str(cpu), container + ('resources', 'requests', 'cpu'), cpu)
        for name, extra in [
                ('unexpected environment', {'name': 'LD_PRELOAD', 'value': '/tmp/untrusted'}),
                ('JIT literal', {'name': 'ACTIONS_RUNNER_INPUT_JITCONFIG', 'value': 'synthetic'}),
                ('JIT secret', {'name': 'ACTIONS_RUNNER_INPUT_JITCONFIG', 'valueFrom': {
                    'secretKeyRef': {'name': pod['metadata']['name'], 'key': 'jitToken'}}}),
                ('extra private bootstrap input', {'name': 'RUNNER_PRIVATE_DOCKER_STORAGE', 'value': 'disk'}),
                ('duplicate environment', copy.deepcopy(pod['spec']['containers'][0]['env'][0]))]:
            changed(name, container + ('env',), pod['spec']['containers'][0]['env'] + [extra])
        for name, value in [('wrong request namespace', 'elsewhere'), ('other private namespace', 'arc-private-release')]:
            changed(name, ('request', 'namespace'), value)
            item = copy.deepcopy(base)
            item['request']['namespace'] = item['object']['metadata']['namespace'] = value
            cases.append({'name': name + ' both', 'context': item, 'allow': False})
        bound = copy.deepcopy(base['object'])
        bound['spec']['nodeName'] = 'nuc'
        update = context(bound, actor='system:node:nuc', operation='UPDATE', old=bound)
        cases.append({'name': 'bound kubelet status update', 'context': update, 'allow': True})
        for key, value in [('name', 'production-like-name'), ('labels', {})]:
            escape = copy.deepcopy(update)
            escape['object']['metadata'][key] = value
            escape['object']['spec']['runtimeClassName'] = 'runc'
            escape['object']['spec']['containers'][0]['image'] = PRODUCTION_IMAGE
            cases.append({'name': 'oldObject catches UPDATE escape ' + key, 'context': escape, 'allow': False})
        missing_old = copy.deepcopy(update)
        missing_old['oldObject'] = None
        cases.append({'name': 'UPDATE requires existing probe', 'context': missing_old, 'allow': False})
        cases.append({'name': 'DELETE cleanup outside admission operations',
                      'context': {'object': None, 'oldObject': bound,
                                  'request': {'operation': 'DELETE', 'namespace': 'arc-private-ci',
                                              'userInfo': {'username': OPERATOR}}}, 'allow': True})
        production = copy.deepcopy(documents[arc.name(ROW['name'], 'ci') + '.json']['template'])
        production['metadata'].update(name='production-worker', namespace='arc-private-ci')
        production['metadata']['ownerReferences'] = [{
            'apiVersion': 'actions.github.com/v1alpha1', 'kind': 'EphemeralRunner',
            'name': 'production-worker', 'uid': 'synthetic-owner', 'controller': True}]
        production['spec']['containers'][0]['env'].append({
            'name': 'ACTIONS_RUNNER_INPUT_JITCONFIG', 'valueFrom': {
                'secretKeyRef': {'name': 'production-worker', 'key': 'jitToken'}}})
        normal = context(production, actor='system:serviceaccount:arc-systems:arc-controller')
        cases.append({'name': 'normal ARC production JIT remains accepted', 'context': normal, 'allow': True})
        mixed = copy.deepcopy(normal)
        mixed['object']['spec']['containers'][0]['env'].append({'name': 'RUNNER_RESERVE_QUALIFICATION', 'value': '1'})
        cases.append({'name': 'production JIT cannot opt into qualification', 'context': mixed, 'allow': False})
        suites.append({'name': mode + '-' + cpu_profile, 'policy': guard(documents)['spec'], 'cases': cases})
    disabled = [copy.deepcopy(next(c for c in suites[0]['cases']
                                  if c['name'] == 'normal ARC production JIT remains accepted'))]
    for mode, cpu_profile in product(('public', 'private'), ('standard', 'low-share')):
        disabled.append({'name': mode + '-' + cpu_profile + ' probe denied without opt-in',
                         'context': context(render(canary(mode, cpu_profile))['qualification-canary.json']), 'allow': False})
    suites.append({'name': 'production-only', 'policy': guard(render())['spec'], 'cases': disabled})
    # Every cluster gate that names the canary must lift it and deny every other create.
    documents = render(canary())
    pod = documents['qualification-canary.json']
    mutations = [('other name', ('object', 'metadata', 'name'), 'qualification-other'),
                 ('other image', ('object', 'spec', 'containers', 0, 'image'), PRODUCTION_IMAGE),
                 ('other runtime', ('object', 'spec', 'runtimeClassName'), 'runc'),
                 ('other marker', ('object', 'metadata', 'labels', arc.QUALIFICATION_LABEL), 'other')]
    for name in ('nuc-ci-capacity-arc-identity', 'reserve-lane-workers'):
        cases = [{'name': 'operator creates the exact canary: ' + name,
                  'context': context(pod), 'allow': True}]
        for title, path, value in mutations:
            item = context(pod)
            set_at(item, path, value)
            cases.append({'name': title + ': ' + name, 'context': item, 'allow': False})
        if name == 'nuc-ci-capacity-arc-identity':
            production = copy.deepcopy(documents[arc.name(ROW['name'], 'ci') + '.json']['template'])
            production['metadata'].update(name='production-worker', namespace='arc-private-ci')
            production['metadata']['labels'].update({
                'actions.github.com/scale-set-name': 'private-16b5805fad18-ci',
                'actions.github.com/scale-set-namespace': 'arc-private-ci'})
            production['metadata']['ownerReferences'] = [{
                'apiVersion': 'actions.github.com/v1alpha1', 'kind': 'EphemeralRunner',
                'name': 'production-worker', 'uid': 'synthetic-owner', 'controller': True}]
            controller = 'system:serviceaccount:runner-reserve-system:victron-reserve-controller'
            unowned = copy.deepcopy(production)
            unowned['metadata'].pop('ownerReferences')
            cases.extend([
                {'name': 'the ARC controller still creates production workers',
                 'context': context(production, actor=controller), 'allow': True},
                {'name': 'an operator cannot create a production-shaped worker',
                 'context': context(production, actor=OPERATOR), 'allow': False},
                {'name': 'the ARC identity contract still requires its owner',
                 'context': context(unowned, actor=controller), 'allow': False}])
        suites.append({'name': 'cluster-' + name, 'policy': policy(documents, name)['spec'],
                       'cases': cases})
    return suites


class QualificationRenderTests(unittest.TestCase):
    def test_opt_in_adds_the_canary_resources_and_covers_every_named_gate(self):
        baseline = render()
        for mode, cpu_profile in product(('public', 'private'), ('standard', 'low-share')):
            candidate = render(canary(mode, cpu_profile))
            self.assertEqual(set(candidate) - set(baseline),
                             {'qualification-canary.json', 'qualification-priority-class.json',
                              'qualification-admission-coverage.json',
                              'qualification-admission-nuc-ci-capacity-arc-identity.json',
                              'qualification-admission-reserve-lane-workers.json'})
            candidate.pop('qualification-canary.json')
            priority = candidate.pop('qualification-priority-class.json')
            self.assertEqual(priority['apiVersion'], 'scheduling.k8s.io/v1')
            self.assertEqual(priority['kind'], 'PriorityClass')
            self.assertEqual(priority['metadata'], {'name': arc.QUALIFICATION_PRIORITY_CLASS})
            self.assertEqual(priority['value'], 0)
            self.assertIs(priority['globalDefault'], False)
            self.assertEqual(priority['preemptionPolicy'], 'Never')
            candidate.pop('qualification-admission-coverage.json')
            for name in ('nuc-ci-capacity-arc-identity', 'reserve-lane-workers'):
                candidate.pop(arc.QUALIFICATION_POLICY_PREFIX + name + '.json')
            prior, changed = guard(baseline), guard(candidate)
            self.assertEqual(len(prior['spec']['validations']), 20)
            self.assertEqual(len(changed['spec']['validations']), 22)
            differing = [i for i, (a, b) in enumerate(zip(prior['spec']['validations'],
                                                        changed['spec']['validations'])) if a != b]
            self.assertEqual(differing, [6, 10, 17])
            # The only other rendered change is the guest gate that excludes the NUC runtime.
            prior_items = baseline['foundations.json']['items']
            changed_items = candidate['foundations.json']['items']
            self.assertEqual(len(prior_items), len(changed_items))
            self.assertEqual(sorted(a['metadata']['name'] for a, b in zip(prior_items, changed_items) if a != b),
                             ['private-ephemeral-workers', arc.QUALIFICATION_WORKER_POLICY])
            for before, after in zip(prior_items, changed_items):
                if before == after:
                    continue
                if before['metadata']['name'] == 'private-ephemeral-workers':
                    self.assertEqual(after['spec']['validations'], before['spec']['validations'])
                    self.assertEqual(after['spec']['matchConditions'][1:], before['spec']['matchConditions'][1:])
                candidate['foundations.json']['items'][changed_items.index(after)] = copy.deepcopy(before)
            self.assertEqual(candidate, baseline)

    def test_cluster_gates_lift_only_the_exact_canary(self):
        candidate = render(canary())
        pod = candidate['qualification-canary.json']
        identity = '!(' + arc.qualification_identity(canary(), pod) + ')'
        library = {item['metadata']['name']: item for item in POLICIES}
        for name in ('nuc-ci-capacity-arc-identity', 'reserve-lane-workers'):
            amended, original = policy(candidate, name), library[name]
            self.assertEqual(amended['metadata'], original['metadata'])
            self.assertEqual(amended['spec']['validations'], original['spec']['validations'])
            self.assertEqual(amended['spec'].get('variables'), original['spec'].get('variables'))
            conditions = amended['spec']['matchConditions']
            if original['spec'].get('matchConditions'):
                self.assertEqual(conditions[0]['expression'],
                                 '(' + original['spec']['matchConditions'][0]['expression'] + ') && ' + identity)
                self.assertEqual(conditions[1:], original['spec']['matchConditions'][1:])
            else:
                self.assertEqual(conditions, [{'name': 'not-qualification-canary', 'expression': identity}])
        entries = coverage(candidate)
        capacity = entries['nuc-ci-capacity-arc-identity']
        self.assertEqual(capacity['source'], 'cluster')
        self.assertEqual(capacity['rule'], 'excluded')
        self.assertIn(arc.NUC_RUNTIME, capacity['mentions'])
        self.assertIn('arc-private-ci', capacity['mentions'])
        self.assertEqual(entries['reserve-lane-workers']['rule'], 'excluded')
        self.assertEqual(entries['host-port-policy'],
                         {'name': 'host-port-policy', 'source': 'cluster', 'covered': False,
                          'rule': 'not-referenced'})
        self.assertEqual(entries['grant-role']['rule'], 'not-admitted')
        self.assertEqual(entries[arc.QUALIFICATION_WORKER_POLICY]['rule'], 'narrowed')
        self.assertEqual(entries['private-ephemeral-workers']['rule'], 'excluded')
        self.assertEqual(candidate[arc.QUALIFICATION_COVERAGE_FILE]['canary']['image'], IMAGE)
        self.assertNotIn('creator_username', candidate[arc.QUALIFICATION_COVERAGE_FILE]['canary'])

    def test_a_new_pod_gate_is_covered_without_changing_the_renderer(self):
        def future(name, expression):
            return {'apiVersion': arc.ADMISSION_API, 'kind': arc.ADMISSION_POLICY_KIND,
                    'metadata': {'name': name},
                    'spec': {'failurePolicy': 'Fail',
                             'matchConstraints': {'resourceRules': [
                                 {'apiGroups': [''], 'apiVersions': ['v1'],
                                  'operations': ['CREATE'], 'resources': ['pods']}]},
                             'matchConditions': [{'name': 'scope', 'expression': expression}],
                             'validations': [{'expression': 'false', 'message': 'Only the fleet controller creates workers.'}]}}
        selected = future('future-selected-gate', 'true')
        selected['spec']['matchConstraints']['namespaceSelector'] = {
            'matchLabels': {'example.invalid/lane': 'private'}}
        unset = future('future-unset-selector-gate', 'true')
        unset['spec']['matchConstraints'].update(namespaceSelector={}, objectSelector={})
        wildcard = future('future-wildcard-gate', 'request.namespace == "arc-private-ci"')
        wildcard['spec']['matchConstraints']['resourceRules'][0]['resources'] = ['*/*']
        subresource = future('future-subresource-gate', 'request.namespace == "arc-private-ci"')
        subresource['spec']['matchConstraints']['resourceRules'][0]['resources'] = ['pods/*']
        programs = list(POLICIES) + [future('future-namespace-gate', 'request.namespace == "arc-private-ci"'),
                                     future('future-runtime-gate', 'object.spec.runtimeClassName == "' + arc.NUC_RUNTIME + '"'),
                                     future('future-other-gate', 'request.namespace == "elsewhere"'),
                                     selected, unset, wildcard, subresource]
        candidate = render(canary(), policies=programs)
        for name in ('future-namespace-gate', 'future-runtime-gate'):
            self.assertEqual(coverage(candidate)[name]['rule'], 'excluded')
            self.assertTrue(policy(candidate, name)['spec']['matchConditions'][0]['expression'].endswith(
                '!(' + arc.qualification_identity(canary(), candidate['qualification-canary.json']) + ')'))
        self.assertNotIn('qualification-admission-future-other-gate.json', candidate)
        self.assertEqual(coverage(candidate)['future-other-gate']['rule'], 'not-referenced')
        self.assertEqual(coverage(candidate)['future-selected-gate']['rule'], 'excluded')
        self.assertEqual(coverage(candidate)['future-selected-gate']['mentions'],
                         ['namespaceSelector'])
        # Subresources and unset selectors never count as evidence for the Pod itself.
        self.assertEqual(coverage(candidate)['future-subresource-gate']['rule'], 'not-admitted')
        self.assertEqual(coverage(candidate)['future-unset-selector-gate']['rule'], 'not-referenced')
        self.assertEqual(coverage(candidate)['future-wildcard-gate']['rule'], 'excluded')

    def test_the_canary_plan_requires_the_cluster_policy_dump(self):
        with self.assertRaises(ValueError):
            render(canary(), policies=None)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'policies.json'
            path.write_text(json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': []}))
            with self.assertRaises(ValueError):
                arc.load_admission_policies(path)
            path.write_text(json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': [POLICIES[0]]}))
            self.assertEqual(arc.load_admission_policies(path), [POLICIES[0]])
            broken = copy.deepcopy(next(item for item in POLICIES
                                        if item['metadata']['name'] == 'reserve-lane-workers'))
            broken['spec']['matchConditions'] = 'nonsense'
            with self.assertRaises(ValueError):
                render(canary(), policies=[broken])

    def test_cpu_profile_changes_only_the_exact_request_and_guard(self):
        for mode in ('public', 'private'):
            standard = render(canary(mode))
            low_share = render(canary(mode, 'low-share'))
            standard_pod = standard['qualification-canary.json']
            low_pod = low_share['qualification-canary.json']
            self.assertEqual(standard_pod['spec']['containers'][0]['resources']['requests']['cpu'], '500m')
            self.assertEqual(low_pod['spec']['containers'][0]['resources']['requests']['cpu'], '100m')
            low_pod['spec']['containers'][0]['resources']['requests']['cpu'] = '500m'
            self.assertEqual(low_pod, standard_pod)
            low_guard = guard(low_share)
            low_share['foundations.json']['items'][low_share['foundations.json']['items'].index(low_guard)] = guard(standard)
            self.assertEqual(low_share, standard)

    def test_full_fleet_pool_count_and_routes_are_unchanged(self):
        rows = [dict(ROW, name=f'example/project-{i}', profiles=['ci', 'automation'],
                     automation_storage='tmpfs-3gi') for i in range(20)]
        rows[0]['profiles'] += ['release']
        rows[1]['profiles'] += ['arm64']
        rows[2]['profiles'] += ['lan']
        rows[2]['lan_egress'] = [{'cidr': '192.0.2.20/32', 'port': 9443}]
        targets = tuple(arc.NucKvmTarget(r['name'], p) for r in rows for p in ('ci', 'automation'))
        baseline = render(rows=rows, targets=targets)
        for mode, cpu_profile in product(('public', 'private'), ('standard', 'low-share')):
            candidate = render(canary(mode, cpu_profile)._replace(scope=rows[0]['name']), rows=rows, targets=targets)
            self.assertEqual(len(candidate['index.json']), 43)
            for key in baseline:
                if key != 'foundations.json':
                    self.assertEqual(candidate[key], baseline[key], key)

    def test_strict_plan_rejects_unsafe_or_incomplete_inputs(self):
        invalid = {'name': ['ordinary-worker', '../probe'], 'namespace': ['default'],
                   'service_account': ['default'], 'scope': ['example/unknown'], 'profile': ['release'],
                   'node': ['other-node'], 'runtime_class': ['runc'], 'image': ['image:latest', PRODUCTION_IMAGE],
                   'cpu_profile': ['arbitrary', '100m', '', None, 100, [], {}],
                   'bootstrap_profile': ['arbitrary'], 'creator_username': ['', 'system:anonymous',
                   'system:serviceaccount:arc:controller', 'system:node:nuc', 'line\nbreak']}
        for field, values in invalid.items():
            for value in values:
                plan = canary()._replace(**{field: value})
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    render(plan)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'plan.json'
            value = dict(canary()._asdict(), schema=1)
            path.write_text(json.dumps(value))
            self.assertEqual(arc.load_qualification_canary(path), canary())
            legacy = {key: item for key, item in value.items() if key != 'cpu_profile'}
            path.write_text(json.dumps(legacy))
            self.assertEqual(arc.load_qualification_canary(path), canary())
            for cpu_profile in ('standard', 'low-share'):
                path.write_text(json.dumps(dict(value, cpu_profile=cpu_profile)))
                self.assertEqual(arc.load_qualification_canary(path), canary(cpu_profile=cpu_profile))
            for cpu_profile in ('100m', 'arbitrary', '', None, 100, [], {}):
                path.write_text(json.dumps(dict(value, cpu_profile=cpu_profile)))
                with self.assertRaises(ValueError):
                    arc.load_qualification_canary(path)
            for mutation in ({**value, 'unknown': 1}, {**value, 'cpu_request': '100m'}, {**value, 'schema': True}, {'schema': 1}):
                path.write_text(json.dumps(mutation))
                with self.assertRaises(ValueError):
                    arc.load_qualification_canary(path)
            for text in ('{"schema":1,"schema":1}',
                         json.dumps(value)[:-1] + ',"cpu_profile":"low-share"}'):
                path.write_text(text)
                with self.assertRaises(ValueError):
                    arc.load_qualification_canary(path)

    def test_node_guard_discovers_probe_without_jit_or_a_new_namespace(self):
        spec = importlib.util.spec_from_file_location('qualification_guard', ROOT / 'deploy/runner-reserve/node_guard.py')
        node_guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(node_guard)
        for mode, cpu_profile in product(('public', 'private'), ('standard', 'low-share')):
            pod = render(canary(mode, cpu_profile))['qualification-canary.json']
            record = {'id': 'a' * 64, 'metadata': {'namespace': pod['metadata']['namespace'], 'uid': 'synthetic-uid'},
                      'labels': pod['metadata']['labels'], 'state': 'SANDBOX_READY'}
            with mock.patch.object(node_guard, 'command', return_value=json.dumps({'items': [record]})), \
                    mock.patch.object(node_guard, 'cached_worker', return_value={'uid': 'synthetic-uid'}) as cached:
                self.assertEqual(node_guard.discover(), [{'uid': 'synthetic-uid'}])
                cached.assert_called_once_with(record)
            self.assertFalse(any(e['name'] == 'ACTIONS_RUNNER_INPUT_JITCONFIG' for e in pod['spec']['containers'][0]['env']))


if __name__ == '__main__':
    if sys.argv[1:] == ['--cel-fixtures']:
        from test_private_automation_priority import priority_cel_fixtures
        print(json.dumps(cel_fixtures() + priority_cel_fixtures()))
    else:
        unittest.main()
