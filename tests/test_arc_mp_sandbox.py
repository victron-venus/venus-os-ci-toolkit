"""The guest selector only removes targets from the NUC plan and pins their guard."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('arc_private', ROOT / 'deploy/arc-private/render.py')
arc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(arc)

GUEST_IMAGE = 'localhost/guest@sha256:' + 'a' * 64
NUC_IMAGE = 'localhost/nuc@sha256:' + 'c' * 64
NATIVE = 'example/runner@sha256:' + 'b' * 64
GUEST_IP = '10.66.10.2'
NUC_IP = '192.168.160.58'
ROW = {'name': 'owner/private', 'visibility': 'private', 'profiles': ['ci', 'automation'],
       'ci_storage': 'tmpfs-2gi', 'ci_resource_class': 'standard', 'automation_storage': 'disk'}
INVENTORY = {'repositories': [ROW]}
TARGET = {'scope': 'owner/private', 'profile': 'ci'}


def write_plan(root, value):
    path = Path(root) / 'plan.json'
    path.write_text(json.dumps(value))
    return path


class PlanTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = temporary.name

    def plan(self, **overrides):
        value = {'targets': [TARGET], 'image': GUEST_IMAGE, 'node_ip': GUEST_IP}
        value.update(overrides)
        return arc.load_mp_sandbox_plan(write_plan(self.root, value))

    def test_plan_requires_exactly_three_reviewed_fields(self):
        for value in ({'targets': [TARGET], 'image': GUEST_IMAGE},
                      {'targets': [TARGET], 'image': GUEST_IMAGE, 'node_ip': GUEST_IP, 'extra': 1},
                      {'targets': [], 'image': GUEST_IMAGE, 'node_ip': GUEST_IP},
                      {'targets': [dict(TARGET, extra='x')], 'image': GUEST_IMAGE, 'node_ip': GUEST_IP}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                arc.load_mp_sandbox_plan(write_plan(self.root, value))

    def test_image_must_be_digest_pinned(self):
        for image in ('localhost/guest:latest', 'localhost/guest', 'localhost/guest@sha256:abc'):
            with self.subTest(image=image), self.assertRaises(ValueError):
                arc.load_mp_sandbox_plan(
                    write_plan(self.root, {'targets': [TARGET], 'image': image, 'node_ip': GUEST_IP}))

    def test_address_must_be_one_ipv4_literal(self):
        for node_ip in ('mp', '10.66.10.2/32', '10.66.10.256', '10.66.10.2 10.66.10.3', '::1'):
            with self.subTest(node_ip=node_ip), self.assertRaises(ValueError):
                arc.load_mp_sandbox_plan(
                    write_plan(self.root, {'targets': [TARGET], 'image': GUEST_IMAGE, 'node_ip': node_ip}))

    def test_duplicate_targets_are_rejected(self):
        with self.assertRaises(ValueError):
            arc.load_mp_sandbox_plan(
                write_plan(self.root, {'targets': [TARGET, TARGET], 'image': GUEST_IMAGE, 'node_ip': GUEST_IP}))


class SelectionTests(unittest.TestCase):
    def nuc_plan(self):
        return arc.NucKvmPlan((arc.NucKvmTarget(**TARGET),), NUC_IMAGE, NUC_IP)

    def guest_plan(self, **overrides):
        value = {'targets': [TARGET], 'image': GUEST_IMAGE, 'node_ip': GUEST_IP}
        value.update(overrides)
        return arc.MpSandboxPlan(tuple(sorted(arc.NucKvmTarget(**t) for t in value['targets'])),
                                 value['image'], value['node_ip'])

    missing = object()

    def validate(self, plan, *, nuc=missing, image=GUEST_IMAGE, node_ip=GUEST_IP, runtime=arc.SHARED_RUNTIME):
        return arc.validate_mp_sandbox([ROW], plan, runtime, image, node_ip,
                                       self.nuc_plan() if nuc is self.missing else nuc)

    def test_target_must_be_selected_by_the_nuc_plan_it_leaves(self):
        empty = arc.NucKvmPlan((), NUC_IMAGE, NUC_IP)
        with self.assertRaises(ValueError):
            self.validate(self.guest_plan(), nuc=empty)
        with self.assertRaises(ValueError):
            self.validate(self.guest_plan(), nuc=None)

    def test_image_and_address_must_equal_the_render_inputs(self):
        with self.assertRaises(ValueError):
            self.validate(self.guest_plan(image=NUC_IMAGE))
        with self.assertRaises(ValueError):
            self.validate(self.guest_plan(node_ip=NUC_IP))

    def test_only_the_shared_runtime_is_selectable(self):
        with self.assertRaises(ValueError):
            self.validate(self.guest_plan(), runtime=arc.EXCLUSIVE_RUNTIME)

    def test_undeclared_scope_profile_and_release_profile_are_refused(self):
        for target in ({'scope': 'owner/absent', 'profile': 'ci'},
                       {'scope': 'owner/private', 'profile': 'release'}):
            plan = arc.MpSandboxPlan((arc.NucKvmTarget(**target),), GUEST_IMAGE, GUEST_IP)
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.validate(plan, nuc=arc.NucKvmPlan((arc.NucKvmTarget(**target),), NUC_IMAGE, NUC_IP))


class RenderTests(unittest.TestCase):
    def render(self, mp_sandbox):
        return arc.render(INVENTORY, GUEST_IMAGE, NATIVE, GUEST_IP, 'mp', arc.SHARED_RUNTIME,
                          arc.NucKvmPlan((arc.NucKvmTarget(**TARGET),), NUC_IMAGE, NUC_IP),
                          None, mp_sandbox)

    values_key = arc.name('owner/private', 'ci') + '.json'

    def test_without_the_selector_the_target_stays_on_nuc(self):
        values = self.render(None)[self.values_key]
        self.assertEqual(values['template']['spec']['runtimeClassName'], arc.NUC_RUNTIME)
        self.assertEqual(values['template']['spec']['nodeSelector']['kubernetes.io/hostname'], 'nuc')

    def test_selector_restores_the_reviewed_guest_tuple(self):
        plan = arc.MpSandboxPlan((arc.NucKvmTarget(**TARGET),), GUEST_IMAGE, GUEST_IP)
        values = self.render(plan)[self.values_key]
        spec = values['template']['spec']
        self.assertEqual(spec['runtimeClassName'], arc.SHARED_RUNTIME)
        self.assertEqual(spec['nodeSelector'], {'kubernetes.io/hostname': 'mp', 'kubernetes.io/arch': 'amd64'})
        self.assertEqual(spec['containers'][0]['image'], GUEST_IMAGE)
        env = {item['name']: item.get('value') for item in spec['containers'][0]['env']}
        self.assertEqual(env['RUNNER_RESERVE_NODE_IP'], GUEST_IP)

    def test_guard_pins_the_selected_scope_to_the_guest_tuple(self):
        plan = arc.MpSandboxPlan((arc.NucKvmTarget(**TARGET),), GUEST_IMAGE, GUEST_IP)

        def guard(document):
            return next(item for item in document['items']
                        if item['metadata']['name'] == arc.PRIVATE_ADMISSION)

        before, after = guard(self.render(None)['foundations.json']), guard(self.render(plan)['foundations.json'])
        # On NUC the base policy gains a "cannot fall back to an mp worker" rule;
        # on the guest lane it gains the opposite pin instead.
        messages = [rule['message'] for rule in after['spec']['validations']]
        self.assertIn('Selected guest scopes keep the reviewed reserve runtime, guest node and guard address',
                      messages)
        self.assertFalse(any('fall back to an mp worker' in message for message in messages))
        expression = after['spec']['validations'][-1]['expression']
        for token in (arc.name('owner/private', 'scope'), arc.SHARED_RUNTIME, GUEST_IMAGE, GUEST_IP, 'arc-private-ci'):
            self.assertIn(token, expression)
        self.assertNotIn(NUC_IP, expression)
        self.assertTrue(any('fall back to an mp worker' in rule['message']
                            for rule in before['spec']['validations']))

    def test_guest_selector_names_the_label_key_it_subscripts(self):
        plan = arc.MpSandboxPlan((arc.NucKvmTarget(**TARGET),), GUEST_IMAGE, GUEST_IP)
        policy = next(item for item in self.render(plan)['foundations.json']['items']
                      if item['metadata']['name'] == arc.PRIVATE_ADMISSION)
        expression = policy['spec']['validations'][-1]['expression']
        self.assertIn('object.metadata.labels[' + json.dumps(arc.SCOPE_LABEL) + '] in '
                      + json.dumps([arc.name('owner/private', 'scope')]), expression)
        self.assertEqual([], arc.empty_subscripts(expression))

    def test_render_refuses_a_policy_expression_with_an_empty_subscript(self):
        policy = {'apiVersion': arc.ADMISSION_API, 'kind': arc.ADMISSION_POLICY_KIND,
                  'metadata': {'name': arc.PRIVATE_ADMISSION},
                  'spec': {'validations': [{'expression':
                          '!((request.namespace == "arc-private-ci" && object.metadata.labels[ in ["private-0-scope"]))',
                          'message': 'Selected guest scopes'}]}}
        self.assertEqual([policy['spec']['validations'][0]['expression'].index('[ in')],
                         arc.empty_subscripts(policy['spec']['validations'][0]['expression']))
        self.assertEqual([], arc.empty_subscripts('object.metadata.labels["a"] in ["b"]'))
        with self.assertRaises(ValueError):
            arc.require_compilable_admission({'foundations.json': {'items': [policy]}})

    def test_emptied_nuc_plan_leaves_no_nuc_guard(self):
        plan = arc.MpSandboxPlan((arc.NucKvmTarget(**TARGET),), GUEST_IMAGE, GUEST_IP)

        def names(document):
            return {item['metadata']['name'] for item in document['items']}

        self.assertIn(arc.NUC_RUNTIME + '-workers', names(self.render(None)['foundations.json']))
        self.assertNotIn(arc.NUC_RUNTIME + '-workers', names(self.render(plan)['foundations.json']))


if __name__ == '__main__':
    unittest.main()
