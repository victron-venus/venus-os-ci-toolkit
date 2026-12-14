"""Two-value image pin for a re-pin; CEL-evaluated offline, never against a cluster."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    'nuc_pin_helpers', Path(__file__).with_name('test_private_nuc_profiles.py'))
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)
arc = h.arc
IMAGE_RULE = 'Only the reviewed pinned worker image is allowed'
STANDARD, HEAVY, AUTOMATION = h.TARGETS
BOUNDED = 'localhost/heavy@sha256:' + 'd' * 64
OLD = 'localhost/candidate@sha256:' + 'e' * 64
THIRD = 'localhost/candidate@sha256:' + 'f' * 64


def narrow(**overrides):
    return h.plan()._replace(**overrides)


def wide(**overrides):
    return narrow(previous_image=OLD, **overrides)


def context(target, image, documents):
    pod = copy.deepcopy(h.worker(documents, target)['template'])
    namespace = 'arc-private-' + target[1]
    pod['metadata']['namespace'] = namespace
    pod['spec']['containers'][0]['image'] = image
    return {'object': pod, 'oldObject': None,
            'request': {'operation': 'CREATE', 'namespace': namespace}}


class ImagePinTests(unittest.TestCase):
    def rule(self, documents):
        guard = h.policy(documents, '-workers')['spec']
        return next(item['expression'] for item in guard['validations']
                    if item['message'] == IMAGE_RULE)

    def test_narrow_pin_admits_exactly_one_digest_per_scope(self):
        documents = h.render(narrow())
        expression = self.rule(documents)
        for target in h.TARGETS:
            worker = h.worker(documents, target)['template']['spec']['containers'][0]['image']
            with self.subTest(target=target):
                self.assertTrue(h.identity_expression(expression, context(target, worker, documents)))
                self.assertFalse(h.identity_expression(expression, context(target, OLD, documents)))
                self.assertFalse(h.identity_expression(expression, context(target, THIRD, documents)))

    def test_wide_pin_admits_the_previous_digest_beside_the_new_one(self):
        documents = h.render(wide())
        expression = self.rule(documents)
        for target in h.TARGETS:
            worker = h.worker(documents, target)['template']['spec']['containers'][0]['image']
            with self.subTest(target=target):
                self.assertTrue(h.identity_expression(expression, context(target, worker, documents)))
                self.assertTrue(h.identity_expression(expression, context(target, OLD, documents)))
                self.assertFalse(h.identity_expression(expression, context(target, THIRD, documents)))

    def test_wide_pin_cannot_move_a_worker_to_another_scope_namespace_or_profile(self):
        documents = h.render(wide())
        expression = self.rule(documents)
        baseline = context(STANDARD, OLD, documents)
        self.assertTrue(h.identity_expression(expression, baseline))
        changed = copy.deepcopy(baseline)
        changed['request']['namespace'] = changed['object']['metadata']['namespace'] = 'arc-private-automation'
        self.assertFalse(h.identity_expression(expression, changed))
        changed = copy.deepcopy(baseline)
        changed['object']['metadata']['labels'][arc.SCOPE_LABEL] = arc.name('example/unselected', 'scope')
        self.assertFalse(h.identity_expression(expression, changed))
        changed = copy.deepcopy(baseline)
        changed['object']['metadata']['labels'][arc.PROFILE_LABEL] = 'automation'
        self.assertFalse(h.identity_expression(expression, changed))

    def test_bounded_heavy_derivative_image_is_never_widened(self):
        bounded = {'bounded_heavy_ci_scopes': (HEAVY[0],), 'bounded_heavy_image': BOUNDED}
        documents = h.render(wide(**bounded))
        expression = self.rule(documents)
        self.assertTrue(h.identity_expression(expression, context(HEAVY, BOUNDED, documents)))
        self.assertFalse(h.identity_expression(expression, context(HEAVY, OLD, documents)))
        self.assertTrue(h.identity_expression(expression, context(STANDARD, OLD, documents)))
        self.assertTrue(h.identity_expression(expression, context(HEAVY, BOUNDED, h.render(narrow(**bounded)))))

    def test_light_pools_carry_the_same_two_values(self):
        documents = h.render(wide(light_ci_scopes=(STANDARD[0],)))
        expression = self.rule(documents)
        self.assertEqual(h.worker(documents, STANDARD)['maxRunners'], 2)
        self.assertTrue(h.identity_expression(expression, context(STANDARD, h.NUC_IMAGE, documents)))
        self.assertTrue(h.identity_expression(expression, context(STANDARD, OLD, documents)))
        self.assertFalse(h.identity_expression(expression, context(STANDARD, THIRD, documents)))

    def test_the_flip_changes_only_the_image_rule(self):
        before, after = h.render(narrow()), h.render(wide())
        self.assertEqual(set(before), set(after))
        for key in before:
            if key != 'foundations.json':
                self.assertEqual(before[key], after[key], key)
        self.assertNotEqual(self.rule(before), self.rule(after))

    def test_absent_previous_image_keeps_the_narrow_rule_byte_identical(self):
        self.assertEqual(h.render(narrow(previous_image=None)), h.render(h.plan()))
        self.assertEqual(self.rule(h.render(narrow())),
                         'size(object.spec.containers) == 1 && '
                         "object.spec.containers[0].name == 'runner' && "
                         'object.spec.containers[0].image == ' + json.dumps(h.NUC_IMAGE))

    def test_wide_rule_names_both_digests_in_one_scoped_branch(self):
        expression = self.rule(h.render(wide()))
        self.assertIn(json.dumps([h.NUC_IMAGE, OLD]), expression)
        self.assertEqual(expression.count('object.spec.containers[0].image in '), 2)

    def test_plan_refuses_an_unusable_flip(self):
        for previous in (h.NUC_IMAGE, '', 'localhost/candidate:latest',
                         'localhost/candidate@sha256:abc', 7, None.__class__.__name__):
            with self.subTest(previous=previous), self.assertRaises(ValueError):
                h.render(narrow(previous_image=previous))
        bounded = {'bounded_heavy_ci_scopes': (HEAVY[0],), 'bounded_heavy_image': BOUNDED,
                   'previous_image': BOUNDED}
        with self.assertRaisesRegex(ValueError, 'previous_image'):
            h.render(narrow(**bounded))

    def test_json_plan_accepts_the_pin_and_rejects_unknown_keys(self):
        data = {'targets': [dict(scope=scope, profile=profile) for scope, profile in h.TARGETS],
                'image': h.NUC_IMAGE, 'node_ip': h.NUC_IP}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'plan.json'
            path.write_text(json.dumps(data))
            self.assertEqual(h.render(arc.load_nuc_kvm_plan(path)), h.render(narrow()))
            path.write_text(json.dumps({**data, 'previous_image': OLD}))
            self.assertEqual(h.render(arc.load_nuc_kvm_plan(path)), h.render(wide()))
            for invalid in (h.NUC_IMAGE, '', True, {}, 7):
                path.write_text(json.dumps({**data, 'previous_image': invalid}))
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    h.render(arc.load_nuc_kvm_plan(path))
            path.write_text(json.dumps({**data, 'previous_images': [OLD]}))
            with self.assertRaises(ValueError):
                arc.load_nuc_kvm_plan(path)


if __name__ == '__main__':
    unittest.main()
