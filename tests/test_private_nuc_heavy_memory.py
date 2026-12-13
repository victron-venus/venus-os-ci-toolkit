"""The heavy CI tier's memory is a plan choice, measured against its node."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('private_nuc_heavy_memory', ROOT / 'deploy/arc-private/render.py')
arc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(arc)
NUC_IMAGE = 'localhost/candidate@sha256:' + 'c' * 64
MP_IMAGE = 'localhost/shared@sha256:' + 'a' * 64
NATIVE_IMAGE = 'registry.example/native@sha256:' + 'b' * 64
NUC_IP, MP_IP = '192.0.2.2', '192.0.2.1'
STANDARD, HEAVY = ('example/standard', 'ci'), ('example/heavy', 'ci')
ROWS = [
    {'name': 'example/standard', 'visibility': 'private',
     'profiles': ['ci'], 'ci_storage': 'tmpfs-2gi'},
    {'name': 'example/heavy', 'visibility': 'private',
     'profiles': ['ci'], 'ci_storage': 'tmpfs-6gi-heavy', 'ci_resource_class': 'heavy'},
]


def plan(pair=None):
    config = arc.NucKvmPlan(tuple(arc.NucKvmTarget(*target) for target in (STANDARD, HEAVY)),
                            NUC_IMAGE, NUC_IP)
    return config._replace(heavy_ci_memory=pair) if pair else config


def render(config):
    return arc.render({'repositories': copy.deepcopy(ROWS)},
                      MP_IMAGE, NATIVE_IMAGE, MP_IP, listener_node='control-node', nuc_kvm=config)


def resources(documents, target):
    return documents[arc.name(*target) + '.json']['template']['spec']['containers'][0]['resources']


class HeavyMemory(unittest.TestCase):
    def test_the_measured_pair_replaces_only_the_heavy_worker(self):
        lowered, original = render(plan(('6Gi', '12Gi'))), render(plan())
        self.assertEqual(resources(lowered, HEAVY)['requests']['memory'], '6Gi')
        self.assertEqual(resources(lowered, HEAVY)['limits']['memory'], '12Gi')
        self.assertEqual(resources(lowered, STANDARD), resources(original, STANDARD))
        self.assertEqual(resources(original, HEAVY)['requests']['memory'], '13Gi')
        self.assertEqual(resources(original, HEAVY)['limits']['memory'], '16Gi')

    def test_the_emitted_policy_follows_the_rendered_pair(self):
        documents = render(plan(('6Gi', '12Gi')))
        policy = next(item for item in documents['foundations.json']['items']
                      if item['kind'] == 'ValidatingAdmissionPolicy'
                      and item['metadata']['name'] == arc.NUC_RUNTIME + '-workers')
        self.assertIn('6Gi', json.dumps(policy['spec']['validations']))
        self.assertNotIn('13Gi', json.dumps(policy['spec']['validations']))

    def test_the_plan_field_defaults_and_rejects_a_bad_pair(self):
        self.assertEqual(arc.heavy_ci_memory({}), arc.HEAVY_MEMORY)
        self.assertEqual(arc.heavy_ci_memory({'heavy_ci_memory': {'request': '6Gi', 'limit': '12Gi'}}),
                         ('6Gi', '12Gi'))
        for bad in ({'request': '12Gi', 'limit': '6Gi'}, {'request': '6Gi', 'limit': '6Gi'},
                    {'request': '6', 'limit': '12Gi'}, {'request': '6Gi'}, '6Gi', []):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    arc.heavy_ci_memory({'heavy_ci_memory': bad})
