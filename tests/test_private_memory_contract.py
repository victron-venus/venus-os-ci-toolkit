"""No private storage mode may carry its own copy of the sealed memory pair."""
import copy
import importlib.util
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'deploy/arc-private/sandbox-docker.sh'
SPEC = importlib.util.spec_from_file_location('contract_arc', ROOT / 'deploy/arc-private/render.py')
arc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(arc)
TMPFS = importlib.util.spec_from_file_location('contract_tmpfs', ROOT / 'tests/test_private_tmpfs.py')
tmpfs = importlib.util.module_from_spec(TMPFS)
TMPFS.loader.exec_module(tmpfs)
IMAGE = 'localhost/private@sha256:' + 'a' * 64
NATIVE = 'registry.example/native@sha256:' + 'b' * 64
NUC_IP = '192.0.2.2'

# The sealed index declares one heavy pair and the routes that serve it; every
# other field of that document is the reseal's, not this test's, business.
SEALED_HEAVY = {'request': '6Gi', 'limit': '12Gi'}
SEALED_ROWS = [
    {'name': 'example/standard', 'visibility': 'private', 'profiles': ['ci'],
     'ci_storage': 'tmpfs-2gi'},
    {'name': 'ha-homelab/home-assistant-private', 'visibility': 'private', 'profiles': ['ci'],
     'ci_storage': 'tmpfs-6gi-heavy', 'ci_resource_class': 'heavy'},
    {'name': 'example/automation', 'visibility': 'private', 'profiles': ['automation'],
     'automation_storage': 'tmpfs-3gi'},
]
SEALED = {
    'kind': 'desired-private-runner-configuration',
    'heavy_ci_memory': SEALED_HEAVY,
    'targets': [{'scope': row['name'], 'profile': 'ci' if 'automation' not in row['profiles'] else 'automation',
                 'image': IMAGE, 'row': copy.deepcopy(row)} for row in SEALED_ROWS],
}
# The pair the image itself used to pin for the heavy mode, and the pair the
# sealed index now declares. 6442450944 = 6Gi, 12884901888 = 12Gi.
OLD_HEAVY_PAIR = '13958643712:17179869184'
SEALED_PAIR = '6442450944:12884901888'
HEAVY_SETUP = f'''
RUNNER_PRIVATE_DOCKER_STORAGE=ci-heavy-tmpfs-6gi
RUNNER_PRIVATE_MEMORY_REQUEST=6442450944
RUNNER_PRIVATE_MEMORY_LIMIT=12884901888
RUNNER_PRIVATE_MEMORY_CONTRACT={SEALED_PAIR}
stat() {{ printf 'tmpfs 4096 1572864 524288'; }}
'''
LITERAL_MEMORY = re.compile(r'\bmemory_(?:request|limit)=\d+')
CASE_LABEL = re.compile(r'^\s{4}([a-z0-9][a-z0-9-]*)\)$', re.M)


def script_modes(text):
    """Every private Docker storage mode the wrapper accepts, from its case block."""
    block = text.split('private_tmpfs_storage() {', 1)[1].split('esac', 1)[0]
    return set(CASE_LABEL.findall(block))


def literal_pairs(text):
    """Memory pairs a wrapper still pins itself; the class this change closes."""
    return LITERAL_MEMORY.findall(text)


def plan(pair=('6Gi', '12Gi')):
    targets = tuple(arc.NucKvmTarget(row['name'], 'automation' if 'automation' in row['profiles'] else 'ci')
                    for row in SEALED_ROWS)
    return arc.NucKvmPlan(targets, IMAGE, NUC_IP, heavy_ci_memory=pair)


def render(pair=('6Gi', '12Gi')):
    return arc.render({'repositories': copy.deepcopy(SEALED_ROWS)}, IMAGE, NATIVE, '192.0.2.1',
                      listener_node='nuc', nuc_kvm=plan(pair))


def document(documents, scope, profile='ci'):
    return documents[arc.name(scope, profile) + '.json']


def contract(documents, scope, profile='ci'):
    env = document(documents, scope, profile)['template']['spec']['containers'][0]['env']
    return next(entry for entry in env if entry['name'] == arc.MEMORY_CONTRACT_ENV)


class WrapperDeclaresNoPair(unittest.TestCase):
    def test_every_accepted_mode_is_declared_and_declares_no_pair(self):
        text = HELPER.read_text()
        self.assertEqual(script_modes(text), set(arc.private_modes()))
        self.assertEqual(literal_pairs(text), [])
        self.assertLess(text.index(arc.MEMORY_CONTRACT_ENV), text.index('mount -t tmpfs'))
        self.assertIn('Private tmpfs mode has no declared memory contract', text)

    def test_a_pinned_pair_is_reported(self):
        # Negative control: the wrapper this change replaces pinned the heavy
        # pair itself, which is exactly what the sealed index could not reach.
        before = HELPER.read_text().replace(
            '  contract=${RUNNER_PRIVATE_MEMORY_CONTRACT:-}\n',
            '  memory_request=13958643712; memory_limit=17179869184\n'
            '  contract=${RUNNER_PRIVATE_MEMORY_CONTRACT:-}\n')
        self.assertEqual(literal_pairs(before), ['memory_request=13958643712',
                                                 'memory_limit=17179869184'])
        extra = before.replace('    automation-tmpfs-3gi)\n',
                               '    automation-tmpfs-3gi)\n    ci-heavy-tmpfs-8gi)\n')
        self.assertNotEqual(script_modes(extra), set(arc.private_modes()))


class DeclaredPairIsTheSealedPair(unittest.TestCase):
    def test_the_heavy_mode_derives_from_the_sealed_index(self):
        pair = arc.heavy_ci_memory(SEALED)
        self.assertEqual(pair, ('6Gi', '12Gi'))
        self.assertEqual(arc.private_modes(pair)['ci-heavy-tmpfs-6gi'], ('ci', '6Gi', '12Gi'))
        self.assertEqual(arc.memory_contract(*arc.private_modes(pair)['ci-heavy-tmpfs-6gi'][1:]),
                         SEALED_PAIR)
        documents = render(pair)
        runner = document(documents, SEALED_ROWS[1]['name'])['template']['spec']['containers'][0]
        self.assertEqual((runner['resources']['requests']['memory'],
                          runner['resources']['limits']['memory']), ('6Gi', '12Gi'))
        self.assertEqual(contract(documents, SEALED_ROWS[1]['name'])['value'], SEALED_PAIR)
        policy = next(item for item in documents['foundations.json']['items']
                      if item['kind'] == 'ValidatingAdmissionPolicy'
                      and item['metadata']['name'] == arc.PRIVATE_ADMISSION)
        expression = next(rule['expression'] for rule in policy['spec']['validations']
                          if rule['message'].startswith('The tmpfs candidate'))
        heavy = next(part for part in expression.split(' || ') if "'ci-heavy-tmpfs-6gi'" in part)
        self.assertIn("dyn(c.resources).requests['memory'] == '6Gi'", heavy)
        self.assertIn("dyn(c.resources).limits['memory'] == '12Gi'", heavy)
        self.assertNotIn('13Gi', heavy)
        self.assertNotIn('16Gi', heavy)

    def test_the_fixed_modes_keep_their_declared_pairs(self):
        modes = arc.private_modes(('6Gi', '12Gi'))
        self.assertEqual(modes['ci-tmpfs-2gi'], ('ci', '3Gi', '6Gi'))
        self.assertEqual(modes['automation-tmpfs-3gi'], ('automation', '5Gi', '6Gi'))
        self.assertEqual(modes['ci-bounded-heavy-v1-tmpfs-6gi'], ('ci', '9Gi', '12Gi'))
        documents = render()
        self.assertEqual(contract(documents, SEALED_ROWS[0]['name'])['value'],
                         arc.memory_contract('3Gi', '6Gi'))
        self.assertEqual(contract(documents, SEALED_ROWS[2]['name'], 'automation')['value'],
                         arc.memory_contract('5Gi', '6Gi'))

    def test_a_declared_pair_without_a_heavy_route_fails_closed(self):
        self.assertEqual(arc.validate_heavy_routes(arc.index_rows(SEALED), ('6Gi', '12Gi')),
                         ('6Gi', '12Gi'))
        without = copy.deepcopy(SEALED)
        without['targets'] = [item for item in without['targets']
                             if item['row'].get('ci_storage') != 'tmpfs-6gi-heavy']
        with self.assertRaisesRegex(ValueError, 'heavy CI route'):
            arc.validate_heavy_routes(arc.index_rows(without), ('6Gi', '12Gi'))
        self.assertEqual(arc.validate_heavy_routes(arc.index_rows(without), arc.HEAVY_MEMORY),
                         arc.HEAVY_MEMORY)


class ExactEqualitySurvives(unittest.TestCase):
    def test_the_heavy_mode_admits_only_its_declared_pair(self):
        self.assertTrue(arc.declared_memory('ci-heavy-tmpfs-6gi', ('6Gi', '12Gi'), '6Gi', '12Gi'))
        for request, limit in [('13Gi', '16Gi'), ('6Gi', '16Gi'), ('8Gi', '12Gi'),
                               ('6Gi', '8Gi'), ('9Gi', '12Gi')]:
            with self.subTest(request=request, limit=limit):
                self.assertFalse(arc.declared_memory('ci-heavy-tmpfs-6gi', ('6Gi', '12Gi'),
                                                     request, limit))

    def test_an_undeclared_mode_or_pair_fails_the_render(self):
        runner = document(render(), SEALED_ROWS[1]['name'])['template']['spec']['containers'][0]
        runner = copy.deepcopy(runner)
        with self.assertRaisesRegex(ValueError, 'declared memory contract'):
            arc.private_memory_contract(
                {**runner, 'env': [{'name': arc.STORAGE_MODE_ENV, 'value': 'ci-heavy-tmpfs-8gi'}]},
                plan())
        with self.assertRaisesRegex(ValueError, 'differs from its declared pair'):
            arc.private_memory_contract(
                {**runner, 'resources': {'requests': {'memory': '13Gi'}, 'limits': {'memory': '16Gi'}}},
                plan())

    def test_the_standard_mode_keeps_only_its_own_measured_headroom(self):
        self.assertTrue(arc.declared_memory('ci-tmpfs-2gi', arc.HEAVY_MEMORY, '3Gi', '6Gi'))
        self.assertTrue(arc.declared_memory('ci-tmpfs-2gi', arc.HEAVY_MEMORY, '6Gi', '6Gi'))
        for request, limit in [('2Gi', '6Gi'), ('7Gi', '6Gi'), ('3Gi', '8Gi')]:
            with self.subTest(request=request, limit=limit):
                self.assertFalse(arc.declared_memory('ci-tmpfs-2gi', arc.HEAVY_MEMORY,
                                                     request, limit))


class TheRefusedWorkerNowStarts(unittest.TestCase):
    """The 2026-12-14 refusal: a 6Gi request with a 12Gi limit under the heavy mode."""

    def test_the_sealed_pair_clears_the_storage_gate(self):
        result, mounted = tmpfs.PrivateTmpfsTests().gate(HEAVY_SETUP)
        self.assertEqual((result.returncode, result.stdout), (0, 'overlayfs'), result.stderr)
        self.assertIn('size=6442450944,nr_inodes=524288', mounted)
        self.assertIn('memory_request=6442450944 memory_limit=12884901888', result.stderr)

    def test_a_pair_other_than_the_declaration_still_fails(self):
        for mutation in ['RUNNER_PRIVATE_MEMORY_LIMIT=17179869184',
                         'RUNNER_PRIVATE_MEMORY_REQUEST=13958643712',
                         'unset RUNNER_PRIVATE_MEMORY_CONTRACT']:
            with self.subTest(mutation=mutation):
                result, mounted = tmpfs.PrivateTmpfsTests().gate(HEAVY_SETUP + mutation + '\n')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertIsNone(mounted)


if __name__ == '__main__':
    unittest.main()
