"""Pinned NuGet inputs and deps.json rewrite; no image build or network is used."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = load('patch_runner_webutilities', ROOT / 'scripts/patch_runner_webutilities.py')
deps = load('patch_runner_webutilities_deps', ROOT / 'scripts/patch_runner_webutilities_deps.py')


def document():
    return {
        'runtimeTarget': {'name': '.NETCoreApp,Version=v8.0/linux-x64'},
        'targets': {'.NETCoreApp,Version=v8.0/linux-x64': {
            'Microsoft.AspNetCore.WebUtilities/8.0.25': {
                'dependencies': {'Microsoft.Net.Http.Headers': '8.0.25',
                                 'System.IO.Pipelines': '10.0.9'},
                'runtime': {'lib/net8.0/Microsoft.AspNetCore.WebUtilities.dll': {
                    'assemblyVersion': '8.0.0.0', 'fileVersion': '8.0.2526.11225'}}},
            'Microsoft.Net.Http.Headers/8.0.25': {
                'dependencies': {'Microsoft.Extensions.Primitives': '10.0.9'},
                'runtime': {'lib/net8.0/Microsoft.Net.Http.Headers.dll': {
                    'assemblyVersion': '8.0.0.0', 'fileVersion': '8.0.2526.11225'}}},
            'System.IO.Pipelines/10.0.9': {
                'runtime': {'lib/net8.0/System.IO.Pipelines.dll': {
                    'assemblyVersion': '10.0.0.0', 'fileVersion': '10.0.926.27113'}}},
        }},
        'libraries': {
            'Microsoft.AspNetCore.WebUtilities/8.0.25': {
                'type': 'package', 'serviceable': True, 'sha512': 'old',
                'path': 'microsoft.aspnetcore.webutilities/8.0.25',
                'hashPath': 'microsoft.aspnetcore.webutilities.8.0.25.nupkg.sha512'},
            'Microsoft.Net.Http.Headers/8.0.25': {
                'type': 'package', 'serviceable': True, 'sha512': 'old',
                'path': 'microsoft.net.http.headers/8.0.25',
                'hashPath': 'microsoft.net.http.headers.8.0.25.nupkg.sha512'},
            'System.IO.Pipelines/10.0.9': {
                'type': 'package', 'serviceable': True, 'sha512': 'old',
                'path': 'system.io.pipelines/10.0.9',
                'hashPath': 'system.io.pipelines.10.0.9.nupkg.sha512'},
        },
    }


class RunnerWebUtilitiesTests(unittest.TestCase):
    def test_pinned_packages_match_the_reviewed_servicing_build(self):
        spec = build.load_manifest()
        packages = {package['id']: package for package in spec['packages']}
        self.assertEqual(set(packages), {'Microsoft.AspNetCore.WebUtilities',
                                         'Microsoft.Net.Http.Headers'})
        self.assertTrue(all(package['version'] == '8.0.34' for package in packages.values()))
        self.assertEqual(packages['Microsoft.AspNetCore.WebUtilities']['sha256'],
                         '22c33cd4bef2815c086323eaa499068494fe5323859c64f43196fa22df0e1453')
        self.assertEqual(packages['Microsoft.AspNetCore.WebUtilities']['assembly_sha256'],
                         'e13d467a95c936bf1ad4af66c3203682e3f555a2734f4a302d9b95a7971e19da')
        self.assertEqual(packages['Microsoft.Net.Http.Headers']['sha256'],
                         '8640306430990c01b6647c09cd117f60e3d0a50c54eae08a334eb1682a20def1')
        self.assertEqual(packages['Microsoft.Net.Http.Headers']['assembly_sha256'],
                         '11ae6b958ba94ad4863ca78a2b54a36063266ffb51356082d9bd74761ed66cd3')

    def test_manifest_rejects_an_unreviewed_version(self):
        spec = json.loads(build.MANIFEST.read_text())
        changed = copy.deepcopy(spec)
        changed['packages'][0]['version'] = '8.0.35'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'manifest.json'
            path.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, 'Unreviewed package version'):
                build.load_manifest(path)

    def test_patcher_rewrites_library_target_and_dependency_records(self):
        manifest = json.loads(build.MANIFEST.read_text())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'Runner.Worker.deps.json'
            path.write_text(json.dumps(document()))
            deps.main(['patch', str(build.MANIFEST), directory])
            patched_text = path.read_text()
            patched = json.loads(patched_text)
        libraries = patched['libraries']
        target = patched['targets']['.NETCoreApp,Version=v8.0/linux-x64']
        packages = {package['id']: package for package in manifest['packages']}
        for name, package in packages.items():
            entry = libraries[name + '/8.0.34']
            self.assertEqual(entry['sha512'], package['sha512'])
            self.assertEqual(entry['path'], name.lower() + '/8.0.34')
            self.assertEqual(entry['hashPath'], name.lower() + '.8.0.34.nupkg.sha512')
            runtime = target[name + '/8.0.34']['runtime'][package['assembly']]
            self.assertEqual(runtime['fileVersion'], '8.0.3426.52311')
        self.assertEqual(target['Microsoft.AspNetCore.WebUtilities/8.0.34']
                         ['dependencies']['Microsoft.Net.Http.Headers'], '8.0.34')
        self.assertEqual(target['Microsoft.AspNetCore.WebUtilities/8.0.34']
                         ['dependencies']['System.IO.Pipelines'], '10.0.9')
        self.assertEqual(target['Microsoft.Net.Http.Headers/8.0.34']
                         ['dependencies']['Microsoft.Extensions.Primitives'], '10.0.9')
        self.assertEqual(libraries['System.IO.Pipelines/10.0.9']['sha512'], 'old')
        self.assertNotIn('8.0.25', patched_text)

    def test_patcher_rejects_a_payload_without_both_assemblies(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'Runner.Listener.deps.json'
            path.write_text(json.dumps({'libraries': {}, 'targets': {}}))
            with self.assertRaisesRegex(ValueError, 'does not carry every patched assembly'):
                deps.main(['patch', str(build.MANIFEST), directory])


if __name__ == '__main__':
    unittest.main()
