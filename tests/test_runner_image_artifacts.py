"""Artifact-only runner builds: real Git/tar fixtures, no Docker or network."""
import copy
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

from scripts import build_runner_image_artifacts as build
from scripts import runner_image_cgroup as cgroup
from scripts import runner_image_oci as oci

SOURCE = 'a' * 40


def layer_bytes(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w') as tar:
        for path, content in entries:
            item = tarfile.TarInfo(path)
            item.size = len(content)
            tar.addfile(item, io.BytesIO(content))
    return output.getvalue()


def image(path, *, stage='public', content=build.SENTINEL, extra=False,
          provenance=True, wrong_diff=False, edit=None, additional=(),
          artifact_attestation=False, attestation_first=False, edit_attestation=None,
          edit_attestation_descriptor=None, edit_runtime_manifest=None, edit_blobs=None):
    blobs = {}
    def blob(value, media):
        raw = value if isinstance(value, bytes) else json.dumps(value, sort_keys=True).encode()
        sha = hashlib.sha256(raw).hexdigest()
        blobs[sha] = raw
        return {'mediaType': media, 'digest': 'sha256:' + sha, 'size': len(raw)}
    entries = [('opt/victron-ci-reserve/guard-ca.crt', content)]
    plain = [layer_bytes(entries)] + [layer_bytes(e) for e in additional]
    layers = [blob(gzip.compress(raw, mtime=0), oci.LAYER + '+gzip') for raw in plain]
    config = {'os': 'linux', 'architecture': 'amd64', 'config': {
        'User': '1001:1001', 'WorkingDir': '/home/runner', 'Entrypoint': oci.ENTRY,
        'Env': ['HOME=/home/runner', 'RUNNER_TOOL_CACHE=/opt/hostedtoolcache',
                'AGENT_TOOLSDIRECTORY=/opt/hostedtoolcache', 'ImageOS=ubuntu24'],
        'Labels': {'org.opencontainers.image.revision': SOURCE,
                   'org.opencontainers.image.source': oci.SOURCE_URL, 'io.victron.runner.stage': stage}},
        'rootfs': {'type': 'layers', 'diff_ids': ['sha256:' + hashlib.sha256(p).hexdigest() for p in plain]}}
    if wrong_diff:
        config['rootfs']['diff_ids'][0] = 'sha256:' + '0' * 64
    if edit:
        edit(config)
    conf = blob(config, oci.CONFIG)
    runtime_manifest = {'schemaVersion': 2, 'config': conf, 'layers': layers}
    if edit_runtime_manifest:
        edit_runtime_manifest(runtime_manifest, blob)
    manifest = blob(runtime_manifest, oci.MANIFEST)
    manifest['platform'] = {'architecture': 'amd64', 'os': 'linux'}
    manifests = [manifest]
    if provenance:
        statement = blob({'_type': 'https://in-toto.io/Statement/v0.1',
            'subject': [{'name': 'image', 'digest': {'sha256': manifest['digest'][7:]}}],
            'predicateType': 'https://slsa.dev/provenance/v0.2', 'predicate': {}}, 'application/vnd.in-toto+json')
        if artifact_attestation:
            config_desc = blob(b'{}', 'application/vnd.oci.empty.v1+json')
            config_desc['data'] = 'e30='
            attestation = {'schemaVersion': 2, 'config': config_desc, 'layers': [statement],
                'artifactType': 'application/vnd.docker.attestation.manifest.v1+json',
                'subject': {key: manifest[key] for key in ('mediaType', 'digest', 'size')}}
        else:
            attestation = {'schemaVersion': 2,
                'config': blob({'os': 'unknown', 'architecture': 'unknown'}, oci.CONFIG),
                'layers': [statement]}
        if edit_attestation:
            edit_attestation(attestation, blob)
        att = blob(attestation, oci.MANIFEST)
        att['annotations'] = {'vnd.docker.reference.type': 'attestation-manifest'}
        if artifact_attestation:
            att['platform'] = {'architecture': 'unknown', 'os': 'unknown'}
            att['annotations']['vnd.docker.reference.digest'] = manifest['digest']
        if edit_attestation_descriptor:
            edit_attestation_descriptor(att)
        manifests.append(att)
    if attestation_first:
        manifests.reverse()
    root = blob({'schemaVersion': 2, 'manifests': manifests}, oci.INDEX)
    if extra:
        blob(b'orphan', oci.LAYER)
    if edit_blobs:
        edit_blobs(blobs)
    files = {'index.json': json.dumps({'schemaVersion': 2, 'manifests': [root]}).encode(),
             'oci-layout': b'{"imageLayoutVersion":"1.0.0"}',
             **{'blobs/sha256/' + k: v for k, v in blobs.items()}}
    with tarfile.open(path, 'w') as tar:
        for name, raw in files.items():
            item = tarfile.TarInfo(name)
            item.size = len(raw)
            tar.addfile(item, io.BytesIO(raw))
    return oci.digest_file(path), path.stat().st_size


def selected_elf_bytes():
    """Tiny ordinary ELF metadata fixture, never an executable test program."""
    raw = bytearray(512)
    raw[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQQIHHHHHH', raw, 16, 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    struct.pack_into('<IIQQQQQQ', raw, 64, 1, 4, 0, 0x1000, 0, len(raw), len(raw), 8)
    struct.pack_into('<IIQQQQQQ', raw, 120, 2, 4, 176, 0x10b0, 0, 80, 80, 8)
    strings = b'\0libgstcodecparsers-1.0.so.0\0libc.so.6\0'
    raw[300:300 + len(strings)] = strings
    for index, pair in enumerate(((5, 0x1000 + 300), (10, len(strings)), (14, 1),
                                   (1, strings.index(b'libc')), (0, 0))):
        struct.pack_into('<qQ', raw, 176 + index * 16, *pair)
    return bytes(raw)


def gstreamer_component_fixture(policy, file):
    """Distinct synthetic package baselines exercise the real pure validator."""
    spec = policy['gstreamer']
    source = spec['source_manifest']
    library = file(selected_elf_bytes())
    library['elf_info'] = oci.selected_elf_info(selected_elf_bytes())
    relative = oci.GSTREAMER_LIBRARY
    packages, declared, baselines = {}, {}, {}
    for name in ('libgstreamer-plugins-bad1.0-0', 'gstreamer1.0-plugins-bad'):
        is_library = name.startswith('lib')
        path = relative if is_library else 'usr/lib/x86_64-linux-gnu/gstreamer-1.0/fixture.so'
        actual = library if is_library else file(b'ordinary unchanged plugin')
        inventory = {path: {k: v for k, v in actual.items() if k != 'layer'}}
        installed = {path: {'type': 'file', 'mode': actual['mode'], 'bytes': actual['bytes'],
                            'sha256': actual['sha256']}}
        old = copy.deepcopy(installed)
        if is_library:
            old[path]['sha256'] = source['original_library_sha256']['amd64']
        control = {'Package': name, 'Architecture': 'amd64', 'Version': source['downstream_version'],
                   'Source': 'gst-plugins-bad1.0 (' + source['downstream_version'] + ')',
                   'Maintainer': 'alvit <272257197+4alvit@users.noreply.github.com>',
                   'Installed-Size': '1', 'Depends': 'libc6 (>= 2.38)'}
        if not is_library:
            control['Depends'] += ', libgstreamer-plugins-bad1.0-0 (= ' + source['downstream_version'] + ')'
        preserved = {k: v for k, v in control.items() if k not in {'Version', 'Source', 'Maintainer', 'Installed-Size'}}
        preserved['Depends'] = preserved['Depends'].replace(source['downstream_version'], source['version'])
        baselines[name] = {'payload_sha256': build.stable_digest(old), 'entries': len(old),
                           'preserved_control_sha256': build.stable_digest(preserved), 'symlinks': {}}
        if is_library:
            baselines[name]['original_elf_info'] = library['elf_info']
        status = 'Status: install ok installed\n' + ''.join(k + ': ' + v + '\n' for k, v in control.items())
        packages[name] = {'package': name, 'architecture': 'amd64', 'version': source['downstream_version'],
                          'source_package': control['Source'], 'status': status, 'inventory': inventory,
                          'inventory_sha256': build.stable_digest(inventory)}
        declared[name] = {'original_payload': old, 'installed_payload': installed,
                         'original_package_sha256': source['binaries'][name + '_' + source['version'] + '_amd64.deb']['sha256'],
                         'package_sha256': '1' * 64, 'control': control,
                         'changed_payload': [relative] if is_library else []}
    spec['baselines']['amd64'] = baselines
    provenance = {'schema': 1, 'source': source, 'architecture': 'amd64', 'uid': 10001,
                  'builder_sha256': spec['builder_sha256'], 'build_command': spec['build_command'],
                  'patched_parser_sha256': source['patch']['after_sha256'],
                  'ordinary_parser_allocation_smoke_passed': True, 'library_path': relative,
                  'soname': source['soname'], 'library_sha256': library['sha256'],
                  'original_library_sha256': source['original_library_sha256']['amd64'], 'packages': declared}
    manifest = json.dumps(source).encode()
    spec['source_manifest_sha256'] = hashlib.sha256(manifest).hexdigest()
    files = {'source-manifest.json': file(manifest), 'build-provenance.json': file(json.dumps(provenance).encode()),
             'backport.patch': {**file(b'synthetic patch'), 'sha256': source['patch']['sha256']}}
    return {'packages': packages, 'library': library, 'files': files,
            'source_manifest': source, 'provenance': provenance}


def gstreamer_image_entries(policy, *, changed_plugin=False):
    """Real tiny package files under a distinct fixture policy, not an approved image."""
    patch = b'synthetic patch'
    policy['gstreamer']['source_manifest']['patch']['sha256'] = hashlib.sha256(patch).hexdigest()
    def file(content):
        return {'type': 'regular', 'bytes': len(content), 'mode': 420,
                'sha256': hashlib.sha256(content).hexdigest(),
                'md5': hashlib.md5(content, usedforsecurity=False).hexdigest(),
                'elf': content.startswith(b'\x7fELF')}
    component = gstreamer_component_fixture(policy, file)
    entries = {oci.GSTREAMER_LIBRARY: selected_elf_bytes(),
               'usr/lib/x86_64-linux-gnu/gstreamer-1.0/fixture.so':
                   b'changed plugin' if changed_plugin else b'ordinary unchanged plugin'}
    stanzas = []
    for package, declared in component['provenance']['packages'].items():
        control = declared['control']
        stanzas.append('Package: ' + package + '\nStatus: install ok installed\n' +
                       ''.join(k + ': ' + v + '\n' for k, v in control.items() if k != 'Package'))
        paths = component['packages'][package]['inventory']
        prefix = 'var/lib/dpkg/info/' + package + ':amd64'
        entries[prefix + '.list'] = ''.join('/' + p + '\n' for p in paths).encode()
        entries[prefix + '.md5sums'] = ''.join(
            hashlib.md5(entries[p], usedforsecurity=False).hexdigest() + '  ' + p + '\n'
            for p in paths).encode()
    entries['var/lib/dpkg/status'] = '\n'.join(stanzas).encode()
    prefix = 'usr/local/share/victron-gstreamer/'
    entries.update({prefix + 'source-manifest.json': json.dumps(component['source_manifest']).encode(),
                    prefix + 'build-provenance.json': json.dumps(component['provenance']).encode(),
                    prefix + 'backport.patch': patch})
    return list(entries.items())


class StreamDigestTests(unittest.TestCase):
    def test_empty_and_multichunk_real_files(self):
        for payload in (b'', bytes(range(256)) * 12345):
            with self.subTest(bytes=len(payload)), tempfile.TemporaryFile() as stream:
                stream.write(payload)
                stream.seek(0)
                self.assertEqual(oci.digest_stream(stream), hashlib.sha256(payload).hexdigest())
                self.assertEqual(stream.tell(), len(payload))

    def test_nonzero_position_is_respected(self):
        with tempfile.TemporaryFile() as stream:
            stream.write(b'prefix:retained-content')
            stream.seek(7)
            self.assertEqual(oci.digest_stream(stream), hashlib.sha256(b'retained-content').hexdigest())
            self.assertEqual(stream.tell(), len(b'prefix:retained-content'))

    def test_reads_are_bounded_without_seek_requirement(self):
        data = io.BytesIO(b'x' * (2 * 1024**2 + 17))
        class Stream:
            def read(self, count):
                if count != 1024**2:
                    raise AssertionError('Unbounded digest read')
                return data.read(count)
        self.assertEqual(oci.digest_stream(Stream()), hashlib.sha256(data.getvalue()).hexdigest())

    def test_read_error_propagates(self):
        class Stream:
            def read(self, count):
                raise OSError('fixture unreadable stream')
        stream = Stream()
        with self.assertRaises(OSError):
            oci.digest_stream(stream)


class RunnerArtifactsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def verify(self, **kwargs):
        path = self.root / 'image.tar'
        sha, size = image(path, **kwargs)
        return oci.verify(path, sha, size, SOURCE, kwargs.get('stage', 'public'), build.SENTINEL)

    def event(self):
        env = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted', 'RUNNER_OS': 'Linux',
               'RUNNER_ARCH': 'X64', 'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REPOSITORY': 'victron-venus/venus-os-ci-toolkit',
               'GITHUB_REF': 'refs/heads/main', 'GITHUB_SHA': SOURCE, 'REVIEWED_COMMIT': SOURCE, 'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '1'}
        return env, {'repository': {'private': False, 'full_name': 'victron-venus/venus-os-ci-toolkit', 'default_branch': 'main'}}

    def test_only_public_manual_default_branch_native_hosted_is_allowed(self):
        env, event = self.event()
        build.validate_event(env, event)
        for key, value in [('GITHUB_EVENT_NAME', 'pull_request_target'), ('RUNNER_ENVIRONMENT', 'self-hosted'),
                           ('RUNNER_ARCH', 'ARM64'), ('GITHUB_REF', 'refs/heads/other'), ('GITHUB_SHA', 'main'),
                           ('GITHUB_RUN_ATTEMPT', '../bad'), ('GITHUB_RUN_ATTEMPT', '2'), ('REVIEWED_COMMIT', 'b' * 40)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                build.validate_event({**env, key: value}, event)
        event['repository']['private'] = True
        with self.assertRaises(ValueError):
            build.validate_event(env, event)
        event['repository'].update(private=False, full_name='example/fork')
        env['GITHUB_REPOSITORY'] = 'example/fork'
        with self.assertRaisesRegex(ValueError, 'Canonical toolkit'):
            build.validate_event(env, event)

    def test_context_reads_committed_blobs_not_worktree_or_ignored_secrets(self):
        repo = self.root / 'repo'
        repo.mkdir()
        def git(*args):
            return subprocess.check_output(['git', '-C', str(repo), *args], stderr=subprocess.DEVNULL)
        git('init', '-q')
        recipe = 'Dockerfile'
        (repo / recipe).write_bytes(b'FROM scratch\n')
        (repo / 'Dockerfile.dockerignore').write_bytes(b'**\n!Dockerfile\n!Dockerfile.dockerignore\n')
        files = {n: {'sha256': hashlib.sha256((repo / n).read_bytes()).hexdigest(), 'bytes': (repo / n).stat().st_size,
                     'mode': '100644'} for n in (recipe, recipe + '.dockerignore')}
        git('add', '.')
        git('-c', 'commit.gpgsign=false', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
            'commit', '-qm', 'fixture')
        (repo / recipe).write_bytes(b'uncommitted malicious build\n')
        (repo / 'private.key').write_text('synthetic private fixture')
        out = self.root / 'context'
        build.prepare_context(repo, out, {'recipe': recipe, 'files': files}, False, os.environ.copy())
        self.assertEqual((out / recipe).read_bytes(), b'FROM scratch\n')
        self.assertFalse((out / 'private.key').exists())
        files[recipe]['sha256'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'Canonical context'):
            build.prepare_context(repo, self.root / 'wrong', {'recipe': recipe, 'files': files}, False, os.environ.copy())

    def test_canonical_manifest_and_dockerfiles_are_complete(self):
        manifest = build.document(build.MANIFEST)
        build.validate_manifest(manifest)
        for stage, spec in manifest['contexts'].items():
            for name, record in spec['files'].items():
                self.assertEqual(oci.digest_file(build.ROOT / name), record['sha256'])
                self.assertEqual((build.ROOT / name).stat().st_size, record['bytes'])
                if (build.ROOT / '.git').exists():
                    tracked = subprocess.check_output(['git', '-C', str(build.ROOT), 'ls-files', '-s', '--', name],
                                                      text=True).splitlines()
                    self.assertEqual(len(tracked), 1)
                    self.assertEqual(tracked[0].split()[0], record['mode'])
                else:
                    # Source archives have no index; their normalized modes retain executability.
                    mode = (build.ROOT / name).lstat().st_mode
                    self.assertTrue(stat.S_ISREG(mode), name)
                    self.assertEqual('100755' if mode & 0o111 else '100644', record['mode'], name)
            declared = {line[1:] for line in (build.ROOT / (spec['recipe'] + '.dockerignore')).read_text().splitlines()
                        if line.startswith('!')}
            self.assertEqual(declared, set(spec['files']) | ({manifest['sentinel']['path']} if stage == 'public' else set()))

    def test_clean_environment_does_not_forward_credentials(self):
        with mock.patch.dict(os.environ, {'GITHUB_TOKEN': 'synthetic', 'DOCKER_AUTH_CONFIG': 'synthetic'}):
            env = build.clean_env(self.root)
        self.assertNotIn('GITHUB_TOKEN', env)
        self.assertNotIn('DOCKER_AUTH_CONFIG', env)
        self.assertEqual(env['DOCKER_CONFIG'], str(self.root / 'docker'))

    def test_complete_oci_is_non_deployable_and_provenance_bound(self):
        proof = self.verify()
        self.assertFalse(proof['deployable'])
        self.assertFalse(proof['site_configured'])
        self.assertEqual(proof['sentinel_sha256'], hashlib.sha256(build.SENTINEL).hexdigest())
        self.assertEqual(len(proof['attestations']), 1)

    def test_effective_files_select_final_bytes_after_whiteouts(self):
        proof = self.verify(additional=(
            [('usr/include/original.h', b'old'), ('usr/include/remove.h', b'remove'),
             ('var/lib/dpkg/status', b'Package: example\nVersion: 1\n')],
            [('usr/include/.wh.original.h', b''), ('usr/include/original.h', b'new'),
             ('usr/include/.wh.remove.h', b''), ('var/lib/dpkg/status', b'Package: example\nVersion: 2\n')]))
        layout = self.root / 'layout'
        selection = oci.project_scan_input(self.root / 'image.tar', proof, layout, lambda: None)
        result = oci.effective_files(layout, selection, proof, lambda: None)
        self.assertEqual(result['archive_sha256'], proof['archive_sha256'])
        self.assertEqual(result['manifest'], proof['platform']['manifest'])
        self.assertEqual(result['files']['usr/include/original.h']['sha256'], hashlib.sha256(b'new').hexdigest())
        self.assertNotIn('usr/include/remove.h', result['files'])
        self.assertEqual(result['files']['var/lib/dpkg/status']['text'], 'Package: example\nVersion: 2\n')
        self.assertEqual([row['diff_id'] for row in result['layers']], proof['platform']['diff_ids'])

    def test_effective_layer_opaque_whiteouts_preserve_same_layer_additions(self):
        regular = {'type': 'regular'}
        previous = {'a/old': regular, 'elsewhere': regular}
        entries = {'a/new': regular, 'a/.wh..wh..opq': regular}
        result = oci.merge_effective_layer(previous, entries)
        self.assertEqual(set(result), {'a/new', 'elsewhere'})
        result = oci.merge_effective_layer(previous, {'new': regular, '.wh..wh..opq': regular})
        self.assertEqual(set(result), {'new'})

    def test_effective_layer_parent_replacement_removes_stale_descendants(self):
        previous = {'a': {'type': 'directory'}, 'a/header': {'type': 'regular'}}
        result = oci.merge_effective_layer(previous, {'a': {'type': 'symlink', 'target': 'elsewhere'}})
        self.assertEqual(result, {'a': {'type': 'symlink', 'target': 'elsewhere'}})
        result = oci.merge_effective_layer(result, {'a': {'type': 'directory'}, 'a/new': {'type': 'regular'}})
        self.assertEqual(set(result), {'a', 'a/new'})

    def test_effective_layer_requires_directory_before_child_application(self):
        previous = {'docs': {'type': 'symlink', 'target': 'archive'}}
        with self.assertRaisesRegex(ValueError, 'ancestor at application'):
            oci.merge_effective_layer(previous, {'docs/note': {'type': 'regular'},
                                                 'docs': {'type': 'directory'}})
        result = oci.merge_effective_layer(previous, {'docs': {'type': 'directory'},
                                                      'docs/note': {'type': 'regular'}})
        self.assertEqual(result['docs/note']['type'], 'regular')
        with self.assertRaisesRegex(ValueError, 'Whiteout'):
            oci.merge_effective_layer(previous, {'docs/.wh.note': {'type': 'regular'}})

    def test_hardlink_metadata_never_grants_direct_regular_file_evidence(self):
        original = {'manual': {'type': 'regular', 'mode': 0o644}}
        result = oci.merge_effective_layer(original,
            {'manual-copy': {'type': 'hardlink', 'target': 'manual', 'mode': 0o755}})
        self.assertEqual(original['manual'], {'type': 'regular', 'mode': 0o644})
        with self.assertRaisesRegex(ValueError, 'hardlink alias'):
            oci.effective_regular(result, 'manual')
        # A simple path model cannot prove inode separation after overwrite.
        result = oci.merge_effective_layer(result, {'manual': {'type': 'regular', 'mode': 0o644}})
        with self.assertRaisesRegex(ValueError, 'hardlink alias'):
            oci.effective_regular(result, 'manual')
        ordinary = oci.merge_effective_layer(result, {'unrelated': {'type': 'regular'}})
        self.assertEqual(oci.effective_regular(ordinary, 'unrelated'), {'type': 'regular'})
        package = self.package_fixture()
        package['files'] = oci.merge_effective_layer(package['files'],
            {'header-copy': {'type': 'hardlink', 'target': 'usr/include/a.h', 'mode': 0o755}})
        with self.assertRaisesRegex(ValueError, 'hardlink alias'):
            oci.package_files(package, 'headers', 'amd64', '1')

    def test_selected_effective_files_refuse_links_and_non_directory_ancestors(self):
        regular = {'type': 'regular', 'sha256': 'a' * 64}
        self.assertEqual(oci.effective_regular({'a/f': regular}, 'a/f'), regular)
        for kind in ('symlink', 'hardlink', 'regular', 'other'):
            with self.subTest(ancestor=kind), self.assertRaisesRegex(ValueError, 'ancestor'):
                oci.effective_regular({'a': {'type': kind}, 'a/f': regular}, 'a/f')
        for kind in ('symlink', 'hardlink', 'directory'):
            with self.subTest(selected=kind), self.assertRaisesRegex(ValueError, 'not regular'):
                oci.effective_regular({'a/f': {'type': kind}}, 'a/f')

    def test_effective_layer_validates_blob_and_diff_id_and_bounded_reads(self):
        plain = layer_bytes([('usr/include/a.h', b'header')])
        for compressed in (False, True):
            raw = gzip.compress(plain, mtime=0) if compressed else plain
            desc = {'mediaType': oci.LAYER + ('+gzip' if compressed else ''),
                    'size': len(raw), 'digest': 'sha256:' + hashlib.sha256(raw).hexdigest()}
            with self.subTest(compressed=compressed):
                records, size, diff = oci.read_effective_layer(io.BytesIO(raw), desc, len(plain), lambda: None)
                self.assertEqual(records['usr/include/a.h']['sha256'], hashlib.sha256(b'header').hexdigest())
                self.assertEqual((size, diff), (len(plain), 'sha256:' + hashlib.sha256(plain).hexdigest()))
                with self.assertRaisesRegex(ValueError, 'size bound'):
                    oci.read_effective_layer(io.BytesIO(raw), desc, len(plain) - 1, lambda: None)
                with self.assertRaisesRegex(ValueError, 'blob differs'):
                    oci.read_effective_layer(io.BytesIO(raw), {**desc, 'digest': 'sha256:' + '0' * 64}, len(plain), lambda: None)

    def test_effective_layer_normalizes_paths_and_refuses_duplicate_members(self):
        raw = layer_bytes([('usr//include/./a.h', b'a')])
        desc = {'mediaType': oci.LAYER, 'size': len(raw), 'digest': 'sha256:' + hashlib.sha256(raw).hexdigest()}
        records, _, _ = oci.read_effective_layer(io.BytesIO(raw), desc, len(raw), lambda: None)
        self.assertEqual(set(records), {'usr/include/a.h'})
        raw = layer_bytes([('usr/include/a.h', b'a'), ('usr//include/a.h', b'b')])
        desc.update(size=len(raw), digest='sha256:' + hashlib.sha256(raw).hexdigest())
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            oci.read_effective_layer(io.BytesIO(raw), desc, len(raw), lambda: None)

    def test_effective_path_failure_metadata_is_bounded_and_escaped(self):
        cases = [('/ordinary\nname', 'absolute'),
                 ('ordinary/../name', 'parent component'), ('\u65e5' * 4097, 'too long'),
                 ('\U0001f642' * 4097, 'too long')]
        for value, reason in cases:
            with self.subTest(reason=reason), self.assertRaises(ValueError) as error:
                oci.effective_path(value)
            message = str(error.exception)
            self.assertIn(reason, message)
            self.assertIn(f'characters={len(value)}', message)
            self.assertLess(len(message), 512)
            self.assertTrue(message.isascii())
            self.assertNotIn('\n', message)
            self.assertEqual(json.loads(message.split(': ', 1)[1]), value[:32])
        with self.assertRaisesRegex(ValueError, 'not a string'):
            oci.effective_path(None)

    def test_effective_files_preserve_literal_systemd_unit_names_and_digests(self):
        # Exact names from the failed browser layer; contents here are fixtures.
        crypt = r'usr/lib/systemd/system/system-systemd\x2dcryptsetup.slice'
        verity = r'usr/lib/systemd/system/system-systemd\x2dveritysetup.slice'
        decoded = 'usr/lib/systemd/system/system-systemd-cryptsetup.slice'
        entries = [(crypt, b'c' * 468), (verity, b'v' * 463), (decoded, b'decoded spelling'),
                   (r'notes\..\entry.txt', b'literal backslashes'), ('notes/entry.txt', b'slash path')]
        proof = self.verify(additional=(entries,))
        layout = self.root / 'layout'
        selection = oci.project_scan_input(self.root / 'image.tar', proof, layout, lambda: None)
        result = oci.effective_files(layout, selection, proof, lambda: None)
        for path, content in entries:
            with self.subTest(path=path):
                self.assertEqual(oci.effective_path(path), path)
                record = oci.effective_regular(result['files'], path)
                self.assertEqual(record['sha256'], hashlib.sha256(content).hexdigest())
                self.assertEqual(record['bytes'], len(content))
                self.assertEqual(record['layer'], selection['layers'][-1]['digest'])
        self.assertEqual(len(result['files']), len(entries) + 1)  # includes the sentinel
        self.assertEqual(result['archive_sha256'], proof['archive_sha256'])
        self.assertEqual([layer['diff_id'] for layer in result['layers']], proof['platform']['diff_ids'])
        for path in (r'/notes\entry.txt', r'notes\part/../entry.txt'):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'Unsafe'):
                oci.effective_path(path)

    def test_effective_backslash_paths_have_distinct_whiteouts_and_collisions(self):
        literal = r'notes\part/entry.txt'
        slash = 'notes/part/entry.txt'
        previous = {literal: {'type': 'regular'}, slash: {'type': 'regular'}}
        result = oci.merge_effective_layer(previous, {r'notes\part/.wh.entry.txt': {'type': 'regular'}})
        self.assertEqual(set(result), {slash})
        # Ordinary POSIX slash/dot normalization still detects duplicates.
        raw = layer_bytes([(literal, b'one'), (r'./notes\part//entry.txt', b'two')])
        descriptor = {'mediaType': oci.LAYER, 'size': len(raw),
                      'digest': 'sha256:' + hashlib.sha256(raw).hexdigest()}
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            oci.read_effective_layer(io.BytesIO(raw), descriptor, len(raw), lambda: None)
        # Outer OCI member names retain their independent, stricter contract.
        path = self.root / 'outer.tar'
        path.write_bytes(layer_bytes([(r'notes\entry.txt', b'not an OCI member')]))
        digest = oci.digest_file(path)
        size = path.stat().st_size
        with self.assertRaisesRegex(ValueError, 'Noncanonical OCI path'):
            oci.Archive(path, digest, size)

    def test_effective_files_reject_changed_layout_before_using_metadata(self):
        proof = self.verify(additional=([('var/lib/dpkg/status', b'Package: example\n')],))
        layout = self.root / 'layout'
        selection = oci.project_scan_input(self.root / 'image.tar', proof, layout, lambda: None)
        blob = layout / 'blobs/sha256' / selection['layers'][-1]['digest'][7:]
        blob.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'size differs'):
            oci.effective_files(layout, selection, proof, lambda: None)

    def package_fixture(self):
        def regular(data, text=False):
            result = {'type': 'regular', 'bytes': len(data), 'mode': 0o644, 'layer': 'sha256:' + '1' * 64,
                      'sha256': hashlib.sha256(data).hexdigest(), 'md5': hashlib.md5(data).hexdigest(), 'elf': False}
            if text:
                result['text'] = data.decode()
            return result
        content = b'ordinary header\n'
        return {'files': {
            'usr': {'type': 'directory', 'bytes': 0, 'mode': 0o755, 'layer': 'sha256:' + '1' * 64},
            'usr/include/a.h': regular(content),
            'var/lib/dpkg/status': regular(b'Package: headers\nStatus: install ok installed\n'
                b'Architecture: amd64\nVersion: 1\nSource: fixture\n', True),
            'var/lib/dpkg/info/headers:amd64.list': regular(b'/.\n/usr\n/usr/include/a.h\n', True),
            'var/lib/dpkg/info/headers:amd64.md5sums': regular(
                (hashlib.md5(content).hexdigest() + '  usr/include/a.h\n').encode(), True)}}

    def test_package_evidence_binds_exact_installed_files(self):
        evidence = self.package_fixture()
        result = oci.package_files(evidence, 'headers', 'amd64', '1')
        self.assertEqual(result['source_package'], 'fixture')
        self.assertEqual(set(result['inventory']), {'usr', 'usr/include/a.h'})
        moved = copy.deepcopy(evidence)
        moved['files']['usr/include/a.h']['layer'] = 'sha256:' + '2' * 64
        self.assertEqual(oci.package_files(moved, 'headers', 'amd64', '1')['inventory_sha256'],
                         result['inventory_sha256'])
        moved['files']['usr/include/a.h']['mode'] = 0o755
        self.assertNotEqual(oci.package_files(moved, 'headers', 'amd64', '1')['inventory_sha256'],
                            result['inventory_sha256'])

    def test_package_evidence_rejects_stale_status_files_or_checksums(self):
        edits = [
            lambda tree: tree['var/lib/dpkg/status'].update(text='Package: headers\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2\n'),
            lambda tree: tree.pop('usr/include/a.h'),
            lambda tree: tree['usr/include/a.h'].update(md5='0' * 32),
            lambda tree: tree['var/lib/dpkg/info/headers:amd64.md5sums'].update(text=''),
            lambda tree: tree['var/lib/dpkg/info/headers:amd64.list'].update(text='/usr\n/usr/include/a.h\n/usr/include/a.h\n'),
            lambda tree: tree['usr'].update(type='symlink', target='elsewhere'),
        ]
        for edit in edits:
            evidence = self.package_fixture()
            edit(evidence['files'])
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                oci.package_files(evidence, 'headers', 'amd64', '1')

    def test_artifact_attestation_accepts_either_order_and_optional_inline_data(self):
        for first in (False, True):
            for inline in (False, True):
                with self.subTest(attestation_first=first, inline=inline):
                    proof = self.verify(artifact_attestation=True, attestation_first=first,
                        edit_attestation=None if inline else lambda att, blob: att['config'].pop('data'))
                    self.assertFalse(proof['deployable'])
                    self.assertFalse(proof['site_configured'])
                    self.assertEqual(len(proof['attestations']), 1)
                    self.assertEqual(proof['attestations'][0]['subject'][0]['digest']['sha256'],
                                     proof['platform']['manifest'][7:])

    def test_artifact_attestation_requires_known_type_and_non_executable_platform(self):
        manifest_changes = [
            lambda att, blob: att.pop('artifactType'),
            lambda att, blob: att.update(artifactType='application/example'),
            lambda att, blob: att.update(config=blob({'os': 'unknown', 'architecture': 'unknown'}, oci.CONFIG)),
        ]
        for change in manifest_changes:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'artifact type'):
                self.verify(artifact_attestation=True, edit_attestation=change)
        descriptor_changes = [
            lambda desc: desc.pop('platform'),
            lambda desc: desc.update(platform={'architecture': 'amd64', 'os': 'linux'}),
            lambda desc: desc.update(platform={'architecture': 'unknown', 'os': 'linux'}),
        ]
        for change in descriptor_changes:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'Attestation platform'):
                self.verify(artifact_attestation=True, edit_attestation_descriptor=change)

    def test_empty_attestation_config_requires_canonical_descriptor_and_local_blob(self):
        descriptor_changes = [
            ('size', 1, 'Invalid empty'),
            ('size', True, 'Invalid empty'),
            ('size', 2.0, 'Invalid empty'),
            ('digest', 'sha256:' + 'f' * 64, 'Invalid empty'),
            ('data', None, 'Invalid empty'),
            ('data', 'W10=', 'Invalid empty'),
            ('data', 'e30', 'Invalid empty'),
            ('mediaType', 'application/example', 'artifact type'),
            ('urls', ['https://example.invalid/config'], 'Invalid/remote descriptor'),
        ]
        for key, value, error in descriptor_changes:
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, error):
                self.verify(artifact_attestation=True,
                    edit_attestation=lambda att, blob: att['config'].update({key: value}))
        for raw in (b'[]', b'{ }', b'{"extra": true}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, 'Invalid empty'):
                self.verify(artifact_attestation=True,
                    edit_attestation=lambda att, blob: att.update(config=blob(raw, 'application/vnd.oci.empty.v1+json')))
        empty_sha = hashlib.sha256(b'{}').hexdigest()
        with self.assertRaisesRegex(ValueError, 'Missing/wrong-size descriptor'):
            self.verify(artifact_attestation=True, edit_blobs=lambda blobs: blobs.pop(empty_sha))
        with self.assertRaisesRegex(ValueError, 'Blob hash mismatch'):
            self.verify(artifact_attestation=True, edit_blobs=lambda blobs: blobs.update({empty_sha: b'[]'}))

    def test_artifact_subject_requires_local_manifest_descriptor_and_reference(self):
        with self.assertRaisesRegex(ValueError, 'Attestation subject missing'):
            self.verify(artifact_attestation=True, edit_attestation=lambda att, blob: att.pop('subject'))
        subject_changes = [
            ('mediaType', oci.INDEX, 'Unexpected descriptor type'),
            ('digest', 'sha256:' + 'f' * 64, 'Missing/wrong-size descriptor'),
            ('size', 1, 'Missing/wrong-size descriptor'),
            ('urls', ['https://example.invalid/subject'], 'Invalid/remote descriptor'),
        ]
        for key, value, error in subject_changes:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, error):
                self.verify(artifact_attestation=True,
                    edit_attestation=lambda att, blob: att['subject'].update({key: value}))
        for reference in (None, 'sha256:' + 'f' * 64):
            def edit_reference(desc):
                if reference is None:
                    desc['annotations'].pop('vnd.docker.reference.digest')
                else:
                    desc['annotations']['vnd.docker.reference.digest'] = reference
            with self.subTest(reference=reference), self.assertRaisesRegex(ValueError, 'Attestation reference differs'):
                self.verify(artifact_attestation=True, edit_attestation_descriptor=edit_reference)

    def test_artifact_subject_and_matching_reference_cannot_target_another_local_manifest(self):
        target = {}
        def retarget(att, blob):
            other = {**att, 'annotations': {'test-purpose': 'not-the-runtime'}}
            att['subject'] = blob(other, oci.MANIFEST)
            target['digest'] = att['subject']['digest']
        def retarget_reference(desc):
            desc['annotations']['vnd.docker.reference.digest'] = target['digest']
        for first in (False, True):
            with self.subTest(attestation_first=first), self.assertRaisesRegex(ValueError, 'Attestation subject differs'):
                self.verify(artifact_attestation=True, attestation_first=first,
                    edit_attestation=retarget, edit_attestation_descriptor=retarget_reference)

    def test_runtime_rejects_empty_and_unknown_config_types(self):
        for media in ('application/vnd.oci.empty.v1+json', 'application/example'):
            with self.subTest(media=media), self.assertRaisesRegex(ValueError, 'Unexpected descriptor type'):
                self.verify(edit_runtime_manifest=lambda manifest, blob: manifest.update(config=blob(b'{}', media)))

    def test_attestation_layers_still_require_known_media_type_and_provenance_subject(self):
        for artifact in (False, True):
            with self.subTest(artifact=artifact), self.assertRaisesRegex(ValueError, 'Unexpected descriptor type'):
                self.verify(artifact_attestation=artifact,
                    edit_attestation=lambda att, blob: att['layers'][0].update(mediaType='application/example'))
            with self.subTest(artifact=artifact), self.assertRaisesRegex(ValueError, 'Build provenance subject missing'):
                self.verify(artifact_attestation=artifact,
                    edit_attestation=lambda att, blob: att.update(layers=[]))

    def test_different_ca_whiteout_missing_provenance_and_bad_diff_fail(self):
        changes = [{'content': b'not our sentinel'}, {'provenance': False}, {'wrong_diff': True}, {'extra': True},
                   {'additional': [[('opt/victron-ci-reserve/.wh.guard-ca.crt', b'')]]},
                   {'additional': [[('opt/victron-ci-reserve/.wh..wh..opq', b'')]]},
                   {'additional': [[('.wh..wh..opq', b'')]]}]
        for artifact in (False, True):
            for change in changes:
                with self.subTest(artifact=artifact, change=change), self.assertRaises(ValueError):
                    self.verify(artifact_attestation=artifact, **change)

    def test_source_root_user_and_credentials_fail(self):
        for edit in [lambda c: c['config'].update(User='0:0'),
                     lambda c: c['config']['Labels'].update({'org.opencontainers.image.revision': 'b' * 40}),
                     lambda c: c['config']['Env'].append('BOT_PAT=synthetic')]:
            with self.assertRaises(ValueError):
                self.verify(edit=edit)

    def test_private_requires_exact_base_layers_and_configuration(self):
        for artifact in (False, True):
            with self.subTest(artifact=artifact):
                base = self.verify(artifact_attestation=artifact)
                path = self.root / 'private.tar'
                sha, size = image(path, stage='private', artifact_attestation=artifact,
                                  additional=[[('extra-file', b'private tooling')]])
                proof = oci.verify(path, sha, size, SOURCE, 'private', build.SENTINEL, base)
                self.assertEqual(proof['platform']['layers'][:1], base['platform']['layers'])
                wrong = copy.deepcopy(base)
                wrong['platform']['diff_ids'] = ['sha256:' + 'f' * 64]
                with self.assertRaisesRegex(ValueError, 'public layers'):
                    oci.verify(path, sha, size, SOURCE, 'private', build.SENTINEL, wrong)
                sha, size = image(path, stage='private', artifact_attestation=artifact,
                                  edit=lambda c: c['config']['Env'].append('NEW_POLICY=1'))
                with self.assertRaisesRegex(ValueError, 'configuration'):
                    oci.verify(path, sha, size, SOURCE, 'private', build.SENTINEL, base)

    def test_archive_path_replacement_and_duplicate_json_fail(self):
        path = self.root / 'original.tar'
        sha, size = image(path)
        archive = oci.Archive(path, sha, size)
        try:
            replacement = self.root / 'replacement'
            replacement.write_bytes(path.read_bytes())
            replacement.replace(path)
            with self.assertRaisesRegex(ValueError, 'identity'):
                archive.unchanged()
        finally:
            archive.close()
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            oci.json_document(b'{"source":1,"source":2}')

    def test_materialization_retains_only_oci_files(self):
        proof = self.verify()
        out = self.root / 'layout'
        check = mock.Mock()
        oci.materialize(self.root / 'image.tar', proof, out, check)
        self.assertTrue((out / 'index.json').is_file())
        self.assertFalse((out / 'opt').exists())
        self.assertGreater(check.call_count, 0)

    def test_scan_projection_selects_exact_runtime_regardless_of_attestation_order(self):
        for stage in ('public', 'private'):
            for first in (False, True):
                with self.subTest(stage=stage, attestation_first=first):
                    path = self.root / (stage + str(first) + '.tar')
                    sha, size = image(path, stage=stage, artifact_attestation=True, attestation_first=first)
                    proof = oci.verify(path, sha, size, SOURCE, stage, build.SENTINEL)
                    layout = self.root / (stage + str(first))
                    selection = oci.project_scan_input(path, proof, layout, mock.Mock())
                    self.assertEqual(oci.digest_file(path), sha)
                    index = json.loads((layout / 'index.json').read_bytes())
                    self.assertEqual(index['manifests'], [selection['runtime']])
                    self.assertEqual(selection['runtime']['digest'], proof['platform']['manifest'])
                    with tarfile.open(path) as archive:
                        for name in selection['files']:
                            if name != 'index.json':
                                self.assertEqual((layout / name).read_bytes(), archive.extractfile(name).read())
                    self.assertEqual(len(selection['files']), 2 + 2 + len(proof['platform']['layers']))
                    self.assertFalse((layout / 'opt').exists())
                    oci.verify_scan_input(layout, selection, proof, mock.Mock())
                    with self.assertRaises(FileExistsError):
                        oci.project_scan_input(path, proof, layout, mock.Mock())

    def test_scan_projection_rejects_wrong_proof_and_changed_bytes(self):
        proof = self.verify(artifact_attestation=True, attestation_first=True)
        path = self.root / 'image.tar'
        for name, change in [
                ('root', lambda p: p.update(image_index='sha256:' + '1' * 64)),
                ('runtime', lambda p: p['platform'].update(manifest='sha256:' + '2' * 64)),
                ('config', lambda p: p['platform'].update(config='sha256:' + '3' * 64)),
                ('layers', lambda p: p['platform'].update(layers=[])),
                ('diffids', lambda p: p['platform'].update(diff_ids=[]))]:
            wrong = copy.deepcopy(proof)
            change(wrong)
            with self.subTest(name=name), self.assertRaises(ValueError):
                oci.project_scan_input(path, wrong, self.root / name, mock.Mock())
        layout = self.root / 'correct'
        selection = oci.project_scan_input(path, proof, layout, mock.Mock())
        member = layout / ('blobs/sha256/' + proof['platform']['config'][7:])
        original = member.read_bytes()
        member.write_bytes(b'X' + original[1:])
        with self.assertRaisesRegex(ValueError, 'bytes changed'):
            oci.verify_scan_input(layout, selection, proof, mock.Mock())
        member.write_bytes(original)
        (layout / 'extra').write_text('unexpected')
        with self.assertRaisesRegex(ValueError, 'Unexpected scan file'):
            oci.verify_scan_input(layout, selection, proof, mock.Mock())
        (layout / 'extra').unlink()
        member.unlink()
        member.symlink_to(path)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            oci.verify_scan_input(layout, selection, proof, mock.Mock())

    def test_scan_projection_detects_source_changed_during_copy(self):
        proof = self.verify()
        path = self.root / 'image.tar'
        replacement = self.root / 'replacement.tar'
        replacement.write_bytes(path.read_bytes())
        changed = False
        def change():
            nonlocal changed
            if not changed:
                replacement.replace(path)
                changed = True
        with self.assertRaisesRegex(ValueError, 'Archive identity changed'):
            oci.project_scan_input(path, proof, self.root / 'layout', change)

    def builder(self):
        return {'Id': 'a' * 64, 'Name': '/buildx_buildkit_test0',
                'Config': {'Image': 'pinned', 'Env': ['RUNNER_ARTIFACT_OWNER=nonce']},
                'Mounts': [{'Type': 'volume', 'Name': 'buildx_buildkit_test0_state',
                            'Destination': '/var/lib/buildkit', 'RW': True}],
                'HostConfig': {**build.LIMITS, 'RestartPolicy': {'Name': 'no'}}, 'State': {'OOMKilled': False}}

    def test_foreign_or_unbounded_builder_is_rejected(self):
        good = self.builder()
        self.assertEqual(build.builder_identity(good, 'test', 'nonce', 'pinned'), 'a' * 64)
        for field in ('Memory', 'MemorySwap', 'CpuQuota', 'CpuPeriod'):
            bad = copy.deepcopy(good)
            bad['HostConfig'][field] = 0
            with self.assertRaises(ValueError):
                build.builder_identity(bad, 'test', 'nonce', 'pinned')
        with self.assertRaises(ValueError):
            build.builder_identity(good, 'test', 'different', 'pinned')

    def test_owned_cleanup_does_not_depend_on_disk_admission_or_health(self):
        for oom in (False, True):
            sup = mock.Mock(env={'DOCKER_CONFIG': str(self.root / 'docker')})
            sup.check.side_effect = ValueError('disk full')
            item = self.builder()
            item['State']['OOMKilled'] = oom
            results = [mock.Mock(returncode=0, stdout=json.dumps([item]).encode()), mock.Mock(),
                       mock.Mock(returncode=1, stdout=b'[]', stderr=b'Error: No such object: buildx_buildkit_test0')]
            with mock.patch.object(build.subprocess, 'run', side_effect=results) as run, \
                 mock.patch.object(build, 'probe_volume', return_value=None):
                state = build.remove_builder(sup, 'test', 'nonce', 'pinned')
            self.assertEqual(state['OOMKilled'], oom)
            sup.check.assert_not_called()
            self.assertEqual(run.call_args_list[1].args[0], ['docker', 'rm', '--force', 'a' * 64])

    def test_foreign_builder_is_never_removed(self):
        sup = mock.Mock(env={'DOCKER_CONFIG': str(self.root / 'docker')})
        with mock.patch.object(build.subprocess, 'run', return_value=mock.Mock(
                returncode=0, stdout=json.dumps([self.builder()]).encode())) as run:
            with self.assertRaises(ValueError):
                build.remove_builder(sup, 'test', 'foreign', 'pinned')
        self.assertTrue(all(call.args[0][:2] in (['docker', 'inspect'], ['docker', 'volume'])
                            for call in run.call_args_list))
        self.assertFalse(any('rm' in call.args[0] for call in run.call_args_list))

    def test_last_write_is_subject_to_disk_floor_for_both_command_modes(self):
        for capture in (False, True):
            sup = build.Supervisor({}, [self.root], self.root / 'log', self.root / 'disk')
            with mock.patch.object(sup, 'check', side_effect=[3 * build.GIB, ValueError('Disk reserve exhausted')]), \
                 mock.patch.object(build.subprocess, 'run', return_value=mock.Mock(stdout=b'complete')), \
                 mock.patch.object(build.subprocess, 'Popen', return_value=mock.Mock(returncode=0, poll=lambda: 0)):
                with self.subTest(capture=capture), self.assertRaisesRegex(ValueError, 'Disk reserve'):
                    sup.run(['fixture'], capture=capture)

    def test_disk_log_is_throttled_without_skipping_checks_or_observed_minimum(self):
        paths = [self.root, self.root / 'other-filesystem']
        sup = build.Supervisor({}, paths, self.root / 'log', self.root / 'disk')
        samples = [4 * build.GIB, 3 * build.GIB] * 1000
        samples[999] = build.RESERVE + 1
        with mock.patch.object(build.time, 'monotonic', return_value=10.0), \
             mock.patch.object(build.shutil, 'disk_usage', side_effect=[mock.Mock(free=value) for value in samples]) as usage:
            for _ in range(1000):
                sup.check()
        self.assertEqual(usage.call_count, 2000)
        self.assertEqual(sup.minimum, build.RESERVE + 1)
        self.assertEqual(len(sup.disk_log.read_text().splitlines()), 1)
        with mock.patch.object(build.time, 'monotonic', return_value=10.1), \
             mock.patch.object(build.shutil, 'disk_usage', return_value=mock.Mock(free=4 * build.GIB)):
            sup.check(force_record=True)
        records = [json.loads(line) for line in sup.disk_log.read_text().splitlines()]
        self.assertEqual(len(records), 2)
        self.assertEqual(records[-1]['minimum_free_bytes'], build.RESERVE + 1)

    def test_disk_log_records_intervals_new_admission_and_every_threshold_failure(self):
        sup = build.Supervisor({}, [self.root], self.root / 'log', self.root / 'disk')
        with mock.patch.object(build.time, 'monotonic', side_effect=[0, 0.5, 1, 1.5, 2, 2.1, 2.2, 2.3]), \
             mock.patch.object(build.shutil, 'disk_usage', return_value=mock.Mock(free=4 * build.GIB)) as usage:
            for _ in range(5):
                sup.check()
            sup.check(3 * build.GIB)
            usage.return_value = mock.Mock(free=build.RESERVE - 1)
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, 'Disk reserve exhausted'):
                    sup.check()
        records = [json.loads(line) for line in sup.disk_log.read_text().splitlines()]
        self.assertEqual(len(records), 6)
        self.assertEqual(records[3]['required_bytes'], 3 * build.GIB)
        self.assertTrue(all(row['free_bytes'][str(self.root)] == build.RESERVE - 1 for row in records[-2:]))

    def test_command_boundaries_and_failures_force_disk_records(self):
        for capture in (False, True):
            for failed in (False, True):
                with self.subTest(capture=capture, failed=failed):
                    disk = self.root / f'disk-{capture}-{failed}'
                    sup = build.Supervisor({}, [self.root], self.root / 'log', disk)
                    process = mock.Mock(returncode=int(failed), poll=lambda: int(failed))
                    error = subprocess.CalledProcessError(1, ['fixture']) if failed else None
                    with mock.patch.object(build.time, 'monotonic', return_value=10.0), \
                         mock.patch.object(build.shutil, 'disk_usage', return_value=mock.Mock(free=4 * build.GIB)), \
                         mock.patch.object(build.subprocess, 'Popen', return_value=process), \
                         mock.patch.object(build.subprocess, 'run', return_value=mock.Mock(stdout=b'complete'), side_effect=error):
                        if failed:
                            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                                sup.run(['fixture'], capture=capture)
                        else:
                            sup.run(['fixture'], capture=capture)
                    self.assertEqual(len(disk.read_text().splitlines()), 2)

    def test_scanner_unknown_absence_or_unconfirmed_removal_is_not_success(self):
        sup = mock.Mock(env={})
        absent = mock.Mock(returncode=1, stdout=b'[]', stderr=b'Error: No such object: fixture-scan')
        unknown = mock.Mock(returncode=2, stdout=b'', stderr=b'Cannot connect to the Docker daemon')
        item = {'Id': 'f' * 64, 'Name': '/fixture-scan', 'Config': {'Image': 'pinned',
                'Labels': {build.OWNER: 'fixture'}}, 'State': {'OOMKilled': False}}
        present = mock.Mock(returncode=0, stdout=json.dumps([item]).encode())
        for sequence in ([unknown], [present, mock.Mock(), unknown], [present, mock.Mock(), present]):
            record = {}
            with mock.patch.object(build.subprocess, 'run', side_effect=sequence), self.assertRaises(ValueError):
                build.remove_scanner(sup, 'fixture-scan', 'fixture', 'pinned', record)
            self.assertNotIn('scanner_removed', record)
        record = {}
        with mock.patch.object(build.subprocess, 'run', side_effect=[present, mock.Mock(), absent]) as run:
            build.remove_scanner(sup, 'fixture-scan', 'fixture', 'pinned', record)
        self.assertTrue(record['scanner_removed'])
        self.assertEqual(run.call_args_list[1].args[0], ['docker', 'rm', '--force', 'f' * 64])
        self.assertFalse(build.container_absent(absent, 'another-container'))

    def test_posix_equivalent_layer_names_have_identical_ca_meaning(self):
        # Ordinary tar-writer spellings must not change which file is inspected.
        for spelling in ('./opt//victron-ci-reserve/./guard-ca.crt', 'opt/./victron-ci-reserve/guard-ca.crt'):
            with self.subTest(spelling=spelling):
                self.verify(additional=[[(spelling, build.SENTINEL)]])
        for spelling in ('./opt//victron-ci-reserve/./.wh.guard-ca.crt',
                         './opt/./victron-ci-reserve//.wh..wh..opq'):
            with self.subTest(spelling=spelling), self.assertRaises(ValueError):
                self.verify(additional=[[(spelling, b'')]])

    def cgroup_fixture(self, pid, group, marker=None):
        proc = self.root / 'proc'
        path = proc / str(pid)
        path.mkdir(parents=True)
        (path / 'cgroup').write_text('0::' + group + '\n')
        (path / 'stat').write_text(str(pid) + ' (fixture name) ' + ' '.join(['S'] + ['0'] * 18 + [str(pid * 100)]))
        (path / 'cmdline').write_bytes(b'sh\0-c\0sleep 20; :\0' + (marker or '').encode() + b'\0')
        return proc

    def cgroup_binding(self, relocated=True):
        container_id = 'a' * 64
        root = '/system.slice/docker-' + container_id + '.scope'
        path = root + '/init' if relocated else root
        private = '/init' if relocated else '/'
        proc = self.cgroup_fixture(100, path)
        parent = cgroup.process_identity(100, proc)
        return proc, {'container_id': container_id, 'builder_process': parent,
                      'private_process_path': private, 'owned_root': root}

    def test_actual_cgroup_limits_and_run_inheritance_are_required(self):
        marker = 'runner-proof-' + 'a' * 32
        proc, binding = self.cgroup_binding()
        root = binding['owned_root']
        self.cgroup_fixture(101, root + '/buildkit/child', marker)
        groups = self.root / 'cgroup'
        directory = groups / root.lstrip('/')
        leaf = directory / 'init'
        leaf.mkdir(parents=True)
        (groups / 'cgroup.controllers').write_text('cpu memory')
        expected = {'cpu.max': '200000 100000', 'memory.max': str(4 * build.GIB), 'memory.swap.max': '0'}
        for key, value in expected.items():
            (directory / key).write_text(value)
            (leaf / key).write_text('max')
        observations = []
        parent, limits = cgroup.sample(100, binding, proc, groups, observations.append)
        self.assertEqual(limits, expected)
        self.assertEqual(observations[-1]['leaf_limits']['memory.max'], 'max')
        self.assertEqual(observations[-1]['root_limits'], expected)
        # RUN is a sibling of the relocated daemon, under the same owned root.
        self.assertEqual(cgroup.run_processes(marker, binding, proc)[0]['pid'], 101)
        (proc / '101/cgroup').write_text('0::/docker/unbounded\n')
        with self.assertRaisesRegex(ValueError, 'outside'):
            cgroup.run_processes(marker, binding, proc)
        for key in expected:
            (directory / key).write_text('max')
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'limits differ'):
                cgroup.sample(100, binding, proc, groups, observations.append)
            self.assertEqual(observations[-1]['root_limits'][key], 'max')
            self.assertNotIn('accepted', observations[-1])
            (directory / key).write_text(expected[key])
        (directory / 'memory.swap.max').write_text(str(4 * build.GIB))
        with self.assertRaisesRegex(ValueError, 'limits differ'):
            cgroup.sample(100, binding, proc, groups)
        (proc / '100/cgroup').write_text('0::/docker/changed-root\n')
        with self.assertRaisesRegex(ValueError, 'process changed'):
            cgroup.sample(100, binding, proc, groups)
        (proc / '100/cgroup').write_text('0::' + parent['cgroup'] + '\n')
        (proc / '100/stat').write_text('100 (new process) ' + ' '.join(['S'] + ['0'] * 18 + ['999']))
        with self.assertRaisesRegex(ValueError, 'process changed'):
            cgroup.sample(100, binding, proc, groups)
        with self.assertRaisesRegex(ValueError, 'cgroup v2'):
            cgroup.group_path('2:memory:/docker/bounded')

    def test_owned_root_requires_exact_docker_identity_and_private_suffix(self):
        container_id = 'a' * 64
        for root in ('/docker/' + container_id, '/system.slice/docker-' + container_id + '.scope'):
            for private in ('/', '/init', '/internal/init'):
                with self.subTest(root=root, private=private):
                    host = root if private == '/' else root + private
                    self.assertEqual(cgroup.owned_root(container_id, {'cgroup': host}, private), root)
        for host, private in (('/docker/' + 'b' * 64 + '/init', '/init'),
                              ('/docker/' + container_id + '/init', '/other'),
                              ('/docker/' + container_id + '/init', '/'),
                              ('/docker/' + container_id + '/init', '/docker/' + container_id + '/init'),
                              ('/docker/' + container_id + '/init', '/in/../init'),
                              ('/docker/' + container_id + '/./init', '/init'),
                              ('/', '/')):
            with self.subTest(host=host, private=private), self.assertRaises(ValueError):
                cgroup.owned_root(container_id, {'cgroup': host}, private)

    def test_cgroup_receipt_binds_root_and_run_to_docker_identity(self):
        _, binding = self.cgroup_binding()
        proof = {**binding, 'cgroup_version': 2, 'namespace': 'private',
                 'run_inherits_builder_limits': True,
                 'effective_limits': {'cpu.max': '200000 100000', 'memory.max': str(4 * build.GIB),
                                      'memory.swap.max': '0'},
                 'run_process': {'pid': 101, 'starttime_ticks': '23',
                                 'cgroup': binding['owned_root'] + '/buildkit/run'}}
        record = {'builder_id': binding['container_id'], 'cgroup_proof': proof}
        build.check_cgroup_receipt(record)
        for target, key, value in (('root', 'owned_root', '/system.slice'),
                                   ('root', 'container_id', 'b' * 64),
                                   ('root', 'private_process_path', '/'),
                                   ('child', 'cgroup', binding['owned_root'] + '-other/run'),
                                   ('child', 'pid', 100)):
            modified = copy.deepcopy(record)
            dest = modified['cgroup_proof'] if target == 'root' else modified['cgroup_proof']['run_process']
            dest[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                build.check_cgroup_receipt(modified)

    def test_cgroup_preflight_requires_a_real_marked_run(self):
        _, binding = self.cgroup_binding()
        parent = binding['builder_process']
        child = {'pid': 101, 'starttime_ticks': '13', 'cgroup': binding['owned_root'] + '/buildkit/run'}
        observed = self.builder()
        observed['HostConfig']['CgroupnsMode'] = 'private'
        observed['State']['Pid'] = 100
        recipe = 'FROM docker.io/library/ubuntu@sha256:' + 'a' * 64 + '\n'
        sup = mock.Mock()
        def run(command, **kwargs):
            if command[:2] == ['docker', 'exec']:
                self.assertEqual(command, ['docker', 'exec', observed['Id'], 'cat', '/proc/1/cgroup'])
                return '0::/init'
            kwargs['inspect']()
        sup.run.side_effect = run
        for matches in ([], [child]):
            work = self.root / ('missing' if not matches else 'seen')
            work.mkdir()
            journal = []
            with mock.patch.object(build, 'inspect_builder', return_value=observed), \
                 mock.patch.object(cgroup, 'process_identity', return_value=parent), \
                 mock.patch.object(cgroup, 'sample', return_value=(parent, {})), \
                 mock.patch.object(cgroup, 'run_processes', return_value=matches):
                if matches:
                    proof = build.qualify_cgroup(sup, 'test', 'nonce', 'pinned', observed, work, recipe, journal.append)
                    self.assertEqual(proof['run_process'], child)
                    self.assertEqual(proof['owned_root'], binding['owned_root'])
                    self.assertTrue(proof['run_inherits_builder_limits'])
                else:
                    with self.assertRaisesRegex(ValueError, 'not observed'):
                        build.qualify_cgroup(sup, 'test', 'nonce', 'pinned', observed, work, recipe, journal.append)
        observed['HostConfig']['CgroupnsMode'] = 'host'
        with self.assertRaisesRegex(ValueError, 'Private builder'):
            build.qualify_cgroup(sup, 'test', 'nonce', 'pinned', observed, self.root, recipe, journal.append)

    def test_namespace_correlation_rejects_process_change_and_retains_observation(self):
        _, binding = self.cgroup_binding()
        parent = binding['builder_process']
        observed = self.builder()
        observed['HostConfig']['CgroupnsMode'] = 'private'
        observed['State']['Pid'] = 100
        sup = mock.Mock()
        sup.run.return_value = '0::/init'
        journal = []
        after = {**parent, 'starttime_ticks': '999'}
        with mock.patch.object(cgroup, 'process_identity', side_effect=[parent, after]), \
             self.assertRaisesRegex(ValueError, 'during namespace correlation'):
            build.qualify_cgroup(sup, 'test', 'nonce', 'pinned', observed, self.root, '', journal.append)
        self.assertEqual(journal, [{'kind': 'binding', 'container_id': observed['Id'],
                                   'host_before': parent, 'host_after': after, 'private_cgroup': '0::/init'}])

    def test_native_candidate_cgroup_probe_uses_bounded_reader_and_platform(self):
        _, binding = self.cgroup_binding()
        parent = binding['builder_process']
        child = {'pid': 101, 'starttime_ticks': '13', 'cgroup': binding['owned_root'] + '/buildkit/run'}
        observed = self.builder()
        observed['HostConfig']['CgroupnsMode'] = 'private'
        observed['State']['Pid'] = 100
        recipe = 'FROM docker.io/library/ubuntu@sha256:' + 'a' * 64 + '\n'
        for arch in ('amd64', 'arm64'):
            work = self.root / arch
            work.mkdir()
            sup = mock.Mock()
            def run(command, **kwargs):
                if command[:2] == ['docker', 'exec']:
                    self.assertEqual(command, ['docker', 'exec', observed['Id'], '/usr/bin/oci-cgroup-reader'])
                    return '0::/init'
                self.assertEqual(command[command.index('--platform') + 1], 'linux/' + arch)
                kwargs['inspect']()
            sup.run.side_effect = run
            with self.subTest(architecture=arch), \
                 mock.patch.object(build, 'inspect_builder', return_value=observed), \
                 mock.patch.object(cgroup, 'process_identity', return_value=parent), \
                 mock.patch.object(cgroup, 'sample', return_value=(parent, {})), \
                 mock.patch.object(cgroup, 'run_processes', return_value=[child]):
                proof = build.qualify_cgroup(sup, 'test', 'nonce', 'pinned', observed, work, recipe,
                                            lambda entry: None, architecture=arch,
                                            cgroup_reader='/usr/bin/oci-cgroup-reader')
                self.assertEqual(proof['run_process'], child)
                self.assertEqual(proof['platform'], 'linux/' + arch)

    def test_cgroup_probe_rejects_unreviewed_reader_or_arch_before_execution(self):
        for options in ({'architecture': 'armv7'}, {'cgroup_reader': '/bin/sh'}):
            sup = mock.Mock()
            with self.subTest(options=options), self.assertRaises(ValueError):
                build.qualify_cgroup(sup, 'test', 'nonce', 'pinned', {}, self.root, '',
                                    lambda entry: None, **options)
            sup.run.assert_not_called()

    def test_create_timeout_retains_intent_and_still_reconciles_owned_builder(self):
        env, event = self.event()
        env['RUNNER_TEMP'] = str(self.root)
        event_path = self.root / 'event.json'
        event_path.write_text(json.dumps(event))
        env['GITHUB_EVENT_PATH'] = str(event_path)
        fake = mock.Mock(minimum=12 * build.GIB)
        fake.check.return_value = 12 * build.GIB
        def run(command, **kwargs):
            if command[0] == 'git':
                return SOURCE
            if 'create' in command:
                raise subprocess.TimeoutExpired(command, 60)
            return 'version'
        fake.run.side_effect = run
        with mock.patch.dict(os.environ, env), mock.patch.object(build, 'Supervisor', return_value=fake), \
             mock.patch.object(build.accepted, 'prepare', return_value={'transport': build.accepted.transport_receipt()}), \
             mock.patch.object(build.accepted, 'load'), \
             mock.patch.object(build.accepted, 'cleanup'), \
             mock.patch.object(build, 'prepare_context'), mock.patch.object(build, 'remove_builder', return_value={'absent': True}) as cleanup:
            with mock.patch.object(build, 'probe_volume', return_value=None), self.assertRaises(subprocess.TimeoutExpired):
                build.execute('public')
        cleanup.assert_called_once()
        record = json.loads((self.root / 'runner-image-public-123-1/build-receipt.json').read_text())
        self.assertTrue(record['builder_creation_started'])
        self.assertTrue(record['builder_removed'])
        self.assertFalse(record['build_success'])
        self.assertEqual(record['failure_type'], 'TimeoutExpired')

    def _assert_execute_transport_boundary(self, changed):
        env, event = self.event()
        env['RUNNER_TEMP'] = str(self.root)
        event_path = self.root / 'event.json'
        event_path.write_text(json.dumps(event))
        env['GITHUB_EVENT_PATH'] = str(event_path)
        original = build.accepted.TRANSPORT.read_bytes()
        transport = self.root / 'transport.json'
        transport.write_bytes(original)
        supervisor = mock.Mock(minimum=12 * build.GIB)
        supervisor.check.return_value = 12 * build.GIB
        def run(command, **kwargs):
            if command[0] == 'git':
                if changed:
                    transport.write_bytes(original + b'\n')
                return SOURCE
            return 'version'
        supervisor.run.side_effect = run
        class ImportReached(RuntimeError):
            pass
        with mock.patch.dict(os.environ, env), \
             mock.patch.object(build.accepted, 'TRANSPORT', transport), \
             mock.patch.object(build, 'Supervisor', return_value=supervisor), \
             mock.patch.object(build.accepted, 'prepare',
                               side_effect=lambda *args: {'transport': build.accepted.transport_receipt()}), \
             mock.patch.object(build.accepted.image, 'begin_import', side_effect=ImportReached) as begin, \
             mock.patch.object(subprocess, 'Popen', side_effect=AssertionError('No external commands')):
            if changed:
                with self.assertRaisesRegex(ValueError, 'transport differs from validated manifest'):
                    build.execute('public')
                begin.assert_not_called()
            else:
                with self.assertRaises(ImportReached):
                    build.execute('public')
                begin.assert_called_once()
        self.assertEqual(transport.read_bytes() != original, changed)

    def test_changed_transport_after_manifest_validation_cannot_start_import(self):
        self._assert_execute_transport_boundary(changed=True)

    def test_unchanged_manifest_transport_reaches_import_boundary(self):
        self._assert_execute_transport_boundary(changed=False)

    def test_import_cleanup_failure_does_not_hide_original_failure(self):
        env, event = self.event()
        env['RUNNER_TEMP'] = str(self.root)
        event_path = self.root / 'event.json'
        event_path.write_text(json.dumps(event))
        env['GITHUB_EVENT_PATH'] = str(event_path)
        supervisor = mock.Mock(minimum=12 * build.GIB)
        supervisor.check.return_value = 12 * build.GIB
        supervisor.run.return_value = SOURCE
        with mock.patch.dict(os.environ, env), \
             mock.patch.object(build, 'Supervisor', return_value=supervisor), \
             mock.patch.object(build.accepted, 'prepare', side_effect=ValueError('input failed')), \
             mock.patch.object(build.accepted, 'cleanup', side_effect=RuntimeError('cleanup failed')):
            with self.assertRaisesRegex(ValueError, 'input failed'):
                build.execute('public')
        record = json.loads((self.root / 'runner-image-public-123-1/build-receipt.json').read_text())
        self.assertEqual(record['failure_type'], 'ValueError')
        self.assertEqual(record['import_cleanup_failure_type'], 'RuntimeError')
        self.assertFalse(record['build_success'])

    def test_failed_command_remains_primary_when_final_disk_check_also_fails(self):
        sup = build.Supervisor({}, [self.root], self.root / 'log', self.root / 'disk')
        original = subprocess.CalledProcessError(7, ['fixture'])
        with mock.patch.object(sup, 'check', side_effect=[3 * build.GIB, ValueError('disk exhausted')]), \
             mock.patch.object(build.subprocess, 'run', side_effect=original):
            with self.assertRaises(subprocess.CalledProcessError) as raised:
                sup.run(['fixture'], capture=True)
        self.assertIs(raised.exception, original)

    def test_cleanup_records_exact_timeout_step_and_bounded_readbacks(self):
        for target in ('remove-container', 'remove-instance', 'remove-volume'):
            with self.subTest(target=target):
                docker = self.root / target
                metadata = docker / 'buildx/instances/test'
                metadata.parent.mkdir(parents=True)
                metadata.write_text('{}')
                sup = mock.Mock(env={'DOCKER_CONFIG': str(docker)})
                state = {'container': self.builder(), 'volume': {'Name': 'state'}}
                observations = []
                deadlines = {'remove-container': 60, 'remove-instance': 60, 'remove-volume': 180}
                original = subprocess.TimeoutExpired(target, deadlines[target])
                def remove(command, **kwargs):
                    if command[:2] == ['docker', 'rm']:
                        step = 'remove-container'
                        self.assertEqual(command[-1], 'a' * 64)
                        state['container'] = None
                    elif command[:3] == ['docker', 'buildx', 'rm']:
                        step = 'remove-instance'
                        metadata.unlink()
                    else:
                        step = 'remove-volume'
                        self.assertEqual(command, ['docker', 'volume', 'rm', 'buildx_buildkit_test0_state'])
                        state['volume'] = None
                    self.assertEqual(kwargs['timeout'], deadlines[step])
                    if step == target:
                        raise original
                with mock.patch.object(build, 'probe_builder', side_effect=lambda *a: state['container']), \
                     mock.patch.object(build, 'probe_volume', side_effect=lambda *a: state['volume']), \
                     mock.patch.object(build.subprocess, 'run', side_effect=remove):
                    with self.assertRaises(subprocess.TimeoutExpired) as raised:
                        build.remove_builder(sup, 'test', 'nonce', 'pinned', observations=observations)
                # Even a successful late absence readback must not erase a timeout.
                self.assertIs(raised.exception, original)
                self.assertEqual(raised.exception.timeout, deadlines[target])
                failed = [entry for entry in observations if entry['status'] == 'failed']
                self.assertEqual([entry['step'] for entry in failed], [target])
                self.assertEqual(failed[0]['error_type'], 'TimeoutExpired')
                readbacks = {entry['step']: entry for entry in observations if entry['step'].startswith('readback-')}
                self.assertEqual(set(readbacks), {'readback-container', 'readback-instance', 'readback-volume'})
                self.assertFalse(readbacks['readback-container']['present'])
                self.assertEqual(readbacks['readback-instance']['present'], metadata.exists())
                self.assertEqual(readbacks['readback-volume']['present'], state['volume'] is not None)
                self.assertTrue(all('started_at' in entry and 'finished_at' in entry for entry in observations))

    def test_builder_storage_diagnostics_require_exact_instance_and_do_not_raise(self):
        sup = mock.Mock(env={})
        for item, error in ((self.builder(), None), (self.builder(), TimeoutError),
                            ({**self.builder(), 'Id': 'b' * 64}, None)):
            record = {'builder_id': 'a' * 64}
            with mock.patch.object(build, 'inspect_builder', return_value=item), \
                 mock.patch.object(build, 'bounded_readonly_command', return_value=b'cache metadata',
                                   side_effect=error) as run:
                build.observe_builder_storage(sup, 'test', 'nonce', 'pinned', record, 'failed')
            observation = record['builder_storage_observations'][0]
            if item['Id'] != record['builder_id']:
                run.assert_not_called()
                self.assertEqual(observation['status'], 'unavailable')
            elif error:
                self.assertEqual(observation['status'], 'unavailable')
                self.assertNotIn('output', observation)
            else:
                run.assert_called_once_with(['docker', 'exec', 'a' * 64, '/usr/bin/buildctl', 'du', '-v'], env={})
                self.assertEqual(observation['status'], 'observed')
                self.assertEqual(observation['sha256'], hashlib.sha256(b'cache metadata').hexdigest())

    def test_cleanup_verification_is_failed_if_any_owned_object_remains(self):
        for retained in ('container', 'instance', 'volume'):
            with self.subTest(retained=retained):
                docker = self.root / retained
                metadata = docker / 'buildx/instances/test'
                metadata.parent.mkdir(parents=True)
                # No instance for the container case: reach the final container
                # verification without the earlier instance-removal prerequisite.
                if retained != 'container':
                    metadata.write_text('{}')
                sup = mock.Mock(env={'DOCKER_CONFIG': str(docker)})
                state = {'container': self.builder(), 'volume': {'Name': 'state'}}
                observations = []
                def remove(command, **kwargs):
                    if command[:2] == ['docker', 'rm'] and retained != 'container':
                        state['container'] = None
                    elif command[:3] == ['docker', 'buildx', 'rm'] and retained != 'instance':
                        metadata.unlink()
                    elif command[:3] == ['docker', 'volume', 'rm'] and retained != 'volume':
                        state['volume'] = None
                with mock.patch.object(build, 'probe_builder', side_effect=lambda *a: state['container']), \
                     mock.patch.object(build, 'probe_volume', side_effect=lambda *a: state['volume']), \
                     mock.patch.object(build.subprocess, 'run', side_effect=remove):
                    with self.assertRaisesRegex(ValueError, 'removal not confirmed'):
                        build.remove_builder(sup, 'test', 'nonce', 'pinned', observations=observations)
                verification = next(entry for entry in observations
                                    if entry['step'] == f'verify-{retained}-absent')
                self.assertEqual(verification['status'], 'failed')
                self.assertEqual(verification['error_type'], 'ValueError')
                readback = next(entry for entry in observations if entry['step'] == f'readback-{retained}')
                self.assertTrue(readback['present'])

    def test_owned_cache_is_removed_even_after_container_is_inactive(self):
        for item in (self.builder(), None):
            sup = mock.Mock(env={'DOCKER_CONFIG': str(self.root / 'docker')})
            with mock.patch.object(build, 'probe_builder', side_effect=[item, None]), \
                 mock.patch.object(build, 'probe_volume', side_effect=[{'Name': 'state'}, None]), \
                 mock.patch.object(build.subprocess, 'run') as run:
                result = build.remove_builder(sup, 'test', 'nonce', 'pinned', volume_absent_before=True)
            self.assertTrue(result['state_volume_removed'])
            self.assertEqual(run.call_args_list[-1].args[0],
                             ['docker', 'volume', 'rm', 'buildx_buildkit_test0_state'])
            self.assertNotIn('--force', run.call_args_list[-1].args[0])
            self.assertEqual(run.call_args_list[-1].kwargs['timeout'], 180)
            self.assertTrue(all(call.kwargs['timeout'] == 60 for call in run.call_args_list[:-1]))
        with mock.patch.object(build, 'probe_builder', return_value=None), \
             mock.patch.object(build, 'probe_volume', return_value={'Name': 'state'}), \
             mock.patch.object(build.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'ownership'):
                build.remove_builder(sup, 'test', 'nonce', 'pinned')
        run.assert_not_called()

    def test_cache_removal_unknown_outcome_or_wrong_association_is_rejected(self):
        sup = mock.Mock(env={'DOCKER_CONFIG': str(self.root / 'docker')})
        with mock.patch.object(build, 'probe_builder', side_effect=[self.builder(), None]), \
             mock.patch.object(build, 'probe_volume', return_value={'Name': 'state'}), \
             mock.patch.object(build.subprocess, 'run'):
            with self.assertRaisesRegex(ValueError, 'volume removal not confirmed'):
                build.remove_builder(sup, 'test', 'nonce', 'pinned')
        bad = self.builder()
        bad['Mounts'][0]['Name'] = 'unrelated'
        with mock.patch.object(build, 'probe_builder', return_value=bad), \
             mock.patch.object(build.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'association'):
                build.remove_builder(sup, 'test', 'nonce', 'pinned')
        self.assertTrue(all(call.args[0] == ['docker', 'volume', 'inspect', 'buildx_buildkit_test0_state']
                            for call in run.call_args_list))

    def test_build_command_is_artifact_only_with_exact_private_index(self):
        data = build.document(build.MANIFEST)
        identity = {'source_commit': SOURCE, 'repository': 'victron-venus/venus-os-ci-toolkit'}
        command = build.build_command('private', data, identity, 'builder', self.root, self.root / 'out',
                                      self.root / 'layout', {'image_index': 'sha256:' + 'a' * 64})
        self.assertNotIn('--push', command)
        self.assertNotIn('--load', command)
        self.assertIn('BASE_IMAGE=accepted-base', command)
        self.assertTrue(any(arg.endswith('@sha256:' + 'a' * 64) for arg in command))
        with self.assertRaises(ValueError):
            build.build_command('private', data, identity, 'builder', self.root, self.root / 'out')

    def test_patch_preflights_bind_both_targets_to_same_context_builder(self):
        data = build.document(build.MANIFEST)
        identity = {'source_commit': SOURCE, 'repository': 'victron-venus/venus-os-ci-toolkit'}
        name = 'runner-artifact-public-123-1'
        command = build.build_command('public', data, identity, name, self.root, self.root / 'out',
                                      tools_layout=self.root / 'accepted-layout')
        record = {'command': command, 'run_id': '123', 'run_attempt': '1',
                  'patch_preflight_budget_seconds': 900, 'patch_preflight_elapsed_seconds': 300}
        for component in ('libbpf', 'gstreamer'):
            record[component + '_preflight_completed'] = True
            record[component + '_preflight_command'] = build.patch_preflight_command(data, name, self.root, component)
            record[component + '_preflight_timeout_seconds'] = 600
            self.assertIn('patched-' + component, record[component + '_preflight_command'])
            self.assertIn('type=cacheonly', record[component + '_preflight_command'])
        build.check_patch_preflights(record, data)
        for component in ('libbpf', 'gstreamer'):
            for field, value in [('completed', False), ('timeout_seconds', 901),
                                 ('command', build.patch_preflight_command(data, name, self.root / 'other', component))]:
                with self.subTest(component=component, field=field):
                    changed = copy.deepcopy(record)
                    changed[component + '_preflight_' + field] = value
                    with self.assertRaisesRegex(ValueError, 'preflight'):
                        build.check_patch_preflights(changed, data)
        for elapsed in (True, -1, 901, float('nan'), float('inf')):
            with self.subTest(elapsed=elapsed), self.assertRaisesRegex(ValueError, 'budget'):
                build.check_patch_preflights({**record, 'patch_preflight_elapsed_seconds': elapsed}, data)
        with self.assertRaisesRegex(ValueError, 'Unknown'):
            build.patch_preflight_command(data, name, self.root, 'unreviewed')

    def test_patch_preflights_share_one_deadline_and_retain_owned_builder_checks(self):
        data = build.document(build.MANIFEST)
        clock = [100.0]
        sup, check = mock.Mock(), mock.Mock()
        def run(command, *, seconds, inspect):
            self.assertIs(inspect, check)
            clock[0] += 200 if command[command.index('--target') + 1] == 'patched-libbpf' else 300
        sup.run.side_effect = run
        record = {}
        with mock.patch.object(build.time, 'monotonic', side_effect=lambda: clock[0]):
            build.run_patch_preflights(sup, data, 'same-builder', self.root, record, check)
        self.assertEqual([call.kwargs['seconds'] for call in sup.run.call_args_list], [900, 700])
        self.assertEqual([call.args[0][call.args[0].index('--target') + 1]
                          for call in sup.run.call_args_list], ['patched-libbpf', 'patched-gstreamer'])
        self.assertEqual(check.call_count, 2)
        self.assertEqual(record['patch_preflight_elapsed_seconds'], 500)
        self.assertTrue(record['libbpf_preflight_completed'])
        self.assertTrue(record['gstreamer_preflight_completed'])

    def test_patch_preflight_timeout_or_failure_never_marks_stage_complete(self):
        data = build.document(build.MANIFEST)
        for failure in ('first-deadline', 'second-deadline', 'second-error'):
            with self.subTest(failure=failure):
                clock, record = [0.0], {}
                sup, check = mock.Mock(), mock.Mock()
                def run(command, *, seconds, inspect):
                    first = command[command.index('--target') + 1] == 'patched-libbpf'
                    if not first and failure == 'second-error':
                        raise ValueError('fixture build failure')
                    clock[0] += 901 if failure == 'first-deadline' or not first else 100
                sup.run.side_effect = run
                with mock.patch.object(build.time, 'monotonic', side_effect=lambda: clock[0]), \
                     self.assertRaises(ValueError):
                    build.run_patch_preflights(sup, data, 'same-builder', self.root, record, check)
                self.assertNotIn('gstreamer_preflight_completed', record)
                self.assertIn('patch_preflight_elapsed_seconds', record)
                self.assertEqual(sup.run.call_count, 1 if failure == 'first-deadline' else 2)

    def report(self, proof):
        return {'SchemaVersion': 2, 'ArtifactType': 'container_image',
                'Metadata': {'ImageID': proof['platform']['config']}, 'Results': [
                    {'Class': 'os-pkgs', 'Packages': [{'Name': 'fixture'}]},
                    {'Class': 'lang-pkgs', 'Packages': [{'Name': 'fixture'}], 'Vulnerabilities': [
                        {'VulnerabilityID': 'fixture', 'Severity': 'HIGH'}]}]}

    def test_scan_keeps_raw_findings_and_rejects_wrong_or_empty_inventory(self):
        proof = self.verify()
        report = self.report(proof)
        result = build.scan_summary(report, proof)
        self.assertEqual(result['blocking_findings'], 1)
        self.assertFalse(result['scan_gate_passed'])
        self.assertEqual(result['suppressed_findings'], 0)
        for edit in [lambda d: d.update(Results=[]), lambda d: d['Metadata'].update(ImageID='wrong'),
                     lambda d: d['Results'].pop(0)]:
            bad = copy.deepcopy(report)
            edit(bad)
            with self.assertRaises(ValueError):
                build.scan_summary(bad, proof)

    def test_scan_summary_preserves_only_verified_site_configuration(self):
        proof = self.verify()
        report = self.report(proof)
        for value in (True, False, 'true', 1, None):
            with self.subTest(site_configured=value):
                proof['site_configured'] = value
                result = build.scan_summary(report, proof)
                self.assertIs(result['site_configured'], value is True)
                self.assertFalse(result['deployable'])
        del proof['site_configured']
        self.assertIs(build.scan_summary(report, proof)['site_configured'], False)

    def assessment_report(self, proof):
        report = self.report(proof)
        report['ArtifactName'] = '/verified/input'
        report['Metadata']['OS'] = {'Family': 'ubuntu', 'Name': '24.04'}
        for result, kind, target, package, version, purl in [
            (report['Results'][0], 'ubuntu', '/verified/input (ubuntu 24.04)',
             'fixture-headers', '1.0', 'pkg:deb/ubuntu/fixture-headers@1.0'),
            (report['Results'][1], 'gobinary', 'usr/local/bin/fixture',
             'example.invalid/module', 'v1.0', 'pkg:golang/example.invalid/module@v1.0'),
        ]:
            identifier = package + '@' + version
            result.update(Type=kind, Target=target, Packages=[{
                'ID': identifier, 'Name': package, 'Version': version,
                'Identifier': {'PURL': purl}}], Vulnerabilities=[{
                    'VulnerabilityID': 'CVE-2099-12345', 'Severity': 'HIGH', 'PkgID': identifier,
                    'Layer': {'Digest': proof['platform']['layers'][0]['digest'],
                              'DiffID': proof['platform']['diff_ids'][0]},
                    'PkgName': package, 'InstalledVersion': version, 'PkgIdentifier': {'PURL': purl}}])
        return report

    def test_assessment_identity_preserves_all_raw_blockers(self):
        proof = self.verify()
        report = self.assessment_report(proof)
        before = copy.deepcopy(report)
        rows = build.assessment_findings(report, proof, '/verified/input')
        self.assertEqual(len(rows), 2)
        self.assertEqual(report, before)
        self.assertEqual(build.scan_summary(report, proof)['blocking_findings'], 2)
        self.assertFalse(build.scan_summary(report, proof)['scan_gate_passed'])
        self.assertEqual({row['target'] for row in rows},
                         {'/verified/input (ubuntu 24.04)', 'usr/local/bin/fixture'})
        self.assertFalse(any('assessed_not_affected' in row for row in rows))

    def test_advisory_hash_changes_for_new_details_not_image_location(self):
        proof = self.verify()
        report = self.assessment_report(proof)
        before = build.assessment_findings(report, proof, '/verified/input')[0]['advisory_sha256']
        finding = report['Results'][0]['Vulnerabilities'][0]
        finding['Fingerprint'] = 'different image fingerprint'
        self.assertEqual(build.assessment_findings(report, proof, '/verified/input')[0]['advisory_sha256'], before)
        finding['Description'] = 'New affected behavior requires another applicability review.'
        self.assertNotEqual(build.assessment_findings(report, proof, '/verified/input')[0]['advisory_sha256'], before)
        finding['Layer']['Digest'] = 'sha256:' + '0' * 64
        with self.assertRaisesRegex(ValueError, 'Finding layer'):
            build.assessment_findings(report, proof, '/verified/input')

    def test_assessment_requires_exact_scan_and_package_identity(self):
        proof = self.verify()
        report = self.assessment_report(proof)
        edits = [lambda d: d.update(ArtifactName='/other'),
                 lambda d: d['Results'][0].update(Target='/other (ubuntu 24.04)'),
                 lambda d: d['Results'][0]['Vulnerabilities'][0].pop('PkgIdentifier'),
                 lambda d: d['Results'][0]['Vulnerabilities'][0].update(InstalledVersion='2.0'),
                 lambda d: d['Results'][0]['Packages'][0].update(Identifier={'PURL': 'pkg:other'}),
                 lambda d: d['Results'][0]['Packages'].append(copy.deepcopy(d['Results'][0]['Packages'][0])),
                 lambda d: d['Results'][0]['Vulnerabilities'].append(copy.deepcopy(d['Results'][0]['Vulnerabilities'][0]))]
        for edit in edits:
            value = copy.deepcopy(report)
            edit(value)
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                build.assessment_findings(value, proof, '/verified/input')

    def test_assessment_retains_new_vulnerability_and_changed_version(self):
        proof = self.verify()
        report = self.assessment_report(proof)
        result = report['Results'][0]
        result['Packages'][0].update(Version='2', Release='7', ID='fixture-headers@2-7')
        result['Vulnerabilities'][0].update(InstalledVersion='2-7', PkgID='fixture-headers@2-7',
                                           VulnerabilityID='CVE-2099-98765')
        rows = build.assessment_findings(report, proof, '/verified/input')
        self.assertEqual(rows[0]['version'], '2-7')
        self.assertEqual(rows[0]['vulnerability'], 'CVE-2099-98765')
        self.assertEqual(len(rows), 2)

    def acceptance_fixture(self):
        """A small distinct policy exercises the full pure validator, not a bypass."""
        proof = self.verify()
        report = self.assessment_report(proof)
        report['Results'][1]['Vulnerabilities'][0]['VulnerabilityID'] = 'CVE-2099-12346'
        policy = copy.deepcopy(build.SCAN_POLICY)
        def file(content):
            return {'type': 'regular', 'bytes': len(content), 'mode': 420,
                    'sha256': hashlib.sha256(content).hexdigest(), 'md5': hashlib.md5(content).hexdigest(),
                    'elf': content.startswith(b'\x7fELF'), 'layer': proof['platform']['layers'][0]['digest']}
        header = file(b'synthetic userspace header\n')
        inventory = {'usr/include/fixture.h': {k: v for k, v in header.items() if k != 'layer'}}
        policy['headers']['inventory_sha256'] = build.stable_digest(inventory)
        policy['headers']['selected_header'] = {k: v for k, v in header.items() if k != 'layer'}
        headers = {**policy['headers'], 'inventory': inventory, 'file_layers': [header['layer']]}
        symbols, debian_symbols = '00000000 T fixture@@LIBBPF_1.0\n', ' fixture@LIBBPF_1.0 1.0\n'
        spec = policy['libbpf']
        spec['source_manifest']['abi']['debian_symbols_sha256'] = hashlib.sha256(debian_symbols.encode()).hexdigest()
        spec['fixed_files']['debian-libbpf1.symbols'] = spec['source_manifest']['abi']['debian_symbols_sha256']
        manifest = json.dumps(spec['source_manifest']).encode()
        spec['source_manifest_sha256'] = hashlib.sha256(manifest).hexdigest()
        library = file(b'\x7fELF synthetic fixed library')
        package_inventory = {'usr/lib/x86_64-linux-gnu/libbpf.so.1.3.0':
                             {k: v for k, v in library.items() if k != 'layer'}}
        package = {'package': 'libbpf1', 'architecture': 'amd64',
                   'version': spec['source_manifest']['downstream_binary_version'],
                   'inventory': package_inventory, 'inventory_sha256': build.stable_digest(package_inventory)}
        files = {name: {**file(b'fixture'), 'sha256': sha} for name, sha in spec['fixed_files'].items()}
        buildinfo = ('Format: 1.0\nChecksums-Sha256:\n ' + '1' * 64 + ' 123 libbpf1_' +
                     spec['source_manifest']['downstream_source_version'] + '_amd64.deb\n')
        files.update({'source-manifest.json': file(manifest), 'package.buildinfo': file(buildinfo.encode()),
                      'dynamic-symbols.txt': file(symbols.encode()),
                      'debian-libbpf1.symbols': file(debian_symbols.encode())})
        provenance = {'source': spec['source_manifest'], 'architecture': 'amd64', 'uid': 10001,
                      'soname': 'libbpf.so.1', 'ordinary_userspace_smoke_passed': True,
                      'kernel_bpf_operations': False, 'build_command': spec['build_command'],
                      'package_fields': ['Package: libbpf1', 'Version: ' + package['version'], 'Architecture: amd64'],
                      'package_sha256': '1' * 64, 'library_sha256': library['sha256'],
                      'buildinfo_sha256': files['package.buildinfo']['sha256'],
                      'symbol_proof_sha256': files['dynamic-symbols.txt']['sha256'], 'abi_symbol_count': 1,
                      'original_source_files': {'src/relo_core.c': [spec['source_manifest']['patch']['before_sha256'], 420]}}
        components = {'headers': headers, 'runc': {**policy['runc'], 'layer': header['layer']},
                      'libbpf': {'package': package, 'library': library, 'files': files, 'provenance': provenance,
                                'source_manifest': spec['source_manifest'], 'symbols': symbols, 'debian_symbols': debian_symbols}}
        components['libbpf']['buildinfo'] = buildinfo
        components['gstreamer'] = gstreamer_component_fixture(policy, file)
        context = {'source_commit': SOURCE, 'run_id': '123', 'run_attempt': '1', 'stage': 'public',
                   'artifact_name': report['ArtifactName'], 'raw_scan_sha256': '1' * 64, 'scan_input_sha256': '2' * 64,
                   'scanner': {'kind': 'native', 'version': '0.74.0', 'binary_sha256': '3' * 64},
                   'databases': {'db/trivy.db': '4' * 64, 'db/metadata.json': '5' * 64}}
        binding = build.validate_scan_context(report, proof, context)
        evidence = {'schema': 1, 'binding': {k: binding[k] for k in (
            'source_commit', 'archive_sha256', 'archive_bytes', 'image_index', 'runtime_manifest', 'config_digest', 'platform')},
            'components': components, 'errors': [], 'kernel_paths': {}, 'perf_paths': {}}
        # Use the same report contract and exact identity matching as production.
        report['Results'][1]['Target'] = 'usr/local/bin/runc'
        policy['runc_packages'] = build.runc_packages(report)
        policy['advisories'] = {}
        for row, component, rule in zip(build.assessment_findings(report, proof, context['artifact_name']),
                                       ('headers', 'runc'), ('headers_with_separately_repaired_libbpf', 'runc_affected_packages_not_linked')):
            policy['identities'][component] = {k: v for k, v in row.items() if k not in {
                'target', 'vulnerability', 'severity', 'layer', 'advisory_sha256', 'status', 'fixed_version'}}
            policy['advisories'][row['vulnerability']] = [component, row['advisory_sha256'], rule]
        return report, proof, evidence, context, policy

    def test_acceptance_preserves_raw_counts_and_binds_full_evidence(self):
        raw, proof, evidence, context, policy = self.acceptance_fixture()
        before = copy.deepcopy(raw)
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            result = build.scan_acceptance(raw, proof, evidence, context)
        self.assertTrue(result['acceptance_passed'])
        self.assertEqual(result['raw_blocking_findings'], 2)
        self.assertEqual(len(result['assessed_not_affected']), 2)
        self.assertEqual(result['binding']['raw_scan_sha256'], context['raw_scan_sha256'])
        self.assertEqual(result['binding']['file_evidence_canonical_sha256'], build.stable_digest(evidence))
        self.assertEqual(raw, before)
        self.assertFalse(build.scan_summary(raw, proof)['scan_gate_passed'])

    def test_new_or_changed_findings_remain_unresolved(self):
        raw, proof, evidence, context, policy = self.acceptance_fixture()
        for edit in [lambda d: d['Results'][0]['Vulnerabilities'][0].update(Description='New affected behavior'),
                     lambda d: d['Results'][0]['Vulnerabilities'][0].update(References=['https://example.org/new-advisory']),
                     lambda d: d['Results'][0]['Vulnerabilities'][0].update(VendorSeverity={'ubuntu': 4}),
                     lambda d: d['Results'][0]['Vulnerabilities'][0].update(CVSS={'vendor': {'V3Score': 9.8}}),
                     lambda d: d['Results'][0]['Vulnerabilities'][0].update(LastModifiedDate='2099-01-01T00:00:00Z'),
                     lambda d: d['Results'][0]['Vulnerabilities'][0].update(Title='Updated advisory title'),
                     lambda d: d['Results'][0]['Vulnerabilities'][0].update(VulnerabilityID='CVE-2099-98765'),
                     lambda d: d['Results'][1].update(Target='usr/local/bin/other')]:
            changed = copy.deepcopy(raw)
            edit(changed)
            with self.subTest(edit=edit), mock.patch.object(build, 'SCAN_POLICY', policy):
                result = build.scan_acceptance(changed, proof, evidence, context)
            self.assertFalse(result['acceptance_passed'])
            self.assertEqual(result['unresolved_count'], 1)
            self.assertEqual(result['raw_blocking_findings'], 2)

    def test_reviewed_fingerprint_never_authorizes_the_next_advisory_revision(self):
        raw, proof, evidence, context, policy = self.acceptance_fixture()
        finding = raw['Results'][0]['Vulnerabilities'][0]
        finding['References'] = ['https://example.invalid/reviewed-advisory']
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            self.assertFalse(build.scan_acceptance(raw, proof, evidence, context)['acceptance_passed'])
        row = build.assessment_findings(raw, proof, context['artifact_name'])[0]
        policy['advisories'][row['vulnerability']][1] = row['advisory_sha256']
        before = copy.deepcopy(raw)
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            self.assertTrue(build.scan_acceptance(raw, proof, evidence, context)['acceptance_passed'])
            for edit in ({'References': ['https://example.invalid/unreviewed-advisory']},
                         {'FutureAdvisoryField': {'new_semantics': True}},
                         {'VulnerabilityID': 'CVE-2099-99999'}):
                changed = copy.deepcopy(raw)
                changed['Results'][0]['Vulnerabilities'][0].update(edit)
                self.assertFalse(build.scan_acceptance(changed, proof, evidence, context)['acceptance_passed'])
        self.assertEqual(raw, before)

    def test_actual_component_changes_cannot_use_a_version_only_disposition(self):
        raw, proof, evidence, context, policy = self.acceptance_fixture()
        edits = [lambda e: e['components']['headers']['inventory'].clear(),
                 lambda e: e['components']['runc'].update(sha256='0' * 64),
                 lambda e: e['perf_paths'].update({'usr/bin/perf': {}}),
                 lambda e: e['components']['libbpf']['library'].update(sha256=policy['libbpf']['unpatched_library_sha256']),
                 lambda e: e['components']['libbpf']['provenance'].update(ordinary_userspace_smoke_passed=False),
                 lambda e: e['components']['libbpf']['provenance'].update(build_command=['make']),
                 lambda e: e['components']['libbpf'].update(symbols='different ABI\n')]
        for edit in edits:
            changed = copy.deepcopy(evidence)
            edit(changed)
            with self.subTest(edit=edit), mock.patch.object(build, 'SCAN_POLICY', policy):
                result = build.scan_acceptance(raw, proof, changed, context)
            self.assertFalse(result['acceptance_passed'])

    def test_zero_raw_findings_still_require_actual_libbpf_backport(self):
        raw, proof, evidence, context, policy = self.acceptance_fixture()
        for result in raw['Results']:
            result['Vulnerabilities'] = []
        evidence['components'].pop('libbpf')
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            result = build.scan_acceptance(raw, proof, evidence, context)
        self.assertEqual(result['unresolved_count'], 0)
        self.assertEqual(result['failed_prerequisites'], ['installed_libbpf_backport_not_verified'])
        self.assertFalse(result['acceptance_passed'])

    def gstreamer_acceptance_fixture(self):
        raw, proof, evidence, context, policy = self.acceptance_fixture()
        result = raw['Results'][0]
        version = policy['gstreamer']['source_manifest']['downstream_version']
        for package in policy['gstreamer']['baselines']['amd64']:
            identifier = package + '@' + version
            purl = ('pkg:deb/ubuntu/' + package + '@' + version.replace('+', '%2B') +
                    '?arch=amd64&distro=ubuntu-24.04')
            result['Packages'].append({'ID': identifier, 'Name': package, 'Version': '1.24.2',
                'Release': '1ubuntu4+victron1', 'Identifier': {'PURL': purl}, 'Arch': 'amd64',
                'SrcName': 'gst-plugins-bad1.0', 'SrcVersion': '1.24.2', 'SrcRelease': '1ubuntu4+victron1'})
            result['Vulnerabilities'].append({'VulnerabilityID': 'CVE-2025-3887', 'Status': 'affected',
                'Severity': 'HIGH', 'PkgID': identifier, 'PkgName': package, 'InstalledVersion': version,
                'PkgIdentifier': {'PURL': purl}, 'Layer': {'Digest': proof['platform']['layers'][0]['digest'],
                                                        'DiffID': proof['platform']['diff_ids'][0]}})
        rows = build.assessment_findings(raw, proof, context['artifact_name'])
        hashes = {row['advisory_sha256'] for row in rows if row['vulnerability'] == 'CVE-2025-3887'}
        self.assertEqual(len(hashes), 1)
        policy['gstreamer']['advisory_sha256'] = hashes.pop()
        return raw, proof, evidence, context, policy

    def test_gstreamer_actual_package_reader_and_component_acceptance(self):
        policy = copy.deepcopy(build.SCAN_POLICY)
        path = self.root / 'gstreamer.oci.tar'
        sha, size = image(path, additional=(gstreamer_image_entries(policy),))
        proof = oci.verify(path, sha, size, SOURCE, 'public', build.SENTINEL)
        layout = self.root / 'gstreamer-layout'
        selected = oci.project_scan_input(path, proof, layout, lambda: None)
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            actual = build.scan_file_evidence(layout, selected, proof, lambda: None)
            result = build.assess_components(actual)
        self.assertTrue(result['gstreamer'])
        self.assertNotIn('gstreamer_evidence_invalid', actual['errors'])
        self.assertEqual(actual['components']['gstreamer']['library']['elf_info'],
                         oci.selected_elf_info(selected_elf_bytes()))
        self.assertTrue(all(actual['components']['gstreamer']['packages'][name]['md5sums_sha256']
                            for name in actual['components']['gstreamer']['packages']))
        # The other required components are deliberately missing; this is not
        # whole-image acceptance or a replacement for an actual compiled build.
        self.assertFalse(result['libbpf'])
        self.assertFalse(result['headers'])
        self.assertFalse(result['runc'])

    def test_gstreamer_actual_reader_rejects_changed_plugin_even_with_updated_md5(self):
        policy = copy.deepcopy(build.SCAN_POLICY)
        path = self.root / 'changed-gstreamer.oci.tar'
        sha, size = image(path, additional=(gstreamer_image_entries(policy, changed_plugin=True),))
        proof = oci.verify(path, sha, size, SOURCE, 'public', build.SENTINEL)
        layout = self.root / 'changed-layout'
        selected = oci.project_scan_input(path, proof, layout, lambda: None)
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            actual = build.scan_file_evidence(layout, selected, proof, lambda: None)
            result = build.assess_components(actual)
        self.assertNotIn('gstreamer_evidence_invalid', actual['errors'])
        self.assertFalse(result['gstreamer'])

    def test_gstreamer_two_fixed_packages_preserve_raw_findings(self):
        raw, proof, evidence, context, policy = self.gstreamer_acceptance_fixture()
        before = copy.deepcopy(raw)
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            result = build.scan_acceptance(raw, proof, evidence, context)
        self.assertTrue(result['acceptance_passed'])
        self.assertEqual(result['raw_blocking_findings'], 4)
        self.assertEqual(sum(row['rule_id'] == 'installed_gstreamer_h265_backport'
                             for row in result['assessed_not_affected']), 2)
        self.assertEqual(raw, before)
        self.assertFalse(build.scan_summary(raw, proof)['scan_gate_passed'])

    def test_gstreamer_absence_is_required_even_with_zero_findings(self):
        raw, proof, evidence, context, policy = self.gstreamer_acceptance_fixture()
        for result in raw['Results']:
            result['Vulnerabilities'] = []
        evidence['components'].pop('gstreamer')
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            result = build.scan_acceptance(raw, proof, evidence, context)
        self.assertEqual(result['unresolved_count'], 0)
        self.assertEqual(result['failed_prerequisites'], ['installed_gstreamer_backport_not_verified'])
        self.assertFalse(result['acceptance_passed'])

    def test_gstreamer_old_elf_wrong_arch_and_false_provenance_fail(self):
        raw, proof, evidence, context, policy = self.gstreamer_acceptance_fixture()
        edits = [lambda g: g['library'].update(sha256=policy['gstreamer']['source_manifest']['original_library_sha256']['amd64']),
                 lambda g: g['library']['elf_info'].update(machine=183),
                 lambda g: g['library']['elf_info'].update(soname='other.so'),
                 lambda g: g['provenance'].update(builder_sha256='0' * 64),
                 lambda g: g['provenance'].update(patched_parser_sha256='0' * 64),
                 lambda g: g['provenance'].update(ordinary_parser_allocation_smoke_passed=False),
                 lambda g: g['provenance'].update(schema=True)]
        for edit in edits:
            changed = copy.deepcopy(evidence)
            edit(changed['components']['gstreamer'])
            with self.subTest(edit=edit), mock.patch.object(build, 'SCAN_POLICY', policy):
                result = build.scan_acceptance(raw, proof, changed, context)
            self.assertFalse(result['acceptance_passed'])
            self.assertEqual(result['unresolved_count'], 2)

    def test_gstreamer_unrelated_payload_and_self_declared_baseline_fail(self):
        raw, proof, evidence, context, policy = self.gstreamer_acceptance_fixture()
        name = 'gstreamer1.0-plugins-bad'
        for edit in ('installed', 'original', 'missing-package', 'dependency'):
            changed = copy.deepcopy(evidence)
            component = changed['components']['gstreamer']
            declared = component['provenance']['packages'][name]
            if edit == 'missing-package':
                component['packages'].pop(name)
            elif edit == 'dependency':
                declared['control']['Depends'] = 'libc6 (>= 2.38)'
            else:
                path = next(iter(declared['original_payload']))
                if edit == 'original':
                    declared['original_payload'][path]['sha256'] = '0' * 64
                else:
                    record = component['packages'][name]
                    record['inventory'][path]['sha256'] = '0' * 64
                    record['inventory_sha256'] = build.stable_digest(record['inventory'])
                    declared['installed_payload'][path]['sha256'] = '0' * 64
            with self.subTest(edit=edit), mock.patch.object(build, 'SCAN_POLICY', policy):
                result = build.scan_acceptance(raw, proof, changed, context)
            self.assertFalse(result['acceptance_passed'])
            self.assertIn('installed_gstreamer_backport_not_verified', result['failed_prerequisites'])

    def test_gstreamer_unknown_advisory_or_other_package_is_not_assessed(self):
        raw, proof, evidence, context, policy = self.gstreamer_acceptance_fixture()
        for change in ('advisory', 'id', 'package'):
            value = copy.deepcopy(raw)
            finding = value['Results'][0]['Vulnerabilities'][-1]
            if change == 'advisory':
                finding['Description'] = 'New advisory revision'
            elif change == 'id':
                finding['VulnerabilityID'] = 'CVE-2099-55555'
            else:
                package = value['Results'][0]['Packages'][-1]
                package.update(Name='unreviewed-package', ID='unreviewed-package@' + finding['InstalledVersion'])
                finding.update(PkgName=package['Name'], PkgID=package['ID'])
            with self.subTest(change=change), mock.patch.object(build, 'SCAN_POLICY', policy):
                result = build.scan_acceptance(value, proof, evidence, context)
            self.assertFalse(result['acceptance_passed'])
            self.assertEqual(result['unresolved_count'], 1)

    def test_selected_elf_reads_arch_soname_needed_without_execution(self):
        result = oci.selected_elf_info(selected_elf_bytes())
        self.assertEqual(result, {'class': 64, 'endianness': 'little', 'type': 3, 'machine': 62,
            'soname': 'libgstcodecparsers-1.0.so.0', 'needed': ['libc.so.6']})

    def test_selected_elf_rejects_truncation_arch_tables_and_string_overflow(self):
        edits = [(18, '<H', 183), (32, '<Q', 100000), (56, '<H', 300),
                 (176 + 8, '<Q', 0xffffffffffffffff), (176 + 16 + 8, '<Q', 0xffffffffffffffff),
                 (176 + 32 + 8, '<Q', 5000)]
        for offset, fmt, number in edits:
            value = bytearray(selected_elf_bytes())
            struct.pack_into(fmt, value, offset, number)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                oci.selected_elf_info(value)
        for value in (b'', selected_elf_bytes()[:40], b'x' * 100):
            with self.assertRaises(ValueError):
                oci.selected_elf_info(value)

    def test_selected_elf_is_bound_to_the_actual_layer_file(self):
        data = selected_elf_bytes()
        raw = layer_bytes([(oci.GSTREAMER_LIBRARY, data), ('usr/lib/other.so', b'ordinary file')])
        descriptor = {'mediaType': oci.LAYER, 'digest': 'sha256:' + hashlib.sha256(raw).hexdigest(),
                      'size': len(raw)}
        entries, _, _ = oci.read_effective_layer(io.BytesIO(raw), descriptor, len(raw), lambda: None)
        record = entries[oci.GSTREAMER_LIBRARY]
        self.assertEqual(record['sha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(record['elf_info'], oci.selected_elf_info(data))
        self.assertNotIn('elf_info', entries['usr/lib/other.so'])
        self.assertNotIn('text', record)

    def test_gstreamer_policy_sources_and_both_arch_baselines_are_pinned(self):
        spec = build.SCAN_POLICY['gstreamer']
        self.assertEqual(build.document(build.ROOT / '.github/containers/runner-gstreamer.json'), spec['source_manifest'])
        self.assertEqual(oci.digest_file(build.ROOT / '.github/containers/runner-gstreamer.json'), spec['source_manifest_sha256'])
        self.assertEqual(oci.digest_file(build.ROOT / 'scripts/build_runner_gstreamer.py'), spec['builder_sha256'])
        self.assertEqual(set(spec['baselines']), {'amd64', 'arm64'})
        for baselines in spec['baselines'].values():
            self.assertEqual(set(baselines), {'libgstreamer-plugins-bad1.0-0', 'gstreamer1.0-plugins-bad'})
            for baseline in baselines.values():
                self.assertRegex(baseline['payload_sha256'], r'^[a-f0-9]{64}$')

    def test_gstreamer_selected_text_is_narrow(self):
        for path in ('var/lib/dpkg/info/gstreamer1.0-plugins-bad:amd64.list',
                     'var/lib/dpkg/info/libgstreamer-plugins-bad1.0-0:amd64.md5sums',
                     'usr/local/share/victron-gstreamer/build-provenance.json',
                     'usr/local/share/victron-gstreamer/source-manifest.json'):
            self.assertTrue(oci.evidence_text(path))
        self.assertFalse(oci.evidence_text('usr/local/share/victron-gstreamer/unrelated'))

    def test_kernel_file_selection_preserves_name_and_extension_boundaries(self):
        _, proof, _, _, _ = self.acceptance_fixture()
        selected = ['boot/config', 'lib/modules/example', 'usr/lib/modules/example',
                    'vmlinux', 'usr/share/vmlinuz-6.8', 'usr/share/vmlinux.debug',
                    'module.ko', 'usr/share/module.ko.gz', 'module.ko.xz', 'module.ko.zst']
        unselected = ['usr/include/linux/a.h', 'not-vmlinux', 'usr/share/vmlinuzbackup',
                      'module.ko.txt', 'module.ko.gz.extra', 'module.kong', 'bootleg/file']
        tree = {name: {'type': 'regular'} for name in selected + unselected}
        tree['boot/directory'] = {'type': 'directory'}
        with mock.patch.object(oci, 'effective_files', return_value={'files': tree}):
            evidence = build.scan_file_evidence(None, None, proof, lambda: None)
        self.assertEqual(set(evidence['kernel_paths']), set(selected))

    def test_effective_layer_marks_dpkg_md5_as_nonsecurity(self):
        raw = layer_bytes([('usr/share/example', b'ordinary file')])
        descriptor = {'mediaType': oci.LAYER, 'digest': 'sha256:' + hashlib.sha256(raw).hexdigest(),
                      'size': len(raw)}
        with mock.patch.object(oci.hashlib, 'md5', wraps=hashlib.md5) as md5:
            oci.read_effective_layer(io.BytesIO(raw), descriptor, len(raw), lambda: None)
        md5.assert_called_once_with(usedforsecurity=False)

    def test_acceptance_context_rejects_mixed_image_stage_or_database_identity(self):
        raw, proof, evidence, context, policy = self.acceptance_fixture()
        for key, value in [('source_commit', 'b' * 40), ('stage', 'private'), ('run_attempt', 1),
                           ('databases', {'db/trivy.db': '4' * 64}), ('raw_scan_sha256', 'not-a-hash')]:
            with self.subTest(key=key), mock.patch.object(build, 'SCAN_POLICY', policy), self.assertRaises(ValueError):
                build.scan_acceptance(raw, proof, evidence, {**context, key: value})
        evidence['binding']['config_digest'] = 'sha256:' + '0' * 64
        with self.assertRaisesRegex(ValueError, 'binding differs'):
            build.scan_acceptance(raw, proof, evidence, context)

    def follow_dec13_reassessment(self, identifier, previous):
        rows = {row['id']: row for row in build.document(
            build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_12_13_REBIND.json')['records']}
        if identifier not in rows:
            return previous
        self.assertEqual(rows[identifier]['previous_advisory_sha256'], previous)
        return rows[identifier]['current_advisory_sha256']

    def follow_nov28_metadata_reassessment(self, identifier, previous):
        rows = {row['id']: row for row in build.document(
            build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_28_METADATA.json')['records']}
        if identifier not in rows:
            return self.follow_dec13_reassessment(identifier, previous)
        self.assertEqual(rows[identifier]['previous_advisory_sha256'], previous)
        return self.follow_dec13_reassessment(
            identifier, rows[identifier]['current_advisory_sha256'])

    def follow_nov28_reassessment(self, identifier, previous):
        rows = {row['id']: row for row in build.document(
            build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_28.json')['records']}
        if identifier not in rows:
            return previous
        self.assertEqual(rows[identifier]['previous_advisory_sha256'], previous)
        return self.follow_nov28_metadata_reassessment(
            identifier, rows[identifier]['current_advisory_sha256'])

    def follow_nov4_reassessment(self, identifier, previous):
        rows = {row['id']: row for row in build.document(
            build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_04.json')['records']}
        if identifier in rows:
            self.assertEqual(rows[identifier]['previous_advisory_sha256'], previous)
            previous = rows[identifier]['current_advisory_sha256']
        return self.follow_nov28_reassessment(identifier, previous)

    def test_policy_is_bound_to_public_rationales_and_backport_source(self):
        path = build.ROOT / 'docs/RUNNER_SCAN_APPLICABILITY.json'
        self.assertEqual(oci.digest_file(path), build.SCAN_POLICY['source_evidence']['public_rationale_document_sha256'])
        review = json.loads(path.read_text())
        rows = {row['id']: row for row in review['records']}
        retired = {row['id'] for row in review['records'] if row.get('target') == 'usr/local/bin/runc'}
        self.assertEqual(retired, {'CVE-2026-46600', 'CVE-2026-78669'})
        backport = {row['id'] for row in review['records']
                    if row.get('component') == 'GStreamer H.265 codec parsers (distro backport)'}
        self.assertTrue(backport <= {build.SCAN_POLICY['gstreamer']['advisory']})
        self.assertFalse(backport & set(build.SCAN_POLICY['advisories']))
        for identifier in backport:
            self.assertEqual(rows[identifier]['advisory_content_sha256'],
                             build.SCAN_POLICY['gstreamer']['advisory_sha256'])
        self.assertEqual(set(rows) - retired - backport, set(build.SCAN_POLICY['advisories']))
        self.assertFalse((retired | backport) & set(build.SCAN_POLICY['advisories']))
        for identifier, (_, digest, rule) in build.SCAN_POLICY['advisories'].items():
            self.assertEqual(rows[identifier]['advisory_content_sha256'], digest)
            self.assertEqual(rows[identifier]['rule_id'], rule)
            self.assertTrue(rows[identifier]['rationale'])
            self.assertTrue(rows[identifier]['source_document']['url'].startswith('https://'))
        self.assertNotIn('/Users/', path.read_text())
        self.assertEqual(oci.digest_file(build.ROOT / '.github/containers/runner-libbpf.json'),
                         build.SCAN_POLICY['libbpf']['source_manifest_sha256'])
        self.assertEqual(build.document(build.ROOT / '.github/containers/runner-libbpf.json'),
                         build.SCAN_POLICY['libbpf']['source_manifest'])

    def test_advisory_reassessment_manifest_preserves_component_and_rule_binding(self):
        path = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_10_27.json'
        review = build.document(path)
        self.assertEqual(review['schema'], 1)
        records = review['records']
        latest = {row['id']: row for row in build.document(
            build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_10_29.json')['records']}
        amazon = {row['id']: row for row in build.document(
            build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_10_29_AMAZON.json')['records']}
        november = {row['id']: row for row in build.document(
            build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_02.json')['records']}
        self.assertEqual(len(records), 51)
        self.assertEqual(len({record['id'] for record in records}), len(records))
        self.assertEqual(sum(len(record['packages']) for record in records), 52)
        applicability = {row['id']: row for row in
                         build.document(build.ROOT / 'docs/RUNNER_SCAN_APPLICABILITY.json')['records']}
        for record in records:
            with self.subTest(advisory=record['id']):
                self.assertNotEqual(record['previous_advisory_sha256'], record['current_advisory_sha256'])
                self.assertTrue(record['changes'])
                self.assertTrue(record['unchanged_applicability_basis'])
                current_hash = record['current_advisory_sha256']
                for later in (latest, amazon, november):
                    if record['id'] in later:
                        next_record = later[record['id']]
                        self.assertEqual(next_record['previous_advisory_sha256'], current_hash)
                        current_hash = next_record['current_advisory_sha256']
                current_hash = self.follow_nov4_reassessment(record['id'], current_hash)
                if record['component'] == 'gstreamer':
                    self.assertEqual(record['id'], build.SCAN_POLICY['gstreamer']['advisory'])
                    self.assertEqual(current_hash, build.SCAN_POLICY['gstreamer']['advisory_sha256'])
                    self.assertEqual(record['rule_id'], 'installed_gstreamer_h265_backport')
                elif record['component'] == 'runc':
                    self.assertNotIn(record['id'], build.SCAN_POLICY['advisories'])
                    historical = next(row for row in build.document(
                        build.ROOT / 'docs/RUNNER_SCAN_APPLICABILITY.json')['records'] if row['id'] == record['id'])
                    self.assertEqual(current_hash, historical['advisory_content_sha256'])
                else:
                    self.assertEqual(build.SCAN_POLICY['advisories'][record['id']],
                                     [record['component'], current_hash, record['rule_id']])
                    # A review records the package version it actually reviewed; a later
                    # identity re-pin changes the policy pin, not that historical record.
                    self.assertEqual([entry.partition('@')[0] for entry in record['packages']],
                                     [build.SCAN_POLICY['identities'][record['component']]['package']])
                    rationale = applicability[record['id']]
                    self.assertEqual(record['unchanged_applicability_basis'], rationale['rationale'])
                    self.assertIn(rationale['source_document']['url'], record['source_documents'])
                    self.assertEqual(record.get('supplemental_review'), rationale.get('supplemental_review'))
        self.assertNotIn('/Users/', path.read_text())

    def test_oct29_advisory_reassessment_preserves_the_historical_hash_chain(self):
        path = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_10_29.json'
        review = build.document(path)
        amazon = build.document(build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_10_29_AMAZON.json')
        self.assertEqual(amazon['previous_review'],
                         {'document': path.name, 'sha256': oci.digest_file(path)})
        following = {row['id']: row for row in amazon['records']}
        november = {row['id']: row for row in build.document(
            build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_02.json')['records']}
        records = review['records']
        self.assertEqual(len(records), 36)
        self.assertEqual(len({r['id'] for r in records}), 36)
        self.assertEqual(sum(len(r['packages']) for r in records), 37)
        self.assertEqual(review['original_workflow_result'],
                         'failure at final applicability gate; preserved unchanged')
        self.assertEqual(len([r for r in records if 'cvss_review' in r]), 4)
        for record in records:
            with self.subTest(advisory=record['id']):
                self.assertNotEqual(record['previous_advisory_sha256'], record['current_advisory_sha256'])
                self.assertTrue(record['changes'])
                self.assertTrue(record['unchanged_applicability_basis'])
                self.assertTrue(record['source_documents'])
                current_hash = record['current_advisory_sha256']
                if record['id'] in following:
                    next_record = following[record['id']]
                    self.assertEqual(next_record['previous_advisory_sha256'], current_hash)
                    current_hash = next_record['current_advisory_sha256']
                if record['id'] in november:
                    next_record = november[record['id']]
                    self.assertEqual(next_record['previous_advisory_sha256'], current_hash)
                    current_hash = next_record['current_advisory_sha256']
                current_hash = self.follow_nov4_reassessment(record['id'], current_hash)
                if record['component'] == 'gstreamer':
                    self.assertEqual(current_hash, build.SCAN_POLICY['gstreamer']['advisory_sha256'])
                elif record['component'] == 'runc':
                    self.assertNotIn(record['id'], build.SCAN_POLICY['advisories'])
                    historical = next(row for row in build.document(
                        build.ROOT / 'docs/RUNNER_SCAN_APPLICABILITY.json')['records'] if row['id'] == record['id'])
                    self.assertEqual(current_hash, historical['advisory_content_sha256'])
                else:
                    self.assertEqual(build.SCAN_POLICY['advisories'][record['id']],
                                     [record['component'], current_hash, record['rule_id']])
        self.assertNotIn('/Users/', path.read_text())

    def test_amazon_reassessment_binds_only_the_reviewed_blocking_metadata(self):
        path = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_10_29_AMAZON.json'
        review = build.document(path)
        applicability = build.document(build.ROOT / 'docs/RUNNER_SCAN_APPLICABILITY.json')
        november_path = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_02.json'
        november_review = build.document(november_path)
        self.assertEqual(november_review['previous_review'],
                         {'document': path.name, 'sha256': oci.digest_file(path)})
        self.assertEqual(applicability['latest_advisory_reassessment'],
                         {'document': 'RUNNER_ADVISORY_REVIEW_2026_12_13_METADATA.json',
                          'sha256': oci.digest_file(
                              build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_12_13_METADATA.json')})
        november = {row['id']: row for row in november_review['records']}
        records = review['records']
        self.assertEqual(len(records), 31)
        self.assertEqual(len({record['id'] for record in records}), 31)
        self.assertEqual(review['comparison']['blocking_metadata_deltas'], 31)
        self.assertEqual(review['comparison']['added_or_removed_identities'], 0)
        self.assertEqual(review['original_native_result'],
                         'failure with 31 unresolved advisory fingerprints; preserved unchanged')
        self.assertEqual(sum(r['rule_id'] == 'kernel_code_absent_from_header_payload' for r in records), 30)
        special = [r for r in records if r['rule_id'] == 'headers_with_separately_repaired_libbpf']
        self.assertEqual([r['id'] for r in special], ['CVE-2026-98626'])
        for record in records:
            with self.subTest(advisory=record['id']):
                self.assertEqual(record['changes'],
                                 [{'path': '/VendorSeverity/amazon', 'before_present': False, 'after': 3}])
                self.assertNotIn('amazon', record['previous_vendor_severity'])
                self.assertEqual(record['current_vendor_severity'],
                                 {**record['previous_vendor_severity'], 'amazon': 3})
                self.assertTrue(record['all_other_advisory_fields_typed_equal'])
                self.assertEqual(record['current_cna_sha256'], record['prior_cna_sha256'])
                self.assertNotEqual(record['previous_advisory_sha256'], record['current_advisory_sha256'])
                current_hash = record['current_advisory_sha256']
                if record['id'] in november:
                    next_record = november[record['id']]
                    self.assertEqual(next_record['previous_advisory_sha256'], current_hash)
                    current_hash = next_record['current_advisory_sha256']
                current_hash = self.follow_nov4_reassessment(record['id'], current_hash)
                self.assertEqual(build.SCAN_POLICY['advisories'][record['id']],
                                 [record['component'], current_hash, record['rule_id']])
        self.assertNotIn('/Users/', path.read_text())
        self.assertNotIn('/home/', path.read_text())

    def test_november_reassessment_keeps_exact_advisory_and_component_scope(self):
        path = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_02.json'
        review = build.document(path)
        rows = review['records']
        self.assertEqual(len(rows), 211)
        self.assertEqual(len({row['id'] for row in rows}), 211)
        self.assertEqual(sum(len(row['packages']) for row in rows), 212)
        self.assertEqual(review['original_workflow_result'],
                         'failure at final applicability gate; preserved unchanged')
        self.assertEqual(sum('cvss_review' in row for row in rows), 28)
        self.assertEqual(sum('title_review' in row for row in rows), 5)
        for row in rows:
            with self.subTest(advisory=row['id']):
                self.assertNotEqual(row['previous_advisory_sha256'], row['current_advisory_sha256'])
                self.assertTrue(row['all_other_advisory_fields_typed_equal'])
                self.assertTrue(row['unchanged_applicability_basis'])
                self.assertTrue(row['source_documents'])
                current_hash = self.follow_nov4_reassessment(row['id'], row['current_advisory_sha256'])
                if row['component'] == 'gstreamer':
                    self.assertEqual(current_hash, build.SCAN_POLICY['gstreamer']['advisory_sha256'])
                elif row['component'] == 'runc':
                    self.assertNotIn(row['id'], build.SCAN_POLICY['advisories'])
                    historical = next(r for r in build.document(
                        build.ROOT / 'docs/RUNNER_SCAN_APPLICABILITY.json')['records'] if r['id'] == row['id'])
                    self.assertEqual(current_hash, historical['advisory_content_sha256'])
                else:
                    self.assertEqual(build.SCAN_POLICY['advisories'][row['id']],
                                     [row['component'], current_hash, row['rule_id']])
                if row['component'] == 'headers':
                    self.assertTrue(row['program_files_unchanged'])
                    self.assertTrue(row['description_matches_current_cna'])
                    self.assertTrue(row['program_files'])
                self.assertTrue(row['changes'])
                self.assertLessEqual({change['path'].split('/')[1] for change in row['changes']},
                                     {'References', 'LastModifiedDate', 'VendorSeverity', 'CVSS', 'Title'})
        self.assertNotIn('/Users/', path.read_text())
        self.assertNotIn('/home/', path.read_text())

    def test_nov4_reassessment_binds_exact_scope_and_keeps_dotnet_unresolved(self):
        review = build.document(build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_04.json')
        previous = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_02.json'
        self.assertEqual(review['previous_review'], {'document': previous.name, 'sha256': oci.digest_file(previous)})
        rows = review['records']
        self.assertEqual(len(rows), 275)
        self.assertEqual(len({row['id'] for row in rows}), 275)
        self.assertEqual(sum(len(row['packages']) for row in rows), 276)
        self.assertEqual(sum('current_primary_source' in row for row in rows), 9)
        self.assertEqual(sum('cvss_review' in row for row in rows), 7)
        self.assertNotIn('GHSA-p3jp-9v83-76w9', build.SCAN_POLICY['advisories'])
        for row in rows:
            with self.subTest(advisory=row['id']):
                self.assertNotEqual(row['previous_advisory_sha256'], row['current_advisory_sha256'])
                self.assertTrue(row['all_other_advisory_fields_typed_equal'])
                self.assertTrue(row['changes'])
                self.assertTrue(row['unchanged_applicability_basis'])
                self.assertTrue(row['source_documents'])
                if row['component'] == 'gstreamer':
                    self.assertEqual(row['id'], build.SCAN_POLICY['gstreamer']['advisory'])
                    self.assertEqual(self.follow_nov28_reassessment(
                        row['id'], row['current_advisory_sha256']),
                        build.SCAN_POLICY['gstreamer']['advisory_sha256'])
                else:
                    self.assertEqual(build.SCAN_POLICY['advisories'][row['id']],
                                     [row['component'], self.follow_nov28_reassessment(
                                         row['id'], row['current_advisory_sha256']), row['rule_id']])
                if 'primary_comparison' in row:
                    self.assertTrue(all(row['primary_comparison'].values()))
        critical = next(row for row in rows if row['id'] == 'CVE-2026-98432')
        self.assertIn({'path': '/Severity', 'before_present': True, 'after_present': True,
                       'before': 'HIGH', 'after': 'CRITICAL'}, critical['changes'])
        self.assertTrue(critical['severity_review'])

    def test_nov28_reassessment_adds_new_kernel_advisories_and_rebaselines_the_rest(self):
        path = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_28.json'
        review = build.document(path)
        previous = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_04.json'
        self.assertEqual(review['previous_review'], {'document': previous.name,
                                                     'sha256': oci.digest_file(previous)})
        self.assertEqual(review['original_workflow_result'],
                         'failure at final applicability gate; preserved unchanged')
        rows = review['records']
        self.assertEqual(len(rows), 186)
        self.assertEqual(len({row['id'] for row in rows}), 186)
        self.assertEqual(sum('new_advisory' in row for row in rows), 130)
        self.assertEqual(sum(bool(row.get('changes')) for row in rows), 28)
        self.assertEqual(sum(row.get('rebaseline') is True for row in rows), 38)
        self.assertEqual(sum(row.get('prior_projection_available') is False for row in rows), 28)
        self.assertEqual(review['comparison']['new_header_advisories'], 130)
        self.assertEqual(review['comparison']['rewritten_header_advisories'], 55)
        self.assertEqual(review['comparison']['identity_only_header_advisories'], 13)
        self.assertEqual(review['replay']['assessed_by_this_review'], 200)
        self.assertEqual(review['replay']['remaining_unresolved'], 6)
        for row in rows:
            with self.subTest(advisory=row['id']):
                self.assertTrue(row['source_documents'])
                if row['component'] == 'gstreamer':
                    self.assertEqual(row['id'], build.SCAN_POLICY['gstreamer']['advisory'])
                    self.assertEqual(self.follow_nov28_metadata_reassessment(
                        row['id'], row['current_advisory_sha256']),
                        build.SCAN_POLICY['gstreamer']['advisory_sha256'])
                    self.assertTrue(row['all_other_advisory_fields_typed_equal'])
                    continue
                self.assertEqual(build.SCAN_POLICY['advisories'][row['id']],
                                 [row['component'], self.follow_nov28_metadata_reassessment(
                                     row['id'], row['current_advisory_sha256']), row['rule_id']])
                self.assertEqual(row['packages'], ['linux-libc-dev@6.8.0-151.151'])
                if row.get('new_advisory'):
                    self.assertNotIn('previous_advisory_sha256', row)
                    self.assertTrue(row['applicability_basis'])
                    self.assertTrue(row['program_files'])
                    self.assertTrue(row['program_files_absent_from_payload'])
                else:
                    self.assertNotEqual(row['previous_advisory_sha256'],
                                        row['current_advisory_sha256'])
                    self.assertTrue(row['unchanged_applicability_basis'])
                    self.assertTrue(row['changes'] or row['rebaseline'])
        verified = [row for row in rows if 'applicability_verification' in row]
        self.assertEqual(len(verified), 38)
        self.assertEqual(sum(row['applicability_verification']['rationale_status'] ==
                             'reused_after_description_review' for row in verified), 11)
        for row in verified:
            with self.subTest(advisory=row['id']):
                verification = row['applicability_verification']
                self.assertTrue(row['rebaseline'])
                self.assertTrue(verification['program_files_unchanged'])
                self.assertTrue(verification['program_files_absent_from_payload'])
                self.assertTrue(verification['scanner_description_matches_current_cna'])
                self.assertIn(verification['rationale_status'],
                              {'verified_unchanged', 'reused_after_description_review'})
                self.assertEqual(verification['source_document_unchanged'],
                                 verification['source_document_sha256_before'] ==
                                 verification['source_document_sha256_after'])
                if not verification['source_document_unchanged']:
                    self.assertTrue(verification['verification_note'])
                    self.assertTrue(verification['source_document_url_checked'].startswith('https://'))
        self.assertNotIn('/Users/', path.read_text())

    def test_nov28_metadata_reassessment_rebinds_only_metadata_changes(self):
        path = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_28_METADATA.json'
        review = build.document(path)
        previous = build.ROOT / 'docs/RUNNER_ADVISORY_REVIEW_2026_11_28.json'
        self.assertEqual(review['previous_review'],
                         {'document': previous.name, 'sha256': oci.digest_file(previous)})
        self.assertEqual(review['source_commit'],
                         '833ce0003fb0fe0e058e82af6465e6b7c48834ff')
        self.assertEqual(review['run_id'], 46190053111)
        self.assertEqual(review['run_attempt'], 1)
        comparison = review['comparison']
        self.assertEqual(comparison['blocking_findings_in_current_run'], 200)
        self.assertEqual(comparison['unresolved_advisory_identities'], 13)
        self.assertEqual(comparison['metadata_only_changes'], 12)
        self.assertEqual(comparison['stored_fingerprint_never_observed'], 1)
        self.assertEqual(comparison['cve_documents_unchanged'], 11)
        self.assertTrue(comparison['description_title_cvss_severity_unchanged'])
        self.assertEqual(comparison['references_only'] + comparison['vendor_severity_only'] +
                         comparison['references_and_vendor_severity'] +
                         comparison['gstreamer_references_only'], 11)
        rows = review['records']
        self.assertEqual(len(rows), 12)
        self.assertEqual(len({row['id'] for row in rows}), 12)
        prior = {row['id']: row for row in build.document(previous)['records']}
        applicability = {row['id']: row for row in build.document(
            build.ROOT / 'docs/RUNNER_SCAN_APPLICABILITY.json')['records']}
        for row in rows:
            with self.subTest(advisory=row['id']):
                self.assertNotEqual(row['previous_advisory_sha256'],
                                    row['current_advisory_sha256'])
                self.assertEqual(row['previous_advisory_sha256'],
                                 prior[row['id']]['current_advisory_sha256'])
                if row['component'] == 'gstreamer':
                    self.assertEqual(
                        self.follow_dec13_reassessment(row['id'], row['current_advisory_sha256']),
                        build.SCAN_POLICY['gstreamer']['advisory_sha256'])
                else:
                    self.assertEqual(
                        self.follow_dec13_reassessment(row['id'], row['current_advisory_sha256']),
                        applicability[row['id']]['advisory_content_sha256'])
                self.assertTrue(row['source_documents'])
                self.assertTrue(row['unchanged_applicability_basis'])
                if row['component'] == 'gstreamer':
                    self.assertEqual(row['id'], build.SCAN_POLICY['gstreamer']['advisory'])
                    self.assertEqual(
                        self.follow_dec13_reassessment(row['id'], row['current_advisory_sha256']),
                        build.SCAN_POLICY['gstreamer']['advisory_sha256'])
                else:
                    self.assertEqual(build.SCAN_POLICY['advisories'][row['id']],
                                     [row['component'],
                                      self.follow_dec13_reassessment(row['id'], row['current_advisory_sha256']),
                                      row['rule_id']])
        self.assertNotIn('/Users/', path.read_text())

    def test_reviewed_headers_and_backports_do_not_exempt_new_dotnet_findings(self):
        raw, proof, evidence, context, policy = self.gstreamer_acceptance_fixture()
        package = 'Microsoft.NETCore.App.Runtime.linux-x64'
        identifier = package + '@8.0.32'
        purl = 'pkg:nuget/' + identifier
        for target in ('Runner.Listener', 'Runner.PluginHost', 'Runner.Plugins', 'Runner.Sdk', 'Runner.Worker'):
            raw['Results'].append({'Class': 'lang-pkgs', 'Type': 'dotnet-core',
                'Target': 'home/runner/bin/' + target + '.deps.json',
                'Packages': [{'ID': identifier, 'Name': package, 'Version': '8.0.32', 'Identifier': {'PURL': purl}}],
                'Vulnerabilities': [{'VulnerabilityID': 'GHSA-p3jp-9v83-76w9', 'Severity': 'HIGH',
                    'PkgID': identifier, 'PkgName': package, 'InstalledVersion': '8.0.32',
                    'FixedVersion': '8.0.33', 'PkgIdentifier': {'PURL': purl},
                    'Layer': {'Digest': proof['platform']['layers'][0]['digest'],
                              'DiffID': proof['platform']['diff_ids'][0]}}]})
        before = copy.deepcopy(raw)
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            result = build.scan_acceptance(raw, proof, evidence, context)
        self.assertEqual(raw, before)
        self.assertEqual(result['raw_blocking_findings'], 9)
        self.assertEqual(len(result['assessed_not_affected']), 4)
        self.assertEqual(result['unresolved_count'], 5)
        self.assertEqual({row['vulnerability'] for row in result['unresolved_findings']}, {'GHSA-p3jp-9v83-76w9'})
        self.assertEqual({row['reason'] for row in result['unresolved_findings']}, {'unreviewed_advisory'})
        self.assertFalse(result['acceptance_passed'])

    def test_reviewed_vendor_addition_does_not_normalize_old_or_future_metadata(self):
        raw, proof, evidence, context, policy = self.acceptance_fixture()
        raw['Results'][0]['Vulnerabilities'][0]['VendorSeverity'] = {'ubuntu': 3}
        row = build.assessment_findings(raw, proof, context['artifact_name'])[0]
        policy['advisories'][row['vulnerability']][1] = row['advisory_sha256']
        updated = copy.deepcopy(raw)
        updated['Results'][0]['Vulnerabilities'][0]['VendorSeverity']['amazon'] = 3
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            self.assertTrue(build.scan_acceptance(raw, proof, evidence, context)['acceptance_passed'])
            self.assertFalse(build.scan_acceptance(updated, proof, evidence, context)['acceptance_passed'])
        row = build.assessment_findings(updated, proof, context['artifact_name'])[0]
        policy['advisories'][row['vulnerability']][1] = row['advisory_sha256']
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            self.assertTrue(build.scan_acceptance(updated, proof, evidence, context)['acceptance_passed'])
            self.assertFalse(build.scan_acceptance(raw, proof, evidence, context)['acceptance_passed'])
            for edit in ({'VendorSeverity': {'ubuntu': 3, 'amazon': 4}},
                         {'Description': 'Changed affected behavior'},
                         {'FutureAdvisoryField': {'changed': True}}):
                changed = copy.deepcopy(updated)
                changed['Results'][0]['Vulnerabilities'][0].update(edit)
                self.assertFalse(build.scan_acceptance(changed, proof, evidence, context)['acceptance_passed'])
            broken = copy.deepcopy(evidence)
            broken['components']['libbpf']['library']['sha256'] = policy['libbpf']['unpatched_library_sha256']
            self.assertFalse(build.scan_acceptance(updated, proof, broken, context)['acceptance_passed'])

    def test_database_absence_does_not_disable_unreviewed_analyzers(self):
        raw, proof, _, context, _ = self.acceptance_fixture()
        raw['Results'].append({'Type': 'jar', 'Class': 'lang-pkgs', 'Packages': [{'Name': 'fixture'}]})
        with self.assertRaisesRegex(ValueError, 'Java database absence'):
            build.validate_scan_context(raw, proof, context)
        context['databases'].update({'java-db/trivy-java.db': '6' * 64, 'java-db/metadata.json': '7' * 64})
        build.validate_scan_context(raw, proof, context)

    def test_database_custody_preserves_original_bytes_and_rejects_partial_java(self):
        cache, output = self.root / 'cache', self.root / 'output'
        (cache / 'db').mkdir(parents=True)
        output.mkdir()
        (cache / 'db/trivy.db').write_bytes(b'synthetic db')
        metadata = b'{ "Version": 2 }\n'
        (cache / 'db/metadata.json').write_bytes(metadata)
        result = build.retain_scan_databases(cache, output, lambda: None)
        self.assertEqual((output / 'scan-database.json').read_bytes(), metadata)
        self.assertEqual(result['db/metadata.json'], hashlib.sha256(metadata).hexdigest())
        (cache / 'java-db').mkdir()
        (cache / 'java-db/trivy-java.db').write_bytes(b'synthetic java db')
        (output / 'scan-database.json').unlink()
        with self.assertRaises(FileNotFoundError):
            build.retain_scan_databases(cache, output, lambda: None)

    def test_scanner_uses_readonly_runtime_directory_and_preserves_full_findings(self):
        for stage in ('public', 'private'):
            with self.subTest(stage=stage):
                work, output = self.root / (stage + '-work'), self.root / stage
                work.mkdir()
                output.mkdir()
                path = output / 'image.oci.tar'
                sha, size = image(path, stage=stage, artifact_attestation=True, attestation_first=True)
                proof = oci.verify(path, sha, size, SOURCE, stage, build.SENTINEL)
                record = {'archive_sha256': sha, 'source_commit': SOURCE,
                          'run_id': '123', 'run_attempt': '1', 'stage': stage}
                sup = mock.Mock()
                def scan(command, **kwargs):
                    self.assertEqual(command[command.index('--input') + 1], '/input/image')
                    self.assertIn('type=bind,source=' + str(work / 'scan-layout') + ',target=/input/image,readonly', command)
                    for flag, value in [('--cpus', '2'), ('--memory', '4g'), ('--memory-swap', '4g'),
                                        ('--scanners', 'vuln'), ('--pkg-types', 'os,library'),
                                        ('--ignorefile', '/dev/null'), ('--exit-code', '0')]:
                        self.assertEqual(command[command.index(flag) + 1], value)
                    self.assertIn('--list-all-pkgs', command)
                    report = self.assessment_report(proof)
                    report['ArtifactName'] = '/input/image'
                    report['Results'][0]['Target'] = '/input/image (ubuntu 24.04)'
                    (work / 'scan-output/scan.json').write_text(json.dumps(report))
                    (work / 'scan-cache/db').mkdir()
                    (work / 'scan-cache/db/metadata.json').write_text('{"Version":2}')
                    (work / 'scan-cache/db/trivy.db').write_bytes(b'synthetic database')
                sup.run.side_effect = scan
                def cleanup(*args):
                    record.update(scanner_state={'ExitCode': 0, 'Running': False}, scanner_removed=True)
                with mock.patch.object(build, 'remove_scanner', side_effect=cleanup):
                    build.run_scan(sup, build.document(build.MANIFEST), work, output, 'owned', proof, record)
                self.assertTrue(record['scan_completed'])
                self.assertFalse(record['scan_gate_passed'])
                self.assertFalse(record['scan_acceptance_passed'])
                self.assertEqual((output / 'scan-database.json').read_bytes(), b'{"Version":2}')
                accepted = build.check_scan_acceptance(output, record, proof, build.document(build.MANIFEST))
                self.assertEqual(accepted['unresolved_count'], 2)
                self.assertIn('installed_libbpf_backport_not_verified', accepted['failed_prerequisites'])
                forged = copy.deepcopy(accepted)
                forged['acceptance_passed'] = True
                (output / 'scan-acceptance.json').write_text(json.dumps(forged))
                record['scan_acceptance_sha256'] = oci.digest_file(output / 'scan-acceptance.json')
                record['scan_acceptance_passed'] = True
                with self.assertRaisesRegex(ValueError, 'acceptance changed'):
                    build.check_scan_acceptance(output, record, proof, build.document(build.MANIFEST))
                self.assertEqual(oci.digest_file(path), sha)
                self.assertFalse((work / 'scan-layout').exists())
                build.check_scan_receipt(output, record, proof)
                altered = json.loads((output / 'scan-input.json').read_text())
                altered['config']['digest'] = 'sha256:' + '4' * 64
                (output / 'scan-input.json').write_text(json.dumps(altered))
                record['scan_input_sha256'] = oci.digest_file(output / 'scan-input.json')
                with self.assertRaisesRegex(ValueError, 'configuration or layers'):
                    build.check_scan_receipt(output, record, proof)

    def test_parent_from_different_attempt_is_rejected_before_image_use(self):
        parent = self.root / 'parent'
        parent.mkdir()
        identity = {'source_commit': SOURCE, 'run_id': '1', 'run_attempt': '2', 'repository': 'example/public'}
        (parent / 'build-receipt.json').write_text(json.dumps({**identity, 'run_attempt': '1'}))
        with self.assertRaisesRegex(ValueError, 'source/run/attempt'):
            build.validate_parent(parent, identity, build.document(build.MANIFEST))

    def test_optimized_python_keeps_validation(self):
        result = subprocess.run([sys.executable, '-O', '-c',
            'from scripts.runner_image_oci import config_contract; config_contract({},"a"*40,"public")'],
            cwd=build.ROOT, capture_output=True)
        self.assertNotEqual(result.returncode, 0)

    def header_class_row(self, paths=(), inline=False, kernel=True, package='linux-libc-dev',
                         vulnerability='CVE-2099-0001'):
        identity = build.SCAN_POLICY['identities']['headers']
        return {'target': '/input (ubuntu 24.04)', 'package': package, 'version': identity['version'],
                'source_package': identity['source_package'], 'status': 'affected',
                'fixed_version': None, 'vulnerability': vulnerability, 'severity': 'HIGH',
                'advisory_paths': list(paths), 'advisory_inline': inline, 'advisory_kernel': kernel,
                'layer': {'Digest': 'sha256:' + '1' * 64, 'DiffID': 'sha256:' + '2' * 64}}

    def header_class_evidence(self):
        return {'components': {'headers': {'inventory': {
            'usr/include/linux/fixture.h': {'type': 'regular'}, 'usr/lib/test': {'type': 'directory'}}}},
            'kernel_paths': {}, 'perf_paths': {}}

    def assess_class(self, row):
        return build.reviewed_policy_finding(row, {'artifact_name': '/input'},
                                             {'headers': True}, self.header_class_evidence())

    def test_header_class_rule_blocks_an_advisory_naming_an_installed_header(self):
        for text in ('include/uapi/linux/fixture.h', 'a/include/uapi/linux/fixture.h',
                     'usr/include/linux/fixture.h'):
            with self.subTest(path=text):
                paths = build.kernel_source_paths('--- a/fix.c\n' + text + '\n')
                self.assertTrue(paths)
                outcome = self.assess_class(self.header_class_row(paths=paths))
                self.assertNotIn('rule_id', outcome)
                self.assertEqual(outcome['reason'], 'advisory_names_installed_header')

    def test_header_class_rule_blocks_an_advisory_mentioning_header_inline_code(self):
        outcome = self.assess_class(self.header_class_row(paths=[], inline=True))
        self.assertNotIn('rule_id', outcome)
        self.assertEqual(outcome['reason'], 'advisory_mentions_header_inline_code')

    def test_header_class_rule_resolves_only_non_installed_kernel_paths(self):
        outcome = self.assess_class(self.header_class_row(
            paths=['net/netfilter/nf_tables_api.c', 'fs/ceph/super.c', 'include/linux/internal_only.h']))
        self.assertEqual(outcome['rule_id'], build.HEADERS_CLASS_RULE)

    def test_header_class_rule_leaves_an_unknown_cve_unreviewed(self):
        outcome = self.assess_class(self.header_class_row(
            paths=[], inline=False, kernel=False, vulnerability='CVE-2099-99999'))
        self.assertNotIn('rule_id', outcome)
        self.assertEqual(outcome['reason'], 'unreviewed_advisory')

    def test_gstreamer_reassessment_resolves_only_the_recorded_digest(self):
        raw, proof, evidence, context, policy = self.gstreamer_acceptance_fixture()
        new, old = policy['gstreamer']['advisory_sha256'], '0' * 64
        policy['gstreamer']['advisory_sha256'] = old
        policy['gstreamer']['reassessments'] = [{
            'previous_advisory_sha256': old, 'current_advisory_sha256': new,
            'cna_file_sha256': 'd8f3a2ce' + '0' * 56, 'changed': 'references only: recorded'}]
        with mock.patch.object(build, 'SCAN_POLICY', policy):
            result = build.scan_acceptance(raw, proof, evidence, context)
            self.assertTrue(result['acceptance_passed'])
            self.assertEqual(sum(r['vulnerability'] == 'CVE-2025-3887'
                                 for r in result['assessed_not_affected']), 2)
            without = {**policy, 'gstreamer': {**policy['gstreamer'], 'reassessments': []}}
            with mock.patch.object(build, 'SCAN_POLICY', without):
                self.assertFalse(build.scan_acceptance(raw, proof, evidence, context)['acceptance_passed'])
            changed = copy.deepcopy(raw)
            for finding in changed['Results'][0]['Vulnerabilities']:
                if finding['VulnerabilityID'] == 'CVE-2025-3887':
                    finding['References'] = ['https://example.invalid/unexplained']
            self.assertFalse(build.scan_acceptance(changed, proof, evidence, context)['acceptance_passed'])

    def test_bundled_npm_tar_class_is_default_deny(self):
        record = build.SCAN_POLICY['bundled_npm_tar']
        path = record['package_path'] + '/package.json'
        def tar_row(cve, fixed='8.0.0', version='7.5.24', target='Node.js'):
            return {'package': 'tar', 'version': version, 'target': target, 'package_path': path,
                    'vulnerability': cve, 'fixed_version': fixed, 'severity': 'HIGH', 'status': 'fixed'}
        for cve, fixed in record['advisories'].items():
            with self.subTest(cve=cve):
                self.assertEqual(build.bundled_npm_tar_finding(tar_row(cve, fixed))['rule_id'],
                                 record['rule_id'])
        unknown = tar_row('CVE-2099-0002')
        self.assertIsNone(build.bundled_npm_tar_finding(unknown))
        self.assertEqual(build.reviewed_policy_finding(
            unknown, {'artifact_name': '/x'}, {}, {'components': {}})['reason'], 'unreviewed_advisory')
        cve = next(iter(record['advisories']))
        self.assertEqual(build.bundled_npm_tar_finding(tar_row(cve, '7.5.99'))['reason'],
                         'bundled_tar_fix_changed')
        self.assertIsNone(build.bundled_npm_tar_finding(
            tar_row(cve, record['advisories'][cve], version='8.0.2')))

    def test_bundled_npm_tar_record_tracks_the_pinned_npm(self):
        record = build.SCAN_POLICY['bundled_npm_tar']
        npm = build.document(build.ROOT / '.github/containers/runner-npm.json')['npm']['version']
        self.assertEqual(record['npm_version'], npm)
        self.assertEqual(record['npm_bundled_tar'], '7.5.22')
        self.assertEqual(record['installed_version'], '7.5.24')
        self.assertEqual(len(record['advisories']), 21)
        self.assertTrue(all(version.split('.')[0] == '8' for version in record['advisories'].values()))
        self.assertEqual(record['advisories']['CVE-2026-140240'], '8.0.2')
        self.assertIn('npm error tar.c(...).on is not a function', record['assertion'])
        self.assertEqual(len(record['falsifiers']), 3)

    def test_workflow_has_only_manual_sequential_artifact_jobs(self):
        text = (build.ROOT / '.github/workflows/runner-image-artifacts.yml').read_text()
        self.assertIn('workflow_dispatch:', text)
        self.assertIn('reviewed_commit:', text)
        self.assertIn('actions: read', text)
        self.assertIn('needs: public', text)
        self.assertNotIn('pull_request:', text)
        self.assertNotIn('secrets.', text)
        self.assertNotIn('packages: write', text)
        self.assertNotIn('registry', text)
        self.assertLess(text.index('name: Preserve complete artifact or failure evidence', text.index('  private:')),
                        text.index('name: Require both full scans'))
