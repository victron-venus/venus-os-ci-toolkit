#!/usr/bin/env python3
"""Point the runner's deps.json entries at the staged 8.0.34 assemblies.

The final image replaces the two bundled ASP.NET Core assemblies. The runner's
deps.json files still name 8.0.25, so rewrite the matching library and target
records to the reviewed version, package hash, path and file version. Other
resolved dependency versions (for example System.IO.Pipelines) stay untouched.
"""

import json
import os
from pathlib import Path
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def patch_document(document, packages):
    touched = set()
    libraries = document.get('libraries')
    targets = document.get('targets')
    require(isinstance(libraries, dict) and isinstance(targets, dict),
            'Unexpected deps.json shape')
    for key in list(libraries):
        name = key.partition('/')[0]
        if name not in packages:
            continue
        package = packages[name]
        entry = libraries.pop(key)
        libraries[name + '/' + package['version']] = {
            **entry,
            'sha512': package['sha512'],
            'path': name.lower() + '/' + package['version'],
            'hashPath': name.lower() + '.' + package['version'] + '.nupkg.sha512',
        }
        touched.add(name)
    for target in targets.values():
        for key in list(target):
            name = key.partition('/')[0]
            if name not in packages:
                continue
            package = packages[name]
            entry = target.pop(key)
            runtime = entry.get('runtime')
            if isinstance(runtime, dict):
                asset = runtime.get(package['assembly'])
                if isinstance(asset, dict):
                    asset['assemblyVersion'] = package['assembly_version']
                    asset['fileVersion'] = package['file_version']
            dependencies = entry.get('dependencies')
            if isinstance(dependencies, dict):
                for dependency in dependencies:
                    if dependency in packages:
                        dependencies[dependency] = packages[dependency]['version']
            target[name + '/' + package['version']] = entry
            touched.add(name)
    return touched


def main(argv):
    require(len(argv) == 3, 'Usage: patch_runner_webutilities_deps.py MANIFEST DIRECTORY')
    manifest = json.loads(Path(argv[1]).read_text())  # NOSONAR(S8707) local operator-supplied manifest path.
    packages = {package['id']: package for package in manifest['packages']}
    directory = Path(argv[2])
    require(directory.is_dir(), 'Runner bin directory is missing')
    found = set()
    changed = 0
    for path in sorted(directory.glob('*.deps.json')):
        if not any(name in path.read_text() for name in packages):
            continue
        document = json.loads(path.read_text())
        touched = patch_document(document, packages)
        if not touched:
            continue
        for name in touched:
            require(name + '/' + packages[name]['version'] in document['libraries'],
                    'Patched library entry is missing')
        temporary = path.with_name(path.name + '.tmp')
        temporary.write_text(json.dumps(document, indent=2) + '\n')
        temporary.chmod(0o644)
        os.replace(temporary, path)
        found |= touched
        changed += 1
    require(found == set(packages), 'Runner payload does not carry every patched assembly')
    print('patched', changed, 'deps.json files')


if __name__ == '__main__':
    main(sys.argv)
