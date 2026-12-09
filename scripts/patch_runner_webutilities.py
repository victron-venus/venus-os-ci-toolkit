#!/usr/bin/env python3
"""Stage the 8.0.34 ASP.NET Core assemblies for the runner payload.

The actions-runner 2.338.2 image bundles Microsoft.AspNetCore.WebUtilities
8.0.25, which the 2026-11-28 scan reports as CVE-2026-114149. No published
runner image carries the 8.0.34 fix, so this build stage downloads the exact
official NuGet packages, verifies their package and assembly hashes, and
publishes the two assemblies plus a hash list for the final image.
"""

import hashlib
import io
import json
from pathlib import Path
import re
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / '.github/containers/runner-webutilities.json'
OUTPUT = Path('/opt/victron-webutilities')
MAX_PACKAGE = 1 << 20
PACKAGE_IDS = {'Microsoft.AspNetCore.WebUtilities', 'Microsoft.Net.Http.Headers'}
VERSION = '8.0.34'
# .NET assembly version, not a network address.
ASSEMBLY_VERSION = '8.0.0.0'
FILE_VERSION = re.compile(r'8\.0\.\d+\.\d+', re.ASCII)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_manifest(path=MANIFEST):
    spec = json.loads(path.read_text())
    require(spec.get('schema') == 1, 'Unreviewed manifest schema')
    require(re.fullmatch(r'[0-9a-f]{40}', spec.get('source_commit', '')),
            'Unreviewed source commit')
    require(spec.get('license') == 'MIT', 'Unreviewed license')
    packages = spec.get('packages')
    require(isinstance(packages, list) and len(packages) == len(PACKAGE_IDS),
            'Unexpected package inventory')
    require({package.get('id') for package in packages} == PACKAGE_IDS,
            'Unexpected package identity')
    for package in packages:
        name = package['id']
        require(package.get('version') == VERSION, 'Unreviewed package version')
        require(re.fullmatch(r'https://api\.nuget\.org/v3-flatcontainer/'
                             + re.escape(name.lower()) + r'/' + re.escape(VERSION) + r'/'
                             + re.escape(name.lower()) + r'\.' + re.escape(VERSION)
                             + r'\.nupkg', package.get('url', '')),
                'Unreviewed package source')
        require(re.fullmatch(r'[0-9a-f]{64}', package.get('sha256', ''))
                and re.fullmatch(r'[0-9a-f]{64}', package.get('assembly_sha256', '')),
                'Unreviewed digests')
        require(type(package.get('bytes')) is int and 0 < package['bytes'] <= MAX_PACKAGE
                and type(package.get('assembly_bytes')) is int
                and 0 < package['assembly_bytes'] <= MAX_PACKAGE,
                'Unreviewed package size')
        require(package.get('assembly') == 'lib/net8.0/' + name + '.dll',
                'Unreviewed assembly path')
        require(package.get('assembly_version') == ASSEMBLY_VERSION,
                'Unreviewed assembly version')
        require(FILE_VERSION.fullmatch(package.get('file_version', '')),
                'Unreviewed file version')
        require(re.fullmatch(r'[A-Za-z0-9+/]{86}==', package.get('sha512', '')),
                'Unreviewed package hash')
    return spec


def download(url):
    request = urllib.request.Request(
        url, headers={'User-Agent': 'venus-os-ci-toolkit-webutilities'})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(MAX_PACKAGE + 1)
    require(len(data) <= MAX_PACKAGE, 'Package exceeded its size limit')
    return data


def extract(package, data):
    require(len(data) == package['bytes'] and digest(data) == package['sha256'],
            'Package digest differs from the review')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = [name for name in archive.namelist() if name == package['assembly']]
        require(len(members) == 1, 'Unexpected assembly member inventory')
        assembly = archive.read(members[0])
    require(len(assembly) == package['assembly_bytes']
            and digest(assembly) == package['assembly_sha256'],
            'Assembly digest differs from the review')
    return assembly


def notice(package, source_commit):
    return (f"{package['id']} {package['version']}\n"
            f"License: MIT\n"
            f"Source: https://github.com/dotnet/aspnetcore/tree/{source_commit}\n"
            f"Package: {package['url']}\n"
            f"Package sha256: {package['sha256']}\n")


def main():
    spec = load_manifest()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / 'notices').mkdir(exist_ok=True)
    hashes = []
    for package in spec['packages']:
        assembly = extract(package, download(package['url']))
        name = package['id'] + '.dll'
        target = OUTPUT / name
        target.write_bytes(assembly)
        target.chmod(0o644)
        (OUTPUT / 'notices' / (package['id'] + '.NOTICE')).write_text(
            notice(package, spec['source_commit']))
        hashes.append(package['assembly_sha256'] + '  ' + name)
        print('staged', package['id'], package['version'], package['assembly_sha256'])
    (OUTPUT / 'installed.sha256').write_text('\n'.join(hashes) + '\n')
    (OUTPUT / 'installed.sha256').chmod(0o644)


if __name__ == '__main__':
    main()
