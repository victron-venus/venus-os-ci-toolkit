#!/usr/bin/env python3
"""Build fixed, nondeployable runner OCI artifacts on a disposable hosted worker.

No registry push, live credentials, site certificates or deployment operations.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import time
import uuid

if __package__:
    from .build_runner_go_tools import bounded_readonly_command
    from . import prepare_accepted_builder as accepted
    from . import runner_image_cgroup as cgroup
    from . import runner_image_oci as oci
else:
    from build_runner_go_tools import bounded_readonly_command
    import prepare_accepted_builder as accepted
    import runner_image_cgroup as cgroup
    import runner_image_oci as oci

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / '.github/containers/runner-artifacts.json'
GIB = 1024**3
RESERVE = 2 * GIB
START_FREE = 10 * GIB
SENTINEL = b'UNCONFIGURED SITE CA\n'
OWNER = 'io.victron.runner-artifact-owner'
RUNC_PATH = 'usr/local/bin/runc'
LIMITS = {'Memory': 4 * GIB, 'MemorySwap': 4 * GIB,
          'CpuQuota': 200000, 'CpuPeriod': 100000}
PLATFORM = 'linux/amd64'
GUARD_SENTINEL_PATH = 'deploy/runner-reserve/guard-ca.crt'
DEV_NULL = '/dev/null'
BUILD_PROVENANCE = 'build-provenance.json'
SOURCE_MANIFEST = 'source-manifest.json'
BUILD_INFO = 'package.buildinfo'
DYNAMIC_SYMBOLS = 'dynamic-symbols.txt'
BUILD_RECEIPT = 'build-receipt.json'
CGROUP_VERIFICATION = 'cgroup-verification.json'
IMAGE_ARCHIVE = 'image.oci.tar'
OCI_VERIFICATION = 'oci-verification.json'
SCAN_REPORT = 'scan.json'
SCAN_SUMMARY = 'scan-summary.json'
SCAN_INPUT = 'scan-input.json'
SCAN_INPUT_PATH = '/input/image'
SCAN_FILE_EVIDENCE = 'scan-file-evidence.json'
SCAN_ACCEPTANCE = 'scan-acceptance.json'
DB_METADATA = 'db/metadata.json'
BIND_SOURCE = 'type=bind,source='
FULL_COMMIT = r'[0-9a-f]{40}'
FULL_DIGEST = r'[0-9a-f]{64}'
GSTREAMER_SOURCE_PACKAGE = 'gst-plugins-bad1.0'
GSTREAMER_LIBRARY_NAME = 'libgstcodecparsers-1.0.so.0.2402.0'
LIB_GSTREAMER_PLUGINS_BAD = 'libgstreamer-plugins-bad1.0-0'
GSTREAMER_PLUGINS_BAD = 'gstreamer1.0-plugins-bad'
LIBBPF_SYMBOLS = 'debian-libbpf1.symbols'
require = oci.require
save = oci.save


# BEGIN REVIEWED SCAN POLICY
# Generated from retained full reports and per-CVE source review.
# Advisory hashes exclude only image/package-location fields; never rewrite raw scans.
SCAN_POLICY = {'schema': 1,
 'scope': 'linux/amd64 image payload only; not the host kernel or vendor advisory status',
 'source_evidence': {'cna_repository_commit': 'ac5564ef8a2232a7788e4b7fe901297023a4e347',
                     'public_rationale_document_sha256': '7c427b1c78fadfdda16812902d8e817b8cced9ae8805257fdeb789eb2e82422b',
                     'official_header_provenance_sha256': '210990b813fe81a35a8f598ebb0fe77ef743327751cb8b15801e199c71449db2',
                     'ubuntu_deb_sha256': 'e262d0bc15e79084d4d2b4f56bb208716f2cc4d4361309d9a6ea7d6a01f00a40',
                     'ubuntu_signing_fingerprint': 'F6ECB3762474EDA9D21B7022871920D1991BC93C',
                     'runc_source_commit': '29dd3dc2b13b4123162e5fe132504bb4b15569f1',
                     'runc_source_archive_sha256': '5386e1968f70cc1482b4b2a93dc1a88ea7fa5517fba49b9e0fafe614d5a4c97a'},
 'runc_packages': [['github.com/aperturerobotics/protobuf-go-lite', 'v0.14.0'],
                   ['github.com/checkpoint-restore/go-criu/v8', 'v8.3.0'],
                   ['github.com/cilium/ebpf', 'v0.22.0'],
                   ['github.com/containerd/console', 'v1.0.5'],
                   ['github.com/coreos/go-systemd/v22', 'v22.7.0'],
                   ['github.com/cpuguy83/go-md2man/v2', 'v2.0.7'],
                   ['github.com/cyphar/filepath-securejoin', 'v0.7.0'],
                   ['github.com/docker/go-units', 'v0.5.0'],
                   ['github.com/godbus/dbus/v5', 'v5.2.2'],
                   ['github.com/moby/sys/capability', 'v0.4.0'],
                   ['github.com/moby/sys/mountinfo', 'v0.7.2'],
                   ['github.com/moby/sys/user', 'v0.4.1'],
                   ['github.com/moby/sys/userns', 'v0.2.1'],
                   ['github.com/mrunalp/fileutils', 'v0.5.1'],
                   ['github.com/opencontainers/cgroups', 'v0.1.0'],
                   ['github.com/opencontainers/runc', None],
                   ['github.com/opencontainers/runtime-spec', 'v1.3.0'],
                   ['github.com/opencontainers/selinux', 'v1.13.1'],
                   ['github.com/russross/blackfriday/v2', 'v2.1.0'],
                   ['github.com/seccomp/libseccomp-golang', 'v0.12.0'],
                   ['github.com/sirupsen/logrus', 'v1.9.4'],
                   ['github.com/urfave/cli', 'v1.22.17'],
                   ['github.com/vishvananda/netlink', 'v1.3.1'],
                   ['github.com/vishvananda/netns', 'v0.0.5'],
                   ['golang.org/x/net', 'v0.62.0'],
                   ['golang.org/x/sys', 'v0.49.0'],
                   ['stdlib', 'v1.27.3']],
 'headers': {'package': 'linux-libc-dev',
             'architecture': 'amd64',
             'version': '6.8.0-155.155',
             'source_package': 'linux',
             'filelist_sha256': '32d9e172ef54b79528d0e5e02278c9e37e8d3c9e1a0ed87056a9f0dabdd72a5b',
             'md5sums_sha256': '38f8b4596f9c1e0f16211f10e199a5be664b1251a87d5ac447ffe4b3827a09fa',
             'inventory_sha256': 'b22c3011981d72a1ffcde5347f529d3d8cabe381e20ea9d2dd7281603c7974d0',
             'selected_header': {'type': 'regular',
                                 'bytes': 4588,
                                 'mode': 420,
                                 'sha256': 'f96c03a170825a42f0a417efe70d77f05dd4265d7855eb05ba8024a58cc938f8',
                                 'elf': False}},
 'runc': {'type': 'regular',
          'mode': 493,
          'sha256': '266ee9ba59f57fd4285d64f2542641bf70f61aacf88b68dc42ab92ff2767ef46',
          'elf': True},
 'gstreamer': {'source_manifest': {'schema': 1,
                     'source_package': GSTREAMER_SOURCE_PACKAGE,
                     'version': '1.24.2-1ubuntu4',
                     'downstream_version': '1.24.2-1ubuntu4+victron1',
                     'architectures': ['amd64', 'arm64'],
                     'source_date_epoch': 1792886400,
                     'library': GSTREAMER_LIBRARY_NAME,
                     'soname': 'libgstcodecparsers-1.0.so.0',
                     'sources': {'gst-plugins-bad1.0_1.24.2.orig.tar.xz': {'url': 'https://archive.ubuntu.com/ubuntu/pool/universe/g/gst-plugins-bad1.0/gst-plugins-bad1.0_1.24.2.orig.tar.xz',
                                                                           'sha256': '448e32787bc82b586c6cb2f81c9a8ef404fea4f77f25566fe06e597a3f59136b',
                                                                           'bytes': 7046860},
                                 'gst-plugins-bad1.0_1.24.2-1ubuntu4.debian.tar.xz': {'url': 'https://archive.ubuntu.com/ubuntu/pool/universe/g/gst-plugins-bad1.0/gst-plugins-bad1.0_1.24.2-1ubuntu4.debian.tar.xz',
                                                                                      'sha256': '05fefdaf55bd00dfd434caa10e837a4f01fb5ff6fdd54c9c8a0ddddcec15620b',
                                                                                      'bytes': 47348},
                                 'gst-plugins-bad1.0_1.24.2-1ubuntu4.dsc': {'url': 'https://archive.ubuntu.com/ubuntu/pool/universe/g/gst-plugins-bad1.0/gst-plugins-bad1.0_1.24.2-1ubuntu4.dsc',
                                                                            'sha256': '064b23e05d08dd65a8ea16e8325fe0fc21468d21e3fd0347ba5b069617034d02',
                                                                            'bytes': 5850}},
                     'binaries': {'libgstreamer-plugins-bad1.0-0_1.24.2-1ubuntu4_amd64.deb': {'url': 'https://archive.ubuntu.com/ubuntu/pool/universe/g/gst-plugins-bad1.0/libgstreamer-plugins-bad1.0-0_1.24.2-1ubuntu4_amd64.deb',
                                                                                              'bytes': 797390,
                                                                                              'sha256': '6e8da41c0cbb2070f3477cf02360c2ce2eb55e825ba09e12b4270b3254e04f45'},
                                  'gstreamer1.0-plugins-bad_1.24.2-1ubuntu4_amd64.deb': {'url': 'https://archive.ubuntu.com/ubuntu/pool/universe/g/gst-plugins-bad1.0/gstreamer1.0-plugins-bad_1.24.2-1ubuntu4_amd64.deb',
                                                                                         'bytes': 3081180,
                                                                                         'sha256': '56f47c2a6b390722416c962564da6ab5fc7315dcbaa653fe4457a8db6ed34ca6'},
                                  'libgstreamer-plugins-bad1.0-0_1.24.2-1ubuntu4_arm64.deb': {'url': 'https://ports.ubuntu.com/ubuntu-ports/pool/universe/g/gst-plugins-bad1.0/libgstreamer-plugins-bad1.0-0_1.24.2-1ubuntu4_arm64.deb',
                                                                                              'bytes': 770868,
                                                                                              'sha256': '917784636880a70102884e4842b4bf226feafb5b29417fdd71522dff4253c2ec'},
                                  'gstreamer1.0-plugins-bad_1.24.2-1ubuntu4_arm64.deb': {'url': 'https://ports.ubuntu.com/ubuntu-ports/pool/universe/g/gst-plugins-bad1.0/gstreamer1.0-plugins-bad_1.24.2-1ubuntu4_arm64.deb',
                                                                                         'bytes': 2821832,
                                                                                         'sha256': '4948ce79d4e173ec50605188784082f2161e7fd374a584e28db38d44e8cf46ff'}},
                     'patch': {'path': '.github/containers/gstreamer/0001-h265-parser-bounds.patch',
                               'sha256': '7192211e1e5733acde830dda9eb8820a40eb04a17bd14e57cd7bf40e0beba651',
                               'target': 'gst-libs/gst/codecparsers/gsth265parser.c',
                               'before_sha256': 'd0752d902ddf36da0d1dbd7f1eef757147384174928d4de421aae421f345368f',
                               'after_sha256': 'c95c1583d806f6438b024d329247cb16bcd276ce149dc171adf24c483899f08a',
                               'upstream_commits': ['5463f0e09768ca90aa8c58357c1f4c645db580db',
                                                    'bcaab3609805ea10fb3d9ac0c9d947b4c3563948'],
                               'upstream_patch_sha256': {'5463f0e09768ca90aa8c58357c1f4c645db580db': '0067dff9de76b5e68ddb5a008f141df1a879c1ed0ea31a3738f45cc75d1b9111',
                                                         'bcaab3609805ea10fb3d9ac0c9d947b4c3563948': 'b05c34612b45b35c0fb950832733033deb6a52356130aaeacf408ecdd665ca75'}},
                     'advisories': ['https://gstreamer.freedesktop.org/security/sa-2025-0001.html',
                                    'https://ubuntu.com/security/CVE-2025-3887'],
                     'scope': 'Only codecparsers library rebuilt; original two Ubuntu package payloads '
                              'retained except that library. Raw findings remain subject to independent '
                              'final-image acceptance.',
                     'original_library_sha256': {'amd64': 'f1d6e9fe6e0a648dae98ff11560bca9b1c414855ad2f212a2cc10821f264036f',
                                                 'arm64': '841ae4d85d2e85f6269deac782f937993d64ce22abaa80e0bcbe19b1a49f2927'}},
 'source_manifest_sha256': '361200a0384f0bab930307ef64ebe0ebdb7980820fe0ccfef0870459aa6ec75e',
 'builder_sha256': 'ea69f9a492742f9605caaf11ff708810da21aa79f0e7e00e705d6ea0f28a0594',
 'baselines': {'amd64': {LIB_GSTREAMER_PLUGINS_BAD: {'payload_sha256': '7be90d716bb2ce333eab7b02eca28e5d3458ab15319ff57fd1707b342adc3883',
                                                           'entries': 65,
                                                           'symlinks': {'usr/lib/x86_64-linux-gnu/libgstadaptivedemux-1.0.so.0': 'libgstadaptivedemux-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstanalytics-1.0.so.0': 'libgstanalytics-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstbadaudio-1.0.so.0': 'libgstbadaudio-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstcodecparsers-1.0.so.0': GSTREAMER_LIBRARY_NAME,
                                                                        'usr/lib/x86_64-linux-gnu/libgstcodecs-1.0.so.0': 'libgstcodecs-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstcuda-1.0.so.0': 'libgstcuda-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstdxva-1.0.so.0': 'libgstdxva-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstinsertbin-1.0.so.0': 'libgstinsertbin-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstisoff-1.0.so.0': 'libgstisoff-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstmpegts-1.0.so.0': 'libgstmpegts-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstmse-1.0.so.0': 'libgstmse-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstplay-1.0.so.0': 'libgstplay-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstplayer-1.0.so.0': 'libgstplayer-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstsctp-1.0.so.0': 'libgstsctp-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgsturidownloader-1.0.so.0': 'libgsturidownloader-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstva-1.0.so.0': 'libgstva-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstvulkan-1.0.so.0': 'libgstvulkan-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstwayland-1.0.so.0': 'libgstwayland-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstwebrtc-1.0.so.0': 'libgstwebrtc-1.0.so.0.2402.0',
                                                                        'usr/lib/x86_64-linux-gnu/libgstwebrtcnice-1.0.so.0': 'libgstwebrtcnice-1.0.so.0.2402.0'},
                                                           'preserved_control_sha256': '10ec7183685d9bdeeec1530080e3af46171abc7f5530658a24bbc1021e2caa95',
                                                           'original_elf_info': {'class': 64,
                                                                                 'endianness': 'little',
                                                                                 'type': 3,
                                                                                 'machine': 62,
                                                                                 'soname': 'libgstcodecparsers-1.0.so.0',
                                                                                 'needed': ['libc.so.6',
                                                                                            'libglib-2.0.so.0',
                                                                                            'libgstbase-1.0.so.0',
                                                                                            'libgstreamer-1.0.so.0',
                                                                                            'libm.so.6']}},
                         GSTREAMER_PLUGINS_BAD: {'payload_sha256': '011385d083895deeb7e6a282573290203422f9ada685f281b4a3b386d3aeb447',
                                                      'entries': 295,
                                                      'symlinks': {'usr/share/doc/gstreamer1.0-plugins-bad/changelog.Debian.gz': '../libgstreamer-plugins-bad1.0-0/changelog.Debian.gz'},
                                                      'preserved_control_sha256': '171f41ad58b6f0e78d53d44fda1841bb28d987e24081d1de1ad537673db3bba2'}},
               'arm64': {LIB_GSTREAMER_PLUGINS_BAD: {'payload_sha256': 'c6b099ca929a2602f08816cec653adf0953ea6a6580fee432398962c48e06bba',
                                                           'entries': 65,
                                                           'symlinks': {'usr/lib/aarch64-linux-gnu/libgstadaptivedemux-1.0.so.0': 'libgstadaptivedemux-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstanalytics-1.0.so.0': 'libgstanalytics-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstbadaudio-1.0.so.0': 'libgstbadaudio-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstcodecparsers-1.0.so.0': GSTREAMER_LIBRARY_NAME,
                                                                        'usr/lib/aarch64-linux-gnu/libgstcodecs-1.0.so.0': 'libgstcodecs-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstcuda-1.0.so.0': 'libgstcuda-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstdxva-1.0.so.0': 'libgstdxva-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstinsertbin-1.0.so.0': 'libgstinsertbin-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstisoff-1.0.so.0': 'libgstisoff-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstmpegts-1.0.so.0': 'libgstmpegts-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstmse-1.0.so.0': 'libgstmse-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstplay-1.0.so.0': 'libgstplay-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstplayer-1.0.so.0': 'libgstplayer-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstsctp-1.0.so.0': 'libgstsctp-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgsturidownloader-1.0.so.0': 'libgsturidownloader-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstva-1.0.so.0': 'libgstva-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstvulkan-1.0.so.0': 'libgstvulkan-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstwayland-1.0.so.0': 'libgstwayland-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstwebrtc-1.0.so.0': 'libgstwebrtc-1.0.so.0.2402.0',
                                                                        'usr/lib/aarch64-linux-gnu/libgstwebrtcnice-1.0.so.0': 'libgstwebrtcnice-1.0.so.0.2402.0'},
                                                           'preserved_control_sha256': 'd974914d6c3eef2b54d23e7c8c9f3628c753965589c5bb5628b1a7ebe2a70720'},
                         GSTREAMER_PLUGINS_BAD: {'payload_sha256': '4e412ccaa2558b57798e6b3401d215eb6fffd2c1eda7654dd26c0e8313ece05a',
                                                      'entries': 293,
                                                      'symlinks': {'usr/share/doc/gstreamer1.0-plugins-bad/changelog.Debian.gz': '../libgstreamer-plugins-bad1.0-0/changelog.Debian.gz'},
                                                      'preserved_control_sha256': '3c5014c8ed3516693dd5bfdda94eaca2364dea38df6a5636029bfdc4eeeb39b4'}}},
 'advisory': 'CVE-2025-3887',
 'advisory_sha256': 'dca91afa1854abecd17f4eaf761d0d30f812d58771cb623fcb3422f78f30a10b',
 'reassessments': [{'previous_advisory_sha256':
                        'dca91afa1854abecd17f4eaf761d0d30f812d58771cb623fcb3422f78f30a10b',
                    'current_advisory_sha256':
                        '1900462e5beeef08968686315584b82bd8a761c85eacc52714543996a38e0fe0',
                    'cna_file_sha256':
                        'd8f3a2ceeed0d2ea993d3e40c9c89a8fd978f178755cbb876ee816b7dc00c33c',
                    'changed': 'references only: removed RHSA-2025:8201 and RLSA-2025:8201, '
                               'added RLSA-2025:8183; component, H.265 parser and fixed-in '
                               'unchanged'}],
 'build_command': ['ninja',
                   '-j2',
                   '-C',
                   '/opt/victron-gstreamer-build/build',
                   'gst-libs/gst/codecparsers/libgstcodecparsers-1.0.so.0.2402.0']},
 'bundled_npm_tar': {'package': 'tar',
                     'package_path': 'usr/local/lib/node_modules/npm/node_modules/tar',
                     'scan_target': 'Node.js',
                     'installed_version': '7.5.24',
                     'npm_version': '11.21.1',
                     'npm_bundled_tar': '7.5.22',
                     'rule_id': 'bundled_npm_tar_no_tar8_backport',
                     'assertion': 'No npm release bundles tar >= 8.0.2 -- npm 12.2.3 (latest) declares '
                                  'dependencies.tar ^7.5.22 and packages tar 7.5.22 -- and tar 8.0.2 is not a '
                                  'drop-in for npm 11.21.1: npm drives tar through its stream API, so "npm '
                                  'pack" fails with "npm error tar.c(...).on is not a function" (reproduced '
                                  'against the assembled npm 11.21.1 bundle). This bundled tar is the npm on '
                                  'PATH that guest jobs invoke for npm install/ci/pack, so it is reachable '
                                  'from ordinary guest CI over external packages.',
                     'falsifiers': [
                         'an advisory in this set that gains a fixed version inside tar 7.5.x must be '
                         'bumped, not excused: a changed fixed version blocks as bundled_tar_fix_changed',
                         'the first npm release whose bundled tar is >= 8.0.2 ends this class; the record '
                         'npm_version must equal the pinned runner npm, so an npm bump invalidates it',
                         'an npm major whose tar API matches tar 8 (a tar-8-compatible npm) also ends it'],
                     'advisories': {'CVE-2026-140118': '8.0.0',
                                    'CVE-2026-140119': '8.0.0',
                                    'CVE-2026-140229': '8.0.0',
                                    'CVE-2026-140230': '8.0.0',
                                    'CVE-2026-140231': '8.0.0',
                                    'CVE-2026-140234': '8.0.0',
                                    'CVE-2026-140235': '8.0.0',
                                    'CVE-2026-140236': '8.0.0',
                                    'CVE-2026-140238': '8.0.0',
                                    'CVE-2026-140239': '8.0.0',
                                    'CVE-2026-140240': '8.0.2',
                                    'CVE-2026-140241': '8.0.0',
                                    'CVE-2026-140244': '8.0.0',
                                    'CVE-2026-140245': '8.0.0',
                                    'CVE-2026-140246': '8.0.0',
                                    'CVE-2026-140247': '8.0.0',
                                    'CVE-2026-140248': '8.0.0',
                                    'CVE-2026-140249': '8.0.0',
                                    'CVE-2026-140250': '8.0.0',
                                    'CVE-2026-140251': '8.0.0',
                                    'CVE-2026-140252': '8.0.0'}},
 'libbpf': {'source_manifest': {'schema': 1,
                                'source_package': 'libbpf',
                                'upstream_version': '1.3.0',
                                'ubuntu_source_version': '1.3.0-2build2',
                                'ubuntu_binary_version': '1:1.3.0-2build2',
                                'downstream_source_version': '1.3.0-2build2+victron1',
                                'downstream_binary_version': '1:1.3.0-2build2+victron1',
                                'architectures': ['amd64', 'arm64'],
                                'soname': 'libbpf.so.1',
                                'library': 'libbpf.so.1.3.0',
                                'source_date_epoch': 1792886400,
                                'sources': {'libbpf_1.3.0-2build2.dsc': {'url': 'https://archive.ubuntu.com/ubuntu/pool/main/libb/libbpf/libbpf_1.3.0-2build2.dsc',
                                                                         'sha256': '87023eb0efe8f19c9066433593b4218f623931d2b5bfb92d31796eace8bd2dbe',
                                                                         'bytes': 2024},
                                            'libbpf_1.3.0-2build2.debian.tar.xz': {'url': 'https://archive.ubuntu.com/ubuntu/pool/main/libb/libbpf/libbpf_1.3.0-2build2.debian.tar.xz',
                                                                                   'sha256': 'cf307f4a37e17847b5cf91b0ed5426c2213a4c0e30a9010a10d4854f23ebe156',
                                                                                   'bytes': 7224},
                                            'libbpf_1.3.0.orig.tar.gz': {'url': 'https://archive.ubuntu.com/ubuntu/pool/main/libb/libbpf/libbpf_1.3.0.orig.tar.gz',
                                                                         'sha256': '11db86acd627e468bc48b7258c1130aba41a12c4d364f78e184fd2f5a913d861',
                                                                         'bytes': 999282}},
                                'patch': {'path': '.github/containers/libbpf/0001-restrict-core-poisoning.patch',
                                          'sha256': '87751eaa64a8f7c410e7829da9c01ee18cb2b543f6cd19e387904b9f554b6365',
                                          'upstream_commit': '394ae398337c5f87e567f6cd63b937fc2b2f6ddc',
                                          'upstream_url': 'https://github.com/torvalds/linux/commit/394ae398337c5f87e567f6cd63b937fc2b2f6ddc',
                                          'upstream_hunks_sha256': 'a7355f88126164ba7f9b74a1f241a7d07390822fafdde47efb7b29bff74d651b',
                                          'target': 'src/relo_core.c',
                                          'before_sha256': '801264d318edfc8e1439c31a25ca955e15ca187f31ec02bc54ddbc45416bf28e',
                                          'after_sha256': 'ff512de8993cd6dc270a732a0d72e82a4d53bab2caf3e2ff92e3bc5c66b5eb0c'},
                                'abi': {'map_sha256': 'a6db7eb8328bf9c46814a670e28712590bf69a906e9324276bdb50c4b2a5aa3f',
                                        'debian_symbols_sha256': 'ab490f7bf94b224f4d5314c5d2600f5894a3b43df353d0d2981f5074b3e5f5b8'}},
            'source_manifest_sha256': '504a2a2d6d2ed407405e4e5f61abb189fdee6bcf44dec545fed6dcbb515a42d2',
            'unpatched_library_sha256': '0e9998e17e38d78e5ce953f89a5e6a7c8b457d3e1bfe71e3ec5a1cfb05bbd1c3',
            'build_command': ['dpkg-buildpackage',
                              '-us',
                              '-uc',
                              '-b',
                              '-rfakeroot',
                              '-j2',
                              '--source-option=--no-unapply-patches'],
            'fixed_files': {'0001-restrict-core-poisoning.patch': '87751eaa64a8f7c410e7829da9c01ee18cb2b543f6cd19e387904b9f554b6365',
                            'src-libbpf.map': 'a6db7eb8328bf9c46814a670e28712590bf69a906e9324276bdb50c4b2a5aa3f',
                            LIBBPF_SYMBOLS: 'ab490f7bf94b224f4d5314c5d2600f5894a3b43df353d0d2981f5074b3e5f5b8'}},
 'identities': {'headers': {'class': 'os-pkgs',
                            'type': 'ubuntu',
                            'package_id': 'linux-libc-dev@6.8.0-155.155',
                            'package': 'linux-libc-dev',
                            'version': '6.8.0-155.155',
                            'purl': 'pkg:deb/ubuntu/linux-libc-dev@6.8.0-155.155?arch=amd64&distro=ubuntu-24.04',
                            'source_package': 'linux',
                            'source_version': '6.8.0',
                            'source_release': '155.155',
                            'architecture': 'amd64',
                            'package_path': None}},
 'advisories': {'CVE-2022-50240': ['headers',
                                   '8c944db1c9680a3c2aab1b309e681c5a108a95e4ec552196d80c6af44a25b931',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-35948': ['headers',
                                   'deaa02520ecfffb4a799df06edd4a5c80bf572546cf9f8c4639d5f1a5456f533',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-38581': ['headers',
                                   'a32589ef41a29da5d378fe579cc1cbbb272bdb62968949b4cd640bee99921257',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-40954': ['headers',
                                   'f74bcf797cf8d07127f5a4c6dc4fafa557c4c9946ea16908f61510aad04ef4c4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-44964': ['headers',
                                   'b28da464e529f8840fcb45fb92b4830a0beb6cb34b9c3289e2786d5fb894cfd7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-46742': ['headers',
                                   '996de74679a89f6e17da33cf2fe20e644526ca243a5d052b83413fae728ca8a0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-46833': ['headers',
                                   '158b8c222185ef1501692c1b45541e29cc6557a0ba356832d4df03f2d3ebcf0a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-52560': ['headers',
                                   'f07900cc74ecec9bde67cffc10e6b269651ba1e1d42e41aa1b8507efa271ae3b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-56591': ['headers',
                                   'e15df3a3cb3e6218c634be65be241b265a5cc8ae0d6f168bfe5dc21a44a1b793',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-57857': ['headers',
                                   '2758201b992dc36ba576b927f7e19833c49888532120ce53dc8fb085119f48c1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-58098': ['headers',
                                   'bad868712db6798a85bdbf991718022d2fabc7621f5fc5e5f4ab9cfc282c5d67',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2024-58100': ['headers',
                                   '7ed2775ec2fbd939e93ced46f134d053747945719faaad7e231a67c3c4d6a5e8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-22043': ['headers',
                                   '15f388f9c71ab1521f57bcc11cbad320b2d84298254ee911d2e8cc41dc0d44b4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-37743': ['headers',
                                   '7743a25470d61944c4bda15cf94c0be678254ec63ab3f12d7ca7da14de77f13c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-37776': ['headers',
                                   '90faa642dddb3b9ff7a0b5319f5d1778549e5debd1ed491207a0f4fa36d2a223',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-37906': ['headers',
                                   '9d4885c5e48b3819f59142725db6652f15c71732adfd61a80f08990ef11357e3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-38204': ['headers',
                                   'bdc4cc798c9db2a236c5a9ef20f8c9368ecd23640252d47d169acf9bc919346b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-38717': ['headers',
                                   'ef7fc03928f3423355ebd9911f3e93d26f1e5340904121d4959622bb5c667a47',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-39933': ['headers',
                                   '4509d0737ee65fc0549c29af5398b95c44b55186c7a1eb93396571f94eecefce',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40025': ['headers',
                                   '839eed5fc47532ff48899182fee2870f62f417f4785c3efefdf55da792439876',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40064': ['headers',
                                   'a0acaccbbcc8259f9d0b8acf268ab6a7bae15ad94e0fdfd657cc0d1b4d0324e2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40074': ['headers',
                                   '92135a7fa6ace351fcbdb406aefa562d6ff3593734cb85fe817796ed9a62469b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40075': ['headers',
                                   '142b9341e2da1cd38c4f6dc5ab5c3c4bdfab8afc01c10b501ff551a141007578',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40139': ['headers',
                                   '8867b629953fd481f9f12f858880545e208a16f4fb7ed1a5a7d8b78d05796f0f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40158': ['headers',
                                   '2ce96887594493425ec6c8f5d3157f40429be4264069b9e928b398183e6cc8fa',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40168': ['headers',
                                   'f09eaf5f4b52f8fe869e174d5d7705b487e8f93b4c6c1da84a8c07753401754a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40170': ['headers',
                                   'd210e463c43c087da8f05c93b72398a41f32ea164cddaba1f06f58e6d0e128e7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40190': ['headers',
                                   'ae06c52417a7e804c2aa6c7fcb9b3b169e26275f40124eb7cbc81ae10d60b4a1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40274': ['headers',
                                   'f8070eea8c7d6e2a1e1b0891c029afc864ce0a26d0d807f8665d9595966b6e84',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-40344': ['headers',
                                   '5e55d63bed00c6a62b2e98b0d8200c33b560d29e7f11393c42628a31ac5eb42b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-68251': ['headers',
                                   '7232f720b38cf6412c2dec57c72dc19cc988035bae2512bc9d3445c265d62219',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-68304': ['headers',
                                   'eab70e49a4d7286181389698c70b64915770707d308c77820eeeccd42c3f5f4f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-68360': ['headers',
                                   '34105ba8b9d1990a8e40ed2274ed3e40170f8a2e5a1d4cf4b701e7b19e1b49d5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-68729': ['headers',
                                   'f30ee115336990b819cc58448e3c28d140b3322b1ef2d8195da577df45176d67',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-68730': ['headers',
                                   'f1a3b0e8d4a6d4fbfbcca33838d9699113fb86335d5aee17a3b283d041cde2a7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-68745': ['headers',
                                   '7465f9d1e60953ba8a98ff49712da97d7655c120a69b7434c01b2de8aa7b0bcd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-71073': ['headers',
                                   'ed0a15a8c7373de1e58764f159111cb6ab03e0ecda741e7acb1c95df74941acd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-71074': ['headers',
                                   'f83f58b7675895b9cb49bc121f8681144f65d679427dc5453b3310c87af13cd5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-71202': ['headers',
                                   '81998cc0b1b8a763143b50c396b99f74c56e73d2aebc7b7229fe535ee66e6e44',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2025-71315': ['headers',
                                   'b252cd0ae87c2a9ede7fd9dc1233cb346b2bac5fadb7c270cb1a366dd168a6bf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100016': ['headers',
                                   '599b3ff3be4ed60aa8eed609b393d4d36cd1d7c2155b378300fb1d6af007d3ba',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100017': ['headers',
                                   'd4188ca5d4e6c76f07fb6cc221fb8b44f825293c74a559c0922c7cad1f0674d3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100024': ['headers',
                                   'de8923d43fe6080c57d792ce4fe74e496129bcffd897bcea5b415944f071521c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100026': ['headers',
                                   'e798b5645b3dad392503c564d0c19b83f4f53a8b9f78fc6b7a04f47385c48149',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100032': ['headers',
                                   'e9a16a45f6e65b9e8b0103fde3485f149b15a1bd3b0866f3a8156121394f08ab',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100033': ['headers',
                                   'd7fd718a7825ce060ed5d576ea0424212d56bd93ff14e70bbcaad83ad4a9da34',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100034': ['headers',
                                   '3c9e471023d9ca66f900d34e2fb5dc1d65cdaedfc6cd8352e8c6e1e99fa509ac',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100038': ['headers',
                                   '124f29869ac87f65dfec7984584914f1f925ef1137625e440cbe52ce036e5a7a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100039': ['headers',
                                   '3fd49cfcee8fe90afe07ac78ba87d0c85fd6556e1278c366d12cc132f947dccd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100050': ['headers',
                                   '5541a5190c30871f1332589cde4e1af58e38bddd0c6fbd1057e41e03a7d3b3b5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100051': ['headers',
                                   'e498d2a8cd2a4d8a4968b0b8b20b8f9b7ec777413fb7b2457c28dab1373845d5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100053': ['headers',
                                   'b0cce070b1ab93f64f676aadfcf3a2dd1a38bccc25f4f5be4e5b50bfe0f0e67a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100055': ['headers',
                                   '7d14d59b2644611f93c6029ca2c5d21112bee46c6cc5dd270e80dd0e6f37a5c3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100074': ['headers',
                                    '89184b6b8b11aed2fdb74e204282ebae176b2bb7af459c6428659b716a606d2c',
                                    'kernel_code_absent_from_header_payload'],
                'CVE-2026-100081': ['headers',
                                    '128394e94c60049067ce110f15ceca72491a413f9ff35331c78f3a06ec168dba',
                                    'kernel_code_absent_from_header_payload'],
                'CVE-2026-100090': ['headers',
                                   '54aa852f99f8aacafe2ed8deaaa8f041093e50cc61c06d080e29a3ba5c7405c0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100091': ['headers',
                                   'd69bdf58061d9a5a65a74fd550d0c86a02a4c530cab718fbac4cd98b93c69e00',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100095': ['headers',
                                   'b1d0ca7bb44049b40731c2c7ed4613647f0aeee3b0a524107e5794cbaff41655',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-100098': ['headers',
                                   '51928b6da4f6e05df3974b227889e50bb3bd99cecfdc4d426ff17a01c6dff2ce',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138813': ['headers',
                                   'cd50b187c951b1b3e41452a82528e19a7add1a7086208884a47ed94ac001b329',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138814': ['headers',
                                   '934487be970c8c79f9673ef326f7a39f6008b3d5e4a4002d1405fa906fef4e8f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138816': ['headers',
                                   '82d46b4185f27c6cdeaa7a2f79fbf91bfd4acb71c77b60ba02dcddc0e6ad4740',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138843': ['headers',
                                   '0e0ced52ef444f056aaff43a88dad5acd64a037a2f2eb7fd344d9bf2cb8e022c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138875': ['headers',
                                   '7179b70575ffd73162c9281058ccf2707cb5a8051060701a2e3051d356a6dcb3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138881': ['headers',
                                   'cf9f5c85739ecf22599a8b30e6ea014a53f53a5baa7ed65bed62cee923bf3a77',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138887': ['headers',
                                   '293af911c7fb4a2ea9db84d7002527af37f07bb7e9e30b4235e8636b9c79313c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138889': ['headers',
                                   'f1bc85ea8c1d9d03537b172951637d908367687a61034a41c41d77ff33f803d6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138907': ['headers',
                                   '215cdd6c4a7aea32674cf693651bc662a93a6497900c3d9c40c2d1b153fcb9a7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138914': ['headers',
                                   '8c5281d7d591b3dcd549dab227064fd8aff1daacb29f89c085d39ee40fdc7db1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138921': ['headers',
                                   '4275b6587e35f9e9c83a948625ef2180262c060bb0d95d9108be07e244effea8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138922': ['headers',
                                   '0950e4afa3cff0501ef368a5eeb8e33dadc672938c88b7f00fd2393d1f4f2450',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138928': ['headers',
                                   'fc71ab326f4d51c7446a6e63d24497181e2637e8d0282789862201041573742b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138932': ['headers',
                                   '97873d1e94089d9d03f931b15d86e78bce02689e6542dd84bc32250b8c02a993',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138941': ['headers',
                                   '4d09826c8de06e0af8d2e189c752b2b34a4c5d31129628b2d5a283cf9bd49f04',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138947': ['headers',
                                   '2eb93e2227ee76138893f79f4fddc0efe105d1e39e801bb8df1803dd2ce2a5e5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-138987': ['headers',
                                   '87d8dfa0035d8e9d60031a24f22bff6af262227dfae00c5507fc540211063fc3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139007': ['headers',
                                   '7a95b0e5745751707a796f232e82d68ec36403b285420a0f269307306fb241ab',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139020': ['headers',
                                   '8c8b21cd08db544ee00c358726c8f8fc2eec96c34c35a57e8d31e8b36e5c6066',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139041': ['headers',
                                   '1fa60a59985258c108c13b3040ccba65ab879d41e3bf4019441fe745124c00c7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139042': ['headers',
                                   'af0792a1cbdd72bce53da7360520b60d02525b935e9ad7451f19393acbea2b07',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139044': ['headers',
                                   '8f4d33cbd197245c9c6ffb01b47091703c6065d2f87da68257748d4a2011afcc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139046': ['headers',
                                   'be774625e215dddde8690981b55aa001f94dbfff82621dbb2631e8dd8b154c39',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139061': ['headers',
                                   '88f7ae86d9b8d91014c67713aaac0c21cff839048a0c0a88357af3e329ee13f4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139065': ['headers',
                                   '70e526be91919c2eab04affb61a748e075026295d56308fd3197ae3c84e6a5e6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139075': ['headers',
                                   '4b636c976fcfdf7d11576f8495140a29aab34a1014355f8df962524aeee4e5ce',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139076': ['headers',
                                   'bc8394a38f8085cc225d488a316213e21ea1206def780c27c92dcf92d1819ef7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139077': ['headers',
                                   'f8c48ff52e63ce36156a67ca4e45bef36a7f7fec048d525e481138e2d5637ddd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139080': ['headers',
                                   '3040d96534e007aeabb905608c4fc07e506e683ea92f4a461dd36bcb85bf5b9e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139082': ['headers',
                                   '6035dccf8cd41da9d46ce40d198cf9638c20f2e448900e69be13eaaa6f8d414e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139085': ['headers',
                                   '8d824824d81ed709a5702bcec274a32a0264cf53e745f4b1897b04b4db8b19be',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139089': ['headers',
                                   'a983ddf7b741a2b4c661e52f58c73c01b60bd90cd8ccc0fa31af3d047b7cbff0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139096': ['headers',
                                   '103ae8d39ae909cc5c66d6ba75e6a8fc27b13290856805c31d4bc0571255a4a1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139098': ['headers',
                                   '9d6448da2910c2f7e66fe785b986e8721262b13c40aa96bdbef20f62661c3553',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139099': ['headers',
                                   '0e5bda5511f7ed2866911fa430e5b71e4f7ab483be8aa459cebd3967c898f8cf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139100': ['headers',
                                   'adf1497f9a0a0447b8d6d0b173d86724965299bed0d33e3b3282d00827943896',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139101': ['headers',
                                   'f40105a494c343dffe581886862267873c03f6cf34a5fe2f37cf42979a32a475',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139102': ['headers',
                                   '613271d0f0f07793e06fc08515ad5cb093464104c4f8dbd30d1181202fa8b163',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139103': ['headers',
                                   'c1ddda467f082a68cf5dec3fb5ab244992001415f9239f5e024cfa8b06aab25e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139104': ['headers',
                                   '8cfb03abb8e58000ec115af585f18aa71cb3aa5125e12fb4afc89a7c3a7650e7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139112': ['headers',
                                   '21e7cbce8bb56b63b6b1896a4a9c0450b6645f97ccdcd6f58da4532a581c6481',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139113': ['headers',
                                   '047d01d4495116eaf3b8af59759405c7df1791b1a070ff9cfa7ac8a50d28f441',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139114': ['headers',
                                   'd8011434d87c36115cd147338b9a890f396592b8ffaa9c3229e2eecb17121911',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139115': ['headers',
                                   'bdd56dd4b4d33c5228c50ad80725439986aa4239357588220298e5fa296b2506',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139116': ['headers',
                                   'e9b7ad1fac84289c496bcc94647deddc159e1ad900f3fc5f1d13db59776fc884',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139117': ['headers',
                                   '71315da897ff7ac12d8a0b83b6b88d1365ff7601e4bb1053df4ec0c567f2d871',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139124': ['headers',
                                   '21dd1e2493e70045372dfed9690e7652c3bc60e4edc385926cf90bfb743c2099',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139131': ['headers',
                                   '329584a98f808d2b2535162f2ceb912c857f567e13bed035d117ff025a3c9edb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139145': ['headers',
                                   '682598fe38212e7eeb8ed5b4c608bfa59904052732e7c6a683a1357fd0a52e4e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139149': ['headers',
                                   '5721d61af3bc824448f0d4f4fd50e8b723972b79fbbde7fb0cb596c87c508f72',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139150': ['headers',
                                   '87e54f230d147fdbf3e72544e0578725a8812c19021041adf53f8e7b455db7fd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139151': ['headers',
                                   '1c2de0548d0d44b6a01ee17bfe80ec081d2082d37c3c48556cb577fcb77694cf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139159': ['headers',
                                   '5946cd92fc3c8f7a2dace4d1e2c68152038147969e0253f504d579209c51dfb2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139165': ['headers',
                                   '6b0ede89bf8d7572be09436a87440fdf02b6471b3fe2f4ebb92e9a65b90a298d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139179': ['headers',
                                   '3c10f8631ad120d89573c829b39193a3e666ccdaa14642d8aef752503d33e7f8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139186': ['headers',
                                   '12ced346a5122cd87ecb7ec057a8dd76fb37f255b9f053544b1cfd51ef3dc290',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139189': ['headers',
                                   'c0b29f86b0bcca2a93a1b1a6bd653139c875642154f79cf4262f2820e63ce291',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139195': ['headers',
                                   'ae651836b75b40fc657742ffe8090468dc9ab8a0b568f397a30d048a521317dd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139204': ['headers',
                                   '1fd27c104078b5809dbe7f6d2ba74ae1e45b6cea3cf0fa2a5b1d470cbe0660b7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139219': ['headers',
                                   'b6df2d933c53b0515c57015d312902cb0cc947c22b920a221bb246987799a479',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139235': ['headers',
                                   'd831443f2e50f248eb55aa692d246dd186975892198088371219e2929348abed',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139242': ['headers',
                                   '8a4ab195510e4e69631afee2ecbfd192738662303413d7e8298dd6c86b411460',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139244': ['headers',
                                   '234232c33d2f434119a40ef452a2b9d2775ce5dc8ee048284ff798cb2aea9b1c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139267': ['headers',
                                   'ab103b770c9aca09f2955e29fdad25f6b4d88ede2a5987e6d54e44ebc559915e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139268': ['headers',
                                   '758fc2bf3f4944ed06344d72160b84027c010351587a4d40c91c8a8c9c98b345',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139273': ['headers',
                                   '330f7e0b1179663ada97b7ac12a2baf0a50a5d231f10f541980cf6c5cbd7c38e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139281': ['headers',
                                   '84c6e8c7c15cc9a5ae3b572ae84cfaf5289e5b07788ae04b0419a12b28060682',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139282': ['headers',
                                   'ca5a74b0b6d177f817698ce47dfc255c4e522509337d8bf59e8d6da517f4d7d4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139288': ['headers',
                                   '27dd118f7888816f4883315abcc734d7db7adb4e4eea05a70054225fc5e03612',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139291': ['headers',
                                   '0819026922da95645e18034606368063979d2b21bf92809275f07987f0983fc1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139293': ['headers',
                                   '38dba5d60aca8871f6fb2249d02e4092833b3b94c599e0e2748b2956ac44f4da',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139294': ['headers',
                                   '1d2dfed9ef66b3e274b74e78a8910e52f8101b09a0a7d0349f9846cc06effd3a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139296': ['headers',
                                   '9eff454430b1640b316f83653de5d2653e718bf017740978e63585cb228d88e0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139300': ['headers',
                                   'e35e8c5d9c53c3d9877a9c55a26b2dddc8d15c2e910045351acfeada3c9ffae2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139302': ['headers',
                                   '33ef65bc0d8dae01132a13fa857f4aafdf323ef7b97a984ddbc1999e46f6d553',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139303': ['headers',
                                   '5b038f73d11b1322637bf27bcf278ba152f4d478fcce0df85a6c7f0d69e2f226',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139304': ['headers',
                                   '671cda798e8439fc40c87a16be049f5be7a445385509630bd689aaa71c10b458',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139307': ['headers',
                                   '648cf48ed761db9a6a4caea1afdbbde9edea5b04f4d27afe4d67228e5253c23b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139308': ['headers',
                                   'f727a2a7747f95671b8d05f197b8fbe40b4306454416cc680cfb6fcc095fab10',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139310': ['headers',
                                   'd626b362c4fc4e8e4cb51977aa40e9a0dd7056bb83fe31073b9631ace8d3a1af',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139313': ['headers',
                                   '4b29c22f0cc46bf9187880b74f81933b84ef71ead38a2926d1bc8897ffe470bf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139315': ['headers',
                                   '50e364445ed87585cd900d7e4d70a3805b69b87f85cbb7058c65135cd7415937',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139316': ['headers',
                                   '5ad0ccdd3bbf33aa408956c2345623bad268b60b0fcd70586f31128482b6a002',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139320': ['headers',
                                   'c74a8fb53a01437ebff6e7988e9f2d73c588d409abbc0e1b34b1f8bfe707e8a8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139325': ['headers',
                                   '0d4c39770c592bf1db6194c4854ca2e089a6aaa073d44121f2b086fc187911ba',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139326': ['headers',
                                   '2cb510b6ac2d359a7228fa2ca726a3a64741f2e1d3d7676acb59499aa5a7ba0e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139348': ['headers',
                                   '0b1dfa74512cf11b344f3ee8af7a1cf72ecb31f08b766f9ec482f94e9c08558e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139355': ['headers',
                                   '4299fa0d1eda16b933346d0e14d5774707c6edc3d51653a83664bc189e007263',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139358': ['headers',
                                   '42a62f62788f948995bc7bf8fed615bf9f6e497ff5d09dc70b1041fe0c9766e1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139359': ['headers',
                                   '007a43a2463a2ecea137b6d814b796565ca428432d3ab0086834d65fdb0a345d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139361': ['headers',
                                   'cea47d1a6f8ad64dfe09e1642f2b65714ab8ceca190f2db55901a95c72e75fab',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139365': ['headers',
                                   '0464ed3baf39a61f304e9dff4df2b09c707b35f525ca3202b0d973c6f84a5118',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139368': ['headers',
                                   '5a3c18574aa5a38c7f37ef5f1678f78dbb43a7a9563da6424469ed42359fb972',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139371': ['headers',
                                   'f5a719f95a401211104ffdb50601bcca7dd860740f6e2d54ffc27660e00ddf37',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139377': ['headers',
                                   '445b3c07e5e9d134d2ea92fc4f7ae8d3071f130dbad35afe31ad5b9ba16aa761',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139381': ['headers',
                                   '87a9a649836966f9e4ad1d61197fc96f2852bc66d286c370317c4431fbb0ac2c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139384': ['headers',
                                   'a73886971ecd6f8a06bb8c7813ffd02462cf2e3ca9bb04bda5783de9ac499c18',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139386': ['headers',
                                   'dbc399430e914125d5103e1b18f3e655b7eaa1b8a719bf451af33ec781d3b919',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139389': ['headers',
                                   'ce056940668f918648121821e26815dffaab8e2801c9fc43541e7ec59e8b6933',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139400': ['headers',
                                   '7be0f9032efaad70b11a8086c474f8a274f4175937fe3a0e972ecdfc0c11bd10',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139415': ['headers',
                                   '0b329a2f390c65bbf4d42c6d239ea2ae8eb7daa9c45a042b6fd534eec35fc4c3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139416': ['headers',
                                   '2a66889d337a8a21e80296174dfcbd7f91814366c4a492472ab18a50dbfcd190',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139422': ['headers',
                                   'f58c766155880787a523c0ec5308168a2fea24742400a50ea9425da6fa1e54a3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139424': ['headers',
                                   '70d6bc97e95349000fea32b61e86d816f3907fe199b747e0750ea2a802b7a674',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139426': ['headers',
                                   '8e60634cdb18df65d222ce0804b7635b77572e94f10179da20061fa64cd2ae88',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139449': ['headers',
                                   '3efdf3c4270a664ed5f822cd55a57b7922a5147e6ac9044c65bb28134759548b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139470': ['headers',
                                   '3cf1392cc737e8ae594b4f51f033751319c7ca99a90314ab2c61327211614c87',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139473': ['headers',
                                   '91ae030a5239a1a3f6d411a992155381122c9303d2d4e54d24825420890e2bbb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139493': ['headers',
                                   '33f7f8a37a941de2d1d12089389dffb9d3c2628a64c356ec8055acc6490118ec',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139506': ['headers',
                                   '7c3fe68f9d42a60e148284cbccd1be698b3d654519363bb9a9b8994c783b349f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139521': ['headers',
                                   'b7cf53b46379a5e9c99445078367e58fa3f554152a2892f1a83dfe0dd8211c48',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139540': ['headers',
                                   'dd61b29737a6de592d5ef8a2662fb91a4fa9aef6090492d113bdfcd410ea8628',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139559': ['headers',
                                   '62b254c05432c40fc27b04f680d0928825f9399764360aeb38e2544e6b880af4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139565': ['headers',
                                   '2c3e09bffe1e9baf4f5ef1465e1c27bc3d7b6eeb0ef71447988339eda1134f71',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139573': ['headers',
                                   'ae07602c370ffe6212b7037735dcc9f038dc74158fefd997ff4c788cacf10ba5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139574': ['headers',
                                   'ec810454141ad50b1985989d44b6cf772a8a022797cc46a2f093bff82526261e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139581': ['headers',
                                   '1748f2a18270b7f2fe4b0b5fc806ee77cf4809d61f80549e4873e722618d726d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139584': ['headers',
                                   '559f631065fa80ca2ed4a6caaac0ba2fe8e49e27e086437f1cc42860edd48ae8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139590': ['headers',
                                   '050ff3c107ac31bbf5e09b82c821263622dd8ae0d7e8549db37bf27f06f3f64c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139621': ['headers',
                                   '92369792373cc54c83dc6df7df4c5abda85f155c145882a2ec7a6526f8b7f202',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139636': ['headers',
                                   'f23257b8f41ceff7f8b23928ced1de679894c9548befcc56d19c96816190629c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139642': ['headers',
                                   '28277cde630a1bb2fab629671fb9b79ad3d8492badcfd3c1dd0a55499f1faf62',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139643': ['headers',
                                   'f4b7f7d8f650a82084675a623552c41a50557e6f33fcba22047d8b7b5c210798',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139651': ['headers',
                                   '9806881cfb09bd66961b1c81f0e796236456c37fc10dd59b33ad93486728bdb0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139653': ['headers',
                                   '78a6d613cea75e5c66bdcead2c8c5b8e32d533b012a56df534543cb39e3b9e78',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139661': ['headers',
                                   '581e8162728cd07ceabdd03f8a05b86b7b18c60f273f6b542b1d9a0cfa4e3907',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139673': ['headers',
                                   'fb666f48ae9dc813f436222b8fe628cd206da1f72eeb1258322a652e304728cf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139674': ['headers',
                                   '639811f79aa4c2a611f1237a6ad6bdeba333bd472aba9be59c8d5fed10fb67df',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139700': ['headers',
                                   '8711db7496cd3edb89779b665685a6b19d0d59a52c74bae54c047f77a8487084',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139710': ['headers',
                                   'fc9510ea0aadbabb3578786bc4030c6f9813725f7bb565177a00c91c2ca09cdf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139715': ['headers',
                                   'ae47262aef8283a8310e65bb57478ed761f6d52b34c57f9612545d4b6fab413e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139716': ['headers',
                                   '3bf9d2be216492fddb9bc25064850d5a38c9492802a20158508ca785d9fd691c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139718': ['headers',
                                   '31a28c7fa3509d668ee7a8f87cf698399b5f0bee5dac4692bbc82c213c0aad6c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139724': ['headers',
                                   '8d04f61194966f746022bf47990755ae8a43931172ccab8d19b105a89883f715',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139728': ['headers',
                                   'ad77f19dd3b16b57b560cdbf0db77b6cb136e8df91e6c02315222caff2ee4aac',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139739': ['headers',
                                   'e397a3c192344a618cefa47671e1a8719352737ec4d275804c2b0f5bd028a415',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139742': ['headers',
                                   'f98af7bf4cfd01f1e15835cbb784bceb830e81080154314c3a5dcf6f91767b13',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139770': ['headers',
                                   'de2c0d04d0d0d164d8629ee676b92d6d869938144a6b2d19a50ae1d1f38acc44',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139775': ['headers',
                                   '0feaf2d42791b029bbb707db632e895b7051954ae1b422469824be8ecbcb93f8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139782': ['headers',
                                   '493697851c14d36d7048f65c00447ebe237599e8c1bae63354ce42727816c401',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139786': ['headers',
                                   '199a83389b7e891060b0cf0417e0c8c54108847bd67c3520768f035f903f6b13',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139788': ['headers',
                                   'bd2f38601edba7139c8f76a83d5a3af9c9453b8bb11263cca2ca2988e30052c1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139792': ['headers',
                                   'd93a5e4f1c0d857bbb8c43c1510147c909001056db444bb626ab3c44234ae3aa',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139795': ['headers',
                                   '17c64d020c3d859c1a8717234556093a5d30f238a654edaacee341a3539c5060',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-139801': ['headers',
                                   '08fe2656c718483623240dffff64c08f03f0fe5682061582e045241322fe0ab0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142790': ['headers',
                                   'bf3306ceb4b59f393b3247ac94694b3bac552b8b59600542d3f6308699aaa53c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142808': ['headers',
                                   'ff0956d19572b03e9f8ae973054f2ececd7a6ece39c3f6b3f2933e260c842a62',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142815': ['headers',
                                   '96491c25cafd3fcd6c02a62c8a140341ab45c3f6bd33b6ceca0b59203da10ee3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142820': ['headers',
                                   '78a6fe85dedc1d5bcd96a652c145630a4b15a05fb7c8b1a6dfa95b8f649010bd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142844': ['headers',
                                   '062755a0e85a70dcec28b5c30bc3c220076acb645a150dc384b89da590baf8f4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142870': ['headers',
                                   '3dfa2d08e836743bc91837a38329d887fb394ba4ed0071f4534c1786eb8985ad',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142901': ['headers',
                                   '282f8bcb84e971162bb077f44b596ef7bccb7d2955fd26793fede1c45cc2321a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142907': ['headers',
                                   '74da4d0256b239120a667e5d397823c030546fa2bb23b4fb0a9d62d8ba702d92',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142910': ['headers',
                                   'd138532446e7167026400f12861abd429c35ac37141a444fd0f127f2c3e9e88c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142913': ['headers',
                                   '92abc4718e7cb86f3a57ac0c2c013598b82c787c50165489f909db8a7411d86c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142918': ['headers',
                                   '99e2d2b1a9ea66f95eb0bb8778248c773844f715dc8f4e7a29663f28356f54b7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142924': ['headers',
                                   'd986572f9af82e6c9e1948c724ccd7d3370c39c1464000ffaeb9fa353a44dfc6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142930': ['headers',
                                   'a1ec76d9c66a0f3db4a0cb00424a63f0715351a9c7225e6bd8c74552f917782f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142965': ['headers',
                                   '22cbc38d0d9240e3ea20c86b9f4293786d0579e2fcd6587224a79ac9d7b44fcb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-142967': ['headers',
                                   'f02f5c6b21197040f7d80ef882952f655b7fe547eddd23586a596f9677296b5d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143002': ['headers',
                                   'b39f944c65521b44f5355cb977894fbffd37199bff4c0b4a2b0606718430fdca',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143009': ['headers',
                                   'a0ba3c81c6c3924e66817b9b46db77a76253193e486be2b646ff05ecc7aab4dc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143036': ['headers',
                                   'fb366866f5d3f0d0ce85d00e28cecd32bf49d4d4824b407267fd1fc2c7656111',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143041': ['headers',
                                   '4033dad8dbe5d1f834b811b9f930895d0f755c65c555b90f310676b6123e44cf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143042': ['headers',
                                   'c63d78952873c5cbb7bd1e7af59901732912668210397f283b952434ef4a4180',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143044': ['headers',
                                   'd4aecb54e32f406b9a139bf11397111fcd082d3bb1d6fdb1712499939bcdbbdc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143047': ['headers',
                                   'b0f2fe4d34961e9b7c951c57edc8f8393b9bd5b7b92280f8657ceb7d74c5ff8f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143060': ['headers',
                                   '8c388bcfd72f6650ed90cacfd830663586a4d16845a11635b5bb89f381552373',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143061': ['headers',
                                   'e585bde706af3f1463d2d204cd8824379eeafb89d16c1705b3a25a8b37496843',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143062': ['headers',
                                   '8a68efda14e4285c7485fcd39035dbfa2d25063ccf39593039a317640a2051ca',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143063': ['headers',
                                   'd91c725d5970795eb5a4af2305bf486cf5020219029478f9062f88b037446b3c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143066': ['headers',
                                   'd8b52c1d6d1122e60069bcd74b2b7d1f999b4df639d618456ad144021059e642',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143067': ['headers',
                                   '2b3543722434f5e59846f45c29969211e41c850371b1e6f5bf483a6190e81a96',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143068': ['headers',
                                   '4c977cd9ab7d396a8856fbcd7eb53076e562ac64084041fab276dd0e1039e399',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143069': ['headers',
                                   '5f5d89d8d303e27226a7b2cb4a14284b1251e2fe03dcedcd81920ee4c52243cd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143070': ['headers',
                                   '5eee4398b60f67a85b19c099caad314b1d590d8a6f2137813cf9f92b11b98e93',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143082': ['headers',
                                   '47b80266bfea602ec3f32bda69b79dc989de4afd55a3fa2d989e8cf3583cf85a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143083': ['headers',
                                   'f66b809f9276215a50cc9df486cc5e9e74afdd63e8a2d3c9206e023a8dced648',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143089': ['headers',
                                   'bfc64483f4835231f80914415f602314ef725a48abb8ae2f3704561033d11dd1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143090': ['headers',
                                   '4db5b280259aea83499e05435d7b8bdd9b65ca6f133b83d95c736d315938f37e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143093': ['headers',
                                   '1d5ad927ee86abb59e486ac587e61c0c6e00792c6bf416803c223ae2c9ca88ad',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143099': ['headers',
                                   'e7ff7dacc6aa509d2d9273e7b5c31a2ff924007cebed3f1beb8f57c4224176ae',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143107': ['headers',
                                   'ed2ce45055420fd6283e2eccfe6e8b6a72e0fbd0665cedc3c729939f88e7295f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143108': ['headers',
                                   '1d99d706ffb79ffbc0611cd0b18ec8d55c07dfd439bd3a1558ae64e23bd232a8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143109': ['headers',
                                   '5cec954a037fd2f22bd8adb1c4073240a9951a42be2a62365eac81632c7fe3c2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143112': ['headers',
                                   '9e2a17bd2b38cfdead839f85e6ae70f0c602ffb72ace0232bc9c509954e8189c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143113': ['headers',
                                   '8bb84d4ad6b34aefcff217157b56b852424d35c13cc524bd3fecb03759b7adfb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143122': ['headers',
                                   '355b7157f4df8788c5ba2e06787d81fae2c83c24bd7a322e6b422562103c6dfc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143128': ['headers',
                                   '5bc10218e10ab1360bb466dec3845a25be0f4d4489f11b4be321f1eca2aa6d90',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143136': ['headers',
                                   '57525e455c80ee034574634130256ef4da73943756bfd1a6f45b1e1bdc075b1a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143137': ['headers',
                                   '5fced33529c711e0b124961810c00f447383ef7b08cd0b28e3bab7067deec9f5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143138': ['headers',
                                   'd8961e962fbc777461d3a77c2c005f62a2fee82edc969a9acc080f9e4e1e155d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143142': ['headers',
                                   '26df1662603e83bcc98c8c52b005f39bb46065600ade6dd6a41f3b659afd0d55',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143147': ['headers',
                                   '9a0fb034d58c2665dac2973053c33278336acd3eaca299bef811ceb22283d712',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143148': ['headers',
                                   '13611726ba09b41e5bf1e66187e75833891bab0437b3046f72870c5521816ef2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143149': ['headers',
                                   '1d1dce9c6abcbb7bb1a70c7f177f86689350bb090cc52489f8294e3b3adc1f4c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143150': ['headers',
                                   'd2288ca8d0da987410d4d297b4c0b177429caa3c3c4c88aeec0829effd39fc20',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143151': ['headers',
                                   '324d7e25cd7ead2f8eaa6a7a19e85b5abfd7180f6ce97d0719210375de532414',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143152': ['headers',
                                   '218f0d3550155b5cc9e7c09ea513e22861e3008e546df6099ce8476a984f9501',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143158': ['headers',
                                   'f62b06f04ddc30548877cb75af90a498a6c20ed1f5e2474e506049901518b729',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143159': ['headers',
                                   'f260c9779ae995e0271332ae6e29675b0379a7a7597d7d73ed655c2c6af1c7f6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143160': ['headers',
                                   '216ab72ad259aed1c4c6bd128b8ffb45ada889111b09e76153d7bd4a25aa695f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143161': ['headers',
                                   'f0d57e30d64549fffaac1f1cf229545520857fc812dccf7c80f013e8b3547d34',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143165': ['headers',
                                   'b24aa2ee5336cbf055c5fd09abe73090fb49a39925bafa76fbdc79bd900e048c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143173': ['headers',
                                   'c217f267c08b7cef4531f54f8dadac1dc8be7530eedb56ae7c2a38982f3b3f34',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143188': ['headers',
                                   'e535035915548b9c7a61747ba10adc240abdd172638bde11c24ad21f0be9c839',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143197': ['headers',
                                   '5d959a9395b565ca6df57a494cb8411871e53ea440d59fc0bac10245a1131cd6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143198': ['headers',
                                   '22c95a7e91a0222ec8a6d2e0b45c69533cdb66befc872dea21e5b12e3e0a1399',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143201': ['headers',
                                   'e6d278db373d6aa62fc5d4763aab73031b63e68ec0a84c8fdb63dba9b1909236',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143202': ['headers',
                                   '37b505264218eb39c5079b04e386b726f0611744a1072812e2467470042657aa',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143203': ['headers',
                                   'b97e4d6cf50373f2206ebd62eb91675257b077a28fae6882fdaea3ada060e3e6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143205': ['headers',
                                   'db2cd04a4b8e5d1ad33eea1e423400bc62f6bb2a6414710e0cace79468a600b4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143207': ['headers',
                                   '101f2dc8a43680931f816625b2e42f737d42ed4f4a91018dbf71681ed84b5d66',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143210': ['headers',
                                   '2a419bacccba137a8d9ce4eb417de95a9241183153f19bd9172ec70142b6f7ce',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143216': ['headers',
                                   'fb1e327058442c6d545351c06953db6df4699178d3558c4bf58bfece860940d1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143217': ['headers',
                                   '92e4accd9eda06cc619b05eb11778573aeffb873d4b61c559153ec62a2787431',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143219': ['headers',
                                   '32a4fce7f366e472e6aaa1a07d38b18ddc2fc5d986ccb993daf40e411a806b7e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143222': ['headers',
                                   '4741a4b38687ab964a4b3ab738b04c4a26034d226d45deca5f447e7cf608431f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143228': ['headers',
                                   '16acb9b8fae07fc0d241a0d164c9c54386e557c79c9edcfb66275dfda40df9ef',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143232': ['headers',
                                   'f4027442420ae682cd551ba1a6499616a463f61eca995d90f32cbe05771277ac',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143234': ['headers',
                                   'bde817d6ceaeaaff1180bc9dcda47996433161c7eb0ac9c08f672df5a4636a12',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143235': ['headers',
                                   '462a6d481ac9e509bf6eee059293d67a28cfc04bc8a691c62daf9659fe151cc7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143240': ['headers',
                                   '65326a479c8276718a462cd0740c6f6bf9cf3eb07e1479b0a517b26253924d76',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143242': ['headers',
                                   'ded4aad785219fbfa5707ab456264a94d80c5ce48387d03841f1b172538acc1f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143253': ['headers',
                                   'dca919706686db4a0dcc3ce16f3d275439b6f2296163b2d9dc6854bf127b11ea',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143254': ['headers',
                                   '640d4a9959b2531ab12118c61ab2ec78de677fc53b1224618940a7f409bcec1a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143256': ['headers',
                                   '73ffea9e1a66c280b575a8affa5260e64f5072e04b9b37821a3f1665114a5aa4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143262': ['headers',
                                   'd6f8c273df33772a31f4f81cf79f2e77994e69a4e41df2920d2b99f167b32c17',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143267': ['headers',
                                   'b8db5e8c84efb0a1a25ab9b838d8bd4391c61e39636c94e72f855f3d97e32bf8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143270': ['headers',
                                   '01faac33f4a6f646079dc5c3c05b63bddf644f12e28136557d09c9c6a0b280fa',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143272': ['headers',
                                   '694ea692150f90d0dcd5b36cf8ba46b4873ccbeb07d7de71edae4299c0521de9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143273': ['headers',
                                   '77a91551aa8e7b3141fcc02cafc0651c5265d8d5ed2b87a611148ac4277db8b4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143276': ['headers',
                                   'e448634fc3ef17eec62b1807e0e5296a2ad08e552f4c56e88d6a6e7cf651e0e1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143277': ['headers',
                                   'dfff08b9da527fd2090ebe239bfa07b518b89e135ed203b8834b7dc68a6d95dc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143284': ['headers',
                                   'a199e4804df5a0f3e5deabd232f36eeb86c9c569c45fcb4227be32ccc2344b67',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143285': ['headers',
                                   '52db98b759c2e9819118a12a98e091794b44d9b70caece4cb5a34a32306b4595',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143287': ['headers',
                                   'f4770d18d81504d8d01479737c371995e28d6c7ffd21ec818afb9a6e2b51f1c4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143290': ['headers',
                                   '8e0db5d3dc6de5aaf5adae3d7f0c02863f64a8a560732b4168e5a08164d15877',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143292': ['headers',
                                   '8f9831a03a4e836ab3cdb916e6166d01b667de1ab3072b79400ff0142213c664',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143300': ['headers',
                                   '7845918c35a4f8b1d39cce5fce69e8831ab1b83f5e568015f3ac11eb4bb2659c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143302': ['headers',
                                   '3901842f6312f4accf2341cc2b5441406648046a0539ab91195df591b692823a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143309': ['headers',
                                   'd9efcb2cf899d42e7ace3fcf8fb1decccc000d673e903fe4a970057c1ab67259',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143311': ['headers',
                                   '5ee63370473cecd3f0ab3192e9490f57a15a688ed3bc7862cdf0292869ffc9d1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143314': ['headers',
                                   '59083762654c48e9ae63e7951a1e5c5cf459a0348759057ea6b6e6474a762796',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143315': ['headers',
                                   '9c73063208de7307a9c47fbd0311e917b11c037b84b01e4b898729389551424c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143332': ['headers',
                                   '354ef8111d2e2e3661c3eb1edd5a7c8d56d2abae2711e274b7fe33bc56b7faf2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143344': ['headers',
                                   'cbd9a9ab159dbb14ccb5ea6ba40e258eb6c1367f02c133a46e4591f5542c4df4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143345': ['headers',
                                   'f426062a85ba03edca5581c029f2dda7cd5f8895b6a419ca176546f27030ee6a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143346': ['headers',
                                   'e9ba885e763d2bd5f5e8e79228e1f9e0437923a7c602d74fb11f23faa2278b46',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143354': ['headers',
                                   '5a9d5521aaccf3a52f538c19b40e43bc92e2cbfa0ac60f923db507d33d4e8ddf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143355': ['headers',
                                   '1bbf88fae1556ce06c3296fc4ea69e497b435b0f670a9559c9a9582556d98914',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143356': ['headers',
                                   'd8245c924fe520e2aeefef6f8e2f0e03aa7420ff84328396e8f407244b9a4e3f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143359': ['headers',
                                   '4a42b93d965155c102a0bcadd1e168a0c9bb2535c69098b06c487d9d18df207b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143365': ['headers',
                                   'b55f3524cc3fb09965e0018ff81ae1e5df0203752f772b944fbe0c3ff65a842a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143382': ['headers',
                                   '03fe48152eb1a85a6a728d60e127992c12efd995fdb71c20a264c451827a3ca7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143399': ['headers',
                                   'c6e2c0f20bea86e34a25bd00a20505a9724a2194306cb9ad179d7ccd3c04efd9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143400': ['headers',
                                   '8c9e7326b0ee5a331d0254e1a9f06a1d6639278a11376b9d7b0e9b2034f1c0a6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143414': ['headers',
                                   '789be5671d7daf58ff89d893b4842f1057d6de472f86e6d66d9f7dbdb80c8cc5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143426': ['headers',
                                   'af0628c1cbbc64b17266c6284563eb21bf32a90cdbb87366e608b47a49d6f140',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143434': ['headers',
                                   '4b5799c32e62d3fe74bebbd04122d8b2a07c0c166eee5d24e7d0e1ab5a3b9fc9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143440': ['headers',
                                   'f2964787fbaad0586342995858cca9edc62656b16d51dbe20269b503a02f8eb2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143441': ['headers',
                                   'f87fd063077ba2fb1500d6633f5d8918339f591552aa0ae0011bea4f06db25fa',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143448': ['headers',
                                   'cbba59ada57f98b0982b22b8eacf4bd9aab5f5e61e78334ea9b33629467b1434',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143461': ['headers',
                                   '473e17de88119a9775d45ebc2b56cd94315faeb1d816e9a9b479ef7c6033b72a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143466': ['headers',
                                   '18b86c0a9545a4cc75aaa0cac23b4d25bca83c6fcc647c930640b961cbc657bf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143471': ['headers',
                                   'f7abce3958aa6cd46ed5d295ce8d53ef77d147fdbeed5b184c3f630d605c523d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143477': ['headers',
                                   'be1fb8f97f975ce5ce1ef0b6425d708e29805f42ac1ca059094b837e1ee52200',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143483': ['headers',
                                   '288c2a16b58306618c7dc2f98afe507f4714b854fb060d67446a77d84b87591e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143489': ['headers',
                                   '9c2bfb09c03ebdaef119ba8e94a0dcfe7f1b6b6d55a65e8f6ed37f360c9eb33f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143490': ['headers',
                                   'd8ead5c6af58c39ef7871fa09b1f16bdafa24b68b2efefec5e70f6e8add59241',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143504': ['headers',
                                   'd51f9c26a02461acce16847b8c04ae3fea489fdb038d286ae7bd79dcaf7b4bcb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143507': ['headers',
                                   'a54f5d70662a8a4203b4d227ba10a3c7230da7d654435e562e0c2c56555297d4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143510': ['headers',
                                   '173a62e231406eb15b88b2757318e2a405448dcf31b7e919e8fa6b75a6dabcd6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143514': ['headers',
                                   'feeda2bedb454b22e85d4e689cab2148ad5647ec4b8b8f9ea04ea72b1761ae3d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143516': ['headers',
                                   '7585a88c6502dd865afeebc662c51a567743a20929c9aff05d8842c9988f1496',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143522': ['headers',
                                   '1d421dc7eac8af608aa778e7206090e694e839a5c8a4a4065cdf32610e834ae4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143524': ['headers',
                                   '0c61e9c719c9eb0e8cc5850ade4e43e783f4431d9c7fee81c2c376ffb2050b5f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143528': ['headers',
                                   '99d7c2cbff4d388db0ddc92727ef9a12d861c067edde2a8de6c87b6902b10dda',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143532': ['headers',
                                   '8f492d35207a5ce2963375fdf4c77ad6d756a8dc8144685190f246961d11c471',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143534': ['headers',
                                   '3a4ee52a08678a49a90bbbc0f03277595e7a47d435e6b20cad110b272d89d307',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143542': ['headers',
                                   '3652266b6692f5f5bcd2015d18eec5ff904d495716ae8c97e5ad5ae1903a2aa3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143551': ['headers',
                                   '1f7dc463922c4e1bf77da10dcca7136f0886037e30d7d02e28afd66265b2fa5e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143552': ['headers',
                                   'b8fb30cc4af4dcfe437bb89afa73f7f87094a6b1943ab4dbc8d0882228b98548',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143553': ['headers',
                                   'c531d373e57703621faa35e3e77a526cfb822b16b0060589ad3af0d5d6d7c851',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143554': ['headers',
                                   '939f42e28879ee511f5b3d1919d266aaffe580bff6fd0643d40f5efe4b7a2228',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143556': ['headers',
                                   '2e8a444450c6a6e313b33661fa902a1b566d503c2260f18250b08bebb6bf5231',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143557': ['headers',
                                   '79b738dbe6e002643741df8d0727f9a99bd3371485c31c690b0145d67912bb0c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143558': ['headers',
                                   '21bda7bf47cd19f3e7505daaf87c9993751c4f81e15b475e53df02c5bf3d3ad9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143559': ['headers',
                                   'd266fa8a10ec70eced8c650ce25d6f718adbe43764bba8b7ee00fdb88433b6b0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143571': ['headers',
                                   '7a27590d6463883197198543d765f818e41acde46ae394b3e3e13c7865626ba9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143572': ['headers',
                                   'e6f1f0257e9575b32bc45805a0ed1ba503604658ef60467a70e57682cf242f6b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143574': ['headers',
                                   'dc62cae595ae120a97cbbf0dcc0811e8bdf107062d495d424c8cc798f48e2676',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143575': ['headers',
                                   'ab3f795562199541421d256c11e15c2796938d844c060e25211beefe5a99556a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143578': ['headers',
                                   '8990fffd3fad3653667285fdab114cd34bd898c939b4b05096300b614307213e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143582': ['headers',
                                   '734e918be2a9e00fd820ff29e48b336796f096405901c7169fe696f04375aa88',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143604': ['headers',
                                   'd8a35aba19e4ecfe9e549174e2b36767c2bbc223cdbf025b0e397a049dce5f8e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143606': ['headers',
                                   'b7374a540f19c9afc3f1df0dfe3db4c998d42384bfe365d591cb9bed9b491502',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143620': ['headers',
                                   '910ad76bbf9d2bb9d2748363b787ea0c4bf4b44ba7c4f01118eb794d89036ba6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143624': ['headers',
                                   'b4b0da0688353a108e35653c14b68cfd7d1adf5b8ff2cfcb96d59dfa5bd23dcb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143625': ['headers',
                                   '83a20f62678d8414d5d25b78667d1e1a7ee3ecac1993edde2f1542168efb38b1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143630': ['headers',
                                   '1f0743680d78c4a807fdddeaeec49160f9dfd7f1791f107f6f93d424efad549b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143632': ['headers',
                                   'f62491184a5cbe1716683f5bfc3795d4baacfce3a355ae76353da4cb72bb683a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143633': ['headers',
                                   '79ff4e0381cd2836eb1e8dd02916561cfe921603ef6d102fe0e1b9ad91de23df',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143638': ['headers',
                                   'a82a99ac8e1abd191ac65e1c9cc2adabcf83a1f99f6e0e2d69c8b0b42d0e1d75',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143639': ['headers',
                                   '908262d7165f74261e5b8c63521f19e908413a13081b50b8b8b5fd369f8b3f9b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143642': ['headers',
                                   'dd6b370e508ea645467d26255a1d39771071d363e7bf5b4e15dda8675f088c0b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143643': ['headers',
                                   '707f93f1a06b1efb24254f8e6f3e853eea66ff06cf3b6093ff5f1629b297b57d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143645': ['headers',
                                   'ec9519ca3a7e4d03e1d4c2b3f7c94e85598a5c95416906e3884870094033f839',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143647': ['headers',
                                   '69a73cbaa5eaf9c697b081b71142bf3de5a667750dd0757008b556b41b69a09f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143661': ['headers',
                                   'caa957befc562557cbd07a2f3694519e84369cabe2c67219324fca80d0fc149d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143663': ['headers',
                                   'c0342f86bac7beec4fd4bff4bd2b0a752e4c082d8b2a1b86a8df8729153785ff',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143675': ['headers',
                                   'b0d9988848257c18af7b9694a6e903d4a544e991b3d0def32395829389be42b8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143678': ['headers',
                                   'ae6da96166764d0222156fcdb61aa43ee17ab04f5e7f5a637b3831c3352619f5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143681': ['headers',
                                   '81e1f72881798a78085a73c00f69cfe9e65f527fb42bfbeb528a803943fa2c56',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143697': ['headers',
                                   '31bd8ef60fb6c1d427a953991289999b2f248acdc0151180be10f7e7dcd8ea0d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143702': ['headers',
                                   'cd433b3179c0cdce744754769e1131d15c269b303262adde6b5662d3763ff368',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143703': ['headers',
                                   '7c1b5818b7a73b858a9ed8fe14309dc548c266c74e040fc805fae2987acb9a50',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143705': ['headers',
                                   '0321a71ddc9e7246c59c265fcd72ed434a95555c5bfb9ef550732244a8228cb5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143717': ['headers',
                                   'eda4507cb6acd6bfcbe7bcd17a25c3db945995b1925cc839ce41be257574ba1f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143720': ['headers',
                                   '217ac7b5055d0865c817d14129e1889c71f25a943ea66e84487ee1613a8537c3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143725': ['headers',
                                   '087d13af09eff8ae87fabf92a39977f7a9951abf0fbff9d91a8f63fbad3dbb3c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143726': ['headers',
                                   '92096a8564f505a6cdea3bf0463b5a03c6a844367ff7858382909711d307d584',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143743': ['headers',
                                   'ecefe071641d3c4ca51dcd99b6dcbdde7eda6c69c931a1d5eb1f1803e6d564c0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143753': ['headers',
                                   '90f09bc87c0731cbba8b5dd1583eefd26304563e0ab895108a48d01dc57c09a9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143754': ['headers',
                                   '980f533a8c1bf35acfd58bfadfb61d0cf57bc4569a0ae0046b47f4bcfce2323d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143755': ['headers',
                                   '7339005c58c0716df80e684d1f5f4e1f38becfc21e3880f2b452e18b263a9810',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143758': ['headers',
                                   '24f6167300335f9fe460f821e803dbe5ebbaf6af7f7651af453e3d0f544d40c5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143763': ['headers',
                                   '832110afed1bed8df80dd531feff4b88f5fb44c62483f278740895f5aab7f920',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143765': ['headers',
                                   '0a99cb5336f9df4cd369bcb68b1d269499c6d510095fa17d3a7795a8c78402ff',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143777': ['headers',
                                   '94b446919dfa57488ff1d10516fe4a3695952d8aaf73f72e4c0b259fb295c4e4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143780': ['headers',
                                   'de185162fd0a89f497eecbd3cf58618ecffc958cdfab3922a4f58614d4bde54a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-143781': ['headers',
                                   '59819f823608f1cdf5b8a2d68c94e44dac6a040525b4ff6abb1fe1bb84158223',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-145903': ['headers',
                                   '3ca023327ce08b0b1101abe3c4128b5fd018204fce242fb1e32a18a86e6c1bd8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-145913': ['headers',
                                   'bad8390c20cc8e7fe8903c2214f334efb33908e9634922dcbf8aa99d5e1ed22d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-145919': ['headers',
                                   '1d80334a1307a049d3ac7ee4cb353fb90f7d763a939cc84edc91f409547dcce3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-23208': ['headers',
                                   '97b6fcc00e0c8c80440e1bf2b8c44859eb6d1e020d07c45d196a38c108369f44',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-23239': ['headers',
                                   '328383a6bbfec95f0b8a55e6cb82c5fd2a075bf8cc61ec3c3d86f74183bbff26',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-23240': ['headers',
                                   '6815b162b4cfba3fe57cc42d2abe4ae233a0084b72f45b81a5643c2ca7ae646d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-23265': ['headers',
                                   '9e1a0666ebf653cf6752d19fa5a294dd6ad83cf7febc930f4cf33dd9d1036cbd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-23377': ['headers',
                                   'bac171494db887e2a1d6531df4e3d63c5cacd67033c1aaf7aee3cc590da828bc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-23385': ['headers',
                                   '1c41256884d8b1571492233954c0197f60079ff48e2c50e83b55010724177d85',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-23393': ['headers',
                                   '8e0b6292fcdc1e02f4ecbd9f5e828a66987fc9e37516e27efbc18e027ce72985',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-31410': ['headers',
                                   'b711dbc97c407ef4d10af6a76960720f8959a93d8dc4e267f2904d87f10a15bc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-31536': ['headers',
                                   'ff88e2d963e9a05d488f3bdb3f2e5068fe97c6a610cc033ad92798e3b3bc96ab',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-31692': ['headers',
                                   '699879af7319df5e7c9a717293758b809f1b4c1dd5e777ed84ff8f7f91725e86',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-43009': ['headers',
                                   'ada6b96a118561cb9e8b8e3063cecff1eefa99c484a5285e381bbeccb6cdbceb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-43034': ['headers',
                                   '6920478d51f530d8ae652539e2aa5bd83302ccc6e9903fbf937c77152686ec2b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-43042': ['headers',
                                   '3e84a61b4dfe63d41d1f17ae8a8a69e2ed17642bdb616d26db3ef90067d7a5fb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-43048': ['headers',
                                   '1ced6cececf794b89439af1e993939d7a70b1622218c6d6f9dea5545a5b5579f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-43213': ['headers',
                                   '4a986206ca00d5447dfef988db65c89f5e26a00737ebef41644a6f0a40d35a9b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-43263': ['headers',
                                   'f05f49787d8b50673563079ef9d1e57f4b951fc7c9b6659bbdf7f4e26fe98272',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-43379': ['headers',
                                   '8922ee9188f9c0812353347b78d282b94478627de594846ed1312155f4ffa2cf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-43464': ['headers',
                                   'fd89bb44409405750700a88fd61bf695764f49ba8637e2f00456fa82d925d47b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-45940': ['headers',
                                   '919a499ee7ac0223a4d63bddf391f4d0e544e1385971bf2c4d664426d25d0f2a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-46181': ['headers',
                                   'f2e6e3f31d2176dd4df4302c7c7c55f14860da8368fb1901552714df87e5868b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-46330': ['headers',
                                   '042c3cd0693ddc43c81eae2a9ed8e9c42f1911ae67180a6f8a467acab76a4943',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-52946': ['headers',
                                   '2c1b150b029a57faacf45f666ea9ebd9f41d34eb147644bbc50fe3bfc21d5e54',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-52991': ['headers',
                                   '1ab43add48dc3d3ae12b4239fdfb5ca2d500c57d56814db7ec64c08d17b88217',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-53024': ['headers',
                                   'b0d3b904f9f82e1ad12b28c3c1fac60b8ca61989e56e84e2b17764b474c180df',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-53178': ['headers',
                                   'af3d60e4245712d33b5ed0a3a1d2e374bb9cd62aabcc297b4dd0d16875ec2f4d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-53250': ['headers',
                                   '503f8f7fa9bce2e4e77c49ed548abc23d606d34992d8f2e99957826830f5ad22',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-53281': ['headers',
                                   'cf3e86b32acc4bc24693f086a990f0cc4048e7c362ac39c3ad66b54ad8024f88',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-53377': ['headers',
                                   'e62331dbe94d17ec8da4589166ca052aea23f05e30e2a076341458382527a645',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-53401': ['headers',
                                   '9c100e9f7db5f510b7cded3957414979003abff44154663c93758bf5b5bbe517',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-63819': ['headers',
                                   '4394b1efc5cf21dea0a8076c0f21010366a3d8bd443b14db480cc688594b2683',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-63825': ['headers',
                                   'c78dd37e919e43a697502a1612525ed10403929f83523e85bdcca287a95105cc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-63879': ['headers',
                                   '0a1a7be046b501f07af46542f2ecc05c042f4a05f6a5a841d7fc38e2695bf6ae',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-64036': ['headers',
                                   '3be34083edf7670af3d8e1fa018ef4bbdf5b954419a692a3dfc39b7fd2286a7d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-64052': ['headers',
                                   '20ad41eed825ad83ffd67b5afcfd4cde67ac9f41d8a1e3e0a93b58de8876aa78',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-64077': ['headers',
                                   'b54c0398fe6dfda326045fb0d09dbbbf59fe3c3236eb036ab967abd8c9ae7f24',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-64078': ['headers',
                                   'a39b09ed8f169b393825dcf39ef28e7f988cfdfcee2c52b967a917c98ed4ed21',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-64523': ['headers',
                                   'efbf557a8cf10133871c5bdefca3e1e0ab8f7985159e7452bd353e5b682538e1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68081': ['headers',
                                   'f381e5fa138270c76661e6dcf9b2d7fe477f645b3fcfe1ff26fb93181c7e565a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68103': ['headers',
                                   '10790aa31005520a01d193934005b92d7c68870a6f23d2e2410a2f3bddbe4a18',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68152': ['headers',
                                   'fc0a67eaf07824577b2a9daa091f1d600330c3e471333e55f6245e62e4c816a5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68198': ['headers',
                                   'dcc32f32cd32f6567ac1838ab22929b236e6317aba24a886639af0df83edb2dc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68245': ['headers',
                                   'd114cb08f61668cf61d0a1379fb0302f61f73489fb6f29dc1e99d257591f8623',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68257': ['headers',
                                   '392f0e1fc87c7dfa2708f29465e15f9518c05128058b7c560d3faeb0a8fc0c66',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68323': ['headers',
                                   '6334bfa346cd513b346331952c89abd039b239c8e8f0b91f89031a92dbaaede0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68401': ['headers',
                                   '8fe7b91967dc77ce9b5c4d4beab261152403d363c28989d415c012b6916e54e6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68404': ['headers',
                                   'fce88d52cab170d00b8dfed93fa5ea0af0ddcd40ddcac4cf8e54a372067d7148',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68409': ['headers',
                                   '0145f35b93498f6b2ccc13944d7431eca43238d3d2819c30cc28f8c845750dad',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68426': ['headers',
                                   '6f8af88a92c5c68d6170d9db198f0d1394c43b75f49c2418fb458d230dda939a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68447': ['headers',
                                   '4c3d0762a06cda64b11418405e1eca6559218b1098c6e6fdb14d54b2cdd07352',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68451': ['headers',
                                   '974013ae18ea9fd05f92e6ddb04ca4a3bf532b5b95b2e4247575c0a089639fe0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68470': ['headers',
                                   '5301b95f910f6f02f246eedfd5104fc61afd3f7154118f84ca7ea312c6f5e4b6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-68471': ['headers',
                                   '547efdadb198c166134b3332c4291eedcaf83757a8b7b17a3e73164dbcbe3b3c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72111': ['headers',
                                   'b768b2839f4c658f21a78e369165603dc68fd9e07e118deeeb0995cca6409601',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72162': ['headers',
                                   '3b8740bc0496f582bc6a417ce87aa67365ac61413d457f037ac851b6b8ccec97',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72198': ['headers',
                                   '06f11e77848eb4c5443634b44e56d1a014d8e853a5ee8f4767ffda8a12c8f790',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72288': ['headers',
                                   '50597dfdd4f79ebf136d82a3541ac7ff413114fd0e80220dfe7f37793eab3bb3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72375': ['headers',
                                   '35edaf92d3a2568113d7d4e6c90e3af1193af9fd68c29925a37b1e8c23f1d134',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72380': ['headers',
                                   '4310a189b209e2340e4f36fffeaee7f4e605f258d0dfe24b2d87b796a0565812',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72383': ['headers',
                                   '5e5987458590b6aa70d4e61840a01e230d8e93a7c30326f1397950f2e512dca1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72413': ['headers',
                                   '32ae97e5a4aeb3189022d8ee4a69aa7aaa1d2c12b69185cb5930e25e01a1b83f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72423': ['headers',
                                   'b52e73cdcf6a70e718cd88bb3baaf17a7775404d51e72487a9a96c1026ca272d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72472': ['headers',
                                   '2f66f90b1846339ab976a6f0714b870ae4a011285e36af2f0bb277eec3ca32db',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72493': ['headers',
                                   'c0c806663f97367ebd11eaa20129360a7e69cf6d4ba240055b04fea06e71c881',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-72494': ['headers',
                                   'a7d3b1c071a02f2eb9331307c4a70197a5606160294646bc33e53d06be7c4ff9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74257': ['headers',
                                   'a0a81b527cfc7639ff4284b2c95ff3a2937e74243d26c136d2bcbb8fb342282d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74268': ['headers',
                                   '728938a103430df83238bf331bd484bf064c3045ff98c323d71b84332f6dfd91',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74269': ['headers',
                                   'c72fc796f06c7ef062e470918dce6628737494ad01a62cf71f462e9be6baa6bd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74314': ['headers',
                                   'e44153a1b0490f64e6957f1c6906f0945e9c31bc680a245d8daae4166616ef1d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74317': ['headers',
                                   'e29e14b55717b2932483377d9489faa46f99be20d76ae22c40c079af5e99e850',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74334': ['headers',
                                   'c52de62df71af63b6841b875f7f8b7c54369ee94554b3837bdeb2fc1e9de71bf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74344': ['headers',
                                   '417ebc66a58bcf93fe28012839d22e2b4355f26d5217d33b70b967b7e0f9a35a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74347': ['headers',
                                   '2325ad754db392a4e339ba81cc2e7802eba0ab81b82b6acfdd245adca84ad262',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74350': ['headers',
                                   '746e3234bdd839404d1e24e0c05415603797dc4841b05738efb150ad57afcf65',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74385': ['headers',
                                   '430a10d694847a68ada86a6b080bbafdb02a22e1a84a80db7f00b41732c38afc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74388': ['headers',
                                   '5a35879c80cd3aaf6ec71bf0c65501709913a06ab1ecdf27e37897808c65cba9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74446': ['headers',
                                   '79bd27bcf37fb9ce45eea6e15591a8ee44f76327594113b4170a87665d3ed05c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74454': ['headers',
                                   '1f25922af5d5275828b8cade440c3aceffc8e2cf47167406e6a8bb083b69fd88',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74465': ['headers',
                                   '94bcf1a1a76dcdbf3e5619fc2f0f4468beac8af514689d87a3bffc68f4aa42be',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74470': ['headers',
                                   'b83ad68816bcc8e7d55fa7ddd181c35af6195294811ac5951ae0b7f710c4ed7d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74506': ['headers',
                                   '45af81667c0c02ee601f8eebf6397f1489638ef18ad2217665ba56a4c2d2b675',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74510': ['headers',
                                   'bf4aeba6d1ec67a16a14cc34d032526daaed7f717bf32bd0c9f6e62ca9791b59',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74522': ['headers',
                                   '7238351ef6806c331b641b789b391af0758c55f2a6fef73b498d0e99ca873613',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74530': ['headers',
                                   '440cdbb611b6df383274228d30014bf6adbe3489b5ae6b05f50c6f2ad943b03b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74533': ['headers',
                                   '30e1b68c859ee3f5df567caaa5585017e20e8b46b1bf8bafc865c4c6145abb40',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74534': ['headers',
                                   'ef355638e2acaad136530e83dd44763cdf3d23d294d3c01cebab63e7dda6ff92',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74535': ['headers',
                                   '2857fc41658117c86ab2fb81d4feb13d8324f5ff50455f9bc7d319eee3a0988e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74537': ['headers',
                                   'b3624d3f059ed8bbb8d560d63d37ae64f510453736fe97e36516ba286b6e1f78',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74565': ['headers',
                                   '040f75578b231214ae40182078aab2751fca2851180c3bb7fb1244e7cf080e00',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74578': ['headers',
                                   'df91c90edfbc1c1359b0082a42145169217a9b814781569c463050762abba48b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74677': ['headers',
                                   'f904bc42322432e08f10ffa09e9307599e5807facac2aeea8ad6be9a1216203d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74684': ['headers',
                                   '00ee1c7bac4a7c04190ca8b21008612bd582c80038c5190f248b70fe090e9726',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74700': ['headers',
                                   '2f3de41d40919f1e185293b7e93c903c57694a3bf7ac3f4484172a3e91b2b95e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74714': ['headers',
                                   '45a4bcefbbd26dc6c769b65a69253c4b90d58d23eb45fbd2f40bb2008e4f0b07',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74715': ['headers',
                                   '6a08e9a4a6db6af68f2274b1195773e9e8d84351fc403865f4c19c51defcad8d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74723': ['headers',
                                   '0e0e9254602d9e45c0c6636fd61ecea3c04cdf8c62453c11e9e69f758718031c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74724': ['headers',
                                   '54d782e52cba0f89ded6399c461faf0ae4045f032c3ff8a7140b05e62d636ca2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74744': ['headers',
                                   '73c49e96fc6a755bce89eed8354fc33b5bd35cd5786b062f8257ca92cb995870',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-74752': ['headers',
                                   '7d14c48ae30be4468a0b7464774a902aacf2adeecb9871c25054830ba235a2cd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80551': ['headers',
                                   '1a16b2ffc4af3df6983934c7c43b31a386fa5e58222ddf3734bec2434c44238c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80554': ['headers',
                                   'ec2695090d432d47ae91c8351e9d4f68915ec4c455f697d0570bd651270ba436',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80631': ['headers',
                                   'bb80fcc3c4025ae2b2b974277cf090094409f50cc7fa583709e49297a4688c5d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80634': ['headers',
                                   '9366073595c8c4a86f9d2380b491f78654f740297e96110606630bf51f507a85',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80668': ['headers',
                                   '6600589223c19ffa3c30a1372dbd4d61292643d32060c669ad5859217258c2b1',
                                   'sanitized_uapi_header'],
                'CVE-2026-80671': ['headers',
                                   '5b5916cfdabd44a076eca143b2cc93b2852e9b0ca0de75d2ad887e7d5ccc1af0',
                                   'perf_payload_absent'],
                'CVE-2026-80681': ['headers',
                                   'ef56b876ecd9b0126f7ce4d2a68cd31113d354b122ee63402afd9f5daac4c3a4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80691': ['headers',
                                   '37539e86afc08568210bd3b1c76969e6f439f26a393c6de9f86fd65c82a62014',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80692': ['headers',
                                   'c20dfbcc688efba644b1a2d3cf7ff548ef1ad3382ee41bf2e87542d4d8374f2e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80693': ['headers',
                                   '5059553fddd76cc8807556f390e18ef97ac94eecf7512fcc9874b79e4f730171',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80700': ['headers',
                                   '2f7f8ba19429dc97b8ebc4d34edfe8f82deb541bb2be4226ad280ddff0cb3185',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80702': ['headers',
                                   'a142d22c4e3ffbab6c414efb752865a34031cff80cc57aa6dec3be5531872b44',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80710': ['headers',
                                   '1598dd08f6118a5816466d9633d4ad1f3ff250f9e84b16ee720d383e0e5acb3f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80714': ['headers',
                                   'ddf858f24f982cf96bd8da17a068e801a6874dfaa76a3cf9a4df43c8acc8cf6c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80716': ['headers',
                                   '251896e8659ab2a45566e7a62d6b7f5936e1d3f462d26e2354340f6f447e2896',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80718': ['headers',
                                   '9dcdc993ca5f79a31d0f500f9d7d454b9faec28423ed57688d27e3505031a6ba',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80721': ['headers',
                                   '5a5ab3dfe76de5349301a5823e7c0c182c5352816b1f4dd5a211c5c0d927bfa9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80725': ['headers',
                                   'a46aa44e41ea5c18e3a8bc2b98042f8c1a4e8f9d8de5e6f280e9119fffa39068',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80837': ['headers',
                                   'eebcf1babce8b6b1ac3373b45950635c8f2538c31b4391e8d1070359cad4b77e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80841': ['headers',
                                   '148ad83cbe3aa4181a9671597d37c2f254cfd82c9cc6183f3b5cbf26bd046dac',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80852': ['headers',
                                   '08508c52279099e790bdcc979c291d0b6be7b2bcae0a1b7569722390372ca928',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80864': ['headers',
                                   '4081dac6c2c27989cfb6ab67be17b294b15feaf46f09b7cbfb6d723679264dc0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80891': ['headers',
                                   'b629e6dccf37cfcea2382c14e5d63af0703159dcab4d1f7d90540ffcf62072f5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80905': ['headers',
                                   '5be72ab97a6661477de9d2f1cb8dff77e7dd97f992289a12e5f8d36734b46cec',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80937': ['headers',
                                   'b9eef4791b3322b0d7dc5b554fd2e5707f8d1f2350d8504fe84716d03270ab4f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80980': ['headers',
                                   '50f7302002ba291986656329b21600683a13172fb40e69c1e1cfb0aef0c1bd84',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80982': ['headers',
                                   'b013ab9cfd2522856676eafc1f2ca427a853e7ca2effc7d2889df97606c72303',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-80991': ['headers',
                                   '5df72667505e45543c88fceb8c0ed7d21480ebab9b48f6deee2e0ccc755e16ec',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89448': ['headers',
                                   'b7f23740a9e92a08c755ddb5890f5e8cd61e2f0e047b2757c856b3a8b24ef7cd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89481': ['headers',
                                   '6fb65d9eeff8ea08f2e782a9d1616b3030442ff643b7225dea2717d40d4f6c9f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89492': ['headers',
                                   '404f1d55066a553a5d35ab5f1046dd3b753702a73a804f7df02b7348e614c5dd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89520': ['headers',
                                   '2ac429f79c01f2b22563c00817ebf00d3fe509130d2c79d4e3e7140bb821b63d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89526': ['headers',
                                   '8ecf076421ac40f3c2f0b200fcea36093d590f2077158d018a0d0cd118419f9f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89528': ['headers',
                                   '36419024cdbd607d71d59f302877cf044c1c29d15ce872d1e459055e3861ec7a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89530': ['headers',
                                   'c46ca179828fab2601aaf0a0c1597c4f7438f86c751e9065feef9ac6e8497594',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89531': ['headers',
                                   'cea5ac80b24bad9d1dcbdf96e2ce40e762d07709cf362e0958fa9c0b35658c96',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89537': ['headers',
                                   'a2d9352b99ea703c4c59246a732cc5e3c488245c2d503f5f44f2012c1e84fc54',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89544': ['headers',
                                   '057367779465629de08e9969ba5a0e51ed7009058e3f3d9409c9ee3622f925f7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89550': ['headers',
                                   '4cac6d75a02764ba214260e543ac6e32d99d2cfec8008f9a9ce409709b85af4b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89564': ['headers',
                                   '7a20969f2863607be8289699e56508a73a58cd8027b50ea42002eedf4ce062fb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89565': ['headers',
                                   '4067eab46a49b9a50118dc99a7566aa2c47c6323047eec69cee888a295bab89c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89580': ['headers',
                                   '003111c77d0f762198e473ab381233a19dd6048b0da8c973f37e10b324c46adb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89622': ['headers',
                                   'b151cf87c703d443c4948146f21ffc292fb29a43efd90c8eaf536cec1fc956c6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89631': ['headers',
                                   'c8bd7cc048e5d6d0335f23ac1299f677e896306cea1e5fc44802ba635a3fdbd3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89633': ['headers',
                                   '94bc9a52f359b80606796c7ecf03a684d1094c1f77c1e2f4e8487db6b8ab0c4a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89637': ['headers',
                                   '1ff194982d585626f1e00aaf35f5d0275d1a57a9529ab9a99feff342075f003e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89638': ['headers',
                                   '213999563935b2716b9527e4aa8521999580365deaae9c6c5e8dc9d7e4e9d9ae',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89652': ['headers',
                                   '462771f5f52ef9ef4926e9c338107b81480f2bd65ed7b91722414d48b4aa7a96',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89659': ['headers',
                                   'e026898d9f67fd84ca014db75e72b1dfe655c9d7325ad1599a191d83d9953aa3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89675': ['headers',
                                   '11574ee00f403ed6b840a9c83814fec3670b371ce7165046cbf192f671655a38',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89676': ['headers',
                                   'b06e57523064e6373884d2e4e116675983450945da514bbd3971233efcada61f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89680': ['headers',
                                   '6d43d3c519e0a3709bd7e3a2de238b0c6de16695d44cec684da500232eaa40d7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89685': ['headers',
                                   'e24f20a3782ef7e3ff68921ffa42bedf4df81bb6773faad0bdc17185cafc8503',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89707': ['headers',
                                   '8ad4ce203e659759ee74ce4828fa43b3d14984bef246a07318f030a9e810244a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89708': ['headers',
                                   '3e08adc9f9e2350f804f5d47f368e9eec678676badc06edc8c8321b1dda98702',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89788': ['headers',
                                   '953973e4bbef33c06fada15f8057bb85f9df86c7a42bf6bce845e23b8ec9cd63',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89803': ['headers',
                                   '7afa2375856b01dc5a165ca8e43b6856bdd9f3eea2c5c7daa64f4c33c3764a60',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89810': ['headers',
                                   'c45f2d9af7bd4dc1769dc5ac61d1fad0f056ec6d63288f3928470be9d71c0577',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89837': ['headers',
                                   'de1647992065c742dff75f1eae573b652d0e4c0ce5d524464bd6fd1bea71a725',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89913': ['headers',
                                   '5541d33bce2d38eb6053733454727b974deceeb68ff756b5fdf404ae01cd366a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-89922': ['headers',
                                   '99e9594aaee85ee1272a7fd2a77658f6972f6aa4dfed8cce7a03b805b2346e0b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90003': ['headers',
                                   '395af9b366d58860f70148ec170c9fc3d1ca861105a4cc266d6771bee5a8e6dc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90037': ['headers',
                                   'c3ee608eb4d9daad760695d822ce94c02da696118bff0b5e9703f5b44df6bbad',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90048': ['headers',
                                   'bb7974d1ed73c2f23936d3269656aa1f812b6611118085a337a2c8cdf6876ba6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90057': ['headers',
                                   '6ea98b820e35a89eacec427ef5e692f9acc872aaea90e631f12a0b5476d607fe',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90092': ['headers',
                                   'bdfb1872b87bd641344ef67ac911da19ff0583fa1dec9e361d811ea3ab1ec7cb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90093': ['headers',
                                   '84dbc160e78f0da1107a67794d6bf42c95cdc9dc03336b12eedfc0c3a029be95',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90104': ['headers',
                                   'f2ecc302f1b2a905e07465d540cb11b94f3aab3adfa887d5c9ae12cb4bee6101',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90108': ['headers',
                                   '8cc7942f626539695e3d2f12f80f5a2f3ab5cf1c5140f7f276a53c7da47493cd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90111': ['headers',
                                   'c48e33d6ee5f56efb9bcfb9433b0c3c95e6d25384afa37d475f95392f0207397',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90148': ['headers',
                                   '831b30bae2f93b73782bc783cf28f5a56a3a6a88b381e009cb31eb690af00ae3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90149': ['headers',
                                   '6bf4b5e03947a7f833661158f6f6ab13655ffb33d07b0ed8209aa0ae0d4d8499',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90150': ['headers',
                                   'ed112e8987403c6ef6816c9bf7a214b93d927252f882807ac9bd59f838ba1c1e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90152': ['headers',
                                   '90894db443efbdbdec87f767463eca54a709379f1cee45032665e6746cd69331',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90155': ['headers',
                                   '0000817b0bb76b2a5a896704b2d9a28582df027844bb49f3df012b4b4bb2aec7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90161': ['headers',
                                   'c457b3700f22861a12d298cb7b51e3500c7e46bdede8c7e40ab7e713128ee0bf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90162': ['headers',
                                   'bf2b49de891d23ad4ebbe8b292ba9c566f18f2017e31f1c26a9db68e1023036a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90167': ['headers',
                                   '388c6c9ff017c0920204bf77401fa4d900f961152bae08c75038516778888155',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90169': ['headers',
                                   '63d0dd4418e075cd9b5d93d328c0aa69ff92d6f18434cdc49a3c73dc9156ab18',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90199': ['headers',
                                   'a90b5bb392f8278e90d73a7fa4c1b393f1a504cbcf65134a5c45a3e33f843f53',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90200': ['headers',
                                   'c196b75257b0d65698a6568123cc61d6bdd9868d7170637e7bde8168e4bbc9e1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90204': ['headers',
                                   'd6f0ee6d6414ef33e4e6ebb5aad81cf5e79727e49ec884cf1b309483d513ed7a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90205': ['headers',
                                   '4c95e1d4eeb20d15b14259b869fbdb7616abe1e3927cc896fbd146de1f7a7a4b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90217': ['headers',
                                   '42cc3a66fd4fe4b7b5d50c9bc13c2dcb30df007f28c3de82e3d8a13111059ba2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90227': ['headers',
                                   'c1e1c65c6d322b36782d8bc10e89e899e311ab5748d4b860d662f7283b6dd997',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90237': ['headers',
                                   'b6e344d00ecd93f63d6260378aa0efe3ccdc422217b8b30f17cddbc8c6bf9bc2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90256': ['headers',
                                   'f313a0e82e96d7979346590b92c022f0ac3cb6d14c798d805373173af7cf4bf2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90313': ['headers',
                                   '6e0e42f69168ab97ca55e252869de319eb44a4b8ee8d73ce9306624b7e207251',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90317': ['headers',
                                   '3c592a085e5395b2ce91368b27f947ec7c46569ba091b31523dd0681cbc9f5fc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90320': ['headers',
                                   'be409761710d7d11b83dc07e27470ed535aeaf1343bd1fc2575d84a7a66ddaaa',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90321': ['headers',
                                   '363358c672d793e8cee1fd78fdd1cfa89e32012465cdd0bd6b0d7ca44bef2b52',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90324': ['headers',
                                   '01f3a4c6284a7eddad98eb2963ba41d6bdbef6b5dcdd52d4309d887a7307d8a8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90343': ['headers',
                                   '616e02354e08974b743ced5e1c26c139c1f8823aed82e44b0c766921e6e6e1b0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90375': ['headers',
                                   '547e5fcbc849398d9ea3bf69ce2d45d71d1e9505a94b10447323872ba85e9e49',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90380': ['headers',
                                   '4df1bd00f546f52fbae6827e64e976c426d13f486b2d60b9da68d94f55254b17',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90392': ['headers',
                                   'e8733b0213f854cf789c84d0a3e5bd3a0ac7d77d9513f5526f6b545c460f93b2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90398': ['headers',
                                   'cfaed9e177ca5175e3181273947d7425ab76d8394cecb3d6266da2df7fdfaeae',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-90417': ['headers',
                                   '97e99a0cb8263388d21a8a80609654d50caa9253ed9f88da1a003d9c9e726db4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-92499': ['headers',
                                   '9a5b3244704ffdf6eb59972e8526a45c93246407fab9d52f47a87d3d1fbbe01b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-92507': ['headers',
                                   '7e782076901311c1b5d15769351ded29e16fb2b95c170cf0a4b2f53eed759063',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-92509': ['headers',
                                   'f74d6e7611a1ce427bdec837671cc1fc72a00040ab55bc732e998aa754a50859',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-92510': ['headers',
                                   'd2f0738cbb6508a1b354ebb8e1a9159fb8d28268d8f5b77c3203c389be686dee',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-92511': ['headers',
                                   '090855391ef12cd6ca063a57d490969adb65bbe8a9f21ea837989234f63f6665',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-92512': ['headers',
                                   '16e0b2884f5420b81bc0621773550737b8c5dba1a2993b41ee735a13eb84a9f4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93105': ['headers',
                                   '8ab9db3f21786295f359359577dd8e8c6feafe5cb589e443977eee6896289997',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93125': ['headers',
                                   'd51e490d32899ff59623817ba7f23427cef03bb667a219a386d51b1107b5c410',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93144': ['headers',
                                   '9804f0825b889f75aac565ec9318de40f8dd444dead40653cafe4f2873d689ef',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93148': ['headers',
                                   '0cb7045ec98640ff28e51922f577ad6546d482e5a2693a6ad237069b339284fa',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93154': ['headers',
                                   'f0fe0f21599dcb6c11e4ecc991895016b5070943b73a81876d868c2380c273d9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93175': ['headers',
                                   '06442f58870f9b8a44865e64c042716bc8744eb49ba088866c343700eea867e6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93176': ['headers',
                                   'cbdd00505d7b0a535f4971b68cf14c583d4e1305b3673f68d89f7f7f630e99d2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93192': ['headers',
                                   '4a1093b535c10f5c757401ced0d76578be77d25dfd2ef93010e85c2815f9dba2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93196': ['headers',
                                   '158716fb43ced19b1ac49ade2002247c10f0abb6c0964cc74cfe2def330397d0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93199': ['headers',
                                   '244a71acd2ae4fbb24d5b47c59b526e5c78533c576024b132b2938a33265d0ec',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93210': ['headers',
                                   '8cd992268f2ee7f7fcee2e2e35d75feb57b5622afefe8aee732efa0c6c908f86',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93221': ['headers',
                                   '80eb991551663b842a462582e0773b2a35262f1173def9c7aa755373eeb2e048',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93282': ['headers',
                                   '1293af1c5517a8d7a36b389dcd7b796af948f32ad8588e68c64b94ee30181f3d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93787': ['headers',
                                   '05624587e1b2951889bd9f32e54c41a643e138a3909ebd2eacf4475bd167ef15',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93790': ['headers',
                                   'dba0f044ce1d4f12524acfca31c23e3482e13bad7d4154b8b2a08c92586833a2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93792': ['headers',
                                   '7d2c91ef1019b8af7fae988c06e0e9e798f5500d45510b6241a36abf083765c5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93796': ['headers',
                                   'cbadb07b7b175b9849f2550e95eb3cc0f1ea34a77e27c64266404a8d3eb3f1c9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93806': ['headers',
                                   'b152110c6bdbf74db47d7bdf0e9021d8925072d493a21614f13c1ab09d7b9f3c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93817': ['headers',
                                   '1517d093436e14727f0b20082b66190b7b4a1be96a30e148f813ad09412075ac',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93824': ['headers',
                                   '1f3883f39a1c749cedc174ea6c76ca2a082dffe1c74a7604a6ce721f59c2daee',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-93828': ['headers',
                                   '289f9d4894c14fb1e3b3a1d34c078ace2a0a9b3c01ef5c6749fd36c5b4cbda65',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97415': ['headers',
                                   '42c8d3a3ea78b32156e152b867f2b3c8b0e40861b819c89c1c36d584f0ea2885',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97429': ['headers',
                                   'd4baeafd4fffd7aa0ebf8758b37fd18e96ce98b3725212ce02f0b52cdd1f6c69',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97442': ['headers',
                                   '4f7e9a38ae6c1590e9e254cb33d8694fcece7e4f26b8803c66b4115250cf5c40',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97493': ['headers',
                                   'ea1305daa95d319dcba371ce0c3a418499cc9633163dae044b02865049953892',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97497': ['headers',
                                   '5d7d6f583a4ea17f9549471967a20c9cf7d5f64432da716fb1f05fd2227b0fd7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97513': ['headers',
                                   '19857dcf3012285a4730b11fe7103bca56dd6317ff000885dda14b2f3d46a197',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97530': ['headers',
                                   'bf5d9a4607f32d4ebf0da627134df4e870f446ea44bfdbb445585fbf4cdb2bc9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97555': ['headers',
                                   '0048ac221e3686e6df1501d677a4b871c37921aed8a68bcb5689790876b954c0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97557': ['headers',
                                   '8a0563a3b4ffb90f23d271a68f9a56b26f6a60cb474deffeeab6b2018d646b2e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97562': ['headers',
                                   '4e5a23f14ad43bf69bbf0d41c1b405cd1dade8fc82e4ea55bff9bb6349472346',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97564': ['headers',
                                   '752ae06fb12c24595c0fdfc1cd01700b6ea3080186faf0b503a8a61f89425346',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97565': ['headers',
                                   '57bf15d4c4ff1f516d65debde93814dea42111113dfd1cb6e74b295e0395e2fa',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97581': ['headers',
                                   '2062e928bd8b343f5d6e50dac9310f8fcb8e000e82ab0cab9ad4ea36200419ae',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97603': ['headers',
                                   '51d9362915f3c0fd71364af0e4e9514c44c42d3a44ebcd494a987a84da33d803',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97615': ['headers',
                                   'c404d37a55aab75e4581ef54b776ec8c12860cc469718056fe699f0bad9ed862',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97906': ['headers',
                                   'cf0bb99cf20b86698730d2029ad7bc9c3ba6cf3e55ef16f455becc4aca0b59c1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97960': ['headers',
                                   '283764030007328f825ed57e053fca8b8d10431ecfc56beeaa129d1fcebef05a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-97988': ['headers',
                                   'e8f350de5a1772a06a08dbd93c8e732d3ebc8b40e0a14ba66e959f8668219a90',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98017': ['headers',
                                   '844001e6f634a89fe484666ccc3051587f6f77e4a73676664ce54192e5f574f1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98019': ['headers',
                                   '2d716ba08dd464b79f06462e42628844de07565f23d14ae2499d09e8e1df50d5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98033': ['headers',
                                   'cbb2e15748d6f8504b7f3a7856217d931aedf7e6fe7774af68630be66144477b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98034': ['headers',
                                   '9dcf43c26dc8320e8b7ff3e38af5b7f1fbc0d4500486238ae1c78bae7f58e54a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98041': ['headers',
                                   '739e5ae925a638f999c6eed28b0208382c159a35a3d903527da584c993689de7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98056': ['headers',
                                   'e3ce66815844b491dc9f52644bf8ff31073a1417eb6c4d8ef3a9d7d1cc7cb0ad',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98084': ['headers',
                                   '56afe5431234a76d3cde0c33dd4d9c9b0506136723e04c170bc605e35696f9eb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98085': ['headers',
                                   '013f0a8fcb52b5cb531054a4ffa34fffbf416988580a4c225c3a6aa3fe52a3fc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98104': ['headers',
                                   '61ef278face87ee309b78fabcdec185b3294a92bc9f3aebd2cf40e1376ced2c5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98107': ['headers',
                                   '096d8241b08b722940bc66604b716511cd756fedd9b9b2f16fcdade201ce1ff7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98115': ['headers',
                                   '2be59d89068e3ce2db8761c1ca53b73406cefdcb3d24e4f872b378ccf8366032',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98134': ['headers',
                                   '193da78ea6b2e6bda0800a630ebb14673318ba5b251ced9f04f196b17da67802',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98164': ['headers',
                                   'ce1e1c3f525e8e0e17840d7b38fbc0ba5fe4c7daa4ce72f36632eebd3edce73e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98167': ['headers',
                                   '06e8bc6fc17f834b916906b7853fd07cd434307fad5e64ce5b2867a3aaeb8239',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98171': ['headers',
                                   'af54bd5197f91e47c4c7ac4561e640b257ca7f96c2a173976ae7c106386cb91d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98222': ['headers',
                                   '18c8a9ce577e08b363023b281058db589662143a34aac97ded78d67a66a75673',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98229': ['headers',
                                   'f52ad4925e9011c84b2893fa415af89b6a0efef2cf8d58c24cdec6ad52d6e621',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98260': ['headers',
                                   '69e6576cb046b79718c1bc8635450b931060cc3052092cde8b4ebe312b2c7c1a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98283': ['headers',
                                   '6132a00950bcf3beea8d10bc7495c591281c536fbee79670197cf4ed49d0ecc3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98332': ['headers',
                                   'c8878af0a7d93c5049cbdc2a5940d6972c8c44160feddcdaafd0244760eeaa8d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98333': ['headers',
                                   '5877893a3e64261f470a1093ef7519cb2e8f945ce1d6af747bcead1eedb284f1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98341': ['headers',
                                   '7d78fab5d0c51308fb6eb543d32479f75e24932ed6e775ccbc1f50ade6ecbdf3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98359': ['headers',
                                   '644af73ba395afbaca17f7e553e7ca6b0dd3424d8f3f13a3510f01977e2183d4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98364': ['headers',
                                   'febc22b83d2869daf7268e3c75aeb8cc1e736642d964975a58df0ba968a26c23',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98365': ['headers',
                                   '360d182e7318d95fa198d8c02cb8a94405756d532d26fa765c20b147518ae449',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98420': ['headers',
                                   'c8c29070bd72a2cb96bb8f0f35e954c5a7ddf949acfd062a819f341bba4d3894',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98432': ['headers',
                                   '090d91ea723729333d821a70c1d16535418713bdaa288ba533ca818c12669d46',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98439': ['headers',
                                   '13374b1c717f8aeff4892ed8200f8818827439a981121b8bbf6bd619924ec6c6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98441': ['headers',
                                   'ce023cc0240b0318ce5418f39ea6f84757ae1a1fe8c519d689433a88c15cc0b4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98442': ['headers',
                                   '649d32615f03e2e9de294a91a9c9cc7b4f133ee8f38b0aaefec3531bd1a37d87',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98454': ['headers',
                                   '0a5d6d025375dddc37bb6b506b6ceb259d32240dc28cc3a21de1d6e62da2503f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98456': ['headers',
                                   '60f7e172839e16f056c073b2f463ea42cc75251fc71704d37db6bf687320b474',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98457': ['headers',
                                   '6a34e877105377460c5ce3c1a700e1ce6232e3fb65c93193d91929ea3a9b2421',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98459': ['headers',
                                   'f76512666570aaada17b3051b1e1b3201bb2d0be36a88d0fa1504c36225600b7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98462': ['headers',
                                   'a5306e65ca8d712e3561dc7b7cebd1b9c2826d681e214cb2a9ead42c05aa814f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98464': ['headers',
                                   'fa73d9835f832dd4487fe8e163bcf7afb1dd316d4a6b19a45ddce425e95fd3e7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98479': ['headers',
                                   '9f1d377fcce430ed9f3f2b6fedbf0d0757c564fc002dd0864be4fe2793f0c23b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98487': ['headers',
                                   '36548ad3feb801744ffd201c83fcd7521a541477acf73ae4167e5b04d43a023f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98490': ['headers',
                                   '1ec3b03b348fdc0140cd0c7d4c1e6f5b53f8f6759be047933892f797720afdf4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98491': ['headers',
                                   'a5c0c435d6446c94326995f7c21e139f7e574e1b8db719f89187e0291b365d93',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98503': ['headers',
                                   '75c50b02d21feb12c2e07fd75272fb7917603c41c33baab076dae3c6c9157904',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98515': ['headers',
                                   '7d7a37cc871d499046b6068dd4cb20e3cc941c17573d8fd0be8497b7a2b0d080',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98524': ['headers',
                                   '826859ec24dcc1a478c12b476d87bf97bf33704c77565e8a49086c74fcd793fe',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98526': ['headers',
                                   '6bc54ced1acb6bc2964e1b3245e6f7a242e12abeda8d093efb864a2366df8591',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98532': ['headers',
                                   '5d84e8a25b6b1cd868a5f51596ad0f62a4896e25aacd20059ffb4f92634eda39',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98548': ['headers',
                                   '6a70602a5d2ce81e25d347623f3667b6bb7f7c2bde95d7c511504b3463443a4b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98561': ['headers',
                                   '8673fe4c2d865f49c3d9d09c673627f352f1aa8631eee66af9a6ec92e9eba30a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98567': ['headers',
                                   '62cfb1dd8056c3b83f629a10cc927fe4f7298203da4afe402f908f2b878a310b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98568': ['headers',
                                   'c5ddb7c13456ec132ecfae299ccfda7931b7ff0aa1882de6dd5472765d8bf9cc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98570': ['headers',
                                   '88f26447aafd0a2fffc89e6f20a5038afe2482debdd624d78a70a8d5fe5d1f9d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98572': ['headers',
                                   '30ca12e81a51f48e8e7810004bb2fd8572b5afd0909e2544c976062cc3df95ab',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98573': ['headers',
                                   '55c70c4ceb6105a9814a7d74b24f13b2f6b2be28dd8f713c6cd4b4aec9566c02',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98580': ['headers',
                                   '0fa998eceff5fe34a33925b93948d688e9bfed2ce158494c5986f6aa5758081b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98586': ['headers',
                                   '15b4d0152aa730d471607004a8a30bf6dcc5f62b83127cbfb2f18fbd3847ac8e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98588': ['headers',
                                   'bd651166e55122cccb2d589e2e12ee929cb633cd611cfc268a34a01bc0ab94de',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98589': ['headers',
                                   'c52142fe275b1e384c8d5f08d2ff298c41d8956027f4cf38c6a403eef279be68',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98590': ['headers',
                                   '92ae27f7fad111697b6c079e8e33fafbbb6800c763b86cbeaa521cc9314c917e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98591': ['headers',
                                   '5a1c783c62580af439e3bb10bb3e94af40c02517d0d89a7caa54013806f1b25c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98599': ['headers',
                                   '247f67c0906604fb349b39af08f9f18ee40dd2e0a9193d6e34b2b7a4b9ab979c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98606': ['headers',
                                   '1dfdce623ed53f03bf939f1a698de16c6148e7066a83e8dd12ad14eac213c156',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98621': ['headers',
                                   'fe327079e24013aba85e43c96fffb6e15e810dfeba505be8a68f0521d84a548c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98624': ['headers',
                                   'acf24cfe51dabbe740bc07f942d73db540da6739c15cfffc3e6ca91df79cb251',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98625': ['headers',
                                   '11ed5ec2fa9e317fdbd56c82253ec98ab61cacce6d8c74fd3b35493666051277',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98626': ['headers',
                                   '14dee6d541570b753d859aa1c6d02cddca0b08ab8e82dc1d2e3b8258d33850a5',
                                   'headers_with_separately_repaired_libbpf'],
                'CVE-2026-98632': ['headers',
                                   'fa917b358feec2b6fd7f8f262d18e7b8755aece8b2c1d259b90258dde09351dd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98634': ['headers',
                                   '656def0f4a20f60cd251f20dd39c050952c75ab3aa2c861f6d5917976b396205',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98642': ['headers',
                                   '5abc54e10fb1383d701cf81632c691477e86e6fa60647d7ef89a263b59e3f433',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98652': ['headers',
                                   '8ce6fac0ae4782847ff917869da3fde2b62295fe6f269aa0c95c498f539b6963',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98699': ['headers',
                                   'c299a45abda9160f938bd0f8eeff03aaeef740fe39e4a2aa2c097d82d011a59b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98701': ['headers',
                                   'bd7b2765427ab3bfcf19b0bc669fe36951117d66cb82dcdd1fb27354afad9b79',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98704': ['headers',
                                   'e3da3227488dac146ddddce4b61f1179981f44363ae690caa3762bfefb9096d9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98706': ['headers',
                                   'cd4ddee5f498fb319fa139111826dc56e2cc700f7331b842dae4f48172602b54',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98707': ['headers',
                                   '3a5000cc80260351ab8f9c44f085e4a53146e4682ebd515a0a2c48c6c2a78936',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98708': ['headers',
                                   'bc1a6ef1d2e3c43f1e8188173ebf0ac52fd6a1da7a94f94c16c81b504d203c70',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98709': ['headers',
                                   'e7418b271673a74d10bbf7c87d1d50df06fb1b13defe359a37e94e7ee4ea964f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98725': ['headers',
                                   '443b6f553bab526eddcbcb1417a1efd1680d53f03160c410d02969a7aef634cb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98733': ['headers',
                                   'e496b67968b1a4c9fe0451f03f722d36e3298216e3bb6cea6b6193395157d22c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98734': ['headers',
                                   '22336a5d82a8623ca3da84ab50419c2e5ef2533670321391cb6e3529d6b0a544',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98735': ['headers',
                                   '636b521b04d167700faed5016789491c276ac0775f729d005bb5139c62c29bc6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98737': ['headers',
                                   '33aebdad55f04994c94ae0446b5e55873e70db219ca5c9c26498e6d76e88952d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98738': ['headers',
                                   '3620b7ccd73748f72ac5c1fa2333cb438811be1eec777e538bec6870ae650ae0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98739': ['headers',
                                   '26139538b9ca52f7e79f77b139cebe2734704a804e5640e840419580db26723d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98741': ['headers',
                                   'f8d0580cb6acb5bb1572b21bf794bfff8758a5d87b42e6add418b50d63e43a68',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98742': ['headers',
                                   '493b95a89d54e5780541e0a2c5f697fbe244bf46ebe7daa75ff6eea7878a1f75',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98752': ['headers',
                                   'e3dbc2bca04e1864b7471e1387c4a14ca2a5adeaf0b1c05c634db4e5d4383c2d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98754': ['headers',
                                   'af534b7f70d88dceb51de3d6b6f91544f174fe3217e507997afeadd6e92f808c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98763': ['headers',
                                   'c7d0bf1db444fa811cb2bea0d0da0a21d80b849723cffa35f447045383640e33',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98792': ['headers',
                                   '8b0b1913f76bbe018cd1b6a691ad429a0e302cf1c6bb0e7bd8a0dd332c3d3caa',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98794': ['headers',
                                   'a3a819112ae4b0f0de49f502ef0f2d40331797960b3cb02f9f15acfb28ef6900',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98797': ['headers',
                                   'b9177c5f1e889387f83d1af993a46ed1be8ca1d08b8f8c1efcf408156fc2986e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98799': ['headers',
                                   '08d071853c85b8120d091372bbb9cd56c2a4f1e2b6ff42671c26e05ef9e48acf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98800': ['headers',
                                   '5b2f0b88ef28df77d3b2f5bbfb4aa9b63741374ffde75d85043f0addfca91e88',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98803': ['headers',
                                   '6ac545c36459f57d1e0a0b889f272abca0826443eb6ab71d5cb13dd5f55080a3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98805': ['headers',
                                   '3687afbfc74dcb78ab2ceb57bc1be88a6f95fb3bc481a4063c062864b86daf2e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98813': ['headers',
                                   '3fa3ca43d4bd59f68b3ef88fcc3e81f1394e90bbfc05e3539d74199b2a1cfe8b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98823': ['headers',
                                   '1d8b4918487faf53b6bd22af72c8f603e4aa9a2c3374af0b5a408eb1f7f222f8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98824': ['headers',
                                   '9daebf0649c2bfd6398237763b76ce5fb171c4547a10d948eda1c320c2bdd025',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98827': ['headers',
                                   '1c781717cb0afb7d22fd0cfb7bb432e1f52b97c663bc0e4994ae18e88ec1cc81',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98829': ['headers',
                                   'b8e39944d9f26b1c88c8f8226398efc39987eff811ed05fa09e43a24cc80f56d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98836': ['headers',
                                   'b87a35bb509939e188875af074e1bb5ef13c315527de3dc0ba44c22fac2f8b99',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98837': ['headers',
                                   'b40b0cd9d50a2b9d50f30a0d966870feca75a65f63d8857f5e1d0bed79934ab2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98846': ['headers',
                                   'e9f0163c4994efe5a3fe1a8df1e7831025aa52d3bf8775d08c3d4d297eb87dd7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98862': ['headers',
                                   'c28c6f39797df079ee96c3105193b1339f24c019088c1709c214e727e6edeb9d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98863': ['headers',
                                   '86df122a788867ed27458f48ffce4d4c8f584ac0ea47fdb2c01f0a260c876adb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98890': ['headers',
                                   '9856a8e3ac5c55a39adfba76f82c65a669d65eac9a7802747f7121f289ab8395',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98996': ['headers',
                                   '75e229ec13da6748a39dde5c160e4089530b3c54ba8999c52037b0bb077efc2b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-98999': ['headers',
                                   'be66be8766e4775098ed044763532d87e6d1bcecabd106b1a68f1c7a30182b90',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99109': ['headers',
                                   '23f40e20a35f26b155f09efb27e2feee48fd41a6d16dce4e1f808e02c5d9b5f3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99239': ['headers',
                                   '6ed4c2ed787afeb4ec43ffebaabe228d69d1e88546df79dd779452f4f49440bb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99260': ['headers',
                                   'b902ccc911b853b440d39057f7ca5ec4f72879186d2723b33f39cc5fa0950fa8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99270': ['headers',
                                   '8979bdbe1e1322d2736f5b3a5e7bab7598dbbf53382d4d0dd0a91fad6b733f0b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99272': ['headers',
                                   '40c67e0865d82f98293d531d98c79e71872dff55c6978d768fec740fa08e98f4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99274': ['headers',
                                   'c6fd457196be3c7a135c8cb775d64853f12a3b79857d9a644c583de9f7f790db',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99275': ['headers',
                                   '827fe01ed0d4678d9faea7c2e47d15289b0fae3546b82c6effba9d80fc73e289',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99282': ['headers',
                                   '30eb4fbef4c0655af4e9ed9b46f19b55433b15eb5a035688f1a8fd573fd84076',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99284': ['headers',
                                   '5a200d6a656fc43930a69a4e599fb0bc1c3a228a25f69ccfbe04eb5d6465b2da',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99286': ['headers',
                                   '1d2f136751a3307f8c90d4f2d6fdbaf628951785694fee466cb2c08d37ce25ec',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99287': ['headers',
                                   '515497fc452c1f08550cd5dd62c80ace0f9d7a381b97f7cde67eca9d8bbcdb06',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99288': ['headers',
                                   '68c9d2c5661f553593ae7dbef2eea42624b95ccba853d8cccb1283f568080170',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99292': ['headers',
                                   '2f12e0ffdc48750305c96e4ce09b3fcf2709f3fba9472faef91ac2206bf26f8c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99295': ['headers',
                                   '2a6d238a8ba82f69a19c22aff96bdaa16c09e84ca0cbda6c42a97d5c2d19a401',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99302': ['headers',
                                   '4cfe40b933490936c9aaf59f8dc722f547f861771bc5d7aa301a7a4c679bc021',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99304': ['headers',
                                   '0e017187e992e8e78490af0bcb22ac7f4fb0632554db35df7ac4f275a40938de',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99306': ['headers',
                                   '167ada2c2e38f740268315774f71bc1e9fe2c713299f7ac0497a5722ab2e2949',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99310': ['headers',
                                   '43502426b6cfcc53f2e92b016c64cffdaaba082db8fb4ad633b4319c38c270df',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99311': ['headers',
                                   '57c7e832d022050e8c5ac3aa6556ce52eca3304db85c76b0d4d35f2d46881e18',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99312': ['headers',
                                   '3ac1960028a339af87c4b3a7ca0d50b54f42b80ac1256a34485ea55f91b2b240',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99317': ['headers',
                                   '04fce6c3527b4360c2e2309b37ec3f77e558237b706ac6d21b5b17c1360addd3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99320': ['headers',
                                   '0cd9ac1c52ff7d2c2e511d9308abd8d5f32e0c71964a87f9ef8d25499898c782',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99343': ['headers',
                                   '1b7c3eef76d32d06ecd35164f57c0784feb735e8e0a3ddadc6e4d98a191fa58d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99344': ['headers',
                                   '4ea068189febcc074e6dcdd024a2762a0cc3c3122aa06c39721f3c59e2314632',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99345': ['headers',
                                   '5b4c713bf4e1e75018b118aa145d1ea8fc7b820476a56177aaa17b9a7891ed15',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99350': ['headers',
                                   '78808d3d5cc299bd77b47976ed1a3df6fc42e0aedde1aadddba012a09227aac4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99352': ['headers',
                                   '0c2b4862b7a5b39c1b9073dff0994a47996dd3bf8a0d63d0c936a65352ded5f0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99355': ['headers',
                                   '51a5fbcd387e797eaff727a20f88f29b416e86fd79234e53bbccd668c64454ec',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99356': ['headers',
                                   '139470758d9821d077151fd0014df0c713355ef1a10cfbe40d026f4a88ed6232',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99357': ['headers',
                                   '7efd985ef77404afa622684fc8001e7b51bb62d941f47eda1c377bc48e3734b8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99361': ['headers',
                                   'c9df3021b7604beac69d25db5fbe83e02cfbef612d8b407b828c28368bc4be88',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99362': ['headers',
                                   '5f31aa760d8eab06eaa50c38f50fd02855246d45e545cf2f57d9a2a8890c51c2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99366': ['headers',
                                   'd2d670a2454748edfdc40f4951f3251e1261beacc26d7052afb05f6b9977f91f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99369': ['headers',
                                   'cd95b8143447d81bd8cee95c334a4d441ea8df437cbbdc1e8fcee432b2d62c04',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99377': ['headers',
                                   'ff9fba56df825314633825f30fa5afb06b825335b41aeae97bc4a1dbf04cf024',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99380': ['headers',
                                   '2314350f873042f9f204326eacb150306e908ccdacd04fcac659aa7da0cd980d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99383': ['headers',
                                   'e6d3c20f0c465297fa034c99db1d4d53b51fecbd84879effd4ffe5006ed34da4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99384': ['headers',
                                   '94ed03c801e28b9128d8fb058e94e586f5944d9bc332b6c3ebadf9f3e8358821',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99386': ['headers',
                                   '425c2942c5ea88c40a2f1396a1e05db51955e5025f71a715357e596dfeee27e2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99388': ['headers',
                                   '89d5db72f5d814b41365cadb366428ffa8a85c9217c8367b0d8031f17bd3a2bd',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99389': ['headers',
                                   'e2c6098e106bef33d3c5cfbc436554c1f3520f0294b232c66c359d56ed0b7bf7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99395': ['headers',
                                   'b35f8836c8323f3a2d060de8fdda01baefd20e484d5817439477218013e20655',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99396': ['headers',
                                   '8dd9b28f1833a3cd5a6b132ed48e777857ed1aeb16cf2c81fc4e8efcffdde3cb',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99400': ['headers',
                                   '28f58b1262d09f460044481ba262593b420e93e859935cca4f0c11d47547e320',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99422': ['headers',
                                   '3295cbbf7182be9d5ee28d44c2c995e861d369c7fcf39ba3d6829af97bab1f97',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99423': ['headers',
                                   '4ad4d7d145db5a0389823a0d1f8d40579b8d1f78c68bfaf40f81639568c1b220',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99424': ['headers',
                                   'ff3ad2897b676f422f8e025312415ad75ae7481c0fbaa987f0738a5b73f43c7e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99425': ['headers',
                                   'c67bbf32cd47de03450057e72b47278b5b08f2e0060a80bce1d1c210e37a7e89',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99429': ['headers',
                                   '95088636e8fbd0d726e231595faa604b28408d24a947f983fa1516f5c90fab0e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99432': ['headers',
                                   '5826b8cf29b6c9d0fcd58a5bffd8b43b1f18aac3b10517cc0b9ed3e82ccac0ea',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99435': ['headers',
                                   '1b6ea4def1b9134a1a5e77200bbe60ce3d5721b7afca517f4ea5dec7635fd942',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99441': ['headers',
                                   '8408710cde80e8b8eeabdc8e5f03c3ff5b1347aee854d0b0048f21d7b98ddc75',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99448': ['headers',
                                   'a34c34fbaf39d5e608bb6442a5e8f45e493c62c2940faae98dbf43f5212e56d8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99451': ['headers',
                                   'b653c83e62c52e99ae6f1fb4841cb2bde07625346a16e3113374c8f81c9162b7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99454': ['headers',
                                   'fcd053343ad79a26524c1218f9a1d9182a03ae96ad173826f39a1773e45e4cf6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99460': ['headers',
                                   'fd6bd605f6f869c3541449443f068a87d2e8cb0da8dc5709af41e7f0a2f7c09a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99468': ['headers',
                                   '127ff0fc401125c227693068d79c2b344f9d34c7e253011167780661417ba391',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99471': ['headers',
                                   '262d78e9e679d372cbbb095941cf4370a538c9098738a4aa25c49adaf0861d80',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99473': ['headers',
                                   'a895d4d5fe035384d5afd0c8864370c81a1863ea5092e37f0a9e0da5400f686e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99477': ['headers',
                                   '176b73d2376580519140ee6f174dbf2c271e9814f7cc3bf5a14b8c28624d4f7a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99484': ['headers',
                                   '6b4b85d3e49e150b962bcbbcbd5e27a60985b437aed1dad02c0fd5ae87ce69f8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99489': ['headers',
                                   'a9870be765b75e80734f11268809de5805d4062ca95f6ed7f60f767f5749f92b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99506': ['headers',
                                   '4a272560ee9e826e8d5a553b01ec64d892f728bb5a44f797b03f332326128443',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99507': ['headers',
                                   '9da09cfd0e0b5a2befb12b0f74d755e0ef07e74cf2a596cb699e83c65cf5d2e1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99510': ['headers',
                                   'c409056a9d03c4fbdb8ab4ce672ab36f54b40f88aa852f577b97ea72e84503d9',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99522': ['headers',
                                   'ef264be8f0420f298c5fb573ebd780f8ee77469545341039e3f8568fab9864be',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99526': ['headers',
                                   'f76f5dc72f7e940914a4270060064a81d9cb4753c24151d76a89de4e70556bf0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99528': ['headers',
                                   '6b94000954d59e64a6950f34e54ec745dcdf2f679521b73a5ced4832fdaf7233',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99531': ['headers',
                                   '2c9af9ac65db9f15b3adf61212fd082ddacbbea0eaaa89c339a12eeb5679e2ff',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99532': ['headers',
                                   '6902b7135522e6a7b760f9d1c385c8d91b732e6f7902ee4281b46298cee4ff00',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99535': ['headers',
                                   'dcc67d8104024fc54fd98e00612fad49d8029df44edd364dc03d7b8a6aa56045',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99539': ['headers',
                                   '91b9610a4a65723dc200414045476c9c7ecd13ba52211546ebb82a2bf11830f4',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99540': ['headers',
                                   'ff84ee9f76ad8d74d2af3f1da53e330c2e1338fbe167e418fdc9bf52b7b1f12d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99542': ['headers',
                                   '6de2f800d5ae29f34ec33673f3ad39c3461c4f4541ee13a314769f2f4df8e335',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99544': ['headers',
                                   'bacb2f591fbfe8f20fbac45a39281ee4989208eb068ea9d3e3961553aa252bea',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99546': ['headers',
                                   '6d231e3180d7ca69cc0b43f41d732e06437bc28d1c65f79ccc4e504636e9e473',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99549': ['headers',
                                   '059374770f481f17242ba13f96f0ccf146ab32bdd0cdcb312ad30d725a0b2c4e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99554': ['headers',
                                   '5eb775961fda5a0dd25418698afb98379314e82ab9acda8853bbf5a6d3436ae8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99556': ['headers',
                                   '444c853288e44b8ce0663a457d3d7b609c659ed8b548d46ddd76653efe4aada7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99565': ['headers',
                                   '8968f4c66ad394df36c005ca15dc167fe7e29d54ae95ea58b2aaaba1f78d575b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99573': ['headers',
                                   '69565824b311d763af3db776cd8ad9d7735b860d2711f6ab35d3b8485dd15673',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99574': ['headers',
                                   'b3b9e0760daaa28be61f731cbd203e847476e1a4a7e111c8ac52593b97771c5e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99575': ['headers',
                                   'c7a0a2453afe2871f8c43bebad8ba253fec4ccae5805716ff5f63535349a0947',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99577': ['headers',
                                   '6c8a9e2eab9292abb4921989ae633b08da8c31f3b1d6354588a16620f0bf05bc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99578': ['headers',
                                   '8ca791d11c9fcbbf6587ecd4b4b8f197c6225219942ba86f569df5fa84896797',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99582': ['headers',
                                   '28af811e769ffd5b2a1d9594676cc3f002610ea5fb87dc519e07c206f5bc6161',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99583': ['headers',
                                   'dbc8080ae1e91ea53d83ba85a27b640bb2e5c810e1d66551e8b5856919b63888',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99586': ['headers',
                                   '4618788422bc2f9232c8f28019baa7eac3230c48b2b078fa34a001afc242da5b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99590': ['headers',
                                   'ab73efee16a9a782f3fa1576f45da517121269e393a1a1f4db691d5607c94925',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99591': ['headers',
                                   '1fbc1d934658c83e02d0545a0aa7c9c46d8b06f237cbdadb3b126f3715d616d8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99599': ['headers',
                                   '53b6489e8afa92e0743e898ad81ea355cff3110370f4986c477bfe1b2a9e06a0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99601': ['headers',
                                   'dedfcefc3947ca718bb644d528f122e3f090ebff284f59c96b4a50afc7d5b1db',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99602': ['headers',
                                   'acef6c783f2a46f157f80ae6883a00073043ce5ef9d853bfba8a0877fb468482',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99657': ['headers',
                                   '916659ec410dc1e5d9a6aa96de836c19e255550cb80359a01a0a90952198bc96',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99659': ['headers',
                                   '67197710e6cd3183bfeb5bced43f009374a410a74bb3c99efe5e7366992705a1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99661': ['headers',
                                   'a91a9f94000790d2c20f24330ff1001cba44a97628e15bbcae6c3d784cb46dcf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99672': ['headers',
                                   '102f0d3eb19065d19cc9da0ea6814d40b0048f11863214384ea23b6a9915c7a1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99675': ['headers',
                                   'c5d9d23802bc91e6e73834db3afe86c3cce34ea94aa0a414eb8711edc1fa4a1e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99676': ['headers',
                                   'f07324c53d183de37738a4849e764ce849d7ec64ca3f2333d332784be100f2b8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99677': ['headers',
                                   '9aa63ce56164b001baa2a5ad91b36f251210d6b4e81a1f2703dd10c340893f57',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99678': ['headers',
                                   'd5f584fb4207a69f844fad05128c9a2aadeec9881681ebcf0fe769aaf4fefb7b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99679': ['headers',
                                   'feb419ac85d943cb90ca32fc9b71c69349e868d319df8d167e80e2a8a282abc6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99688': ['headers',
                                   'a2f0313a9143918e425c06d9489186d13c06752d0c3ed039f51ed9e93103f548',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99690': ['headers',
                                   '62bdb0768ebf5d9cb521826f3062b9ea55ac09f7425648afa5886467e7679e10',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99697': ['headers',
                                   'b22e3f49d1e7a34f842ed7dfc5ca0e37bb9c976b46fd91bde4ac77badf8ca673',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99706': ['headers',
                                   '4cd2a67b8170d3895de0032275b581d21cb6d7c51335b2e442501915845cb84e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99707': ['headers',
                                   '707d74a9375687a61d2387f1906fb69a099f7366854e353f47b9a52c46c6f986',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99709': ['headers',
                                   '4e2996ad4840308b55cdf5a7e35176b9197fe487539372ee232a2e0b8227c3f2',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99710': ['headers',
                                   '5cdaefba5f0a9fba2764e132e752c73d68034d1e7d277d1e83262344b5f3fdbf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99722': ['headers',
                                   '3e5a6237587e999d23dce3ad4da1431505249de2788cb7b4abf71b6bb9ff7ddf',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99725': ['headers',
                                   '3da176f7debdd54c0e37c1f1141ec32e1f32344a7be219c3a98e2a79b4244bf8',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99730': ['headers',
                                   'e0b8886ce8b859528e918531e438e984f7b29b3f9bf7495b53822c2426807af1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99735': ['headers',
                                   '9daa59e68a74dc209a9299954d0987cc866a03fa598f817635e635736ba3abfc',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99744': ['headers',
                                   'abe29c592c0305a5824284c6d9b87d36e4bbe408468759918523a9976aa8473d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99753': ['headers',
                                   'e785fcfc1dcb242d65d2eefd0ebea0764e67391eb9a19ab33e14d7317063a130',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99754': ['headers',
                                   '55f52032d0f9ad197b3242678620b313e771ef9d46f848059c75f7d0074a77b6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99755': ['headers',
                                   '65b583862fa6f1af9fb906a3413c51d4a69040d7336470a03ad22e1e2a450e4e',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99758': ['headers',
                                   '5e54afd4c27fb3fcddab55254527dd5287c8707649544796cac9a12041a39564',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99760': ['headers',
                                   '259c905cf9512e6894dc1645580610a36819cd8eb9a3cc7e8737056705da9f2c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99761': ['headers',
                                   '760fd98a700ef68b4ae0d182823a7d8b0664356aa8c87be32635027a1436595a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99762': ['headers',
                                   '1a3cc136e08eef31a68be93f7cac785f6c5918054144f5421a44cd69694e521a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99773': ['headers',
                                   '410ab1ad779d782096a65c0f926424bc9eb578a94814d524c0fcb88881fef808',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99775': ['headers',
                                   '50d6471834b1083027db565c10d5740cab366b0b4e13f88d85aa1a5af67a8362',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99784': ['headers',
                                   '5369e3e5c3eece8006b3ca36662d27b6c278e6e213b566dba583313ed26005de',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99792': ['headers',
                                   '82234e2339420aa5f74d7f3d2bcf7653f6bee3a6d19840777a8cf7df1587cd83',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99794': ['headers',
                                   'c1824fbb65855330a1c1c7abce73c1cbae6b85816aaf61192847cf6258d5fd89',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99804': ['headers',
                                   '9db49012b43507644e94a97ea849734078e248bcdb59cad25899ad2d44c4ad32',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99806': ['headers',
                                   '73d5a38b88117dff5ff4ebe77122ad329f24985a26b47cebc3e84b768776b0d1',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99807': ['headers',
                                   '34a471ae41d7edd90ce92d7f8d9ac3193c1005a511fbda2d97f6fd3dca6d6192',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99812': ['headers',
                                   '2c679733be2b5fc5e60ee38c6f2b76a8f572b8be1c05d15ba1758b7a42795dce',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99813': ['headers',
                                   'ab725a81bd99101fcb79bbcf28e75469fa1a25fb15ab920301e2610339f41208',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99814': ['headers',
                                   '205f768ad82334dde7fc37fa0f34c21fe98363069a8a8714457e40c0eeae217f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99815': ['headers',
                                   'c16d6b43df4deab6bc52bde05bc8de0a2947ed82a3034be617ebd70754f250b0',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99816': ['headers',
                                   '53a569d39cece1efb2d1d57636897f991b92879e675fdfec4b7433c24bc176f6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99819': ['headers',
                                   '7b76cf55c2c4a7234f8c57991afce87b445eec2bd71519a1cf83988c93af9e1f',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99820': ['headers',
                                   '47df1c6b469af588fcc1d1e53f28cf4c96fb3c5c5878c1381299417e1d919c9d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99821': ['headers',
                                   '341a052c454ae6b6d397d719048e8ada325fbaa8902552586af86cb336740336',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99822': ['headers',
                                   'bd0270df7fd57781e9b3f63a800c070138b4d746b3e169b79a5828a5321cf33a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99835': ['headers',
                                   '85c76b67002197a8f0dd30937c32e441c03ffadcd240d4bcb3ca632ba5ef9003',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99851': ['headers',
                                   '8363f87f883a32eed76aac51b36f189a5263cb8109e0ddd05c02debe17b27bea',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99852': ['headers',
                                   'd3d8267a7b55b4f6207a5bdeee7d8ac509f6f794ccffff8f8ee08f5af5895bf5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99854': ['headers',
                                   'b20bca5c135b1ef31dfa23378794664dd39847026d59cbc7cefc37e492559fae',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99857': ['headers',
                                   'cc47e86d9ecb3b865aef7aad8b287d44fbee198cc016bb3caf20533a5d3f903a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99858': ['headers',
                                   '0b50ca3545ef567871da11740c7d79c90f575fef345076b3e89d98beea40e198',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99860': ['headers',
                                   '6de38b179c9dfb656762455b688820071a13d14cfe51b5c759015d1d06fc186b',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99861': ['headers',
                                   '7420d0f6607ca06a555b46ccdd281e74d47f0ca56cd0ccbf4a5e968b7ec676b5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99862': ['headers',
                                   '4df84a86ba397daba91f274e58edbbd7bedf1860d30850fc476832cae22d1b53',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99863': ['headers',
                                   'd8ef5eb72a16d63ad3c3667f42d2ae24843ae40970f6a4597e4b7989f6487fef',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99889': ['headers',
                                   'd07999cba8591d578fb33d2b4f2845faa546921ea557ffebf92e101c9a893049',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99890': ['headers',
                                   'a574aa39274a39b8021240d45045cd7e98ef510243a481e97fb3a9df4600471c',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99891': ['headers',
                                   '86412776429f22d5cd15a66e654e9832f0da9470007032e7c69cd3d07dc1c95d',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99894': ['headers',
                                   'ad10a5ddff4968a205a656654a083b048562da4ac8627445bbab6594ef10a581',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99895': ['headers',
                                   '659025d29a2bd9e916bf5eb3c3ef79093eb5c9e9b47dcb7c6ed8018f62f2dee6',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99896': ['headers',
                                   '7d8dc78adacb012ff5541ace08c407a8dea24b001849500612dcd8f3b5f9d1e5',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99901': ['headers',
                                   'a694ee97e3f165438743046948abe4c06f289d67d16c8525d01c0549a8d82d25',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99902': ['headers',
                                   '5f46098b48168b364d0c6ddc0bf9e6b874e81e425e28ec00bf200910e52f7c1a',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99904': ['headers',
                                   '135c81c5bd1b7415cefff8f2eaf9a536f211db9893ffd4c8161cacd3292f42ed',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99915': ['headers',
                                   '1ead4e0664478f03d3ad240743bdbaf278313798907974a3d2119f5f49f2dbd7',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99943': ['headers',
                                   'd66c2c6b22ce59c4412c7a889a66f636f1eb92ef1df23a738e523c03ce2c0b75',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99950': ['headers',
                                   'fe971a844b9995fa4717a7bc6baf214163fc85836eb331fd41b41b610e01bbac',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99957': ['headers',
                                   '267aad64b1256ab74f1922f916693dd09f71ef413edad1eab4383ec18f803945',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99979': ['headers',
                                   '8b2144a2d315c63a4124ea061afb7e5744efedd9cbd200824f975e16a91b80b3',
                                   'kernel_code_absent_from_header_payload'],
                'CVE-2026-99990': ['headers',
                                   '48cc8c41786085c429dd9ea44f485f064408867fdf53c32aa74b5afaa20ef81f',
                                   'kernel_code_absent_from_header_payload']}}
# END REVIEWED SCAN POLICY


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def document(path, maximum=8 * 1024**2):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, 'Unsafe metadata')
        raw = stream.read(maximum + 1)
    require(len(raw) == info.st_size, 'Metadata changed')
    return oci.json_document(raw)


def validate_event(env, event):
    require(env.get('GITHUB_ACTIONS') == 'true' and env.get('RUNNER_ENVIRONMENT') == 'github-hosted',
            'Disposable GitHub-hosted worker required')
    require(env.get('GITHUB_EVENT_NAME') == 'workflow_dispatch' and env.get('RUNNER_ARCH') == 'X64'
            and env.get('RUNNER_OS') == 'Linux', 'Manual native Linux dispatch required')
    repo = event.get('repository', {})
    require(repo.get('private') is False and repo.get('full_name') == env.get('GITHUB_REPOSITORY'),
            'Public repository identity differs')
    require('https://github.com/' + repo['full_name'] == oci.SOURCE_URL, 'Canonical toolkit repository required')
    require(repo.get('default_branch') and env.get('GITHUB_REF') == 'refs/heads/' + repo['default_branch'],
            'Default branch required')
    require(re.fullmatch(FULL_COMMIT, env.get('GITHUB_SHA', '')), 'Full source identity required')
    for key in ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'):
        require(re.fullmatch(r'[1-9]\d*', env.get(key, ''), re.ASCII), 'Invalid workflow identity')
    require(env.get('REVIEWED_COMMIT') == env['GITHUB_SHA'] and env['GITHUB_RUN_ATTEMPT'] == '1',
            'Exact reviewed first-attempt source required')
    return {'source_commit': env['GITHUB_SHA'], 'run_id': env['GITHUB_RUN_ID'],
            'run_attempt': env['GITHUB_RUN_ATTEMPT'], 'repository': repo['full_name']}


def clean_env(home):
    # Neither Actions auth nor host Docker/Git credentials enter build processes.
    return {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            'HOME': str(home), 'DOCKER_CONFIG': str(home / 'docker'),
            'DOCKER_HOST': 'unix:///var/run/docker.sock', 'LANG': 'C.UTF-8',
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': DEV_NULL,
            'GIT_TERMINAL_PROMPT': '0', 'GIT_ASKPASS': '/bin/false'}


def validate_manifest(data):
    require(data.get('schema') == 1 and data.get('platform') == PLATFORM, 'Unexpected build manifest')
    require(type(data.get('scan_acceptance_schema')) is int and data['scan_acceptance_schema'] == 1,
            'Explicit scan acceptance schema required')
    require(re.fullmatch(FULL_COMMIT, data.get('canonical_source', '')), 'Canonical source missing')
    require(data.get('sentinel') == {'path': GUARD_SENTINEL_PATH,
            'installed_path': '/opt/victron-ci-reserve/guard-ca.crt', 'text': SENTINEL.decode()},
            'Only invalid site sentinel allowed')
    require(set(data.get('contexts', {})) == {'public', 'private'}, 'Unexpected stages')
    for name, spec in data['contexts'].items():
        recipe = 'deploy/' + ('runner-reserve' if name == 'public' else 'arc-private') + '/Dockerfile'
        require(spec['recipe'] == recipe and recipe in spec['files'], 'Canonical recipe differs')
        for path, item in spec['files'].items():
            require(not Path(path).is_absolute() and '..' not in Path(path).parts and
                    not any(c in path for c in '*?[]\\') and item['mode'] in {'100644', '100755'} and
                    re.fullmatch(FULL_DIGEST, item['sha256']) and 0 < item['bytes'] < 2 * 1024**2,
                    'Unsafe context declaration')
    require(set(data['tools']) == {'buildkit', 'trivy'}, 'Unexpected tool inventory')
    lock = accepted.read_lock()
    require(data['tools']['buildkit'] == {
        'kind': 'accepted-artifact', 'lock_sha256': oci.digest_file(accepted.LOCK),
        'transport_sha256': accepted.transport_receipt()['lock_sha256'],
        'image': lock['architectures']['amd64']['config']}, 'Exact accepted builder required')
    require(re.fullmatch(r'ghcr.io/aquasecurity/trivy@sha256:[0-9a-f]{64}',
                        data['tools']['trivy']['image']), 'Immutable official scanner required')


def prepare_context(root, destination, spec, sentinel, env):
    """Read only committed blobs and copy the exact reviewed sparse inventory."""
    destination.mkdir(mode=0o700)
    for name, expected in spec['files'].items():
        tree = subprocess.check_output(['git', '-C', str(root), 'ls-tree', 'HEAD', '--', name], env=env, timeout=20).decode()
        require(tree.startswith(expected['mode'] + ' blob ') and tree.endswith('\t' + name + '\n'),
                'Context file mode or identity differs')
        raw = subprocess.check_output(['git', '-C', str(root), 'show', 'HEAD:' + name], env=env, timeout=20)
        require(len(raw) == expected['bytes'] and hashlib.sha256(raw).hexdigest() == expected['sha256'],
                'Canonical context differs from reviewed source')
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(0o755 if expected['mode'] == '100755' else 0o644)
    if sentinel:
        target = destination / GUARD_SENTINEL_PATH
        target.write_bytes(SENTINEL)
        target.chmod(0o644)
    lines = (destination / (spec['recipe'] + '.dockerignore')).read_text().splitlines()
    actual = {line[1:] for line in lines if line.startswith('!')}
    require(actual == set(spec['files']) | ({GUARD_SENTINEL_PATH} if sentinel else set()),
            'Dockerignore differs from sparse inventory')
    require([line for line in lines if line and not line.startswith('#')][0] == '**',
            'Context must deny all undeclared inputs')


class Supervisor:
    """Finite owned commands with explicit disk observations; never prunes host state."""
    def __init__(self, env, paths, log, disk_log):
        self.env, self.paths, self.log, self.disk_log = env, paths, log, disk_log
        self.minimum = None
        self.last_disk_record = None
        self.last_disk_floor = None

    def check(self, floor=RESERVE, *, force_record=False):
        free = {str(path): shutil.disk_usage(path).free for path in self.paths}
        minimum = min(free.values())
        self.minimum = minimum if self.minimum is None else min(self.minimum, minimum)
        observed_at = time.monotonic()
        # Hashing invokes this guard for every block. Only the log is sampled;
        # every call still checks all filesystems and retains the observed minimum.
        if (force_record or self.last_disk_record is None or observed_at - self.last_disk_record >= 1
                or floor != self.last_disk_floor or minimum < floor):
            with self.disk_log.open('a') as out:
                out.write(json.dumps({'at': now(), 'free_bytes': free, 'required_bytes': floor,
                                      'minimum_free_bytes': self.minimum}) + '\n')
            self.last_disk_record, self.last_disk_floor = observed_at, floor
        require(minimum >= floor, 'Disk reserve exhausted')
        return minimum

    def run(self, command, seconds=60, capture=False, inspect=None):
        self.check(force_record=True)
        failed = False
        try:
            if capture:
                result = subprocess.run(command, env=self.env, capture_output=True, timeout=seconds, check=True)
                require(len(result.stdout) <= 2 * 1024**2, 'Metadata response too large')
                return result.stdout.decode().strip()
            with self.log.open('ab') as output:
                process = subprocess.Popen(command, env=self.env, stdout=output, stderr=subprocess.STDOUT,
                                           start_new_session=True)
                deadline = time.monotonic() + seconds
                try:
                    while process.poll() is None:
                        require(time.monotonic() < deadline, 'Owned command deadline exceeded')
                        self.check()
                        if inspect:
                            inspect()
                        time.sleep(5)
                    require(process.returncode == 0, 'Owned command failed: ' + str(process.returncode))
                finally:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGTERM)
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait(timeout=5)
        except BaseException:
            failed = True
            raise
        finally:
            try:
                self.check(force_record=True)
            except BaseException:
                if not failed:
                    raise


def builder_identity(item, name, owner, image):
    require(item.get('Name') == '/buildx_buildkit_' + name + '0' and
            item.get('Config', {}).get('Image') == image and
            'RUNNER_ARTIFACT_OWNER=' + owner in item.get('Config', {}).get('Env', []) and
            re.fullmatch(FULL_DIGEST, item.get('Id', '')), 'Foreign builder identity')
    require(all(item.get('HostConfig', {}).get(k) == v for k, v in LIMITS.items()), 'Builder resource limits differ')
    require(item.get('HostConfig', {}).get('RestartPolicy', {}).get('Name') == 'no', 'Builder restart policy differs')
    return item['Id']


def container_absent(result, name):
    expected = (('Error: No such object: ' + name).encode(),
                ('Error response from daemon: No such container: ' + name).encode())
    return result.returncode == 1 and result.stdout.strip() in {b'', b'[]'} and result.stderr.strip() in expected


def probe_builder(sup, name, owner, image):
    # This path deliberately bypasses ordinary admission: a full disk or OOM
    # must not prevent deletion of an independently identified owned process.
    result = subprocess.run(['docker', 'inspect', 'buildx_buildkit_' + name + '0'],
                            env=sup.env, capture_output=True, timeout=30)
    if container_absent(result, 'buildx_buildkit_' + name + '0'):
        return None
    require(result.returncode == 0, 'Unable to determine builder ownership')
    items = json.loads(result.stdout)
    require(len(items) == 1, 'Ambiguous builder')
    builder_identity(items[0], name, owner, image)
    return items[0]


def inspect_builder(sup, name, owner, image):
    item = probe_builder(sup, name, owner, image)
    require(item is not None, 'Owned builder is missing')
    require(not item['State'].get('OOMKilled'), 'Builder was OOM-killed')
    return item


def qualify_cgroup(sup, name, owner, image, observed, work, public_recipe, observe, *,
                   architecture='amd64', cgroup_reader='cat'):
    require(architecture in {'amd64', 'arm64'}, 'Unsupported native cgroup proof architecture')
    require(cgroup_reader in {'cat', '/usr/bin/oci-cgroup-reader'}, 'Unreviewed cgroup reader')
    require(observed['HostConfig'].get('CgroupnsMode') == 'private', 'Private builder cgroup namespace required')
    pid = observed['State']['Pid']
    identity = cgroup.process_identity(pid)
    # PID 1 is the same process as Docker State.Pid, unlike the short-lived
    # `docker exec cat` process. BuildKit may move the daemon into /init while
    # both it and RUN workers still inherit the Docker-owned root's limits.
    reader_command = ['cat', '/proc/1/cgroup'] if cgroup_reader == 'cat' else [cgroup_reader]
    inside = sup.run(['docker', 'exec', observed['Id'], *reader_command], capture=True)
    after = cgroup.process_identity(pid)
    observe({'kind': 'binding', 'container_id': observed['Id'], 'host_before': identity,
             'host_after': after, 'private_cgroup': inside})
    require(after == identity, 'Builder process changed during namespace correlation')
    private_path = cgroup.group_path(inside)
    binding = {'container_id': observed['Id'], 'builder_process': identity,
               'private_process_path': private_path,
               'owned_root': cgroup.owned_root(observed['Id'], identity, private_path)}
    _, limits = cgroup.sample(pid, binding, observe=observe)
    bases = re.findall(r'^FROM (docker.io/library/ubuntu@sha256:[0-9a-f]{64})$', public_recipe, re.M)
    require(len(bases) == 1, 'Canonical preflight Ubuntu base missing')
    context = work / 'cgroup-preflight'
    context.mkdir()
    marker = 'runner-proof-' + uuid.uuid4().hex
    # The shell deliberately remains alive so a host-side read-only observer
    # can see the actual RUN process, not just the BuildKit daemon settings.
    (context / 'Dockerfile').write_text('FROM ' + bases[0] + '\nRUN ' +
        json.dumps(['/bin/sh', '-c', 'sleep 20; :', marker]) + '\n')
    seen = {}
    def check():
        item = inspect_builder(sup, name, owner, image)
        require(item['Id'] == observed['Id'], 'Builder identity changed')
        cgroup.sample(item['State']['Pid'], binding, observe=observe)
        for child in cgroup.run_processes(marker, binding):
            seen[(child['pid'], child['starttime_ticks'])] = child
    sup.run(['docker', 'buildx', 'build', '--builder', name, '--platform', 'linux/' + architecture,
             '--progress', 'plain', '--no-cache', str(context)], seconds=180, inspect=check)
    check()
    require(len(seen) == 1, 'Actual bounded RUN process was not observed')
    return {**binding, 'cgroup_version': 2, 'namespace': 'private',
            'effective_limits': limits, 'run_process': next(iter(seen.values())),
            'preflight_base': bases[0], 'run_inherits_builder_limits': True,
            'platform': 'linux/' + architecture, 'cgroup_reader': cgroup_reader}


def state_volume(name):
    return 'buildx_buildkit_' + name + '0_state'


def probe_volume(sup, name):
    result = subprocess.run(['docker', 'volume', 'inspect', name], env=sup.env,
                            capture_output=True, timeout=30)
    missing = {('Error response from daemon: get ' + name + ': no such volume').encode(),
               ('Error: No such volume: ' + name).encode()}
    if result.returncode == 1 and result.stdout.strip() in {b'', b'[]'} and result.stderr.strip() in missing:
        return None
    require(result.returncode == 0, 'Unable to determine owned volume state')
    items = json.loads(result.stdout)
    require(len(items) == 1 and items[0].get('Name') == name and items[0].get('Driver') == 'local' and
            items[0].get('Scope') == 'local' and not items[0].get('Options'), 'Unexpected state volume')
    return items[0]


def cleanup_step(observations, step, identity, operation):
    entry = {'step': step, 'identity': identity, 'started_at': now()}
    observations.append(entry)
    try:
        result = operation()
        entry['status'] = 'completed'
        return result
    except BaseException as error:
        entry.update(status='failed', error_type=type(error).__name__)
        raise
    finally:
        entry['finished_at'] = now()


def probe_instance(sup, name):
    path = Path(sup.env['DOCKER_CONFIG']) / 'buildx/instances' / name
    require(not path.is_symlink(), 'Unsafe owned builder metadata')
    if not path.exists():
        return None
    require(path.is_file(), 'Unsafe owned builder metadata')
    return {'name': name}


def cleanup_absence(observations, step, identity, probe, message):
    def verify():
        require(probe() is None, message)
    cleanup_step(observations, step, identity, verify)


def remove_builder(sup, name, owner, image, *, volume_absent_before=False, observations=None):
    observations = observations if observations is not None else []
    try:
        return remove_builder_resources(sup, name, owner, image, volume_absent_before, observations)
    except BaseException:
        for step, identity, operation in (
                ('readback-container', name, lambda: probe_builder(sup, name, owner, image)),
                ('readback-instance', name, lambda: probe_instance(sup, name)),
                ('readback-volume', state_volume(name), lambda: probe_volume(sup, state_volume(name)))):
            try:
                present = cleanup_step(observations, step, identity, operation) is not None
                observations[-1]['present'] = present
            except Exception:
                # Preserve the original cleanup failure; an inconclusive read is not absence.
                observations[-1]['status'] = 'unknown'
        raise


def remove_builder_resources(sup, name, owner, image, volume_absent_before, observations):
    item = cleanup_step(observations, 'probe-container', name, lambda: probe_builder(sup, name, owner, image))
    volume = state_volume(name)
    associated = False
    if item is not None:
        mounts = [mount for mount in item.get('Mounts', []) if mount.get('Destination') == '/var/lib/buildkit']
        require(len(mounts) == 1 and mounts[0].get('Type') == 'volume' and mounts[0].get('Name') == volume and
                mounts[0].get('RW') is True, 'Owned BuildKit state volume association differs')
        associated = True
        # Remove by immutable container ID, including an unhealthy owned instance.
        cleanup_step(observations, 'remove-container', item['Id'], lambda:
            subprocess.run(['docker', 'rm', '--force', item['Id']], env=sup.env, check=True, timeout=60))
    if probe_instance(sup, name) is not None:
        # This private DOCKER_CONFIG was exclusively created by this invocation.
        # Remove only that instance's metadata. An inactive Buildx instance may
        # retain its volume, so cache removal is independently verified below.
        cleanup_absence(observations, 'probe-instance-container', name,
                        lambda: probe_builder(sup, name, owner, image),
                        'Builder name reappeared during cleanup')
        cleanup_step(observations, 'remove-instance', name, lambda:
            subprocess.run(['docker', 'buildx', 'rm', '--force', name], env=sup.env, check=True, timeout=60))
    cleanup_absence(observations, 'verify-instance-absent', name,
                    lambda: probe_instance(sup, name), 'Owned instance removal not confirmed')
    cleanup_absence(observations, 'verify-container-absent', name,
                    lambda: probe_builder(sup, name, owner, image), 'Owned builder removal not confirmed')
    if cleanup_step(observations, 'probe-volume', volume, lambda: probe_volume(sup, volume)) is not None:
        require(associated or volume_absent_before, 'State volume ownership is not established')
        # Native snapshot deletion outlasted 60s; allow only this owned volume 180s.
        # No force: Docker refuses removal if another container references it.
        cleanup_step(observations, 'remove-volume', volume, lambda:
            subprocess.run(['docker', 'volume', 'rm', volume], env=sup.env, check=True, timeout=180))
    cleanup_absence(observations, 'verify-volume-absent', volume,
                    lambda: probe_volume(sup, volume), 'Owned state volume removal not confirmed')
    result = {key: item['State'].get(key) for key in ('OOMKilled', 'ExitCode', 'Error')} if item else {'absent': True}
    return {**result, 'state_volume': volume, 'state_volume_removed': True}


def observe_builder_storage(sup, name, owner, image, record, phase):
    entry = {'phase': phase, 'started_at': now()}
    record.setdefault('builder_storage_observations', []).append(entry)
    try:
        item = inspect_builder(sup, name, owner, image)
        require(item['Id'] == record['builder_id'], 'Builder identity changed during storage diagnostic')
        entry['container_id'] = item['Id']
        raw = bounded_readonly_command(
            ['docker', 'exec', item['Id'], '/usr/bin/buildctl', 'du', '-v'], env=sup.env)
        entry.update(status='observed', bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                     output=raw.decode(errors='replace'))
    except Exception as error:
        entry.update(status='unavailable', error_type=type(error).__name__)
    entry['finished_at'] = now()


def build_command(stage, data, identity, builder, context, output, layout=None, base=None, *, tools_layout=None):
    command = ['docker', 'buildx', 'build', '--builder', builder, '--platform', PLATFORM,
               '--progress', 'plain', '--provenance=mode=max', '--network=default',
               '--label', 'org.opencontainers.image.revision=' + identity['source_commit'],
               '--label', 'org.opencontainers.image.source=https://github.com/' + identity['repository'],
               '--label', 'io.victron.runner.stage=' + stage,
               '--output', 'type=oci,dest=' + str(output), '--tag', 'localhost/runner-' + stage + ':artifact',
               '--file', str(context / data['contexts'][stage]['recipe'])]
    if stage == 'public':
        require(tools_layout is not None, 'Verified builder layout required for accepted runc')
        spec = accepted.read_lock()['architectures']['amd64']
        command += ['--build-context', 'accepted-tools=oci-layout://' + str(tools_layout) + '@' + spec['manifest']]
    if stage == 'private':
        require(layout is not None and base is not None, 'Accepted public base required')
        command += ['--build-context', 'accepted-base=oci-layout://' + str(layout) + '@' + base['image_index'],
                    '--build-arg', 'BASE_IMAGE=accepted-base']
    return command + [str(context)]


def patch_preflight_command(data, builder, context, component):
    # Same canonical stage, platform, context and bounded builder as the full
    # image. Cache-only output cannot be mistaken for a qualified final image.
    require(component in {'libbpf', 'gstreamer'}, 'Unknown canonical patch preflight')
    return ['docker', 'buildx', 'build', '--builder', builder, '--platform', PLATFORM,
            '--progress', 'plain', '--network=default', '--target', 'patched-' + component,
            '--output', 'type=cacheonly', '--file', str(context / data['contexts']['public']['recipe']),
            str(context)]


def run_patch_preflights(sup, data, builder, context, record, check_build):
    started = time.monotonic()
    deadline = started + 900
    record['patch_preflight_budget_seconds'] = 900
    try:
        for component in ('libbpf', 'gstreamer'):
            key = component + '_preflight_'
            command = patch_preflight_command(data, builder, context, component)
            record[key + 'command'] = command
            record[key + 'started_at'] = now()
            remaining = deadline - time.monotonic()
            require(0 < remaining <= 900, 'Canonical patch preflight budget exhausted')
            record[key + 'timeout_seconds'] = remaining
            sup.run(command, seconds=remaining, inspect=check_build)
            check_build()
            require(time.monotonic() <= deadline, 'Canonical patch preflight budget exhausted')
            record[key + 'completed'] = True
            record[key + 'finished_at'] = now()
            record[key + 'claim'] = 'Canonical stage succeeded; the full build may reuse this builder cache.'
    finally:
        record['patch_preflight_elapsed_seconds'] = time.monotonic() - started


def runc_packages(data):
    """Require one complete final executable inventory, including its main module."""
    rows = [r for r in data.get('Results', []) if r.get('Target') == RUNC_PATH
            and r.get('Type') == 'gobinary' and r.get('Class') == 'lang-pkgs']
    if len(rows) != 1 or not rows[0].get('Packages'):
        return None
    values = [[p.get('Name'), p.get('Version')] for p in rows[0]['Packages']]
    if not all(isinstance(n, str) and (v is None or isinstance(v, str)) for n, v in values):
        return None
    return sorted(values, key=lambda pair: (pair[0], pair[1] or ''))


def scan_summary(data, proof):
    require(data.get('SchemaVersion') == 2 and isinstance(data.get('Results'), list) and data['Results'],
            'Incomplete image vulnerability report')
    require(data.get('ArtifactType') == 'container_image', 'Scanner did not analyze an image')
    image_id = data.get('Metadata', {}).get('ImageID')
    require(image_id in {proof['platform']['config'], proof['platform']['config'][7:]}, 'Scan image identity differs')
    results = data['Results']
    require(any(r.get('Class') == 'os-pkgs' and r.get('Packages') for r in results), 'OS inventory absent')
    require(any(r.get('Class') == 'lang-pkgs' and r.get('Packages') for r in results), 'Language inventory absent')
    counts = {}
    for result in results:
        for finding in result.get('Vulnerabilities') or []:
            level = finding.get('Severity', 'UNKNOWN')
            counts[level] = counts.get(level, 0) + 1
    return {'schema': 1, 'counts': counts, 'blocking_findings': counts.get('HIGH', 0) + counts.get('CRITICAL', 0),
            'scan_gate_passed': not (counts.get('HIGH', 0) + counts.get('CRITICAL', 0)),
            'suppressed_findings': 0, 'packages': sum(len(r.get('Packages') or []) for r in results),
            'targets': len(results), 'deployable': False, 'site_configured': proof.get('site_configured') is True}


def stable_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def scan_file_evidence(layout, selection, proof, check):
    """Collect actual final bytes without granting a vulnerability exclusion."""
    effective = oci.effective_files(layout, selection, proof, check)
    tree = effective['files']
    binding = {'source_commit': proof['source_commit'], 'archive_sha256': proof['archive_sha256'],
               'archive_bytes': proof['archive_bytes'], 'image_index': proof['image_index'],
               'runtime_manifest': proof['platform']['manifest'], 'config_digest': proof['platform']['config'],
               'platform': {'os': 'linux', 'architecture': 'amd64'}}
    components, errors = {}, []
    def record(path):
        return {key: value for key, value in oci.effective_regular(tree, path).items() if key != 'text'}
    for name in ('headers', 'runc', 'libbpf', 'gstreamer'):
        try:
            if name == 'headers':
                package = oci.package_files(effective, 'linux-libc-dev', 'amd64', '6.8.0-155.155')
                package['selected_header'] = record('usr/include/linux/netfilter/nf_conntrack_common.h')
                components[name] = package
            elif name == 'runc':
                components[name] = record(RUNC_PATH)
            elif name == 'gstreamer':
                prefix = 'usr/local/share/victron-gstreamer/'
                spec = SCAN_POLICY['gstreamer']
                packages = {package: oci.package_files(effective, package, 'amd64',
                    spec['source_manifest']['downstream_version'], baseline['symlinks'])
                    for package, baseline in spec['baselines']['amd64'].items()}
                components[name] = {'packages': packages, 'library': record(oci.GSTREAMER_LIBRARY),
                    'files': {name: record(prefix + name) for name in
                              (SOURCE_MANIFEST, 'backport.patch', BUILD_PROVENANCE)},
                    'source_manifest': oci.json_document(oci.effective_text(tree, prefix + SOURCE_MANIFEST)),
                    'provenance': oci.json_document(oci.effective_text(tree, prefix + BUILD_PROVENANCE))}
            else:
                library = 'usr/lib/x86_64-linux-gnu/libbpf.so.1.3.0'
                prefix = 'usr/local/share/victron-libbpf/'
                package = oci.package_files(effective, 'libbpf1', 'amd64', '1:1.3.0-2build2+victron1',
                    {'usr/lib/x86_64-linux-gnu/libbpf.so.1': 'libbpf.so.1.3.0'})
                metadata = {name: record(prefix + name) for name in (
                    BUILD_PROVENANCE, SOURCE_MANIFEST, BUILD_INFO,
                    DYNAMIC_SYMBOLS, '0001-restrict-core-poisoning.patch',
                    LIBBPF_SYMBOLS, 'src-libbpf.map')}
                components[name] = {'package': package, 'library': record(library), 'files': metadata,
                    'provenance': oci.json_document(oci.effective_text(tree, prefix + BUILD_PROVENANCE)),
                    'source_manifest': oci.json_document(oci.effective_text(tree, prefix + SOURCE_MANIFEST)),
                    'buildinfo': oci.effective_text(tree, prefix + BUILD_INFO),
                    'symbols': oci.effective_text(tree, prefix + DYNAMIC_SYMBOLS),
                    'debian_symbols': oci.effective_text(tree, prefix + LIBBPF_SYMBOLS)}
        except (ValueError, KeyError, TypeError):
            # A missing or changed component is evidence for a failed
            # prerequisite, not permission to omit it from the full scan.
            errors.append(name + '_evidence_invalid')
    kernel_paths = {p: r for p, r in tree.items() if r['type'] != 'directory' and
        (p.startswith(('boot/', 'lib/modules/', 'usr/lib/modules/')) or
         re.search(r'(^|/)(vmlinux|vmlinuz)([.\-]|$)', p) or
         re.search(r'\.ko(?:\.(?:gz|xz|zst))?$', p))}
    perf_paths = {p: r for p, r in tree.items() if p.rsplit('/', 1)[-1] == 'perf'}
    return {'schema': 1, 'binding': binding, 'components': components, 'errors': errors,
            'kernel_paths': kernel_paths, 'perf_paths': perf_paths}


def finding_target(result, os_info, expected_input):
    """Validate one scan result target and its OS identity when present."""
    require(isinstance(result.get('Target'), str) and result['Target'] and
            result.get('Class') in {'os-pkgs', 'lang-pkgs'} and
            isinstance(result.get('Type'), str) and result['Type'], 'Missing scan target identity')
    if result['Class'] == 'os-pkgs':
        require(os_info.get('Family') == result['Type'] and
                isinstance(os_info.get('Name'), str) and os_info['Name'] and
                result['Target'] == expected_input + ' (' + os_info['Family'] + ' ' + os_info['Name'] + ')',
                'OS target does not match the verified scanner input')


def finding_package(result, finding):
    """Return the single scanned package record and URL that own one finding."""
    required = ('VulnerabilityID', 'PkgID', 'PkgName', 'InstalledVersion')
    require(all(isinstance(finding.get(key), str) and finding[key] for key in required),
            'Missing finding identity')
    purl = finding.get('PkgIdentifier', {}).get('PURL')
    require(isinstance(purl, str) and purl.startswith('pkg:'), 'Missing finding package URL')
    packages = [package for package in result.get('Packages') or []
                if package.get('ID') == finding['PkgID']]
    require(len(packages) == 1, 'Missing or ambiguous scanned package')
    package = packages[0]
    version = package.get('Version', '')
    if package.get('Release'):
        version += '-' + package['Release']
    require(package.get('Name') == finding['PkgName'] and version == finding['InstalledVersion'] and
            package.get('Identifier', {}).get('PURL') == purl, 'Finding/package identity differs')
    return package, purl


KERNEL_SOURCE_PATH = re.compile(
    r'(?<![\w/.\-])((?:[ab]/)?(?:usr/include/|include/(?:uapi/)?|'
    r'arch/[a-z0-9_]+/include/(?:uapi/)?|'
    r'(?:net|drivers|fs|kernel|mm|security|sound|block|crypto|ipc|lib|io_uring|tools|scripts|virt)/)'
    r'[A-Za-z0-9_./+\-]+?\.(?:c|h|S)(?:\.in)?)(?![\w])')
HEADER_INLINE_CODE = re.compile(r'static\s+(?:__always_)?inline\b|__always_inline\b')
KERNEL_ADVISORY_MARKER = 'in the linux kernel'
HEADERS_CLASS_RULE = 'kernel_code_absent_from_header_payload'


def kernel_source_paths(text):
    """Kernel-tree source paths a CNA description names, normalized for mapping."""
    return sorted({path.lstrip('./') for path in KERNEL_SOURCE_PATH.findall(text)})


def installed_header_path(path):
    """Map a kernel source path onto the shipped uapi header namespace, or None.

    linux-libc-dev installs only uapi headers, so `include/uapi/X` becomes
    `usr/include/X` and arch uapi asm headers land under the multiarch include
    directory. A non-uapi `include/` or `arch/*/include/` path is kernel-internal
    source the package does not ship, so it maps to nothing.
    """
    for prefix in ('a/', 'b/'):
        if path.startswith(prefix):
            path = path[2:]
    if path.startswith('usr/include/'):
        return path
    if path.startswith('include/uapi/'):
        return 'usr/include/' + path[len('include/uapi/'):]
    arch = re.match(r'arch/[a-z0-9_]+/include/uapi/asm/(.+)$', path)
    if arch:
        return 'usr/include/x86_64-linux-gnu/asm/' + arch.group(1)
    return None


def finding_row(result, finding, package, purl, layer):
    """Shape one blocking finding into the retained evidence row."""
    # Preserve every advisory field, including future fields. Only
    # image/package-location fields are excluded from its policy hash.
    advisory = {key: value for key, value in finding.items() if key not in {
        'PkgID', 'PkgName', 'PkgIdentifier', 'InstalledVersion', 'Layer', 'PkgPath', 'Fingerprint'}}
    text = ' '.join([finding.get('Title') or '', finding.get('Description') or '',
                     *[reference for reference in (finding.get('References') or [])
                       if isinstance(reference, str)]])
    return {'target': result['Target'], 'class': result['Class'], 'type': result['Type'],
            'vulnerability': finding['VulnerabilityID'], 'severity': finding['Severity'],
            'package_id': finding['PkgID'], 'package': finding['PkgName'],
            'version': finding['InstalledVersion'], 'purl': purl,
            'source_package': package.get('SrcName'), 'source_version': package.get('SrcVersion'),
            'source_release': package.get('SrcRelease'), 'architecture': package.get('Arch'),
            'status': finding.get('Status'), 'fixed_version': finding.get('FixedVersion'),
            'package_path': finding.get('PkgPath'), 'layer': layer,
            'advisory_sha256': hashlib.sha256(json.dumps(advisory, sort_keys=True,
                separators=(',', ':')).encode()).hexdigest(),
            'advisory_paths': kernel_source_paths(text),
            'advisory_inline': bool(HEADER_INLINE_CODE.search(text)),
            'advisory_kernel': KERNEL_ADVISORY_MARKER in (finding.get('Description') or '').lower()}


def assessment_findings(data, proof, expected_input):
    """Bind each raw blocking finding to its exact scanned package, not a title.

    This performs no exemption and does not change the raw scan summary. A
    later applicability decision must separately verify the effective image
    files and an explicitly reviewed policy. Missing/ambiguous identity fails.
    """
    summary = scan_summary(data, proof)
    require(isinstance(expected_input, str) and expected_input and
            data.get('ArtifactName') == expected_input, 'Scan input identity differs')
    os_info = data.get('Metadata', {}).get('OS', {})
    layer_pairs = {(layer['digest'], diff) for layer, diff in
                   zip(proof['platform']['layers'], proof['platform']['diff_ids'], strict=True)}
    findings, seen = [], set()
    for result in data['Results']:
        for finding in result.get('Vulnerabilities') or []:
            if finding.get('Severity') not in {'HIGH', 'CRITICAL'}:
                continue
            finding_target(result, os_info, expected_input)
            package, purl = finding_package(result, finding)
            layer = finding.get('Layer', {})
            require(set(layer) == {'Digest', 'DiffID'} and (layer['Digest'], layer['DiffID']) in layer_pairs,
                    'Finding layer is not part of the verified image')
            row = finding_row(result, finding, package, purl, layer)
            key = (row['target'], row['class'], row['type'], row['package_id'], row['vulnerability'])
            require(key not in seen, 'Duplicate blocking finding')
            seen.add(key)
            findings.append(row)
    require(len(findings) == summary['blocking_findings'], 'Blocking finding inventory differs')
    return findings


def scanner_identity(scanner):
    """Validate the exact scanner image or native binary identity."""
    require(scanner.get('version') == '0.74.0', 'Scanner version differs')
    if scanner.get('kind') == 'oci-image':
        require(set(scanner) == {'kind', 'version', 'image'} and
                re.fullmatch(r'ghcr.io/aquasecurity/trivy@sha256:[0-9a-f]{64}', scanner['image']),
                'Scanner image identity missing')
    else:
        require(set(scanner) == {'kind', 'version', 'binary_sha256'} and scanner.get('kind') == 'native' and
                re.fullmatch(FULL_DIGEST, scanner['binary_sha256']), 'Native scanner identity missing')


def database_identity(databases):
    """Validate the scanner database inventory and digests; report a main-only set."""
    main = {'db/trivy.db', DB_METADATA}
    java = {'java-db/trivy-java.db', 'java-db/metadata.json'}
    require(set(databases) in (main, main | java) and
            all(isinstance(v, str) and re.fullmatch(FULL_DIGEST, v) for v in databases.values()),
            'Scanner database identity missing')
    return set(databases) == main


def scan_context_identity(data, context, proof):
    """Validate the recorded scan invocation identity against this build proof."""
    require(set(context) == {'source_commit', 'run_id', 'run_attempt', 'stage', 'artifact_name',
                            'raw_scan_sha256', 'scan_input_sha256', 'scanner', 'databases'},
            'Scan acceptance context differs')
    require(context['source_commit'] == proof['source_commit'] and
            re.fullmatch(FULL_COMMIT, context['source_commit']) and
            all(isinstance(context[k], str) and re.fullmatch(r'[1-9]\d*', context[k], re.ASCII)
                for k in ('run_id', 'run_attempt')) and context['stage'] in {'public', 'private', 'site'},
            'Scan acceptance source/run differs')
    require(context['stage'] == proof['stage'] or
            (context['stage'] == 'site' and proof['stage'] == 'private'), 'Scan acceptance stage differs')
    require(isinstance(context['artifact_name'], str) and context['artifact_name'].startswith('/') and
            data.get('ArtifactName') == context['artifact_name'], 'Scan acceptance input differs')
    for key in ('raw_scan_sha256', 'scan_input_sha256'):
        require(isinstance(context[key], str) and re.fullmatch(FULL_DIGEST, context[key]),
                'Scan acceptance hash missing')


def validate_scan_context(data, proof, context):
    scan_context_identity(data, context, proof)
    scanner_identity(context['scanner'])
    if database_identity(context['databases']):
        require(all(result.get('Type') in {'ubuntu', 'gobinary', 'dotnet-core', 'node-pkg'}
                    for result in data['Results']), 'Java database absence is not qualified for these targets')
    return {**context, 'archive_sha256': proof['archive_sha256'], 'archive_bytes': proof['archive_bytes'],
            'image_index': proof['image_index'], 'runtime_manifest': proof['platform']['manifest'],
            'config_digest': proof['platform']['config'], 'platform': {'os': 'linux', 'architecture': 'amd64'}}


def assess_headers(item, file_evidence):
    """Require the exact sanitized headers package and no kernel or perf payload."""
    expected = SCAN_POLICY['headers']
    require(all(item.get(k) == expected[k] for k in (
        'package', 'architecture', 'version', 'source_package',
        'filelist_sha256', 'md5sums_sha256', 'inventory_sha256')),
        'Header package identity changed')
    require(stable_digest(item['inventory']) == expected['inventory_sha256'],
            'Header inventory changed')
    selected = item['selected_header']
    require(all(selected.get(k) == v for k, v in expected['selected_header'].items()),
            'Sanitized exported header changed')
    require(not file_evidence['kernel_paths'] and not file_evidence['perf_paths'],
            'Kernel or perf payload requires review')


def assess_runc(item):
    """Require the exact installed runc binary."""
    require(all(item.get(k) == v for k, v in SCAN_POLICY['runc'].items()),
            'Actual runc binary changed')


def gstreamer_library_path(spec):
    """Return the installed path of the rebuilt GStreamer library."""
    return 'usr/lib/x86_64-linux-gnu/' + spec['source_manifest']['library']


def assess_gstreamer_source(item, spec):
    """Require the exact GStreamer source files and build provenance."""
    source, files, provenance = spec['source_manifest'], item['files'], item['provenance']
    require(item['source_manifest'] == source and provenance['source'] == source and
            files[SOURCE_MANIFEST]['sha256'] == spec['source_manifest_sha256'] and
            files['backport.patch']['sha256'] == source['patch']['sha256'] and
            all(record['type'] == 'regular' and record['mode'] == 420 and record['elf'] is False
                for record in files.values()), 'GStreamer source evidence changed')
    require(type(provenance['schema']) is int and provenance['schema'] == 1 and
            provenance['architecture'] == 'amd64' and
            provenance['uid'] == 10001 and provenance['builder_sha256'] == spec['builder_sha256'] and
            provenance['build_command'] == spec['build_command'] and
            provenance['patched_parser_sha256'] == source['patch']['after_sha256'] and
            provenance['ordinary_parser_allocation_smoke_passed'] is True and
            provenance['library_path'] == gstreamer_library_path(spec) and
            provenance['soname'] == source['soname'],
            'GStreamer build evidence changed')


def assess_gstreamer_library(item, spec):
    """Require the rebuilt library to be the pinned patched ELF payload."""
    source, provenance, library = spec['source_manifest'], item['provenance'], item['library']
    require(library['type'] == 'regular' and library['mode'] == 420 and library['elf'] is True and
            0 < library['bytes'] <= 8 * 1024**2 and
            library['sha256'] == provenance['library_sha256'] and
            library['sha256'] != source['original_library_sha256']['amd64'] and
            provenance['original_library_sha256'] == source['original_library_sha256']['amd64'] and
            library['elf_info'] == spec['baselines']['amd64'][LIB_GSTREAMER_PLUGINS_BAD]['original_elf_info'],
            'Actual fixed GStreamer ELF differs')


def gstreamer_package_payload(package, baseline, item, spec):
    """Require one baseline package to change only the rebuilt library payload."""
    source, library = spec['source_manifest'], item['library']
    relative = gstreamer_library_path(spec)
    actual, declared = item['packages'][package], item['provenance']['packages'][package]
    old, installed = declared['original_payload'], declared['installed_payload']
    require(actual['package'] == package and actual['architecture'] == 'amd64' and
            actual['version'] == source['downstream_version'] and
            actual['source_package'] in {GSTREAMER_SOURCE_PACKAGE,
                'gst-plugins-bad1.0 (' + source['downstream_version'] + ')'} and
            stable_digest(actual['inventory']) == actual['inventory_sha256'] and
            stable_digest(old) == baseline['payload_sha256'] and len(old) == baseline['entries'] and
            declared['original_package_sha256'] == source['binaries'][
                package + '_' + source['version'] + '_amd64.deb']['sha256'] and
            re.fullmatch(FULL_DIGEST, declared['package_sha256']),
            'Original or installed GStreamer package identity differs')
    projected = {}
    for path, record in actual['inventory'].items():
        kind = record['type']
        require(kind in {'regular', 'directory', 'symlink'}, 'GStreamer package file type differs')
        value = {'type': 'file' if kind == 'regular' else kind, 'mode': record['mode']}
        if kind == 'regular':
            value.update(bytes=record['bytes'], sha256=record['sha256'])
        elif kind == 'symlink':
            value['target'] = record['target']
        projected[path] = value
    changed = [relative] if package == LIB_GSTREAMER_PLUGINS_BAD else []
    require(projected == installed and set(old) == set(installed) and
            declared['changed_payload'] == changed and
            {path for path in old if old[path] != installed[path]} == set(changed),
            'Unrelated GStreamer plugin payload changed')
    if changed:
        require(installed[relative] == {'type': 'file', 'mode': 420,
                'bytes': library['bytes'], 'sha256': library['sha256']},
                'Installed GStreamer library does not match package inventory')
    return actual, declared


def gstreamer_status_fields(text):
    """Parse one Debian package status stanza into its fields."""
    status, current = {}, None
    for line in text.splitlines():
        if line.startswith((' ', '\t')):
            require(current is not None, 'Invalid package status continuation')
            status[current] += '\n' + line
        else:
            key, separator, value = line.partition(': ')
            require(separator and key not in status, 'Invalid package status field')
            status[key], current = value, key
    return status


def gstreamer_package_control(package, baseline, actual, declared, spec):
    """Require one baseline package control stanza to keep its reviewed metadata."""
    source, control = spec['source_manifest'], declared['control']
    status = gstreamer_status_fields(actual['status'])
    require(status.get('Status') == 'install ok installed' and
            all(status.get(key) == value for key, value in control.items() if key != 'Source') and
            status.get('Source') == actual['source_package'] and
            control['Source'] == 'gst-plugins-bad1.0 (' + source['downstream_version'] + ')' and
            control['Maintainer'] == 'alvit <272257197+4alvit@users.noreply.github.com>',
            'GStreamer installed control metadata differs')
    preserved = {key: value for key, value in control.items()
                 if key not in {'Source', 'Version', 'Maintainer', 'Installed-Size'}}
    if package == GSTREAMER_PLUGINS_BAD:
        dependency = 'libgstreamer-plugins-bad1.0-0 (= ' + source['downstream_version'] + ')'
        require(preserved['Depends'].count(dependency) == 1, 'GStreamer paired dependency differs')
        preserved['Depends'] = preserved['Depends'].replace(dependency,
            'libgstreamer-plugins-bad1.0-0 (= ' + source['version'] + ')')
    require(stable_digest(preserved) == baseline['preserved_control_sha256'],
            'Unrelated GStreamer dependencies or metadata changed')


def assess_gstreamer(item):
    """Require the exact reviewed GStreamer backport payload and package pair."""
    spec = SCAN_POLICY['gstreamer']
    assess_gstreamer_source(item, spec)
    assess_gstreamer_library(item, spec)
    require(set(item['packages']) == set(item['provenance']['packages']) == set(spec['baselines']['amd64']),
            'GStreamer package pair differs')
    for package, baseline in spec['baselines']['amd64'].items():
        actual, declared = gstreamer_package_payload(package, baseline, item, spec)
        gstreamer_package_control(package, baseline, actual, declared, spec)


def assess_libbpf_source(item, spec):
    """Require the exact backport source files and rebuilt package identity."""
    files, provenance, package = item['files'], item['provenance'], item['package']
    require(item['source_manifest'] == spec['source_manifest'] and
            files[SOURCE_MANIFEST]['sha256'] == spec['source_manifest_sha256'] and
            provenance['source'] == spec['source_manifest'], 'Backport source changed')
    require(package['package'] == 'libbpf1' and package['architecture'] == 'amd64' and
            package['version'] == spec['source_manifest']['downstream_binary_version'] and
            stable_digest(package['inventory']) == package['inventory_sha256'],
            'Backported package identity changed')


def assess_libbpf_library(item, spec):
    """Require the installed library to be the rebuilt patched ELF payload."""
    package, library, provenance = item['package'], item['library'], item['provenance']
    installed = package['inventory']['usr/lib/x86_64-linux-gnu/libbpf.so.1.3.0']
    require(installed == {k: v for k, v in library.items() if k != 'layer'} and
            library['type'] == 'regular' and library['elf'] is True and library['mode'] == 420 and
            0 < library['bytes'] <= 10 * 1024**2 and
            library['sha256'] == provenance['library_sha256'] and
            library['sha256'] != spec['unpatched_library_sha256'],
            'Actual installed backport is absent')
    require(provenance['architecture'] == 'amd64' and provenance['uid'] == 10001 and
            provenance['soname'] == 'libbpf.so.1' and
            provenance['ordinary_userspace_smoke_passed'] is True and
            provenance['kernel_bpf_operations'] is False and
            provenance['build_command'] == spec['build_command'] and
            provenance['package_fields'] == ['Package: libbpf1',
                'Version: ' + package['version'], 'Architecture: amd64'] and
            re.fullmatch(FULL_DIGEST, provenance['package_sha256']),
            'Backport build proof changed')


def assess_libbpf_files(item, spec):
    """Require the pinned backport source and build-output file evidence."""
    files, provenance = item['files'], item['provenance']
    for name, sha in spec['fixed_files'].items():
        require(files[name]['type'] == 'regular' and files[name]['sha256'] == sha,
                'Backport source evidence changed')
    require(all(record['type'] == 'regular' and record['mode'] == 420 and
                record['elf'] is False for record in files.values()), 'Backport metadata type or mode changed')
    for name, key in [(BUILD_INFO, 'buildinfo_sha256'),
                      (DYNAMIC_SYMBOLS, 'symbol_proof_sha256')]:
        require(files[name]['sha256'] == provenance[key], 'Build output proof changed')
    for name, key in [('src/relo_core.c', 'before_sha256')]:
        require(provenance['original_source_files'][name] ==
                [spec['source_manifest']['patch'][key], 420], 'Original source proof changed')
    for text_key, name in [('buildinfo', BUILD_INFO), ('symbols', DYNAMIC_SYMBOLS),
                           ('debian_symbols', LIBBPF_SYMBOLS)]:
        raw = item[text_key].encode()
        require(hashlib.sha256(raw).hexdigest() == files[name]['sha256'] and
                len(raw) == files[name]['bytes'], 'ABI evidence text changed')


def assess_libbpf_buildinfo(item, spec):
    """Require the buildinfo checksum section to bind the rebuilt binary package."""
    section = item['buildinfo'].split('\nChecksums-Sha256:\n')
    require(len(section) == 2, 'Buildinfo package checksum section missing')
    checksum_lines = []
    for line in section[1].splitlines():
        if not line.startswith(' '):
            break
        checksum_lines.append(line.split())
    expected_deb = 'libbpf1_' + spec['source_manifest']['downstream_source_version'] + '_amd64.deb'
    require(len([fields for fields in checksum_lines if len(fields) == 3 and
                fields[0] == item['provenance']['package_sha256'] and fields[1].isdigit() and
                int(fields[1]) > 0 and fields[2] == expected_deb]) == 1,
            'Buildinfo does not bind the rebuilt binary package')


def assess_libbpf_symbols(item):
    """Require the versioned public ABI to match the Debian symbol file exactly."""
    expected = {line.split()[0] for line in item['debian_symbols'].splitlines()
                if line.startswith(' ')}
    actual = set()
    for line in item['symbols'].splitlines():
        if line.strip():
            symbol = line.split()[-1].replace('@@', '@')
            if symbol.startswith('LIBBPF_') and '@' not in symbol:
                symbol += '@' + symbol
            actual.add(symbol)
    require(expected and expected == actual and len(actual) == item['provenance']['abi_symbol_count'],
            'Versioned public ABI differs')


def assess_libbpf(item):
    """Require the exact reviewed libbpf backport payload and ABI evidence."""
    spec = SCAN_POLICY['libbpf']
    assess_libbpf_source(item, spec)
    assess_libbpf_library(item, spec)
    assess_libbpf_files(item, spec)
    assess_libbpf_buildinfo(item, spec)
    assess_libbpf_symbols(item)


def assess_components(file_evidence):
    """Check immutable payload evidence; a package version alone grants nothing."""
    components = file_evidence['components']
    result = {}
    for component in ('headers', 'runc', 'libbpf', 'gstreamer'):
        try:
            if component == 'headers':
                assess_headers(components[component], file_evidence)
            elif component == 'runc':
                assess_runc(components[component])
            elif component == 'libbpf':
                assess_libbpf(components[component])
            else:
                assess_gstreamer(components[component])
            result[component] = True
        except (ValueError, KeyError, TypeError, AttributeError, IndexError):
            result[component] = False
    return result


def acceptance_prerequisites(data, components):
    """List the effective payload prerequisites that are not yet verified."""
    failed = [] if components['libbpf'] else ['installed_libbpf_backport_not_verified']
    if not components['gstreamer']:
        failed.append('installed_gstreamer_backport_not_verified')
    if not components['runc'] or runc_packages(data) != SCAN_POLICY['runc_packages']:
        failed.append('accepted_runc_inventory_not_verified')
    return failed


def reviewed_gstreamer_finding(row, context, components, file_evidence):
    """Assess the reviewed GStreamer advisory, or return it with a review reason."""
    gst = SCAN_POLICY['gstreamer']
    package, version = row['package'], gst['source_manifest']['downstream_version']
    identity = {'class': 'os-pkgs', 'type': 'ubuntu', 'version': version,
                'package_id': package + '@' + version, 'source_package': GSTREAMER_SOURCE_PACKAGE,
                'source_version': '1.24.2', 'source_release': '1ubuntu4+victron1',
                'architecture': 'amd64', 'package_path': None,
                'purl': 'pkg:deb/ubuntu/' + package + '@' + version.replace('+', '%2B') +
                        '?arch=amd64&distro=ubuntu-24.04'}
    matches = (package in gst['baselines']['amd64'] and
               row['target'] == context['artifact_name'] + ' (ubuntu 24.04)' and
               all(row[key] == value for key, value in identity.items()))
    if not matches:
        return {**row, 'reason': 'finding_identity_changed'}
    accepted = {gst['advisory_sha256']}
    reassessment = None
    for record in gst.get('reassessments', ()):
        if (record['previous_advisory_sha256'] in accepted and
                record['current_advisory_sha256'] not in accepted):
            accepted.add(record['current_advisory_sha256'])
            if record['current_advisory_sha256'] == row['advisory_sha256']:
                reassessment = record
    if row['advisory_sha256'] not in accepted:
        return {**row, 'reason': 'advisory_content_changed'}
    if not components['gstreamer']:
        return {**row, 'reason': 'effective_component_changed'}
    evidence = {'component': file_evidence['components']['gstreamer']}
    if reassessment is not None:
        evidence['reassessment'] = reassessment
    return {**row, 'rule_id': 'installed_gstreamer_h265_backport',
            'evidence_canonical_sha256': stable_digest(evidence)}


def header_class_finding(row, context, components, file_evidence):
    """Resolve the headers-only kernel advisory class, or prove why it must block.

    A linux-libc-dev advisory describes kernel source that the header package
    does not ship. The class is mechanical and is evaluated from the live scan,
    never from a digest pin: the advisory must be a Linux kernel advisory (CNA
    marker or kernel-tree paths), both falsifiers must pass -- no named path
    reaches an installed header and no advisory text mentions a header-reachable
    inline construct -- and the verified header payload must be effective.
    Anything else returns None so the digest-pinned review or a plain
    `unreviewed_advisory` still decides.
    """
    identity = SCAN_POLICY['identities']['headers']
    if (row['package'] != identity['package'] or row['version'] != identity['version'] or
            row['source_package'] != identity['source_package']):
        return None
    if row['target'] != context['artifact_name'] + ' (ubuntu 24.04)':
        return None
    if row.get('fixed_version') or row.get('status') == 'fixed':
        return None
    named = row.get('advisory_paths') or []
    if not named and not row.get('advisory_kernel'):
        return None
    if row.get('advisory_inline'):
        return {**row, 'reason': 'advisory_mentions_header_inline_code'}
    installed = set((file_evidence['components'].get('headers') or {}).get('inventory') or ())
    reached = sorted({installed_header_path(path) for path in named} & installed)
    if reached:
        return {**row, 'reason': 'advisory_names_installed_header'}
    if not components['headers']:
        return {**row, 'reason': 'effective_component_changed'}
    evidence = {'component': file_evidence['components']['headers'], 'advisory_paths': named,
                'advisory_inline': False, 'installed_intersection': []}
    return {**row, 'rule_id': HEADERS_CLASS_RULE,
            'evidence_canonical_sha256': stable_digest(evidence)}


def bundled_npm_tar_finding(row):
    """Resolve exactly the reviewed npm-bundled-tar advisory set, default-deny.

    These tar advisories require tar 8.0.x, which npm 11.21.1 cannot run (tar 8's
    stream API differs) and which no npm release bundles yet. The reviewed record
    resolves only its exact CVEs at the recorded target, installed version and
    fixed version; a new or changed tar advisory returns None so it falls through
    to `unreviewed_advisory` and blocks, and a fixed version that moved inside
    tar 7.5.x blocks as bundled_tar_fix_changed instead of being excused.
    """
    record = SCAN_POLICY.get('bundled_npm_tar')
    if not record or row['package'] != record['package']:
        return None
    if row['target'] != record['scan_target'] or row['version'] != record['installed_version']:
        return None
    if not str(row.get('package_path') or '').startswith(record['package_path'] + '/'):
        return None
    expected = record['advisories'].get(row['vulnerability'])
    if expected is None:
        return None
    if row.get('fixed_version') != expected:
        return {**row, 'reason': 'bundled_tar_fix_changed'}
    evidence = {'vulnerability': row['vulnerability'], 'fixed_version': expected,
                'installed_version': record['installed_version'], 'npm_version': record['npm_version']}
    return {**row, 'rule_id': record['rule_id'],
            'evidence_canonical_sha256': stable_digest(evidence)}


def reviewed_policy_finding(row, context, components, file_evidence):
    """Assess one reviewed policy advisory and require its effective component."""
    class_finding = header_class_finding(row, context, components, file_evidence)
    if class_finding is not None:
        return class_finding
    tar_finding = bundled_npm_tar_finding(row)
    if tar_finding is not None:
        return tar_finding
    policy = SCAN_POLICY['advisories'].get(row['vulnerability'])
    if not policy:
        return {**row, 'reason': 'unreviewed_advisory'}
    component, expected_hash, rule = policy
    identity = SCAN_POLICY['identities'][component]
    target = context['artifact_name'] + ' (ubuntu 24.04)' if component == 'headers' else RUNC_PATH
    matches = row['target'] == target and all(row[k] == v for k, v in identity.items())
    if not matches:
        return {**row, 'reason': 'finding_identity_changed'}
    if row['advisory_sha256'] != expected_hash:
        return {**row, 'reason': 'advisory_content_changed'}
    valid = components[component]
    if component == 'runc':
        valid = valid and row['layer']['Digest'] == file_evidence['components'][component].get('layer')
    if rule == 'headers_with_separately_repaired_libbpf':
        valid = valid and components['libbpf']
    if not valid:
        return {**row, 'reason': 'effective_component_changed'}
    evidence = {'component': file_evidence['components'][component]}
    if rule == 'headers_with_separately_repaired_libbpf':
        evidence['libbpf'] = file_evidence['components']['libbpf']
    return {**row, 'rule_id': rule, 'evidence_canonical_sha256': stable_digest(evidence)}


def scan_acceptance(data, proof, file_evidence, context):
    """Keep raw findings and separately assess this exact scanned image payload.

    Callers must produce file_evidence with scan_file_evidence against the
    verified OCI graph. This pure function neither reads files nor trusts a
    supplied acceptance boolean. Every advisory change requires review.
    """
    binding = validate_scan_context(data, proof, context)
    expected = {key: binding[key] for key in ('source_commit', 'archive_sha256', 'archive_bytes',
        'image_index', 'runtime_manifest', 'config_digest', 'platform')}
    require(type(file_evidence.get('schema')) is int and file_evidence['schema'] == 1 and
            file_evidence.get('binding') == expected and
            set(file_evidence) == {'schema', 'binding', 'components', 'errors', 'kernel_paths', 'perf_paths'},
            'Effective file evidence binding differs')
    require(isinstance(file_evidence['errors'], list) and
            set(file_evidence['errors']) <= {'headers_evidence_invalid', 'runc_evidence_invalid',
                                           'libbpf_evidence_invalid', 'gstreamer_evidence_invalid'},
            'Unknown effective evidence error')
    components = assess_components(file_evidence)
    # The scanner currently attributes this CVE to Linux headers, although a
    # separate installed library contains affected code. Require the actual
    # backport even if no scanner finding happens to mention that library.
    failed = acceptance_prerequisites(data, components)
    rows = assessment_findings(data, proof, context['artifact_name'])
    assessed, unresolved = [], []
    for row in rows:
        if row['vulnerability'] == SCAN_POLICY['gstreamer']['advisory']:
            outcome = reviewed_gstreamer_finding(row, context, components, file_evidence)
        else:
            outcome = reviewed_policy_finding(row, context, components, file_evidence)
        if 'rule_id' in outcome:
            assessed.append(outcome)
        else:
            unresolved.append(outcome)
    return {'schema': 1, 'policy_sha256': stable_digest(SCAN_POLICY),
            'binding': {**binding, 'file_evidence_canonical_sha256': stable_digest(file_evidence)},
            'raw_blocking_findings': len(rows), 'assessed_not_affected': assessed,
            'unresolved_findings': unresolved, 'unresolved_count': len(unresolved),
            'failed_prerequisites': failed, 'acceptance_passed': not unresolved and not failed}


def check_cgroup_receipt(build):
    proof = build.get('cgroup_proof', {})
    require(proof.get('cgroup_version') == 2 and proof.get('namespace') == 'private' and
            proof.get('run_inherits_builder_limits') is True and
            proof.get('effective_limits') == {'cpu.max': '200000 100000',
                'memory.max': str(4 * GIB), 'memory.swap.max': '0'}, 'Cgroup enforcement evidence missing')
    require(proof['container_id'] == build['builder_id'], 'Cgroup proof Docker identity differs')
    cgroup.require_run_inside(proof['run_process'], proof)


def check_patch_preflights(build, manifest):
    command = build['command']
    name = 'runner-artifact-public-' + build['run_id'] + '-' + build['run_attempt']
    require(command[command.index('--builder') + 1] == name and Path(command[-1]).is_absolute(),
            'Public build command identity differs')
    elapsed = build.get('patch_preflight_elapsed_seconds')
    require(build.get('patch_preflight_budget_seconds') == 900 and type(elapsed) in (int, float) and
            0 <= elapsed <= 900, 'Canonical patch preflight budget differs')
    for component in ('libbpf', 'gstreamer'):
        key = component + '_preflight_'
        timeout = build.get(key + 'timeout_seconds')
        require(build.get(key + 'completed') is True and
                build.get(key + 'command') == patch_preflight_command(manifest, name, Path(command[-1]), component)
                and type(timeout) in (int, float) and 0 < timeout <= 900,
                'Canonical ' + component + ' preflight is incomplete')


def validate_parent(parent, identity, manifest):
    build = document(parent / BUILD_RECEIPT)
    for key, value in identity.items():
        require(build.get(key) == value, 'Public artifact belongs to another source/run/attempt')
    require(build.get('stage') == 'public' and build.get('build_success') is True and
            build.get('oci_verified') is True and build.get('scan_completed') is True and
            build.get('builder_removed') is True and build.get('scanner_removed') is True,
            'Public artifact is incomplete')
    require(build.get('builder_cleanup_state', {}).get('state_volume_removed') is True,
            'Public builder cache removal is unconfirmed')
    check_cgroup_receipt(build)
    accepted.check_receipt(build.get('accepted_builder', {}), accepted.read_lock(), 'amd64')
    check_patch_preflights(build, manifest)
    require(document(parent / CGROUP_VERIFICATION) == build['cgroup_proof'], 'Parent cgroup proof differs')
    require(build.get('manifest_sha256') == oci.digest_file(MANIFEST), 'Public manifest binding differs')
    require(build.get('canonical_context') == manifest['contexts']['public']['files'] and
            build.get('canonical_source') == manifest['canonical_source'], 'Parent canonical inputs differ')
    proof = oci.verify(parent / IMAGE_ARCHIVE, build['archive_sha256'], build['archive_bytes'],
                       identity['source_commit'], 'public', SENTINEL)
    require(proof == document(parent / OCI_VERIFICATION), 'Public OCI evidence differs')
    raw_scan = document(parent / SCAN_REPORT, 128 * 1024**2)
    require(oci.digest_file(parent / SCAN_REPORT) == build['scan_sha256'], 'Public scan changed')
    require(scan_summary(raw_scan, proof) == document(parent / SCAN_SUMMARY), 'Public scan summary differs')
    check_scan_receipt(parent, build, proof)
    check_scan_acceptance(parent, build, proof, manifest)
    return proof


def execute(stage, parent=None):
    identity = validate_event(os.environ, document(Path(os.environ['GITHUB_EVENT_PATH'])))
    data = document(MANIFEST)
    validate_manifest(data)
    temporary = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    work = temporary / ('runner-image-work-' + stage + '-' + identity['run_id'] + '-' + identity['run_attempt'])
    output = temporary / ('runner-image-' + stage + '-' + identity['run_id'] + '-' + identity['run_attempt'])
    work.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    (work / 'home').mkdir(mode=0o700)
    env = clean_env(work / 'home')
    record = {**identity, 'schema': 1, 'stage': stage, 'started_at': now(), 'build_success': False,
              'oci_verified': False, 'scan_completed': False, 'builder_removed': False, 'scanner_removed': False,
              'deployable': False, 'site_configured': False, 'keys_transferred': False, 'automatic_retry': False,
              'canonical_source': data['canonical_source'], 'canonical_context': data['contexts'][stage]['files'],
              'manifest_sha256': oci.digest_file(MANIFEST), 'limits': LIMITS,
              'executor_sha256': oci.digest_file(Path(__file__)),
              'cgroup_observer_sha256': oci.digest_file(Path(cgroup.__file__)),
              'verifier_sha256': oci.digest_file(Path(oci.__file__)), 'sentinel_sha256': hashlib.sha256(SENTINEL).hexdigest()}
    # Docker and containerd may have separate filesystems. Measure each existing root.
    paths = [temporary, ROOT] + [Path(p) for p in ('/var/lib/docker', '/var/lib/containerd') if Path(p).exists()]
    sup = Supervisor(env, paths, output / 'build.log', output / 'disk-observations.jsonl')
    name = 'runner-artifact-' + stage + '-' + identity['run_id'] + '-' + identity['run_attempt']
    image = data['tools']['buildkit']['image']
    builder_lock = accepted.read_lock()
    builder_spec = builder_lock['architectures']['amd64']
    builder_inputs = work / 'accepted-builder'
    record['accepted_builder'] = {}
    owner = name
    created = False
    volume_absent_before = False
    def observe_cgroup(observation):
        with (output / 'cgroup-observations.jsonl').open('a') as stream:
            stream.write(json.dumps({'at': now(), **observation}, sort_keys=True) + '\n')
            stream.flush()
            os.fsync(stream.fileno())
    try:
        require(sup.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture=True) == identity['source_commit'],
                'Checkout differs from dispatched commit')
        record['initial_free_bytes'] = sup.check(START_FREE, force_record=True)
        record['docker_version'] = sup.run(['docker', '--version'], capture=True)
        record['buildx_version'] = sup.run(['docker', 'buildx', 'version'], capture=True)
        record['accepted_builder'] = accepted.prepare(builder_lock, 'amd64', builder_inputs, sup.check)
        require(record['accepted_builder'].get('transport', {}).get('lock_sha256') ==
                data['tools']['buildkit']['transport_sha256'],
                'Prepared builder transport differs from validated manifest')
        accepted.load(sup, builder_inputs, builder_spec, record['accepted_builder'])
        context = work / 'context'
        prepare_context(ROOT, context, data['contexts'][stage], stage == 'public', env)
        base, layout = None, None
        if stage == 'private':
            require(parent is not None and parent.resolve().is_relative_to(temporary), 'Unexpected parent artifact directory')
            base = validate_parent(parent, identity, data)
            layout = work / 'public-layout'
            sup.check(RESERVE + base['archive_bytes'], force_record=True)
            oci.materialize(parent / IMAGE_ARCHIVE, base, layout, sup.check)
            record['base_index'] = base['image_index']
            record['base_archive_sha256'] = base['archive_sha256']
            # Original remains durably in the prior job's artifact. Remove this owned
            # download only after complete validation/materialization to avoid 3 copies.
            (parent / IMAGE_ARCHIVE).unlink()
        config = work / 'buildkitd.toml'
        config.write_text('[worker.oci]\n  max-parallelism = 1\n')
        require(probe_volume(sup, state_volume(name)) is None, 'Builder state volume already exists')
        volume_absent_before = True
        record['state_volume_absent_before_creation'] = True
        command = ['docker', 'buildx', 'create', '--name', name, '--driver', 'docker-container',
                   '--buildkitd-config', str(config), '--driver-opt', 'image=' + image,
                   '--driver-opt', 'memory=4g', '--driver-opt', 'memory-swap=4g',
                   '--driver-opt', 'cpu-period=100000', '--driver-opt', 'cpu-quota=200000',
                   '--driver-opt', 'restart-policy=no', '--driver-opt', 'env.RUNNER_ARTIFACT_OWNER=' + owner]
        # A timeout may occur after Docker/Buildx accepted creation. Reconcile
        # this exact owned name in finally even if the create client fails.
        record['builder_creation_started'] = True
        created = True
        sup.run(command)
        record['builder_created'] = True
        sup.run(['docker', 'buildx', 'inspect', '--builder', name, '--bootstrap'], seconds=180)
        observed = inspect_builder(sup, name, owner, image)
        record['builder_id'] = observed['Id']
        record['builder_image'] = image
        public_recipe = subprocess.check_output(['git', '-C', str(ROOT), 'show',
            'HEAD:deploy/runner-reserve/Dockerfile'], env=env, timeout=20).decode()
        public_hash = hashlib.sha256(public_recipe.encode()).hexdigest()
        require(public_hash == data['contexts']['public']['files']['deploy/runner-reserve/Dockerfile']['sha256'],
                'Preflight source differs from canonical recipe')
        record['cgroup_proof'] = qualify_cgroup(sup, name, owner, image, observed, work, public_recipe, observe_cgroup,
                                                 cgroup_reader='/usr/bin/oci-cgroup-reader')
        save(output / CGROUP_VERIFICATION, record['cgroup_proof'])
        def check_build():
            current = inspect_builder(sup, name, owner, image)
            require(current['Id'] == observed['Id'], 'Builder identity changed')
            cgroup.sample(current['State']['Pid'], record['cgroup_proof'], observe=observe_cgroup)
        if stage == 'public':
            run_patch_preflights(sup, data, name, context, record, check_build)
        observe_builder_storage(sup, name, owner, image, record, 'before-build')
        command = build_command(stage, data, identity, name, context, output / IMAGE_ARCHIVE, layout, base,
                                tools_layout=builder_inputs / 'layout')
        record['command'] = command
        sup.run(command, seconds=2700, inspect=check_build)
        check_build()
        final = inspect_builder(sup, name, owner, image)
        record['builder_state'] = {key: final['State'].get(key) for key in ('OOMKilled', 'ExitCode', 'Error')}
        record['build_success'] = True
        record['archive_bytes'] = (output / IMAGE_ARCHIVE).stat().st_size
        record['archive_sha256'] = oci.digest_file(output / IMAGE_ARCHIVE)
        # Releasing only our builder's state reclaims compiled Go caches before scan.
        record['builder_cleanup_state'] = remove_builder(sup, name, owner, image,
                                                        volume_absent_before=volume_absent_before,
                                                        observations=record.setdefault('builder_cleanup_steps', []))
        created = False
        record['builder_removed'] = True
        proof = oci.verify(output / IMAGE_ARCHIVE, record['archive_sha256'], record['archive_bytes'],
                           identity['source_commit'], stage, SENTINEL, base)
        save(output / OCI_VERIFICATION, proof)
        record['oci_verified'] = True
        run_scan(sup, data, work, output, owner, proof, record)
    except BaseException as exc:
        record['failure_type'] = type(exc).__name__
        if record.get('builder_id'):
            observe_builder_storage(sup, name, owner, image, record, 'failed')
        # Do not include arbitrary command stderr/environment in structured metadata.
        raise
    finally:
        if created:
            try:
                record['builder_cleanup_state'] = remove_builder(sup, name, owner, image,
                                                                volume_absent_before=volume_absent_before,
                                                                observations=record.setdefault('builder_cleanup_steps', []))
                record['builder_removed'] = True
            except BaseException as exc:  # NOSONAR(S5754) the type is recorded and re-checked before success is reported
                record['cleanup_failure_type'] = type(exc).__name__
        try:
            accepted.cleanup(sup, builder_spec, record['accepted_builder'])
        except Exception as exc:
            record['import_cleanup_failure_type'] = type(exc).__name__
            if 'failure_type' not in record:
                raise
        finally:
            record['minimum_free_bytes'] = sup.minimum
            record['finished_at'] = now()
            save(output / BUILD_RECEIPT, record)


def probe_scanner(sup, name, owner, image):
    result = subprocess.run(['docker', 'inspect', name], env=sup.env, capture_output=True, timeout=30)
    if container_absent(result, name):
        return None
    require(result.returncode == 0, 'Unable to determine scanner ownership')
    items = json.loads(result.stdout)
    require(len(items) == 1, 'Ambiguous scanner container')
    item = items[0]
    require(item['Config'].get('Labels', {}).get(OWNER) == owner and item['Name'] == '/' + name and
            item['Config'].get('Image') == image and re.fullmatch(FULL_DIGEST, item.get('Id', '')),
            'Foreign scanner container')
    return item


def remove_scanner(sup, name, owner, image, record):
    # Unknown daemon/transport failures are not evidence of absence. Cleanup
    # deliberately bypasses disk admission, just like owned builder cleanup.
    item = probe_scanner(sup, name, owner, image)
    if item is not None:
        record['scanner_state'] = {key: item['State'].get(key) for key in ('OOMKilled', 'ExitCode', 'Error', 'Running')}
        subprocess.run(['docker', 'rm', '--force', item['Id']], env=sup.env, check=True, timeout=30)
    require(probe_scanner(sup, name, owner, image) is None, 'Owned scanner removal not confirmed')
    record['scanner_removed'] = True
    if item is not None:
        require(not item['State'].get('OOMKilled'), 'Scanner was OOM-killed')


def retain_scan_databases(cache, output, check):
    """Hash the actual stopped scanner's DBs before any owned cache cleanup."""
    names = ['db/trivy.db', DB_METADATA]
    java = ['java-db/trivy-java.db', 'java-db/metadata.json']
    if any((cache / name).exists() or (cache / name).is_symlink() for name in java):
        names += java
    hashes = {}
    for name in names:
        path = cache / name
        require(not path.parent.is_symlink(), 'Database directory must not be a link')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        raw, digest = bytearray(), hashlib.sha256()
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            maximum = 8 * 1024**2 if name.endswith('metadata.json') else 8 * GIB
            require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum, 'Database size/type differs')
            total = 0
            while block := stream.read(1024**2):
                check()
                total += len(block)
                require(total <= maximum, 'Database grew beyond bound')
                digest.update(block)
                if name.endswith('metadata.json'):
                    raw.extend(block)
            require(total == info.st_size and oci.identity(os.fstat(stream.fileno())) == oci.identity(info) and
                    oci.identity(path.stat(follow_symlinks=False)) == oci.identity(info), 'Database changed during hashing')
        hashes[name] = digest.hexdigest()
        if name == DB_METADATA:
            oci.json_document(raw)
            with (output / 'scan-database.json').open('xb') as target:
                target.write(raw)
                target.flush()
                os.fsync(target.fileno())
    return hashes


def hosted_scan_context(build, manifest):
    command = build['scan_command']
    suffix = [manifest['tools']['trivy']['image'], 'image', '--input', SCAN_INPUT_PATH, '--cache-dir', '/cache',
              '--scanners', 'vuln', '--pkg-types', 'os,library', '--list-all-pkgs', '--format', 'json',
              '--output', '/output/scan.json', '--timeout', '15m', '--parallel', '2',
              '--ignorefile', DEV_NULL, '--exit-code', '0']
    require(command[-len(suffix):] == suffix, 'Hosted full-scan command differs')
    return {key: build[key] for key in ('source_commit', 'run_id', 'run_attempt', 'stage')} | {
        'artifact_name': SCAN_INPUT_PATH, 'raw_scan_sha256': build['scan_sha256'],
        'scan_input_sha256': build['scan_input_sha256'],
        'scanner': {'kind': 'oci-image', 'version': manifest['tools']['trivy']['version'],
                    'image': manifest['tools']['trivy']['image']}, 'databases': build['scan_database_files']}


def run_scan(sup, data, work, output, owner, proof, record):
    layout = work / 'scan-layout'
    # An OCI tar is not a Docker archive. Trivy requires an OCI directory;
    # select the already verified executable manifest, irrespective of order.
    sup.check(RESERVE + proof['archive_bytes'], force_record=True)
    selection = oci.project_scan_input(output / IMAGE_ARCHIVE, proof, layout, sup.check)
    save(output / SCAN_INPUT, selection)
    record['scan_input_sha256'] = oci.digest_file(output / SCAN_INPUT)
    cache = work / 'scan-cache'
    cache.mkdir()
    (cache / 'tmp').mkdir()
    name = owner + '-scan'
    scan_output = work / 'scan-output'
    scan_output.mkdir()
    command = ['docker', 'run', '--name', name, '--label', OWNER + '=' + owner,
               '--user', str(os.getuid()) + ':' + str(os.getgid()), '--cpus', '2',
               '--memory', '4g', '--memory-swap', '4g', '--pids-limit', '256', '--read-only',
               '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
               '--mount', BIND_SOURCE + str(layout) + ',target=/input/image,readonly',
               '--mount', BIND_SOURCE + str(cache) + ',target=/cache',
               '--mount', BIND_SOURCE + str(scan_output) + ',target=/output',
               '--env', 'TMPDIR=/cache/tmp', data['tools']['trivy']['image'],
               'image', '--input', SCAN_INPUT_PATH, '--cache-dir', '/cache',
               '--scanners', 'vuln', '--pkg-types', 'os,library', '--list-all-pkgs',
               '--format', 'json', '--output', '/output/scan.json', '--timeout', '15m',
               '--parallel', '2', '--ignorefile', DEV_NULL, '--exit-code', '0']
    record['scan_command'] = command
    try:
        sup.run(command, seconds=1000)
    finally:
        # A killed docker client does not necessarily remove its container.
        remove_scanner(sup, name, owner, data['tools']['trivy']['image'], record)
    require(record.get('scanner_state', {}).get('ExitCode') == 0 and
            record['scanner_state'].get('Running') is False, 'Successful scanner exit was not observed')
    oci.verify_scan_input(layout, selection, proof, sup.check)
    require(oci.digest_file(output / IMAGE_ARCHIVE) == record['archive_sha256'], 'Archive changed during scan')
    require(not (output / SCAN_REPORT).exists(), 'Scan output already exists')
    (scan_output / SCAN_REPORT).rename(output / SCAN_REPORT)
    raw = document(output / SCAN_REPORT, 128 * 1024**2)
    summary = scan_summary(raw, proof)
    save(output / SCAN_SUMMARY, summary)
    record['scan_sha256'] = oci.digest_file(output / SCAN_REPORT)
    record['scan_completed'] = True
    record['scan_gate_passed'] = summary['scan_gate_passed']
    record['scan_database_files'] = retain_scan_databases(cache, output, sup.check)
    try:
        evidence = scan_file_evidence(layout, selection, proof, sup.check)
        save(output / SCAN_FILE_EVIDENCE, evidence)
        record['scan_file_evidence_sha256'] = oci.digest_file(output / SCAN_FILE_EVIDENCE)
        acceptance = scan_acceptance(raw, proof, evidence, hosted_scan_context(record, data))
        save(output / SCAN_ACCEPTANCE, acceptance)
        record['scan_acceptance_sha256'] = oci.digest_file(output / SCAN_ACCEPTANCE)
        record['scan_acceptance_passed'] = acceptance['acceptance_passed']
    finally:
        shutil.rmtree(layout)
        record['scan_input_removed'] = not layout.exists()


def check_scan_receipt(directory, build, proof):
    require(oci.digest_file(directory / SCAN_INPUT) == build.get('scan_input_sha256'),
            'Scan input receipt changed')
    oci.check_scan_input(document(directory / SCAN_INPUT), proof)
    require(build.get('scan_input_removed') is True, 'Owned scan input cleanup unconfirmed')


def check_scan_acceptance(directory, build, proof, manifest):
    for name, key in [(SCAN_FILE_EVIDENCE, 'scan_file_evidence_sha256'),
                       (SCAN_ACCEPTANCE, 'scan_acceptance_sha256')]:
        require(oci.digest_file(directory / name) == build.get(key), 'Scan acceptance evidence changed')
    require(oci.digest_file(directory / 'scan-database.json') == build['scan_database_files'][DB_METADATA],
            'Original scanner database metadata changed')
    raw = document(directory / SCAN_REPORT, 128 * 1024**2)
    result = scan_acceptance(raw, proof, document(directory / SCAN_FILE_EVIDENCE),
                             hosted_scan_context(build, manifest))
    require(result == document(directory / SCAN_ACCEPTANCE) and
            result['acceptance_passed'] is build.get('scan_acceptance_passed'), 'Scan acceptance changed')
    return result


def gate(directories):
    require(len(directories) == 2, 'Both stages required')
    manifest = document(MANIFEST)
    validate_manifest(manifest)
    builds = [document(p / BUILD_RECEIPT) for p in directories]
    require({b.get('stage') for b in builds} == {'public', 'private'}, 'Missing stage')
    for key in ('source_commit', 'run_id', 'run_attempt', 'manifest_sha256'):
        require(len({b.get(key) for b in builds}) == 1 and builds[0].get(key), 'Stage identity differs')
    for directory, build in zip(directories, builds):
        check_cgroup_receipt(build)
        accepted.check_receipt(build.get('accepted_builder', {}), accepted.read_lock(), 'amd64')
        if build['stage'] == 'public':
            check_patch_preflights(build, manifest)
        require(document(directory / CGROUP_VERIFICATION) == build['cgroup_proof'], 'Cgroup proof differs')
        summary = document(directory / SCAN_SUMMARY)
        require(oci.digest_file(directory / SCAN_REPORT) == build.get('scan_sha256'), 'Raw scan changed before gate')
        proof = document(directory / OCI_VERIFICATION)
        require(scan_summary(document(directory / SCAN_REPORT, 128 * 1024**2), proof) == summary,
                'Scan summary changed')
        check_scan_receipt(directory, build, proof)
        require(build['manifest_sha256'] == oci.digest_file(MANIFEST), 'Gate source manifest differs')
        acceptance = check_scan_acceptance(directory, build, proof, manifest)
        require(build.get('build_success') is True and build.get('oci_verified') is True and
                build.get('scan_completed') is True and build.get('builder_removed') is True and
                build.get('scanner_removed') is True and
                build.get('builder_cleanup_state', {}).get('state_volume_removed') is True and
                not build.get('cleanup_failure_type') and not build.get('import_cleanup_failure_type'),
                'Incomplete artifact production')
        require(build.get('scan_gate_passed') is summary['scan_gate_passed'], 'Raw scanner gate changed')
        require(acceptance['acceptance_passed'] is True, 'Unresolved findings or image prerequisites require review')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=['public', 'private', 'gate'])
    parser.add_argument('--parent', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.operation == 'gate':
        require(args.parent and args.output, 'Both artifact directories required')
        gate([args.parent, args.output])
    else:
        execute(args.operation, args.parent)


if __name__ == '__main__':
    main()
