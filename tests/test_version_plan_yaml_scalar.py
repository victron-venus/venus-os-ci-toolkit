"""Characterize the YAML version-input tokenizers before they lose their regexes.

Every cell here is a recorded answer of `scripts/version_plan.py` at the commit
that still carried the two regular expressions SonarCloud flagged
(`python:S8786` twice, `python:S5843` once): the mapping split
`( *)([^#:\\n]+):([^\\n]*)` and the inline-scalar read
`[ \\t]*("[^"\\\\]*"|'[^'\\\\]*'|[^\\s#]+)?[ \\t]*(?:#.*)?`.

The inputs are the version-input forms the estate actually produces: the real
lines of the three consumer `project.yml` files that declare a `yaml` version
input (`room-inventory-ios`, `travel-documents-ios`,
`document-sanitizer-ios`), plus the separator, quoting, comment and block
shapes the locator has to read or refuse. A rewrite must answer every cell
exactly as recorded, including the cells that look wrong; changing one is a
separate decision with its own diff.

# Fixture byte layouts and descriptive test names are intentional; cleanup uses unittest.
"""

import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "version_plan.py"
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("version_plan_yaml_scalar", SCRIPT)
version = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(version)

# (label, line, key, span) where span is `None` for a line the tokenizer refuses,
# `(-1, -1, None)` for a key with no inline value, else (begin, stop, token).
GOLDEN_SCALARS = [
    ('room-inventory-ios', '    MARKETING_VERSION: "0.0.0"', 'MARKETING_VERSION', (23, 30, '"0.0.0"')),
    ('room-inventory-ios', '    CURRENT_PROJECT_VERSION: "1"', 'CURRENT_PROJECT_VERSION', (29, 32, '"1"')),
    ('room-inventory-ios', '    SWIFT_VERSION: "6.0"', 'MARKETING_VERSION', None),
    ('room-inventory-ios', '    DEVELOPMENT_TEAM: ""', 'DEVELOPMENT_TEAM', (22, 24, '""')),
    ('room-inventory-ios', '  bundleIdPrefix: com.alvit', 'bundleIdPrefix', (18, 27, 'com.alvit')),
    ('room-inventory-ios', '  deploymentTarget:', 'deploymentTarget', (-1, -1, None)),
    ('room-inventory-ios', '    iOS: "17.0"', 'iOS', (9, 15, '"17.0"')),
    ('room-inventory-ios', '        CFBundleShortVersionString: "$(MARKETING_VERSION)"', 'CFBundleShortVersionString', (36, 58, '"$(MARKETING_VERSION)"')),
    ('room-inventory-ios', '        CFBundleDisplayName: Room Inventory', 'CFBundleDisplayName', None),
    ('room-inventory-ios', '        UILaunchScreen: {}', 'UILaunchScreen', (24, 26, '{}')),
    ('room-inventory-ios', '        excludes: ["RoomInventory.storekit"]', 'excludes', (18, 44, '["RoomInventory.storekit"]')),
    ('room-inventory-ios', '        ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon', 'ASSETCATALOG_COMPILER_APPICON_NAME', (44, 51, 'AppIcon')),
    ('room-inventory-ios', '        UISupportedInterfaceOrientations: [UIInterfaceOrientationPortrait, UIInterfaceOrientationLandscapeLeft]', 'UISupportedInterfaceOrientations', None),
    ('room-inventory-ios', '        UISupportedInterfaceOrientations~ipad: [UIInterfaceOrientationPortrait]', 'UISupportedInterfaceOrientations~ipad', (47, 79, '[UIInterfaceOrientationPortrait]')),
    ('room-inventory-ios', '        GENERATE_INFOPLIST_FILE: NO', 'GENERATE_INFOPLIST_FILE', (33, 35, 'NO')),
    ('document-sanitizer-ios', "    SWIFT_VERSION: '5.0'", 'SWIFT_VERSION', (19, 24, "'5.0'")),
    ('document-sanitizer-ios', "    MARKETING_VERSION: '0.1.0'", 'MARKETING_VERSION', (23, 30, "'0.1.0'")),
    ('document-sanitizer-ios', '    CURRENT_PROJECT_VERSION: 1', 'CURRENT_PROJECT_VERSION', (29, 30, '1')),
    ('document-sanitizer-ios', '        CFBundleVersion: $(CURRENT_PROJECT_VERSION)', 'CFBundleVersion', (25, 51, '$(CURRENT_PROJECT_VERSION)')),
    ('document-sanitizer-ios', '  - CleanSend.xctestplan', 'MARKETING_VERSION', None),
    ('document-sanitizer-ios', '    ENABLE_USER_SCRIPT_SANDBOXING: YES', 'ENABLE_USER_SCRIPT_SANDBOXING', (35, 38, 'YES')),
    ('travel-documents-ios', '    MARKETING_VERSION: "0.1.1"', 'MARKETING_VERSION', (23, 30, '"0.1.1"')),
    ('travel-documents-ios', '  knownRegions: [en, ru]', 'knownRegions', None),
    ('synthetic', 'MARKETING_VERSION:', 'MARKETING_VERSION', (-1, -1, None)),
    ('synthetic', 'MARKETING_VERSION: ', 'MARKETING_VERSION', (-1, -1, None)),
    ('synthetic', 'MARKETING_VERSION:    ', 'MARKETING_VERSION', (-1, -1, None)),
    ('synthetic', 'MARKETING_VERSION: # note', 'MARKETING_VERSION', (-1, -1, None)),
    ('synthetic', 'MARKETING_VERSION:#note', 'MARKETING_VERSION', (-1, -1, None)),
    ('synthetic', 'MARKETING_VERSION:\t# note', 'MARKETING_VERSION', (-1, -1, None)),
    ('synthetic', 'MARKETING_VERSION:2.5.41', 'MARKETING_VERSION', (18, 24, '2.5.41')),
    ('synthetic', 'MARKETING_VERSION:\t"2.5.41"', 'MARKETING_VERSION', (19, 27, '"2.5.41"')),
    ('synthetic', '    MARKETING_VERSION: "2.5.41"  ', 'MARKETING_VERSION', (23, 31, '"2.5.41"')),
    ('synthetic', '\tMARKETING_VERSION: "2.5.41"', 'MARKETING_VERSION', None),
    ('synthetic', '\tMARKETING_VERSION: "2.5.41"', '\tMARKETING_VERSION', (20, 28, '"2.5.41"')),
    ('synthetic', '    MARKETING_VERSION: "2.5.41"\r', 'MARKETING_VERSION', (23, 31, '"2.5.41"')),
    ('synthetic', '    MARKETING_VERSION: "2.5.41" # note', 'MARKETING_VERSION', (23, 31, '"2.5.41"')),
    ('synthetic', '    MARKETING_VERSION: "2.5.41"#note', 'MARKETING_VERSION', (23, 31, '"2.5.41"')),
    ('synthetic', '    MARKETING_VERSION: "2.5.41" junk', 'MARKETING_VERSION', None),
    ('synthetic', '    MARKETING_VERSION: "2.5.41', 'MARKETING_VERSION', (23, 30, '"2.5.41')),
    ('synthetic', '    MARKETING_VERSION: "2.5.41" "x"', 'MARKETING_VERSION', None),
    ('synthetic', '    MARKETING_VERSION: "a\\"b"', 'MARKETING_VERSION', (23, 29, '"a\\"b"')),
    ('synthetic', "    MARKETING_VERSION: 'it''s'", 'MARKETING_VERSION', (23, 30, "'it''s'")),
    ('synthetic', "    MARKETING_VERSION: ''", 'MARKETING_VERSION', (23, 25, "''")),
    ('synthetic', '    MARKETING_VERSION: ""', 'MARKETING_VERSION', (23, 25, '""')),
    ('synthetic', '    MARKETING_VERSION: "', 'MARKETING_VERSION', (23, 24, '"')),
    ('synthetic', '    MARKETING_VERSION: 2.5.41 # note', 'MARKETING_VERSION', (23, 29, '2.5.41')),
    ('synthetic', '    MARKETING_VERSION: 2.5.41#note', 'MARKETING_VERSION', (23, 29, '2.5.41')),
    ('synthetic', '    MARKETING_VERSION: 2.5.41 j', 'MARKETING_VERSION', None),
    ('synthetic', '    MARKETING_VERSION: "#notacomment"', 'MARKETING_VERSION', (23, 37, '"#notacomment"')),
    ('synthetic', '    MARKETING_VERSION: #only', 'MARKETING_VERSION', (-1, -1, None)),
    ('synthetic', '    MARKETING_VERSION: 2.5.41:next', 'MARKETING_VERSION', (23, 34, '2.5.41:next')),
    ('synthetic', '  : value', ' ', (4, 9, 'value')),
    ('synthetic', ': value', ' ', None),
    ('synthetic', '  :', ' ', (-1, -1, None)),
    ('synthetic', 'key: value: another', 'key', None),
    ('synthetic', 'url: https://example.com/x', 'url', (5, 26, 'https://example.com/x')),
    ('synthetic', 'a#b: 1', 'a', None),
    ('synthetic', 'key #x: 1', 'key', None),
    ('synthetic', '"quoted key": 1.2.3', '"quoted key"', (14, 19, '1.2.3')),
    ('synthetic', '    ', 'MARKETING_VERSION', None),
    ('synthetic', '# note', 'MARKETING_VERSION', None),
    ('synthetic', '---', 'MARKETING_VERSION', None),
    ('synthetic', '...', 'MARKETING_VERSION', None),
    ('synthetic', '    MARKETING_VERSION', 'MARKETING_VERSION', None),
    ('synthetic', 'MA RKING_VERSION: 1', 'MA RKING_VERSION', (18, 19, '1')),
]

XCODEGEN = (
    "name: RoomInventory\n"
    "options:\n"
    "  bundleIdPrefix: com.alvit\n"
    "  deploymentTarget:\n"
    '    iOS: "17.0"\n'
    "settings:\n"
    "  base:\n"
    '    SWIFT_VERSION: "6.0"\n'
    '    MARKETING_VERSION: "0.0.0"\n'
    '    CURRENT_PROJECT_VERSION: "1"\n'
    '    DEVELOPMENT_TEAM: ""\n'
    "targets:\n"
    "  RoomInventory:\n"
    "    type: application\n"
)
SINGLE_QUOTED = (
    "name: CleanSend\n"
    "settings:\n"
    "  base:\n"
    "    SWIFT_VERSION: '5.0'\n"
    "    MARKETING_VERSION: '0.1.0'\n"
    "    CURRENT_PROJECT_VERSION: 1\n"
    "  configs:\n"
    "    Release:\n"
    "      ENABLE_CODE_COVERAGE: NO\n"
)
CRLF = (
    "name: Tripfolio\r\n"
    "settings:\r\n"
    "  base:\r\n"
    '    MARKETING_VERSION: "0.1.1"\r\n'
    '    CURRENT_PROJECT_VERSION: "1"\r\n'
)
COMMENTED = (
    "settings:\n"
    "  base:\n"
    "    # MARKETING_VERSION: \"9.9.9\"\n"
    '    CURRENT_PROJECT_VERSION: "1" # target\n'
    "    #MARKETING_VERSION: \"8.8.8\"\n"
    '    MARKETING_VERSION: "2.5.41"\n'
)

# (label, document, dotted field, recorded answer: a span or the exact refusal)
GOLDEN_DOCUMENTS = [
    ('xcodegen', XCODEGEN, 'settings.base.MARKETING_VERSION', (159, 166, '"0.0.0"')),
    ('xcodegen', XCODEGEN, 'settings.base.CURRENT_PROJECT_VERSION', (196, 199, '"1"')),
    ('single-quoted', SINGLE_QUOTED, 'settings.base.MARKETING_VERSION', (82, 89, "'0.1.0'")),
    ('single-quoted', SINGLE_QUOTED, 'settings.base.CURRENT_PROJECT_VERSION', (119, 120, '1')),
    ('crlf', CRLF, 'settings.base.MARKETING_VERSION', (60, 67, '"0.1.1"')),
    ('crlf', CRLF, 'settings.base.CURRENT_PROJECT_VERSION', (98, 101, '"1"')),
    ('commented', COMMENTED, 'settings.base.MARKETING_VERSION', (148, 156, '"2.5.41"')),
    ('commented', COMMENTED, 'settings.base.CURRENT_PROJECT_VERSION', (80, 83, '"1"')),
    (
        'flow-style',
        'settings:\n  base: {MARKETING_VERSION: "2.5.41"}\n',
        'settings.base.MARKETING_VERSION',
        'YAML version key must appear exactly once at its declared path: settings.base',
    ),
    (
        'flow-style',
        'settings:\n  base: {MARKETING_VERSION: "2.5.41"}\n',
        'settings.base.CURRENT_PROJECT_VERSION',
        'YAML version key must appear exactly once at its declared path: settings.base',
    ),
    (
        'duplicate',
        'settings:\n  base:\n    MARKETING_VERSION: "2.5.41"\n    MARKETING_VERSION: "2.5.41"\n',
        'settings.base.MARKETING_VERSION',
        'YAML version key must appear exactly once at its declared path: settings.base.MARKETING_VERSION',
    ),
    (
        'duplicate',
        'settings:\n  base:\n    MARKETING_VERSION: "2.5.41"\n    MARKETING_VERSION: "2.5.41"\n',
        'settings.base.CURRENT_PROJECT_VERSION',
        'YAML version key must appear exactly once at its declared path: settings.base.CURRENT_PROJECT_VERSION',
    ),
    (
        'no-inline-value',
        'settings:\n  base:\n    MARKETING_VERSION:\n',
        'settings.base.MARKETING_VERSION',
        'YAML version key has no inline value: settings.base.MARKETING_VERSION',
    ),
    (
        'no-inline-value',
        'settings:\n  base:\n    MARKETING_VERSION:\n',
        'settings.base.CURRENT_PROJECT_VERSION',
        'YAML version key must appear exactly once at its declared path: settings.base.CURRENT_PROJECT_VERSION',
    ),
    (
        'scalar-path',
        'settings:\n  base: 2.5.41\n',
        'settings.base.MARKETING_VERSION',
        'YAML version path must name a mapping: settings.base',
    ),
    (
        'scalar-path',
        'settings:\n  base: 2.5.41\n',
        'settings.base.CURRENT_PROJECT_VERSION',
        'YAML version path must name a mapping: settings.base',
    ),
    (
        'missing',
        'name: App\ntargets:\n  App:\n    type: application\n',
        'settings.base.MARKETING_VERSION',
        'YAML version key must appear exactly once at its declared path: settings',
    ),
    (
        'missing',
        'name: App\ntargets:\n  App:\n    type: application\n',
        'settings.base.CURRENT_PROJECT_VERSION',
        'YAML version key must appear exactly once at its declared path: settings',
    ),
    (
        'trailing-junk',
        'settings:\n  base:\n    MARKETING_VERSION: Room Inventory\n',
        'settings.base.MARKETING_VERSION',
        'YAML version key must appear exactly once at its declared path: settings.base.MARKETING_VERSION',
    ),
    (
        'trailing-junk',
        'settings:\n  base:\n    MARKETING_VERSION: Room Inventory\n',
        'settings.base.CURRENT_PROJECT_VERSION',
        'YAML version key must appear exactly once at its declared path: settings.base.CURRENT_PROJECT_VERSION',
    ),
]


def declaration(field):
    return {"path": "project.yml", "format": "yaml", "field": field}


class YamlScalarGoldenTests(unittest.TestCase):
    def test_every_recorded_line_answers_exactly_as_recorded(self):
        for label, line, key, expected in GOLDEN_SCALARS:
            with self.subTest(source=label, line=line, key=key):
                self.assertEqual(version._yaml_scalar_span(line, key), expected)  # pylint: disable=protected-access

    def test_every_recorded_document_answers_exactly_as_recorded(self):
        for label, document, field, expected in GOLDEN_DOCUMENTS:
            with self.subTest(document=label, field=field):
                if isinstance(expected, str):
                    with self.assertRaisesRegex(ValueError, expected.replace(":", r"\:")):
                        version._yaml_locate(document, tuple(field.split(".")))  # pylint: disable=protected-access
                else:
                    self.assertEqual(
                        version._yaml_locate(document, tuple(field.split("."))),  # pylint: disable=protected-access
                        expected,
                    )

    def test_recorded_edits_rewrite_one_scalar_and_keep_every_other_byte(self):
        cases = [
            (XCODEGEN, "settings.base.MARKETING_VERSION", "2.5.42", '"0.0.0"', '"2.5.42"', "0.0.0"),
            (SINGLE_QUOTED, "settings.base.MARKETING_VERSION", "0.2.0", "'0.1.0'", "'0.2.0'", "0.1.0"),
            (SINGLE_QUOTED, "settings.base.CURRENT_PROJECT_VERSION", "7", " 1\n", " 7\n", "1"),
            (CRLF, "settings.base.MARKETING_VERSION", "0.1.2", '"0.1.1"', '"0.1.2"', "0.1.1"),
        ]
        for document, field, value, previous, token, bare in cases:
            with self.subTest(document=document[:20], field=field):
                edited, old = version._yaml_edit(document.encode(), declaration(field), value)  # pylint: disable=protected-access
                self.assertEqual(old, [bare])
                self.assertEqual(edited.decode(), document.replace(previous, token, 1))
