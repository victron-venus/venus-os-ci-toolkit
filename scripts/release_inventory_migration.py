"""Add the reviewed final-publication inventory guard to known release runtimes."""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import release_receipt_migration as receipts
import version_plan

PLAN = "scripts/version_plan.py"
FILES = (PLAN, receipts.RECEIPT, receipts.PUBLISHER)
DELTA = Path(__file__).with_name("release_inventory_delta.json")
SHEBANG = "#!/usr/bin/env python3\n"

# Keep the accepted inventory-v1 delta and reversal oracle immutable.
CASEFOLD = {
    "hunks": [
        {
            "before": "    require(len(set(names)) == len(names), \"required_build_receipts contains duplicate filenames\")",
            "after": "    require(\n        len({name.casefold() for name in names}) == len(names),\n        \"required_build_receipts contains duplicate or case-colliding filenames\",\n    )"
        }
    ],
    "original_to_current": {
        "fbc56a9d494678f6b5d9180be02d587897c2b5276cf46e9102ac61089c91dde2": "212ad31b8fa380b0ef556b82fd4ed6f2d49cd59ee4516956e98bb8a9120483e9"
    },
    "current": [
        "212ad31b8fa380b0ef556b82fd4ed6f2d49cd59ee4516956e98bb8a9120483e9"
    ]
}


# Keep the accepted casefold delta immutable; length validation is a separate layer.
NAME_LIMIT = {
    "hunks": [
        {
            "before": "or any(not isinstance(name, str)\n",
            "after": "or any(not isinstance(name, str) or len(name) > 200\n"
        },
        {
            "before": "raise VersionError(\"required_build_receipts must be nonempty ASCII package receipt filenames\")",
            "after": "raise VersionError(\n            \"required_build_receipts must be nonempty ASCII package receipt filenames \"\n            \"of at most 200 characters\"\n        )"
        }
    ],
    "original_to_current": {
        "212ad31b8fa380b0ef556b82fd4ed6f2d49cd59ee4516956e98bb8a9120483e9": "039cd5827ab5c56c6e9453b46a86ce10a3b2e2552f8e9a653bdfb915a0a2139a"
    },
    "current": [
        "039cd5827ab5c56c6e9453b46a86ce10a3b2e2552f8e9a653bdfb915a0a2139a"
    ]
}




# The accepted key=value version-field layer. An installed runtime that predates
# `properties` inputs gains them on migration, and the immutable inventory oracle
# can still reverse a current plan file to its accepted predecessor.
PROPERTIES_INPUT = {
    "hunks": [
        {
            "before": "    \"npm-lock\",\n    \"text\",\n    \"python\",\n    \"plist\",\n    \"pbxproj\",\n    \"yaml\",\n}\nVALUES = {\"base\", \"full\", \"package\", \"build\", \"apple-build\"}\n",
            "after": "    \"npm-lock\",\n    \"text\",\n    \"properties\",\n    \"python\",\n    \"plist\",\n    \"pbxproj\",\n    \"yaml\",\n}\n# Platform representations of the frozen identity. `major`/`minor`/`patch` exist\n# for formats whose own version field is a number, such as a Roku manifest's\n# major_version/minor_version, so a consumer never edits them by hand.\nVALUES = {\n    \"base\",\n    \"full\",\n    \"package\",\n    \"build\",\n    \"apple-build\",\n    \"major\",\n    \"minor\",\n    \"patch\",\n}\nPROPERTIES_KEY = re.compile(r\"[A-Za-z][A-Za-z0-9_.-]*\\Z\", re.ASCII)\n",
        },
        {
            "before": "    if kind in {\"json\", \"toml\", \"python\", \"plist\", \"pbxproj\", \"yaml\"}:\n",
            "after": "    if kind in {\"json\", \"toml\", \"properties\", \"python\", \"plist\", \"pbxproj\", \"yaml\"}:\n",
        },
        {
            "before": "    if kind in {\"text\", \"python\", \"plist\", \"yaml\"}:\n",
            "after": "    if kind in {\"text\", \"properties\", \"python\", \"plist\", \"yaml\"}:\n",
        },
        {
            "before": "    build = plan[\"build_number\"]\n    apple = None\n    if build is not None and 0 < build <= 99_990_000:\n        n = build - 1\n        apple = f\"{n // 10000 + 1}.{n // 100 % 100}.{n % 100}\"\n    return {\n        \"base\": plan[\"base_version\"],\n        \"full\": plan[\"version\"],\n        \"package\": package,\n        \"build\": build,\n        \"apple-build\": apple,\n    }\n",
            "after": "    build = plan[\"build_number\"]\n    apple = None\n    if build is not None and 0 < build <= 99_990_000:\n        n = build - 1\n        apple = f\"{n // 10000 + 1}.{n // 100 % 100}.{n % 100}\"\n    major, minor, patch = (int(part) for part in plan[\"base_version\"].split(\".\"))\n    return {\n        \"base\": plan[\"base_version\"],\n        \"full\": plan[\"version\"],\n        \"package\": package,\n        \"build\": build,\n        \"apple-build\": apple,\n        # Numeric platform fields carry the released line, so a channel\n        # suffix can never reach a format that accepts integers only.\n        \"major\": major,\n        \"minor\": minor,\n        \"patch\": patch,\n    }\n",
        },
        {
            "before": "def _python_edit(raw, declaration, value):\n",
            "after": "def _properties_edit(raw, declaration, value):\n    \"\"\"Rewrite exactly one key=value entry and preserve every other byte.\n\n    This covers the `key=value` files platform toolchains require: a Roku\n    `app/manifest` and a Gradle `version.properties`. Duplicate keys are rejected\n    because a reader would silently take a different one than this edit changed.\n    \"\"\"\n    key = declaration[\"field\"]\n    require(\n        isinstance(key, str) and PROPERTIES_KEY.fullmatch(key),\n        \"Properties selector must be one bare key\",\n    )\n    try:\n        text = raw.decode(\"utf-8\")\n    except UnicodeDecodeError as error:\n        raise VersionError(\"Properties input must be UTF-8 without a BOM\") from error\n    require(\n        not text.startswith(\"\\ufeff\") and \"\\0\" not in text,\n        \"Properties input must be UTF-8 without a BOM\",\n    )\n    matches = []\n    offset = 0\n    for line in text.splitlines(keepends=True):\n        body = line.rstrip(\"\\r\\n\")\n        match = re.fullmatch(r\"([ \\t]*)([^=:\\s][^=:]*?)[ \\t]*([=:])([ \\t]*)(.*)\", body)\n        if match and match.group(2) == key:\n            matches.append((offset + match.start(5), offset + match.end(5)))\n        offset += len(line)\n    require(\n        len(matches) == 1,\n        f\"Properties version key must appear exactly once: {key}\",\n    )\n    start, end = matches[0]\n    old = text[start:end]\n    require(\n        old and old == old.strip() and not any(c in old for c in \"\\\\#!\"),\n        f\"Properties value for {key} must be one plain token\",\n    )\n    replacement = str(_scalar(value, old))\n    require(\n        replacement\n        and replacement == replacement.strip()\n        and not any(c in replacement for c in \"\\\\#!\\r\\n\"),\n        f\"Properties projection for {key} is not a plain token\",\n    )\n    return (text[:start] + replacement + text[end:]).encode(\"utf-8\"), [old]\n\n\ndef _python_edit(raw, declaration, value):\n",
        },
        {
            "before": "    if kind == \"python\":\n        return _python_edit(raw, declaration, value)\n",
            "after": "    if kind == \"properties\":\n        return _properties_edit(raw, declaration, value)\n    if kind == \"python\":\n        return _python_edit(raw, declaration, value)\n",
        },
    ],
    "original_to_current": {
        "91e7816718f289fc70cb42ee7f2f2121bf6bbc3d739e8c16768a6f1a244ba24b":
        "6768652431f560bda1ff7784c980a195bed51612a4284049f085771dab04480c"
    },
    "current": [
        "6768652431f560bda1ff7784c980a195bed51612a4284049f085771dab04480c"
    ],
}


# The accepted direct-stable plan layer. A direct stable records its explicit
# bypass in the frozen plan; the immutable inventory oracle reverses it first.
DIRECT_STABLE_PLAN = {
    "hunks": [
        {
            "before": "    source_sha: str,\n    policy: dict[str, object],\n    build_number: int | None = None,\n) -> dict[str, object]:  # pylint: disable=too-many-arguments\n    \"\"\"Create a deterministic identity from already allocated release decisions.\"\"\"\n    config = validate_policy(policy)\n    version = _identity(base, channel, sequence)\n    require(\n        isinstance(source_sha, str) and SHA.fullmatch(source_sha),\n        \"Source SHA must be a full lowercase commit SHA\",\n",
            "after": "    source_sha: str,\n    policy: dict[str, object],\n    build_number: int | None = None,\n    direct: bool = False,\n) -> dict[str, object]:  # pylint: disable=too-many-arguments\n    \"\"\"Create a deterministic identity from already allocated release decisions.\"\"\"\n    config = validate_policy(policy)\n    version = _identity(base, channel, sequence)\n    require(type(direct) is bool, \"Direct stable flag must be a boolean\")\n    require(not direct or channel == \"stable\", \"Direct stable requires the stable channel\")\n    require(\n        isinstance(source_sha, str) and SHA.fullmatch(source_sha),\n        \"Source SHA must be a full lowercase commit SHA\",\n"
        },
        {
            "before": "        \"policy_sha256\": policy_digest(policy),\n        \"promotion\": config[\"promotion\"],\n    }\n    for item in config[\"files\"]:\n        projected_value(plan, item)\n    return plan\n",
            "after": "        \"policy_sha256\": policy_digest(policy),\n        \"promotion\": config[\"promotion\"],\n    }\n    if direct:\n        plan[\"direct\"] = True\n    for item in config[\"files\"]:\n        projected_value(plan, item)\n    return plan\n"
        },
        {
            "before": "        \"policy_sha256\",\n        \"promotion\",\n    }\n    require(\n        set(plan) == keys,\n        f\"Unexpected or missing release-plan fields: {sorted(set(plan) ^ keys)}\",\n    )\n    require(\n        type(plan[\"schema_version\"]) is int and plan[\"schema_version\"] == 1,\n        \"Unsupported release-plan schema\",\n    )\n    version = _identity(plan[\"base_version\"], plan[\"channel\"], plan[\"sequence\"])\n    require(\n        plan[\"version\"] == version and plan[\"tag\"] == \"v\" + version,\n        \"Release version/tag/sequence disagree\",\n",
            "after": "        \"policy_sha256\",\n        \"promotion\",\n    }\n    if set(plan) == keys:\n        direct = False\n    elif set(plan) == keys | {\"direct\"} and plan.get(\"direct\") is True:\n        direct = True\n    else:\n        require(\n            False,\n            f\"Unexpected or missing release-plan fields: {sorted(set(plan) ^ keys)}\",\n        )\n    require(\n        type(plan[\"schema_version\"]) is int and plan[\"schema_version\"] == 1,\n        \"Unsupported release-plan schema\",\n    )\n    version = _identity(plan[\"base_version\"], plan[\"channel\"], plan[\"sequence\"])\n    require(\n        not direct or plan[\"channel\"] == \"stable\",\n        \"Direct release plan requires the stable channel\",\n    )\n    require(\n        plan[\"version\"] == version and plan[\"tag\"] == \"v\" + version,\n        \"Release version/tag/sequence disagree\",\n"
        }
    ],
    "original_to_current": {
        "6768652431f560bda1ff7784c980a195bed51612a4284049f085771dab04480c": "adc9cca2e47f71813ef22deae090ae10696bbe0c72cfd06eb9b5b628c589b525"
    },
    "current": [
        "adc9cca2e47f71813ef22deae090ae10696bbe0c72cfd06eb9b5b628c589b525"
    ]
}


def _before_direct_stable_plan(source: str) -> str:
    """Reverse only the accepted direct-stable plan layer."""
    return _before_layer(source, DIRECT_STABLE_PLAN, "Direct stable plan")


def _before_properties_input(source: str) -> str:
    """Reverse only the accepted key=value version-field layer."""
    return _before_layer(source, PROPERTIES_INPUT, "Properties input")

# The accepted version-input format layer. An installed runtime that predates
# `yaml` inputs gains it on migration, and the immutable inventory oracle can
# still reverse a current plan file to its accepted pre-inventory source.
YAML_INPUT = {
    "hunks": [
        {
            "before": '    "pbxproj",\n}\n',
            "after": '    "pbxproj",\n    "yaml",\n}\n',
        },
        {
            "before": '    if kind in {"json", "toml", "python", "plist", "pbxproj"}:\n',
            "after": '    if kind in {"json", "toml", "python", "plist", "pbxproj", "yaml"}:\n',
        },
        {
            "before": '    if kind in {"text", "python", "plist"}:\n',
            "after": '    if kind in {"text", "python", "plist", "yaml"}:\n',
        },
        {
            "before": '\ndef _edit(raw, declaration, value):\n',
            "after": '\ndef _yaml_entries(lines, start, end, parent_indent):\n    """Return the indentation and indexes of one mapping block\\\'s direct entries."""\n    child_indent = None\n    entries = []\n    for index in range(start, end):\n        text = lines[index].rstrip("\\r\\n")\n        stripped = text.strip()\n        if not stripped or stripped.startswith(("#", "---", "...")):\n            continue\n        indent = len(text) - len(text.lstrip(" "))\n        if child_indent is None:\n            if indent <= parent_indent:\n                return None, []\n            child_indent = indent\n        if indent < child_indent:\n            break\n        if indent == child_indent:\n            entries.append(index)\n    return child_indent, entries\n\n\ndef _yaml_scalar_span(text, key):\n    """Return the value span of `key` on one block-mapping line, or None when absent."""\n    match = re.fullmatch(r"( *)([^#:\\n]+):([^\\n]*)", text)\n    if match is None or match.group(2) != key:\n        return None\n    rest = match.group(3).rstrip()\n    token = re.fullmatch(r"[ \\t]*(\\"[^\\"\\\\]*\\"|\'[^\'\\\\]*\'|[^\\s#]+)?[ \\t]*(?:#.*)?", rest)\n    if token is None:\n        return None\n    if token.group(1) is None:\n        return -1, -1, None\n    start = match.start(3) + token.start(1)\n    return start, start + len(token.group(1)), token.group(1)\n\n\ndef _yaml_locate(text, field):\n    """Locate one exact dotted scalar through block mappings, refusing ambiguity."""\n    lines = text.splitlines(keepends=True)\n    parent, start, end = -1, 0, len(lines)\n    for depth, key in enumerate(field):\n        _, entries = _yaml_entries(lines, start, end, parent)\n        found = []\n        for index in entries:\n            span = _yaml_scalar_span(lines[index].rstrip("\\r\\n"), key)\n            if span is not None:\n                found.append((index, span))\n        path = ".".join(field[: depth + 1])\n        require(\n            len(found) == 1,\n            f"YAML version key must appear exactly once at its declared path: {path}",\n        )\n        index, (begin, stop, old) = found[0]\n        if depth == len(field) - 1:\n            require(old is not None, f"YAML version key has no inline value: {path}")\n            offsets = [0]\n            for line in lines:\n                offsets.append(offsets[-1] + len(line))\n            return offsets[index] + begin, offsets[index] + stop, old\n        require(old is None, f"YAML version path must name a mapping: {path}")\n        opener = lines[index].rstrip("\\r\\n")\n        parent = len(opener) - len(opener.lstrip(" "))\n        start, end = index + 1, len(lines)\n        for stop_index in range(index + 1, len(lines)):\n            candidate = lines[stop_index].rstrip("\\r\\n")\n            if not candidate.strip() or candidate.lstrip().startswith("#"):\n                continue\n            if len(candidate) - len(candidate.lstrip(" ")) <= parent:\n                end = stop_index\n                break\n    raise VersionError("YAML version field is empty: " + ".".join(field))\n\n\ndef _yaml_edit(raw, declaration, value):\n    """Replace one exact scalar in a block-mapping YAML file, byte for byte elsewhere."""\n    text = raw.decode()\n    field = _field(declaration["field"])\n    left, right, old = _yaml_locate(text, field)\n    bare = old[1:-1] if old[:1] in {\'"\', "\'"} and old[-1:] == old[:1] else old\n    replacement = str(value)\n    if old.startswith(\'"\'):\n        replacement = \'"\' + replacement + \'"\'\n    elif old.startswith("\'"):\n        replacement = "\'" + replacement + "\'"\n    updated = (text[:left] + replacement + text[right:]).encode()\n    require(\n        _yaml_locate(updated.decode(), field) == (left, left + len(replacement), replacement),\n        "YAML version edit did not read back as the projected value",\n    )\n    return updated, [bare]\n\n\ndef _edit(raw, declaration, value):\n',
        },
        {
            "before": '        return _pbx_edit(raw, declaration, value)\n    if kind == "text":\n',
            "after": '        return _pbx_edit(raw, declaration, value)\n    if kind == "yaml":\n        return _yaml_edit(raw, declaration, value)\n    if kind == "text":\n',
        },
    ],
    "original_to_current": {
        "8b8f3c1698ec783086626249f51136f701ab4819f8abe8b2bba14b645f8a3650": "c3c6dca0399ef9f89ce848e9076cac1cb0c8cff6384f160c68af02998e2c06eb",
    },
    "current": [
        "c3c6dca0399ef9f89ce848e9076cac1cb0c8cff6384f160c68af02998e2c06eb",
    ],
}


# The YAML locator was split into two helpers so one function does not carry
# the whole block-mapping walk. The accepted YAML-input source stays reversible
# and an installed runtime gains the same split on migration.
YAML_LOCATE_HELPERS = {
    "hunks": [
        {
            "before": 'def _yaml_locate(text, field):\n    """Locate one exact dotted scalar through block mappings, refusing ambiguity."""\n    lines = text.splitlines(keepends=True)\n    parent, start, end = -1, 0, len(lines)\n    for depth, key in enumerate(field):\n        _, entries = _yaml_entries(lines, start, end, parent)\n        found = []\n        for index in entries:\n            span = _yaml_scalar_span(lines[index].rstrip("\\r\\n"), key)\n            if span is not None:\n                found.append((index, span))\n        path = ".".join(field[: depth + 1])\n        require(\n            len(found) == 1,\n            f"YAML version key must appear exactly once at its declared path: {path}",\n        )\n        index, (begin, stop, old) = found[0]\n        if depth == len(field) - 1:\n            require(old is not None, f"YAML version key has no inline value: {path}")\n            offsets = [0]\n            for line in lines:\n                offsets.append(offsets[-1] + len(line))\n            return offsets[index] + begin, offsets[index] + stop, old\n        require(old is None, f"YAML version path must name a mapping: {path}")\n        opener = lines[index].rstrip("\\r\\n")\n        parent = len(opener) - len(opener.lstrip(" "))\n        start, end = index + 1, len(lines)\n        for stop_index in range(index + 1, len(lines)):\n            candidate = lines[stop_index].rstrip("\\r\\n")\n            if not candidate.strip() or candidate.lstrip().startswith("#"):\n                continue\n            if len(candidate) - len(candidate.lstrip(" ")) <= parent:\n                end = stop_index\n                break\n    raise VersionError("YAML version field is empty: " + ".".join(field))\n',
            "after": 'def _yaml_key_spans(lines, entries, key):\n    """Return every line whose indentation level declares the exact key."""\n    found = []\n    for index in entries:\n        span = _yaml_scalar_span(lines[index].rstrip("\\r\\n"), key)\n        if span is not None:\n            found.append((index, span))\n    return found\n\n\ndef _yaml_block_end(lines, index, parent):\n    """Return the first later line that is not part of the mapping opened at index."""\n    for stop_index in range(index + 1, len(lines)):\n        candidate = lines[stop_index].rstrip("\\r\\n")\n        if not candidate.strip() or candidate.lstrip().startswith("#"):\n            continue\n        if len(candidate) - len(candidate.lstrip(" ")) <= parent:\n            return stop_index\n    return len(lines)\n\n\ndef _yaml_locate(text, field):\n    """Locate one exact dotted scalar through block mappings, refusing ambiguity."""\n    lines = text.splitlines(keepends=True)\n    offsets = [0]\n    for line in lines:\n        offsets.append(offsets[-1] + len(line))\n    parent, start, end = -1, 0, len(lines)\n    for depth, key in enumerate(field):\n        _, entries = _yaml_entries(lines, start, end, parent)\n        found = _yaml_key_spans(lines, entries, key)\n        path = ".".join(field[: depth + 1])\n        require(\n            len(found) == 1,\n            f"YAML version key must appear exactly once at its declared path: {path}",\n        )\n        index, (begin, stop, old) = found[0]\n        if depth == len(field) - 1:\n            require(old is not None, f"YAML version key has no inline value: {path}")\n            return offsets[index] + begin, offsets[index] + stop, old\n        require(old is None, f"YAML version path must name a mapping: {path}")\n        opener = lines[index].rstrip("\\r\\n")\n        parent = len(opener) - len(opener.lstrip(" "))\n        start = index + 1\n        end = _yaml_block_end(lines, index, parent)\n    raise VersionError("YAML version field is empty: " + ".".join(field))\n',
        }
    ],
    "original_to_current": {
        "c3c6dca0399ef9f89ce848e9076cac1cb0c8cff6384f160c68af02998e2c06eb": "7a988da51d7263397c6450a98b6ab3bf8034322dcd55e8d5910cc4b3ebe6759b",
    },
    "current": [
        "7a988da51d7263397c6450a98b6ab3bf8034322dcd55e8d5910cc4b3ebe6759b",
    ],
}


# The version-input tokenizers are one linear scan each instead of two regular
# expressions that SonarCloud reads as super-linear (python:S8786) and too
# complex to review (python:S5843). The accepted YAML-helper source stays
# reversible and an installed runtime gains the tokenizers on migration.
YAML_SCALAR_TOKENIZER = {
    "hunks": [
        {
            "before": "MAX_METADATA = 2_000_000\n",
            "after": 'MAX_METADATA = 2_000_000\nYAML_BLANKS = " \\t"\nYAML_VALUE_BREAKS = " \\t\\n\\r\\f\\v#"\n',
        },
        {
            "before": 'def _yaml_scalar_span(text, key):\n    """Return the value span of `key` on one block-mapping line, or None when absent."""\n    match = re.fullmatch(r"( *)([^#:\\n]+):([^\\n]*)", text)\n    if match is None or match.group(2) != key:\n        return None\n    rest = match.group(3).rstrip()\n    token = re.fullmatch(r"[ \\t]*(\\"[^\\"\\\\]*\\"|\'[^\'\\\\]*\'|[^\\s#]+)?[ \\t]*(?:#.*)?", rest)\n    if token is None:\n        return None\n    if token.group(1) is None:\n        return -1, -1, None\n    start = match.start(3) + token.start(1)\n    return start, start + len(token.group(1)), token.group(1)\n',
            "after": 'def _yaml_mapping_split(text):\n    """Return the indentation, key and value offset of one block-mapping line."""\n    indent = len(text) - len(text.lstrip(" "))\n    if "\\n" in text or indent == len(text):\n        return None\n    stop = indent\n    while stop < len(text) and text[stop] not in "#:\\n":\n        stop += 1\n    if stop == len(text) or text[stop] != ":":\n        return None\n    if stop > indent:\n        return indent, text[indent:stop], stop + 1\n    if not indent:\n        return None\n    return indent - 1, text[indent - 1], stop + 1\n\n\ndef _yaml_value_ends(rest, index):\n    """Return whether only blanks and an optional comment follow `index`."""\n    while index < len(rest) and rest[index] in YAML_BLANKS:\n        index += 1\n    return index == len(rest) or rest[index] == "#"\n\n\ndef _yaml_quoted_value(rest, lead, quote):\n    """Return the span of one quoted value at `lead`, or None when it is not one."""\n    stop = lead + 1\n    while stop < len(rest) and rest[stop] != quote and rest[stop] != "\\\\":\n        stop += 1\n    if stop < len(rest) and rest[stop] == quote and _yaml_value_ends(rest, stop + 1):\n        return lead, stop + 1, rest[lead:stop + 1]\n    return None\n\n\ndef _yaml_inline_value(rest):\n    """Return the offset, extent and text of one inline value, or None when refused."""\n    lead = 0\n    while lead < len(rest) and rest[lead] in YAML_BLANKS:\n        lead += 1\n    if lead == len(rest):\n        return -1, -1, None\n    quote = rest[lead] if rest[lead] in "\\"\'" else ""\n    quoted = _yaml_quoted_value(rest, lead, quote) if quote else None\n    if quoted is not None:\n        return quoted\n    stop = lead\n    while stop < len(rest) and rest[stop] not in YAML_VALUE_BREAKS:\n        stop += 1\n    if stop > lead and _yaml_value_ends(rest, stop):\n        return lead, stop, rest[lead:stop]\n    return (-1, -1, None) if rest[lead] == "#" else None\n\n\ndef _yaml_scalar_span(text, key):\n    """Return the value span of `key` on one block-mapping line, or None when absent."""\n    split = _yaml_mapping_split(text)\n    if split is None or split[1] != key:\n        return None\n    offset = split[2]\n    token = _yaml_inline_value(text[offset:].rstrip())\n    if token is None:\n        return None\n    if token[2] is None:\n        return -1, -1, None\n    start = offset + token[0]\n    return start, start + len(token[2]), token[2]\n',
        },
    ],
    "original_to_current": {
        "7a988da51d7263397c6450a98b6ab3bf8034322dcd55e8d5910cc4b3ebe6759b": '91e7816718f289fc70cb42ee7f2f2121bf6bbc3d739e8c16768a6f1a244ba24b',
    },
    "current": [
        '91e7816718f289fc70cb42ee7f2f2121bf6bbc3d739e8c16768a6f1a244ba24b',
    ],
}

# Reviewed path-input guards keep CLI-supplied version inputs inside the checkout.
# Fold the version-input guard into the shared reviewed-path helper.
SHARED_GUARD_SIGNATURE = "    roots: Sequence[Path] | None = None,"
SHARED_ROOT_GUARD = {
    "hunks": [
        {
            "before": "if __package__:\n    from .release_control import atomic_write_bytes\nelse:\n    from release_control import atomic_write_bytes\n",
            "after": "if __package__:\n    from .release_control import ReleaseError, atomic_write_bytes, reviewed_path\nelse:\n    from release_control import ReleaseError, atomic_write_bytes, reviewed_path\n",
        },
        {
            "before": "def _rooted_input(root: Path, path: Path, label: str) -> Path:\n    \"\"\"Confine a caller-supplied version input file to the resolved checkout.\"\"\"\n    require(\"..\" not in path.parts, f\"Version plan {label} cannot contain parent traversal\")\n    candidate = path if path.is_absolute() else root / path\n    resolved = candidate.resolve(strict=True)\n    require(\n        resolved.is_relative_to(root) and resolved.is_file(),\n        f\"Version plan {label} must be a regular file inside the repository\",\n    )\n    return resolved\n",
            "after": "def _rooted_input(root: Path, path: Path, label: str) -> Path:\n    \"\"\"Confine a caller-supplied version input file to the resolved checkout.\"\"\"\n    try:\n        resolved = reviewed_path(\n            path, f\"Version plan {label}\", must_exist=True, roots=[root],\n            scope=\"the repository\",\n        )\n    except ReleaseError as error:\n        raise VersionError(str(error)) from error\n    require(\n        resolved.is_file(),\n        f\"Version plan {label} must be a regular file inside the repository\",\n    )\n    return resolved\n",
        },
    ],
    "original_to_current": {
        "ee0cce1d64ecb7cadc05771265ed1f20c8f263b8e645f1f7c2ed98844b1c9c4d": "f8f30b6aeb8b9379003ea1c2742db676b91b7632748b8a96d3555470862779cf"
    },
    "current": [
        "f8f30b6aeb8b9379003ea1c2742db676b91b7632748b8a96d3555470862779cf"
    ]
}


# Descriptor reads replace path-based input reads after the check.
ROOTED_READ = {
    "hunks": [
        {
            "before": "if __package__:\n    from .release_control import ReleaseError, atomic_write_bytes, reviewed_path\nelse:\n    from release_control import ReleaseError, atomic_write_bytes, reviewed_path\n",
            "after": "if __package__:\n    from .release_control import ReleaseError, atomic_write_bytes, read_reviewed\nelse:\n    from release_control import ReleaseError, atomic_write_bytes, read_reviewed\n",
        },
        {
            "before": "def _rooted_input(root: Path, path: Path, label: str) -> Path:\n    \"\"\"Confine a caller-supplied version input file to the resolved checkout.\"\"\"\n    try:\n        resolved = reviewed_path(\n            path, f\"Version plan {label}\", must_exist=True, roots=[root],\n            scope=\"the repository\",\n        )\n    except ReleaseError as error:\n        raise VersionError(str(error)) from error\n    require(\n        resolved.is_file(),\n        f\"Version plan {label} must be a regular file inside the repository\",\n    )\n    return resolved\n",
            "after": "def _rooted_bytes(root: Path, path: Path, label: str, max_bytes: int) -> bytes:\n    \"\"\"Read a reviewed version input from the descriptor that was checked.\"\"\"\n    try:\n        return read_reviewed(\n            path, f\"Version plan {label}\", max_bytes=max_bytes, roots=[root],\n            scope=\"the repository\",\n        )\n    except ReleaseError as error:\n        raise VersionError(str(error)) from error\n",
        },
        {
            "before": "        policy = json.loads(_rooted_input(root, options.policy, \"policy\").read_bytes())",
            "after": "        policy = json.loads(_rooted_bytes(root, options.policy, \"policy\", MAX_METADATA))",
        },
        {
            "before": "            plan = json.loads(_rooted_input(root, options.plan, \"plan\").read_bytes())",
            "after": "            plan = json.loads(_rooted_bytes(root, options.plan, \"plan\", MAX_METADATA))",
        },
    ],
    "original_to_current": {
        "f8f30b6aeb8b9379003ea1c2742db676b91b7632748b8a96d3555470862779cf": "8b8f3c1698ec783086626249f51136f701ab4819f8abe8b2bba14b645f8a3650"
    },
    "current": [
        "8b8f3c1698ec783086626249f51136f701ab4819f8abe8b2bba14b645f8a3650"
    ]
}


# Reviewed path-input guards keep CLI-supplied version inputs inside the checkout.
PATH_GUARDS = {
    "hunks": [
        {
            "before": "def main(argv=None):  # pylint: disable=too-many-locals",
            "after": "def _rooted_input(root: Path, path: Path, label: str) -> Path:\n    \"\"\"Confine a caller-supplied version input file to the resolved checkout.\"\"\"\n    require(\"..\" not in path.parts, f\"Version plan {label} cannot contain parent traversal\")\n    candidate = path if path.is_absolute() else root / path\n    resolved = candidate.resolve(strict=True)\n    require(\n        resolved.is_relative_to(root) and resolved.is_file(),\n        f\"Version plan {label} must be a regular file inside the repository\",\n    )\n    return resolved\n\n\ndef main(argv=None):  # pylint: disable=too-many-locals"
        },
        {
            "before": "        root = options.root.resolve(strict=True)\n        policy_path = (\n            options.policy if options.policy.is_absolute() else root / options.policy\n        )\n        policy = json.loads(policy_path.read_bytes())",
            "after": "        root = options.root.resolve(strict=True)\n        policy = json.loads(_rooted_input(root, options.policy, \"policy\").read_bytes())"
        },
        {
            "before": "            plan_path = (\n                options.plan if options.plan.is_absolute() else root / options.plan\n            )\n            plan = json.loads(plan_path.read_bytes())",
            "after": "            plan = json.loads(_rooted_input(root, options.plan, \"plan\").read_bytes())"
        }
    ],
    "original_to_current": {
        "039cd5827ab5c56c6e9453b46a86ce10a3b2e2552f8e9a653bdfb915a0a2139a": "ee0cce1d64ecb7cadc05771265ed1f20c8f263b8e645f1f7c2ed98844b1c9c4d"
    },
    "current": [
        "ee0cce1d64ecb7cadc05771265ed1f20c8f263b8e645f1f7c2ed98844b1c9c4d"
    ]
}


# Preserve the exact pre-digestless release verifier source for older renderers.
DIGESTLESS_METADATA = {
    "hunks": [
        {
            "before": "    rc.require(set(inventory) == set(declarations), \"Compact stable asset inventory mismatch\")\n    rc.require(all(asset.get(\"size\") == declarations[name][\"size\"]\n                   and asset.get(\"digest\") == \"sha256:\" + declarations[name][\"sha256\"]\n                   for name, asset in inventory.items()), \"Compact stable asset metadata mismatch\")\n    if stage is not None:\n",
            "after": "    rc.require(set(inventory) == set(declarations), \"Compact stable asset inventory mismatch\")\n    rc.require(all(asset.get(\"size\") == declarations[name][\"size\"]\n                   and _asset_digest_metadata_matches(asset, declarations[name][\"sha256\"])\n                   for name, asset in inventory.items()), \"Compact stable asset metadata mismatch\")\n    if stage is not None:\n"
        },
        {
            "before": "\n\ndef published_plan_snapshot(\n    gh: rc.GitHub, tag: str, source: str, prerelease: bool\n",
            "after": "\n\ndef _asset_digest_metadata_matches(asset: dict[str, object], expected: str) -> bool:\n    \"\"\"Accept omitted API digests only when the caller verifies downloaded bytes.\"\"\"\n    actual = asset.get(\"digest\")\n    return actual is None or actual == \"sha256:\" + expected\n\n\ndef published_plan_snapshot(\n    gh: rc.GitHub, tag: str, source: str, prerelease: bool\n"
        },
        {
            "before": "        gh, tag, cast(str, plan[\"source_sha\"]), tag != f\"v{plan['base_version']}\"\n    )\n    identity = rc.snapshot_identity(initial)\n    inventory = {asset[\"name\"]: asset for asset in initial[2]}\n    asset = inventory[rc.MANIFEST]\n",
            "after": "        gh, tag, cast(str, plan[\"source_sha\"]), tag != f\"v{plan['base_version']}\"\n    )\n    snapshot_identity = rc.snapshot_identity(initial)\n    inventory = {asset[\"name\"]: asset for asset in initial[2]}\n    asset = inventory[rc.MANIFEST]\n"
        },
        {
            "before": "        all(\n            inventory[name].get(\"size\") == entry[\"size\"]\n            and inventory[name].get(\"digest\") == \"sha256:\" + cast(str, entry[\"sha256\"])\n            for name, entry in declarations.items()\n        ),\n",
            "after": "        all(\n            inventory[name].get(\"size\") == entry[\"size\"]\n            and _asset_digest_metadata_matches(inventory[name], cast(str, entry[\"sha256\"]))\n            for name, entry in declarations.items()\n        ),\n"
        },
        {
            "before": "        )\n    rc.verify_evidence(gh, manifest, raw)\n    current = published_plan_snapshot(\n        gh, tag, cast(str, plan[\"source_sha\"]), tag != f\"v{plan['base_version']}\"\n    )\n    rc.require(\n        rc.snapshot_identity(current) == identity,\n        \"Qualified release changed during verification\",\n    )\n",
            "after": "        )\n    rc.verify_evidence(gh, manifest, raw)\n    undigested_payloads = [\n        (name, entry) for name, entry in declarations.items()\n        if name != rc.MANIFEST and inventory[name].get(\"digest\") is None\n    ]\n    if undigested_payloads:\n        with tempfile.TemporaryDirectory(prefix=\"scheduled-release-verify-\") as temporary:\n            directory = Path(temporary)\n            budget = rc.DownloadBudget(sum(cast(int, entry[\"size\"]) for _, entry in undigested_payloads))\n            for name, entry in undigested_payloads:\n                downloaded_identity = rc.download_asset(\n                    gh, inventory[name][\"id\"], directory / name,\n                    expected=cast(rc.AssetIdentity, {key: entry[key] for key in (\"size\", \"sha256\")}),\n                    budget=budget,\n                )\n                rc.require(downloaded_identity == {key: entry[key] for key in (\"size\", \"sha256\")},\n                           \"Undigested qualified payload differs from its manifest\")\n    current = published_plan_snapshot(\n        gh, tag, cast(str, plan[\"source_sha\"]), tag != f\"v{plan['base_version']}\"\n    )\n    rc.require(\n        rc.snapshot_identity(current) == snapshot_identity,\n        \"Qualified release changed during verification\",\n    )\n"
        }
    ],
    "original_to_current": {
        "9d8957d25de18740c016da30774a47b7e2dc934a4d2d7bde96c4cdf8017908d8": "855728a86446b1062417a9b3ba75f0e3ad2329ecef9df6586dba547f4662f223"
    },
    "current": [
        "855728a86446b1062417a9b3ba75f0e3ad2329ecef9df6586dba547f4662f223"
    ]
}


# Recognize the independently reviewed notes fix without changing inventory-only scope.
NOTES_PROVENANCE = {
    "hunks": [
        {
            "before": "    return \"\"\n\n\ndef prepare(args: argparse.Namespace) -> dict[str, object]:\n    \"\"\"Freeze one durable plan before any platform build consumes version files.\"\"\"\n    inputs = event_inputs()\n",
            "after": "    return \"\"\n\n\ndef candidate_provenance(\n    repository: str, channel: str, source_sha: str, run_id: int,\n    parent_tag: str | None,\n) -> str:\n    \"\"\"Render the exact known publication text before any version reservation.\"\"\"\n    description = (\n        f\"Final build from accepted {parent_tag}; new verified package bytes.\"\n        if parent_tag\n        else f\"{channel} candidate with a version fixed before compilation.\"\n    )\n    return (\n        description + f\"\\n\\nSource: `{source_sha}`\\n\\n\"\n        f\"Validation: https://github.com/{repository}/actions/runs/{run_id}\\n\\n\"\n        f\"See `{rc.MANIFEST}` for package hashes and version input evidence.\"\n    )\n\n\ndef prepare(args: argparse.Namespace) -> dict[str, object]:\n    \"\"\"Freeze one durable plan before any platform build consumes version files.\"\"\"\n    inputs = event_inputs()\n"
        },
        {
            "before": "        # Every channel selects the base-version section; do not allocate a\n        # sequence or build number merely to discover unpublishable notes.\n        # The publisher independently validates the same source again.\n        rc.release_notes(gh, f\"v{base}\", cast(str, run[\"head_sha\"]), \"\")\n    plan = reserve_plan(\n        gh,\n        policy,\n",
            "after": "        # Every channel selects the base-version section; do not allocate a\n        # sequence or build number merely to discover unpublishable notes.\n        # The publisher independently validates the same source again.\n        rc.release_notes(\n            gh, f\"v{base}\", cast(str, run[\"head_sha\"]),\n            candidate_provenance(\n                gh.repo, channel, cast(str, run[\"head_sha\"]), cast(int, run[\"id\"]),\n                cast(str, parent[\"tag\"]) if parent else None,\n            ),\n        )\n    plan = reserve_plan(\n        gh,\n        policy,\n"
        },
        {
            "before": "        verify_reservation(gh, plan, cast(int, run[\"id\"]), parent)\n        if channel == \"stable\":\n            rc.require_reviewers(gh)\n        description = (\n            f\"Final build from accepted {parent['tag']}; new verified package bytes.\"\n            if parent\n            else f\"{channel} candidate with a version fixed before compilation.\"\n        )\n        superseded = rc.superseded_candidate(gh, info, run, channel)\n        if superseded:\n            return superseded\n",
            "after": "        verify_reservation(gh, plan, cast(int, run[\"id\"]), parent)\n        if channel == \"stable\":\n            rc.require_reviewers(gh)\n        superseded = rc.superseded_candidate(gh, info, run, channel)\n        if superseded:\n            return superseded\n"
        },
        {
            "before": "            gh,\n            cast(str, plan[\"tag\"]),\n            cast(str, plan[\"source_sha\"]),\n            description + f\"\\n\\nSource: `{plan['source_sha']}`\\n\\n\"\n            f\"Validation: https://github.com/{gh.repo}/actions/runs/{run['id']}\\n\\n\"\n            f\"See `{rc.MANIFEST}` for package hashes and version input evidence.\",\n        )\n        rc.EVIDENCE.parent.mkdir(parents=True, exist_ok=True)\n        rc.EVIDENCE.write_bytes(content)\n",
            "after": "            gh,\n            cast(str, plan[\"tag\"]),\n            cast(str, plan[\"source_sha\"]),\n            candidate_provenance(\n                gh.repo, channel, cast(str, plan[\"source_sha\"]), cast(int, run[\"id\"]),\n                cast(str, parent[\"tag\"]) if parent else None,\n            ),\n        )\n        rc.EVIDENCE.parent.mkdir(parents=True, exist_ok=True)\n        rc.EVIDENCE.write_bytes(content)\n"
        }
    ],
    "original_to_current": {
        "179a6fe589801c59bccfea0c9a0c2e1b5d0be1915e87e1b4ec9313f32380aa7a": "579c4409b768f90311a58eb6e9afef2eb423fa4ccdd75f9056e31d0e3497ee99"
    },
    "current": [
        "579c4409b768f90311a58eb6e9afef2eb423fa4ccdd75f9056e31d0e3497ee99"
    ]
}


# Keep publisher-job proof fresh through the last pre-publication boundary.
PUBLISHER_EXECUTION_BOUNDARY = {
    "hunks": [
        {
            "before": "        if current.get(\"status\") != \"in_progress\":\n            rc.require(type(execution_proof) is rc.ExecutionJobProof,\n                       \"Create readback lacks a local executing-job proof\")\n",
            "after": "        if type(execution_proof) is rc.ExecutionJobProof:\n",
        },
        {
            "before": "            rc.require(observed == proof, \"Create readback executing-job identity changed\")\n        info = readback.json(\"\")\n",
            "after": "            rc.require(observed == proof, \"Create readback executing-job identity changed\")\n        else:\n            rc.require(current.get(\"status\") == \"in_progress\",\n                       \"Create readback lacks a local executing-job proof\")\n        info = readback.json(\"\")\n",
        },
        {
            "before": "            rc.require(gh.api(source_path) == source_ref[1],\n                       \"Automatic publication default source changed; draft left unpublished\")\n\n        consumed = begin_publication(gh, plan, cast(int, run[\"id\"]), parent)\n",
            "after": "            rc.require(gh.api(source_path) == source_ref[1],\n                       \"Automatic publication default source changed; draft left unpublished\")\n\n        def confirm_publisher_execution() -> None:\n            # Preserve the original local proof; never trust a proof inferred\n            # from a newer or different publisher job.\n            current = gh.api(f\"actions/runs/{run['id']}/attempts/{run['run_attempt']}\")\n            current_run = rc.require_active_attempt(current, run)\n            if not execution_proof:\n                rc.require(current_run.get(\"status\") == \"in_progress\",\n                           \"Publisher run has not reached in_progress\")\n            rc.require(rc.release_gate_ready(\n                gh, cast(int, run[\"id\"]), cast(str, run[\"head_sha\"]),\n                cast(int, run[\"run_attempt\"]),\n                publisher_proof=execution_proof[0] if execution_proof else None,\n                publisher_run=current_run,\n            ), \"Release gate is no longer ready before publication\")\n\n        def confirm_before_publish() -> None:\n            confirm_publisher_execution()\n            if automatic:\n                confirm_automatic_source()\n\n        # Execution admission may be minutes old after downloads and signatures.\n        # Recheck immediately before the first persistent ledger mutation.\n        confirm_publisher_execution()\n        consumed = begin_publication(gh, plan, cast(int, run[\"id\"]), parent)\n",
        },
        {
            "before": "            confirm_publish=confirm_automatic_source if automatic else None,\n",
            "after": "            confirm_publish=confirm_before_publish,\n",
        },
    ],
    "original_to_current": {
        "855728a86446b1062417a9b3ba75f0e3ad2329ecef9df6586dba547f4662f223": "f202a8706ed481f71076c4dc66c68c145a1f993e33589ed341bdcb5a9dc8dc1c"
    },
    "current": [
        "f202a8706ed481f71076c4dc66c68c145a1f993e33589ed341bdcb5a9dc8dc1c"
    ],
}


# Preserve the compact stable reader's exact manifest bytes across inventory-only
# installs. This layer is newer than the publisher execution-boundary layer.
COMPACT_MANIFEST_RECHECK = {
    "hunks": [
        {
            "before": "        budget = rc.DownloadBudget(sum(item[\"size\"] for item in expected.values()))\n        for name, item in expected.items():\n",
            "after": "        budget = rc.DownloadBudget(\n            sum(item[\"size\"] for item in expected.values()) + len(raw)\n        )\n        manifest_identity = {\"size\": len(raw), \"sha256\": rc.digest(raw)}\n        with tempfile.TemporaryDirectory(prefix=\"verified-distribution-manifest-\") as manifest_temp:\n            manifest_path = Path(manifest_temp) / rc.MANIFEST\n            observed_manifest = rc.download_asset(\n                gh, inventory[rc.MANIFEST][\"id\"], manifest_path,\n                expected=cast(rc.AssetIdentity, manifest_identity), budget=budget,\n            )\n            rc.require(observed_manifest == manifest_identity\n                       and manifest_path.read_bytes() == raw,\n                       \"Compact stable manifest changed from its caller-supplied bytes\")\n        for name, item in expected.items():\n",
        }
    ],
    "original_to_current": {
        "f202a8706ed481f71076c4dc66c68c145a1f993e33589ed341bdcb5a9dc8dc1c":
        "c5f203a3bc5fb4adb8ed9cb6c7de4dba66488c648f729f8f50f7b25e596c9c94"
    },
    "current": [
        "c5f203a3bc5fb4adb8ed9cb6c7de4dba66488c648f729f8f50f7b25e596c9c94"
    ],
}


# Preserve the scheduled-reuse manifest identity readback as a separate exact
# layer above the compact reader's manifest-byte verification.
SCHEDULED_REUSE_READBACK = {
    "hunks": [
        {
            "before": "    \"\"\"Require retained immutable evidence and matching published asset metadata.\"\"\"\n    initial = published_plan_snapshot(\n        gh, tag, cast(str, plan[\"source_sha\"]), tag != f\"v{plan['base_version']}\"\n    )\n",
            "after": "    \"\"\"Require retained immutable evidence and matching published asset metadata.\"\"\"\n    # A digestless manifest has to be read on both sides of the checked asset\n    # inventory. Discover its immutable asset ID first, then capture the\n    # authoritative tag/source/asset snapshot after the first body read.\n    release_before = cast(dict[str, object], gh.api(f\"releases/tags/{tag}\"))\n    release_id_before = rc.positive(release_before.get(\"id\"), \"release ID\")\n    assets_before = gh.pages(f\"releases/{release_id_before}/assets\")\n    manifests_before = [asset for asset in assets_before if asset.get(\"name\") == rc.MANIFEST]\n    rc.require(\n        len(manifests_before) == 1\n        and manifests_before[0].get(\"state\") == \"uploaded\"\n        and type(manifests_before[0].get(\"size\")) is int\n        and 0 < cast(int, manifests_before[0][\"size\"]) <= 2_000_000,\n        \"Qualified manifest inventory is invalid\",\n    )\n    manifest_asset_id = rc.positive(manifests_before[0].get(\"id\"), \"manifest ID\")\n    manifest_size = cast(int, manifests_before[0][\"size\"])\n    raw = gh.binary(f\"releases/assets/{manifest_asset_id}\")\n    rc.require(len(raw) == manifest_size, \"Qualified manifest size changed during read\")\n\n    initial = published_plan_snapshot(\n        gh, tag, cast(str, plan[\"source_sha\"]), tag != f\"v{plan['base_version']}\"\n    )\n"
        },
        {
            "before": "    rc.require(cast(int, asset[\"size\"]) <= 2_000_000, \"Qualified manifest is too large\")\n    raw = gh.binary(f\"releases/assets/{rc.positive(asset['id'], 'manifest ID')}\")\n    manifest = rc.parse_json(raw, \"qualified manifest\")\n",
            "after": "    rc.require(cast(int, asset[\"size\"]) <= 2_000_000, \"Qualified manifest is too large\")\n    rc.require(\n        rc.positive(asset[\"id\"], \"manifest ID\") == manifest_asset_id\n        and asset[\"size\"] == manifest_size,\n        \"Qualified manifest asset changed during inventory read\",\n    )\n    manifest_identity: rc.AssetIdentity = {\"size\": len(raw), \"sha256\": rc.digest(raw)}\n    with tempfile.TemporaryDirectory(prefix=\"scheduled-manifest-readback-\") as temporary:\n        manifest_path = Path(temporary) / rc.MANIFEST\n        observed_manifest = rc.download_asset(\n            gh, manifest_asset_id, manifest_path,\n            expected=manifest_identity,\n            budget=rc.DownloadBudget(manifest_identity[\"size\"]),\n        )\n        rc.require(\n            observed_manifest == manifest_identity and manifest_path.read_bytes() == raw,\n            \"Qualified manifest changed from its pre-snapshot bytes\",\n        )\n    manifest = rc.parse_json(raw, \"qualified manifest\")\n"
        }
    ],
    "original_to_current": {
        "c5f203a3bc5fb4adb8ed9cb6c7de4dba66488c648f729f8f50f7b25e596c9c94":
        "8596c2464781f9cedabc8cf797e2c7584aa9af60f00069d5b9f4fa04df6bd722"
    },
    "current": [
        "8596c2464781f9cedabc8cf797e2c7584aa9af60f00069d5b9f4fa04df6bd722"
    ],
}


# Preserve the extracted scheduled-manifest readback as a reversible layer above
# the accepted inline readback postimage.
SCHEDULED_REUSE_READBACK_HELPER = {'hunks': [{'before': '\n'
                      '\n'
                      '# Keep all evidence comparisons together at this read-only reuse boundary.\n'
                      '# pylint: '
                      'disable-next=too-many-locals,too-many-arguments,too-many-positional-arguments\n'
                      'def verify_scheduled_reuse(\n'
                      '    gh: rc.GitHub,\n'
                      '    info: dict[str, object],\n'
                      '    snapshot: dict[str, object],\n'
                      '    plan: dict[str, object],\n'
                      '    source_run_id: int,\n'
                      '    tag: str,\n'
                      ') -> None:\n'
                      '    """Require retained immutable evidence and matching published asset '
                      'metadata."""\n'
                      '    # A digestless manifest has to be read on both sides of the checked '
                      'asset\n'
                      '    # inventory. Discover its immutable asset ID first, then capture the\n',
            'after': '\n'
                     '\n'
                     'def _read_scheduled_manifest_before_snapshot(\n'
                     '    gh: rc.GitHub, tag: str,\n'
                     ') -> tuple[bytes, int, int]:\n'
                     '    """Read the digestless manifest by its inventoried immutable asset '
                     'ID."""\n'
                     '    # A digestless manifest has to be read on both sides of the checked '
                     'asset\n'
                     '    # inventory. Discover its immutable asset ID first, then capture the\n'},
           {'before': '    raw = gh.binary(f"releases/assets/{manifest_asset_id}")\n'
                      '    rc.require(len(raw) == manifest_size, "Qualified manifest size changed '
                      'during read")\n'
                      '\n'
                      '    initial = published_plan_snapshot(\n',
            'after': '    raw = gh.binary(f"releases/assets/{manifest_asset_id}")\n'
                     '    rc.require(len(raw) == manifest_size, "Qualified manifest size changed '
                     'during read")\n'
                     '    return raw, manifest_asset_id, manifest_size\n'
                     '\n'
                     '\n'
                     '# Keep all evidence comparisons together at this read-only reuse boundary.\n'
                     '# pylint: '
                     'disable-next=too-many-locals,too-many-arguments,too-many-positional-arguments\n'
                     'def verify_scheduled_reuse(\n'
                     '    gh: rc.GitHub,\n'
                     '    info: dict[str, object],\n'
                     '    snapshot: dict[str, object],\n'
                     '    plan: dict[str, object],\n'
                     '    source_run_id: int,\n'
                     '    tag: str,\n'
                     ') -> None:\n'
                     '    """Require retained immutable evidence and matching published asset '
                     'metadata."""\n'
                     '    raw, manifest_asset_id, manifest_size = '
                     '_read_scheduled_manifest_before_snapshot(gh, tag)\n'
                     '\n'
                     '    initial = published_plan_snapshot(\n'}],
 'original_to_current': {'8596c2464781f9cedabc8cf797e2c7584aa9af60f00069d5b9f4fa04df6bd722': 'c4f02e3089771b4d90e78c6b465deeec3cbf689d558f238d0caa95864c54ec9b'},
 'current': ['c4f02e3089771b4d90e78c6b465deeec3cbf689d558f238d0caa95864c54ec9b']}


# Recognize response reconciliation without adding it through inventory-only updates.
CREATE_READBACK = {
    "hunks": [
        {
            "before": "from __future__ import annotations\n\nimport argparse\nimport json\nimport os\nimport re\nimport sys\nimport tempfile\nfrom collections.abc import Iterator\nfrom datetime import datetime, timezone\nfrom pathlib import Path\nfrom typing import cast\n",
            "after": "from __future__ import annotations\n\nimport argparse\nimport base64\nimport json\nimport os\nimport re\nimport secrets\nimport sys\nimport tempfile\nfrom collections.abc import Callable, Iterator\nfrom datetime import datetime, timezone\nfrom pathlib import Path\nfrom typing import cast\n"
        },
        {
            "before": "    if gate:\n        rc.validate_validation_run(gh, run, cast(dict[str, object], snapshot[\"data\"]), channel)\n    return info, run, snapshot\n\n\n# Keep source, workflow and byte verification together at the trust boundary.\n",
            "after": "    if gate:\n        rc.validate_validation_run(gh, run, cast(dict[str, object], snapshot[\"data\"]), channel)\n    return info, run, snapshot\n\n\ndef create_marker(repository: str, run: dict[str, object], plan_digest: str, nonce: str) -> str:\n    \"\"\"Reserve the same UTF-8 body space at preparation and actual publication.\"\"\"\n    identity = {\"repository\": repository, \"source\": run[\"head_sha\"],\n                \"run\": run[\"id\"], \"attempt\": run[\"run_attempt\"],\n                \"plan\": plan_digest, \"nonce\": nonce}\n    marker = json.dumps(identity, sort_keys=True, separators=(\",\", \":\"))\n    return \"\\n\\n<!-- release-create \" + marker + \" -->\"\n\n\ndef create_confirmation(\n    run: dict[str, object], source_ref: tuple[str, object], consumed: bytes,\n) -> Callable[[rc.CreateReadback], None]:\n    \"\"\"Bind one release-create call, without adding any cross-run recovery state.\"\"\"\n\n    def confirm(readback: rc.CreateReadback) -> None:\n        current = readback.json(f\"actions/runs/{run['id']}/attempts/{run['run_attempt']}\")\n        rc.require(isinstance(current, dict) and current.get(\"status\") == \"in_progress\"\n                   and current.get(\"conclusion\") is None\n                   and all(type(current.get(key)) is type(run[key]) and current[key] == run[key] for key in\n                           (\"id\", \"run_attempt\", \"head_sha\", \"path\", \"event\")),\n                   \"Create readback run identity changed\")\n        rc.require(readback.json(source_ref[0]) == source_ref[1],\n                   \"Create readback default source changed\")\n        content = readback.json(\"contents/release-version-state.json?ref=release-version-state\")\n        rc.require(isinstance(content, dict) and content.get(\"type\") == \"file\"\n                   and content.get(\"encoding\") == \"base64\" and isinstance(content.get(\"content\"), str),\n                   \"Invalid create readback ledger\")\n        encoded = cast(str, cast(dict[str, object], content)[\"content\"])\n        raw = base64.b64decode(\"\".join(encoded.split()), validate=True)\n        rc.require(raw == consumed, \"Create readback publication ledger changed\")\n\n    return confirm\n\n\n# Keep source, workflow and byte verification together at the trust boundary.\n"
        },
        {
            "before": "            candidate_provenance(\n                gh.repo, channel, cast(str, run[\"head_sha\"]), cast(int, run[\"id\"]),\n                cast(str, parent[\"tag\"]) if parent else None,\n            ),\n        )\n    plan = reserve_plan(\n        gh,\n",
            "after": "            candidate_provenance(\n                gh.repo, channel, cast(str, run[\"head_sha\"]), cast(int, run[\"id\"]),\n                cast(str, parent[\"tag\"]) if parent else None,\n            ) + create_marker(gh.repo, run, \"0\" * 64, \"0\" * 64),\n        )\n    plan = reserve_plan(\n        gh,\n"
        },
        {
            "before": "            candidate_provenance(\n                gh.repo, channel, cast(str, plan[\"source_sha\"]), cast(int, run[\"id\"]),\n                cast(str, parent[\"tag\"]) if parent else None,\n            ),\n        )\n        rc.EVIDENCE.parent.mkdir(parents=True, exist_ok=True)\n        rc.EVIDENCE.write_bytes(content)\n        begin_publication(gh, plan, cast(int, run[\"id\"]), parent)\n        result = rc._publish_prepared(  # pylint: disable=protected-access\n            gh,\n            cast(str, plan[\"tag\"]),\n",
            "after": "            candidate_provenance(\n                gh.repo, channel, cast(str, plan[\"source_sha\"]), cast(int, run[\"id\"]),\n                cast(str, parent[\"tag\"]) if parent else None,\n            ) + create_marker(gh.repo, run, version_plan.plan_digest(plan), secrets.token_hex(32)),\n        )\n        rc.EVIDENCE.parent.mkdir(parents=True, exist_ok=True)\n        rc.EVIDENCE.write_bytes(content)\n        source_path = f\"git/ref/heads/{quote(cast(str, info['default_branch']), safe='')}\"\n        source_ref = (source_path, gh.api(source_path))\n        consumed = begin_publication(gh, plan, cast(int, run[\"id\"]), parent)\n        confirm_create = create_confirmation(run, source_ref, consumed)\n        result = rc._publish_prepared(  # pylint: disable=protected-access\n            gh,\n            cast(str, plan[\"tag\"]),\n"
        },
        {
            "before": "            stage,\n            channel != \"stable\",\n            body,\n        )\n    return {\n        \"status\": \"published\",\n",
            "after": "            stage,\n            channel != \"stable\",\n            body,\n            confirm_create=confirm_create,\n        )\n    return {\n        \"status\": \"published\",\n"
        }
    ],
    "original_to_current": {
        "579c4409b768f90311a58eb6e9afef2eb423fa4ccdd75f9056e31d0e3497ee99": "2d2e1b65544c817107a4d7a5008fcc11335a9408faec4cb159c87d454d58c7dd"
    },
    "current": [
        "2d2e1b65544c817107a4d7a5008fcc11335a9408faec4cb159c87d454d58c7dd"
    ]
}

# Preserve the later default-branch guard without installing it in inventory-only mode.
CREATE_IDENTITY = {
    "hunks": [
        {
            "before": "        rc.require(readback.json(source_ref[0]) == source_ref[1],\n",
            "after": "        info = readback.json(\"\")\n        rc.require(isinstance(info, dict) and isinstance(info.get(\"default_branch\"), str)\n                   and f\"git/ref/heads/{quote(info['default_branch'], safe='')}\" == source_ref[0],\n                   \"Create readback default branch changed\")\n        rc.require(readback.json(source_ref[0]) == source_ref[1],\n"
        }
    ],
    "original_to_current": {
        "2d2e1b65544c817107a4d7a5008fcc11335a9408faec4cb159c87d454d58c7dd": "978783bc3465c174f45669fe38568337d8c886161749f8d1c050ab67d8999e9d"
    },
    "current": [
        "978783bc3465c174f45669fe38568337d8c886161749f8d1c050ab67d8999e9d"
    ]
}


# Preserve the automatic-source fix only when already present.
AUTOMATIC_SOURCE = {
    "hunks": [
        {
            "before": "        source_ref = (source_path, gh.api(source_path))\n        consumed = begin_publication(gh, plan, cast(int, run[\"id\"]), parent)\n",
            "after": "        source_ref = (source_path, gh.api(source_path))\n        automatic = (run[\"event\"], channel) in {(\"push\", \"beta\"), (\"schedule\", \"nightly\")}\n        if automatic:\n            captured = source_ref[1]\n            rc.require(\n                isinstance(captured, dict)\n                and captured.get(\"ref\") == f\"refs/heads/{info['default_branch']}\"\n                and isinstance(captured.get(\"object\"), dict)\n                and cast(dict[str, object], captured[\"object\"]).get(\"type\") == \"commit\"\n                and cast(dict[str, object], captured[\"object\"]).get(\"sha\") == run[\"head_sha\"],\n                \"Default branch moved before source snapshot\",\n            )\n\n        def confirm_automatic_source() -> None:\n            rc.require(rc.repository_info(gh)[\"default_branch\"] == info[\"default_branch\"],\n                       \"Automatic publication default branch changed; draft left unpublished\")\n            rc.require(gh.api(source_path) == source_ref[1],\n                       \"Automatic publication default source changed; draft left unpublished\")\n\n        consumed = begin_publication(gh, plan, cast(int, run[\"id\"]), parent)\n"
        },
        {
            "before": "            confirm_create=confirm_create,\n        )\n",
            "after": "            confirm_create=confirm_create,\n            confirm_publish=confirm_automatic_source if automatic else None,\n        )\n"
        }
    ],
    "original_to_current": {
        "978783bc3465c174f45669fe38568337d8c886161749f8d1c050ab67d8999e9d": "19cb27817c0aaf75867cdfba01a72dacb1026f71773bf42acb6527fc8553cb42"
    },
    "current": [
        "19cb27817c0aaf75867cdfba01a72dacb1026f71773bf42acb6527fc8553cb42"
    ]
}


# Preserve live execution proof only when the exact later layer is already present.
EXECUTION_JOB = {
    "hunks": [
        {
            "before": "\n\ndef context(\n    gh: rc.GitHub, channel: str, gate: bool = False\n) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:\n    \"\"\"Reuse the original publisher's execution and source-policy checks.\"\"\"\n    run_id = rc.positive(os.environ.get(\"GITHUB_RUN_ID\"), \"run ID\")\n    attempt = rc.positive(os.environ.get(\"GITHUB_RUN_ATTEMPT\"), \"run attempt\")\n    info = rc.repository_info(gh)\n    run = rc.wait_for_executing_run(\n        gh, run_id, channel, info, rc.checked_out_sha(), attempt, gate=gate\n    )\n    snapshot = rc.source_policy_snapshot(gh, cast(str, run[\"head_sha\"]))\n    rc.require_release_policy(\n",
            "after": "\n\ndef context(\n    gh: rc.GitHub, channel: str, gate: bool = False,\n    execution_proof: list[rc.ExecutionJobProof] | None = None,\n) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:\n    \"\"\"Reuse the original publisher's execution and source-policy checks.\"\"\"\n    run_id = rc.positive(os.environ.get(\"GITHUB_RUN_ID\"), \"run ID\")\n    attempt = rc.positive(os.environ.get(\"GITHUB_RUN_ATTEMPT\"), \"run attempt\")\n    info = rc.repository_info(gh)\n    run = rc.wait_for_executing_run(\n        gh, run_id, channel, info, rc.checked_out_sha(), attempt, gate=gate,\n        execution_proof=execution_proof,\n    )\n    snapshot = rc.source_policy_snapshot(gh, cast(str, run[\"head_sha\"]))\n    rc.require_release_policy(\n"
        },
        {
            "before": "\ndef create_confirmation(\n    run: dict[str, object], source_ref: tuple[str, object], consumed: bytes,\n) -> Callable[[rc.CreateReadback], None]:\n    \"\"\"Bind one release-create call, without adding any cross-run recovery state.\"\"\"\n\n    def confirm(readback: rc.CreateReadback) -> None:\n        current = readback.json(f\"actions/runs/{run['id']}/attempts/{run['run_attempt']}\")\n        rc.require(isinstance(current, dict) and current.get(\"status\") == \"in_progress\"\n                   and current.get(\"conclusion\") is None\n                   and all(type(current.get(key)) is type(run[key]) and current[key] == run[key] for key in\n                           (\"id\", \"run_attempt\", \"head_sha\", \"path\", \"event\")),\n                   \"Create readback run identity changed\")\n        info = readback.json(\"\")\n        rc.require(isinstance(info, dict) and isinstance(info.get(\"default_branch\"), str)\n                   and f\"git/ref/heads/{quote(info['default_branch'], safe='')}\" == source_ref[0],\n",
            "after": "\ndef create_confirmation(\n    run: dict[str, object], source_ref: tuple[str, object], consumed: bytes,\n    execution_proof: rc.ExecutionJobProof | None = None,\n) -> Callable[[rc.CreateReadback], None]:\n    \"\"\"Bind one release-create call, without adding any cross-run recovery state.\"\"\"\n\n    def confirm(readback: rc.CreateReadback) -> None:\n        current = readback.json(f\"actions/runs/{run['id']}/attempts/{run['run_attempt']}\")\n        rc.require(isinstance(current, dict)\n                   and current.get(\"conclusion\") is None\n                   and all(type(current.get(key)) is type(run[key]) and current[key] == run[key] for key in\n                           (\"id\", \"run_attempt\", \"head_sha\", \"path\", \"event\")),\n                   \"Create readback run identity changed\")\n        current = rc.require_active_attempt(current, run)\n        if current.get(\"status\") != \"in_progress\":\n            rc.require(type(execution_proof) is rc.ExecutionJobProof,\n                       \"Create readback lacks a local executing-job proof\")\n            proof = cast(rc.ExecutionJobProof, execution_proof)\n            rc.require(type(proof.job_id) is int and proof.job_id > 0\n                       and type(proof.check_run_id) is int and proof.check_run_id > 0,\n                       \"Invalid local executing-job proof\")\n            rc.validate_run_provenance(\n                readback, current, {\"default_branch\": run[\"head_branch\"]},\n                cast(str, run[\"head_sha\"]), cast(int, run[\"run_attempt\"]),\n            )\n            rc.require(current.get(\"run_started_at\") == run.get(\"run_started_at\"),\n                       \"Create readback attempt start changed\")\n            job = readback.json(f\"actions/jobs/{proof.job_id}\")\n            observed = rc.require_executing_job(job, current, readback.repo, proof.check_run_id)\n            rc.require(observed == proof, \"Create readback executing-job identity changed\")\n        info = readback.json(\"\")\n        rc.require(isinstance(info, dict) and isinstance(info.get(\"default_branch\"), str)\n                   and f\"git/ref/heads/{quote(info['default_branch'], safe='')}\" == source_ref[0],\n"
        },
        {
            "before": "    plan = version_plan.validate_plan(json.loads(PLAN.read_text(encoding=\"utf-8\")))\n    channel = cast(str, plan[\"channel\"])\n    gh = StateGitHub(args.repo)\n    info, run, snapshot = context(gh, channel, gate=True)\n    policy = cast(dict[str, object], snapshot[\"data\"])\n    version_plan.validate_plan(plan, policy, cast(str, run[\"head_sha\"]))\n    parent = None\n",
            "after": "    plan = version_plan.validate_plan(json.loads(PLAN.read_text(encoding=\"utf-8\")))\n    channel = cast(str, plan[\"channel\"])\n    gh = StateGitHub(args.repo)\n    execution_proof: list[rc.ExecutionJobProof] = []\n    info, run, snapshot = context(gh, channel, gate=True, execution_proof=execution_proof)\n    policy = cast(dict[str, object], snapshot[\"data\"])\n    version_plan.validate_plan(plan, policy, cast(str, run[\"head_sha\"]))\n    parent = None\n"
        },
        {
            "before": "                       \"Automatic publication default source changed; draft left unpublished\")\n\n        consumed = begin_publication(gh, plan, cast(int, run[\"id\"]), parent)\n        confirm_create = create_confirmation(run, source_ref, consumed)\n        result = rc._publish_prepared(  # pylint: disable=protected-access\n            gh,\n            cast(str, plan[\"tag\"]),\n",
            "after": "                       \"Automatic publication default source changed; draft left unpublished\")\n\n        consumed = begin_publication(gh, plan, cast(int, run[\"id\"]), parent)\n        confirm_create = create_confirmation(\n            run, source_ref, consumed, execution_proof[0] if execution_proof else None\n        )\n        result = rc._publish_prepared(  # pylint: disable=protected-access\n            gh,\n            cast(str, plan[\"tag\"]),\n"
        }
    ],
    "original_to_current": {
        "19cb27817c0aaf75867cdfba01a72dacb1026f71773bf42acb6527fc8553cb42": "673f336995440c7b1c616322be470945e8d645a5144b102f686e037d6526564d"
    },
    "current": [
        "673f336995440c7b1c616322be470945e8d645a5144b102f686e037d6526564d"
    ]
}


# Preserve exact automatic test-push admission without installing it in inventory-only mode.
AUTOMATIC_TEST_PUSH = {
    "hunks": [
        {
            "before": "    run: dict[str, object],\n    snapshot: dict[str, object],\n    base: str,\n) -> str:\n    \"\"\"Find proved same-input publication after fresh scheduled checks and builds.\"\"\"\n    head_path = \"git/ref/heads/\" + quote(cast(str, info[\"default_branch\"]), safe=\"\")\n    if cast(\n        dict[str, object], cast(dict[str, object], gh.api(head_path)).get(\"object\", {})\n",
            "after": "    run: dict[str, object],\n    snapshot: dict[str, object],\n    base: str,\n    *, source_sha: str | None = None,\n) -> str:\n    \"\"\"Prove a publication while guarding the current run against main movement.\"\"\"\n    source_sha = source_sha or cast(str, run[\"head_sha\"])\n    head_path = \"git/ref/heads/\" + quote(cast(str, info[\"default_branch\"]), safe=\"\")\n    if cast(\n        dict[str, object], cast(dict[str, object], gh.api(head_path)).get(\"object\", {})\n"
        },
        {
            "before": "    records = [\n        (rc.positive(key, \"reserved run\"), record[\"plan\"])\n        for key, record in ledger[\"plans\"].items()\n        if record[\"plan\"][\"source_sha\"] == cast(str, run[\"head_sha\"])\n        and record[\"plan\"][\"base_version\"] == base\n        and record[\"plan\"][\"policy_sha256\"]\n        == version_plan.policy_digest(snapshot[\"data\"])\n",
            "after": "    records = [\n        (rc.positive(key, \"reserved run\"), record[\"plan\"])\n        for key, record in ledger[\"plans\"].items()\n        if record[\"plan\"][\"source_sha\"] == source_sha\n        and record[\"plan\"][\"base_version\"] == base\n        and record[\"plan\"][\"policy_sha256\"]\n        == version_plan.policy_digest(snapshot[\"data\"])\n"
        },
        {
            "before": "        f\"Validation: https://github.com/{repository}/actions/runs/{run_id}\\n\\n\"\n        f\"See `{rc.MANIFEST}` for package hashes and version input evidence.\"\n    )\n\n\ndef prepare(args: argparse.Namespace) -> dict[str, object]:\n",
            "after": "        f\"Validation: https://github.com/{repository}/actions/runs/{run_id}\\n\\n\"\n        f\"See `{rc.MANIFEST}` for package hashes and version input evidence.\"\n    )\n\n\ndef automatic_test_push(\n    gh: rc.GitHub, info: dict[str, object], run: dict[str, object],\n    snapshot: dict[str, object], base: str,\n) -> dict[str, object] | None:\n    \"\"\"Skip only after proving the exact predecessor was already fully delivered.\"\"\"\n    policy = cast(dict[str, object], snapshot[\"data\"])\n    selected = cast(dict[str, object], policy.get(\"change_scope\", {})).get(\"automatic_release_test_paths\")\n    if os.environ.get(\"GITHUB_EVENT_NAME\") != \"push\" or not selected:\n        return None\n    if __package__:\n        from . import release_push_scope  # pylint: disable=import-outside-toplevel\n    else:\n        import release_push_scope  # pylint: disable=import-outside-toplevel\n    admission = release_push_scope.current_push(Path.cwd(), selected, info[\"default_branch\"])\n    if not admission[\"test_only\"] or admission[\"after\"] != run[\"head_sha\"]:\n        return None\n    try:\n        tag = scheduled_reuse(gh, info, run, snapshot, base, source_sha=admission[\"before\"])\n    except (rc.ReleaseError, ValueError, KeyError, TypeError, OSError):\n        # An unavailable/expired/pending proof must not suppress delivery.\n        return None\n    if not tag:\n        return None\n    admission.update(status=\"test-only-already-published\", published_tag=tag)\n    Path(\".release-push-admission.json\").write_bytes(rc.json_bytes(admission))\n    return {\"channel\": \"beta\", \"version\": base, \"build\": \"false\",\n            \"plan_artifact\": \"\", \"status\": admission[\"status\"]}\n\n\ndef prepare(args: argparse.Namespace) -> dict[str, object]:\n"
        },
        {
            "before": "    else:\n        base = client.resolve_version(policy, cast(str, inputs.get(\"version\", \"\")))\n    version_plan.check_base_versions(Path.cwd(), policy, base)\n    closed = rc.closed_push_cycle(gh, base, cast(str, kind))\n    if closed:\n        return closed\n",
            "after": "    else:\n        base = client.resolve_version(policy, cast(str, inputs.get(\"version\", \"\")))\n    version_plan.check_base_versions(Path.cwd(), policy, base)\n    if admitted := automatic_test_push(gh, info, run, snapshot, base):\n        return admitted\n    closed = rc.closed_push_cycle(gh, base, cast(str, kind))\n    if closed:\n        return closed\n"
        }
    ],
    "original_to_current": {
        "673f336995440c7b1c616322be470945e8d645a5144b102f686e037d6526564d": "b8eea2626f3cb7b850d0cfa2914bc75c069b3552958cc4eead84abc8c177de10"
    },
    "current": [
        "b8eea2626f3cb7b850d0cfa2914bc75c069b3552958cc4eead84abc8c177de10"
    ]
}


# Preserve compact readers only when this exact later layer is already installed.
COMPACT_DISTRIBUTION = {
    "hunks": [
        {
            "before": "import sys\nimport tempfile\nfrom collections.abc import Callable, Iterator\nfrom datetime import datetime, timezone\nfrom pathlib import Path\nfrom typing import cast\n",
            "after": "import sys\nimport tempfile\nfrom collections.abc import Callable, Iterator\nfrom contextlib import nullcontext\nfrom datetime import datetime, timezone\nfrom pathlib import Path\nfrom typing import cast\n"
        },
        {
            "before": "\n# Keep source, workflow and byte verification together at the trust boundary.\n# pylint: disable-next=too-many-locals\ndef verified_rc(\n    gh: rc.GitHub, tag: object, info: dict[str, object], current_run: dict[str, object]\n) -> tuple[dict[str, object], dict[str, object]]:\n    \"\"\"Verify the exact accepted RC source, immutable evidence and payload bytes.\"\"\"\n    rc.require(\n        isinstance(tag, str)\n",
            "after": "\n# Keep source, workflow and byte verification together at the trust boundary.\n# pylint: disable-next=too-many-locals\ndef _read_verified_rc(\n    gh: rc.GitHub, tag: object, info: dict[str, object],\n    current_run: dict[str, object] | None, stage: Path | None,\n) -> tuple[dict[str, object], bytes, dict[str, object]]:\n    \"\"\"Verify the exact accepted RC source, immutable evidence and payload bytes.\"\"\"\n    rc.require(\n        isinstance(tag, str)\n"
        },
        {
            "before": "    initial = rc.release_snapshot(gh, tag)\n    ref, _, assets = initial\n    manifests = [asset for asset in assets if asset[\"name\"] == rc.MANIFEST]\n    rc.require(len(manifests) == 1, \"RC manifest is missing\")\n    raw = gh.binary(\n        f\"releases/assets/{rc.positive(manifests[0]['id'], 'manifest asset ID')}\"\n    )\n    manifest = rc.validate_manifest(raw, gh.repo, tag)\n    source_policy = rc.source_policy_snapshot(gh, cast(str, manifest[\"source_sha\"]))\n    rc.require(source_policy == manifest[\"source_policy\"], \"RC source policy changed\")\n    rc.require_current_fuzzing(gh, cast(dict[str, object], source_policy[\"data\"]), cast(str, current_run[\"head_sha\"]))\n    rc.require(\n        cast(dict[str, object], ref[\"object\"]).get(\"sha\")\n        == cast(str, manifest[\"source_sha\"]),\n        \"RC source tag mismatch\",\n    )\n    rc.require(\n        manifest[\"run_id\"] != current_run[\"id\"], \"RC must come from a separate run\"\n    )\n    source_run = cast(dict[str, object], gh.api(f\"actions/runs/{manifest['run_id']}\"))\n    rc.validate_validation_run(gh, source_run, cast(dict[str, object], source_policy[\"data\"]), \"rc\")\n    rc.require(\n",
            "after": "    initial = rc.release_snapshot(gh, tag)\n    ref, _, assets = initial\n    manifests = [asset for asset in assets if asset[\"name\"] == rc.MANIFEST]\n    rc.require(len(manifests) == 1 and 0 < cast(int, manifests[0].get(\"size\", 2_000_001)) <= 2_000_000,\n               \"RC manifest is missing or oversized\")\n    raw = gh.binary(\n        f\"releases/assets/{rc.positive(manifests[0]['id'], 'manifest asset ID')}\"\n    )\n    manifest = rc.validate_manifest(raw, gh.repo, tag)\n    source_policy = rc.source_policy_snapshot(gh, cast(str, manifest[\"source_sha\"]))\n    rc.require(source_policy == manifest[\"source_policy\"], \"RC source policy changed\")\n    rc.require_release_policy(cast(dict[str, object], source_policy[\"data\"]), gh.repo, qualified=True)\n    if current_run is not None:\n        rc.require_current_fuzzing(gh, cast(dict[str, object], source_policy[\"data\"]),\n                                   cast(str, current_run[\"head_sha\"]))\n    rc.require(\n        cast(dict[str, object], ref[\"object\"]).get(\"sha\")\n        == cast(str, manifest[\"source_sha\"]),\n        \"RC source tag mismatch\",\n    )\n    if current_run is not None:\n        rc.require(manifest[\"run_id\"] != current_run[\"id\"], \"RC must come from a separate run\")\n    source_run = cast(dict[str, object], gh.api(f\"actions/runs/{manifest['run_id']}\"))\n    rc.validate_validation_run(gh, source_run, cast(dict[str, object], source_policy[\"data\"]), \"rc\")\n    rc.require(\n"
        },
        {
            "before": "        \"RC asset inventory differs from immutable evidence\",\n    )\n    rc.require(manifests[0][\"size\"] == len(raw), \"RC asset size mismatch\")\n    with tempfile.TemporaryDirectory(prefix=\"verified-rc-\") as temp:\n        payload = Path(temp) / \"payload\"\n        budget = rc.DownloadBudget(sum(cast(int, item[\"size\"]) for item in expected.values()))\n        for item in assets:\n            if item[\"name\"] == rc.MANIFEST:\n                continue\n            identity = rc.download_asset(\n                gh, item[\"id\"], payload,\n                expected=cast(rc.AssetIdentity, {\n                    key: expected[item[\"name\"]][key] for key in (\"size\", \"sha256\")\n                }), budget=budget,\n            )\n            payload.unlink()\n            rc.require(item[\"size\"] == identity[\"size\"], \"RC asset size mismatch\")\n            declaration = expected[item[\"name\"]]\n            rc.require(\n",
            "after": "        \"RC asset inventory differs from immutable evidence\",\n    )\n    rc.require(manifests[0][\"size\"] == len(raw), \"RC asset size mismatch\")\n    if stage is not None:\n        rc.require(stage.is_dir() and not stage.is_symlink() and not any(stage.iterdir()),\n                   \"RC staging must be an empty owned directory\")\n    retained = stage is not None or bool(manifest.get(\"version_plan\"))\n    with (nullcontext(str(stage)) if stage is not None else\n          tempfile.TemporaryDirectory(prefix=\"verified-rc-\")) as temp:\n        directory = Path(temp)\n        budget = rc.DownloadBudget(sum(cast(int, item[\"size\"]) for item in expected.values()))\n        for item in assets:\n            if item[\"name\"] == rc.MANIFEST:\n                continue\n            payload = directory / (cast(str, item[\"name\"]) if retained else \"payload\")\n            identity = rc.download_asset(\n                gh, item[\"id\"], payload,\n                expected=cast(rc.AssetIdentity, {\n                    key: expected[item[\"name\"]][key] for key in (\"size\", \"sha256\")\n                }), budget=budget,\n            )\n            if not retained:\n                payload.unlink()\n            rc.require(item[\"size\"] == identity[\"size\"], \"RC asset size mismatch\")\n            declaration = expected[item[\"name\"]]\n            rc.require(\n"
        },
        {
            "before": "                and identity[\"sha256\"] == declaration[\"sha256\"],\n                f\"RC payload checksum mismatch: {item['name']}\",\n            )\n    rc.require(\n        rc.snapshot_identity(rc.release_snapshot(gh, tag))\n        == rc.snapshot_identity(initial),\n        \"RC changed during verification\",\n    )\n    return manifest, {\n        \"tag\": tag,\n        \"manifest_sha256\": rc.digest(raw),\n        \"source_sha\": cast(str, manifest[\"source_sha\"]),\n        \"run_id\": manifest[\"run_id\"],\n    }\n\n\ndef event_inputs() -> dict[str, object]:\n",
            "after": "                and identity[\"sha256\"] == declaration[\"sha256\"],\n                f\"RC payload checksum mismatch: {item['name']}\",\n            )\n        if manifest.get(\"version_plan\"):\n            policy = cast(dict[str, object], source_policy[\"data\"])\n            plan = cast(dict[str, object], manifest[\"version_plan\"])\n            receipts = verify_receipts(\n                directory, plan, cast(list[dict[str, object]], manifest[\"assets\"]), policy,\n                producer_identity(gh.repo, cast(int, manifest[\"run_id\"]),\n                                  cast(int, manifest[\"run_attempt\"]), cast(str, manifest[\"source_sha\"])))\n            build, validation = candidate_fuzz_receipts(policy, \"rc\", receipts)\n            verify_required_build_receipts(build, policy)\n            rc.require(manifest.get(\"build_receipts\") == [\n                {\"name\": value[\"name\"], \"sha256\": value[\"sha256\"]} for value in build\n            ], \"RC build receipt evidence differs\")\n            if \"fuzzing\" in policy:\n                rc.require(manifest.get(\"validation_receipts\") == [\n                    {\"name\": value[\"name\"], \"sha256\": value[\"sha256\"]} for value in validation\n                ], \"RC validation receipt evidence differs\")\n            rc.require(verify_declared_artifacts(directory, policy, plan) == manifest.get(\"package_versions\"),\n                       \"RC package metadata differs\")\n            if policy.get(\"sign_releases\"):\n                # Authenticate with the retained source policy, not a newer driver.\n                if __package__:\n                    from .release_signing import verify\n                else:\n                    from release_signing import verify\n                verify(directory, policy, cast(str, manifest[\"source_sha\"]))\n            else:\n                rc.verify_required_signatures(directory, gh.repo, cast(str, manifest[\"source_sha\"]))\n    latest = cast(dict[str, object], gh.api(f\"actions/runs/{manifest['run_id']}\"))\n    rc.require(latest.get(\"id\") == manifest[\"run_id\"], \"RC source run identity changed\")\n    rc.validate_validation_run(gh, latest, cast(dict[str, object], source_policy[\"data\"]), \"rc\")\n    rc.validate_run(gh, latest, info, cast(str, manifest[\"source_sha\"]),\n                    cast(int, manifest[\"run_attempt\"]), completed=True)\n    rc.require(\n        rc.snapshot_identity(rc.release_snapshot(gh, tag))\n        == rc.snapshot_identity(initial),\n        \"RC changed during verification\",\n    )\n    return manifest, raw, {\n        \"tag\": tag,\n        \"manifest_sha256\": rc.digest(raw),\n        \"source_sha\": cast(str, manifest[\"source_sha\"]),\n        \"run_id\": manifest[\"run_id\"],\n        \"run_attempt\": manifest[\"run_attempt\"],\n    }\n\n\ndef read_verified_rc(\n    gh: rc.GitHub, tag: object, info: dict[str, object] | None = None,\n    *, stage: Path | None = None,\n) -> tuple[dict[str, object], bytes, dict[str, object]]:\n    \"\"\"Authenticate a full retained RC without inventing a dispatch/current run.\n\n    An optional empty caller-owned stage retains every RC payload, including\n    receipts omitted by compact distributions. Without it temporary bytes expire.\n    \"\"\"\n    return _read_verified_rc(gh, tag, info or rc.repository_info(gh), None, stage)\n\n\ndef verified_rc(\n    gh: rc.GitHub, tag: object, info: dict[str, object], current_run: dict[str, object]\n) -> tuple[dict[str, object], dict[str, object]]:\n    \"\"\"Keep dispatch-only separation/fuzz checks and the legacy parent schema.\"\"\"\n    manifest, _, proof = _read_verified_rc(gh, tag, info, current_run, None)\n    return manifest, {key: value for key, value in proof.items() if key != \"run_attempt\"}\n\n\n# Keep the outer stable release and authenticated retained RC in one read scope.\n# pylint: disable-next=too-many-locals\ndef read_verified_distribution(\n    gh: rc.GitHub, tag: str, raw: bytes, info: dict[str, object] | None = None,\n    *, stage: Path | None = None,\n) -> tuple[dict[str, object], bytes, dict[str, object]]:\n    \"\"\"Resolve a compact stable envelope and verify its exact shipped bytes.\"\"\"\n    # Legacy generated consumers need not import this optional module.\n    # pylint: disable-next=import-outside-toplevel\n    if __package__:\n        from .release_distribution import parse_distribution, verify_distribution\n    else:\n        from release_distribution import parse_distribution, verify_distribution\n\n    compact = parse_distribution(raw, gh.repo, tag)\n    rc.require(not rc.RELEASE_SIGNATURES_REQUIRED,\n               \"Compact stable cannot omit full-inventory signature evidence\")\n    info = info or rc.repository_info(gh)\n    pointer = compact[\"rc_evidence\"]\n    original = rc.release_snapshot(gh, pointer[\"tag\"])\n    manifest, candidate_raw, proof = read_verified_rc(gh, pointer[\"tag\"], info)\n    rc.require(not cast(dict[str, object], cast(dict[str, object], manifest[\"source_policy\"])[\"data\"]).get(\"sign_releases\"),\n               \"Compact stable cannot omit full-inventory signature evidence\")\n    verify_distribution(compact, manifest, candidate_raw)\n    plan = cast(dict[str, object], manifest[\"version_plan\"])\n    policy = cast(dict[str, object], manifest[\"source_policy\"])\n    source, run_id = cast(str, manifest[\"source_sha\"]), cast(int, manifest[\"run_id\"])\n    candidate_tag = cast(str, manifest[\"tag\"])\n    verify_scheduled_reuse(gh, info, policy, plan, run_id, candidate_tag)\n    initial = published_plan_snapshot(gh, tag, source, False)\n    expected = {item[\"name\"]: item for item in compact[\"assets\"]}\n    declarations = {**expected, rc.MANIFEST: {\"size\": len(raw), \"sha256\": rc.digest(raw)}}\n    inventory = {asset[\"name\"]: asset for asset in initial[2]}\n    rc.require(set(inventory) == set(declarations), \"Compact stable asset inventory mismatch\")\n    rc.require(all(asset.get(\"size\") == declarations[name][\"size\"]\n                   and asset.get(\"digest\") == \"sha256:\" + declarations[name][\"sha256\"]\n                   for name, asset in inventory.items()), \"Compact stable asset metadata mismatch\")\n    if stage is not None:\n        rc.require(stage.is_dir() and not stage.is_symlink() and not any(stage.iterdir()),\n                   \"Stable staging must be an empty owned directory\")\n    with (nullcontext(str(stage)) if stage is not None else\n          tempfile.TemporaryDirectory(prefix=\"verified-distribution-\")) as temporary:\n        directory = Path(temporary)\n        budget = rc.DownloadBudget(sum(item[\"size\"] for item in expected.values()))\n        for name, item in expected.items():\n            identity = rc.download_asset(\n                gh, inventory[name][\"id\"], directory / name,\n                expected=cast(rc.AssetIdentity, {key: item[key] for key in (\"size\", \"sha256\")}), budget=budget,\n            )\n            rc.require(identity == {key: item[key] for key in (\"size\", \"sha256\")},\n                       \"Compact stable payload changed\")\n        verify_scheduled_reuse(gh, info, policy, plan, run_id, candidate_tag)\n        rc.require(rc.snapshot_identity(original) == rc.snapshot_identity(\n            rc.release_snapshot(gh, pointer[\"tag\"])), \"Retained RC changed during stable transfer\")\n        rc.require(rc.snapshot_identity(initial) == rc.snapshot_identity(\n            published_plan_snapshot(gh, tag, source, False)),\n            \"Compact stable release changed during transfer\")\n    return manifest, candidate_raw, proof\n\n\ndef event_inputs() -> dict[str, object]:\n"
        },
        {
            "before": "    rc.require(cast(int, asset[\"size\"]) <= 2_000_000, \"Qualified manifest is too large\")\n    raw = gh.binary(f\"releases/assets/{rc.positive(asset['id'], 'manifest ID')}\")\n    manifest = rc.parse_json(raw, \"qualified manifest\")\n    rc.require(\n        isinstance(manifest, dict)\n        and isinstance(manifest.get(\"schema\"), int)\n",
            "after": "    rc.require(cast(int, asset[\"size\"]) <= 2_000_000, \"Qualified manifest is too large\")\n    raw = gh.binary(f\"releases/assets/{rc.positive(asset['id'], 'manifest ID')}\")\n    manifest = rc.parse_json(raw, \"qualified manifest\")\n    if isinstance(manifest, dict) and type(manifest.get(\"schema\")) is int and manifest[\"schema\"] == 2:\n        candidate, _, _ = read_verified_distribution(gh, tag, raw, info)\n        rc.require(candidate[\"version_plan\"] == plan and candidate[\"source_policy\"] == snapshot\n                   and candidate[\"run_id\"] == source_run_id,\n                   \"Compact stable differs from its qualified RC plan\")\n        return\n    rc.require(\n        isinstance(manifest, dict)\n        and isinstance(manifest.get(\"schema\"), int)\n"
        }
    ],
    "original_to_current": {
        "b8eea2626f3cb7b850d0cfa2914bc75c069b3552958cc4eead84abc8c177de10": "999072e1cec48cc463ea34045b2983113a1e7731b459912e6d37b1f600f6224c"
    },
    "current": [
        "999072e1cec48cc463ea34045b2983113a1e7731b459912e6d37b1f600f6224c"
    ]
}


# Preserve the later dispatch-wrapper compatibility fix only when already installed.
LEGACY_RC_COMPATIBILITY = {
    "hunks": [
        {
            "before": "    if stage is not None:\n        rc.require(stage.is_dir() and not stage.is_symlink() and not any(stage.iterdir()),\n                   \"RC staging must be an empty owned directory\")\n    retained = stage is not None or bool(manifest.get(\"version_plan\"))\n    with (nullcontext(str(stage)) if stage is not None else\n          tempfile.TemporaryDirectory(prefix=\"verified-rc-\")) as temp:\n        directory = Path(temp)\n",
            "after": "    if stage is not None:\n        rc.require(stage.is_dir() and not stage.is_symlink() and not any(stage.iterdir()),\n                   \"RC staging must be an empty owned directory\")\n    # The dispatch wrapper must keep accepting RC receipts from before producer\n    # identities were introduced. Only the new read-only resolver revalidates\n    # their complete semantic contract; the wrapper streams authenticated bytes.\n    retained = stage is not None or (current_run is None and bool(manifest.get(\"version_plan\")))\n    with (nullcontext(str(stage)) if stage is not None else\n          tempfile.TemporaryDirectory(prefix=\"verified-rc-\")) as temp:\n        directory = Path(temp)\n"
        },
        {
            "before": "                and identity[\"sha256\"] == declaration[\"sha256\"],\n                f\"RC payload checksum mismatch: {item['name']}\",\n            )\n        if manifest.get(\"version_plan\"):\n            policy = cast(dict[str, object], source_policy[\"data\"])\n            plan = cast(dict[str, object], manifest[\"version_plan\"])\n            receipts = verify_receipts(\n",
            "after": "                and identity[\"sha256\"] == declaration[\"sha256\"],\n                f\"RC payload checksum mismatch: {item['name']}\",\n            )\n        if current_run is None and manifest.get(\"version_plan\"):\n            policy = cast(dict[str, object], source_policy[\"data\"])\n            plan = cast(dict[str, object], manifest[\"version_plan\"])\n            receipts = verify_receipts(\n"
        }
    ],
    "original_to_current": {
        "999072e1cec48cc463ea34045b2983113a1e7731b459912e6d37b1f600f6224c": "9d8957d25de18740c016da30774a47b7e2dc934a4d2d7bde96c4cdf8017908d8"
    },
    "current": [
        "9d8957d25de18740c016da30774a47b7e2dc934a4d2d7bde96c4cdf8017908d8"
    ]
}


def _before_layer(source: str, layer: dict, label: str) -> str:
    """Reverse one exact accepted layer, preserving a vendor header."""
    prefix = SHEBANG + receipts.HEADER
    vendored = source.startswith(prefix)
    body = source.replace(receipts.HEADER, "", 1) if vendored else source
    current = receipts.digest(body)
    if current not in layer["current"]:
        return source
    for hunk in reversed(layer["hunks"]):
        if body.count(hunk["after"]) != 1:
            raise ValueError(f"{label} reverse context changed")
        body = body.replace(hunk["after"], hunk["before"], 1)
    if layer["original_to_current"].get(receipts.digest(body)) != current:
        raise ValueError(f"{label} reverse result changed")
    return body.replace(SHEBANG, prefix, 1) if vendored else body


def _before_publisher_successors(source: str) -> str:
    """Reverse only exact reviewed publisher-source successors in the inventory oracle."""
    prefix = SHEBANG + receipts.HEADER
    vendored = source.startswith(prefix)
    body = source.replace(receipts.HEADER, "", 1) if vendored else source
    layers = json.loads(DELTA.read_text(encoding="utf-8"))["files"][receipts.PUBLISHER].get(
        "successor_layers", []
    )
    for layer in reversed(layers):
        if receipts.digest(body) != layer["after_sha256"]:
            continue
        for hunk in reversed(layer["hunks"]):
            if body.count(hunk["after"]) != 1:
                raise ValueError("Publisher successor reverse context changed")
            body = body.replace(hunk["after"], hunk["before"], 1)
        if receipts.digest(body) != layer["before_sha256"]:
            raise ValueError("Publisher successor reverse result changed")
    return body.replace(SHEBANG, prefix, 1) if vendored else body


def _apply_publisher_successors(source: str) -> str:
    """Reapply exact reviewed publisher successors only when the input carried them."""
    prefix = SHEBANG + receipts.HEADER
    vendored = source.startswith(prefix)
    body = source.replace(receipts.HEADER, "", 1) if vendored else source
    layers = json.loads(DELTA.read_text(encoding="utf-8"))["files"][receipts.PUBLISHER].get(
        "successor_layers", []
    )
    for layer in layers:
        if receipts.digest(body) == layer["after_sha256"]:
            continue
        if receipts.digest(body) != layer["before_sha256"]:
            # Older consumer source shapes do not carry this later comment layer.
            continue
        for hunk in layer["hunks"]:
            if body.count(hunk["before"]) != 1:
                raise ValueError("Publisher successor apply context changed")
            body = body.replace(hunk["before"], hunk["after"], 1)
        if receipts.digest(body) != layer["after_sha256"]:
            raise ValueError("Publisher successor apply result changed")
    return body.replace(SHEBANG, prefix, 1) if vendored else body


def _before_digestless_metadata(source: str) -> str:
    """Reverse only the exact absent-digest byte-verification source layer."""
    return _before_layer(
        _before_publisher_execution_boundary(source), DIGESTLESS_METADATA,
        "Digestless metadata",
    )


def _before_legacy_rc_compatibility(source: str) -> str:
    """Reverse only the exact dispatch-wrapper compatibility correction."""
    return _before_layer(_before_digestless_metadata(source), LEGACY_RC_COMPATIBILITY, "Legacy RC compatibility")


def _before_compact_distribution(source: str) -> str:
    """Reverse only the exact compact reader layer; never accept partial shapes."""
    return _before_layer(_before_legacy_rc_compatibility(source), COMPACT_DISTRIBUTION,
                         "Compact distribution")


def _before_automatic_test_push(source: str) -> str:
    """Unwrap compact readers before the accepted automatic test-push layer."""
    return _before_layer(_before_compact_distribution(source), AUTOMATIC_TEST_PUSH,
                         "Automatic test push")


def _before_execution_job(source: str) -> str:
    """Reverse automatic test-push admission before the live execution-proof layer."""
    return _before_layer(_before_automatic_test_push(source), EXECUTION_JOB, "Execution job")


def _before_automatic_source(source: str) -> str:
    """Reverse live execution proof before the automatic-source layer."""
    return _before_layer(_before_execution_job(source), AUTOMATIC_SOURCE, "Automatic source")


def _before_create_identity(source: str) -> str:
    """Reverse only the exact later default-branch identity guard."""
    return _before_layer(_before_automatic_source(source), CREATE_IDENTITY, "Create identity")


def _before_create_readback(source: str) -> str:
    """Return the exact notes-only publisher when the new layers are recognized."""
    return _before_layer(_before_create_identity(source), CREATE_READBACK, "Create readback")


def _before_notes_provenance(source: str) -> str:
    """Unwrap exact known publisher layers for the unchanged historical oracle."""
    return _before_layer(_before_create_readback(source), NOTES_PROVENANCE, "Notes provenance")


def _before_publisher_execution_boundary(source: str) -> str:
    """Reverse newer readback layers before the publisher-job proof layer."""
    source = _before_compact_manifest_recheck(source)
    return _before_layer(source, PUBLISHER_EXECUTION_BOUNDARY, "Publisher execution boundary")


def _before_scheduled_reuse_readback(source: str) -> str:
    """Reverse extracted helper, then the accepted inline readback layer."""
    source = _before_scheduled_reuse_readback_helper(source)
    return _before_layer(source, SCHEDULED_REUSE_READBACK, "Scheduled reuse readback")


def _before_scheduled_reuse_readback_helper(source: str) -> str:
    """Reverse only the exact helper extraction above the inline readback layer."""
    return _before_layer(
        source, SCHEDULED_REUSE_READBACK_HELPER, "Scheduled reuse helper extraction",
    )


def _before_compact_manifest_recheck(source: str) -> str:
    """Reverse scheduled readback before the compact stable manifest layer."""
    source = _before_scheduled_reuse_readback(source)
    return _before_layer(source, COMPACT_MANIFEST_RECHECK, "Compact manifest reread")


def _apply_publisher_execution_boundary(source: str) -> str:
    """Apply the exact source hunks to the already inventory-migrated publisher."""
    prefix = SHEBANG + receipts.HEADER
    vendored = source.startswith(prefix)
    body = source.replace(receipts.HEADER, "", 1) if vendored else source
    original = next(iter(PUBLISHER_EXECUTION_BOUNDARY["original_to_current"]))
    target = PUBLISHER_EXECUTION_BOUNDARY["original_to_current"][original]
    identity = receipts.digest(body)
    if identity == target:
        return source
    if identity != original:
        raise ValueError("Publisher execution boundary input changed")
    for hunk in PUBLISHER_EXECUTION_BOUNDARY["hunks"]:
        if body.count(hunk["before"]) != 1:
            raise ValueError("Publisher execution boundary context changed")
        body = body.replace(hunk["before"], hunk["after"], 1)
    if receipts.digest(body) != target:
        raise ValueError("Publisher execution boundary output changed")
    return body.replace(SHEBANG, prefix, 1) if vendored else body


def _before_rooted_read(source: str) -> str:
    """Return the exact accepted pre-descriptor-read source when recognized."""
    return _before_layer(source, ROOTED_READ, "Rooted read")


def _before_shared_root_guard(source: str) -> str:
    """Return the exact accepted pre-shared-guard source when recognized."""
    return _before_layer(_before_rooted_read(source), SHARED_ROOT_GUARD, "Shared root guard")


def _before_path_guards(source: str) -> str:
    """Return the exact accepted pre-path-guard source when recognized."""
    return _before_layer(_before_shared_root_guard(source), PATH_GUARDS, "Path guards")


def _after_path_guards(source: str, name: str) -> str:
    """Install the reviewed path-input guards on a recognized pre-guard source."""
    if _before_path_guards(source) != source:
        return source
    body = source.replace(receipts.HEADER, "", 1)
    if receipts.digest(body) not in PATH_GUARDS["original_to_current"]:
        return source
    _, result = receipts.transform(source, name, PATH_GUARDS)
    return result


def _engine_marker_missing(directory: Path, marker: str) -> bool:
    """Refuse a vendored engine that cannot provide one required helper."""
    try:
        control = receipts.read_local(directory, "scripts/release_control.py")
    except FileNotFoundError:
        # Without the engine, version_plan cannot import either shape, so a
        # synthetic inventory-only checkout has nothing to make inconsistent.
        return False
    except ValueError:
        return True
    return marker not in control


def _after_shared_root_guard(source: str, name: str, directory: Path) -> str:
    """Install the shared reviewed-root guard on a recognized pre-guard source."""
    if _before_shared_root_guard(source) != source:
        return source
    body = source.replace(receipts.HEADER, "", 1)
    if receipts.digest(body) not in SHARED_ROOT_GUARD["original_to_current"]:
        return source
    if _engine_marker_missing(directory, SHARED_GUARD_SIGNATURE):
        raise ValueError(
            "Shared root guard requires release_control.py with reviewed_path roots support"
        )
    _, result = receipts.transform(source, name, SHARED_ROOT_GUARD)
    return result


def _after_rooted_read(source: str, name: str, directory: Path) -> str:
    """Install descriptor reads on a recognized shared-guard source."""
    if _before_rooted_read(source) != source:
        return source
    body = source.replace(receipts.HEADER, "", 1)
    if receipts.digest(body) not in ROOTED_READ["original_to_current"]:
        return source
    if _engine_marker_missing(directory, "def read_reviewed("):
        raise ValueError(
            "Rooted read requires release_control.py with read_reviewed support"
        )
    _, result = receipts.transform(source, name, ROOTED_READ)
    return result


def _before_name_limit(source: str) -> str:
    """Return the exact accepted pre-length-limit source when recognized."""
    return _before_layer(_before_path_guards(source), NAME_LIMIT, "Receipt name limit")


def _before_casefold(source: str) -> str:
    """Reverse accepted plan layers to the immutable inventory-v1 source."""
    return _before_layer(_before_name_limit(source), CASEFOLD, "Casefold")


def _before_yaml_input(source: str) -> str:
    """Return the exact accepted pre-YAML-input source when recognized."""
    accepted = _before_layer(source, YAML_SCALAR_TOKENIZER, "YAML scalar tokenizer")
    accepted = _before_layer(accepted, YAML_LOCATE_HELPERS, "YAML locate helpers")
    return _before_casefold(_before_layer(accepted, YAML_INPUT, "YAML input"))


def _require_versioned_policy(directory: Path) -> None:
    """Refuse an inventory migration unless a public hosted versioned release is declared."""
    policy = json.loads(receipts.read_local(directory, ".release-policy.json"))
    config = policy.get("versioning") if isinstance(policy, dict) else None
    if (
        not isinstance(config, dict)
        or type(config.get("schema")) is not int
        or config["schema"] != 1
        or policy.get("mode", "release") != "release"
        or policy.get("visibility", "public") != "public"
        or policy.get("ci_execution", "github") != "github"
    ):
        raise ValueError("Inventory migration requires a public hosted versioned release")
    if version_plan.required_build_receipts(config) is None:
        raise ValueError("Declare reviewed versioning.required_build_receipts first")


def _after_yaml_input(source: str, name: str) -> str:
    """Install the reviewed YAML version-input format, locator split and tokenizers."""
    body = source.replace(receipts.HEADER, "", 1)
    result = source
    if receipts.digest(body) not in YAML_INPUT["current"]:
        _, result = receipts.transform(source, name, YAML_INPUT)
    _, result = receipts.transform(result, name, YAML_LOCATE_HELPERS)
    _, result = receipts.transform(result, name, YAML_SCALAR_TOKENIZER)
    return result


def _after_properties_input(result: str, name: str) -> str:
    """Install the accepted key=value version-field layer onto its predecessor."""
    body = result.replace(receipts.HEADER, "", 1)
    if receipts.digest(body) not in PROPERTIES_INPUT["original_to_current"]:
        return result
    _, result = receipts.transform(result, name, PROPERTIES_INPUT)
    return result


def _apply_plan_layers(result: str, name: str, directory: Path) -> str:
    """Install the accepted casefold, length, guard, YAML and properties plan layers."""
    _, result = receipts.transform(result, name, CASEFOLD)
    _, result = receipts.transform(result, name, NAME_LIMIT)
    result = _after_path_guards(result, name)
    result = _after_shared_root_guard(result, name, directory)
    result = _after_rooted_read(result, name, directory)
    result = _after_yaml_input(result, name)
    return _after_properties_input(result, name)


def _apply_layer_if_present(
    result: str, name: str, source: str, probe: Callable[[str], str], layer: dict
) -> str:
    """Re-install one accepted layer only when the caller's source already carried it."""
    if probe(source) == source:
        return result
    _, result = receipts.transform(result, name, layer)
    return result


PUBLISHER_LAYERS = (
    (_before_create_readback, CREATE_READBACK),
    (_before_create_identity, CREATE_IDENTITY),
    (_before_automatic_source, AUTOMATIC_SOURCE),
    (_before_execution_job, EXECUTION_JOB),
    (_before_automatic_test_push, AUTOMATIC_TEST_PUSH),
    (_before_compact_distribution, COMPACT_DISTRIBUTION),
    (_before_legacy_rc_compatibility, LEGACY_RC_COMPATIBILITY),
    (_before_digestless_metadata, DIGESTLESS_METADATA),
)


def _apply_publisher_layers(result: str, name: str, source: str) -> str:
    """Re-install every accepted publisher layer the caller's source already carried."""
    _, result = receipts.transform(result, name, NOTES_PROVENANCE)
    for probe, layer in PUBLISHER_LAYERS:
        result = _apply_layer_if_present(result, name, source, probe, layer)
    if _before_publisher_execution_boundary(source) != source:
        result = _apply_publisher_execution_boundary(result)
    if _before_compact_manifest_recheck(source) != source:
        _, result = receipts.transform(result, name, COMPACT_MANIFEST_RECHECK)
    if _before_scheduled_reuse_readback(source) != source:
        _, result = receipts.transform(result, name, SCHEDULED_REUSE_READBACK)
        _, result = receipts.transform(result, name, SCHEDULED_REUSE_READBACK_HELPER)
    return result


def _finalize_publisher(changes: dict[str, str], directory: Path) -> dict[str, str]:
    """Reapply carried publisher successors and drop an unchanged result."""
    if receipts.PUBLISHER not in changes:
        return changes
    original = receipts.read_local(directory, receipts.PUBLISHER)
    result = changes[receipts.PUBLISHER]
    if source_has_publisher_successor(original):
        result = _apply_publisher_successors(result)
    if result == original:
        changes.pop(receipts.PUBLISHER)
    else:
        changes[receipts.PUBLISHER] = result
    return changes


def render(directory: Path) -> dict[str, str]:
    """Require an explicit inventory, then validate all files before returning edits."""
    _require_versioned_policy(directory)
    specification = json.loads(DELTA.read_text(encoding="utf-8"))["files"]
    changes = {}
    states = set()
    for name in FILES:
        source = receipts.read_local(directory, name)
        source_for_layers = source
        carried_direct = False
        if name == PLAN:
            without_direct = _before_direct_stable_plan(source)
            carried_direct = without_direct != source
            prior = _before_yaml_input(_before_properties_input(without_direct))
        else:
            prior = source
        if name == receipts.PUBLISHER:
            source_for_layers = _before_publisher_successors(source)
            prior = _before_notes_provenance(source_for_layers)
        state, result = receipts.transform(prior, name, specification[name])
        if name == PLAN:
            result = _apply_plan_layers(result, name, directory)
            if carried_direct:
                _, result = receipts.transform(result, name, DIRECT_STABLE_PLAN)
        elif name == receipts.PUBLISHER and prior != source_for_layers:
            result = _apply_publisher_layers(result, name, source_for_layers)
        states.add(state)
        if result != source:
            changes[name] = result
    if len(states) != 1:
        raise ValueError("Partially migrated inventory guard requires explicit review")
    return _finalize_publisher(changes, directory)


def source_has_publisher_successor(source: str) -> bool:
    """Return whether the exact current source contains any reviewed successor layer."""
    prefix = SHEBANG + receipts.HEADER
    body = source.replace(receipts.HEADER, "", 1) if source.startswith(prefix) else source
    layers = json.loads(DELTA.read_text(encoding="utf-8"))["files"][receipts.PUBLISHER].get(
        "successor_layers", []
    )
    return any(receipts.digest(body) == layer["after_sha256"] for layer in layers)


def previous_canonical_source(source: str, name: str) -> str:
    """Reverse only a known inventory delta for the immutable earlier migration oracle."""
    if name == receipts.SIGNER:
        return source
    if name == PLAN:
        source = _before_direct_stable_plan(source)
        source = _before_yaml_input(_before_properties_input(source))
    elif name == receipts.PUBLISHER:
        source = _before_notes_provenance(_before_publisher_successors(source))
    if name not in FILES:
        raise ValueError("Unknown inventory source")
    specification = json.loads(DELTA.read_text(encoding="utf-8"))["files"][name]
    current = receipts.digest(source)
    if current not in specification["current"]:
        raise ValueError("Unknown current inventory source")
    original = source
    for hunk in reversed(specification["hunks"]):
        if original.count(hunk["after"]) != 1:
            raise ValueError("Inventory reverse context changed")
        original = original.replace(hunk["after"], hunk["before"], 1)
    if specification["original_to_current"].get(receipts.digest(original)) != current:
        raise ValueError("Inventory reverse result changed")
    return original


def operator_guide() -> str:
    """Explain source-declared final receipt sets without promising package-format coverage."""
    return """### Require the complete set of package producers

Declare `versioning.required_build_receipts` as a nonempty list of exact receipt
filenames after reviewing every release-build matrix and conditional producer.
Each complete filename must be at most 200 ASCII characters, matching the release
asset staging limit; longer names are rejected during policy validation.
Include the final signature receipt when the publisher consumes one. For example,
an ordinary package and a later signing job require:

```json
"required_build_receipts": [
  "release-inputs-package.json",
  "release-inputs-signature.json"
]
```

Do not include `release-inputs-fuzz.json`: the authenticated RC validation receipt
is checked and separated from package receipts before this inventory check.
An intentionally smaller release scope needs its own reviewed policy; a skipped
producer cannot silently reduce the declared set.

For runtimes that already have package producer identity checks, apply only the
reviewed inventory delta with:

```sh
python3 scripts/install_release.py /path/to/consumer --release-inventory-only --check
python3 scripts/install_release.py /path/to/consumer --release-inventory-only
```

This mode changes only the known version-plan validator, receipt validator and
publisher. It does not infer or rewrite policy, workflow pins or signing code.
Unknown or partially migrated files fail before any changes are written.
The final fresh publisher authenticates each receipt's repository, source, run
and attempt, then rejects missing, duplicate or unexpected producer receipts.
Pre-signing validation remains separate because signature receipts do not yet
exist at that stage. Historical RC promotion retains its original source policy.

Update the declared set whenever producer jobs or matrices change. Receipt-set
completeness does not prove every package format inside a producer group; retain
declared artifact metadata checks and release asset verification.
"""
