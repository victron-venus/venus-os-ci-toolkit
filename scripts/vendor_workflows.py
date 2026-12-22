#!/usr/bin/env python3
"""Generate caller-local reusable workflows from immutable toolkit commits.

The toolkit remains the source of truth. This command copies the complete job
definition graph, while leaving pinned composite actions as ordinary steps.
It never contacts GitHub, changes runner settings, or starts a workflow.

A tree that has never carried a lock has no recorded source for the bundles its
callers already use. `--adopt` is the one deliberate way in: it reads each
caller's own pin, renders it, and writes the lock from that render.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import shutil
# Only read-only Git calls with validated arguments below.
import subprocess  # nosec B404
from pathlib import Path

from runner_selection import yaml_editor

UPSTREAM = "victron-venus/venus-os-ci-toolkit/.github/workflows/"
WORKFLOWS = ".github/workflows/"
LOCK = ".github/ci-toolkit-workflows.lock.json"
POLICY = ".release-policy.json"
# The workflows each policy section names, as the consumer's own
# scripts/workflow_contracts.py reads it: fuzzing calls fuzz.yml, and a coverage
# report calls its uploader and the producer for its format at one revision.
POLICY_PINNED = {
    "fuzzing": ("fuzz.yml",),
    "coverage": ("coverage-upload.yml", "python-ci.yml", "go-ci.yml"),
}
SHA = re.compile(r"[0-9a-f]{40}\Z")
NAME = re.compile(r"[A-Za-z0-9_-]+\.ya?ml\Z")
BUNDLE = re.compile(r"toolkit-(.+)-([0-9a-f]{40})\.yml\Z")
SOURCE = re.compile(
    r"# Source: " + re.escape(UPSTREAM) + r"([A-Za-z0-9_-]+\.ya?ml)@([0-9a-f]{40})$",
    re.MULTILINE,
)
# The tenth place a pin is written: a consumer's own suite holds the sha256 of the
# pinned workflow source in this map and refuses a revision it has no entry for.
DIGEST_DIRECTORY = ".github/scripts/"
DIGEST_TABLE, DIGEST_SOURCE = "PINNED_SOURCE_HASHES", "SOURCE_PATH"
TABLE_BLOCK = re.compile(r"(?m)^PINNED_SOURCE_HASHES = \{\n(.*?)^\}\n", re.DOTALL)
TABLE_ENTRY = re.compile(r'(?m)^    "([0-9a-f]{40})": \(\n        "([0-9a-f]{64})"\n    \),\n')
# A tree that keeps its digest table under another name declares that name in a marker
# at the top of the file, so a pin wave reads the name from the tree instead of guessing
# it, and a table nothing rendered can still be found. The rendered default stays.
TABLE_MARKER = re.compile(r"(?m)^#\s*toolkit-pin-table:[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*$")
# A table entry that keys a file the tree carries rather than a revision the toolkit
# published: the reviewed caller whose bytes the consumer's own guard hash-compares.
TABLE_FILE_ENTRY = re.compile(
    r'(?m)^(?P<head>[ \t]*"(?P<key>[^"\n]+)"[ \t]*:[ \t]*)'
    r'(?P<quote>["\'])(?P<value>[^"\'\n]*)(?P=quote)(?P<tail>[^\n]*)$')
TABLE_SOURCE = re.compile(r'(?m)^SOURCE_PATH = "([^"]+)"$')
# The one shape a table's source may take: a workflow this toolkit publishes, which
# is also the path its own guard fetches from the pinned revision.
PINNED_PATH = re.compile(re.escape(WORKFLOWS) + r"[A-Za-z0-9_-]+\.ya?ml")
# The files a pin wave has to look at by hand because no renderer writes them:
# the consumer's own workflows, the modules its workflows run, and its CI policy.
CI_SURFACE = (".github/workflows/*.y*ml", ".github/scripts/**/*.py", "scripts/**/*.py")
BUNDLE_REFERENCE = re.compile(r"toolkit-[A-Za-z0-9_-]+-[0-9a-f]{40}\.ya?ml")
REMOTE_REFERENCE = re.compile(
    re.escape(UPSTREAM) + r"([A-Za-z0-9_-]+\.ya?ml)@([0-9a-f]{40})"
)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def source_digest(content):
    """The sha256 a consumer's table records for one pinned source file."""
    return hashlib.sha256(content).hexdigest()


def remote_ref(value):
    if not isinstance(value, str) or not value.startswith(UPSTREAM):
        return None
    name, separator, revision = value[len(UPSTREAM):].partition("@")
    if not separator or not NAME.fullmatch(name) or not SHA.fullmatch(revision):
        raise ValueError("Reusable toolkit workflows must use a full immutable commit SHA")
    return name, revision


def local_name(name, revision):
    return f"toolkit-{Path(name).stem}-{revision}.yml"


def safe_path(root, relative):
    path = root / relative
    if path.resolve() != path or not path.is_relative_to(root):
        raise ValueError("Refusing symlink or escaping workflow path")
    return path


class WorkflowBundle:
    def __init__(self, toolkit):
        self.toolkit = toolkit
        self.editor = yaml_editor()
        self.files = {}
        self.metadata = {}
        self.destinations = {}
        # The source bytes each pin was rendered from, keyed the way a consumer's
        # digest table keys them, so the table is written from what was vendored.
        self.sources = {}

    def dump(self, value):
        output = io.StringIO()
        self.editor.dump(value, output)
        return output.getvalue()

    def add(self, name, revision, chain=()):
        if not NAME.fullmatch(name) or not SHA.fullmatch(revision):
            raise ValueError("Invalid immutable workflow source")
        identity = (name, revision)
        if identity in chain or len(chain) >= 9:
            raise ValueError("Cyclic or excessively nested reusable workflow graph")
        destination = WORKFLOWS + local_name(name, revision)
        # Case folding also protects macOS/Windows checkouts before any writes.
        previous = self.destinations.setdefault(destination.casefold(), identity)
        if previous != identity:
            raise ValueError("Generated workflow name collision; rename the upstream source")
        if destination in self.files:
            return "./" + destination
        workflow = self.read_source(name, revision)
        self.rewrite_dependencies(workflow, name, revision, (*chain, identity))
        rendered = (
            "# Generated by scripts/vendor_workflows.py; do not edit by hand.\n"
            f"# Source: {UPSTREAM}{name}@{revision}\n" + self.dump(workflow)
        )
        self.files[destination] = rendered
        self.metadata[destination] = {
            "source_path": WORKFLOWS + name,
            "source_sha": revision,
            "sha256": digest(rendered),
        }
        return "./" + destination

    def read_source(self, name, revision):
        executable = shutil.which("git")
        if not executable:
            raise ValueError("Git is required to read the pinned source")
        # No shell, remote access or caller-controlled Git options; SHA/path are bounded.
        content = subprocess.run(  # nosec B603
            [executable, "-C", str(self.toolkit), "show", f"{revision}:{WORKFLOWS}{name}"],
            check=True, capture_output=True,
        ).stdout
        self.sources[WORKFLOWS + name, revision] = source_digest(content)
        workflow = self.editor.load(content.decode())
        events = workflow.get("on", {})
        if not isinstance(events, dict) or "workflow_call" not in events:
            raise ValueError(f"Source is not reusable: {name}")
        # Distributed definitions must never independently trigger another run.
        workflow["on"] = {"workflow_call": events["workflow_call"]}
        return workflow

    def rewrite_dependencies(self, workflow, name, revision, chain):
        for job in workflow.get("jobs", {}).values():
            reference = job.get("uses", "")
            dependency = remote_ref(reference)
            if reference.startswith("./" + WORKFLOWS):
                dependency_name = reference[len("./" + WORKFLOWS):]
                if not NAME.fullmatch(dependency_name):
                    raise ValueError("Invalid nested local workflow")
                dependency = (dependency_name, revision)
            if dependency:
                job["uses"] = self.add(*dependency, chain)
            elif reference:
                # A cross-owner job would reintroduce the runner scope ambiguity.
                raise ValueError(f"Review external nested reusable workflow in {name}")


def read_lock(repository):
    lock_path = safe_path(repository, LOCK)
    previous = json.loads(lock_path.read_text()) if lock_path.exists() else {
        "schema": 1, "files": {}, "calls": {},
    }
    if previous.get("schema") != 1:
        raise ValueError("Unsupported workflow bundle lock schema")
    for relative, metadata in previous["files"].items():
        check_locked_file(repository, relative, metadata)
    local = previous.get("local", {})
    if not isinstance(local, dict):
        raise ValueError("Invalid locally patched bundle map in lock")
    for caller, jobs in local.items():
        check_local_caller(repository, previous, caller, jobs)
    return previous


def check_locked_file(repository, relative, metadata):
    """Refuse a lock entry that no longer matches its generated workflow."""
    if not relative.startswith(WORKFLOWS + "toolkit-") or not NAME.fullmatch(
        relative[len(WORKFLOWS):]
    ):
        raise ValueError("Invalid generated workflow path in lock")
    path = safe_path(repository, relative)
    if not path.is_file() or digest(path.read_text()) != metadata["sha256"]:
        raise ValueError("Generated workflow drift: " + relative)


def check_local_caller(repository, previous, caller, jobs):
    """Refuse a locally patched caller entry that the lock cannot describe."""
    if not isinstance(jobs, dict) or not jobs:
        raise ValueError("Invalid locally patched bundle entry: " + str(caller))
    safe_path(repository, caller)
    for job_id, patched in jobs.items():
        check_local_patch(repository, previous, job_id, patched)


def check_local_patch(repository, previous, job_id, patched):
    """Refuse a locally patched bundle name that is invalid or missing."""
    if not isinstance(job_id, str) or not isinstance(patched, str) or not patched.startswith(
        WORKFLOWS + "toolkit-"
    ) or not NAME.fullmatch(patched[len(WORKFLOWS):]):
        raise ValueError("Invalid locally patched bundle path: " + str(patched))
    if patched in previous["files"]:
        raise ValueError("A generated bundle cannot also be locally patched: " + patched)
    if not safe_path(repository, patched).is_file():
        raise ValueError("Missing locally patched bundle: " + patched)


def declared_local_bundles(previous):
    """The bundle paths the lock declares as locally patched, not generated."""
    local = previous.get("local") or {}
    return {patched for jobs in local.values() for patched in jobs.values()}


def declared_generated_bundles(previous):
    """The bundle paths the recorded calls would render into this tree.

    Adoption reads its ledger out of the tree before any lock exists, so the
    bundle a caller already names is owned by the time the render reaches the
    overwrite guard. Without this the guard would refuse the very file the
    render is about to correct.
    """
    return {
        WORKFLOWS + local_name(*expected)
        for jobs in (previous.get("calls") or {}).values()
        for source in jobs.values()
        if (expected := remote_ref(source))
    }


def check_unrecorded_bundles(repository, directory, previous, rendered):
    """Refuse a generated bundle that no lock entry, caller or render owns.

    A re-render retires the callers of an old bundle but only deletes a file the
    lock still records. A bundle left behind by an earlier render, a revert or a
    hand copy is invisible to the caller scan, so the tree would keep a file
    nothing names, nothing verifies, and nothing ever removes. The bundle this
    render is about to write is the one exception: it is being recorded now, and
    the overwrite guard has already spoken for the file if it exists.
    """
    declared = declared_local_bundles(previous)
    for path in sorted(directory.glob("toolkit-*.yml")):
        if not BUNDLE.fullmatch(path.name):
            # A generated bundle's name carries the revision it was rendered
            # from. `toolkit-drift.yml` shares the prefix and is a validator this
            # renderer writes under its own stable name, not a bundle, so it is
            # not this guard's subject — the same reason the caller scan skips it.
            continue
        relative = str(path.relative_to(repository))
        if relative not in previous["files"] and relative not in declared and relative not in rendered:
            raise ValueError("Unrecorded generated workflow: " + relative)


def caller_source(reference, previous, relative, job_id):
    """Resolve a caller reference to the upstream source the lock recorded."""
    if not reference.startswith("./" + WORKFLOWS + "toolkit-"):
        return reference
    source = previous.get("calls", {}).get(relative, {}).get(job_id, "")
    expected = remote_ref(source)
    if not expected:
        # A bundle that carries a reviewed local patch is declared in the
        # lock instead of being generated: leave it byte-identical rather
        # than rewriting or deleting the caller's correction.
        declared = previous.get("local", {}).get(relative, {}).get(job_id)
        if declared and reference == "./" + declared:
            return ""
        raise ValueError("Untracked generated workflow reference")
    if reference != "./" + WORKFLOWS + local_name(*expected):
        raise ValueError("Untracked generated workflow reference")
    return source


def policy_pins(repository):
    """Toolkit workflows the consumer's release policy calls at its own revision.

    `scripts/install_release.py` writes the fuzz and coverage call as a remote
    reference at the revision `.release-policy.json` records, because that
    revision is the policy's own fact and the consumer's contracts check requires
    the wrapper and the policy to name it together. A vendored copy would be a
    second record of the same fact, which is exactly the drift that check
    exists to refuse.
    """
    path = safe_path(repository, POLICY)
    if not path.is_file():
        return {}
    policy = json.loads(path.read_text())
    pins = {}
    for section, names in POLICY_PINNED.items():
        configuration = policy.get(section)
        if not isinstance(configuration, dict):
            continue
        reference = configuration.get("toolkit_ref")
        if not isinstance(reference, str) or not SHA.fullmatch(reference):
            raise ValueError("Release policy toolkit_ref must be a full commit SHA")
        for name in names:
            pins[name] = reference
    return pins


def recorded_policy_revision(repository):
    """The toolkit revision `.release-policy.json` says the tree is rendered from."""
    path = safe_path(repository, POLICY)
    if not path.is_file():
        return None
    versioning = json.loads(path.read_text()).get("versioning")
    if not isinstance(versioning, dict):
        return None
    revision = versioning.get("toolkit_revision")
    return revision if isinstance(revision, str) and SHA.fullmatch(revision) else None


def require_recorded_revision(repository, metadata):
    """Refuse a render whose bundles would record a revision the policy does not.

    The caller names the revision the bundle was rendered from and the policy
    records the revision the tree is supposed to carry. When they disagree the
    bundle is stale, and a check that only compares rendered bytes to stored
    bytes sees nothing wrong: the render reproduces the old pin faithfully. That
    is how a tree can be "pinned" and still run an older engine, so the mismatch
    fails here instead, ahead of any bytes comparison.
    """
    declared = recorded_policy_revision(repository)
    pinned = {entry["source_sha"] for entry in metadata.values()}
    if not declared or not pinned - {declared}:
        return
    raise ValueError(
        "Caller-local bundles record "
        + ", ".join(sorted(pinned))
        + " but .release-policy.json records "
        + declared
        + ": name the reviewed remote source in each caller job and re-run the"
        " renderer, so the bundle that runs is the commit the policy records"
        " (docs/WORKFLOW_DISTRIBUTION.md)."
    )


def table_name(text):
    """The name this text gives its digest table: declared by the tree, else the default."""
    match = TABLE_MARKER.search(text)
    return match.group(1) if match else DIGEST_TABLE


def table_assignment(text):
    """Where this text assigns its digest table, or None when it holds none.

    The name comes from a marker or is the rendered default and is matched literally,
    so a module that merely names the table inside a string is not one: the renderer's
    own `DIGEST_TABLE, DIGEST_SOURCE = "PINNED_SOURCE_HASHES", ...` is a statement
    about the name, not a table.
    """
    return re.search(r"(?m)^" + re.escape(table_name(text)) + r"\s*=", text)


def table_block(text):
    """The block of a digest table, under whatever name this text declares it.

    Returns `(name, match)`: the name the tree gave the table and the body of its
    assignment, or `(name, None)` when the text holds no readable block.
    """
    name = table_name(text)
    pattern = re.compile(r"(?m)^" + re.escape(name) + r" = \{\n(.*?)^\}\n", re.DOTALL)
    return name, pattern.search(text)


def digest_tables(repository):
    """The consumer modules whose own suite enforces pinned-source digests.

    Found by the assignment rather than by file name: the table is a consumer's
    record of the pin, and a repository that keeps it in another module still has
    a table this render has to write. A repository without one renders as before.
    """
    directory = safe_path(repository, DIGEST_DIRECTORY.rstrip("/"))
    if not directory.is_dir():
        return []
    return [
        path for path in sorted(directory.glob("*.py"))
        if table_assignment(path.read_text())
    ]


def file_digest(path):
    """The sha256 of the bytes a file carries now."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def local_table_update(text, relative, resolve):
    """Rewrite the file-keyed digests of a declared table, from the bytes each names.

    A table can keep two kinds of key. A revision this toolkit published has the
    sha256 of the pinned source at that revision, which Git can reproduce and the
    revision path writes. Every other key names a file the tree itself carries - a
    reviewed caller, here - and its value is the sha256 of that file's own bytes. A
    pin wave has just rewritten those bytes, so a value carried across from before
    the pin moved names a file the tree no longer has: that is the whole defect. Each
    value is therefore read from the file as it stands, and a key that resolves to
    nothing is refused by name rather than left describing bytes nobody read.
    """
    _name, match = table_block(text)
    if match is None:
        raise ValueError("A pinned digest table this pass cannot read is one it must not"
                         " rewrite: " + relative)
    block = match.group(0)
    rewritten = block
    missing = []
    for entry in TABLE_FILE_ENTRY.finditer(block):
        key = entry.group("key")
        if SHA.fullmatch(key):
            continue
        path = resolve(key)
        if path is None:
            missing.append(key)
            continue
        value = file_digest(path)
        if entry.group("value") == value:
            continue
        rewritten = rewritten.replace(
            entry.group(0),
            entry.group("head") + entry.group("quote") + value + entry.group("quote")
            + entry.group("tail"),
            1,
        )
    if missing:
        raise ValueError(
            "A pinned digest table names a file this tree does not carry: "
            + ", ".join(sorted(missing)) + " in " + relative
            + ". A digest of bytes nothing read is not a record of the pin.")
    return text[:match.start()] + rewritten + text[match.end():]


def table_source(text, relative):
    """The one pinned workflow a consumer's digest table is keyed by."""
    sources = set(TABLE_SOURCE.findall(text))
    if len(sources) != 1:
        raise ValueError("Consumer digest table names no single pinned source: " + relative)
    source = sources.pop()
    if not PINNED_PATH.fullmatch(source):
        raise ValueError("Consumer digest table names a source this toolkit does not"
                         " publish: " + source + " in " + relative)
    return source


def table_entries(block, relative):
    """The (revision, digest) pairs a table records, in the order it records them."""
    matches = list(TABLE_ENTRY.finditer(block))
    if "".join(match.group(0) for match in matches) != block:
        raise ValueError("Consumer digest table is not a flat revision map: " + relative)
    return [(match.group(1), match.group(2)) for match in matches]


def published_digest(toolkit, source, revision):
    """The sha256 of one pinned source at the revision a table records for it."""
    executable = shutil.which("git")
    if not executable:
        raise ValueError("Git is required to read the pinned source")
    if not SHA.fullmatch(revision) or not PINNED_PATH.fullmatch(source):
        raise ValueError("Not a pinned toolkit revision: " + revision + ":" + source)
    # No shell, no remote access and no caller-controlled Git option: the revision is
    # a full commit SHA, the path is a published workflow under the toolkit's own
    # directory, and both are matched above before Git sees them.
    completed = subprocess.run(  # nosec B603  # NOSONAR(S8705) validated SHA and path
        [executable, "-C", str(toolkit), "show", f"{revision}:{source}"],
        capture_output=True,
    )
    return source_digest(completed.stdout) if completed.returncode == 0 else None


def recorded_entries(toolkit, entries, source, relative):
    """Each revision a table records, once, with the digest of the bytes it names.

    A table's keys are the revisions its source was published at and its values are
    the sha256 of that source at those revisions, so every entry is derivable from
    Git and one revision recorded twice is one revision, not two. A revision this
    checkout cannot produce keeps the value the table recorded - a stale table is
    better than one written from a guess - but a table that holds two different
    digests for one revision it cannot check is refused, because the only entry a
    reader would keep is whichever came last, and that is not a fact.
    """
    recorded = {}
    for revision, value in entries:
        derived = published_digest(toolkit, source, revision)
        if derived is None:
            if revision in recorded and recorded[revision] != value:
                raise ValueError(
                    "Consumer digest table records two different digests for " + revision +
                    " and this checkout has no " + source + " at that revision: " + relative
                )
            recorded[revision] = value
        else:
            recorded[revision] = derived
    return recorded


def table_update(toolkit, text, relative, revisions):
    """Rewrite a digest table from the bytes each revision it names published.

    The table is a record of the pin that no renderer used to know about and the
    consumer's suite enforces on its own: newest revision first, every earlier one
    kept, because that suite reads the revision the caller pins and refuses one it
    has no entry for. `revisions` are the revisions this tree pins now, and each is
    recorded from the bytes Git has for the table's own source at that revision -
    derived, never carried across from the entry it replaces, because a key moved
    without its digest equates two revisions and the guard that reads it cannot
    tell. A pinned revision this checkout cannot produce is refused rather than
    written wrong: an entry that names bytes nothing read is the defect.
    """
    match = TABLE_BLOCK.search(text)
    if match is None:
        raise ValueError("Consumer digest table is not a flat revision map: " + relative)
    source = table_source(text, relative)
    recorded = recorded_entries(toolkit, table_entries(match.group(1), relative), source,
                                relative)
    written = []
    for revision in revisions:
        derived = published_digest(toolkit, source, revision)
        if derived is None:
            raise ValueError(
                "Cannot record the pinned digest for " + revision + " of " + source + " in " +
                relative + ": this checkout has no such revision, so the table is left"
                " describing the revisions it can rather than given an entry nothing read"
            )
        written.append((revision, derived))
        recorded.pop(revision, None)
    written.extend(recorded.items())
    block = "".join(f'    "{key}": (\n        "{value}"\n    ),\n' for key, value in written)
    return text[:match.start(1)] + block + text[match.end(1):]


def digest_updates(repository, toolkit, sources, pins):
    """Write each pinned source's digest into the consumer's own table.

    A wave that moved every revision the renderer knew left the table describing
    the revision before, so the consumer went red on its next push and nothing
    caught it on the pull request that moved the pin. Recording it here, from the
    bytes read out of Git, is what keeps the two from disagreeing at all - and it
    covers a workflow this tree pins remotely, which no bundle of this render
    describes: the table names its source, so the pin the policy or the caller
    states is recorded the same way a vendored one is.
    """
    updates = {}
    for path in digest_tables(repository):
        relative = str(path.relative_to(repository))
        text = path.read_text()
        source = table_source(text, relative)
        revisions = {revision for name, revision in sources if name == source}
        revisions |= {revision for name, revision in pins.items() if WORKFLOWS + name == source}
        updates[relative] = table_update(toolkit, text, relative, sorted(revisions))
    return updates


def workflow_strings(path):
    """Every string a consumer file names a workflow by, as that file sees it.

    A consumer's own gate writes a bundle name as concatenated literals
    (`"toolkit-auto-merge-" "3fda….yml"`), which the compiler joins and a text
    scan never sees. The assembled constant is what the file enforces, so that is
    what is read; a file that will not parse is read as text rather than skipped.
    """
    text = path.read_text()
    if "toolkit-" not in text and "venus-os-ci-toolkit" not in text:
        return []
    if path.suffix != ".py":
        return [text]
    try:
        parsed = ast.parse(text)
    except SyntaxError:
        return [text]
    return [
        node.value for node in ast.walk(parsed)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


def stale_references(repository, bundles, revisions):
    """Consumer references to a bundle or revision this tree does not carry.

    Generated bundles are skipped by name: they are this generator's own output,
    which the lock, the caller scan and the unrecorded-bundle check already
    govern, and the one a caller retires still sits in the tree while the render
    that removes it is deciding whether to.
    """
    stale = []
    for pattern in CI_SURFACE:
        for path in sorted(repository.glob(pattern)):
            if not path.is_file() or path.name.startswith("toolkit-"):
                continue
            relative = str(path.relative_to(repository))
            for text in workflow_strings(path):
                for name in BUNDLE_REFERENCE.findall(text):
                    if WORKFLOWS + name not in bundles:
                        stale.append((relative, name))
                for name, revision in REMOTE_REFERENCE.findall(text):
                    if revision not in revisions:
                        stale.append((relative, UPSTREAM + name + "@" + revision))
    return sorted(set(stale))


def require_current_references(repository, bundle, previous, pins):
    """Refuse a consumer file that still names a revision this tree does not carry.

    A consumer's own gate can name the toolkit outright: a policy module that
    decides which bundle a job calls, or a hand-written caller that kept a remote
    reference. No renderer writes those files, so a pin wave moves the tree and
    leaves them describing the revision before — and the repository keeps
    asserting the old shape while every check that compares the file with its own
    copy of the old expression passes. The revisions and bundle paths below are
    derived from this render and from the policy it read, never from a list of
    revisions that used to be true.
    """
    bundles = set(bundle.files) | declared_local_bundles(previous)
    revisions = {entry["source_sha"] for entry in bundle.metadata.values()}
    revisions |= set(pins.values())
    recorded = recorded_policy_revision(repository)
    stale = stale_references(repository, bundles, revisions | ({recorded} if recorded else set()))
    if not stale:
        return
    raise ValueError(
        "Consumer file names a toolkit revision this tree does not carry: "
        + "; ".join(f"{relative} -> {reference}" for relative, reference in stale)
        + ". This tree pins " + (", ".join(sorted(revisions)) or "nothing")
        + ": derive the name from the caller the renderer writes and the policy it"
        " reads, so the file describes what the tree carries"
        " (docs/WORKFLOW_DISTRIBUTION.md)."
    )


def rewrite_caller(bundle, original, relative, previous, pins):
    workflow = bundle.editor.load(original)
    if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
        raise ValueError("Invalid caller workflow: " + relative)
    changed, calls = False, {}
    for job_id, job in workflow["jobs"].items():
        reference = job.get("uses", "")
        source = caller_source(reference, previous, relative, job_id)
        dependency = remote_ref(source)
        if not dependency:
            continue
        pinned = pins.get(dependency[0])
        if pinned is not None:
            if dependency[1] != pinned or reference != source:
                raise ValueError(
                    f"Policy-pinned workflow must stay remote at its policy revision: {dependency[0]}"
                )
            continue
        calls[job_id] = source
        target = bundle.add(*dependency)
        changed = changed or reference != target
        job["uses"] = target
    return bundle.dump(workflow) if changed else None, calls


def referenced_bundles(directory):
    """The generated bundle paths this tree's own workflows name.

    Adoption reads its ledger out of the tree, so a nested bundle is owned by
    the bundle its caller names; without this the overwrite guard would refuse
    a dependency of the very render that adoption asked for.
    """
    editor = yaml_editor()
    paths = set()
    for path in sorted(directory.glob("*.y*ml")):
        workflow = editor.load(path.read_text())
        jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
        if not isinstance(jobs, dict):
            continue
        for job in jobs.values():
            reference = job.get("uses", "") if isinstance(job, dict) else ""
            if isinstance(reference, str) and reference.startswith("./" + WORKFLOWS):
                paths.add(reference[len("./"):])
    return paths


def render_files(repository, toolkit, previous):
    old_files = previous["files"]
    directory = safe_path(repository, WORKFLOWS.rstrip("/"))
    owned = declared_generated_bundles(previous) | referenced_bundles(directory)
    bundle = WorkflowBundle(Path(toolkit).resolve())
    pins = policy_pins(repository)
    files, calls = {}, {}
    for path in sorted(directory.glob("*")):
        relative = str(path.relative_to(repository))
        # A generated bundle is a record of a render, never a caller: it is
        # skipped by name so a tree without a lock is scanned for the workflows
        # that call the toolkit, not for the files it has already vendored.
        if relative in old_files or path.name.startswith("toolkit-") or path.suffix not in {".yml", ".yaml"}:
            continue
        safe_path(repository, relative)
        rewritten, job_calls = rewrite_caller(bundle, path.read_text(), relative, previous, pins)
        if rewritten is not None:
            files[relative] = rewritten
        if job_calls:
            calls[relative] = job_calls
    for relative in bundle.files:
        path = safe_path(repository, relative)
        if path.exists() and relative not in old_files and relative not in owned:
            raise ValueError("Refusing to overwrite an unowned workflow")
    # The caller scan speaks for every bundle a caller names, the overwrite
    # guard for every bundle this render would write and the lock for every
    # bundle an earlier render wrote. Whatever is left is a file nothing names:
    # the residue of an earlier render, a revert or a hand copy.
    check_unrecorded_bundles(repository, directory, previous, bundle.files)
    files.update(bundle.files)
    require_recorded_revision(repository, bundle.metadata)
    require_current_references(repository, bundle, previous, pins)
    files.update(digest_updates(repository, toolkit, bundle.sources, pins))
    # The map is part of the lock schema: an empty object says "nothing is
    # locally patched", so a consumer can tell that from a generator which
    # dropped the declarations it was given.
    lock = {
        "schema": 1, "upstream": "victron-venus/venus-os-ci-toolkit",
        "files": bundle.metadata, "calls": calls, "local": previous.get("local", {}),
    }
    files[LOCK] = json.dumps(lock, indent=2, sort_keys=True) + "\n"
    stale = set(old_files) - set(bundle.files)
    return files, stale


def render(repository, toolkit):
    repository = Path(repository).resolve()
    return render_files(repository, toolkit, read_lock(repository))


def published_source(toolkit, stem, revision):
    """The upstream workflow a generated bundle's stem and revision name.

    Adoption recovers the pin from the file a caller already uses, so the
    workflow name has to come back from the toolkit itself, read from the
    pinned source with the same reader generation uses. A reference the toolkit
    does not publish is refused before any lock records it, and two upstream
    files with the same stem are a choice nobody has made.
    """
    reader = WorkflowBundle(Path(toolkit).resolve())
    names = []
    for suffix in (".yml", ".yaml"):
        try:
            reader.read_source(stem + suffix, revision)
        except subprocess.CalledProcessError:
            continue
        names.append(stem + suffix)
    if not names:
        raise ValueError(f"Toolkit does not publish {stem} at {revision}")
    if len(names) > 1:
        raise ValueError(
            f"Ambiguous upstream source for {stem} at {revision}: " + ", ".join(names)
        )
    return names[0], revision


def bundle_source(toolkit, path):
    """The immutable source a caller-local bundle names, or None for its own file.

    A generated bundle carries its pin twice: in the file name the generator
    writes and in the header it writes above the workflow. A file with neither
    is a consumer's own workflow that happens to use the toolkit prefix, so it
    is declared in the lock instead of being regenerated.
    """
    match = BUNDLE.fullmatch(path.name)
    if match:
        return published_source(toolkit, match.group(1), match.group(2))
    header = SOURCE.search(path.read_text())
    if header is None:
        return None
    return published_source(toolkit, Path(header.group(1)).stem, header.group(2))


def adopt_call(repository, toolkit, reference):
    """What one caller job says about its pin: a source, a local file or neither."""
    if not isinstance(reference, str):
        return None, None
    if reference.startswith(UPSTREAM):
        return remote_ref(reference), None
    if not reference.startswith("./" + WORKFLOWS + "toolkit-"):
        return None, None
    referenced = reference[len("./"):]
    target = safe_path(repository, referenced)
    if not target.is_file():
        raise ValueError("Missing locally referenced workflow: " + referenced)
    source = bundle_source(toolkit, target)
    if source is None:
        return None, referenced
    if local_name(*source) != target.name:
        raise ValueError(
            "Locally referenced workflow is not named for its source: "
            f"{referenced} would be " + WORKFLOWS + local_name(*source)
        )
    return source, None


def adopt_references(repository, toolkit, previous):
    """Record every caller's pin in the ledger adoption is building."""
    directory = safe_path(repository, WORKFLOWS.rstrip("/"))
    editor = yaml_editor()
    sources = {}
    for path in sorted(directory.glob("*")):
        if path.suffix not in {".yml", ".yaml"} or path.name.startswith("toolkit-"):
            continue
        relative = str(path.relative_to(repository))
        safe_path(repository, relative)
        workflow = editor.load(path.read_text())
        jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
        if not isinstance(jobs, dict):
            raise ValueError("Invalid caller workflow: " + relative)
        for job_id, job in jobs.items():
            source, declared = adopt_call(
                repository, toolkit, job.get("uses", "") if isinstance(job, dict) else ""
            )
            if declared:
                previous["local"].setdefault(relative, {})[job_id] = declared
            elif source:
                sources.setdefault(source[0], {}).setdefault(source[1], []).append(relative)
                previous["calls"].setdefault(relative, {})[job_id] = UPSTREAM + source[0] + "@" + source[1]
    return sources


def check_disagreement(sources):
    """Refuse one workflow named at two revisions: that decision is nobody's."""
    for name, revisions in sorted(sources.items()):
        if len(revisions) > 1:
            raise ValueError(
                "Callers disagree about " + name + ": " + "; ".join(
                    revision + " in " + ", ".join(sorted(set(callers)))
                    for revision, callers in sorted(revisions.items())
                )
            )


def adopt_ledger(repository, toolkit):
    """The lock a tree that was never adopted already implies.

    The callers are the only record such a tree has: every local reference
    names the workflow and revision it was copied from, and every remote one
    names them outright, so the ledger is read from the tree rather than
    assumed. A reference that names no toolkit source is the caller's own file
    and is declared in the lock's local map; two revisions of one workflow are
    refused, because a disagreement is a decision nobody has made.
    """
    previous = {"schema": 1, "files": {}, "calls": {}, "local": {}}
    check_disagreement(adopt_references(repository, toolkit, previous))
    return previous


def adopt(repository, toolkit):
    """Render a tree that was never adopted, recording what its callers name.

    This is the one deliberate way into the ledger, not a relaxation of the
    caller check: generation and `--check` still refuse a local reference no
    lock accounts for, and this mode refuses a tree that already has one. The
    lock describes the render just made rather than the files it found, so a
    hand-edited bundle is replaced with its pinned source instead of being
    recorded as the tree's state.
    """
    repository = Path(repository).resolve()
    if safe_path(repository, LOCK).exists():
        raise ValueError("Adoption requires an unadopted tree: " + LOCK)
    previous = adopt_ledger(repository, toolkit)
    files, stale = render_files(repository, toolkit, previous)
    return files, stale, previous


def adoption_report(root, previous, changed):
    """Say what an adoption captured, what it replaced and what it left alone."""
    captured = sorted(
        name for name in changed
        if name.startswith(WORKFLOWS + "toolkit-") and not (root / name).exists()
    )
    replaced = sorted(name for name in changed if (root / name).exists())
    declared = sorted(declared_local_bundles(previous))
    lines = [
        f"Adopted: captured {len(captured)} bundle(s), replaced {len(replaced)} "
        f"file(s), declared {len(declared)} local bundle(s), recorded {LOCK}"
    ]
    lines += ["  captured " + name for name in captured]
    lines += ["  replaced " + name for name in replaced]
    lines += ["  declared " + name for name in declared]
    return "\n".join(lines) + "\n"


def drift_report(repository, changed, stale, files):
    """Name what a render would write, and the digest a consumer's table must record.

    `--check` is what runs on the pull request that moves a pin, so a table this
    render would rewrite is named with the revision and digest it should carry:
    the bare regeneration line tells a reader of that red check nothing about a
    table their own suite enforces.
    """
    lines = ["Workflow distribution requires regeneration"]
    tables = {str(path.relative_to(repository)) for path in digest_tables(repository)}
    for name in sorted(changed):
        lines.append("  changed " + name)
        if name not in tables:
            continue
        block = table_block(files[name])[1]
        recorded = dict(table_entries(block.group(1), name)) if block else {}
        for revision, value in sorted(recorded.items()):
            lines.append(f"    must record {revision} -> {value}")
    lines += ["  removed " + name for name in sorted(stale)]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("--toolkit-repository", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    parser.add_argument(
        "--adopt", action="store_true",
        help="record a tree that was never adopted, from the calls its own callers name",
    )
    args = parser.parse_args()
    if args.adopt and args.check:
        parser.error("--adopt writes the lock and the bundles; --check only verifies")
    root = args.repository.resolve()
    adopted = None
    if args.adopt:
        files, stale, adopted = adopt(root, args.toolkit_repository)
    else:
        files, stale = render(root, args.toolkit_repository)
    changed = {
        name: text for name, text in files.items()
        if not (root / name).exists() or (root / name).read_text() != text
    }
    if args.check and (changed or stale):
        parser.exit(1, drift_report(root, changed, stale, files))
    if adopted is not None:
        # Reported before the writes: what a file held is the evidence.
        print(adoption_report(root, adopted, changed), end="")
    if not args.check:
        for name, text in changed.items():
            (root / name).write_text(text)
        for name in stale:
            (root / name).unlink()
    print(f"Verified caller-local workflows: {len(files) - 1}; changed {len(changed)}")


if __name__ == "__main__":
    main()
