"""Build and verify the explicitly inventoried toolkit source distribution."""

import argparse
import functools
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

if __package__:
    from . import check_docs, source_revision
    from .release_version_adapter import checked_version
else:
    import check_docs
    import source_revision
    from release_version_adapter import checked_version

PREFIX = "venus-os-ci-toolkit"
# The plan field the archive is built from, stated to the suite it ships: an
# archive carries the released version, so the authored base it was cut from is
# only knowable from the plan that stamped it.
BASE_ENV = "TOOLKIT_RELEASE_BASE"
MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024

# The trees a packaged file invokes by path: an executable, a template, a harness.
# Channel records and documentation are named in prose as well, so a mention under
# another tree is not an invocation and this walk does not pretend to read intent.
INVOKED_TREES = ("actions", "fuzz", "scripts", "templates", "tools")

# A composite action names the files beside it through the runner's own variable, so
# the marker and what follows it resolve against the declaring file rather than the
# root: that is how the setup-go wrapper's cache key script is reached at all.
ACTION_PATH_MARKER = re.compile(r"\$\{\{\s*github\.action_path\s*\}\}|\$\{?GITHUB_ACTION_PATH\}?")
ACTION_PATH_TOKEN = re.compile(r"\$\{\{\s*github\.action_path\s*\}\}/([\w.-]+(?:/[\w.-]+)*)"
                               r"|\$\{?GITHUB_ACTION_PATH\}?/([\w.-]+(?:/[\w.-]+)*)")
PATH_TOKEN = re.compile(r"(?<![\w./-])((?:[\w.-]+/)*[\w.-]+)(?![\w/-])")


def source_path(root, name):
    """Resolve an explicit relative name without traversing symbolic links."""
    if name.startswith("/") or "\\" in name or "\0" in name or any(p in {"", ".", ".."} for p in name.split("/")):
        raise ValueError("Unsafe source inventory path")
    path = root
    for part in name.split("/"):
        path = path / part
        if path.is_symlink():
            raise ValueError("Source inventory cannot contain symlinks")
    return path


def shipped_links(root, names):
    """Every relative link out of a shipped document names a shipped file.

    The archive carries exactly what `source-files.json` names, so a document
    that links a file by relative path promises the package a file it may not
    contain: `docs/README.md` linked `docs/RELEASE_SET.md` and the archive's own
    documentation check failed inside the extracted package, on the default
    branch, after the pull request that added the document was already green.
    An absolute link is the declared exception, and it is how a document is kept
    out of the package on purpose (`docs/rc-fuzzing-results.md`), so only a
    relative link is a promise to this archive. A link that resolves nowhere is
    the documentation link check's finding, not this one, and a link the
    extractor skips (a rendered template, a code span) is not a link.
    """
    shipped = set(names)
    resolve = check_docs.link_resolver(root)
    errors = []
    for name in names:
        if not name.endswith(".md"):
            continue
        path = root / name
        for link in check_docs.declared_links(root, path):
            target = resolve(path, link)
            if target is None or not check_docs.regular_document(root, target):
                continue
            relative = target.resolve().relative_to(root.resolve()).as_posix()
            if relative not in shipped:
                errors.append(
                    f"{name}: link {link} names {relative}, which source-files.json "
                    "does not ship")
    return errors


def inventory(root):
    """Require unique, explicit regular-file paths whose links it also ships."""
    names = json.loads((root / "source-files.json").read_text())
    if not isinstance(names, list) or not names or any(not isinstance(n, str) for n in names):
        raise ValueError("Source inventory must be a nonempty path array")
    if names != sorted(set(names)):
        raise ValueError("Source inventory must be unique and sorted")
    total = 0
    for name in names:
        path = source_path(root, name)
        if not path.is_file() or path.stat().st_size > MAX_FILE:
            raise ValueError("Source inventory requires bounded regular files")
        total += path.stat().st_size
    if total > MAX_TOTAL:
        raise ValueError("Source inventory exceeds size limit")
    unreachable = shipped_links(root, names)
    if unreachable:
        raise ValueError(
            "A shipped document links a file this inventory does not ship: "
            + "; ".join(unreachable))
    return names


# Resolving one token against one base is a stat and a realpath, and every declared
# file names the same handful of paths - `scripts/release.py` appears in dozens. The
# answer is a pure function of the filesystem during one run, so it is remembered for
# the run: the inventory contract walks the whole inventory, and its cost is dominated
# by these lookups rather than by the match itself.
_RESOLVED: dict[tuple[str, str], str | None] = {}


def _resolve(base, token, root):
    """Return the packaged-tree path a token names from a base, or None."""
    key = (str(base), token)
    if key in _RESOLVED:
        return _RESOLVED[key]
    answer = None
    target = base / token
    try:
        if target.is_file():
            relative = target.resolve().relative_to(root.resolve()).as_posix()
            if relative.split("/", 1)[0] in INVOKED_TREES:
                answer = relative
    except (OSError, ValueError):
        answer = None
    _RESOLVED[key] = answer
    return answer


def invoked_paths(root, name):
    """The packaged-tree paths one declared file names, resolved from that file.

    A path token resolves against the declaring file's own directory first, because a
    composite action and a test both name their payload relative to themselves, and
    then against the root, because a workflow names the repository's own scripts.

    The answer is remembered for the run (`_invoked_paths`) so the walk can be asked
    twice - by the contract and by the message that explains it - without reading the
    inventory again. Both callers see the same answer, because nothing in this package
    writes to the tree it is checking.
    """
    return list(_invoked_paths(str(root), name))


@functools.lru_cache(maxsize=None)
def _invoked_paths(root_text, name):
    """`invoked_paths` for one root, computed once."""
    root = Path(root_text)
    declaring = root / name
    try:
        text = declaring.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        # A binary payload names nothing it invokes.
        return ()
    # Every reference this walk keeps carries a separator - a composite action's
    # `github.action_path/` and a root-relative script both do - so a file with no
    # separator anywhere cannot name one, and the two passes over its text are skipped.
    if "/" not in text:
        return ()
    references = [
        (next(group for group in match.groups() if group), (declaring.parent,))
        for match in ACTION_PATH_TOKEN.finditer(text)
    ]
    # Blanking the marker copies the whole text, so it is only done for a file that
    # states one; a file that names no action path is scanned as it is.
    scanned = ACTION_PATH_MARKER.sub("", text) if ACTION_PATH_MARKER.search(text) else text
    # A kept reference carries a separator, and a token cannot span a newline, so only
    # a line with a separator in it can hold one. Scanning those lines is the same
    # answer as scanning 19 MB of prose for the 1.4 million tokens it does not keep,
    # and it is a quarter of the cost.
    for line in scanned.split("\n"):
        if "/" not in line:
            continue
        references.extend(
            (match.group(1), (declaring.parent, root))
            for match in PATH_TOKEN.finditer(line)
            if "/" in match.group(1)
        )
    named = []
    for token, bases in references:
        for base in bases:
            relative = _resolve(base, token, root)
            if relative is not None and relative not in named:
                named.append(relative)
    return tuple(named)


def build(root, output, base, channel):
    """Package reviewed tracked inputs using the validated frozen-plan version."""
    version = checked_version(root, base, channel)
    names = inventory(root)
    environment = source_revision.environment()
    tracked = set(
        subprocess.check_output(  # nosec B603, B607 -- fixed argv without a shell
            ["git", "-C", str(root), "ls-files", "-z"], env=environment
        ).decode().split("\0")
    )
    if not set(names) <= tracked:
        raise ValueError("Source inventory includes untracked inputs")
    # An archive unpacks without a checkout, so it carries the revision it was
    # built from: a render taken inside one records what it delivered and where
    # that came from, and a record that named nothing would be the lie `#813`
    # refuses. A build that cannot name its own commit has nothing to state.
    revision = source_revision.checkout(root)
    if revision is None:
        raise ValueError("Source archive requires the commit it is built from")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("Source output directory must be empty")
    archive = output / f"{PREFIX}-{version}.tar.gz"
    with (
        archive.open("wb") as stream,
        gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w") as package,
    ):
        for name in names:
            path = root / name
            raw = path.read_bytes()
            entry = tarfile.TarInfo(f"{PREFIX}/{name}")
            entry.size = len(raw)
            entry.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
            package.addfile(entry, io.BytesIO(raw))
        raw = source_revision.member_bytes(revision)
        entry = tarfile.TarInfo(f"{PREFIX}/{source_revision.MEMBER}")
        entry.size = len(raw)
        entry.mode = 0o644
        package.addfile(entry, io.BytesIO(raw))
    (output / "SHA256SUMS").write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
    return archive


def extract_verified(root, archive, destination):
    """Compare exact member bytes and modes before any source file is extracted."""
    names = inventory(root)
    expected = {f"{PREFIX}/{name}": root / name for name in names}
    stated = f"{PREFIX}/{source_revision.MEMBER}"
    revision = source_revision.checkout(root)
    if revision is None:
        raise ValueError("Source archive cannot be verified without the commit it ships")
    with tarfile.open(archive, "r:gz") as package:
        members = package.getmembers()
        if len(members) != len(expected) + 1 or {m.name for m in members} != set(expected) | {stated}:
            raise ValueError("Source archive differs from explicit inventory")
        for member in members:
            if member.name == stated:
                if not member.isfile() or member.size != len(source_revision.member_bytes(revision)):
                    raise ValueError("Source archive revision member is not a stated commit")
                if member.mode != 0o644 or member.uid != 0 or member.gid != 0 or member.mtime != 0:
                    raise ValueError("Source archive metadata is not normalized")
                with package.extractfile(member) as stream:
                    if stream.read(MAX_FILE + 1) != source_revision.member_bytes(revision):
                        raise ValueError("Source archive states another revision than this checkout")
                continue
            path = expected[member.name]
            mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
            if not member.isfile() or member.size != path.stat().st_size or member.mode != mode:
                raise ValueError("Source archive has invalid member type, size or mode")
            if member.uid != 0 or member.gid != 0 or member.mtime != 0:
                raise ValueError("Source archive metadata is not normalized")
            with package.extractfile(member) as stream:
                if stream.read(MAX_FILE + 1) != path.read_bytes():
                    raise ValueError("Source archive bytes differ from declared input")
        package.extractall(destination, filter="data")
    return destination / PREFIX


def planned_base(root):
    """State the base the archive was cut from, when this tree carries the plan."""
    try:
        plan = json.loads((Path(root) / ".release-plan.json").read_text())
    except (OSError, ValueError):
        return {}
    base = plan.get("base_version")
    return {BASE_ENV: base} if isinstance(base, str) and base else {}


def acceptance(root, archive):
    """Install shipped test dependencies and exercise the extracted source."""
    with tempfile.TemporaryDirectory(prefix="toolkit-source-") as temporary:
        work = Path(temporary)
        source = extract_verified(root, archive, work)
        subprocess.run([sys.executable, "-I", "-m", "venv", str(work / "venv")], check=True)
        python = work / "venv/bin/python"
        subprocess.run([
            str(python), "-I", "-m", "pip", "--isolated", "install", "--require-hashes",
            "--only-binary=:all:", "-r", str(source / ".github/requirements-generator.txt"),
            "-r", str(source / "tools/secret_control/requirements-github-lock.txt"),
        ], check=True)
        # The archive holds the released version, so the suite it runs is told the
        # authored base it was cut from rather than reading it out of a stamp.
        subprocess.run(
            [str(python), "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"],
            cwd=source, check=True, env={**os.environ, **planned_base(root)},
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pack = commands.add_parser("build")
    pack.add_argument("base")
    pack.add_argument("channel", choices=["nightly", "beta", "rc", "stable"])
    pack.add_argument("output", type=Path)
    verify = commands.add_parser("verify")
    verify.add_argument("archive", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if args.command == "build":
        print(build(root, args.output.resolve(), args.base, args.channel))
    else:
        acceptance(root, args.archive.resolve())


if __name__ == "__main__":
    main()
