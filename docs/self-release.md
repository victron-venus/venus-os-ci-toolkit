# Toolkit source candidates

The toolkit's source distribution contains its reusable workflows, actions,
Python command-line tools, contract fixtures and documentation. `SOURCE_VERSION`
identifies this distribution independently of consumer workflow references.
Consumers continue to use reviewed, immutable commits; downloading a source
candidate does not update a consumer or install an action into GitHub.

## Use the source distribution

Download the candidate's source tarball and `SHA256SUMS` from the same release,
check the archive hash, and extract it into a new directory. The Python tools
require Python 3.12 or newer. Create an environment and install the included
generator and secret-adapter test dependencies before running the contracts:

The release process supervisor has a narrower runtime matrix: Linux requires
Python 3.12 or newer, while macOS requires Python 3.13 or newer because
`waitid(WNOWAIT)` is unavailable on macOS Python 3.12. See the [verified GitHub
CLI and supervisor profile](release-github-cli.md#qualified-github-cli-for-release-operations).

```sh
cd venus-os-ci-toolkit
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: \
  -r .github/requirements-generator.txt \
  -r tools/secret_control/requirements-github-lock.txt
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
```

Some contract fixtures also invoke Git, OpenSSH, the GitHub CLI, Go, Node or uv.
The required repository CI supplies these tools and exercises the supported
platform matrix. A local run that skips an unavailable-tool test is not evidence
that that external-tool integration passed. Source archive acceptance installs
Python dependencies in a fresh temporary environment and uses the CI toolchain.

The source archive is not a Python wheel and is not installed with `pip install
venus-os-ci-toolkit`. Invoke its documented scripts from the extracted tree, or
adopt workflows using an independently reviewed immutable GitHub commit.

## Candidate acceptance

The source package uses an explicit file inventory. Packaging refuses untracked,
missing or symlinked inputs and writes a deterministic archive with normalized
ownership and timestamps while preserving executable bits. Acceptance checks the
exact member inventory, bytes and modes, extracts into a temporary directory,
installs the shipped hash-locked Python test dependencies and runs the existing
contract suite against that extracted source. Existing repository CI remains
required, including the Go, Python, Node, Terraform and security adapters.

An extracted archive is not a checkout, so the packager states the revision it
built from as `SOURCE_REVISION` beside `SOURCE_VERSION` in the same archive. A
render taken inside an unpacked archive records that revision rather than
refusing to record at all, which is what keeps a consumer render possible in the
shape a consumer actually unpacks; acceptance compares the stated revision with
the commit of the checkout that produced the archive, so an archive cannot name
a commit other than the one it was built at, and a checkout that cannot name its
own commit is not packaged.

### Running candidate acceptance without network access

`python3 scripts/toolkit_source.py verify <archive>` performs the acceptance run
itself, and it has one step that reaches the network: it creates a fresh
temporary environment and `pip install --require-hashes --only-binary=:all:` the
two lock files into it. Only the third step touches the outcome — the shipped
suite is started as `<venv>/bin/python -m unittest discover -s tests` with the
caller's `PATH`, which is why a dependency that is installed but not on `PATH`
reads as a failing check rather than as a missing one.

On a machine that may not reach PyPI, serve those wheels from a local wheelhouse.
The pinned set is twelve pure-Python or manylinux/macOS wheels and nothing else;
`pip download` resolves exactly what the locks name, so the wheelhouse carries
the same bytes CI installs:

```sh
python3 -m pip download --require-hashes --only-binary=:all: \
  -r .github/requirements-generator.txt \
  -r tools/secret_control/requirements-github-lock.txt \
  -d wheelhouse
```

```sh
PIP_NO_INDEX=1 PIP_FIND_LINKS="$PWD/wheelhouse" \
  python3 scripts/toolkit_source.py build 3.0.0 beta ../../release-dist
PIP_NO_INDEX=1 PIP_FIND_LINKS="$PWD/wheelhouse" \
  python3 scripts/toolkit_source.py verify ../../release-dist/venus-os-ci-toolkit-*.tar.gz
```

The acceptance step starts pip with `--isolated`, and `--isolated` still honours
the `PIP_*` environment variables, so the install comes from the wheelhouse
without a flag or a code change. The interpreter running the step must satisfy
the platform matrix above: 3.12 or newer on Linux, 3.13 or newer on macOS.

A pre-built environment with the locks already installed proves the suite passes
against this tree, which is a weaker claim: it does not prove the locks install.
Use it for iteration, and the wheelhouse for acceptance.

## RC-only parser campaign

The RC-only Linux Atheris campaign covers two owned, side-effect-free boundaries:

- OCI metadata: strict JSON object parsing and tar member name normalization in
  `scripts/merge_oci_archives.py`. Assertions cover deterministic parsing,
  supported JSON round trips, confinement and idempotent name normalization.
- Version policy: real path/field/value/ecosystem selectors in
  `scripts/version_plan.py`, deterministic plan construction, unchanged policy
  inputs and rejection of a changed source SHA during plan verification.

Each target receives at most 4 KiB per input and runs for 60 seconds. The seeded
inputs are synthetic. Callbacks do not open archives, extract files, invoke
commands, contact GitHub or publish releases. This exercises the actual shared
parsers, not replacement implementations. Full archive and publication behavior
remains covered separately by the existing contract fixtures and required CI.

A beta verifies source packaging and existing checks. An RC additionally requires
the bounded campaign report bound to that exact source, workflow run and attempt.
The release manifest records source and artifact identities, version receipts
and asset hashes. These checks qualify the named source candidate; they do not
prove every consumer configuration or grant approval to deploy software.

Release reruns also verify successful job and step timestamps against the exact
attempt start. GitHub can clone a prior successful job into a newer attempt with
a new job ID and attempt number while keeping its original execution times.
Those metadata fields alone do not prove a fresh validation.

After a terminal infrastructure failure, retain that attempt's diagnostics and
inspect existing tags, releases and assets, and check for another active release
run. If publication has not started and the allocator and release policy permit
reuse, use **Re-run all jobs** at the unchanged source so package receipts and
the RC fuzz report belong to one attempt. Follow the [publication-phase retry rules](VERSIONING.md#package-identity-across-reruns)
when publication has started or its result is uncertain. Older evidence cannot
fill gaps; [consumer browser qualification](BROWSER_COMPATIBILITY.md)
also requires a complete current attempt.
