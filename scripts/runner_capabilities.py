"""What each tier can actually serve, declared once for every workflow.

A tier is a claim about a machine, and a machine is not universal. A macOS suite
offered to a Linux-only pool lands elsewhere and fails there; an arm64 suite
offered to an amd64 pool fails the same way; a job that asks for more cores than
a provider's largest class queues or thrashes. None of those is a provider
outage, so none of them is something the ladder should discover by attempting the
tier — a tier that provably cannot run the job is skipped before it is offered.

This module is that declaration, and it is the only one. The ladder's per-tier
condition carries the expression this module renders, and `tests/
test_runner_capabilities.py` fails when the two disagree, so a fact changed here
reaches every workflow instead of being copied into each condition by hand.

Provenance, per tier, because a capability nobody can source is a guess:

* `github-hosted` — the ladder's hosted job requests `ubuntu-24.04`, so this tier
  serves Linux on x86-64 only, with a Docker daemon. Its size is the one ceiling
  that depends on something the provider does not put in a label: GitHub's
  standard class is 4 vCPU/16 GB on a public repository and 2 vCPU/8 GB on a
  private one. Rather than decline the ceiling, `PRIVATE_CLASS` declares the
  private one beside the public one and the rendered condition carries both,
  because the workflow knows the repository's visibility at run time
  (`github.event.repository.private`). Refusing only above the private class
  instead would leave a private repository's 4-core job offered to a 2-core
  machine — the exact defect this table exists to stop, one rung earlier.
* `blacksmith` — organisation-scoped, and the fleet's label is
  `blacksmith-4vcpu-ubuntu-2604`: Linux on x86-64, 4 vCPU. Blacksmith publishes
  macOS and arm64 offerings, but this fleet has never qualified either, so they
  are not declared; memory is likewise unproven and carries no ceiling.
* `sengi` — `sengi-basic|premium-{2,4,8}-ubuntu-2404`: Linux on x86-64, 8, 16 and
  32 GB at 2, 4 and 8 vCPU, with a Docker daemon. sengi serves no other operating
  system or architecture on any label it publishes. The ceiling is its **lit**
  label, `sengi-basic-4-ubuntu-2404`: 4 vCPU and 16 GiB.
* `ubicloud` — `ubicloud-standard-{2,4,8,16,30}` and their `-arm` variants: Linux
  on x86-64 and, at the `-arm` labels, arm64; 8 to 120 GB; Docker daemon. The
  ceiling is its **lit** label, `ubicloud-standard-4`: 4 vCPU and 16 GiB.
* `runcloud` — Linux, x86-64 and arm64 (the fleet runs `runcloud-standard-4` and
  the arm64 lane `runcloud-arm64-h7`), Docker daemon. Size classes are unproven
  here, so no ceiling is declared.
* `self-hosted` — the private pool is Linux on x86-64 with no Docker daemon on
  the per-job broker, which is what `docs/RUNNER_SMOKE.md` measures from inside a
  job. Its capacity is 4 cores and 6 GiB, measured on the nuc (HOME-79), not
  published by a vendor. The arm64 lane is a separate ARC scale set, so this tier
  as configured here is x86-64 only. Its image carries no Clang: the recipe
  installs `build-essential` and `cmake`, so `c++` is g++, and `clang++` is
  absent — measured in `victron-venus/esphome-jbd-bms-mqtt` run 50444928739,
  where the suite resolved `c++` and found no `clang++` on this tier after
  passing on `github-hosted`.

**A tool a tier's image lacks is a fact of the same kind as a missing daemon**,
and it is declared the same way. `MISSING_TOOLS` names only an absence somebody
has a record for: a tier that declares nothing there is still offered the job,
because an unmeasured absence is not an absence, and the attempt is where the
fact gets measured. A suite states the host tools it needs on `platform-tools`;
a tier whose image is measured not to carry one is skipped before it is offered
the work, instead of running the suite and reddening the repository for a tool
that machine never had.

**A size ceiling is a claim about the lane, not about the provider's catalogue.**
A provider's largest class is a machine nobody has asked for, so a ceiling taken
from it says yes to a job the lane will never serve: `platform-cores: 8` used to
pass the sengi and Ubicloud gates and land on the 4-vCPU machine those tiers
actually light. `LIT_LABELS` is what each tier's own variables deliver, measured
from every organisation's `CI_RUNNER_<TIER>_LABELS` (visibility `all`, read
2026-12-16) and observed on a runner job, and the ceilings are derived from it.
Lighting a bigger label is a change to this table in the same commit.
"""

TIERS = ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud", "self-hosted")

# The label each tier's ladder job is placed by, the cores it serves and its
# memory where the class publishes one. This is the lane, not the catalogue: a
# tier whose lit label names no size (run.cloud's `runcloud-arm64-h7` is a host
# name) declares none. `github-hosted` is the one lane whose class the label does
# not fix — `ubuntu-24.04` names an image, and the machine behind it depends on
# the repository's visibility — so its public class is here and the private one
# is in `PRIVATE_CLASS`.
LIT_LABELS = {
    "github-hosted": (("ubuntu-24.04", 4, 16),),
    "blacksmith": (("blacksmith-4vcpu-ubuntu-2604", 4, None),),
    # sengi's classes are 8, 16 and 32 GiB at 2, 4 and 8 vCPU, so its lit label is
    # 16 GiB; Ubicloud's x64 classes are the same ratio, 16 GiB at 4 vCPU.
    "sengi": (("sengi-basic-4-ubuntu-2404", 4, 16),),
    "ubicloud": (("ubicloud-standard-4", 4, 16),),
}


# The class a tier serves on a private repository, where that differs from the
# one its label names. Only the hosted lane has two: the same `ubuntu-24.04`
# request is answered by 4 vCPU / 16 GiB machine on a public repository and by a
# 2 vCPU / 8 GiB one on a private repository, and a ceiling that ignored the
# difference would offer a private job a machine GitHub will not give it.
PRIVATE_CLASS = {"github-hosted": (2, 8)}

# The host tools a tier's image is measured not to carry, and nothing else. This
# is an absence with a record behind it, never an inventory: a tier whose image
# nobody has measured is offered the job, because a guess of absence would refuse
# work that machine can run. The private pool's recipe installs `build-essential`,
# so g++ answers `c++`, and carries no Clang: `victron-venus/esphome-jbd-bms-mqtt`
# run 50444928739 found `c++` and no `clang++` on this tier and passed on
# `github-hosted`, which is the measurement this entry records.
MISSING_TOOLS = {
    "self-hosted": ("clang", "clang++"),
}


def _sized(tier, capability):
    """The tier's capability with its size ceiling taken from its lit labels."""
    lit = LIT_LABELS.get(tier)
    if not lit:
        return capability
    sizes = [entry[2] for entry in lit]
    capability["cores"] = max(entry[1] for entry in lit)
    if all(sizes):
        capability["memory_gb"] = max(sizes)
    return capability


def _tooled(tier, capability):
    """The tier's capability with the tools its image is measured not to carry."""
    missing = MISSING_TOOLS.get(tier)
    if missing:
        capability["missing_tools"] = missing
    return capability


CAPABILITIES = {
    "github-hosted": _tooled("github-hosted", _sized("github-hosted",
                            {"os": ("linux",), "arches": ("x64",), "docker": True})),
    "blacksmith": _tooled("blacksmith", _sized("blacksmith",
                         {"os": ("linux",), "arches": ("x64",), "docker": True})),
    "sengi": _tooled("sengi", _sized("sengi",
                     {"os": ("linux",), "arches": ("x64",), "docker": True})),
    "ubicloud": _tooled("ubicloud", _sized("ubicloud",
                       {"os": ("linux",), "arches": ("x64", "arm64"), "docker": True})),
    "runcloud": _tooled("runcloud", _sized("runcloud",
                       {"os": ("linux",), "arches": ("x64", "arm64"), "docker": True})),
    "self-hosted": _tooled("self-hosted",
                           {"os": ("linux",), "arches": ("x64",), "docker": False,
                            "cores": 4, "memory_gb": 6}),
}

# The inputs a caller states, and what an unstated one means. A private pool with
# no daemon is the only default that is a refusal rather than an assumption: the
# ladder already refuses a Docker suite on that lane by measurement.
DEFAULTS = {"os": "linux", "arch": "x64", "cores": 0, "memory_gb": 0, "docker": False,
            "tools": ()}


def tools_needed(tools):
    """The host tools a caller needs, from the comma-separated form the ladder carries."""
    if isinstance(tools, str):
        tools = tools.split(",")
    return tuple(sorted({tool.strip() for tool in tools if tool.strip()}))


def requirement(os_name=None, arch=None, cores=0, memory_gb=0, docker=False,
                tools=()):
    """The platform a caller needs, from one place, with the defaults applied."""
    return {"os": (os_name or DEFAULTS["os"]).strip().lower(),
            "arch": (arch or DEFAULTS["arch"]).strip().lower(),
            "cores": int(cores or 0),
            "memory_gb": int(memory_gb or 0),
            "docker": bool(docker),
            "tools": tools_needed(tools)}


def sized(tier, private=None):
    """The size class this tier serves, for the visibility the job actually has.

    `private` is `github.event.repository.private` — None when the caller does not
    know it yet, which reads as the public class because that is the larger one
    and the rendered condition, not this function, is what decides at run time.
    """
    capability = CAPABILITIES[tier]
    cores, memory = capability.get("cores"), capability.get("memory_gb")
    if private and tier in PRIVATE_CLASS:
        cores, memory = PRIVATE_CLASS[tier]
    return cores, memory


def allows(tier, needed, private=None):
    """Whether this tier can serve that requirement, from the declared facts."""
    capability = CAPABILITIES[tier]
    if needed["os"] not in capability["os"]:
        return False
    if needed["arch"] not in capability["arches"]:
        return False
    if needed["docker"] and not capability["docker"]:
        return False
    # A declared absence is a refusal; an undeclared tool is not. Only a tool
    # somebody measured as missing on this image refuses the job.
    if any(tool in capability.get("missing_tools", ()) for tool in needed["tools"]):
        return False
    # An undeclared ceiling is not a ceiling of zero: a provider whose classes
    # nobody has recorded is still attempted, and the attempt is where the fact
    # gets measured.
    cores, memory = sized(tier, private)
    if needed["cores"] and cores and needed["cores"] > cores:
        return False
    if needed["memory_gb"] and memory and needed["memory_gb"] > memory:
        return False
    return True


def serves(tier, private=None):
    """What this tier actually serves, in the words a refusal quotes.

    A refusal that names only the requirement is a refusal nobody can act on: the
    reader has to know which machine the lane lights and what it cannot meet. The
    sentence covers the platform, then the size class — the lit label where there
    is one, the measured class where the fleet measured it, and nothing where the
    tier has never published a size at all. A tier whose class depends on the
    repository's visibility states both, and which one the answer used when the
    caller knows it.
    """
    capability = CAPABILITIES[tier]
    parts = ["%s serves %s on %s%s" % (tier, "/".join(capability["os"]),
                                       "/".join(capability["arches"]),
                                       " with a Docker daemon" if capability["docker"]
                                       else " with no Docker daemon")]
    lit = LIT_LABELS.get(tier)
    private_class = PRIVATE_CLASS.get(tier)
    if lit and private_class:
        label, cores, memory = lit[0]
        parts.append("its lit label %s serves %d cores / %d GiB on a public repository"
                     " and %d cores / %d GiB on a private one"
                     % (label, cores, memory, private_class[0], private_class[1]))
    elif lit:
        parts.append("its lit %s %s" % ("labels" if len(lit) > 1 else "label",
                                        ", ".join("%s serves %d cores%s"
                                                  % (label, cores,
                                                     "" if memory is None
                                                     else " / %d GiB" % memory)
                                                  for label, cores, memory in lit)))
    elif "cores" in capability:
        parts.append("its measured class serves %d cores%s"
                     % (capability["cores"],
                        "" if "memory_gb" not in capability
                        else " / %d GiB" % capability["memory_gb"]))
    if capability.get("missing_tools"):
        parts.append("its image carries no %s"
                     % " or ".join(capability["missing_tools"]))
    return "; ".join(parts)


def refuses(tier, needed, private=None):
    """The reason this tier cannot serve the requirement, or '' when it can."""
    capability = CAPABILITIES[tier]
    if needed["os"] not in capability["os"]:
        return "the job needs %s, and %s" % (needed["os"], serves(tier, private))
    if needed["arch"] not in capability["arches"]:
        return "the job needs %s, and %s" % (needed["arch"], serves(tier, private))
    if needed["docker"] and not capability["docker"]:
        return "the job needs a Docker daemon, and %s" % serves(tier, private)
    for tool in needed["tools"]:
        if tool in capability.get("missing_tools", ()):
            return "the job needs %s, and %s" % (tool, serves(tier, private))
    cores, memory = sized(tier, private)
    if needed["cores"] and cores and needed["cores"] > cores:
        return "the job asks for %d cores, and %s" % (needed["cores"], serves(tier, private))
    if needed["memory_gb"] and memory and needed["memory_gb"] > memory:
        return "the job asks for %d GiB, and %s" % (needed["memory_gb"], serves(tier, private))
    return ""


def expression(tier):
    """The `if:` term this tier's capability adds, as GitHub evaluates it.

    Written as one expression rather than a table lookup because a job's
    condition is evaluated before any step runs: this is the only place the
    decision can be made without creating the job at all.
    """
    capability = CAPABILITIES[tier]
    terms = ["contains(fromJSON('%s'), inputs.platform-os)"
             % _json_list(capability["os"]),
             "contains(fromJSON('%s'), inputs.platform-arch)"
             % _json_list(capability["arches"])]
    private_class = PRIVATE_CLASS.get(tier)
    if private_class:
        # The lane serves two classes and the repository decides which: the
        # condition carries both rather than the larger one alone, because a
        # public-only ceiling offers a private job a machine GitHub will not give
        # it — the same defect one rung up.
        cores, memory = capability["cores"], capability["memory_gb"]
        terms.append("((github.event.repository.private != true"
                     " && inputs.platform-cores <= %d && inputs.platform-memory-gb <= %d)"
                     " || (github.event.repository.private == true"
                     " && inputs.platform-cores <= %d && inputs.platform-memory-gb <= %d))"
                     % (cores, memory, private_class[0], private_class[1]))
    elif "cores" in capability:
        terms.append("inputs.platform-cores <= %d" % capability["cores"])
        if "memory_gb" in capability:
            terms.append("inputs.platform-memory-gb <= %d" % capability["memory_gb"])
    if not capability["docker"]:
        # A tier that publishes a daemon serves both kinds of suite, so its
        # capability adds nothing there; a tier without one refuses a suite that
        # needs it before the job is created.
        terms.append("!inputs.platform-docker")
    for tool in capability.get("missing_tools", ()):
        # The same rule for a tool: the suite states the host tools it needs as a
        # comma-separated list, and a tier whose image is measured not to carry
        # one stands down before the job exists. The commas anchor the match, so
        # `clang` never matches `clang++` and a substring is never a requirement.
        terms.append("!contains(format(',{0},', inputs.platform-tools), ',%s,')" % tool)
    return "(%s)" % " && ".join(terms)


def _json_list(values):
    """A JSON array for `fromJSON`, in the compact form GitHub matches exactly."""
    return "[" + ",".join('"%s"' % value for value in values) + "]"
