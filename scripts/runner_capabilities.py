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
  serves Linux on x86-64 only, with a Docker daemon. No size ceiling is declared:
  GitHub's standard class is 4 vCPU/16 GB on a public repository and 2 vCPU/7 GB
  on a private one for the current plan, and a ceiling that depends on visibility
  would either refuse a job a public repository can run or offer one a private
  runner cannot. Unproven for this fleet, so not declared.
* `blacksmith` — organisation-scoped, and the fleet's label is
  `blacksmith-4vcpu-ubuntu-2604`: Linux on x86-64, 4 vCPU. Blacksmith publishes
  macOS and arm64 offerings, but this fleet has never qualified either, so they
  are not declared; memory is likewise unproven and carries no ceiling.
* `sengi` — `sengi-basic|premium-{2,4,8}-ubuntu-2404`: Linux on x86-64, 8, 16 and
  32 GB at 2, 4 and 8 vCPU, with a Docker daemon. sengi serves no other operating
  system or architecture on any label it publishes.
* `ubicloud` — `ubicloud-standard-{2,4,8,16,30}` and their `-arm` variants: Linux
  on x86-64 and, at the `-arm` labels, arm64; 8 to 120 GB; Docker daemon.
* `runcloud` — Linux, x86-64 and arm64 (the fleet runs `runcloud-standard-4` and
  the arm64 lane `runcloud-arm64-h7`), Docker daemon. Size classes are unproven
  here, so no ceiling is declared.
* `self-hosted` — the private pool is Linux on x86-64 with no Docker daemon on
  the per-job broker, which is what `docs/RUNNER_SMOKE.md` measures from inside a
  job. Its capacity is 4 cores and 6 GiB, measured on the nuc (HOME-79), not
  published by a vendor. The arm64 lane is a separate ARC scale set, so this tier
  as configured here is x86-64 only.
"""

TIERS = ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud", "self-hosted")

CAPABILITIES = {
    "github-hosted": {"os": ("linux",), "arches": ("x64",), "docker": True},
    "blacksmith": {"os": ("linux",), "arches": ("x64",), "docker": True, "cores": 4},
    "sengi": {"os": ("linux",), "arches": ("x64",), "docker": True,
              "cores": 8, "memory_gb": 32},
    "ubicloud": {"os": ("linux",), "arches": ("x64", "arm64"), "docker": True,
                 "cores": 30, "memory_gb": 120},
    "runcloud": {"os": ("linux",), "arches": ("x64", "arm64"), "docker": True},
    "self-hosted": {"os": ("linux",), "arches": ("x64",), "docker": False,
                    "cores": 4, "memory_gb": 6},
}

# The inputs a caller states, and what an unstated one means. A private pool with
# no daemon is the only default that is a refusal rather than an assumption: the
# ladder already refuses a Docker suite on that lane by measurement.
DEFAULTS = {"os": "linux", "arch": "x64", "cores": 0, "memory_gb": 0, "docker": False}


def requirement(os_name=None, arch=None, cores=0, memory_gb=0, docker=False):
    """The platform a caller needs, from one place, with the defaults applied."""
    return {"os": (os_name or DEFAULTS["os"]).strip().lower(),
            "arch": (arch or DEFAULTS["arch"]).strip().lower(),
            "cores": int(cores or 0),
            "memory_gb": int(memory_gb or 0),
            "docker": bool(docker)}


def allows(tier, needed):
    """Whether this tier can serve that requirement, from the declared facts."""
    capability = CAPABILITIES[tier]
    if needed["os"] not in capability["os"]:
        return False
    if needed["arch"] not in capability["arches"]:
        return False
    if needed["docker"] and not capability["docker"]:
        return False
    # An undeclared ceiling is not a ceiling of zero: a provider whose classes
    # nobody has recorded is still attempted, and the attempt is where the fact
    # gets measured.
    if needed["cores"] and "cores" in capability and needed["cores"] > capability["cores"]:
        return False
    if (needed["memory_gb"] and "memory_gb" in capability
            and needed["memory_gb"] > capability["memory_gb"]):
        return False
    return True


def refuses(tier, needed):
    """The reason this tier cannot serve the requirement, or '' when it can."""
    capability = CAPABILITIES[tier]
    if needed["os"] not in capability["os"]:
        return "the tier serves %s, not %s" % ("/".join(capability["os"]), needed["os"])
    if needed["arch"] not in capability["arches"]:
        return "the tier serves %s, not %s" % ("/".join(capability["arches"]), needed["arch"])
    if needed["docker"] and not capability["docker"]:
        return "the tier publishes no Docker daemon"
    if needed["cores"] and "cores" in capability and needed["cores"] > capability["cores"]:
        return "the job asks for %d cores and the tier's largest declared class is %d" % (
            needed["cores"], capability["cores"])
    if (needed["memory_gb"] and "memory_gb" in capability
            and needed["memory_gb"] > capability["memory_gb"]):
        return "the job asks for %d GiB and the tier's largest declared class is %d" % (
            needed["memory_gb"], capability["memory_gb"])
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
    if "cores" in capability:
        terms.append("inputs.platform-cores <= %d" % capability["cores"])
    if "memory_gb" in capability:
        terms.append("inputs.platform-memory-gb <= %d" % capability["memory_gb"])
    if not capability["docker"]:
        # A tier that publishes a daemon serves both kinds of suite, so its
        # capability adds nothing there; a tier without one refuses a suite that
        # needs it before the job is created.
        terms.append("!inputs.platform-docker")
    return "(%s)" % " && ".join(terms)


def _json_list(values):
    """A JSON array for `fromJSON`, in the compact form GitHub matches exactly."""
    return "[" + ",".join('"%s"' % value for value in values) + "]"
