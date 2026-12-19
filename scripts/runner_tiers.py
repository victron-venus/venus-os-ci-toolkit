"""The one place a rendered job names the tier it runs on.

Every rendered workflow used to choose its runner with a `CI_RUNNER_MODE` test
plus a hosted-label fallback. Two things were wrong with that. A mode test is not
a tier choice: it answers "may this repository use the private pool", and the
ladder already answers that from the labels that select the pool. And the
fallback named a hosted label outright, so a repository whose organisation cannot
start a hosted runner queued forever with nothing to fall back to.

This module resolves a job's runner from variables alone, in a fixed order:

1. `CI_RUNNER_PIN_<ROLE>` — a deliberate pin for this role in this repository.
2. The role's own label variable (`CI_RUNNER_RELEASE_LABELS`, `CI_METADATA_LABELS`,
   …), which is how a repository already says where that kind of work runs.
3. `CI_RUNNER_LABELS` — the private pool this repository opted into.
4. `CI_RUNNER_HOSTED_LABELS` — the labels the organisation's hosted tier means.
5. `ubuntu-latest`.

The `docker` role stops at step 4: the private worker carries no Docker daemon,
so a container job must never resolve onto the pool. The `macos` role keeps its
own platform in step 5, because no pool can serve it. The `metadata` role stops
at step 4 for the opposite reason: it serves gates and classifiers, which mostly
wait, and step 3 is the lane that serves work jobs. `runner_selection` puts the
control lane ahead of this chain for exactly those jobs.

Steps 1 and 3 name the private pool, so both are reachable only from a private
repository: standard runners are free and unlimited on a public one, and a public
repository that still carries the pool variable would otherwise pin its scopes and
scans onto the one machine the estate cannot spare. The role variable in step 2
stays unguarded because a public repository may mean any image by it.

Nothing here replaces the ladder. The ladder is the ordered attempt — a job per
tier, each one standing down when a tier ahead of it passed. This resolver is for
the jobs the ladder cannot carry and, as a last resort, it is what keeps a job
off a label that can never match.
"""

import json

# Measured on 2026-12-15 across the 26 selected victron-venus repositories: in one
# hour `ubuntu-latest` completed 31 jobs and left 72 queued, while `ubuntu-24.04`
# completed 8 and left 3. Both are GitHub-hosted; this default names the label
# with headroom rather than the moving one. It is a deliberate, dated choice, not
# a preference, and the chain keeps it overridable per repository for a suite
# that needs a newer toolchain.
DEFAULT = ["ubuntu-24.04"]
MACOS = ["macos-15-intel"]
HOSTED = ["ubuntu-24.04"]

# The hosted terms are the only ones in this file that spend money, so they are
# the only ones that read a lever. A public repository's standard runners are
# free and unmetered, so no budget variable may veto them. A private repository
# consults the allowance: while it is unspent hosted is available, and once it is
# spent the resolution continues past every hosted term to the self-hosted
# terminator, which is where a spent month must end.
#
# The three variables are exactly the three the ladder's own hosted tier reads,
# so a lever cannot mean one thing to the ladder and another to a job the ladder
# cannot carry. `CI_HOSTED_RUNNERS_ENABLED` is the account switch,
# `CI_RUNNER_HOSTED_BUDGET` the tier lever the publisher writes and
# `CI_HOSTED_BUDGET` the name the ladder carried before it.
HOSTED_UNSPENT = ("(github.event.repository.private != true || "
                  "(vars.CI_HOSTED_RUNNERS_ENABLED != 'false' && "
                  "vars.CI_RUNNER_HOSTED_BUDGET != 'exhausted' && "
                  "vars.CI_HOSTED_BUDGET != 'exhausted'))")

# Where a private repository with no lane of its own comes to rest once its
# allowance is spent. It is a refusal, not a target: no runner carries the label,
# so the job is unrunnable rather than billing minutes the account does not have,
# and the label states the reason in the run itself. It is the only dead label a
# resolver may render, and it is reachable only with the lever reading spent.
SPENT = '["hosted-budget-exhausted"]'

ROLES = {
    "ci": ("CI_RUNNER_CI_LABELS", True),
    # A metadata job is a gate or a classifier: it holds no toolchain, so it must
    # never take a slot on the pool that serves work jobs. A gate sitting on that
    # pool waits for a tier of its own run that needs the slot the gate holds, and
    # the pair never resolves (see the control lane in `runner_selection`).
    "metadata": ("CI_RUNNER_METADATA_LABELS", False),
    "release": ("CI_RUNNER_RELEASE_LABELS", True),
    "security": ("CI_RUNNER_SECURITY_LABELS", True),
    "automation": ("CI_RUNNER_AUTOMATION_LABELS", True),
    "docs": ("CI_RUNNER_DOCS_LABELS", True),
    "browser": ("CI_RUNNER_BROWSER_LABELS", True),
    "docker": ("CI_RUNNER_DOCKER_LABELS", False),
    "macos": ("CI_RUNNER_MACOS_LABELS", False),
    # The ladder's own hosted tier: the same source, so an organisation that
    # means something else by "hosted" changes it in one variable.
    "hosted": ("CI_RUNNER_HOSTED_LABELS", False),
    # The stuck-queue closer is the one job that unsticks everything else, so it
    # keeps its own labels and the run.cloud tier it already preferred.
    "closer": ("CI_CLOSER_LABELS", True),
}


def _variables(role: str) -> list[str]:
    try:
        role_variable, pool_eligible = ROLES[role]
    except KeyError:
        raise KeyError("unknown runner role %r; known roles are %s"
                       % (role, ", ".join(sorted(ROLES))))
    names = ["CI_RUNNER_PIN_" + role.upper(), role_variable]
    if role == "closer":
        names.append("CI_RUNNER_CLOUD_LABELS")
    if role == "metadata":
        # The organisation-wide metadata label predates this resolver and holds a
        # hosted label. It stays in the chain below the role variable, so setting
        # CI_RUNNER_METADATA_LABELS is what defeats it without touching a template.
        names.append("CI_METADATA_LABELS")
    if pool_eligible:
        names.append("CI_RUNNER_LABELS")
    if role not in ("macos", "hosted"):
        # A macOS job must never resolve onto a Linux label, so its chain ends at
        # its own default rather than at the organisation's hosted labels.
        names.append("CI_RUNNER_HOSTED_LABELS")
    return names


def chain(role: str, trusted: str | None = None) -> str:
    """The terms of a role's resolution, in order, without the JSON wrapper.

    `trusted` is the event boundary that guards the private pool: a fork pull
    request or an unknown event must not reach it. Without one the pool term is
    still present but ungated, which is only correct for a job the ladder has
    already bounded by its own event conditions.
    """
    role_variable, pool_eligible = ROLES[role]

    def guarded(term):
        """A term that names private infrastructure is reachable only from a
        trusted event. A fork pull request on a public repository must never be
        able to resolve onto hardware inside the LAN by setting a variable."""
        return "(%s && %s)" % (trusted, term) if trusted else term

    def private_only(term):
        """Standard runners are free and unlimited on a public repository, so the
        private pool is never the cheaper answer there and must never be the
        branch taken.

        A public repository that still carries the pool variable used to pin its
        scopes, its security scans and its contract checks onto the one machine
        the estate cannot spare: `4alvit/terraform-github-victron` queued two jobs
        for 34 minutes on a host it never needed while its free hosted minutes sat
        idle, and five of its seven pool jobs were work that same run had already
        done on `ubuntu-24.04`. The guard is written on the term rather than left
        to each repository to keep its variables tidy, so the disposition survives
        a variable nobody remembers setting.
        """
        return "(github.event.repository.private == true && %s)" % term

    terms = [guarded(private_only(
                 "(vars.CI_RUNNER_PIN_%s != '' && vars.CI_RUNNER_PIN_%s)"
                 % (role.upper(), role.upper()))),
             guarded("(vars.%s != '' && vars.%s)" % (role_variable, role_variable))]
    # The organisation-wide CI_METADATA_LABELS is deliberately absent: it holds a
    # hosted label with visibility "all", so it pinned every scope job to a runner
    # this fleet cannot start and nothing downstream could begin. A repository
    # that wants its metadata jobs somewhere else sets CI_RUNNER_METADATA_LABELS.
    if role == "closer":
        terms.append(guarded("(vars.CI_RUNNER_CLOUD_LABELS != '' && vars.CI_RUNNER_CLOUD_LABELS)"))
    if pool_eligible:
        terms.append(guarded(private_only(
            "(vars.CI_RUNNER_LABELS != '' && vars.CI_RUNNER_LABELS)")))
    if role != "macos":
        # The hosted term is the one that spends, so it is the one that reads the
        # allowance: a private repository whose month is spent falls past it to
        # the pool above and, with no pool, to the refusal below.
        terms.append("(%s && (vars.CI_RUNNER_HOSTED_LABELS != '' && vars.CI_RUNNER_HOSTED_LABELS))"
                     % HOSTED_UNSPENT)
    return " || ".join(terms)


def hosted_term(labels=None) -> str:
    """The hosted tier, guarded by the allowance, with a named refusal under it.

    A literal here was the whole defect: a repository whose mode was unset landed
    on `ubuntu-latest` whatever `CI_HOSTED_BUDGET` said, so removing the mode did
    not defer to the allowance, it armed billed minutes. The term now reads the
    same three levers the ladder's hosted rung reads, a public repository keeps
    its unmetered minutes under every one of them, and a private repository with
    nothing below hosted ends on a label that names the exhaustion.
    """
    return "(%s && '%s') || '%s'" % (
        HOSTED_UNSPENT, json.dumps(labels or DEFAULT), SPENT)


def resolver(role: str, indent: int = 4) -> str:
    """The `runs-on` line a rendered job of this role carries."""
    default = MACOS if role == "macos" else HOSTED if role == "hosted" else DEFAULT
    return "%sruns-on: ${{ fromJSON(%s || %s) }}" % (
        " " * indent, chain(role), hosted_term(default))


def role_for_line(line: str) -> str:
    """The role a rendered `runs-on` line belongs to, when it predates the resolver."""
    if "CI_RUNNER_MODE" not in line:
        return ""
    for role, (variable, _) in ROLES.items():
        if variable in line:
            return role
    return "ci"


def resolves(line: str, role: str) -> bool:
    """True when this line is exactly the resolver a rendered job of this role needs."""
    return line.strip() == resolver(role).strip()
