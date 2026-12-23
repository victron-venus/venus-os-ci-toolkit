# Repository management with Terraform

Using the toolkit's workflows does not require a Terraform import. Start with
the [consumer guide](docs/CONSUMER_GUIDE.md) to configure CI for your project.

The GitHub repository itself is declared in
[terraform-github-victron](https://github.com/4alvit/terraform-github-victron).
Repository settings and Terraform state maintenance belong in that management
repository, rather than in a toolkit checkout.

For maintainers investigating an unmanaged or migrated repository:

1. Follow the management repository's backend and recovery instructions before
   inspecting state. An empty or unavailable backend is not evidence that an
   existing repository needs importing.
2. Check the current resource definition in its `main.tf`. The toolkit is already
   declared under the `venus_os_ci_toolkit` key of `module.repos`.
3. Compare the configuration with the selected state. The module resource address
   is `module.repos["venus_os_ci_toolkit"].github_repository.this`.
4. If state still uses an older address, follow that repository's
   [state migration guide](https://github.com/4alvit/terraform-github-victron/blob/main/STATE_MIGRATION.md).
   Review the resulting plan before applying any management changes.

The former `github_repository.venus_os_ci_toolkit` address referred to the old
configuration. This file no longer presents that one-time import note as a
pending setup step.

## Actions event policies (not in the provider)

A `pull_request_target` caller in a public repository starts only where an Actions event policy
allows that event: GitHub began refusing the trigger there on 2026-12-02, and a refused run is a
`startup_failure` with no job and no log, so nothing in a repository's own files can report it.

There is **no Terraform resource for it** in `integrations/github` 6.13.0 — the strings
`restrict_action_events` and `allowed_events` appear nowhere in the provider binary, and
`github_actions_repository_permissions` covers `allowed_actions` and `sha_pinning_required` only.
Until the provider carries one, the toolkit's convergence wave is the writer:
`scripts/converge_toolkit_pins.py` reads `GET /repos/{owner}/{repo}/actions/policies` for every
public tree whose callers name the event, creates the policy when the tree has none, extends one
that misses a caller, and reports what it changed. The call is idempotent, so a later import into
Terraform starts from the state the wave leaves behind.

The first such policy was created by hand, before the writer existed, and is reconciled by the wave
from then on:

| repository | policy id | scope | events |
| --- | --- | --- | --- |
| `4alvit/github-deploy-webhook` | `38831` | `.github/workflows/auto-approve.yml`, `.github/workflows/auto-merge.yml` | `pull_request_target` |

Revert one with `DELETE /repos/{owner}/{repo}/actions/policies/{id}`; read the current set with
`GET /repos/{owner}/{repo}/actions/policies` at `X-GitHub-Api-Version: 2026-03-10`, the version the
endpoint was introduced in.
