#!/usr/bin/env python3
"""Fail closed when BOT_PAT cannot act as the automation bot.

Read-only preflight for the organization ``BOT_PAT`` secret. It validates the
token, its classic OAuth scopes and its push permission on the target
repository, so a revoked or under-scoped token fails with an actionable message
instead of an HTTP 401 in the middle of a merge. It never prints the token and
performs no writes.

Run it locally before a merge or from the scheduled ``BOT_PAT preflight``
workflow. Rotation steps are in ``docs/BOT_PAT_ROTATION.md``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from urllib.parse import quote

if __package__:
    from .tls_profile import open_url
else:
    from tls_profile import open_url

API = "https://api.github.com"
DEFAULT_LOGIN = "californiantiramisu"
REQUIRED_SCOPES = ("workflow",)
REPO_SCOPES = ("repo", "public_repo")
ROTATION_DOC = "docs/BOT_PAT_ROTATION.md"


class PreflightError(RuntimeError):
    """A BOT_PAT configuration failure with an actionable message."""


def _request(token, path, timeout=30):
    """Return (status, headers, body) for one read-only API call."""
    request = urllib.request.Request(
        API + path,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "venus-os-ci-toolkit-bot-pat-preflight",
        },
    )
    try:
        with open_url(request, timeout=timeout) as response:
            return response.status, dict(response.headers), json.loads(response.read())
    except urllib.error.HTTPError as error:
        if error.code == 401:
            raise PreflightError(
                "BOT_PAT is invalid, expired or revoked (HTTP 401). "
                f"Rotate the secret as described in {ROTATION_DOC}."
            ) from error
        if error.code == 403:
            raise PreflightError(
                "BOT_PAT is valid but lacks permission for this request (HTTP 403). "
                "Check its scopes and the bot's repository access; "
                f"see {ROTATION_DOC}."
            ) from error
        if error.code == 404:
            raise PreflightError(
                "BOT_PAT cannot see the requested repository (HTTP 404). "
                "Check the repository name and the bot's access; "
                f"see {ROTATION_DOC}."
            ) from error
        raise PreflightError(
            f"BOT_PAT preflight failed with HTTP {error.code}."
        ) from error
    except urllib.error.URLError as error:
        raise PreflightError(
            f"BOT_PAT preflight could not reach the GitHub API: {error.reason}."
        ) from error


def classic_scopes(header):
    """Return the classic OAuth scopes, or None for a fine-grained token."""
    if not header:
        return None
    return {scope.strip() for scope in header.split(",") if scope.strip()}


def validate(token, repository, expected_login=DEFAULT_LOGIN):
    """Return a short success message or raise PreflightError."""
    if not token:
        raise PreflightError(
            "BOT_PAT is not set. Add the organization secret and expose it to "
            f"this workflow; see {ROTATION_DOC}."
        )
    _, headers, identity = _request(token, "/user")
    login = identity.get("login") if isinstance(identity, dict) else None
    if login != expected_login:
        raise PreflightError(
            f"BOT_PAT authenticates as {login!r}, expected {expected_login!r}. "
            "Issue the token while signed in as the automation bot; "
            f"see {ROTATION_DOC}."
        )
    scopes = classic_scopes(headers.get("X-OAuth-Scopes"))
    if scopes is not None:
        missing = [scope for scope in REQUIRED_SCOPES if scope not in scopes]
        if not any(scope in scopes for scope in REPO_SCOPES):
            missing.append(" or ".join(REPO_SCOPES))
        if missing:
            raise PreflightError(
                "BOT_PAT is missing required classic scopes: "
                + ", ".join(missing)
                + f". Reissue the token with them; see {ROTATION_DOC}."
            )
    _, _, repository_body = _request(token, f"/repos/{quote(repository)}")
    permissions = (
        repository_body.get("permissions")
        if isinstance(repository_body, dict)
        else None
    )
    if not isinstance(permissions, dict) or permissions.get("push") is not True:
        raise PreflightError(
            f"BOT_PAT cannot push to {repository!r}. Grant the bot write access; "
            f"see {ROTATION_DOC}."
        )
    kind = "classic scopes" if scopes is not None else "fine-grained token"
    return (
        f"BOT_PAT is valid for {login} ({kind}) with push access to {repository}."
    )


def main(argv=None):
    """Run the preflight and return an exit status."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", ""),
        help="Repository as owner/name (default: GITHUB_REPOSITORY)",
    )
    parser.add_argument(
        "--login",
        default=DEFAULT_LOGIN,
        help=f"Expected bot login (default: {DEFAULT_LOGIN})",
    )
    parser.add_argument(
        "--token-env",
        default="BOT_PAT",
        help="Environment variable holding the token (default: BOT_PAT)",
    )
    args = parser.parse_args(argv)
    if not args.repo or "/" not in args.repo:
        parser.error("--repo or GITHUB_REPOSITORY must name owner/name")
    try:
        message = validate(os.environ.get(args.token_env, ""), args.repo, args.login)
    except PreflightError as error:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::error::{error}")
        else:
            print(str(error), file=sys.stderr)
        return 1
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
