"""Offline regression tests for the BOT_PAT preflight."""

# pylint: disable=missing-function-docstring
import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from scripts import check_bot_pat


class _Response:
    """Minimal urlopen response with headers and a JSON body."""

    def __init__(self, body, scopes=None):
        self.status = 200
        self.headers = {}
        if scopes is not None:
            self.headers["X-OAuth-Scopes"] = scopes
        self._body = json.dumps(body).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _reply(identity, scopes=None, permissions=None):
    """Return an open_url replacement keyed by request path."""

    def opener(request, *, timeout):
        path = request.full_url.replace(check_bot_pat.API, "")
        if path == "/user":
            return _Response(identity, scopes)
        if path.startswith("/repos/"):
            return _Response({"permissions": permissions or {"push": True}})
        raise AssertionError(f"unexpected request {path}")

    return opener


class BotPatPreflight(unittest.TestCase):
    """Validate the preflight decisions without network access."""

    def run_preflight(self, token="fixture", scopes="repo, workflow", **kwargs):
        with patch.object(check_bot_pat, "open_url", _reply(
            {"login": "californiantiramisu"}, scopes, kwargs.get("permissions")
        )):
            return check_bot_pat.validate(token, "owner/repo")

    def test_valid_classic_token_passes(self):
        message = self.run_preflight()
        self.assertIn("classic scopes", message)
        self.assertIn("push access", message)

    def test_valid_fine_grained_token_passes(self):
        message = self.run_preflight(scopes=None)
        self.assertIn("fine-grained token", message)

    def test_missing_token_is_rejected(self):
        with self.assertRaisesRegex(check_bot_pat.PreflightError, "not set"):
            self.run_preflight(token="")

    def test_wrong_login_is_rejected(self):
        with patch.object(check_bot_pat, "open_url", _reply(
            {"login": "someone-else"}, "repo, workflow"
        )):
            with self.assertRaisesRegex(check_bot_pat.PreflightError, "expected"):
                check_bot_pat.validate("fixture", "owner/repo")

    def test_missing_workflow_scope_is_rejected(self):
        with self.assertRaisesRegex(check_bot_pat.PreflightError, "workflow"):
            self.run_preflight(scopes="repo")

    def test_missing_repository_scope_is_rejected(self):
        with self.assertRaisesRegex(check_bot_pat.PreflightError, "repo or public_repo"):
            self.run_preflight(scopes="workflow")

    def test_public_repo_scope_is_enough(self):
        message = self.run_preflight(scopes="public_repo, workflow")
        self.assertIn("classic scopes", message)

    def test_missing_push_permission_is_rejected(self):
        with self.assertRaisesRegex(check_bot_pat.PreflightError, "cannot push"):
            self.run_preflight(permissions={"push": False})

    def _http_error(self, code):
        return urllib.error.HTTPError(
            "https://api.github.com/user", code, "error", {}, io.BytesIO(b"")
        )

    def test_invalid_token_reports_401(self):
        with patch.object(check_bot_pat, "open_url", side_effect=self._http_error(401)):
            with self.assertRaisesRegex(check_bot_pat.PreflightError, "invalid, expired or revoked"):
                check_bot_pat.validate("fixture", "owner/repo")

    def test_forbidden_reports_403(self):
        with patch.object(check_bot_pat, "open_url", side_effect=self._http_error(403)):
            with self.assertRaisesRegex(check_bot_pat.PreflightError, "lacks permission"):
                check_bot_pat.validate("fixture", "owner/repo")

    def test_missing_repository_reports_404(self):
        with patch.object(check_bot_pat, "open_url", side_effect=self._http_error(404)):
            with self.assertRaisesRegex(check_bot_pat.PreflightError, "cannot see"):
                check_bot_pat.validate("fixture", "owner/repo")

    def test_main_returns_failure_and_prints_annotation(self):
        with patch.dict("os.environ", {"GITHUB_ACTIONS": "true"}, clear=False):
            with patch.object(check_bot_pat, "open_url", side_effect=self._http_error(401)):
                with patch("sys.stdout", new_callable=io.StringIO) as output:
                    status = check_bot_pat.main(["--repo", "owner/repo"])
        self.assertEqual(status, 1)
        self.assertIn("::error::", output.getvalue())


if __name__ == "__main__":
    unittest.main()
