"""A publication that fails before its release object exists must not spend the version.

Every test here starts from the estate's own evidence: five tags with no release
behind them, left by runs whose jobs are outside GitHub's retention. The state is
reproducible offline because the defect is an ordering in `_publish_prepared`, not
an environment, and each case below fails the transaction at one of the shapes
that happened and then asks whether that version may publish again.
"""

import argparse
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import test_release_control as legacy  # noqa: E402

# The legacy contract suite loads the engine through importlib; bind the fake and
# the engine to one module identity so `GitHubError` means the same class.
rc = legacy.rc

REPO = legacy.REPO
SHA = legacy.SHA
RC_TAG = legacy.RC_TAG
STABLE = "v1.2.3"
OTHER = "b" * 40


class StrandTests(unittest.TestCase):
    """One failed attempt must leave the version free to publish again."""

    def setUp(self):
        # pylint: disable-next=consider-using-with
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.event = self.directory / "event.json"
        self.event.write_text(json.dumps({"inputs": {"channel": "stable"}}))
        environment = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_RUN_ID": "99",
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW_REF": f"{REPO}/{rc.WORKFLOW}@refs/heads/main",
            "GITHUB_EVENT_PATH": str(self.event),
        }
        self.enterContext(patch.dict(os.environ, environment))
        self.enterContext(patch.object(rc, "checked_out_sha", return_value=SHA))
        self.gh = legacy.FakeGitHub()
        self.enterContext(patch.object(rc, "GitHub", return_value=self.gh))
        self.args = argparse.Namespace(repo=REPO, rc=RC_TAG, run_id="99")

    def stable(self):
        return [release for release in self.gh.releases.values()
                if release["tag_name"] == STABLE]

    def fail_upload_of(self, name):
        """Refuse one asset upload, after the attachments before it landed."""
        upload = self.gh.upload

        def upload_then_fail(tag, path, *, release_id):
            if path.name == name:
                raise rc.GitHubError("HTTP 500: asset upload refused")
            return upload(tag, path, release_id=release_id)

        return patch.object(self.gh, "upload", side_effect=upload_then_fail)

    def test_refused_upload_leaves_no_tag_and_the_version_publishable(self):
        with (self.fail_upload_of(rc.MANIFEST),
              self.assertRaisesRegex(rc.ReleaseError, "asset upload refused")):
            rc.promote(self.args)
        self.assertNotIn(STABLE, self.gh.refs)
        self.assertEqual(len(self.stable()), 1)
        self.assertTrue(self.stable()[0]["draft"])
        # The guard the rest of the pipeline asks before it builds anything.
        rc.ensure_absent(self.gh, STABLE)
        self.assertEqual(rc.promote(self.args)["tag"], STABLE)
        self.assertFalse(self.stable()[0]["draft"])

    def test_uploaded_bytes_that_differ_leave_no_tag(self):
        self.gh.corrupt_upload = True
        with self.assertRaisesRegex(rc.ReleaseError, "checksum mismatch"):
            rc.promote(self.args)
        self.assertNotIn(STABLE, self.gh.refs)
        rc.ensure_absent(self.gh, STABLE)
        self.gh.corrupt_upload = False
        self.assertEqual(rc.promote(self.args)["tag"], STABLE)

    def test_refused_publication_keeps_the_draft_the_next_attempt_finishes(self):
        api = self.gh.api

        def refuse_publish(path, method="GET", body=None):
            if path.startswith("releases/") and method == "PATCH" and not path.endswith("/assets"):
                raise rc.GitHubError("HTTP 502: publication request refused")
            return api(path, method, body)

        with (patch.object(self.gh, "api", side_effect=refuse_publish),
              self.assertRaisesRegex(rc.ReleaseError, "publication request refused")):
            rc.promote(self.args)
        self.assertEqual(self.stable()[0]["draft"], True)
        self.assertTrue(self.gh.assets[self.stable()[0]["id"]])
        # Nothing was published, so the tag that now stands is not the version's.
        rc.ensure_absent(self.gh, STABLE)
        creates = sum(1 for path, method, _ in self.gh.writes
                      if path == "releases" and method == "POST")
        self.assertEqual(rc.promote(self.args)["tag"], STABLE)
        self.assertEqual(
            sum(1 for path, method, _ in self.gh.writes
                if path == "releases" and method == "POST"),
            creates, "the finished draft was resumed rather than created twice",
        )
        self.assertFalse(self.stable()[0]["draft"])

    def test_a_tag_left_by_a_dead_runner_is_adopted(self):
        self.gh.refs[STABLE] = {
            "ref": f"refs/tags/{STABLE}",
            "object": {"type": "commit", "sha": SHA},
        }
        self.assertEqual(rc.promote(self.args)["tag"], STABLE)
        self.assertEqual(self.gh.refs[STABLE]["object"]["sha"], SHA)
        self.assertFalse(self.stable()[0]["draft"])

    def test_a_half_filled_draft_is_completed_from_the_staged_bytes(self):
        source = next(iter(self.gh.files))
        staged = b"stale bytes this attempt did not verify"
        self.gh.releases[31] = {
            "id": 31, "tag_name": STABLE, "target_commitish": SHA,
            "draft": True, "prerelease": False, "published_at": None,
            "html_url": f"https://github.com/{REPO}/releases/tag/{STABLE}",
        }
        self.gh.files[32] = staged
        self.gh.assets[31] = [
            {"id": 32, "name": rc.MANIFEST, "size": len(staged), "state": "uploaded"},
        ]
        self.assertEqual(rc.promote(self.args)["tag"], STABLE)
        published = self.stable()[0]
        self.assertFalse(published["draft"])
        self.assertNotIn(32, [asset["id"] for asset in self.gh.assets[published["id"]]])
        self.assertEqual(
            {asset["name"] for asset in self.gh.assets[published["id"]]},
            {"package.tar.gz", rc.MANIFEST},
        )
        self.assertEqual(published["target_commitish"], SHA)
        self.assertNotEqual(source, None)

    def test_a_stranded_tag_on_another_commit_is_named_rather_than_adopted(self):
        self.gh.refs[STABLE] = {
            "ref": f"refs/tags/{STABLE}",
            "object": {"type": "commit", "sha": OTHER},
        }
        # The pre-build guard no longer calls this version spent...
        rc.ensure_absent(self.gh, STABLE)
        # ...but the publication refuses to relabel someone else's commit.
        with self.assertRaisesRegex(rc.ReleaseError, "carries no release"):
            rc.promote(self.args)
        self.assertEqual(self.gh.writes, [])
        self.assertEqual(self.gh.refs[STABLE]["object"]["sha"], OTHER)

    def test_a_published_release_still_refuses_the_version(self):
        self.gh.releases[30] = {
            "id": 30, "tag_name": STABLE, "target_commitish": SHA,
            "draft": False, "prerelease": False,
        }
        with self.assertRaisesRegex(rc.ReleaseError, "Release already exists"):
            rc.ensure_absent(self.gh, STABLE)
        with self.assertRaisesRegex(rc.ReleaseError, "Release already exists"):
            rc.promote(self.args)
        self.assertEqual(self.gh.writes, [])

    def test_a_draft_from_another_source_is_refused_before_any_write(self):
        self.gh.releases[31] = {
            "id": 31, "tag_name": STABLE, "target_commitish": OTHER,
            "draft": True, "prerelease": False, "published_at": None,
        }
        with self.assertRaisesRegex(rc.ReleaseError, "belongs to another source"):
            rc.promote(self.args)
        self.assertEqual(self.gh.writes, [])

    def test_an_automatic_beta_stops_only_for_a_published_base(self):
        self.gh.refs[STABLE] = {
            "ref": f"refs/tags/{STABLE}",
            "object": {"type": "commit", "sha": SHA},
        }
        self.assertIsNone(rc.closed_push_cycle(self.gh, "1.2.3", "push"))
        self.gh.releases[30] = {
            "id": 30, "tag_name": STABLE, "target_commitish": SHA,
            "draft": False, "prerelease": False,
        }
        closed = rc.closed_push_cycle(self.gh, "1.2.3", "push")
        self.assertEqual(closed["status"], "version-required")

    def test_the_tag_is_written_after_every_attachment_is_verified(self):
        rc.promote(self.args)
        tag_writes = [index for index, write in enumerate(self.gh.writes)
                      if write[0] == "git/refs"]
        uploads = [index for index, write in enumerate(self.gh.writes)
                   if write[0] == "upload"]
        self.assertEqual(len(tag_writes), 1)
        self.assertGreater(tag_writes[0], max(uploads))

    def test_a_tag_that_moves_after_the_claim_is_refused_and_not_removed(self):
        """The stranded tag was adopted, then replaced before the release opened."""
        self.gh.refs[STABLE] = {
            "ref": f"refs/tags/{STABLE}",
            "object": {"type": "commit", "sha": SHA},
        }
        upload = self.gh.upload

        def replace_tag(tag, path, *, release_id):
            result = upload(tag, path, release_id=release_id)
            self.gh.refs[STABLE]["object"]["sha"] = OTHER
            return result

        with (patch.object(self.gh, "upload", side_effect=replace_tag),
              self.assertRaisesRegex(rc.ReleaseError, "created at another commit")):
            rc.promote(self.args)
        self.assertEqual(self.gh.refs[STABLE]["object"]["sha"], OTHER,
                         "a ref now owned by another commit was not removed")
        self.assertFalse(any(method == "DELETE" for _, method, _ in self.gh.writes))


if __name__ == "__main__":
    unittest.main()
