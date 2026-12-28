"""Decision contracts for the scheduled scanner database refresh."""

from __future__ import annotations

import contextlib
import copy
import datetime
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_oci_tools as build  # noqa: E402
import refresh_scanner_database as refresh  # noqa: E402

NOW = datetime.datetime(2026, 12, 26, 12, 0, 0, tzinfo=datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


class FakeResponse:
    def __init__(self, payload=None, headers=None):
        self.body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.headers = headers or {}

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(url, status):
    return urllib.error.HTTPError(url, status, "refused", {}, None)


def spec_for_remaining(remaining, *, digest=None, db_sha256=None):
    """A valid lock record whose review deadline is ``remaining`` from NOW."""
    next_update = NOW + remaining - build.SCANNER_DB_REVIEW_HORIZON
    updated = next_update - DAY
    return {
        "repository": build.SCANNER_DB_REPOSITORY,
        "digest": digest or "sha256:" + "a" * 64,
        "db_sha256": db_sha256 or "b" * 64,
        "version": 2,
        "updated_at": updated.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "next_update": next_update.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    }


def finding(cve, severity="HIGH", package="linux-libc-dev", installed="6.8.0-155.155",
            fixed="", data_source="ubuntu", status="affected", klass="os-pkgs",
            kind="ubuntu"):
    return {
        "id": cve,
        "package": package,
        "installed": installed,
        "severity": severity,
        "fixed": fixed,
        "data_source": data_source,
        "status": status,
        "target": "native-scan (ubuntu 24.04)",
        "class": klass,
        "type": kind,
    }


class RefreshDueTests(unittest.TestCase):
    def test_inside_the_warning_band_is_due(self):
        for remaining in (build.SCANNER_DB_REVIEW_WARNING,
                          build.SCANNER_DB_REVIEW_LEAD,
                          datetime.timedelta(0),
                          -DAY):
            with self.subTest(remaining=remaining):
                spec = spec_for_remaining(remaining)
                self.assertTrue(refresh.refresh_due(spec, NOW))

    def test_outside_the_warning_band_is_not_due(self):
        for remaining in (build.SCANNER_DB_REVIEW_WARNING + datetime.timedelta(seconds=1),
                          build.SCANNER_DB_REVIEW_HORIZON + DAY):
            with self.subTest(remaining=remaining):
                spec = spec_for_remaining(remaining)
                self.assertFalse(refresh.refresh_due(spec, NOW))

    def test_the_lead_is_configurable(self):
        spec = spec_for_remaining(datetime.timedelta(days=6, hours=12))
        self.assertFalse(refresh.refresh_due(spec, NOW))
        self.assertTrue(refresh.refresh_due(spec, NOW, datetime.timedelta(days=7)))
        spec = spec_for_remaining(datetime.timedelta(days=5))
        self.assertTrue(refresh.refresh_due(spec, NOW))
        self.assertFalse(refresh.refresh_due(spec, NOW, datetime.timedelta(days=4)))

    def test_the_gate_constants_are_unchanged(self):
        self.assertEqual(build.SCANNER_DB_REVIEW_HORIZON, datetime.timedelta(days=7))
        self.assertEqual(build.SCANNER_DB_REVIEW_LEAD, datetime.timedelta(days=5))
        self.assertEqual(build.SCANNER_DB_REVIEW_WARNING, datetime.timedelta(days=6))
        self.assertEqual(refresh.DEFAULT_LEAD_DAYS, 6)

    def test_lead_days_is_bounded(self):
        self.assertEqual(refresh.parse_lead_days("6"), datetime.timedelta(days=6))
        self.assertEqual(refresh.parse_lead_days("0"), datetime.timedelta(0))
        for value in ("-1", "31", "six", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                refresh.parse_lead_days(value)


class CandidateValidationTests(unittest.TestCase):
    def test_a_fresh_candidate_is_valid(self):
        result = refresh.evaluate_candidate(spec_for_remaining(datetime.timedelta(days=8)), NOW)
        self.assertEqual(result["status"], "valid")
        self.assertIn("deadline", result)

    def test_a_candidate_inside_the_lead_is_stale(self):
        result = refresh.evaluate_candidate(spec_for_remaining(build.SCANNER_DB_REVIEW_LEAD), NOW)
        self.assertEqual(result["status"], "stale-candidate")

    def test_unreadable_metadata_is_refused_with_the_lock_bounds(self):
        valid = spec_for_remaining(datetime.timedelta(days=8))
        cases = {}
        missing = copy.deepcopy(valid)
        del missing["db_sha256"]
        cases["missing field"] = (missing, "exactly the reviewed fields")
        wrong_repository = copy.deepcopy(valid)
        wrong_repository["repository"] = "ghcr.io/attacker/trivy-db"
        cases["wrong repository"] = (wrong_repository, "Unexpected scanner database repository")
        tag_digest = copy.deepcopy(valid)
        tag_digest["digest"] = "2"
        cases["tag digest"] = (tag_digest, "digest must pin one manifest")
        short_sha = copy.deepcopy(valid)
        short_sha["db_sha256"] = "0" * 63
        cases["short sha"] = (short_sha, "content digest required")
        wrong_version = copy.deepcopy(valid)
        wrong_version["version"] = 1
        cases["wrong version"] = (wrong_version, "Unsupported scanner database schema")
        bad_time = copy.deepcopy(valid)
        bad_time["updated_at"] = "2026-12-26"
        cases["bad timestamp"] = (bad_time, "timestamps must be UTC RFC 3339")
        equal_times = copy.deepcopy(valid)
        equal_times["next_update"] = equal_times["updated_at"]
        cases["equal timestamps"] = (equal_times, "NextUpdate must follow UpdatedAt")
        wide_window = copy.deepcopy(valid)
        updated = build.scanner_database_time(wide_window["updated_at"])
        wide_window["next_update"] = (updated + datetime.timedelta(days=3)).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ")
        cases["wide window"] = (wide_window, "one published database")
        future = copy.deepcopy(valid)
        future_updated = NOW + datetime.timedelta(days=2)
        future["updated_at"] = future_updated.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        future["next_update"] = (future_updated + DAY).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        cases["future updated_at"] = (future, "UpdatedAt is in the future")
        for name, (spec, expected) in cases.items():
            with self.subTest(name=name):
                result = refresh.evaluate_candidate(spec, NOW)
                self.assertEqual(result["status"], "unreadable-metadata")
                self.assertIn(expected, result["reason"])

    def test_a_cache_with_unreadable_metadata_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)
            (cache / "db").mkdir()
            database = cache / "db/trivy.db"
            database.write_bytes(b"candidate database")
            metadata = {
                "Version": 2,
                "UpdatedAt": (NOW - DAY).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "NextUpdate": NOW.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            }
            metadata_path = cache / "db/metadata.json"
            metadata_path.write_text(json.dumps(metadata))
            digest = "sha256:" + "c" * 64
            result = refresh.read_candidate_from_cache(cache, digest, NOW)
            self.assertEqual(result["evaluation"]["status"], "valid")
            self.assertEqual(result["spec"]["db_sha256"], build.digest(database))

            metadata_path.unlink()
            result = refresh.read_candidate_from_cache(cache, digest, NOW)
            self.assertEqual(result["evaluation"]["status"], "unreadable-metadata")
            self.assertIn("no metadata.json", result["evaluation"]["reason"])

            metadata_path.write_text("{")
            result = refresh.read_candidate_from_cache(cache, digest, NOW)
            self.assertEqual(result["evaluation"]["status"], "unreadable-metadata")
            self.assertIn("unreadable", result["evaluation"]["reason"])

            metadata_path.write_text(json.dumps(metadata))
            database.unlink()
            result = refresh.read_candidate_from_cache(cache, digest, NOW)
            self.assertEqual(result["evaluation"]["status"], "unreadable-metadata")
            self.assertIn("no trivy.db", result["evaluation"]["reason"])

    def test_a_cache_with_incoherent_metadata_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)
            (cache / "db").mkdir()
            (cache / "db/trivy.db").write_bytes(b"candidate database")
            (cache / "db/metadata.json").write_text(json.dumps({
                "Version": 2,
                "UpdatedAt": NOW.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "NextUpdate": (NOW - DAY).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            }))
            result = refresh.read_candidate_from_cache(cache, "sha256:" + "d" * 64, NOW)
            self.assertEqual(result["evaluation"]["status"], "unreadable-metadata")
            self.assertIn("NextUpdate must follow UpdatedAt", result["evaluation"]["reason"])


class DiffDecisionTests(unittest.TestCase):
    def test_an_empty_diff_is_safe(self):
        old = [finding("CVE-2026-1")]
        decision = refresh.classify_diff(old, copy.deepcopy(old))
        self.assertEqual(decision["decision"], "safe")
        self.assertEqual(decision["added"], [])
        self.assertEqual(decision["removed"], [])
        self.assertEqual(decision["unchanged_count"], 1)

    def test_only_removals_are_safe(self):
        old = [finding("CVE-2026-1"), finding("CVE-2026-2")]
        new = [finding("CVE-2026-1")]
        decision = refresh.classify_diff(old, new)
        self.assertEqual(decision["decision"], "safe")
        self.assertEqual([item["id"] for item in decision["removed"]], ["CVE-2026-2"])
        self.assertEqual(decision["blocking_added"], [])

    def test_a_non_blocking_addition_is_safe(self):
        old = [finding("CVE-2026-1")]
        new = [finding("CVE-2026-1"), finding("CVE-2026-2", severity="MEDIUM")]
        decision = refresh.classify_diff(old, new)
        self.assertEqual(decision["decision"], "safe")
        self.assertEqual([item["id"] for item in decision["added"]], ["CVE-2026-2"])
        self.assertEqual(decision["blocking_added"], [])

    def test_a_high_removal_is_safe(self):
        old = [finding("CVE-2026-1"), finding("CVE-2026-2", severity="HIGH")]
        new = [finding("CVE-2026-1"), finding("CVE-2026-3", severity="MEDIUM")]
        decision = refresh.classify_diff(old, new)
        self.assertEqual(decision["decision"], "safe")
        self.assertEqual([item["id"] for item in decision["removed"]], ["CVE-2026-2"])
        self.assertEqual([item["id"] for item in decision["added"]], ["CVE-2026-3"])

    def test_a_high_downgrade_is_safe(self):
        old = [finding("CVE-2026-1", severity="HIGH")]
        new = [finding("CVE-2026-1", severity="MEDIUM")]
        decision = refresh.classify_diff(old, new)
        self.assertEqual(decision["decision"], "safe")
        self.assertEqual(decision["blocking_added"], [])

    def test_an_added_high_on_the_header_inventory_needs_review(self):
        old = [finding("CVE-2026-1")]
        new = [finding("CVE-2026-1"), finding("CVE-2026-2", severity="HIGH")]
        decision = refresh.classify_diff(old, new)
        self.assertEqual(decision["decision"], "review")
        self.assertEqual([item["id"] for item in decision["blocking_added"]], ["CVE-2026-2"])
        self.assertTrue(decision["touches_header_inventory"])
        self.assertEqual(len(decision["header_blocking_added"]), 1)

    def test_an_added_critical_outside_the_header_inventory_still_needs_review(self):
        old = [finding("CVE-2026-1")]
        new = [finding("CVE-2026-1"),
               finding("CVE-2026-2", severity="CRITICAL", package="libc6")]
        decision = refresh.classify_diff(old, new)
        self.assertEqual(decision["decision"], "review")
        self.assertEqual([item["id"] for item in decision["blocking_added"]], ["CVE-2026-2"])
        self.assertFalse(decision["touches_header_inventory"])
        self.assertEqual(decision["header_blocking_added"], [])

    def test_a_severity_promotion_needs_review(self):
        old = [finding("CVE-2026-1", severity="MEDIUM")]
        new = [finding("CVE-2026-1", severity="HIGH")]
        decision = refresh.classify_diff(old, new)
        self.assertEqual(decision["decision"], "review")
        self.assertEqual([item["id"] for item in decision["blocking_added"]], ["CVE-2026-1"])
        self.assertEqual([item["severity"] for item in decision["removed"]], ["MEDIUM"])

    def test_a_new_fixed_version_needs_review(self):
        old = [finding("CVE-2026-1", fixed="")]
        new = [finding("CVE-2026-1", fixed="6.8.0-163.163", status="fixed")]
        decision = refresh.classify_diff(old, new)
        self.assertEqual(decision["decision"], "review")
        self.assertEqual([item["id"] for item in decision["blocking_added"]], ["CVE-2026-1"])
        self.assertEqual(decision["blocking_added"][0]["fixed"], "6.8.0-163.163")

    def test_a_new_cve_needs_review(self):
        decision = refresh.classify_diff([], [finding("CVE-2026-1")])
        self.assertEqual(decision["decision"], "review")
        self.assertEqual(len(decision["blocking_added"]), 1)


class TagResolutionTests(unittest.TestCase):
    def test_the_tag_selects_the_newest_matching_version(self):
        versions = [
            {"name": "sha256:" + "1" * 64, "updated_at": "2026-12-26T07:00:00Z",
             "metadata": {"container": {"tags": ["2"]}}},
            {"name": "sha256:" + "2" * 64, "updated_at": "2026-12-26T19:00:00Z",
             "metadata": {"container": {"tags": ["2"]}}},
            {"name": "sha256:" + "3" * 64, "updated_at": "2026-12-26T20:00:00Z",
             "metadata": {"container": {"tags": ["latest"]}}},
        ]
        self.assertEqual(refresh.select_tag_digest(versions), "sha256:" + "2" * 64)

    def test_a_missing_or_malformed_tag_is_refused(self):
        with self.assertRaisesRegex(ValueError, "No package version"):
            refresh.select_tag_digest([{"name": "sha256:" + "1" * 64,
                                        "metadata": {"container": {"tags": ["latest"]}}}])
        with self.assertRaisesRegex(ValueError, "invalid digest"):
            refresh.select_tag_digest([{"name": "2",
                                        "metadata": {"container": {"tags": ["2"]}}}])
        with self.assertRaisesRegex(ValueError, "not a list"):
            refresh.select_tag_digest({"not": "a list"})

    def test_registry_resolves_the_tag_digest_anonymously(self):
        digest = "sha256:" + "4" * 64
        responses = [
            FakeResponse({"token": "registry-token"}),
            FakeResponse(headers={"Docker-Content-Digest": digest}),
        ]
        with patch.object(refresh.urllib.request, "urlopen", side_effect=responses) as urlopen:
            self.assertEqual(refresh.resolve_tag_digest(), digest)
        self.assertEqual(urlopen.call_count, 2)
        token_request = urlopen.call_args_list[0].args[0]
        manifest_request = urlopen.call_args_list[1].args[0]
        self.assertEqual(
            token_request.full_url,
            "https://ghcr.io/token?scope=repository:aquasecurity/trivy-db:pull&service=ghcr.io",
        )
        self.assertEqual(
            manifest_request.full_url,
            "https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2",
        )
        self.assertIn("application/vnd.oci.image.manifest.v1+json",
                      manifest_request.get_header("Accept"))
        self.assertEqual(manifest_request.get_header("Authorization"), "Bearer registry-token")

    def test_registry_failure_falls_back_to_the_packages_api(self):
        digest = "sha256:" + "5" * 64
        versions = [{"name": digest, "updated_at": "2026-12-27T01:37:43Z",
                     "metadata": {"container": {"tags": ["2"]}}}]
        for status in (404, 401):
            with self.subTest(status=status):
                responses = [
                    FakeResponse({"token": "registry-token"}),
                    http_error("https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2", status),
                    FakeResponse(versions),
                ]
                with patch.object(refresh.urllib.request, "urlopen",
                                  side_effect=responses) as urlopen:
                    self.assertEqual(refresh.resolve_tag_digest(token="pat"), digest)
                self.assertEqual(urlopen.call_count, 3)
                package_request = urlopen.call_args_list[2].args[0]
                self.assertEqual(package_request.full_url,
                                 refresh.API + refresh.PACKAGE_VERSIONS)
                self.assertEqual(package_request.get_header("Authorization"), "Bearer pat")

    def test_both_paths_failing_reports_the_tag(self):
        responses = [
            FakeResponse({"token": "registry-token"}),
            http_error("https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2", 404),
            http_error(refresh.API + refresh.PACKAGE_VERSIONS, 403),
        ]
        with patch.object(refresh.urllib.request, "urlopen", side_effect=responses):
            with self.assertRaises(ValueError) as caught:
                refresh.resolve_tag_digest(token="pat")
        message = str(caught.exception)
        self.assertTrue(message.startswith("Could not resolve the trivy-db :2 tag: "))
        self.assertIn("404", message)
        self.assertIn("403", message)

    def test_a_registry_failure_without_a_token_does_not_call_the_packages_api(self):
        responses = [
            FakeResponse({"token": "registry-token"}),
            http_error("https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2", 404),
        ]
        with patch.object(refresh.urllib.request, "urlopen",
                          side_effect=responses) as urlopen:
            with self.assertRaisesRegex(ValueError,
                                        r"^Could not resolve the trivy-db :2 tag: "):
                refresh.resolve_tag_digest()
        self.assertEqual(urlopen.call_count, 2)

    def test_an_invalid_registry_digest_is_refused(self):
        for header in ({"Docker-Content-Digest": "sha256:not-a-digest"}, {}):
            with self.subTest(header=header):
                responses = [
                    FakeResponse({"token": "registry-token"}),
                    FakeResponse(headers=header),
                ]
                with patch.object(refresh.urllib.request, "urlopen", side_effect=responses):
                    with self.assertRaisesRegex(ValueError, "invalid digest"):
                        refresh.resolve_tag_digest()

    def test_an_invalid_packages_api_digest_is_refused(self):
        responses = [
            FakeResponse({"token": "registry-token"}),
            http_error("https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2", 404),
            FakeResponse([{"name": "2", "updated_at": "2026-12-27T01:37:43Z",
                           "metadata": {"container": {"tags": ["2"]}}}]),
        ]
        with patch.object(refresh.urllib.request, "urlopen", side_effect=responses):
            with self.assertRaisesRegex(ValueError, "invalid digest"):
                refresh.resolve_tag_digest(token="pat")


class EvidenceRenderingTests(unittest.TestCase):
    def setUp(self):
        self.old = spec_for_remaining(datetime.timedelta(days=4))
        self.new = spec_for_remaining(datetime.timedelta(days=8),
                                      digest="sha256:" + "e" * 64,
                                      db_sha256="f" * 64)
        self.safe = refresh.classify_diff([finding("CVE-2026-1")],
                                          [finding("CVE-2026-1")])
        self.review = refresh.classify_diff(
            [finding("CVE-2026-1")],
            [finding("CVE-2026-1"), finding("CVE-2026-2", severity="CRITICAL")])
        self.run_url = "https://github.com/victron-venus/venus-os-ci-toolkit/actions/runs/1"

    def test_sources_update_replaces_only_trivy_db(self):
        manifest = json.loads(build.MANIFEST.read_text())
        before = copy.deepcopy(manifest)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sources.json"
            refresh.update_sources(manifest, self.new, path=path)
            written = json.loads(path.read_text())
        self.assertEqual(written["trivy_db"], self.new)
        for key in before:
            if key != "trivy_db":
                self.assertEqual(written[key], before[key])

    def test_docs_section_records_the_identity_and_diff(self):
        section = refresh.render_docs_section(
            self.old, self.new, self.safe, self.run_url, "amd64", "Seventh")
        self.assertIn("## Seventh scanner database refresh:", section)
        self.assertIn(self.old["digest"], section)
        self.assertIn(self.new["digest"], section)
        self.assertIn(self.new["db_sha256"], section)
        self.assertIn(self.new["updated_at"], section)
        self.assertIn(self.run_url, section)
        self.assertIn("no HIGH or CRITICAL", section)
        self.assertIn("warning band opens", section)

    def test_docs_section_is_inserted_before_the_native_closure_section(self):
        text = "# Title\n\n## Sixth scanner database refresh: 2026-12-23\n\nOld.\n\n\n## Native closure re-lock\n\nBody.\n"
        section = refresh.render_docs_section(
            self.old, self.new, self.safe, self.run_url, "amd64", "Seventh")
        updated = refresh.insert_refresh_section(text, section)
        self.assertLess(updated.index("## Seventh scanner database refresh"),
                        updated.index("## Native closure re-lock"))
        self.assertIn("## Sixth scanner database refresh", updated)
        self.assertIn("Body.", updated)

    def test_changelog_entry_is_inserted_under_fixed(self):
        text = ("# Changelog\n\n## [0.1.21] - Unreleased\n\n### Changed\n\n"
                "- old change\n\n### Upgrade\n\nTODO(release-owner)\n\n"
                "### Security\n\nTODO(release-owner)\n")
        entry = refresh.render_changelog_entry(self.new, self.safe)
        updated = refresh.insert_changelog_entry(text, entry)
        self.assertIn("### Fixed", updated)
        self.assertLess(updated.index("### Fixed"), updated.index("### Upgrade"))
        self.assertIn(entry, updated)
        second = "- oci: a second entry"
        updated = refresh.insert_changelog_entry(updated, second)
        fixed = updated.index("### Fixed")
        self.assertLess(updated.index(second), updated.index(entry))
        self.assertGreater(updated.index(entry), fixed)

    def test_safe_pr_body_names_the_evidence_and_the_gate(self):
        body = refresh.render_safe_pr_body(
            self.old, self.new, self.safe, self.run_url, "amd64",
            "scanner-database-refresh-evidence")
        self.assertIn(refresh.PR_MARKER, body)
        self.assertIn(self.new["digest"], body)
        self.assertIn(self.new["db_sha256"], body)
        self.assertIn("No HIGH or CRITICAL", body)
        self.assertIn("scanner-database-refresh-evidence", body)
        self.assertIn("never pushes to the default branch", body)
        self.assertIn("SCANNER_DB_REVIEW_LEAD", body)

    def test_review_issue_body_names_every_new_finding_and_the_review(self):
        body = refresh.render_review_issue_body(
            self.old, self.new, self.review, self.run_url, "amd64",
            "scanner-database-refresh-evidence")
        self.assertIn(refresh.ISSUE_MARKER, body)
        self.assertIn("CVE-2026-2", body)
        self.assertIn("not accepted automatically", body)
        self.assertIn("exported header inventory", body)
        self.assertIn("header-cve-evidence.json", body)
        self.assertIn("header-disposition.json", body)
        self.assertIn("Review needed", body)
        self.assertIn("every HIGH blocks", body)

    def test_next_refresh_ordinal_increments_the_last_section(self):
        text = "## Fourth scanner database refresh: 2026-12-14\n## Fifth scanner database refresh: 2026-12-17\n## Sixth scanner database refresh: 2026-12-23\n"
        self.assertEqual(refresh.next_refresh_ordinal(text), "Seventh")
        self.assertEqual(refresh.next_refresh_ordinal("# No refreshes yet\n"), "First")


class MainFlowTests(unittest.TestCase):
    def manifest_with(self, root, spec):
        path = root / "sources.json"
        manifest = json.loads(build.MANIFEST.read_text())
        manifest["trivy_db"] = spec
        build.write_json(path, manifest)
        return path

    def candidate_specs(self):
        old = spec_for_remaining(datetime.timedelta(days=4))
        new = spec_for_remaining(datetime.timedelta(days=8),
                                 digest="sha256:" + "9" * 64)
        return old, new

    @contextlib.contextmanager
    def main_environment(self, root, old, *, token=False, hosted_arch="amd64",
                         resolve_digest=None, candidate=None, scan=None, issue_url=None,
                         pull_url=None, docs=None, changelog=None):
        summaries = []
        manifest_path = self.manifest_with(root, old)
        with contextlib.ExitStack() as stack:
            if token:
                stack.enter_context(patch.dict(os.environ, {"GH_TOKEN": "test-token"}))
            stack.enter_context(patch.object(build, "MANIFEST", manifest_path))
            stack.enter_context(patch.object(build, "scanner_database_now", return_value=NOW))
            if isinstance(hosted_arch, Exception):
                stack.enter_context(patch.object(build, "hosted_arch", side_effect=hosted_arch))
            else:
                stack.enter_context(patch.object(build, "hosted_arch", return_value=hosted_arch))
            stack.enter_context(patch.object(build, "stage_dir", return_value=root / "stage"))
            stack.enter_context(patch.object(refresh, "repository_slug", return_value="owner/repo"))
            stack.enter_context(patch.object(refresh, "default_branch", return_value="main"))
            stack.enter_context(patch.object(refresh, "write_step_summary",
                                             side_effect=summaries.append))
            if resolve_digest is not None:
                stack.enter_context(patch.object(refresh, "resolve_tag_digest",
                                                 return_value=resolve_digest))
            if docs is not None:
                stack.enter_context(patch.object(refresh, "DOCS", docs))
            if changelog is not None:
                stack.enter_context(patch.object(refresh, "CHANGELOG", changelog))
            if candidate is not None:
                stack.enter_context(patch.object(build, "install_scanner",
                                                 return_value=Path("/trivy")))
                stack.enter_context(patch.object(build, "run"))
                stack.enter_context(patch.object(refresh, "read_candidate_from_cache",
                                                 return_value=candidate))
            if scan is not None:
                stack.enter_context(patch.object(build, "verify_database_cache"))
                stack.enter_context(patch.object(refresh, "existing_pull_request",
                                                 return_value=None))
                stack.enter_context(patch.object(build, "install_native"))
                stack.enter_context(patch.object(build, "install_database",
                                                 return_value=root / "old-cache"))
                stack.enter_context(patch.object(refresh, "scan_native", return_value=scan))
                stack.enter_context(patch.object(refresh, "header_package_name",
                                                 return_value="linux-libc-dev"))
            if issue_url is not None:
                stack.enter_context(patch.object(refresh, "open_or_update_issue",
                                                 return_value=issue_url))
            if pull_url is not None:
                stack.enter_context(patch.object(refresh, "signing_key",
                                                 return_value=root / "key"))
                stack.enter_context(patch.object(refresh, "unique_branch",
                                                 return_value="oci-trivy-db-refresh-test"))
                stack.enter_context(patch.object(refresh, "open_pull_request",
                                                 return_value=pull_url))
                stack.enter_context(patch.object(refresh, "close_open_issues",
                                                 return_value=[]))
            yield manifest_path, summaries

    def test_main_skips_outside_the_lead(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old = spec_for_remaining(datetime.timedelta(days=8))
            with self.main_environment(
                    root, old, hosted_arch=AssertionError("must not run")) as (_, summaries):
                self.assertEqual(
                    refresh.main(["--run-url", "https://example.invalid/run"]), 0)
            self.assertIn("not due", summaries[0])

    def test_main_reports_upstream_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old = spec_for_remaining(datetime.timedelta(days=4))
            with self.main_environment(root, old, resolve_digest=old["digest"]) as (_, summaries):
                self.assertEqual(
                    refresh.main(["--run-url", "https://example.invalid/run"]), 0)
            self.assertIn("upstream unchanged", summaries[0])

    def test_main_rejects_unreadable_candidate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old = spec_for_remaining(datetime.timedelta(days=4))
            candidate = {"spec": None, "metadata": None,
                         "evaluation": {"status": "unreadable-metadata",
                                        "reason": "bad metadata"}}
            with self.main_environment(root, old, resolve_digest="sha256:" + "9" * 64,
                                       candidate=candidate) as (_, summaries):
                self.assertEqual(
                    refresh.main(["--run-url", "https://example.invalid/run"]), 1)
            self.assertIn("candidate rejected", summaries[0])
            self.assertIn("unreadable-metadata", summaries[0])

    def test_main_opens_an_issue_for_an_unsafe_candidate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = self.candidate_specs()
            candidate = {"spec": new, "metadata": {"Version": 2},
                         "evaluation": {"status": "valid"}}
            scan = ([finding("CVE-2026-1")],
                    [finding("CVE-2026-1"), finding("CVE-2026-2", severity="CRITICAL")])
            with self.main_environment(
                    root, old, token=True, resolve_digest=new["digest"], candidate=candidate,
                    scan=scan, issue_url="https://example.invalid/issue/1") as (_, summaries):
                self.assertEqual(
                    refresh.main(["--run-url", "https://example.invalid/run"]), 1)
            self.assertIn("unsafe candidate needs review", summaries[0])
            self.assertIn("CVE-2026-2", summaries[0])
            self.assertIn("https://example.invalid/issue/1", summaries[0])

    def test_main_opens_a_pull_request_for_a_safe_candidate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = self.candidate_specs()
            docs = root / "OCI_TOOL_QUALIFICATION.md"
            docs.write_text(
                "# Docs\n\n## Sixth scanner database refresh: 2026-12-23\n\nOld.\n\n\n"
                "## Native closure re-lock\n\nBody.\n")
            changelog = root / "CHANGELOG.md"
            changelog.write_text(
                "# Changelog\n\n## [0.1.21] - Unreleased\n\n### Changed\n\n- old\n\n"
                "### Upgrade\n\nTODO(release-owner)\n\n### Security\n\nTODO(release-owner)\n")
            candidate = {"spec": new, "metadata": {"Version": 2},
                         "evaluation": {"status": "valid"}}
            scan = ([finding("CVE-2026-1")], [finding("CVE-2026-1")])
            with self.main_environment(
                    root, old, token=True, resolve_digest=new["digest"], candidate=candidate,
                    scan=scan, docs=docs, changelog=changelog,
                    pull_url="https://example.invalid/pull/1") as (manifest_path, summaries):
                self.assertEqual(
                    refresh.main(["--run-url", "https://example.invalid/run"]), 0)
            written = json.loads(manifest_path.read_text())
            self.assertEqual(written["trivy_db"], new)
            self.assertIn("Seventh scanner database refresh", docs.read_text())
            self.assertIn("### Fixed", changelog.read_text())
            self.assertIn("safe candidate accepted", summaries[0])
            self.assertIn("https://example.invalid/pull/1", summaries[0])


class WorkflowContractTests(unittest.TestCase):
    def load_workflow(self):
        path = ROOT / ".github/workflows/scanner-database-refresh.yml"
        return path, yaml.load(path.read_text(), Loader=yaml.BaseLoader)

    def test_the_workflow_runs_on_a_schedule_and_dispatch_only(self):
        _, workflow = self.load_workflow()
        triggers = workflow["on"]
        self.assertIn("schedule", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertNotIn("push", triggers)
        self.assertNotIn("pull_request", triggers)
        crons = [entry["cron"] for entry in triggers["schedule"]]
        self.assertTrue(crons)
        for cron in crons:
            self.assertEqual(len(cron.split()), 5)

    def test_the_job_runs_the_refresh_script_with_a_timeout(self):
        path, workflow = self.load_workflow()
        job = workflow["jobs"]["refresh"]
        self.assertIn("timeout-minutes", job)
        self.assertTrue(job["runs-on"].startswith("${{"))
        commands = "\n".join(step.get("run", "") for step in job["steps"])
        self.assertIn("python3 scripts/refresh_scanner_database.py", commands)
        self.assertNotIn("refs/heads/main", path.read_text())
        self.assertNotIn("git push origin main", path.read_text())

    def test_the_script_never_pushes_to_the_default_branch(self):
        source = (ROOT / "scripts/refresh_scanner_database.py").read_text()
        self.assertIn("Refusing to push the refresh branch", source)
        self.assertIn("build.trivy_scan", source)
        self.assertIn("verify_headers=False", source)
        self.assertIn("SCANNER_DB_REVIEW_LEAD", source)


if __name__ == "__main__":
    unittest.main()
