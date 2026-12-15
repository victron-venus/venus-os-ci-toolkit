"""An inline Trivy disposition cannot lapse without a scheduled review."""

import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest

from scripts import check_trivy_ignore_expiry as check

TODAY = "2026-12-04"


def run_main(root, *extra):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        status = check.main(["--root", str(root), "--today", TODAY, *extra])
    return status, stdout.getvalue(), stderr.getvalue()


class TrivyIgnoreExpiryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def dockerfile(self, *directives):
        text = "".join(
            "# " + directive + "\n" for directive in directives
        )
        path = self.root / ".github/oci-tools/builder.Dockerfile"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("FROM scratch\n" + text + "USER 0:0\n")
        return path

    def test_sources_that_quote_a_directive_are_not_scanned(self):
        path = self.root / "scripts/note.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('"""Quotes # trivy:ignore:DS-0002:exp:soon."""\n')
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 0, stderr)
        self.assertIn("0 reviewed Trivy dispositions", stdout)

    def test_yaml_and_terraform_files_are_scanned(self):
        (self.root / "charts").mkdir(parents=True)
        (self.root / "charts/values.yaml").write_text(
            "# trivy:ignore:DS-0002:exp:2026-12-10\n"
        )
        (self.root / "main.tf").write_text(
            "# trivy:ignore:AWS-0089:exp:2027-01-01\n"
        )
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("charts/values.yaml:1: DS-0002 expires", stderr)
        self.assertNotIn("AWS-0089", stderr)

    def test_distant_expiry_passes(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2027-03-31")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 0, stderr)
        self.assertIn("1 reviewed Trivy dispositions", stdout)

    def test_far_future_expiration_is_refused(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2099-01-01")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("beyond the 730-day maximum", stderr)
        self.assertNotIn("keep at least", stdout)

    def test_expiration_cap_is_configurable_and_can_be_disabled(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2028-12-31")
        status, _stdout, stderr = run_main(self.root, "--max-days", "365")
        self.assertEqual(status, 1)
        self.assertIn("beyond the 365-day maximum", stderr)
        status, _stdout, stderr = run_main(self.root, "--max-days", "0")
        self.assertEqual(status, 0, stderr)

    def test_cap_outside_the_contract_is_refused(self):
        for extra in (("--min-days", "30", "--max-days", "10"), ("--max-days", "-5")):
            with self.subTest(extra=extra), self.assertRaises(SystemExit) as raised:
                check.main(["--root", str(self.root), *extra])
            self.assertEqual(raised.exception.code, 2)

    def test_expiry_inside_the_window_fails(self):
        path = self.dockerfile("trivy:ignore:DS-0002:exp:2026-12-17")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn(
            str(path.relative_to(self.root)) + ":2: DS-0002 expires on "
            "2026-12-17 (13 days left, minimum 14)",
            stderr,
        )
        self.assertNotIn("keep at least", stdout)

    def test_boundary_day_keeps_headroom(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2026-12-18")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 0, stderr)

    def test_expired_disposition_fails(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2026-12-03")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("DS-0002 expired on 2026-12-03", stderr)

    def test_an_expired_disposition_names_its_date_age_and_remedy(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2026-12-03")
        status, _stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("expired on 2026-12-03 (1 day(s) ago", stderr)
        self.assertIn("unsuppressed again", stderr)
        self.assertIn("Renew it with a fresh review of the finding", stderr)
        self.assertNotIn("days left", stderr)

    def test_a_disposition_inside_the_window_names_the_renewal(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2026-12-17")
        status, _stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn(
            "expires on 2026-12-17 (13 days left, minimum 14)", stderr
        )
        self.assertIn(
            "renew it with a fresh review of the finding before that date", stderr
        )

    def test_unusable_expiration_is_reported(self):
        for expiration in ("2026-02-31", "soon", "2026-2-3"):
            with self.subTest(expiration=expiration):
                self.dockerfile(f"trivy:ignore:DS-0002:exp:{expiration}")
                status, _stdout, stderr = run_main(self.root)
                self.assertEqual(status, 1)
                self.assertIn(
                    f"invalid expiration '{expiration}'", stderr
                )

    def test_undated_directive_is_refused(self):
        self.dockerfile("trivy:ignore:DS-0002")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("DS-0002 has no exp:<yyyy-mm-dd>", stderr)
        self.assertNotIn("keep at least", stdout)

    def test_every_directive_on_one_line_is_checked(self):
        self.dockerfile(
            "trivy:ignore:DS-0001 trivy:ignore:DS-0002:exp:2026-12-10"
        )
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("DS-0002 expires on 2026-12-10", stderr)
        self.assertIn("DS-0001 has no exp:<yyyy-mm-dd>", stderr)

    def test_window_is_configurable(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2026-12-24")
        status, _stdout, stderr = run_main(self.root)
        self.assertEqual(status, 0, stderr)
        status, _stdout, stderr = run_main(self.root, "--min-days", "30")
        self.assertEqual(status, 1)
        self.assertIn("(20 days left, minimum 30)", stderr)

    def ignore_file(self, *lines, name=".trivyignore"):
        path = self.root / name
        path.write_text("\n".join(lines) + "\n")
        return path

    def test_ignore_file_entries_must_be_dated_and_in_the_window(self):
        self.ignore_file(
            "# Accept the risk",
            "",
            "CVE-2024-0001 exp:2026-12-10",
            "CVE-2024-0002",
        )
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn(".trivyignore:3: CVE-2024-0001 expires", stderr)
        self.assertIn(".trivyignore:4: CVE-2024-0002 has no exp:", stderr)
        self.assertNotIn("keep at least", stdout)

    def test_ignore_file_with_headroom_passes(self):
        self.ignore_file("CVE-2024-0001 exp:2027-01-01")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 0, stderr)
        self.assertIn("1 reviewed Trivy dispositions", stdout)

    def test_yaml_and_other_ignore_file_formats_are_refused(self):
        for name in (".trivyignore.yaml", ".trivyignore.yml", ".trivyignore.json"):
            with self.subTest(name=name):
                self.ignore_file(
                    "misconfigurations:",
                    "  - id: DS-0002",
                    "    expired_at: 2027-01-01",
                    name=name,
                )
                status, _stdout, stderr = run_main(self.root)
                self.assertEqual(status, 1)
                self.assertIn("is refused rather than left unchecked", stderr)

    def test_negative_window_is_refused(self):
        with self.assertRaises(SystemExit) as raised:
            check.main(["--root", str(self.root), "--min-days", "-1"])
        self.assertEqual(raised.exception.code, 2)


class DirectiveParsingTests(unittest.TestCase):
    def test_directives_report_line_and_expiration(self):
        text = "\n".join(
            [
                "# trivy:ignore:DS-0002:exp:2027-03-31",
                "USER 0:0",
                "# trivy:ignore:AVD-DS-0001",
                "  # trivy:ignore:DS-0003:exp:2027-01-01",
            ]
        )
        self.assertEqual(
            list(check.directives(text)),
            [
                (1, "DS-0002", "2027-03-31"),
                (3, "AVD-DS-0001", None),
                (4, "DS-0003", "2027-01-01"),
            ],
        )

    def test_bare_marker_is_not_a_directive(self):
        self.assertEqual(list(check.directives("# trivy:ignore:")), [])


if __name__ == "__main__":
    unittest.main()
