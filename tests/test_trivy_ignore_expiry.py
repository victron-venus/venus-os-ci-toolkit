"""An inline Trivy disposition cannot lapse without a scheduled review."""

import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest

from scripts import check_trivy_ignore_expiry as check

ROOT = Path(__file__).resolve().parents[1]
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

    def test_repository_dispositions_keep_headroom(self):
        status, stdout, stderr = run_main(ROOT)
        self.assertEqual(status, 0, stderr)
        self.assertIn("reviewed Trivy dispositions keep at least", stdout)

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

    def test_same_day_expiry_has_no_headroom(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2026-12-04")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("(0 days left, minimum 14)", stderr)

    def test_expired_disposition_fails(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2026-12-03")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("DS-0002 expired on 2026-12-03", stderr)

    def test_invalid_calendar_date_is_reported(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2026-02-31")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("invalid date '2026-02-31'", stderr)

    def test_unreadable_expiration_is_reported(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:soon")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("unreadable expiration 'soon'", stderr)

    def test_directive_without_expiry_is_not_reviewed_here(self):
        self.dockerfile("trivy:ignore:DS-0002")
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 0, stderr)
        self.assertIn("0 reviewed Trivy dispositions", stdout)

    def test_every_directive_on_one_line_is_checked(self):
        self.dockerfile(
            "trivy:ignore:DS-0001 trivy:ignore:DS-0002:exp:2026-12-10"
        )
        status, stdout, stderr = run_main(self.root)
        self.assertEqual(status, 1)
        self.assertIn("DS-0002 expires on 2026-12-10", stderr)
        self.assertNotIn("DS-0001", stderr)

    def test_window_is_configurable(self):
        self.dockerfile("trivy:ignore:DS-0002:exp:2026-12-24")
        status, _stdout, stderr = run_main(self.root)
        self.assertEqual(status, 0, stderr)
        status, _stdout, stderr = run_main(self.root, "--min-days", "30")
        self.assertEqual(status, 1)
        self.assertIn("(20 days left, minimum 30)", stderr)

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
