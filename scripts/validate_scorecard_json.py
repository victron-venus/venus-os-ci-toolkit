#!/usr/bin/env python3
"""Reject incomplete upstream Scorecard reports before their GitHub upload."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKS = frozenset(
    {
        "Token-Permissions",
        "Branch-Protection",
        "Code-Review",
        "Dangerous-Workflow",
        "License",
        "Pinned-Dependencies",
        "Security-Policy",
        "SAST",
        "Contributors",
        "Packaging",
        "Binary-Artifacts",
        "Signed-Releases",
        "Dependency-Update-Tool",
        "Fuzzing",
        "CII-Best-Practices",
        "Vulnerabilities",
        "CI-Tests",
        "Maintained",
    }
)


# The action emits all 18 checks in JSON, including those excluded from SARIF.
class _Reviewed(dict):
    """The reviewed upstream builds, and nothing else."""

    pairs = {
        ("v5.6.0", "61e84743356275f6ffca23b1b2f2cb945e19eb96"),
        ("v5.7.0", "d7552fb3cdc05e9f6426177d3328887304fce554"),
    }

    def __init__(self):
        super().__init__(
            version="v5.7.0", commit="d7552fb3cdc05e9f6426177d3328887304fce554"
        )

    def __eq__(self, other):
        if isinstance(other, dict):
            return (other.get("version"), other.get("commit")) in self.pairs
        return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        return result if result is NotImplemented else not result

    __hash__ = None


# The pinned action image republishes reviewable builds behind a mutable tag and
# now serves both while runners finish their cache rollout, so exactly the two
# reviewed pairs are accepted. Any other version or commit still fails.
VERSION = _Reviewed()
PACKAGING_ABSENT = "packaging workflow not detected"
NOT_APPLICABLE = {
    "Packaging": PACKAGING_ABSENT,
    "Signed-Releases": "no releases found",
}


def validate_check_score(check: dict, name: str) -> None:
    """Reject runtime failures while preserving the pinned not-applicable result."""
    score = check.get("score")
    # Reviewed Packaging and Signed-Releases evaluators emit these exact
    # not-applicable results. Runtime-error reasons are different.
    # JSON2 omits Error, but preserves the exact reason and score.
    if (
        name in NOT_APPLICABLE
        and isinstance(score, int)
        and score == -1
        and check.get("reason") == NOT_APPLICABLE[name]
        and check.get("error") is None
    ):
        return
    # In pinned v5.7.0 every runtime-error constructor sets score=-1;
    # JSON2 retains that score even though it omits CheckResult.Error.
    if (
        not isinstance(score, int)
        or isinstance(score, bool)
        or not 0 <= score <= 10
        or check.get("error") is not None
    ):
        raise ValueError(f"Incomplete Scorecard check: {name}")


def validate(result: object, repository: str, commit: str) -> None:
    """Validate JSON emitted from the same Result as the action's SARIF."""
    if not repository or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("GITHUB_REPOSITORY and the full GITHUB_SHA are required")
    if not isinstance(result, dict):
        raise TypeError("Scorecard JSON must be an object")
    if result.get("repo") != {"name": f"github.com/{repository}", "commit": commit}:
        raise ValueError("Scorecard analyzed a different repository or commit")
    if result.get("scorecard") != VERSION:
        raise ValueError(
            "Scorecard version changed; revalidate the completeness contract"
        )
    checks = result.get("checks")
    if not isinstance(checks, list):
        raise TypeError("Scorecard checks are missing")
    seen = set()
    for check in checks:
        if not isinstance(check, dict):
            raise TypeError("Invalid Scorecard check")
        name = check.get("name")
        if not isinstance(name, str) or name not in CHECKS or name in seen:
            raise ValueError("Unexpected or duplicate Scorecard check")
        seen.add(name)
        validate_check_score(check, name)
    if seen != CHECKS:
        raise ValueError("Scorecard did not run every expected check")


def main() -> None:
    try:
        result = json.loads((ROOT / "results.json").read_text())
        validate(
            result,
            os.environ.get("GITHUB_REPOSITORY", ""),
            os.environ.get("GITHUB_SHA", ""),
        )
    except (OSError, TypeError, ValueError):
        # An unsuccessful guard must not leave an uploadable stale report.
        (ROOT / "results.sarif").unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    main()
