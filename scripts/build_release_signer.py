#!/usr/bin/env python3
"""Build the reviewed, patched Cosign from a clean, pinned upstream checkout."""
from __future__ import annotations

import argparse
import os
import platform
from pathlib import Path
import subprocess  # nosec B404: fixed Go and Git argv, shell is never enabled
import sys

SOURCE = "11926fa5bbbbde47e88fc006b625a17769b743b2"
GO_VERSION = "go1.27.5"
ROOT = Path(__file__).resolve().parents[1]


def build_environment() -> dict[str, str]:
    """Use authenticated module downloads and bound compiler concurrency."""
    architecture = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "AMD64": "amd64"}.get(platform.machine())
    operating_system = {"linux": "linux", "darwin": "darwin"}.get(sys.platform)
    if architecture is None or operating_system is None:
        raise ValueError("Only native Linux/macOS amd64/arm64 builds are qualified")
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GO", "CGO_")) and key not in {"CC", "CXX", "PKG_CONFIG"}}
    env.update({"GOTOOLCHAIN": "local", "GODEBUG": "fips140=on", "GOFIPS140": "latest",
                "GOOS": operating_system, "GOARCH": architecture, "CGO_ENABLED": "0",
                "GOMAXPROCS": "2", "GOFLAGS": "-p=2", "GOENV": "off", "GOWORK": "off",
                "GOPROXY": "https://proxy.golang.org", "GOSUMDB": "sum.golang.org",
                "GONOSUMDB": "", "GONOPROXY": "", "GOPRIVATE": "", "GOVCS": "*:off"})
    return env


def run(args: list[str], source: Path, env: dict[str, str]) -> str:
    # Callers pass the fixed reviewed argv below; shell is never enabled.
    return subprocess.check_output(  # nosec B603
        args, cwd=source, env=env, text=True
    ).strip()


def build(source: Path, output: Path) -> None:
    """Reject dirty/wrong source and toolchains before building or installing."""
    source, output = source.resolve(), output.resolve()
    env = build_environment()
    if output.is_relative_to(source):
        raise ValueError("Output must be outside the upstream source checkout")
    if run(["git", "rev-parse", "HEAD"], source, env) != SOURCE:
        raise ValueError("Unexpected Cosign source commit")
    if run(["git", "status", "--porcelain", "--untracked-files=all"], source, env):
        raise ValueError("Cosign source checkout must be clean")
    if run(["go", "env", "GOVERSION"], source, env) != GO_VERSION:
        raise ValueError("Release signer requires Go 1.27.5 exactly")
    original = {name: (source / name).read_bytes() for name in ("go.mod", "go.sum")}
    locked = {name: (ROOT / ".github/cosign" / name).read_bytes() for name in original}
    try:
        for name in original:
            (source / name).write_bytes(locked[name])
        subprocess.run(  # nosec B603, B607
            ["go", "mod", "download"], cwd=source, env=env, check=True
        )
        subprocess.run(  # nosec B603, B607
            ["go", "mod", "verify"], cwd=source, env=env, check=True
        )
        if any((source / name).read_bytes() != data for name, data in locked.items()):
            raise ValueError("Module download changed the reviewed lock files")
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(  # nosec B603, B607
                        ["go", "build", "-mod=readonly", "-trimpath", "-o", str(output),
                         "./cmd/cosign"], cwd=source, env=env, check=True)
        metadata = run(["go", "version", "-m", str(output)], source, env)
        if metadata.splitlines()[0] != f"{output}: {GO_VERSION}":
            raise ValueError("Built signer reports an unexpected Go toolchain")
        for name in ("GOOS", "GOARCH", "CGO_ENABLED"):
            if f"\tbuild\t{name}={env[name]}" not in metadata.splitlines():
                raise ValueError(f"Built signer reports unexpected {name}")
        print(metadata)
        subprocess.run(  # nosec B603
            [str(output), "version"], env=env, check=True
        )
    finally:
        for name, data in original.items():
            (source / name).write_bytes(data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.source, args.output)


if __name__ == "__main__":
    main()
