#!/usr/bin/env python3
"""Classify changed git paths into CI job flags for FreshWarden.

Uses Python standard library only. Emits GitHub Actions outputs (`$GITHUB_OUTPUT`)
and fails safe to running all jobs when the base commit cannot be resolved.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys
from typing import Iterable

OUTPUT_KEYS = ("lint", "rust", "license", "flutter", "browser", "nix")
ZERO_SHA = "0" * 40

LINT_PREFIXES = (
    "packaging/",
    "scripts/",
    "rules/",
    ".github/workflows/",
    "core/",
    "app/",
    "browser/",
)
LINT_FILES = frozenset(
    {
        "sgconfig.yml",
        "Cargo.toml",
        "Cargo.lock",
        "deny.toml",
        "mise.toml",
        "mise.lock",
        "lefthook.yml",
        "PRIVACY.md",
        "docs/compatibility-matrix.md",
        "docs/linux-flatpak-sandbox.md",
        "docs/release-and-updates.md",
        "docs/mobile-architecture-and-signing.md",
        "docs/browser-store-publishing.md",
    }
)

RUST_PREFIXES = ("core/",)
RUST_FILES = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "mise.toml",
        "mise.lock",
        ".github/workflows/ci.yml",
        "scripts/detect-ci-changes.py",
    }
)

LICENSE_FILES = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "deny.toml",
        "mise.toml",
        "mise.lock",
        ".github/workflows/ci.yml",
        "scripts/detect-ci-changes.py",
    }
)

FLUTTER_PREFIXES = ("app/", "core/crates/fw-frb/")
FLUTTER_FILES = frozenset(
    {
        "mise.toml",
        "mise.lock",
        ".github/workflows/ci.yml",
        "scripts/detect-ci-changes.py",
    }
)

BROWSER_PREFIXES = ("browser/",)
BROWSER_FILES = frozenset(
    {
        "mise.toml",
        "mise.lock",
        ".github/workflows/ci.yml",
        "scripts/detect-ci-changes.py",
    }
)

NIX_PREFIXES = ("nix/", "core/", "app/", "browser/", "packaging/linux/")
NIX_FILES = frozenset(
    {
        "flake.nix",
        "flake.lock",
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        ".github/workflows/nix-cache.yml",
        "scripts/detect-ci-changes.py",
    }
)


def _matches(path: str, prefixes: tuple[str, ...], exact: frozenset[str]) -> bool:
    return path in exact or any(path.startswith(prefix) for prefix in prefixes)


def all_true() -> dict[str, bool]:
    return {key: True for key in OUTPUT_KEYS}


def classify_paths(paths: Iterable[str]) -> dict[str, bool]:
    """Return CI job trigger flags for the given repository-relative paths."""
    flags = {key: False for key in OUTPUT_KEYS}
    for raw in paths:
        path = raw.strip().replace("\\", "/")
        while path.startswith("./"):
            path = path[2:]
        if not path:
            continue
        if _matches(path, LINT_PREFIXES, LINT_FILES):
            flags["lint"] = True
        if _matches(path, RUST_PREFIXES, RUST_FILES):
            flags["rust"] = True
        if path in LICENSE_FILES or (
            path.startswith("core/") and path.endswith("/Cargo.toml")
        ):
            flags["license"] = True
        if _matches(path, FLUTTER_PREFIXES, FLUTTER_FILES):
            flags["flutter"] = True
        if _matches(path, BROWSER_PREFIXES, BROWSER_FILES):
            flags["browser"] = True
        if _matches(path, NIX_PREFIXES, NIX_FILES):
            flags["nix"] = True
    return flags


def _commit_exists(ref: str) -> bool:
    if not ref or ref == ZERO_SHA:
        return False
    res = subprocess.run(
        ["git", "cat-file", "-e", f"{ref}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


def resolve_changed_paths(base: str | None, head: str) -> list[str] | None:
    """Return changed paths between `base` and `head`, or `None` to trigger all jobs."""
    base_ref = (base or "").strip()
    head_ref = head.strip() or "HEAD"
    if not base_ref or base_ref == ZERO_SHA:
        return None
    if not _commit_exists(base_ref) or not _commit_exists(head_ref):
        return None

    res = subprocess.run(
        ["git", "diff", "--name-only", f"{base_ref}...{head_ref}"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def write_github_outputs(flags: dict[str, bool], output_path: pathlib.Path | None) -> None:
    lines = [f"{key}={'true' if flags[key] else 'false'}" for key in OUTPUT_KEYS]
    for line in lines:
        print(line)
    if output_path is not None:
        with output_path.open("a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(f"{line}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Detect changed FreshWarden paths and emit CI job trigger flags."
    )
    parser.add_argument("--base", default=None, help="Base commit SHA or ref")
    parser.add_argument("--head", default="HEAD", help="Head commit SHA or ref")
    parser.add_argument(
        "--all",
        action="store_true",
        dest="run_all",
        help="Force all CI flags to true",
    )
    parser.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT", ""),
        help="Optional path to append key=value outputs (defaults to $GITHUB_OUTPUT)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.run_all:
        print("Reason: forced --all")
        flags = all_true()
    else:
        paths = resolve_changed_paths(args.base, args.head)
        if paths is None:
            print("Reason: missing or unavailable base commit; running all checks")
            flags = all_true()
        else:
            print(f"Changed files ({len(paths)}): {', '.join(paths[:12])}" + (" ..." if len(paths) > 12 else ""))
            flags = classify_paths(paths)

    output_path = pathlib.Path(args.github_output) if args.github_output else None
    write_github_outputs(flags, output_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
