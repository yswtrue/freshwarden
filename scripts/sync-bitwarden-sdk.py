#!/usr/bin/env python3
"""Check or sync FreshWarden's pinned `bitwarden/sdk-internal` dependency,
recompute `Bitwarden-Client-Version` (CalVer) in `core/bitwarden-protocol.json`,
and automatically run the protocol auditor against the updated SDK checkout.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
from typing import List, Optional, Tuple


HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DATE_RE = re.compile(r"^(20\d{2})-(\d{2})-(\d{2})$")
DESKTOP_TAG_RE = re.compile(r"^desktop-v(20\d{2})\.(\d+)\.(\d+)$")


def _load_audit_module():
    script_path = pathlib.Path(__file__).resolve().parent / "audit-bitwarden-protocols.py"
    spec = importlib.util.spec_from_file_location("audit_bitwarden_protocols", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {script_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def parse_calver(ver_str: str) -> Tuple[int, int, int]:
    """Parse a `YYYY.M.P` CalVer string into a comparable 3-int tuple."""
    s = ver_str.strip()
    if s.startswith("desktop-v"):
        s = s[len("desktop-v") :]
    elif s.startswith("v"):
        s = s[1:]
    parts = s.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise ValueError(f"invalid CalVer string: {ver_str!r}")
    y, m, p = (int(parts[0]), int(parts[1]), int(parts[2]))
    if y < 2020 or not (1 <= m <= 12):
        raise ValueError(f"out-of-range CalVer string: {ver_str!r}")
    return (y, m, p)


def compute_client_version(
    sdk_commit_date: str, desktop_release_tag: Optional[str]
) -> str:
    """Compute Bitwarden API `Bitwarden-Client-Version` as
    `max(CalVer(sdk_commit_date -> YYYY.M.0), CalVer(desktop_release_tag))`.
    """
    dm = DATE_RE.match(sdk_commit_date.strip())
    if not dm:
        raise ValueError(f"invalid sdk_commit_date (expected YYYY-MM-DD): {sdk_commit_date!r}")
    commit_tuple = (int(dm.group(1)), int(dm.group(2)), 0)
    if not (1 <= commit_tuple[1] <= 12):
        raise ValueError(f"invalid month in sdk_commit_date: {sdk_commit_date!r}")

    best = commit_tuple
    if desktop_release_tag:
        tag_tuple = parse_calver(desktop_release_tag)
        if tag_tuple > best:
            best = tag_tuple
    return f"{best[0]}.{best[1]}.{best[2]}"


def fetch_latest_sdk_rev(repo_url: str) -> str:
    proc = subprocess.run(
        ["git", "ls-remote", "--heads", repo_url, "refs/heads/main"],
        capture_output=True,
        text=True,
        check=True,
    )
    line = proc.stdout.strip().splitlines()
    if not line:
        raise RuntimeError(f"no refs/heads/main returned by {repo_url}")
    rev = line[0].split()[0]
    if not HEX40_RE.match(rev):
        raise RuntimeError(f"unexpected rev from git ls-remote: {rev!r}")
    return rev


def fetch_latest_desktop_tag(clients_repo_url: str) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "ls-remote", "--tags", clients_repo_url, "refs/tags/desktop-v202*"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"WARN: failed to query desktop tags from {clients_repo_url}: {exc}", file=sys.stderr)
        return None

    best: Optional[Tuple[Tuple[int, int, int], str]] = None
    for raw_line in proc.stdout.splitlines():
        parts = raw_line.split()
        if len(parts) < 2:
            continue
        ref = parts[1]
        if ref.endswith("^{}"):
            continue
        tag = ref.removeprefix("refs/tags/")
        m = DESKTOP_TAG_RE.match(tag)
        if not m:
            continue
        tup = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if best is None or tup > best[0]:
            best = (tup, tag)
    return best[1] if best else None


def read_sdk_metadata(sdk_dir: pathlib.Path) -> Tuple[str, str]:
    """Return `(sdk_crate_version, sdk_commit_date)` from a local SDK checkout."""
    cargo_text = (sdk_dir / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(
        r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', cargo_text
    )
    if not m:
        raise RuntimeError(f"could not parse [workspace.package].version in {sdk_dir / 'Cargo.toml'}")
    crate_ver = m.group(1)
    proc = subprocess.run(
        ["git", "-C", str(sdk_dir), "log", "-1", "--format=%cs"],
        capture_output=True,
        text=True,
        check=True,
    )
    commit_date = proc.stdout.strip()
    if not DATE_RE.match(commit_date):
        raise RuntimeError(f"unexpected commit date {commit_date!r} from {sdk_dir}")
    return crate_ver, commit_date


def update_fw_crypto_cargo_rev(repo_root: pathlib.Path, new_rev: str) -> None:
    cargo_path = repo_root / "core" / "crates" / "fw-crypto" / "Cargo.toml"
    text = cargo_path.read_text(encoding="utf-8")
    updated = text
    for crate in ("bitwarden-crypto", "bitwarden-crypto-primitives"):
        pattern = re.compile(
            rf'(?m)^({re.escape(crate)}\s*=\s*\{{[^}}]*\brev\s*=\s*")([0-9a-fA-F]{{40}})("[^}}]*\}})'
        )
        updated, count = pattern.subn(rf"\g<1>{new_rev}\g<3>", updated)
        if count != 1:
            raise RuntimeError(f"expected 1 rev entry for `{crate}` in {cargo_path}, updated {count}")
    cargo_path.write_text(updated, encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="Read-only check against upstream sdk-internal and desktop tags (default)",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Update Cargo.toml rev, cargo update, refresh core/bitwarden-protocol.json, and audit",
    )
    parser.add_argument(
        "--rev",
        default=None,
        help="Specific 40-char sdk-internal commit SHA to sync with --apply",
    )
    parser.add_argument(
        "--skip-verify",
        action="store_true",
        help="Skip cargo-deny / cargo test / validate-packaging.sh after --apply",
    )
    parser.add_argument(
        "--offline-desktop-tag",
        default=None,
        help="Override desktop release tag instead of querying git ls-remote",
    )
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    manifest_path = repo_root / "core" / "bitwarden-protocol.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    audit_mod = _load_audit_module()

    sdk_repo = manifest["sdk_repo"]
    clients_repo = manifest["clients_repo"]
    current_rev = manifest["sdk_rev"]
    current_client_ver = manifest["client_version"]
    current_commit_date = manifest["sdk_commit_date"]
    current_desktop_tag = manifest.get("desktop_release_tag")

    if args.rev and not HEX40_RE.match(args.rev):
        print(f"ERROR: --rev must be a 40-char hex git SHA, got {args.rev!r}", file=sys.stderr)
        return 2

    target_rev = args.rev or fetch_latest_sdk_rev(sdk_repo)
    desktop_tag = (
        args.offline_desktop_tag
        if args.offline_desktop_tag is not None
        else fetch_latest_desktop_tag(clients_repo)
    )
    effective_desktop_tag = desktop_tag or current_desktop_tag

    if not args.apply:
        print(f"Current pinned sdk-internal rev : {current_rev} ({current_commit_date})")
        print(f"Latest upstream main rev        : {target_rev}")
        print(f"Current desktop release tag     : {current_desktop_tag}")
        print(f"Latest upstream desktop tag     : {effective_desktop_tag}")
        print(f"Current Bitwarden-Client-Version: {current_client_ver}")
        if target_rev == current_rev:
            projected = compute_client_version(current_commit_date, effective_desktop_tag)
            print(f"Projected Client-Version        : {projected}")
            print("Status: UP TO DATE with upstream sdk-internal main.")
        else:
            print("Status: UPDATE AVAILABLE.")
            print(
                f"To sync locally (does not commit/push): python3 scripts/sync-bitwarden-sdk.py --apply --rev {target_rev}"
            )
        return 0

    print(f"==> Updating fw-crypto Cargo.toml to sdk-internal rev {target_rev}")
    update_fw_crypto_cargo_rev(repo_root, target_rev)

    print("==> Running cargo update -p bitwarden-crypto -p bitwarden-crypto-primitives")
    subprocess.run(
        ["cargo", "update", "-p", "bitwarden-crypto", "-p", "bitwarden-crypto-primitives"],
        cwd=repo_root,
        check=True,
    )

    sdk_dir = audit_mod.locate_sdk_checkout(target_rev)
    if sdk_dir is None:
        print(
            f"ERROR: could not locate fetched sdk-internal checkout for {target_rev}",
            file=sys.stderr,
        )
        return 1

    crate_ver, commit_date = read_sdk_metadata(sdk_dir)
    new_client_ver = compute_client_version(commit_date, effective_desktop_tag)

    manifest["sdk_rev"] = target_rev
    manifest["sdk_crate_version"] = crate_ver
    manifest["sdk_commit_date"] = commit_date
    manifest["desktop_release_tag"] = effective_desktop_tag
    manifest["client_version"] = new_client_ver
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(
        f"==> Updated core/bitwarden-protocol.json "
        f"(sdk_crate_version={crate_ver}, commit_date={commit_date}, client_version={new_client_ver})"
    )

    print("==> Running automatic protocol audit")
    result = audit_mod.audit_protocols(repo_root, sdk_dir=sdk_dir)
    audit_mod.print_human_report(result)
    if not result.ok:
        print(
            "\nACTION REQUIRED: review new/stale protocol items above, update implementations, "
            "core/bitwarden-protocol.json, and docs/compatibility-matrix.md (plus unit/integration tests).",
            file=sys.stderr,
        )
        return 1

    if not args.skip_verify:
        for cmd in (
            ["mise", "exec", "--", "cargo-deny", "check", "licenses"],
            ["cargo", "test", "-p", "fw-crypto", "-p", "fw-api", "-p", "fw-core", "--quiet"],
            ["bash", "packaging/scripts/validate-packaging.sh"],
        ):
            print(f"==> Running {' '.join(cmd)}")
            subprocess.run(cmd, cwd=repo_root, check=True)

    print("\nSync complete (working tree updated; no git commit/push performed).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
