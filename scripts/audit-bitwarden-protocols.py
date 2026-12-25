#!/usr/bin/env python3
"""Scan the pinned Bitwarden `sdk-internal` checkout for all tracked protocol
surfaces and report missing/untracked or stale entries compared to
`core/bitwarden-protocol.json` and `core/crates/fw-core/src/models.rs`.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# Each entry: (category_name, relative_file_in_sdk, kind, symbol_or_none)
PROTOCOL_SOURCES: List[Tuple[str, str, str, Optional[str]]] = [
    ("CipherType", "crates/bitwarden-vault/src/cipher/cipher.rs", "enum", "CipherType"),
    ("CipherBlobFormatVersion", "crates/bitwarden-vault/src/cipher/blob/sealed.rs", "format_version", None),
    ("CipherBlobSchemaVersion", "crates/bitwarden-vault/src/cipher/blob/mod.rs", "versioned_sealable", None),
    ("CipherTypeDataV1", "crates/bitwarden-vault/src/cipher/blob/v1.rs", "enum", "CipherTypeDataV1"),
    ("CipherResponseModelFields", "crates/bitwarden-api-api/src/models/cipher_response_model.rs", "struct_fields", "CipherResponseModel"),
    ("EncString", "crates/bitwarden-crypto/src/enc_string/symmetric.rs", "enum", "EncString"),
    ("UnsignedSharedKey", "crates/bitwarden-crypto/src/public_key_encryption/unsigned_shared_key.rs", "enum", "UnsignedSharedKey"),
    ("SymmetricKeyAlgorithm", "crates/bitwarden-crypto/src/keys/symmetric_crypto_key.rs", "enum", "SymmetricKeyAlgorithm"),
    ("DataEnvelopeNamespace", "crates/bitwarden-crypto/src/safe/data_envelope.rs", "enum", "DataEnvelopeNamespace"),
    ("ContentFormat", "crates/bitwarden-crypto/src/content_format.rs", "enum", "ContentFormat"),
    ("FieldType", "crates/bitwarden-vault/src/cipher/field.rs", "enum", "FieldType"),
    ("UriMatchType", "crates/bitwarden-vault/src/cipher/login.rs", "enum", "UriMatchType"),
    ("SecureNoteType", "crates/bitwarden-vault/src/cipher/secure_note.rs", "enum", "SecureNoteType"),
    ("CipherRepromptType", "crates/bitwarden-vault/src/cipher/cipher.rs", "enum", "CipherRepromptType"),
    ("KdfType", "crates/bitwarden-api-api/src/models/kdf_type.rs", "enum", "KdfType"),
    ("TwoFactorProviderType", "crates/bitwarden-api-api/src/models/two_factor_provider_type.rs", "enum", "TwoFactorProviderType"),
]

VALID_STATUSES = {
    "supported",
    "partial",
    "fail_closed",
    "unsupported",
    "internal_metadata",
}

CALVER_RE = re.compile(r"^(20\d{2})\.(1[0-2]|[1-9])\.(\d+)$")
HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


@dataclass
class AuditResult:
    ok: bool
    sdk_rev: str
    manifest_client_version: str
    sdk_dir: Optional[str] = None
    checkout_missing: bool = False
    errors: List[str] = field(default_factory=list)
    untracked: Dict[str, Dict[str, object]] = field(default_factory=dict)
    stale: Dict[str, List[str]] = field(default_factory=dict)
    status_counts: Dict[str, int] = field(default_factory=dict)
    category_counts: Dict[str, int] = field(default_factory=dict)
    unsupported_items: List[Tuple[str, str, str]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "sdk_rev": self.sdk_rev,
            "manifest_client_version": self.manifest_client_version,
            "sdk_dir": self.sdk_dir,
            "checkout_missing": self.checkout_missing,
            "errors": self.errors,
            "untracked": self.untracked,
            "stale": self.stale,
            "status_counts": self.status_counts,
            "category_counts": self.category_counts,
            "unsupported_items": [
                {"category": c, "item": i, "notes": n}
                for c, i, n in self.unsupported_items
            ],
        }


def strip_rust_comments(src: str) -> str:
    """Strip // and /* */ comments while preserving string literals and newlines."""
    out: List[str] = []
    i = 0
    n = len(src)
    in_str = False
    escape = False
    block_depth = 0

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1

    return "".join(out)


def _extract_brace_body(src: str, header_end: int) -> str:
    """Given index at or before `{`, return the balanced body inside `{ ... }`."""
    brace_start = src.find("{", header_end)
    if brace_start < 0:
        raise ValueError("opening brace '{' not found")
    depth = 0
    in_str = False
    escape = False
    for i in range(brace_start, len(src)):
        ch = src[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace_start + 1 : i]
    raise ValueError("unbalanced braces while parsing Rust item")


def _split_top_level_commas(body: str) -> List[str]:
    """Split a Rust enum/struct body on commas at brace/paren/bracket depth 0."""
    parts: List[str] = []
    start = 0
    brace = 0
    paren = 0
    bracket = 0
    in_str = False
    escape = False
    for i, ch in enumerate(body):
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            continue
        if ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "," and brace == 0 and paren == 0 and bracket == 0:
            item = body[start:i].strip()
            if item:
                parts.append(item)
            start = i + 1
    tail = body[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_leading_attributes(item: str) -> Tuple[str, bool]:
    """Strip leading #[...] attributes from an enum variant/struct field.
    Returns (cleaned_text, is_cfg_test).
    """
    is_cfg_test = False
    s = item.lstrip()
    while s.startswith("#["):
        bracket = 0
        end = -1
        for i, ch in enumerate(s):
            if ch == "[":
                bracket += 1
            elif ch == "]":
                bracket -= 1
                if bracket == 0:
                    end = i
                    break
        if end < 0:
            break
        attr = s[: end + 1]
        if re.search(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]", attr):
            is_cfg_test = True
        s = s[end + 1 :].lstrip()
    return s, is_cfg_test


def extract_rust_enum_variants(src: str, enum_name: str) -> List[str]:
    """Extract production variant names from `enum <enum_name> { ... }`."""
    clean = strip_rust_comments(src)
    m = re.search(
        rf"\b(?:pub(?:\([^)]*\))?\s+)?enum\s+{re.escape(enum_name)}\b[^{{;]*",
        clean,
    )
    if not m:
        raise ValueError(f"enum `{enum_name}` not found")
    body = _extract_brace_body(clean, m.start())
    variants: List[str] = []
    for entry in _split_top_level_commas(body):
        cleaned, is_cfg_test = _strip_leading_attributes(entry)
        if is_cfg_test or not cleaned:
            continue
        vm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\b", cleaned)
        if vm:
            variants.append(vm.group(1))
    return variants


def extract_rust_struct_fields(src: str, struct_name: str) -> List[str]:
    """Extract `pub <field>:` names from `struct <struct_name> { ... }`."""
    clean = strip_rust_comments(src)
    m = re.search(
        rf"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+{re.escape(struct_name)}\b[^{{;]*",
        clean,
    )
    if not m:
        raise ValueError(f"struct `{struct_name}` not found")
    body = _extract_brace_body(clean, m.start())
    fields: List[str] = []
    for entry in _split_top_level_commas(body):
        cleaned, is_cfg_test = _strip_leading_attributes(entry)
        if is_cfg_test or not cleaned:
            continue
        fm = re.match(r"^pub(?:\([^)]*\))?\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*:", cleaned)
        if fm:
            fields.append(fm.group(1))
    return fields


def extract_blob_format_versions(src: str) -> List[str]:
    """Extract `const FORMAT_VERSION: u8 = <N>;` (and numbered constants) from sealed.rs."""
    clean = strip_rust_comments(src)
    matches = re.findall(
        r"\bconst\s+FORMAT_VERSION(?:_[A-Z0-9_]+)?\s*:\s*u\d+\s*=\s*(\d+)\s*;",
        clean,
    )
    if not matches:
        raise ValueError("FORMAT_VERSION constant not found in blob/sealed.rs")
    return sorted(set(matches), key=lambda x: int(x))


def extract_versioned_sealable_schemas(src: str) -> List[str]:
    """Extract `[CipherBlobV1 => "1", ...]` entries from `generate_versioned_sealable!`."""
    clean = strip_rust_comments(src)
    m = re.search(
        r"generate_versioned_sealable!\s*\(.*?\[(.*?)\]\s*\)",
        clean,
        flags=re.DOTALL,
    )
    if not m:
        raise ValueError("generate_versioned_sealable! macro invocation not found")
    pairs = re.findall(r'([A-Za-z_][A-Za-z0-9_]*)\s*=>\s*"([^"]+)"', m.group(1))
    if not pairs:
        raise ValueError("no version mappings found in generate_versioned_sealable!")
    return [f"{name}=>{ver}" for name, ver in pairs]


def find_pinned_sdk_rev(repo_root: pathlib.Path) -> str:
    """Read pinned `bitwarden-crypto` and `bitwarden-crypto-primitives` git rev."""
    cargo_toml = repo_root / "core" / "crates" / "fw-crypto" / "Cargo.toml"
    text = cargo_toml.read_text(encoding="utf-8")
    revs: Dict[str, str] = {}
    for crate in ("bitwarden-crypto", "bitwarden-crypto-primitives"):
        m = re.search(
            rf'(?m)^{re.escape(crate)}\s*=\s*\{{[^}}]*\brev\s*=\s*"([^"]+)"[^}}]*\}}',
            text,
        )
        if not m:
            raise ValueError(f"missing pinned rev for `{crate}` in {cargo_toml}")
        rev = m.group(1)
        if not HEX40_RE.match(rev):
            raise ValueError(f"invalid rev `{rev}` for `{crate}` (expected 40 hex chars)")
        revs[crate] = rev
    unique = set(revs.values())
    if len(unique) != 1:
        raise ValueError(f"mismatched sdk-internal revs in {cargo_toml}: {revs}")
    return next(iter(unique))


def _git_head_rev(path: pathlib.Path) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            rev = proc.stdout.strip()
            if HEX40_RE.match(rev):
                return rev
    except OSError:
        return None
    return None


def locate_sdk_checkout(
    sdk_rev: str, explicit_sdk_dir: Optional[pathlib.Path] = None
) -> Optional[pathlib.Path]:
    """Locate the Cargo git checkout matching `sdk_rev`."""
    if explicit_sdk_dir is not None:
        if explicit_sdk_dir.is_dir():
            return explicit_sdk_dir
        raise FileNotFoundError(f"specified --sdk-dir does not exist: {explicit_sdk_dir}")

    roots: List[pathlib.Path] = []
    cargo_home = os.environ.get("CARGO_HOME")
    if cargo_home:
        roots.append(pathlib.Path(cargo_home))
    default_cargo = pathlib.Path.home() / ".cargo"
    if default_cargo not in roots:
        roots.append(default_cargo)

    short_rev = sdk_rev[:7]
    candidates: List[pathlib.Path] = []
    for root in roots:
        checkout_base = root / "git" / "checkouts"
        if not checkout_base.is_dir():
            continue
        for repo_dir in sorted(checkout_base.glob("sdk-internal-*")):
            if not repo_dir.is_dir():
                continue
            cand = repo_dir / short_rev
            if cand.is_dir():
                candidates.append(cand)

    for cand in candidates:
        head = _git_head_rev(cand)
        if head == sdk_rev:
            return cand
    if len(candidates) == 1:
        return candidates[0]
    return None


def scan_sdk_protocols(sdk_dir: pathlib.Path) -> Dict[str, Tuple[str, List[str]]]:
    """Scan all 16 protocol groups inside `sdk_dir`.
    Returns `{category: (rel_path, [item_name, ...])}`.
    """
    discovered: Dict[str, Tuple[str, List[str]]] = {}
    for category, rel_path, kind, symbol in PROTOCOL_SOURCES:
        file_path = sdk_dir / rel_path
        if not file_path.is_file():
            raise FileNotFoundError(f"upstream protocol source missing: {rel_path}")
        src = file_path.read_text(encoding="utf-8")
        if kind == "enum":
            assert symbol is not None
            items = extract_rust_enum_variants(src, symbol)
        elif kind == "struct_fields":
            assert symbol is not None
            items = extract_rust_struct_fields(src, symbol)
        elif kind == "format_version":
            items = extract_blob_format_versions(src)
        elif kind == "versioned_sealable":
            items = extract_versioned_sealable_schemas(src)
        else:
            raise ValueError(f"unknown scanner kind: {kind}")
        discovered[category] = (rel_path, items)
    return discovered


def audit_protocols(
    repo_root: pathlib.Path,
    sdk_dir: Optional[pathlib.Path] = None,
    allow_missing_checkout: bool = False,
) -> AuditResult:
    """Audit `core/bitwarden-protocol.json` against `fw-crypto/Cargo.toml`,
    `fw-core/src/models.rs`, and the pinned `sdk-internal` checkout.
    """
    manifest_path = repo_root / "core" / "bitwarden-protocol.json"
    if not manifest_path.is_file():
        return AuditResult(
            ok=False,
            sdk_rev="",
            manifest_client_version="",
            errors=[f"missing manifest: {manifest_path}"],
        )

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_rev = manifest.get("sdk_rev", "")
    client_ver = manifest.get("client_version", "")
    protocols = manifest.get("protocols", {})

    result = AuditResult(
        ok=True,
        sdk_rev=manifest_rev,
        manifest_client_version=client_ver,
    )

    if not CALVER_RE.match(client_ver):
        result.errors.append(
            f"invalid client_version `{client_ver}` in core/bitwarden-protocol.json (expected YYYY.M.P)"
        )

    try:
        cargo_rev = find_pinned_sdk_rev(repo_root)
    except ValueError as exc:
        result.errors.append(str(exc))
        cargo_rev = ""

    if cargo_rev and manifest_rev != cargo_rev:
        result.errors.append(
            f"sdk_rev mismatch: core/bitwarden-protocol.json has {manifest_rev}, "
            f"but core/crates/fw-crypto/Cargo.toml pins {cargo_rev}"
        )

    # Validate manifest statuses and collect summaries.
    for category, entries in protocols.items():
        if not isinstance(entries, dict):
            result.errors.append(f"protocols.{category} must be a JSON object")
            continue
        result.category_counts[category] = len(entries)
        for item_name, meta in entries.items():
            status = meta.get("status") if isinstance(meta, dict) else None
            notes = meta.get("notes", "") if isinstance(meta, dict) else ""
            if status not in VALID_STATUSES:
                result.errors.append(
                    f"invalid status `{status}` for {category}.{item_name}"
                )
                continue
            result.status_counts[status] = result.status_counts.get(status, 0) + 1
            if status == "unsupported":
                result.unsupported_items.append((category, item_name, notes))

    # Cross-check supported CipherType entries against fw-core/src/models.rs.
    fw_models_path = repo_root / "core" / "crates" / "fw-core" / "src" / "models.rs"
    if fw_models_path.is_file():
        fw_cipher_types = set(
            extract_rust_enum_variants(
                fw_models_path.read_text(encoding="utf-8"), "CipherType"
            )
        )
        manifest_ct = protocols.get("CipherType", {})
        for ct_name, meta in manifest_ct.items():
            if isinstance(meta, dict) and meta.get("status") == "supported":
                if ct_name not in fw_cipher_types:
                    result.errors.append(
                        f"CipherType.{ct_name} is marked supported in manifest but missing from core/crates/fw-core/src/models.rs"
                    )
    else:
        result.errors.append(f"missing fw-core models file: {fw_models_path}")

    # Locate and scan upstream sdk-internal checkout.
    resolved_sdk_dir: Optional[pathlib.Path] = None
    try:
        resolved_sdk_dir = locate_sdk_checkout(cargo_rev or manifest_rev, sdk_dir)
    except FileNotFoundError as exc:
        result.errors.append(str(exc))

    if resolved_sdk_dir is None:
        result.checkout_missing = True
        if not allow_missing_checkout and not result.errors:
            result.errors.append(
                f"sdk-internal checkout for rev {cargo_rev or manifest_rev} not found in CARGO_HOME; "
                "run `cargo fetch` or pass --sdk-dir <path>"
            )
    else:
        result.sdk_dir = str(resolved_sdk_dir)
        try:
            discovered = scan_sdk_protocols(resolved_sdk_dir)
        except (FileNotFoundError, ValueError) as exc:
            result.errors.append(f"failed scanning sdk-internal checkout: {exc}")
            discovered = {}

        expected_categories = {cat for cat, _, _, _ in PROTOCOL_SOURCES}
        for extra_cat in sorted(set(protocols.keys()) - expected_categories):
            result.stale[extra_cat] = sorted(protocols.get(extra_cat, {}).keys())

        for category, rel_path, _, _ in PROTOCOL_SOURCES:
            if category not in discovered:
                continue
            _, sdk_items = discovered[category]
            sdk_set = set(sdk_items)
            manifest_set = set(protocols.get(category, {}).keys())
            missing = sorted(sdk_set - manifest_set)
            stale = sorted(manifest_set - sdk_set)
            if missing:
                result.untracked[category] = {"file": rel_path, "items": missing}
            if stale:
                result.stale[category] = stale

    if result.errors or result.untracked or result.stale:
        result.ok = False
    return result


def print_human_report(result: AuditResult, print_unsupported: bool = False) -> None:
    print(f"Bitwarden SDK Protocol Audit (rev: {result.sdk_rev[:12]}, client_version: {result.manifest_client_version})")
    if result.sdk_dir:
        print(f"SDK checkout: {result.sdk_dir}")
    elif result.checkout_missing:
        print("SDK checkout: NOT FOUND locally (manifest/fw-core checks only)")

    if result.status_counts:
        summary = ", ".join(
            f"{k}={result.status_counts.get(k, 0)}"
            for k in ("supported", "partial", "fail_closed", "unsupported", "internal_metadata")
        )
        print(f"Registry ({len(result.category_counts)} groups): {summary}")

    if result.errors:
        print("\nERRORS:", file=sys.stderr)
        for err in result.errors:
            print(f"  - {err}", file=sys.stderr)

    if result.untracked:
        print("\nMISSING / UNTRACKED UPSTREAM PROTOCOLS (update implementation & core/bitwarden-protocol.json):", file=sys.stderr)
        for category, info in sorted(result.untracked.items()):
            items = ", ".join(info["items"])  # type: ignore[arg-type]
            print(f"  - {category} ({info['file']}): {items}", file=sys.stderr)

    if result.stale:
        print("\nSTALE / REMOVED MANIFEST ENTRIES (no longer present in upstream SDK):", file=sys.stderr)
        for category, items in sorted(result.stale.items()):
            print(f"  - {category}: {', '.join(items)}", file=sys.stderr)

    if print_unsupported and result.unsupported_items:
        print("\nKNOWN UNSUPPORTED UPSTREAM ITEMS:")
        for category, item, notes in result.unsupported_items:
            print(f"  - {category}.{item}: {notes}")

    if result.ok:
        print("PASS: all tracked Bitwarden SDK protocol surfaces are accounted for.")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sdk-dir",
        type=pathlib.Path,
        default=None,
        help="Explicit path to a bitwarden/sdk-internal checkout",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    parser.add_argument(
        "--print-unsupported",
        action="store_true",
        help="List all known `unsupported` upstream protocol items",
    )
    parser.add_argument(
        "--allow-missing-checkout",
        action="store_true",
        help="Do not fail if the Cargo git checkout is absent (CI offline mode)",
    )
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    result = audit_protocols(
        repo_root,
        sdk_dir=args.sdk_dir,
        allow_missing_checkout=args.allow_missing_checkout,
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print_human_report(result, print_unsupported=args.print_unsupported)
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
