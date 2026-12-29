#!/usr/bin/env python3
"""Unit tests for `scripts/audit-bitwarden-protocols.py` and `scripts/sync-bitwarden-sdk.py`."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest


SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent


def _load_module(name: str, filename: str):
    path = SCRIPTS_DIR / filename
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


audit_mod = _load_module("audit_bitwarden_protocols", "audit-bitwarden-protocols.py")
sync_mod = _load_module("sync_bitwarden_sdk", "sync-bitwarden-sdk.py")


SYNTHETIC_REV = "a" * 40


def _write_file(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_synthetic_workspace(base: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    repo = base / "repo"
    sdk = base / "sdk"

    _write_file(
        repo / "core" / "crates" / "fw-crypto" / "Cargo.toml",
        (
            f'bitwarden-crypto = {{ git = "https://example.com/sdk", rev = "{SYNTHETIC_REV}" }}\n'
            f'bitwarden-crypto-primitives = {{ git = "https://example.com/sdk", rev = "{SYNTHETIC_REV}" }}\n'
        ),
    )
    _write_file(
        repo / "core" / "crates" / "fw-core" / "src" / "models.rs",
        "pub enum CipherType { Login = 1, SecureNote = 2, }\n",
    )

    # Populate all 16 SDK source files with minimal matching Rust definitions.
    _write_file(
        sdk / "crates/bitwarden-vault/src/cipher/cipher.rs",
        "pub enum CipherType { Login = 1, SecureNote = 2 }\n"
        "pub enum CipherRepromptType { None = 0, Password = 1 }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-vault/src/cipher/blob/sealed.rs",
        "const FORMAT_VERSION: u8 = 1;\n",
    )
    _write_file(
        sdk / "crates/bitwarden-vault/src/cipher/blob/mod.rs",
        'generate_versioned_sealable!(CipherBlob, DataEnvelopeNamespace::VaultItem, [CipherBlobV1 => "1"]);\n',
    )
    _write_file(
        sdk / "crates/bitwarden-vault/src/cipher/blob/v1.rs",
        "pub(crate) enum CipherTypeDataV1 { Login(L), SecureNote(S) }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-api-api/src/models/cipher_response_model.rs",
        "pub struct CipherResponseModel { pub id: Option<String>, pub data: Option<String>, }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-crypto/src/enc_string/symmetric.rs",
        "pub enum EncString { Aes256Cbc_HmacSha256_B64 { iv: [u8; 16] }, Unparseable { raw: String } }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-crypto/src/public_key_encryption/unsigned_shared_key.rs",
        "pub enum UnsignedSharedKey { Rsa2048_OaepSha256_B64 { data: Vec<u8> }, CoseEncrypt { data: Vec<u8> } }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-crypto/src/keys/symmetric_crypto_key.rs",
        "pub enum SymmetricKeyAlgorithm { Aes256CbcHmac, XAes256Gcm }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-crypto/src/safe/data_envelope.rs",
        "pub enum DataEnvelopeNamespace { VaultItem = 1, #[cfg(test)] ExampleNamespace = -1, }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-crypto/src/content_format.rs",
        "pub(crate) enum ContentFormat { Utf8, Cbor }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-vault/src/cipher/field.rs",
        "pub enum FieldType { Text = 0, Linked = 3 }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-vault/src/cipher/login.rs",
        "pub enum UriMatchType { Domain = 0, Never = 5 }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-vault/src/cipher/secure_note.rs",
        "pub enum SecureNoteType { Generic = 0 }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-api-api/src/models/kdf_type.rs",
        "pub enum KdfType { PBKDF2_SHA256, Argon2id }\n",
    )
    _write_file(
        sdk / "crates/bitwarden-api-api/src/models/two_factor_provider_type.rs",
        "pub enum TwoFactorProviderType { Authenticator, WebAuthn }\n",
    )

    manifest = {
        "schema_version": 1,
        "sdk_repo": "https://example.com/sdk",
        "sdk_rev": SYNTHETIC_REV,
        "sdk_crate_version": "4.0.0",
        "sdk_commit_date": "2026-12-23",
        "clients_repo": "https://example.com/clients",
        "desktop_release_tag": "desktop-v2026.11.2",
        "client_version": "2026.12.0",
        "protocols": {
            "CipherType": {
                "Login": {"status": "supported"},
                "SecureNote": {"status": "supported"},
            },
            "CipherBlobFormatVersion": {"1": {"status": "supported"}},
            "CipherBlobSchemaVersion": {"CipherBlobV1=>1": {"status": "supported"}},
            "CipherTypeDataV1": {
                "Login": {"status": "supported"},
                "SecureNote": {"status": "supported"},
            },
            "CipherResponseModelFields": {
                "id": {"status": "supported"},
                "data": {"status": "supported"},
            },
            "EncString": {
                "Aes256Cbc_HmacSha256_B64": {"status": "supported"},
                "Unparseable": {"status": "fail_closed"},
            },
            "UnsignedSharedKey": {
                "Rsa2048_OaepSha256_B64": {"status": "supported"},
                "CoseEncrypt": {"status": "supported"},
            },
            "SymmetricKeyAlgorithm": {
                "Aes256CbcHmac": {"status": "supported"},
                "XAes256Gcm": {"status": "supported"},
            },
            "DataEnvelopeNamespace": {"VaultItem": {"status": "supported"}},
            "ContentFormat": {
                "Utf8": {"status": "supported"},
                "Cbor": {"status": "supported"},
            },
            "FieldType": {
                "Text": {"status": "supported"},
                "Linked": {"status": "supported"},
            },
            "UriMatchType": {
                "Domain": {"status": "supported"},
                "Never": {"status": "supported"},
            },
            "SecureNoteType": {"Generic": {"status": "supported"}},
            "CipherRepromptType": {
                "None": {"status": "supported"},
                "Password": {"status": "supported"},
            },
            "KdfType": {
                "PBKDF2_SHA256": {"status": "supported"},
                "Argon2id": {"status": "supported"},
            },
            "TwoFactorProviderType": {
                "Authenticator": {"status": "supported"},
                "WebAuthn": {"status": "unsupported", "notes": "not yet implemented"},
            },
        },
    }
    _write_file(repo / "core" / "bitwarden-protocol.json", json.dumps(manifest, indent=2))
    return repo, sdk


class BitwardenToolsTests(unittest.TestCase):
    def test_compute_client_version_calver_scenarios(self) -> None:
        # SDK commit date ahead of desktop tag
        self.assertEqual(
            sync_mod.compute_client_version("2026-12-23", "desktop-v2026.11.2"),
            "2026.12.0",
        )
        # Desktop tag ahead of SDK commit date
        self.assertEqual(
            sync_mod.compute_client_version("2026-10-01", "desktop-v2026.11.2"),
            "2026.11.2",
        )
        # Single-digit month stripped of leading zero
        self.assertEqual(
            sync_mod.compute_client_version("2026-02-05", None),
            "2026.2.0",
        )
        # Offline fallback with no desktop tag
        self.assertEqual(
            sync_mod.compute_client_version("2027-01-15", None),
            "2027.1.0",
        )

    def test_audit_protocols_clean_pass_skips_cfg_test_variant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, sdk = _build_synthetic_workspace(pathlib.Path(tmp))
            result = audit_mod.audit_protocols(repo, sdk_dir=sdk)
            self.assertTrue(result.ok, msg=f"unexpected failure: {result.to_dict()}")
            self.assertEqual(result.untracked, {})
            self.assertEqual(result.stale, {})
            self.assertEqual(result.errors, [])

    def test_audit_protocols_flags_new_upstream_protocols(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, sdk = _build_synthetic_workspace(pathlib.Path(tmp))
            _write_file(
                sdk / "crates/bitwarden-vault/src/cipher/cipher.rs",
                "pub enum CipherType { Login = 1, SecureNote = 2, CryptoWallet = 9 }\n"
                "pub enum CipherRepromptType { None = 0, Password = 1 }\n",
            )
            _write_file(
                sdk / "crates/bitwarden-crypto/src/enc_string/symmetric.rs",
                "pub enum EncString { Aes256Cbc_HmacSha256_B64 { iv: [u8; 16] }, PostQuantum_V9 { data: Vec<u8> }, Unparseable { raw: String } }\n",
            )
            _write_file(
                sdk / "crates/bitwarden-vault/src/cipher/blob/sealed.rs",
                "const FORMAT_VERSION: u8 = 2;\n",
            )
            _write_file(
                sdk / "crates/bitwarden-vault/src/cipher/blob/mod.rs",
                'generate_versioned_sealable!(CipherBlob, DataEnvelopeNamespace::VaultItem, [CipherBlobV1 => "1", CipherBlobV2 => "2"]);\n',
            )
            _write_file(
                sdk / "crates/bitwarden-api-api/src/models/cipher_response_model.rs",
                "pub struct CipherResponseModel { pub id: Option<String>, pub data: Option<String>, pub secret_blob: Option<String>, }\n",
            )

            result = audit_mod.audit_protocols(repo, sdk_dir=sdk)
            self.assertFalse(result.ok)
            self.assertEqual(result.untracked["CipherType"]["items"], ["CryptoWallet"])
            self.assertEqual(result.untracked["EncString"]["items"], ["PostQuantum_V9"])
            self.assertEqual(result.untracked["CipherBlobFormatVersion"]["items"], ["2"])
            self.assertEqual(result.untracked["CipherBlobSchemaVersion"]["items"], ["CipherBlobV2=>2"])
            self.assertEqual(result.untracked["CipherResponseModelFields"]["items"], ["secret_blob"])
            self.assertEqual(result.stale["CipherBlobFormatVersion"], ["1"])

    def test_audit_protocols_flags_missing_fw_core_cipher_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, sdk = _build_synthetic_workspace(pathlib.Path(tmp))
            _write_file(
                repo / "core" / "crates" / "fw-core" / "src" / "models.rs",
                "pub enum CipherType { Login = 1 }\n",
            )
            result = audit_mod.audit_protocols(repo, sdk_dir=sdk)
            self.assertFalse(result.ok)
            self.assertTrue(any("SecureNote" in err for err in result.errors))

    def test_audit_protocols_flags_sdk_rev_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, sdk = _build_synthetic_workspace(pathlib.Path(tmp))
            other_rev = "b" * 40
            _write_file(
                repo / "core" / "crates" / "fw-crypto" / "Cargo.toml",
                (
                    f'bitwarden-crypto = {{ git = "https://example.com/sdk", rev = "{other_rev}" }}\n'
                    f'bitwarden-crypto-primitives = {{ git = "https://example.com/sdk", rev = "{other_rev}" }}\n'
                ),
            )
            result = audit_mod.audit_protocols(repo, sdk_dir=sdk)
            self.assertFalse(result.ok)
            self.assertTrue(any("sdk_rev mismatch" in err for err in result.errors))

    def test_locate_sdk_checkout_does_not_return_mismatched_single_candidate(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            cargo_home = pathlib.Path(tmp) / "cargo"
            cand = cargo_home / "git" / "checkouts" / "sdk-internal-deadbeef" / SYNTHETIC_REV[:7]
            cand.mkdir(parents=True)
            old_cargo_home = os.environ.get("CARGO_HOME")
            old_home = os.environ.get("HOME")
            try:
                os.environ["CARGO_HOME"] = str(cargo_home)
                os.environ["HOME"] = str(pathlib.Path(tmp) / "home")
                # No valid git repo HEAD matching SYNTHETIC_REV -> must return None
                self.assertIsNone(audit_mod.locate_sdk_checkout(SYNTHETIC_REV))
            finally:
                if old_cargo_home is None:
                    os.environ.pop("CARGO_HOME", None)
                else:
                    os.environ["CARGO_HOME"] = old_cargo_home
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
