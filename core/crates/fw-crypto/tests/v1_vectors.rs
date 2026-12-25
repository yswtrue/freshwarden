use base64::{engine::general_purpose::STANDARD, Engine as _};
use fw_crypto::{
    CipherKey, CryptoEngine, CryptoError, DecryptedPayload, DefaultCryptoEngine, EncryptedBlob,
    EncryptionProfile, KdfConfig, MasterKey, OrgKey, SignatureStatus, UserKey,
};
use zeroize::Zeroizing;

// Official Bitwarden SDK test vector PEM (crates/bitwarden-crypto/src/public_key_encryption/unsigned_shared_key.rs)
const TEST_RSA_PRIVATE_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCXRVrCX+2hfOQS
8HzYUS2oc/jGVTZpv+/Ryuoh9d8ihYX9dd0cYh2tl6KWdFc88lPUH11Oxqy20Rk2
e5r/RF6T9yM0Me3NPnaKt+hlhLtfoc0h86LnhD56A9FDUfuI0dVnPcrwNv0YJIo9
4LwxtbqBULNvXl6wJ7WAbODrCQy5ZgMVg+iH+gGpwiqsZqHt+KuoHWcN53MSPDfa
F4/YMB99U3TziJMOOJask1TEEnakMPln11PczNDazT17DXIxYrbPfutPdh6sLs6A
QOajdZijfEvepgnOe7cQ7aeatiOJFrjTApKPGxOVRzEMX4XS4xbyhH0QxQeB6l16
l8C0uxIBAgMBAAECggEASaWfeVDA3cVzOPFSpvJm20OTE+R6uGOU+7vh36TX/POq
92qBuwbd0h0oMD32FxsXywd2IxtBDUSiFM9699qufTVuM0Q3tZw6lHDTOVG08+tP
dr8qSbMtw7PGFxN79fHLBxejjO4IrM9lapjWpxEF+11x7r+wM+0xRZQ8sNFYG46a
PfIaty4BGbL0I2DQ2y8I57iBCAy69eht59NLMm27fRWGJIWCuBIjlpfzET1j2HLX
UIh5bTBNzqaN039WH49HczGE3mQKVEJZc/efk3HaVd0a1Sjzyn0QY+N1jtZN3jTR
buDWA1AknkX1LX/0tUhuS3/7C3ejHxjw4Dk1ZLo5/QKBgQDIWvqFn0+IKRSu6Ua2
hDsufIHHUNLelbfLUMmFthxabcUn4zlvIscJO00Tq/ezopSRRvbGiqnxjv/mYxuc
vOUBeZtlus0Q9RTACBtw9TGoNTmQbEunJ2FOSlqbQxkBBAjgGEppRPt30iGj/VjA
hCATq2MYOa/X4dVR51BqQAFIEwKBgQDBSIfTFKC/hDk6FKZlgwvupWYJyU9Rkyfs
tPErZFmzoKhPkQ3YORo2oeAYmVUbS9I2iIYpYpYQJHX8jMuCbCz4ONxTCuSIXYQY
UcUq4PglCKp31xBAE6TN8SvhfME9/MvuDssnQinAHuF0GDAhF646T3LLS1not6Vs
zv7brwSoGwKBgQC88v/8cGfi80ssQZeMnVvq1UTXIeQcQnoY5lGHJl3K8mbS3TnX
E6c9j417Fdz+rj8KWzBzwWXQB5pSPflWcdZO886Xu/mVGmy9RWgLuVFhXwCwsVEP
jNX5ramRb0/vY0yzenUCninBsIxFSbIfrPtLUYCc4hpxr+sr2Mg/y6jpvQKBgBez
MRRs3xkcuXepuI2R+BCXL1/b02IJTUf1F+1eLLGd7YV0H+J3fgNc7gGWK51hOrF9
JBZHBGeOUPlaukmPwiPdtQZpu4QNE3l37VlIpKTF30E6mb+BqR+nht3rUjarnMXg
AoEZ18y6/KIjpSMpqC92Nnk/EBM9EYe6Cf4eA9ApAoGAeqEUg46UTlJySkBKURGp
Is3v1kkf5I0X8DnOhwb+HPxNaiEdmO7ckm8+tPVgppLcG0+tMdLjigFQiDUQk2y3
WjyxP5ZvXu7U96jaJRI8PFMoE06WeVYcdIzrID2HvqH+w0UQJFrLJ/0Mn4stFAEz
XKZBokBGnjFnTnKcs7nv/O8=
-----END PRIVATE KEY-----";

const TEST_RSA_OAEP_SHA1_TYPE4: &str = "4.DMD1D5r6BsDDd7C/FE1eZbMCKrmryvAsCKj6+bO54gJNUxisOI7SDcpPLRXf+JdhqY15pT+wimQ5cD9C+6OQ6s71LFQHewXPU29l9Pa1JxGeiKqp37KLYf+1IS6UB2K3ANN35C52ZUHh2TlzIS5RuntxnpCw7APbcfpcnmIdLPJBtuj/xbFd6eBwnI3GSe5qdS6/Ixdd0dgsZcpz3gHJBKmIlSo0YN60SweDq3kTJwox9xSqdCueIDg5U4khc7RhjYx8b33HXaNJj3DwgIH8iLj+lqpDekogr630OhHG3XRpvl4QzYO45bmHb8wAh67Dj70nsZcVg6bAEFHdSFohww==";
const TEST_RSA_OAEP_SHA256_TYPE3: &str = "3.SUx5gWrgmAKs/S1BoQrqOmx2Hl5fPVBVHokW17Flvm4TpBnJJRkfoitp7Jc4dfazPYjWGlckJz6X+qe+/AWilS1mxtzS0PmDy7tS5xP0GRlB39dstCd5jDw1wPmTbXiLcQ5VTvzpRAfRMEYVveTsEvVTByvEYAGSn4TnCsUDykyhRbD0YcJ4r1KHLs1b3BCBy2M1Gl5nmwckH08CAXaf8VfuBFStAGRKueovqp4euneQla+4G4fXdVvb8qKPnu0iVuALIE6nUNmeOiA3xN3d+akMxbbGxrQ1Ca4TYWjHVdj9C6abngQHkjKNYQwGUXrYo160hP4LIHn/huK6bZe5dQ==";

fn pem_to_der(pem: &str) -> Vec<u8> {
    let b64: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    STANDARD.decode(b64).expect("valid PEM base64")
}

#[test]
fn test_pbkdf2_sha256_and_master_password_hash_vector() {
    let engine = DefaultCryptoEngine;

    // Official Bitwarden KDF vector (keys/kdf.rs)
    let kdf_key = engine
        .derive_master_key(
            "test_key",
            "67t9b5g67$%Dh89n",
            &KdfConfig::Pbkdf2Sha256 { iterations: 10_000 },
        )
        .expect("PBKDF2 master key derivation should succeed");
    assert_eq!(
        kdf_key.as_bytes(),
        &[
            31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69,
            167, 254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75
        ]
    );

    // Official Bitwarden server password hash vector + email normalization (keys/master_key.rs)
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: 100_000,
    };
    for email in [
        "test@bitwarden.com",
        "TEST@bitwarden.com",
        " test@bitwarden.com",
    ] {
        let mk = engine
            .derive_master_key(email, "asdfasdf", &kdf)
            .expect("PBKDF2 master key derivation should succeed");
        let hash = engine
            .hash_master_password("asdfasdf", &mk)
            .expect("master password hashing should succeed");
        assert_eq!(hash, "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=");
    }

    // Reject insufficient iterations
    let err = engine
        .derive_master_key(
            "test@bitwarden.com",
            "pw",
            &KdfConfig::Pbkdf2Sha256 { iterations: 1_000 },
        )
        .expect_err("iterations below minimum must be rejected");
    assert!(matches!(err, CryptoError::KdfError(_)));

    // Verify legacy Type 0 user key unwrap vector (keys/master_key.rs)
    let legacy_mk = engine
        .derive_master_key(
            "legacy@bitwarden.com",
            "asdfasdfasdf",
            &KdfConfig::Pbkdf2Sha256 {
                iterations: 600_000,
            },
        )
        .expect("legacy PBKDF2 derivation should succeed");
    let legacy_blob = EncryptedBlob(
        "0.8UClLa8IPE1iZT7chy5wzQ==|6PVfHnVk5S3XqEtQemnM5yb4JodxmPkkWzmDRdfyHtjORmvxqlLX40tBJZ+CKxQWmS8tpEB5w39rbgHg/gqs0haGdZG4cPbywsgGzxZ7uNI="
            .to_string(),
    );
    let unwrapped = engine
        .unwrap_user_key(&legacy_mk, &legacy_blob)
        .expect("legacy Type 0 user key unwrap should succeed");
    assert_eq!(unwrapped.as_bytes().len(), 64);
    assert_eq!(
        &unwrapped.as_bytes()[..32],
        &[
            12, 95, 151, 203, 37, 4, 236, 67, 137, 97, 90, 58, 6, 127, 242, 28, 209, 168, 125, 29,
            118, 24, 213, 44, 117, 202, 2, 115, 132, 165, 125, 148
        ]
    );
    assert_eq!(
        &unwrapped.as_bytes()[32..],
        &[
            186, 215, 234, 137, 24, 169, 227, 29, 218, 57, 180, 237, 73, 91, 189, 51, 253, 26, 17,
            52, 226, 4, 134, 75, 194, 208, 178, 133, 128, 224, 140, 167
        ]
    );
}

#[test]
fn test_argon2id_master_key_vector() {
    let engine = DefaultCryptoEngine;

    // Official Bitwarden Argon2id KDF vector (keys/kdf.rs)
    let mk = engine
        .derive_master_key(
            "test_key",
            "67t9b5g67$%Dh89n",
            &KdfConfig::Argon2id {
                iterations: 4,
                memory_mb: 32,
                parallelism: 2,
            },
        )
        .expect("Argon2id master key derivation should succeed");
    assert_eq!(mk.as_bytes().len(), 32);
    assert_eq!(
        mk.as_bytes(),
        &[
            207, 240, 225, 177, 162, 19, 163, 76, 98, 106, 179, 175, 224, 9, 17, 240, 20, 147, 237,
            47, 246, 150, 141, 184, 62, 225, 131, 242, 51, 53, 225, 242
        ]
    );

    // Official Bitwarden Argon2id password hash vector (keys/master_key.rs)
    let mk_hash_vec = engine
        .derive_master_key(
            "test_salt",
            "asdfasdf",
            &KdfConfig::Argon2id {
                iterations: 4,
                memory_mb: 32,
                parallelism: 2,
            },
        )
        .expect("Argon2id master key derivation should succeed");
    let hash = engine
        .hash_master_password("asdfasdf", &mk_hash_vec)
        .expect("Argon2id master password hash should succeed");
    assert_eq!(hash, "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ=");

    // Reject insufficient parameters
    let err = engine
        .derive_master_key(
            "test_key",
            "pw",
            &KdfConfig::Argon2id {
                iterations: 1,
                memory_mb: 16,
                parallelism: 1,
            },
        )
        .expect_err("Argon2id iterations < 2 must be rejected");
    assert!(matches!(err, CryptoError::KdfError(_)));

    // Reject memory_mb values that overflow u32 KiB inside bitwarden-crypto (`memory * 1024`)
    for overflow_mb in [(u32::MAX / 1024) + 1, u32::MAX] {
        let err = engine
            .derive_master_key(
                "test_key",
                "pw",
                &KdfConfig::Argon2id {
                    iterations: 2,
                    memory_mb: overflow_mb,
                    parallelism: 1,
                },
            )
            .expect_err("Argon2id memory_mb overflowing u32 KiB must return KdfError");
        assert!(matches!(err, CryptoError::KdfError(_)));
    }
}

#[test]
fn test_v1_unwrap_user_key_type2_and_errors() {
    let engine = DefaultCryptoEngine;

    // Official Bitwarden PBKDF2 vector master key (keys/kdf.rs) and user key (keys/master_key.rs)
    let mk = engine
        .derive_master_key(
            "test_key",
            "67t9b5g67$%Dh89n",
            &KdfConfig::Pbkdf2Sha256 { iterations: 10_000 },
        )
        .expect("PBKDF2 master key derivation should succeed");
    let expected_user_key: [u8; 64] = [
        62, 0, 239, 47, 137, 95, 64, 214, 127, 91, 184, 232, 31, 9, 165, 161, 44, 132, 14, 195,
        206, 154, 127, 59, 24, 27, 225, 136, 239, 113, 26, 30, 152, 76, 225, 114, 185, 33, 111, 65,
        159, 68, 83, 103, 69, 109, 86, 25, 49, 74, 66, 163, 218, 134, 176, 1, 56, 123, 253, 184,
        14, 12, 254, 66,
    ];
    // Independent RFC 5869 HKDF-Expand(master_key, "enc") || HKDF-Expand(master_key, "mac")
    let stretched_key: [u8; 64] = [
        0x6f, 0x1f, 0xb2, 0x2d, 0xee, 0x98, 0x25, 0x72, 0x8f, 0xd7, 0x7c, 0x53, 0x87, 0xad, 0xc3,
        0x17, 0x8e, 0x86, 0x78, 0xf9, 0x3d, 0x84, 0xa3, 0xb6, 0x71, 0xc5, 0xbd, 0xcc, 0xbc, 0x15,
        0xed, 0x60, 0xdd, 0x7f, 0xce, 0xea, 0x65, 0x1b, 0xca, 0x26, 0x56, 0x34, 0x22, 0x1c, 0x4e,
        0x1c, 0xb9, 0x10, 0x30, 0x3d, 0x7f, 0xa6, 0xd1, 0xf7, 0xc2, 0x57, 0xe8, 0x1a, 0x30, 0x55,
        0xc1, 0xf9, 0xb3, 0x9b,
    ];

    let wrapped_type2 = engine
        .encrypt_v1(&expected_user_key, &stretched_key)
        .expect("encrypt_v1 should wrap user key as Type 2");
    assert!(wrapped_type2.0.starts_with("2."));

    let unwrapped = engine
        .unwrap_user_key(&mk, &wrapped_type2)
        .expect("Type 2 unwrap_user_key should succeed");
    assert_eq!(unwrapped.as_bytes(), &expected_user_key);

    // Tampered MAC on Type 2 wrapped user key must fail decryption
    let parts: Vec<&str> = wrapped_type2
        .0
        .strip_prefix("2.")
        .unwrap()
        .split('|')
        .collect();
    let mut mac_bytes = STANDARD.decode(parts[2]).expect("valid base64 MAC");
    mac_bytes[0] ^= 0xff;
    let tampered = EncryptedBlob(format!(
        "2.{}|{}|{}",
        parts[0],
        parts[1],
        STANDARD.encode(&mac_bytes)
    ));
    assert_eq!(
        engine.unwrap_user_key(&mk, &tampered).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Unsupported encryption version prefix must be rejected
    assert_eq!(
        engine
            .unwrap_user_key(&mk, &EncryptedBlob("7.AAAA".to_string()))
            .unwrap_err(),
        CryptoError::UnsupportedEncryptionVersion("7".to_string())
    );

    // Invalid master key length must be rejected
    let bad_mk = MasterKey::new(vec![0u8; 16]);
    assert_eq!(
        engine.unwrap_user_key(&bad_mk, &wrapped_type2).unwrap_err(),
        CryptoError::InvalidKey
    );
}

#[test]
fn test_v1_aes256_cbc_hmac_roundtrip_and_tampered_mac_rejected() {
    let engine = DefaultCryptoEngine;
    let key: Vec<u8> = (0u8..64).collect();
    let plaintext = b"hello freshwarden v1 secret payload";

    let blob = engine
        .encrypt_v1(plaintext, &key)
        .expect("encrypt_v1 should succeed");
    assert!(
        blob.0.starts_with("2."),
        "expected Type 2 prefix, got: {}",
        blob.0
    );
    let body = blob.0.strip_prefix("2.").unwrap();
    let parts: Vec<&str> = body.split('|').collect();
    assert_eq!(parts.len(), 3, "expected 2.<iv>|<ct>|<mac> format");

    let decrypted = engine
        .decrypt_v1(&blob, &key)
        .expect("decrypt_v1 should succeed");
    assert_eq!(decrypted.as_slice(), plaintext);

    // Tamper MAC bytes -> InvalidMac
    let mut mac_bytes = STANDARD.decode(parts[2]).expect("valid base64 MAC");
    mac_bytes[0] ^= 0xff;
    let tampered_mac_blob = EncryptedBlob(format!(
        "2.{}|{}|{}",
        parts[0],
        parts[1],
        STANDARD.encode(&mac_bytes)
    ));
    assert_eq!(
        engine.decrypt_v1(&tampered_mac_blob, &key).unwrap_err(),
        CryptoError::InvalidMac
    );

    // Tamper ciphertext bytes -> InvalidMac
    let mut ct_bytes = STANDARD.decode(parts[1]).expect("valid base64 ct");
    ct_bytes[0] ^= 0x01;
    let tampered_ct_blob = EncryptedBlob(format!(
        "2.{}|{}|{}",
        parts[0],
        STANDARD.encode(&ct_bytes),
        parts[2]
    ));
    assert_eq!(
        engine.decrypt_v1(&tampered_ct_blob, &key).unwrap_err(),
        CryptoError::InvalidMac
    );

    // Unsupported encryption version -> UnsupportedEncryptionVersion
    let v7 = EncryptedBlob("7.AAAA".to_string());
    assert_eq!(
        engine.decrypt_v1(&v7, &key).unwrap_err(),
        CryptoError::UnsupportedEncryptionVersion("7".to_string())
    );

    // Wrong key length (32 bytes instead of 64 bytes) -> InvalidKey
    let short_key = vec![0u8; 32];
    assert_eq!(
        engine.encrypt_v1(plaintext, &short_key).unwrap_err(),
        CryptoError::InvalidKey
    );
    assert_eq!(
        engine.decrypt_v1(&blob, &short_key).unwrap_err(),
        CryptoError::InvalidKey
    );
}

#[test]
fn test_v1_unwrap_org_key_rsa_oaep() {
    let engine = DefaultCryptoEngine;
    let private_key_der = pem_to_der(TEST_RSA_PRIVATE_KEY_PEM);

    let org_key_type4 = engine
        .unwrap_org_key_rsa(
            &private_key_der,
            &EncryptedBlob(TEST_RSA_OAEP_SHA1_TYPE4.to_string()),
        )
        .expect("Type 4 RSA-OAEP-SHA1 unwrap should succeed");
    assert_eq!(org_key_type4.as_bytes().len(), 64);

    // Cross-check against the companion Type 3 vector for the same seeded key
    let org_key_type3 = engine
        .unwrap_org_key_rsa(
            &private_key_der,
            &EncryptedBlob(TEST_RSA_OAEP_SHA256_TYPE3.to_string()),
        )
        .expect("Type 3 RSA-OAEP-SHA256 unwrap should succeed");
    assert_eq!(org_key_type4.as_bytes(), org_key_type3.as_bytes());

    // Invalid DER key -> InvalidKey
    assert_eq!(
        engine
            .unwrap_org_key_rsa(
                b"not-a-valid-der-key",
                &EncryptedBlob(TEST_RSA_OAEP_SHA1_TYPE4.to_string()),
            )
            .unwrap_err(),
        CryptoError::InvalidKey
    );

    // Unsupported version prefix -> UnsupportedEncryptionVersion
    assert!(matches!(
        engine.unwrap_org_key_rsa(&private_key_der, &EncryptedBlob("9.AAAA".to_string())),
        Err(CryptoError::UnsupportedEncryptionVersion(_))
    ));
}

#[test]
fn test_v1_attachment_roundtrip() {
    let engine = DefaultCryptoEngine;
    let key: Vec<u8> = (10u8..74).collect();

    // Test empty, small, and >8 KiB multi-chunk payloads
    let large_payload: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
    for payload in [
        b"".as_slice(),
        b"attachment-bytes",
        large_payload.as_slice(),
    ] {
        let encrypted = engine
            .encrypt_attachment_v1(payload, &key)
            .expect("encrypt_attachment_v1 should succeed");
        assert_eq!(
            encrypted.first().copied(),
            Some(0x02),
            "expected legacy stream discriminator 0x02"
        );
        if !payload.is_empty() {
            assert_ne!(&encrypted[1 + 48..], payload);
        }

        let decrypted = engine
            .decrypt_attachment_v1(&encrypted, &key)
            .expect("decrypt_attachment_v1 should succeed");
        assert_eq!(decrypted.as_slice(), payload);

        // Tamper a byte in the MAC header -> InvalidMac
        let mut tampered = encrypted.clone();
        tampered[20] ^= 0xff;
        assert_eq!(
            engine.decrypt_attachment_v1(&tampered, &key).unwrap_err(),
            CryptoError::InvalidMac
        );
    }

    // Wrong discriminator -> UnsupportedEncryptionVersion
    let bad_disc = vec![0x99u8; 64];
    assert!(matches!(
        engine.decrypt_attachment_v1(&bad_disc, &key),
        Err(CryptoError::UnsupportedEncryptionVersion(_))
    ));

    // Truncated stream -> DecryptionFailed
    assert_eq!(
        engine
            .decrypt_attachment_v1(&[0x02, 1, 2, 3], &key)
            .unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn test_key_debug_output_redacted() {
    let raw_ascii = b"super-secret-key-material-012345";
    let hex_needle = "73757065722d7365"; // "super-se" in hex

    let master_key = MasterKey::new(raw_ascii.to_vec());
    let user_key = UserKey::new(raw_ascii.to_vec());
    let org_key = OrgKey::new(raw_ascii.to_vec());
    let cipher_key = CipherKey::new(raw_ascii.to_vec());
    let payload = DecryptedPayload {
        plaintext: Zeroizing::new(raw_ascii.to_vec()),
        profile: EncryptionProfile::V1,
        signature: SignatureStatus::Missing,
    };

    for dbg in [
        format!("{master_key:?}"),
        format!("{user_key:?}"),
        format!("{org_key:?}"),
        format!("{cipher_key:?}"),
    ] {
        assert_eq!(dbg, "[REDACTED]");
        assert!(!dbg.contains("super-secret"));
        assert!(!dbg.to_ascii_lowercase().contains(hex_needle));
    }

    let payload_dbg = format!("{payload:?}");
    assert!(payload_dbg.contains("[REDACTED]"));
    assert!(!payload_dbg.contains("super-secret"));
    assert!(!payload_dbg.to_ascii_lowercase().contains(hex_needle));
}

#[test]
fn test_deprecated_rsa_hmac_types_5_and_6_rejected() {
    let engine = DefaultCryptoEngine;
    let private_key_der = pem_to_der(TEST_RSA_PRIVATE_KEY_PEM);

    assert_eq!(
        fw_crypto::detect_profile("5.AAAA|BBBB"),
        EncryptionProfile::Unknown("5.".to_string())
    );
    assert_eq!(
        fw_crypto::detect_profile("6.AAAA|BBBB"),
        EncryptionProfile::Unknown("6.".to_string())
    );

    assert_eq!(
        engine
            .unwrap_org_key_rsa(&private_key_der, &EncryptedBlob("5.AAAA|BBBB".to_string()))
            .unwrap_err(),
        CryptoError::UnsupportedEncryptionVersion("5".to_string())
    );
    assert_eq!(
        engine
            .unwrap_org_key_rsa(&private_key_der, &EncryptedBlob("6.AAAA|BBBB".to_string()))
            .unwrap_err(),
        CryptoError::UnsupportedEncryptionVersion("6".to_string())
    );
    assert_eq!(
        engine
            .decrypt_v1(&EncryptedBlob("0.AAAA|BBBB".to_string()), &[0u8; 64])
            .unwrap_err(),
        CryptoError::UnsupportedEncryptionVersion("0".to_string())
    );
}
