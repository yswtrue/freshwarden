use base64::{engine::general_purpose::STANDARD, Engine as _};
use fw_crypto::{
    detect_profile, encapsulate_org_key_v2, generate_org_keypair_v2, generate_signing_keypair,
    generate_xaes256_gcm_key, generate_xchacha20_poly1305_key, wrap_org_key_v2, wrap_user_key_v2,
    CipherKey, ContainerKey, CryptoEngine, CryptoError, DecryptContext, DefaultCryptoEngine,
    EncryptContext, EncryptedBlob, EncryptionProfile, KdfConfig, OrgKey, SignatureStatus,
    SigningKeyHandle, UserKey,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

fn make_v2_user_key() -> UserKey {
    let ck = generate_xaes256_gcm_key();
    UserKey::new(ck.as_bytes().to_vec())
}

fn make_v1_user_key() -> UserKey {
    let engine = DefaultCryptoEngine;
    let ck = engine
        .generate_cipher_key(&EncryptionProfile::V1)
        .expect("v1 key generation should succeed");
    UserKey::new(ck.as_bytes().to_vec())
}

fn make_v2_org_key() -> OrgKey {
    let ck = generate_xaes256_gcm_key();
    OrgKey::new(ck.as_bytes().to_vec())
}

fn make_v1_org_key() -> OrgKey {
    let engine = DefaultCryptoEngine;
    let ck = engine
        .generate_cipher_key(&EncryptionProfile::V1)
        .expect("v1 org key generation should succeed");
    OrgKey::new(ck.as_bytes().to_vec())
}

fn tamper_second_pipe_segment_b64(blob: &EncryptedBlob) -> EncryptedBlob {
    let (prefix, sig_b64) = blob
        .0
        .split_once('|')
        .expect("signed blob must contain detached signature segment");
    let mut sig_bytes = STANDARD.decode(sig_b64).expect("valid signature base64");
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0x01;
    EncryptedBlob(format!("{prefix}|{}", STANDARD.encode(sig_bytes)))
}

#[test]
fn test_detect_profile_classifies_v1_v2_and_unknown() {
    assert_eq!(detect_profile("2.abc|def|ghi"), EncryptionProfile::V1);
    assert_eq!(detect_profile("0.abc|def"), EncryptionProfile::V1);
    assert_eq!(detect_profile("3.abc"), EncryptionProfile::V1);
    assert_eq!(detect_profile("4.abc"), EncryptionProfile::V1);
    assert_eq!(detect_profile("7.g1g/owE6"), EncryptionProfile::V2);
    assert_eq!(
        detect_profile("99.foo"),
        EncryptionProfile::Unknown("99.".to_string())
    );
    assert_eq!(
        detect_profile("8.bar"),
        EncryptionProfile::Unknown("8.".to_string())
    );
    assert_eq!(
        detect_profile("5.abc|def"),
        EncryptionProfile::Unknown("5.".to_string())
    );
    assert_eq!(
        detect_profile("not-a-valid-enc-string"),
        EncryptionProfile::Unknown("unknown".to_string())
    );

    // Real composite ML-KEM UnsignedSharedKey (unprefixed COSE_Encrypt) must classify as V2.
    let (pub_bytes, _priv_bytes) =
        generate_org_keypair_v2().expect("ML-KEM keypair generation should succeed");
    let org_key = make_v2_org_key();
    let encapsulated = encapsulate_org_key_v2(&pub_bytes, &org_key, None)
        .expect("ML-KEM encapsulation should succeed");
    assert_eq!(detect_profile(&encapsulated.0), EncryptionProfile::V2);
}

#[test]
fn test_v2_cose_xaes256gcm_and_xchacha20poly1305_roundtrip() {
    let engine = DefaultCryptoEngine;
    let plaintext = b"freshwarden v2 COSE_Encrypt0 secret payload";

    for (label, cipher_key) in [
        ("XAES-256-GCM", generate_xaes256_gcm_key()),
        ("XChaCha20-Poly1305", generate_xchacha20_poly1305_key()),
    ] {
        let container_user_key = make_v2_user_key();
        let enc_ctx = EncryptContext {
            container_profile: EncryptionProfile::V2,
            container_key: ContainerKey::User(&container_user_key),
            existing_item_profile: None,
            cipher_key: Some(&cipher_key),
            signing_key: None,
            allow_explicit_org_v1_downgrade: false,
        };
        let blob = engine
            .encrypt_for_container(plaintext, &enc_ctx)
            .unwrap_or_else(|e| panic!("{label} encrypt failed: {e}"));
        assert!(blob.0.starts_with("7."), "{label} must produce type-7 COSE");
        assert_eq!(detect_profile(&blob.0), EncryptionProfile::V2);

        let dec_ctx = DecryptContext {
            container_key: ContainerKey::User(&container_user_key),
            cipher_key: Some(&cipher_key),
            verifying_key: None,
            require_signature_if_present: false,
        };
        let decrypted = engine
            .decrypt_auto(&blob, &dec_ctx)
            .unwrap_or_else(|e| panic!("{label} decrypt failed: {e}"));
        assert_eq!(decrypted.plaintext.as_slice(), plaintext);
        assert_eq!(decrypted.profile, EncryptionProfile::V2);
        assert_eq!(decrypted.signature, SignatureStatus::Missing);

        // Wrong key must fail closed.
        let wrong_key = generate_xaes256_gcm_key();
        let wrong_ctx = DecryptContext {
            container_key: ContainerKey::User(&container_user_key),
            cipher_key: Some(&wrong_key),
            verifying_key: None,
            require_signature_if_present: false,
        };
        assert_eq!(
            engine.decrypt_auto(&blob, &wrong_ctx).unwrap_err(),
            CryptoError::DecryptionFailed
        );

        // Tampered ciphertext bytes must fail closed.
        let raw_b64 = blob.0.strip_prefix("7.").unwrap();
        let mut raw = STANDARD.decode(raw_b64).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = EncryptedBlob(format!("7.{}", STANDARD.encode(raw)));
        assert_eq!(
            engine.decrypt_auto(&tampered, &dec_ctx).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }
}

#[test]
fn test_v2_per_cipher_key_and_org_v2_key_roundtrip() {
    let engine = DefaultCryptoEngine;
    let user_key = make_v2_user_key();
    let (signing_key, verifying_key) = generate_signing_keypair();

    // SigningKeyHandle must redact Debug and implement ZeroizeOnDrop.
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SigningKeyHandle>();
    assert_eq!(format!("{signing_key:?}"), "[REDACTED]");

    // Per-cipher key generation, wrapping under user key, unwrapping, and item roundtrip.
    let cipher_key = engine
        .generate_cipher_key(&EncryptionProfile::V2)
        .expect("v2 cipher key generation should succeed");
    let wrapped_ck = engine
        .encrypt_for_container(
            cipher_key.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: Some(&signing_key),
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("wrapping per-cipher key should succeed");
    assert_eq!(detect_profile(&wrapped_ck.0), EncryptionProfile::V2);

    let unwrapped_ck_payload = engine
        .decrypt_auto(
            &wrapped_ck,
            &DecryptContext {
                container_key: ContainerKey::User(&user_key),
                cipher_key: None,
                verifying_key: Some(&verifying_key),
                require_signature_if_present: true,
            },
        )
        .expect("unwrapping per-cipher key should succeed");
    assert_eq!(unwrapped_ck_payload.profile, EncryptionProfile::V2);
    assert_eq!(unwrapped_ck_payload.signature, SignatureStatus::Verified);
    let unwrapped_ck = CipherKey::new(unwrapped_ck_payload.plaintext.to_vec());

    let item_secret = b"per-cipher encrypted login password";
    let item_blob = engine
        .encrypt_for_container(
            item_secret,
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: Some(&unwrapped_ck),
                signing_key: Some(&signing_key),
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("item encryption with per-cipher key should succeed");
    let dec_item = engine
        .decrypt_auto(
            &item_blob,
            &DecryptContext {
                container_key: ContainerKey::User(&user_key),
                cipher_key: Some(&unwrapped_ck),
                verifying_key: Some(&verifying_key),
                require_signature_if_present: true,
            },
        )
        .expect("item decryption with per-cipher key should succeed");
    assert_eq!(dec_item.plaintext.as_slice(), item_secret);
    assert_eq!(dec_item.signature, SignatureStatus::Verified);

    // Org v2 key unwrap: (a) symmetric v2 wrap under user key, signed.
    let org_key_sym = make_v2_org_key();
    let wrapped_org_sym = wrap_org_key_v2(&user_key, &org_key_sym, Some(&signing_key))
        .expect("symmetric org key wrap should succeed");
    let (unwrapped_org_sym, sym_sig) = engine
        .unwrap_org_key_v2(&user_key, &[], &wrapped_org_sym, Some(&verifying_key))
        .expect("symmetric org key unwrap should succeed");
    assert_eq!(unwrapped_org_sym.as_bytes(), org_key_sym.as_bytes());
    assert_eq!(sym_sig, SignatureStatus::Verified);

    // Org v2 key unwrap: (b) composite ML-KEM-1024 + ECDH-P384 UnsignedSharedKey with encrypted private key.
    let (pub_bytes, priv_bytes): (Vec<u8>, Zeroizing<Vec<u8>>) =
        generate_org_keypair_v2().expect("ML-KEM keypair generation should succeed");
    let encrypted_priv_key = engine
        .encrypt_for_container(
            priv_bytes.as_slice(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("encrypting ML-KEM private key should succeed");
    let org_key_pq = make_v2_org_key();
    let wrapped_org_pq = encapsulate_org_key_v2(&pub_bytes, &org_key_pq, Some(&signing_key))
        .expect("ML-KEM org key encapsulation should succeed");
    let (unwrapped_org_pq, pq_sig) = engine
        .unwrap_org_key_v2(
            &user_key,
            encrypted_priv_key.0.as_bytes(),
            &wrapped_org_pq,
            Some(&verifying_key),
        )
        .expect("ML-KEM org key unwrap should succeed");
    assert_eq!(unwrapped_org_pq.as_bytes(), org_key_pq.as_bytes());
    assert_eq!(pq_sig, SignatureStatus::Verified);

    // Encrypt and decrypt an org item with the unwrapped org v2 key.
    let org_blob = engine
        .encrypt_for_container(
            b"org v2 secret",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&unwrapped_org_pq),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("org v2 encryption should succeed");
    let org_dec = engine
        .decrypt_auto(
            &org_blob,
            &DecryptContext {
                container_key: ContainerKey::Org(&unwrapped_org_pq),
                cipher_key: None,
                verifying_key: None,
                require_signature_if_present: false,
            },
        )
        .expect("org v2 decryption should succeed");
    assert_eq!(org_dec.plaintext.as_slice(), b"org v2 secret");
    assert_eq!(org_dec.profile, EncryptionProfile::V2);
}

#[test]
fn test_v2_attachment_roundtrip() {
    let engine = DefaultCryptoEngine;
    let user_key = make_v2_user_key();
    let attachment_data = vec![0x42u8; 4096];

    let enc_ctx = EncryptContext {
        container_profile: EncryptionProfile::V2,
        container_key: ContainerKey::User(&user_key),
        existing_item_profile: None,
        cipher_key: None,
        signing_key: None,
        allow_explicit_org_v1_downgrade: false,
    };
    let ciphertext = engine
        .encrypt_attachment_auto(&attachment_data, &enc_ctx)
        .expect("v2 attachment encryption should succeed");
    assert_eq!(ciphertext.first().copied(), Some(0x07));

    let dec_ctx = DecryptContext {
        container_key: ContainerKey::User(&user_key),
        cipher_key: None,
        verifying_key: None,
        require_signature_if_present: false,
    };
    let plaintext = engine
        .decrypt_attachment_auto(&ciphertext, &EncryptionProfile::V2, &dec_ctx)
        .expect("v2 attachment decryption should succeed");
    assert_eq!(plaintext.as_slice(), attachment_data.as_slice());

    // Tampered attachment ciphertext must fail closed.
    let mut tampered = ciphertext.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        engine
            .decrypt_attachment_auto(&tampered, &EncryptionProfile::V2, &dec_ctx)
            .unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Downgrade (V2 profile or V2 key paired with 0x02 V1 attachment) must fail closed.
    let v1_key = make_v1_user_key();
    let v1_att_ct = engine
        .encrypt_attachment_v1(&attachment_data, v1_key.as_bytes())
        .expect("v1 attachment encrypt");
    assert_eq!(v1_att_ct.first().copied(), Some(0x02));
    assert_eq!(
        engine
            .decrypt_attachment_auto(&v1_att_ct, &EncryptionProfile::V2, &dec_ctx)
            .unwrap_err(),
        CryptoError::DowngradeBlocked
    );
    assert_eq!(
        engine
            .decrypt_attachment_auto(&v1_att_ct, &EncryptionProfile::V1, &dec_ctx)
            .unwrap_err(),
        CryptoError::DowngradeBlocked
    );

    // Unknown discriminator or unknown profile must fail closed.
    let mut bad_disc = ciphertext.clone();
    bad_disc[0] = 0x99;
    assert_eq!(
        engine
            .decrypt_attachment_auto(&bad_disc, &EncryptionProfile::V2, &dec_ctx)
            .unwrap_err(),
        CryptoError::UnsupportedEncryptionVersion("0x99".to_string())
    );
    assert_eq!(
        engine
            .decrypt_attachment_auto(
                &ciphertext,
                &EncryptionProfile::Unknown("99.".to_string()),
                &dec_ctx,
            )
            .unwrap_err(),
        CryptoError::UnsupportedEncryptionVersion("99.".to_string())
    );

    // 0x07 COSE attachment encrypted with an Aes256CbcHmac (V1) key must dispatch on 0x07 and succeed.
    const OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0: &[u8] = &[
        131, 88, 28, 163, 1, 58, 0, 1, 17, 122, 3, 24, 42, 4, 80, 172, 78, 207, 251, 46, 8, 122,
        89, 24, 13, 29, 209, 153, 80, 184, 233, 161, 5, 80, 55, 75, 115, 189, 172, 49, 197, 173,
        86, 194, 208, 7, 37, 220, 26, 141, 88, 64, 126, 139, 170, 11, 45, 71, 157, 51, 11, 88, 143,
        209, 55, 20, 233, 101, 18, 59, 6, 218, 67, 253, 125, 84, 62, 121, 185, 250, 218, 33, 162,
        128, 77, 180, 157, 50, 13, 17, 9, 106, 214, 220, 241, 165, 121, 26, 202, 211, 185, 2, 17,
        180, 133, 229, 38, 180, 249, 13, 113, 124, 67, 36, 112, 254,
    ];
    let mut cose_v1_att = Vec::with_capacity(1 + OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0.len());
    cose_v1_att.push(0x07);
    cose_v1_att.extend_from_slice(OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0);
    let official_v1_key = UserKey::new((0u8..64).collect());
    let official_v1_ctx = DecryptContext {
        container_key: ContainerKey::User(&official_v1_key),
        cipher_key: None,
        verifying_key: None,
        require_signature_if_present: false,
    };
    let dec_cose_v1 = engine
        .decrypt_attachment_auto(&cose_v1_att, &EncryptionProfile::V1, &official_v1_ctx)
        .expect("0x07 COSE attachment with Aes256CbcHmac key must succeed");
    assert_eq!(dec_cose_v1.as_slice(), b"Message test vector");

    // Requesting a signature on a v2 attachment write must fail closed rather than dropping it.
    let (signing_key, _verifying_key) = generate_signing_keypair();
    let signed_att_err = engine
        .encrypt_attachment_auto(
            &attachment_data,
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: Some(&signing_key),
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap_err();
    assert_eq!(
        signed_att_err,
        CryptoError::UnsupportedEncryptionVersion("v2-attachment-signature".to_string())
    );
}

#[test]
fn test_v2_fail_closed_and_no_silent_downgrade() {
    let engine = DefaultCryptoEngine;
    let v1_org_key = make_v1_org_key();
    let v2_user_key = make_v2_user_key();

    // 1. Unknown container_profile must return UnsupportedEncryptionVersion.
    let err = engine
        .encrypt_for_container(
            b"secret",
            &EncryptContext {
                container_profile: EncryptionProfile::Unknown("99.".to_string()),
                container_key: ContainerKey::User(&v2_user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        CryptoError::UnsupportedEncryptionVersion("99.".to_string())
    );

    // Unknown existing_item_profile must also fail closed.
    let err = engine
        .encrypt_for_container(
            b"secret",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&v2_user_key),
                existing_item_profile: Some(EncryptionProfile::Unknown("99.".to_string())),
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        CryptoError::UnsupportedEncryptionVersion("99.".to_string())
    );

    // Unknown encrypted blob on decrypt_auto must fail closed.
    let err = engine
        .decrypt_auto(
            &EncryptedBlob("99.opaque-payload".to_string()),
            &DecryptContext {
                container_key: ContainerKey::User(&v2_user_key),
                cipher_key: None,
                verifying_key: None,
                require_signature_if_present: false,
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        CryptoError::UnsupportedEncryptionVersion("99.".to_string())
    );

    // 2. existing_item_profile = Some(V2) -> container_profile = V1 with downgrade=false must block.
    let err = engine
        .encrypt_for_container(
            b"secret",
            &EncryptContext {
                container_profile: EncryptionProfile::V1,
                container_key: ContainerKey::Org(&v1_org_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap_err();
    assert_eq!(err, CryptoError::DowngradeBlocked);

    // Attachment downgrade without explicit opt-in must also block.
    let err = engine
        .encrypt_attachment_auto(
            b"file-bytes",
            &EncryptContext {
                container_profile: EncryptionProfile::V1,
                container_key: ContainerKey::Org(&v1_org_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap_err();
    assert_eq!(err, CryptoError::DowngradeBlocked);

    // 3. Explicit allow_explicit_org_v1_downgrade = true allows re-encrypting to V1.
    let downgraded_blob = engine
        .encrypt_for_container(
            b"secret",
            &EncryptContext {
                container_profile: EncryptionProfile::V1,
                container_key: ContainerKey::Org(&v1_org_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: true,
            },
        )
        .expect("explicit org v1 downgrade should succeed");
    assert_eq!(detect_profile(&downgraded_blob.0), EncryptionProfile::V1);
    let dec = engine
        .decrypt_auto(
            &downgraded_blob,
            &DecryptContext {
                container_key: ContainerKey::Org(&v1_org_key),
                cipher_key: None,
                verifying_key: None,
                require_signature_if_present: false,
            },
        )
        .expect("decrypting downgraded v1 blob should succeed");
    assert_eq!(dec.plaintext.as_slice(), b"secret");
    assert_eq!(dec.profile, EncryptionProfile::V1);

    // Sanity check: v1 user key works for normal v1 container write too.
    let v1_user_key = make_v1_user_key();
    let v1_blob = engine
        .encrypt_for_container(
            b"legacy",
            &EncryptContext {
                container_profile: EncryptionProfile::V1,
                container_key: ContainerKey::User(&v1_user_key),
                existing_item_profile: Some(EncryptionProfile::V1),
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("v1 container encrypt should succeed");
    assert_eq!(detect_profile(&v1_blob.0), EncryptionProfile::V1);
}

#[test]
fn test_v2_invalid_signature_flags_and_blocks_overwrite() {
    let engine = DefaultCryptoEngine;
    let user_key = make_v2_user_key();
    let (signing_key, verifying_key) = generate_signing_keypair();

    let signed_blob = engine
        .encrypt_for_container(
            b"signed v2 note",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: Some(&signing_key),
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("signed v2 encryption should succeed");
    let tampered_blob = tamper_second_pipe_segment_b64(&signed_blob);

    // Soft verification flags Invalid(_) without swallowing it.
    let flagged = engine
        .decrypt_auto(
            &tampered_blob,
            &DecryptContext {
                container_key: ContainerKey::User(&user_key),
                cipher_key: None,
                verifying_key: Some(&verifying_key),
                require_signature_if_present: false,
            },
        )
        .expect("soft-verify decrypt should return payload with Invalid signature status");
    assert_eq!(flagged.plaintext.as_slice(), b"signed v2 note");
    assert!(matches!(flagged.signature, SignatureStatus::Invalid(_)));

    // Strict mode blocks with InvalidSignature error.
    let strict_err = engine
        .decrypt_auto(
            &tampered_blob,
            &DecryptContext {
                container_key: ContainerKey::User(&user_key),
                cipher_key: None,
                verifying_key: Some(&verifying_key),
                require_signature_if_present: true,
            },
        )
        .unwrap_err();
    assert!(matches!(strict_err, CryptoError::InvalidSignature(_)));

    // unwrap_user_key_v2 verifies valid signature and returns Invalid when tampered.
    let master_key = engine
        .derive_master_key(
            "v2@example.com",
            "correct-horse-battery-staple",
            &KdfConfig::Pbkdf2Sha256 {
                iterations: 100_000,
            },
        )
        .expect("master key derivation should succeed");
    let wrapped_user_key = wrap_user_key_v2(&master_key, &user_key, Some(&signing_key))
        .expect("wrapping user key v2 should succeed");
    let (unwrapped_ok, status_ok) = engine
        .unwrap_user_key_v2(&master_key, &wrapped_user_key, Some(&verifying_key))
        .expect("valid signed user key v2 unwrap should succeed");
    assert_eq!(unwrapped_ok.as_bytes(), user_key.as_bytes());
    assert_eq!(status_ok, SignatureStatus::Verified);

    let tampered_user_key = tamper_second_pipe_segment_b64(&wrapped_user_key);
    let (unwrapped_bad, status_bad) = engine
        .unwrap_user_key_v2(&master_key, &tampered_user_key, Some(&verifying_key))
        .expect("tampered signature should surface as SignatureStatus::Invalid");
    assert_eq!(unwrapped_bad.as_bytes(), user_key.as_bytes());
    assert!(matches!(status_bad, SignatureStatus::Invalid(_)));

    // Missing verifying key on a signed blob must also fail closed as Invalid.
    let (_unwrapped_no_vk, status_no_vk) = engine
        .unwrap_user_key_v2(&master_key, &wrapped_user_key, None)
        .expect("missing verifying key should surface as SignatureStatus::Invalid");
    assert!(matches!(status_no_vk, SignatureStatus::Invalid(_)));

    // Cross-domain signature replay (user-key signature transplanted onto encrypted data) must fail.
    let (_uk_base, uk_sig) = wrapped_user_key.0.split_once('|').unwrap();
    let (data_base, _data_sig) = signed_blob.0.split_once('|').unwrap();
    let replayed_blob = EncryptedBlob(format!("{data_base}|{uk_sig}"));
    let replay_err = engine
        .decrypt_auto(
            &replayed_blob,
            &DecryptContext {
                container_key: ContainerKey::User(&user_key),
                cipher_key: None,
                verifying_key: Some(&verifying_key),
                require_signature_if_present: true,
            },
        )
        .unwrap_err();
    assert!(matches!(replay_err, CryptoError::InvalidSignature(_)));

    // Requesting a signature on a V1 container write must fail closed rather than dropping it.
    let v1_user_key = make_v1_user_key();
    let v1_sig_err = engine
        .encrypt_for_container(
            b"unsigned-only-v1",
            &EncryptContext {
                container_profile: EncryptionProfile::V1,
                container_key: ContainerKey::User(&v1_user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: Some(&signing_key),
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap_err();
    assert_eq!(
        v1_sig_err,
        CryptoError::UnsupportedEncryptionVersion("v1-signature".to_string())
    );
}

#[test]
fn test_classify_symmetric_key_distinguishes_v1_v2_and_invalid() {
    let v1_key = make_v1_user_key();
    assert_eq!(
        fw_crypto::classify_symmetric_key(v1_key.as_bytes()),
        EncryptionProfile::V1
    );

    let xaes_key = fw_crypto::generate_xaes256_gcm_key();
    assert_eq!(
        fw_crypto::classify_symmetric_key(xaes_key.as_bytes()),
        EncryptionProfile::V2
    );

    let xchacha_key = fw_crypto::generate_xchacha20_poly1305_key();
    assert_eq!(
        fw_crypto::classify_symmetric_key(xchacha_key.as_bytes()),
        EncryptionProfile::V2
    );

    assert!(matches!(
        fw_crypto::classify_symmetric_key(&[0u8; 32]),
        EncryptionProfile::Unknown(_)
    ));
    assert!(matches!(
        fw_crypto::classify_symmetric_key(&[]),
        EncryptionProfile::Unknown(_)
    ));
}

#[test]
fn test_detect_profile_recognizes_signed_v2_asymmetric_org_key() {
    let engine = DefaultCryptoEngine;
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let (pub_key, priv_key) = generate_org_keypair_v2().expect("generate_org_keypair_v2");
    let (sk, vk) = generate_signing_keypair();

    let signed_enc_org_key =
        encapsulate_org_key_v2(&pub_key, &org_key, Some(&sk)).expect("encapsulate signed org key");
    assert!(
        signed_enc_org_key.0.contains('|'),
        "signed asymmetric org key must include detached signature separator"
    );
    assert_eq!(
        detect_profile(&signed_enc_org_key.0),
        EncryptionProfile::V2,
        "detect_profile must strip detached |<sig> before UnsignedSharedKey::from_str"
    );

    let (unwrapped, sig_status) = engine
        .unwrap_org_key_v2(
            &user_key,
            priv_key.as_slice(),
            &signed_enc_org_key,
            Some(&vk),
        )
        .expect("unwrap signed asymmetric org key");
    assert_eq!(unwrapped.as_bytes(), org_key.as_bytes());
    assert_eq!(sig_status, SignatureStatus::Verified);
}
