use std::io::{self, Read};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use fw_crypto::{
    encapsulate_org_key_v2, generate_org_keypair_v2, generate_xaes256_gcm_key, wrap_org_key_v2,
    ContainerKey, CryptoEngine as _, DefaultCryptoEngine, EncryptContext, EncryptionProfile,
    KdfConfig, OrgKey, UserKey,
};
use serde_json::{json, Value};

fn generate_user_bundle(
    engine: &DefaultCryptoEngine,
    email: &str,
    password: &str,
    kdf_iterations: u32,
    org_key: &OrgKey,
    org_key_mode: &str,
) -> Result<Value, fw_crypto::CryptoError> {
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: kdf_iterations,
    };
    let master_key = engine.derive_master_key(email, password, &kdf)?;
    let master_password_hash = engine.hash_master_password(password, &master_key)?;
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let user_symmetric_key = engine.wrap_user_key(&master_key, &user_key)?.0;

    let (org_pub_key, org_priv_key) = generate_org_keypair_v2()?;
    let encrypted_private_key = engine
        .encrypt_for_container(
            &org_priv_key,
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )?
        .0;

    let wrapped_org_key = match org_key_mode {
        "cose-encrypt" => encapsulate_org_key_v2(&org_pub_key, org_key, None)?.0,
        "type7" => wrap_org_key_v2(&user_key, org_key, None)?.0,
        _ => unreachable!(),
    };

    Ok(json!({
        "masterPasswordHash": master_password_hash,
        "userSymmetricKey": user_symmetric_key,
        "publicKey": STANDARD.encode(&org_pub_key),
        "encryptedPrivateKey": encrypted_private_key,
        "orgKey": wrapped_org_key,
    }))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        return Err(
            "usage: gen_v2_interop_material <email> <kdf_iterations> [--org-key-mode cose-encrypt|type7] [--member-email <email>]"
                .into(),
        );
    }
    let email = &args[0];
    let kdf_iterations: u32 = args[1].parse()?;
    let mut org_key_mode = "cose-encrypt".to_string();
    let mut member_email: Option<String> = None;
    let mut idx = 2;
    while idx < args.len() {
        match args[idx].as_str() {
            "--org-key-mode" => {
                let value = args
                    .get(idx + 1)
                    .ok_or("--org-key-mode requires cose-encrypt or type7")?;
                if value != "cose-encrypt" && value != "type7" {
                    return Err(format!("unsupported --org-key-mode: {value}").into());
                }
                org_key_mode = value.clone();
                idx += 2;
            }
            "--member-email" => {
                let value = args
                    .get(idx + 1)
                    .ok_or("--member-email requires an email address")?;
                member_email = Some(value.clone());
                idx += 2;
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    let mut stdin_buf = String::new();
    io::stdin().read_to_string(&mut stdin_buf)?;
    let mut lines = stdin_buf.lines();
    let password = lines.next().unwrap_or("").trim_end_matches('\r');
    if password.is_empty() {
        return Err("password must be provided on stdin".into());
    }

    let engine = DefaultCryptoEngine;
    let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let encrypt_col_name = |name: &str| -> Result<String, fw_crypto::CryptoError> {
        Ok(engine
            .encrypt_for_container(
                name.as_bytes(),
                &EncryptContext {
                    container_profile: EncryptionProfile::V2,
                    container_key: ContainerKey::Org(&org_key),
                    existing_item_profile: Some(EncryptionProfile::V2),
                    cipher_key: None,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: false,
                },
            )?
            .0)
    };

    let mut out = generate_user_bundle(
        &engine,
        email,
        password,
        kdf_iterations,
        &org_key,
        &org_key_mode,
    )?;
    let obj = out.as_object_mut().expect("JSON object");
    obj.insert(
        "writableCollectionName".to_string(),
        json!(encrypt_col_name("V2 Writable")?),
    );
    obj.insert(
        "readonlyCollectionName".to_string(),
        json!(encrypt_col_name("V2 ReadOnly")?),
    );
    if let Some(m_email) = member_email {
        let m_password = lines.next().unwrap_or(password).trim_end_matches('\r');
        let m_password = if m_password.is_empty() {
            password
        } else {
            m_password
        };
        obj.insert(
            "member".to_string(),
            generate_user_bundle(
                &engine,
                &m_email,
                m_password,
                kdf_iterations,
                &org_key,
                &org_key_mode,
            )?,
        );
    }

    println!("{out}");
    Ok(())
}
