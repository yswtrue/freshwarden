use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fw_api::{BitwardenApiClient, RawCipherJson, ServerEndpoints};
use fw_core::{
    CoreError, CustomField, ExportFormat, LoginData, LoginUri, NewVaultItem, SystemClock,
    UriMatchType, VaultCore, VaultItem, VaultItemData,
};
use fw_crypto::{
    decrypt_password_protected_export, generate_signing_keypair, DefaultCryptoEngine,
    EncryptionProfile, SignatureStatus,
};
use fw_storage::{AccountId, InMemorySecretStore, SecretStore, VaultStore};
use serde_json::Value;
use uuid::Uuid;

struct TempSqliteDb {
    path: PathBuf,
}

impl TempSqliteDb {
    fn new(prefix: &str) -> Self {
        let file_name = format!("fw_interop_{prefix}_{}.db", Uuid::new_v4());
        Self {
            path: std::env::temp_dir().join(file_name),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSqliteDb {
    fn drop(&mut self) {
        let sidecar = |suffix: &str| -> PathBuf {
            let mut os = OsString::from(self.path.as_os_str());
            os.push(suffix);
            PathBuf::from(os)
        };
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(sidecar("-wal"));
        let _ = std::fs::remove_file(sidecar("-shm"));
    }
}

fn required_env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("missing required live interop environment variable: {name}"))
}

fn resolve_endpoints(raw_url: &str) -> Result<ServerEndpoints, String> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    match trimmed {
        "us"
        | "https://bitwarden.com"
        | "https://vault.bitwarden.com"
        | "https://api.bitwarden.com" => Ok(ServerEndpoints::official_us()),
        "eu"
        | "https://bitwarden.eu"
        | "https://vault.bitwarden.eu"
        | "https://api.bitwarden.eu" => Ok(ServerEndpoints::official_eu()),
        other => ServerEndpoints::self_hosted(other, None)
            .map_err(|err| format!("invalid server URL '{other}': {err}")),
    }
}

fn build_core(
    endpoints: ServerEndpoints,
    db_path: &Path,
    secrets: Arc<dyn SecretStore>,
) -> Result<VaultCore, String> {
    let store = VaultStore::open(db_path).map_err(|err| format!("open VaultStore: {err}"))?;
    let api = BitwardenApiClient::new(
        endpoints,
        Uuid::new_v4().to_string(),
        "FreshWarden Interop Test".to_string(),
    )
    .map_err(|err| format!("build BitwardenApiClient: {err}"))?;
    Ok(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets,
        api,
        Arc::new(SystemClock),
        900,
    ))
}

fn find_raw_cipher(
    store: &VaultStore,
    account_id: &AccountId,
    cipher_id: &str,
) -> Result<RawCipherJson, String> {
    let raws = store
        .list_raw_ciphers(account_id)
        .map_err(|err| format!("list_raw_ciphers: {err}"))?;
    for raw_json in raws {
        let parsed: RawCipherJson = serde_json::from_str(&raw_json)
            .map_err(|err| format!("parse stored RawCipherJson: {err}"))?;
        if parsed.id.as_deref() == Some(cipher_id) {
            return Ok(parsed);
        }
    }
    Err(format!(
        "cipher '{cipher_id}' not found in local VaultStore"
    ))
}

fn find_readonly_collection(
    store: &VaultStore,
    account_id: &AccountId,
) -> Result<Option<(String, Option<String>)>, String> {
    let raws = store
        .list_raw_collections(account_id)
        .map_err(|err| format!("list_raw_collections: {err}"))?;
    for raw_json in raws {
        let val: Value = serde_json::from_str(&raw_json)
            .map_err(|err| format!("parse stored collection JSON: {err}"))?;
        let Some(obj) = val.as_object() else {
            continue;
        };
        let is_ro = obj
            .get("readOnly")
            .or_else(|| obj.get("ReadOnly"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if is_ro {
            let col_id = obj
                .get("id")
                .or_else(|| obj.get("Id"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let org_id = obj
                .get("organizationId")
                .or_else(|| obj.get("OrganizationId"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if let Some(id) = col_id {
                return Ok(Some((id, org_id)));
            }
        }
    }
    Ok(None)
}

fn sample_login_item(
    name: &str,
    username: &str,
    password: &str,
    organization_id: Option<String>,
    collection_ids: Vec<String>,
) -> NewVaultItem {
    NewVaultItem {
        name: name.to_string(),
        notes: Some("FreshWarden automated interop test item".to_string()),
        folder_id: None,
        organization_id,
        collection_ids,
        favorite: false,
        reprompt: 0,
        fields: vec![CustomField {
            field_type: 0,
            name: Some("interop-env".to_string()),
            value: Some("milestone-1".to_string()),
            linked_id: None,
        }],
        data: VaultItemData::Login(LoginData {
            username: Some(username.to_string()),
            password: Some(password.to_string()),
            totp: Some("JBSWY3DPEHPK3PXP".to_string()),
            uris: vec![LoginUri {
                uri: "https://interop.example.com/login".to_string(),
                match_type: Some(UriMatchType::BaseDomain),
            }],
            fido2_credentials: Vec::new(),
        }),
    }
}

struct OfflineReadonlyCheck<'a> {
    endpoints: ServerEndpoints,
    db_path: &'a Path,
    account_id: &'a AccountId,
    password: &'a str,
    cipher_id: &'a str,
    expected_name: &'a str,
    attachment: Option<(&'a str, &'a [u8])>,
    verifying_key: Option<Vec<u8>>,
}

async fn assert_offline_readonly(check: OfflineReadonlyCheck<'_>) -> Result<(), String> {
    let offline_secrets = Arc::new(InMemorySecretStore::new());
    if let Some(vk) = check.verifying_key.as_deref() {
        offline_secrets
            .set_secret(check.account_id, "verifying_key", vk)
            .map_err(|err| format!("seed offline verifying_key failed: {err}"))?;
    }
    let mut offline_core = build_core(check.endpoints, check.db_path, offline_secrets)?;
    offline_core
        .unlock_with_password(check.account_id, check.password)
        .map_err(|err| format!("offline unlock_with_password failed: {err}"))?;
    if !offline_core.is_unlocked() {
        return Err("offline_core must be unlocked after unlock_with_password".into());
    }

    let offline_item = offline_core
        .get_item(check.cipher_id)
        .map_err(|err| format!("offline get_item failed: {err}"))?;
    if offline_item.name != check.expected_name {
        return Err(format!(
            "offline item name mismatch: expected '{}', got '{}'",
            check.expected_name, offline_item.name
        ));
    }

    if let Some((attachment_id, expected_attachment)) = check.attachment {
        let offline_att = offline_core
            .download_attachment(check.cipher_id, attachment_id)
            .await
            .map_err(|err| format!("offline cached download_attachment failed: {err}"))?;
        if offline_att.as_slice() != expected_attachment {
            return Err("offline decrypted attachment bytes did not match original payload".into());
        }
    }

    let create_err = offline_core
        .create_item(sample_login_item(
            "should-fail-offline",
            "alice",
            "pw",
            None,
            Vec::new(),
        ))
        .await;
    if !matches!(create_err, Err(CoreError::NetworkRequired)) {
        return Err(format!(
            "offline create_item expected CoreError::NetworkRequired, got {create_err:?}"
        ));
    }

    let update_err = offline_core
        .update_item(check.cipher_id, offline_item)
        .await;
    if !matches!(update_err, Err(CoreError::NetworkRequired)) {
        return Err(format!(
            "offline update_item expected CoreError::NetworkRequired, got {update_err:?}"
        ));
    }

    let delete_err = offline_core.delete_item(check.cipher_id).await;
    if !matches!(delete_err, Err(CoreError::NetworkRequired)) {
        return Err(format!(
            "offline delete_item expected CoreError::NetworkRequired, got {delete_err:?}"
        ));
    }

    offline_core.lock();
    if offline_core.is_unlocked() {
        return Err("offline_core should report locked after lock()".into());
    }
    Ok(())
}

async fn run_vaultwarden_v1_interop(
    core: &mut VaultCore,
    endpoints: ServerEndpoints,
    db_path: &Path,
    email: &str,
    password: &str,
    created_ids: &mut Vec<String>,
) -> Result<(), String> {
    let account_id = core
        .login_password(email, password, None, None)
        .await
        .map_err(|err| format!("Vaultwarden login_password failed: {err}"))?;
    if !core.is_unlocked() {
        return Err("VaultCore must be unlocked after login_password".into());
    }

    let tag = Uuid::new_v4().to_string();
    let initial_name = format!("fw-vw-v1-{tag}");
    let created = core
        .create_item(sample_login_item(
            &initial_name,
            "vw-interop-user",
            "vw-initial-secret-123!",
            None,
            Vec::new(),
        ))
        .await
        .map_err(|err| format!("create_item failed: {err}"))?;
    created_ids.push(created.id.clone());

    let account_profile = created.profile.clone();
    if !matches!(
        account_profile,
        EncryptionProfile::V1 | EncryptionProfile::V2
    ) {
        return Err(format!(
            "expected Vaultwarden item profile V1 or V2, got {account_profile:?}"
        ));
    }

    let fetched = core
        .get_item(&created.id)
        .map_err(|err| format!("get_item failed: {err}"))?;
    if fetched.name != initial_name {
        return Err(format!(
            "get_item name mismatch: expected '{initial_name}', got '{}'",
            fetched.name
        ));
    }

    let search_hits = core
        .search_items(&tag)
        .map_err(|err| format!("search_items failed: {err}"))?;
    if !search_hits.iter().any(|s| s.id == created.id) {
        return Err("search_items did not return newly created Vaultwarden item".into());
    }

    let uri_hits = core
        .match_uris("https://sub.interop.example.com/auth")
        .map_err(|err| format!("match_uris failed: {err}"))?;
    if !uri_hits.iter().any(|s| s.id == created.id) {
        return Err("match_uris did not match BaseDomain URI on Vaultwarden item".into());
    }

    let mut patched: VaultItem = fetched;
    let updated_name = format!("fw-vw-v1-updated-{tag}");
    patched.name = updated_name.clone();
    patched.notes = Some("updated note body".to_string());
    if let VaultItemData::Login(ref mut login) = patched.data {
        login.password = Some("vw-rotated-secret-456!".to_string());
    }

    let updated = core
        .update_item(&created.id, patched)
        .await
        .map_err(|err| format!("update_item failed: {err}"))?;
    if updated.profile != account_profile || updated.name != updated_name {
        return Err(format!(
            "unexpected updated item state: expected profile={account_profile:?}, got profile={:?}, name={}",
            updated.profile, updated.name
        ));
    }

    let att_payload = b"FreshWarden Vaultwarden v1 attachment payload\nline-2".to_vec();
    let uploaded_att_id = match core
        .upload_attachment(&created.id, "vw-interop.txt", &att_payload)
        .await
    {
        Ok(with_att) => {
            let att_meta = with_att
                .attachments
                .first()
                .ok_or("upload_attachment response missing attachment metadata")?;
            if att_meta.profile != account_profile {
                return Err(format!(
                    "attachment profile mismatch: expected {account_profile:?}, got {:?}",
                    att_meta.profile
                ));
            }
            if att_meta.file_name != "vw-interop.txt" {
                return Err(format!(
                    "attachment filename mismatch: expected 'vw-interop.txt', got '{}'",
                    att_meta.file_name
                ));
            }

            let downloaded = core
                .download_attachment(&created.id, &att_meta.id)
                .await
                .map_err(|err| format!("download_attachment failed: {err}"))?;
            if downloaded.as_slice() != att_payload.as_slice() {
                return Err("downloaded attachment bytes mismatched uploaded plaintext".into());
            }
            Some(att_meta.id.clone())
        }
        Err(err)
            if err
                .to_string()
                .to_ascii_lowercase()
                .contains("premium status to use attachments") =>
        {
            eprintln!(
                "[interop] server requires premium for attachments; skipping attachment check"
            );
            None
        }
        Err(err) => return Err(format!("upload_attachment failed: {err}")),
    };

    core.trash_item(&created.id)
        .await
        .map_err(|err| format!("trash_item failed: {err}"))?;
    let trashed = core
        .get_item(&created.id)
        .map_err(|err| format!("get_item after trash failed: {err}"))?;
    if trashed.deleted_date.is_none() {
        return Err("trashed item missing deleted_date".into());
    }

    let restored = core
        .restore_item(&created.id)
        .await
        .map_err(|err| format!("restore_item failed: {err}"))?;
    if restored.deleted_date.is_some() {
        return Err("restored item still has deleted_date".into());
    }

    assert_offline_readonly(OfflineReadonlyCheck {
        endpoints: endpoints.clone(),
        db_path,
        account_id: &account_id,
        password,
        cipher_id: &created.id,
        expected_name: &updated_name,
        attachment: uploaded_att_id
            .as_deref()
            .map(|id| (id, att_payload.as_slice())),
        verifying_key: None,
    })
    .await?;

    // Verify ExportVault (JSON, CSV, password-protected Encrypted JSON) while the item exists.
    assert_export_vault_roundtrip(core, password, &updated_name)?;

    // Optionally verify destructive account lifecycle (ChangeMasterPassword + DeleteAccount)
    // only when explicitly opted in against an ephemeral test account.
    if allow_destructive_account_ops() {
        let surviving_id = created.id.clone();
        created_ids.retain(|id| id != &surviving_id);
        assert_destructive_account_lifecycle(
            core,
            endpoints,
            db_path,
            &account_id,
            email,
            password,
            &surviving_id,
            &updated_name,
        )
        .await?;
        return Ok(());
    }

    core.delete_item(&created.id)
        .await
        .map_err(|err| format!("delete_item failed: {err}"))?;
    created_ids.retain(|id| id != &created.id);

    if !matches!(core.get_item(&created.id), Err(CoreError::NotFound)) {
        return Err("deleted item still present after delete_item".into());
    }

    core.sync()
        .await
        .map_err(|err| format!("post-delete sync failed: {err}"))?;
    if !matches!(core.get_item(&created.id), Err(CoreError::NotFound)) {
        return Err("deleted item reappeared after sync".into());
    }

    Ok(())
}

fn allow_destructive_account_ops() -> bool {
    std::env::var("FW_TEST_ALLOW_DESTRUCTIVE_ACCOUNT_OPS")
        .ok()
        .as_deref()
        == Some("1")
}

fn assert_export_vault_roundtrip(
    core: &mut VaultCore,
    master_password: &str,
    expected_item_name: &str,
) -> Result<(), String> {
    if core
        .export_vault("definitely-wrong-master-pw", ExportFormat::Json, None)
        .is_ok()
    {
        return Err("export_vault must reject wrong master password".into());
    }

    let json_export = core
        .export_vault(master_password, ExportFormat::Json, None)
        .map_err(|err| format!("export_vault(Json) failed: {err}"))?;
    let json_val: Value = serde_json::from_str(json_export.as_str())
        .map_err(|err| format!("parse exported JSON: {err}"))?;
    if json_val["encrypted"] != Value::Bool(false) {
        return Err("exported JSON must set encrypted=false".into());
    }
    let has_item = json_val["items"]
        .as_array()
        .is_some_and(|items| items.iter().any(|i| i["name"] == expected_item_name));
    if !has_item {
        return Err(format!(
            "exported JSON missing expected item '{expected_item_name}'"
        ));
    }

    let csv_export = core
        .export_vault(master_password, ExportFormat::Csv, None)
        .map_err(|err| format!("export_vault(Csv) failed: {err}"))?;
    if !csv_export.as_str().contains(expected_item_name) {
        return Err(format!(
            "exported CSV missing expected item '{expected_item_name}'"
        ));
    }

    let export_pw = format!("fw-export-pw-{}", Uuid::new_v4());
    let enc_export = core
        .export_vault(
            master_password,
            ExportFormat::EncryptedJson,
            Some(&export_pw),
        )
        .map_err(|err| format!("export_vault(EncryptedJson) failed: {err}"))?;
    if decrypt_password_protected_export(enc_export.as_str(), "wrong-export-pw").is_ok() {
        return Err("encrypted export must reject wrong export password".into());
    }
    let decrypted = decrypt_password_protected_export(enc_export.as_str(), &export_pw)
        .map_err(|err| format!("decrypt encrypted export failed: {err}"))?;
    let dec_val: Value = serde_json::from_slice(decrypted.as_slice())
        .map_err(|err| format!("parse decrypted export JSON: {err}"))?;
    let has_enc_item = dec_val["items"]
        .as_array()
        .is_some_and(|items| items.iter().any(|i| i["name"] == expected_item_name));
    if !has_enc_item {
        return Err(format!(
            "decrypted export JSON missing expected item '{expected_item_name}'"
        ));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn assert_destructive_account_lifecycle(
    core: &mut VaultCore,
    endpoints: ServerEndpoints,
    db_path: &Path,
    account_id: &AccountId,
    email: &str,
    old_password: &str,
    expected_item_id: &str,
    expected_item_name: &str,
) -> Result<(), String> {
    let new_password = format!("FwRotated-{}!9", Uuid::new_v4());

    if core
        .change_master_password("wrong-current-pw", &new_password, None)
        .await
        .is_ok()
    {
        return Err("change_master_password must reject wrong current password".into());
    }

    core.change_master_password(old_password, &new_password, Some("interop-hint"))
        .await
        .map_err(|err| format!("change_master_password failed: {err}"))?;
    if core.is_unlocked() {
        return Err("core must be locked immediately after change_master_password".into());
    }

    // Old password must fail both offline unlock and fresh online login.
    if core.unlock_with_password(account_id, old_password).is_ok() {
        return Err("old password must not unlock offline after password rotation".into());
    }
    if core
        .login_password(email, old_password, None, None)
        .await
        .is_ok()
    {
        return Err("old password must be rejected by server after password rotation".into());
    }

    // New password must unlock offline and decrypt the existing item.
    core.unlock_with_password(account_id, &new_password)
        .map_err(|err| format!("offline unlock with rotated password failed: {err}"))?;
    let offline_item = core
        .get_item(expected_item_id)
        .map_err(|err| format!("offline get_item after rotation failed: {err}"))?;
    if offline_item.name != expected_item_name {
        return Err("decrypted item mismatch after offline unlock with rotated password".into());
    }

    // Fresh online login with rotated password must succeed and still decrypt the item.
    core.lock();
    let relogin_id = core
        .login_password(email, &new_password, None, None)
        .await
        .map_err(|err| format!("re-login with rotated password failed: {err}"))?;
    if &relogin_id != account_id {
        return Err("account_id changed after master password rotation".into());
    }
    let online_item = core
        .get_item(expected_item_id)
        .map_err(|err| format!("online get_item after rotation failed: {err}"))?;
    if online_item.name != expected_item_name {
        return Err("decrypted item mismatch after online re-login with rotated password".into());
    }

    // DeleteAccount: reject wrong password, then permanently delete & verify purge.
    if core.delete_account(old_password).await.is_ok() {
        return Err("delete_account must reject wrong/old password".into());
    }
    core.delete_account(&new_password)
        .await
        .map_err(|err| format!("delete_account failed: {err}"))?;
    if core.is_unlocked() {
        return Err("core must be locked after delete_account".into());
    }

    let inspect_store = VaultStore::open(db_path)
        .map_err(|err| format!("open inspect_store after delete: {err}"))?;
    if inspect_store
        .get_account_profile(account_id)
        .map_err(|err| format!("get_account_profile after delete: {err}"))?
        .is_some()
    {
        return Err("local account profile must be purged after delete_account".into());
    }
    if !inspect_store
        .list_raw_ciphers(account_id)
        .map_err(|err| format!("list_raw_ciphers after delete: {err}"))?
        .is_empty()
    {
        return Err("local ciphers must be purged after delete_account".into());
    }

    // Server must reject login for the deleted account.
    let mut verify_core = build_core(endpoints, db_path, Arc::new(InMemorySecretStore::new()))?;
    if verify_core
        .login_password(email, &new_password, None, None)
        .await
        .is_ok()
    {
        return Err("deleted account must not be able to log in again".into());
    }

    Ok(())
}

fn assert_personal_v2_signature(
    stage: &str,
    cipher_id: &str,
    has_server_vk: bool,
    raw: &RawCipherJson,
    signature: &SignatureStatus,
) -> Result<(), String> {
    if matches!(signature, SignatureStatus::Invalid(_)) {
        return Err(format!(
            "{stage} personal item {cipher_id} failed signature verification: {signature:?}"
        ));
    }

    let has_fw_signatures = raw.extra.contains_key("fwSignatures");
    if !has_server_vk && has_fw_signatures {
        if *signature != SignatureStatus::Verified {
            return Err(format!(
                "{stage} personal item {cipher_id} expected SignatureStatus::Verified, got {signature:?}"
            ));
        }
    } else {
        eprintln!(
            "[v2 interop] {stage} personal cipher {cipher_id}: skipping strict SignatureStatus::Verified \
             (has_server_vk={has_server_vk}, has_fw_signatures={has_fw_signatures}, status={signature:?})"
        );
    }
    Ok(())
}

struct V2InteropConfig<'a> {
    endpoints: ServerEndpoints,
    db_path: &'a Path,
    email: &'a str,
    password: &'a str,
    org_id: &'a str,
    collection_id: &'a str,
}

async fn run_official_bitwarden_v2_interop(
    core: &mut VaultCore,
    secrets: &Arc<dyn SecretStore>,
    cfg: V2InteropConfig<'_>,
    created_ids: &mut Vec<String>,
) -> Result<(), String> {
    let V2InteropConfig {
        endpoints,
        db_path,
        email,
        password,
        org_id,
        collection_id,
    } = cfg;
    let account_id = core
        .login_password(email, password, None, None)
        .await
        .map_err(|err| format!("official Bitwarden login_password failed: {err}"))?;

    let inspect_store =
        VaultStore::open(db_path).map_err(|err| format!("open inspect_store: {err}"))?;
    let profile = inspect_store
        .get_account_profile(&account_id)
        .map_err(|err| format!("get_account_profile: {err}"))?
        .ok_or("missing account profile after login")?;

    let has_server_vk = profile
        .user_decryption_options_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|val| {
            val.get("verifyingKey")
                .or_else(|| val.get("VerifyingKey"))
                .and_then(Value::as_str)
                .map(|s| !s.is_empty())
        })
        .unwrap_or(false);

    if !has_server_vk {
        let (sk, vk) = generate_signing_keypair();
        secrets
            .set_secret(&account_id, "signing_key", sk.as_bytes())
            .map_err(|err| format!("store signing_key: {err}"))?;
        secrets
            .set_secret(&account_id, "verifying_key", vk.as_bytes())
            .map_err(|err| format!("store verifying_key: {err}"))?;
        core.login_password(email, password, None, None)
            .await
            .map_err(|err| format!("re-login with signing keys failed: {err}"))?;
    }

    let tag = Uuid::new_v4().to_string();
    let personal_name = format!("fw-bw-v2-personal-{tag}");
    let created_personal = core
        .create_item(sample_login_item(
            &personal_name,
            "bw-v2-user",
            "bw-v2-initial-secret!",
            None,
            Vec::new(),
        ))
        .await
        .map_err(|err| format!("personal create_item failed: {err}"))?;
    created_ids.push(created_personal.id.clone());

    if created_personal.profile != EncryptionProfile::V2 {
        return Err(format!(
            "expected personal item profile V2, got {:?}",
            created_personal.profile
        ));
    }

    let initial_personal_raw = find_raw_cipher(&inspect_store, &account_id, &created_personal.id)?;
    eprintln!(
        "[v2 interop] personal cipher {} key={:?} fwSignatures={:?}",
        created_personal.id,
        initial_personal_raw.key.as_deref(),
        initial_personal_raw.extra.get("fwSignatures")
    );
    assert_personal_v2_signature(
        "create",
        &created_personal.id,
        has_server_vk,
        &initial_personal_raw,
        &created_personal.signature,
    )?;

    let initial_per_cipher_key = initial_personal_raw
        .key
        .clone()
        .ok_or("personal v2 cipher missing per-cipher key")?;
    if !initial_per_cipher_key.starts_with("7.") {
        return Err(format!(
            "expected v2 per-cipher key prefix '7.', got '{initial_per_cipher_key}'"
        ));
    }

    let preserved_extra_keys: Vec<(String, Value)> = initial_personal_raw
        .extra
        .iter()
        .filter(|(k, _)| {
            matches!(
                k.as_str(),
                "creationDate" | "edit" | "viewPassword" | "permissions"
            )
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let mut personal_patch = created_personal.clone();
    let updated_personal_name = format!("fw-bw-v2-personal-updated-{tag}");
    personal_patch.name = updated_personal_name.clone();
    personal_patch.notes = Some("updated personal v2 note".to_string());
    if let VaultItemData::Login(ref mut login) = personal_patch.data {
        login.password = Some("bw-v2-rotated-secret!".to_string());
    }

    let updated_personal = core
        .update_item(&created_personal.id, personal_patch)
        .await
        .map_err(|err| format!("personal update_item failed: {err}"))?;
    if updated_personal.profile != EncryptionProfile::V2 {
        return Err(format!(
            "updated personal item downgraded/changed profile: {:?}",
            updated_personal.profile
        ));
    }
    let updated_personal_raw = find_raw_cipher(&inspect_store, &account_id, &created_personal.id)?;
    assert_personal_v2_signature(
        "update",
        &created_personal.id,
        has_server_vk,
        &updated_personal_raw,
        &updated_personal.signature,
    )?;

    core.sync()
        .await
        .map_err(|err| format!("sync after personal update failed: {err}"))?;
    let synced_personal_raw = find_raw_cipher(&inspect_store, &account_id, &created_personal.id)?;
    if synced_personal_raw.key.as_deref() != Some(initial_per_cipher_key.as_str()) {
        return Err(format!(
            "per-cipher key changed or disappeared after update: before={:?}, after={:?}",
            Some(&initial_per_cipher_key),
            synced_personal_raw.key
        ));
    }
    for (extra_key, expected_val) in &preserved_extra_keys {
        let actual = synced_personal_raw.extra.get(extra_key);
        if actual != Some(expected_val) {
            return Err(format!(
                "unknown/extra field '{extra_key}' did not roundtrip intact: expected {expected_val:?}, got {actual:?}"
            ));
        }
    }

    let personal_att_bytes = b"FreshWarden Bitwarden v2 attachment bytes".to_vec();
    let personal_with_att = core
        .upload_attachment(&created_personal.id, "bw-v2-att.bin", &personal_att_bytes)
        .await
        .map_err(|err| format!("v2 upload_attachment failed: {err}"))?;
    let personal_att_meta = personal_with_att
        .attachments
        .first()
        .ok_or("v2 upload_attachment returned no attachment metadata")?;
    let downloaded_att = core
        .download_attachment(&created_personal.id, &personal_att_meta.id)
        .await
        .map_err(|err| format!("v2 download_attachment failed: {err}"))?;
    if downloaded_att.as_slice() != personal_att_bytes.as_slice() {
        return Err("v2 downloaded attachment bytes did not match uploaded payload".into());
    }

    // Organization v2 item CRUD + per-cipher key check.
    let org_item_name = format!("fw-bw-v2-org-{tag}");
    let created_org = core
        .create_item(sample_login_item(
            &org_item_name,
            "org-v2-user",
            "org-v2-secret!",
            Some(org_id.to_string()),
            vec![collection_id.to_string()],
        ))
        .await
        .map_err(|err| format!("org create_item failed: {err}"))?;
    created_ids.push(created_org.id.clone());

    if created_org.organization_id.as_deref() != Some(org_id) {
        return Err("org item organization_id mismatch".into());
    }
    if created_org.profile != EncryptionProfile::V2 {
        return Err(format!(
            "expected org item profile V2, got {:?}",
            created_org.profile
        ));
    }
    // Org signing keys are deferred pending upstream support, so fw-core leaves org writes unsigned.
    if !matches!(created_org.signature, SignatureStatus::Missing) {
        return Err(format!(
            "expected org item SignatureStatus::Missing, got {:?}",
            created_org.signature
        ));
    }

    let initial_org_raw = find_raw_cipher(&inspect_store, &account_id, &created_org.id)?;
    let initial_org_ck = initial_org_raw
        .key
        .clone()
        .ok_or("org v2 cipher missing per-cipher key")?;

    let mut org_patch = created_org.clone();
    org_patch.name = format!("fw-bw-v2-org-updated-{tag}");
    if let VaultItemData::Login(ref mut login) = org_patch.data {
        login.password = Some("org-v2-rotated-secret!".to_string());
    }
    let updated_org = core
        .update_item(&created_org.id, org_patch)
        .await
        .map_err(|err| format!("org update_item failed: {err}"))?;
    if updated_org.profile != EncryptionProfile::V2 {
        return Err(format!(
            "updated org item profile changed: {:?}",
            updated_org.profile
        ));
    }
    // Org signing keys are deferred pending upstream support, so fw-core leaves org writes unsigned.
    if !matches!(updated_org.signature, SignatureStatus::Missing) {
        return Err(format!(
            "expected updated org item SignatureStatus::Missing, got {:?}",
            updated_org.signature
        ));
    }

    let updated_org_raw = find_raw_cipher(&inspect_store, &account_id, &created_org.id)?;
    if updated_org_raw.key.as_deref() != Some(initial_org_ck.as_str()) {
        return Err("org per-cipher key changed or disappeared after update".into());
    }

    // Read-only collection permission guard check (uses optional env var or discovered read-only collection).
    let ro_target = std::env::var("FW_TEST_BW_READONLY_COLLECTION_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|col| (col, Some(org_id.to_string())))
        .or(find_readonly_collection(&inspect_store, &account_id)?);

    if let Some((ro_col_id, ro_org_id)) = ro_target {
        let ro_res = core
            .create_item(sample_login_item(
                "fw-ro-guard-should-fail",
                "ro",
                "ro",
                ro_org_id.or_else(|| Some(org_id.to_string())),
                vec![ro_col_id],
            ))
            .await;
        if !matches!(ro_res, Err(CoreError::ReadOnlyCollection)) {
            return Err(format!(
                "expected CoreError::ReadOnlyCollection when writing to read-only collection, got {ro_res:?}"
            ));
        }
    }

    // Offline read-only verification for the personal v2 cipher + cached attachment.
    let offline_verifying_key = secrets
        .get_secret(&account_id, "verifying_key")
        .map_err(|err| format!("read verifying_key for offline check: {err}"))?
        .map(|mut b| std::mem::take(&mut *b));
    assert_offline_readonly(OfflineReadonlyCheck {
        endpoints,
        db_path,
        account_id: &account_id,
        password,
        cipher_id: &created_personal.id,
        expected_name: &updated_personal_name,
        attachment: Some((&personal_att_meta.id, &personal_att_bytes)),
        verifying_key: offline_verifying_key,
    })
    .await?;

    // Clean up both test items explicitly and verify removal.
    for id in [created_org.id.clone(), created_personal.id.clone()] {
        core.delete_item(&id)
            .await
            .map_err(|err| format!("delete_item({id}) failed: {err}"))?;
        created_ids.retain(|x| x != &id);
    }

    Ok(())
}

#[tokio::test]
#[ignore = "requires live Vaultwarden v1 server credentials via FW_TEST_VW_* env vars"]
async fn test_vaultwarden_v1_full_crud_and_offline_readonly() {
    let vw_url = required_env("FW_TEST_VW_URL");
    let email = required_env("FW_TEST_VW_EMAIL");
    let password = required_env("FW_TEST_VW_PASSWORD");

    let endpoints = resolve_endpoints(&vw_url).expect("valid FW_TEST_VW_URL");
    let temp_db = TempSqliteDb::new("vw_v1");
    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core =
        build_core(endpoints.clone(), temp_db.path(), secrets).expect("construct VaultCore");

    let mut created_ids = Vec::new();
    let result = run_vaultwarden_v1_interop(
        &mut core,
        endpoints,
        temp_db.path(),
        &email,
        &password,
        &mut created_ids,
    )
    .await;

    for id in created_ids.into_iter().rev() {
        if let Err(err) = core.delete_item(&id).await {
            eprintln!("cleanup warning: failed to delete Vaultwarden cipher {id}: {err}");
        }
    }

    if let Err(err) = result {
        panic!("Vaultwarden v1 live interop failed: {err}");
    }
}

#[tokio::test]
#[ignore = "requires live official Bitwarden / Bitwarden Lite server via FW_TEST_BW_URL/EMAIL/PASSWORD"]
async fn test_official_bitwarden_personal_full_lifecycle() {
    let bw_url = required_env("FW_TEST_BW_URL");
    let email = required_env("FW_TEST_BW_EMAIL");
    let password = required_env("FW_TEST_BW_PASSWORD");

    let endpoints = resolve_endpoints(&bw_url).expect("valid FW_TEST_BW_URL");
    let temp_db = TempSqliteDb::new("bw_personal");
    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core =
        build_core(endpoints.clone(), temp_db.path(), secrets).expect("construct VaultCore");

    let mut created_ids = Vec::new();
    let result = run_vaultwarden_v1_interop(
        &mut core,
        endpoints,
        temp_db.path(),
        &email,
        &password,
        &mut created_ids,
    )
    .await;

    for id in created_ids.into_iter().rev() {
        if let Err(err) = core.delete_item(&id).await {
            eprintln!("cleanup warning: failed to delete Bitwarden cipher {id}: {err}");
        }
    }

    if let Err(err) = result {
        panic!("Official Bitwarden personal lifecycle interop failed: {err}");
    }
}

#[tokio::test]
#[ignore = "requires live official Bitwarden v2 server credentials via FW_TEST_BW_* env vars"]
async fn test_official_bitwarden_v2_personal_org_per_cipher_key_roundtrip() {
    let bw_url = required_env("FW_TEST_BW_URL");
    let email = required_env("FW_TEST_BW_EMAIL");
    let password = required_env("FW_TEST_BW_PASSWORD");
    let org_id = required_env("FW_TEST_BW_ORG_ID");
    let collection_id = required_env("FW_TEST_BW_COLLECTION_ID");

    let endpoints = resolve_endpoints(&bw_url).expect("valid FW_TEST_BW_URL");
    let temp_db = TempSqliteDb::new("bw_v2");
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut core = build_core(endpoints.clone(), temp_db.path(), Arc::clone(&secrets))
        .expect("construct VaultCore");

    let mut created_ids = Vec::new();
    let result = run_official_bitwarden_v2_interop(
        &mut core,
        &secrets,
        V2InteropConfig {
            endpoints,
            db_path: temp_db.path(),
            email: &email,
            password: &password,
            org_id: &org_id,
            collection_id: &collection_id,
        },
        &mut created_ids,
    )
    .await;

    for id in created_ids.into_iter().rev() {
        if let Err(err) = core.delete_item(&id).await {
            eprintln!("cleanup warning: failed to delete Bitwarden cipher {id}: {err}");
        }
    }

    if let Err(err) = result {
        panic!("Official Bitwarden v2 live interop failed: {err}");
    }
}

#[tokio::test]
#[ignore = "requires live Vaultwarden 1.38+ server credentials via FW_TEST_VW_* env vars"]
async fn test_vaultwarden_blob_cipher_roundtrip() {
    let vw_url = required_env("FW_TEST_VW_URL");
    let email = required_env("FW_TEST_VW_EMAIL");
    let password = required_env("FW_TEST_VW_PASSWORD");

    let endpoints = resolve_endpoints(&vw_url).expect("valid FW_TEST_VW_URL");
    if let Err(err) = run_vaultwarden_blob_cipher_roundtrip(endpoints, &email, &password).await {
        panic!("Vaultwarden blob cipher live interop failed: {err}");
    }
}

async fn run_vaultwarden_blob_cipher_roundtrip(
    endpoints: ServerEndpoints,
    email: &str,
    password: &str,
) -> Result<(), String> {
    use fw_crypto::{ContainerKey, CryptoEngine as _, EncryptContext};
    use serde_json::json;

    let temp_db = TempSqliteDb::new("vw_blob");
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut core = build_core(endpoints.clone(), temp_db.path(), Arc::clone(&secrets))?;
    let account_id = core
        .login_password(email, password, None, None)
        .await
        .map_err(|err| format!("Vaultwarden login failed: {err}"))?;

    let api = BitwardenApiClient::new(endpoints, "fw-interop-blob".into(), "FreshWarden".into())
        .map_err(|err| format!("api: {err}"))?;
    let mut access_bytes = secrets
        .get_secret(&account_id, "access_token")
        .map_err(|err| format!("get access_token: {err}"))?
        .ok_or("access_token present")?;
    let access_token = zeroize::Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *access_bytes))
            .map_err(|err| format!("utf8 token: {err}"))?,
    );

    let engine = DefaultCryptoEngine;
    let store = VaultStore::open(temp_db.path()).map_err(|err| format!("reopen store: {err}"))?;
    let profile = store
        .get_account_profile(&account_id)
        .map_err(|err| format!("get profile: {err}"))?
        .ok_or("profile exists")?;
    let kdf_val: Value =
        serde_json::from_str(&profile.kdf_json).map_err(|err| format!("kdf json: {err}"))?;
    let kdf = match kdf_val
        .get("Kdf")
        .or_else(|| kdf_val.get("kdf"))
        .and_then(Value::as_u64)
        .unwrap_or(0)
    {
        1 => fw_crypto::KdfConfig::Argon2id {
            iterations: kdf_val
                .get("KdfIterations")
                .or_else(|| kdf_val.get("kdfIterations"))
                .or_else(|| kdf_val.get("iterations"))
                .and_then(Value::as_u64)
                .unwrap_or(3) as u32,
            memory_mb: kdf_val
                .get("KdfMemory")
                .or_else(|| kdf_val.get("kdfMemory"))
                .or_else(|| kdf_val.get("memory"))
                .and_then(Value::as_u64)
                .unwrap_or(64) as u32,
            parallelism: kdf_val
                .get("KdfParallelism")
                .or_else(|| kdf_val.get("kdfParallelism"))
                .or_else(|| kdf_val.get("parallelism"))
                .and_then(Value::as_u64)
                .unwrap_or(4) as u32,
        },
        _ => fw_crypto::KdfConfig::Pbkdf2Sha256 {
            iterations: kdf_val
                .get("KdfIterations")
                .or_else(|| kdf_val.get("kdfIterations"))
                .or_else(|| kdf_val.get("iterations"))
                .and_then(Value::as_u64)
                .unwrap_or(600_000) as u32,
        },
    };
    let mk = engine
        .derive_master_key(email, password, &kdf)
        .map_err(|err| format!("derive mk: {err}"))?;
    let user_key = engine
        .unwrap_user_key(
            &mk,
            &fw_crypto::EncryptedBlob(profile.encrypted_profile_key.clone()),
        )
        .map_err(|err| format!("unwrap user key: {err}"))?;
    let ck = engine
        .generate_cipher_key(&EncryptionProfile::V1)
        .map_err(|err| format!("generate ck: {err}"))?;
    let enc_ck = engine
        .encrypt_v1(ck.as_bytes(), user_key.as_bytes())
        .map_err(|err| format!("wrap ck: {err}"))?;
    let tag = Uuid::new_v4().to_string();
    let sealed = engine
        .seal_cipher_blob(
            &serde_json::to_vec(&json!({
                "name": format!("fw-blob-{tag}"),
                "notes": "blob interop note",
                "typeData": {
                    "type": "login",
                    "username": "blob-user",
                    "password": "blob-initial-password!"
                }
            }))
            .map_err(|err| format!("serialize blob: {err}"))?,
            &EncryptContext {
                container_profile: EncryptionProfile::V1,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: Some(&ck),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .map_err(|err| format!("seal blob: {err}"))?;

    let mut raw = RawCipherJson {
        cipher_type: 1,
        key: Some(enc_ck.0),
        reprompt: Some(0),
        ..Default::default()
    };
    raw.extra.insert("data".to_string(), Value::String(sealed));
    let created = api
        .create_cipher(&access_token, &raw)
        .await
        .map_err(|err| format!("POST blob cipher to Vaultwarden failed: {err}"))?;
    let cipher_id = created.id.clone().ok_or("created id")?;

    core.sync()
        .await
        .map_err(|err| format!("sync blob cipher: {err}"))?;
    let mut item = core
        .get_item(&cipher_id)
        .map_err(|err| format!("decrypt blob cipher: {err}"))?;
    if item.name != format!("fw-blob-{tag}") {
        return Err(format!(
            "blob name mismatch: expected fw-blob-{tag}, got {}",
            item.name
        ));
    }
    item.name = format!("fw-blob-updated-{tag}");
    if let VaultItemData::Login(ref mut l) = item.data {
        l.password = Some("blob-rotated-password!".to_string());
    }
    let updated = core
        .update_item(&cipher_id, item)
        .await
        .map_err(|err| format!("update blob cipher: {err}"))?;
    if updated.name != format!("fw-blob-updated-{tag}") {
        return Err(format!(
            "updated blob name mismatch: expected fw-blob-updated-{tag}, got {}",
            updated.name
        ));
    }

    core.sync()
        .await
        .map_err(|err| format!("re-sync updated blob cipher: {err}"))?;
    let refetched = core
        .get_item(&cipher_id)
        .map_err(|err| format!("refetched blob cipher: {err}"))?;
    if refetched.name != format!("fw-blob-updated-{tag}") {
        return Err(format!(
            "refetched blob name mismatch: expected fw-blob-updated-{tag}, got {}",
            refetched.name
        ));
    }
    match &refetched.data {
        VaultItemData::Login(l) => {
            if l.password.as_deref() != Some("blob-rotated-password!") {
                return Err(format!(
                    "expected rotated blob password, got {:?}",
                    l.password
                ));
            }
        }
        other => return Err(format!("expected Login, got {other:?}")),
    }
    let stored_raw = find_raw_cipher(&store, &account_id, &cipher_id)?;
    if !stored_raw
        .extra
        .get("data")
        .and_then(Value::as_str)
        .is_some_and(fw_crypto::is_cipher_blob)
    {
        return Err("updated cipher did not stay in SealedCipherBlob format".to_string());
    }

    core.delete_item(&cipher_id)
        .await
        .map_err(|err| format!("delete blob cipher: {err}"))?;
    Ok(())
}

mod mock_interop {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use fw_crypto::{
        encapsulate_org_key_v2, generate_org_keypair_v2, generate_xaes256_gcm_key,
        wrap_user_key_v2, ContainerKey, CryptoEngine as _, DefaultCryptoEngine, EncryptContext,
        EncryptionProfile, KdfConfig, MasterKey, OrgKey, UserKey,
    };
    use serde_json::{json, Value};
    use uuid::Uuid;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use super::{
        build_core, run_official_bitwarden_v2_interop, run_vaultwarden_blob_cipher_roundtrip,
        ServerEndpoints, TempSqliteDb, V2InteropConfig,
    };
    use fw_storage::{InMemorySecretStore, SecretStore};

    const MOCK_KDF_ITERATIONS: u32 = 10_000;

    #[derive(Default)]
    struct MockServerState {
        ciphers: HashMap<String, Value>,
        attachment_blobs: HashMap<(String, String), Vec<u8>>,
        create_count: usize,
        update_count: usize,
        delete_count: usize,
        attachment_upload_count: usize,
    }

    struct SyncResponder {
        profile: Value,
        organizations: Vec<Value>,
        collections: Vec<Value>,
        state: Arc<Mutex<MockServerState>>,
    }

    impl Respond for SyncResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let st = self.state.lock().expect("mock state lock");
            let ciphers: Vec<Value> = st.ciphers.values().cloned().collect();
            ResponseTemplate::new(200).set_body_json(json!({
                "profile": self.profile,
                "organizations": self.organizations,
                "collections": self.collections,
                "folders": [],
                "ciphers": ciphers,
            }))
        }
    }

    struct CreateCipherResponder {
        state: Arc<Mutex<MockServerState>>,
        org_create_envelope: bool,
    }

    impl Respond for CreateCipherResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let parsed: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(err) => return ResponseTemplate::new(400).set_body_string(err.to_string()),
            };
            let mut val = if self.org_create_envelope {
                let Some(mut cipher) = parsed.get("cipher").cloned() else {
                    return ResponseTemplate::new(400)
                        .set_body_string("missing cipher field in /api/ciphers/create");
                };
                if let (Some(obj), Some(cols)) =
                    (cipher.as_object_mut(), parsed.get("collectionIds"))
                {
                    obj.insert("collectionIds".to_string(), cols.clone());
                }
                cipher
            } else {
                // Mirror real Bitwarden/Vaultwarden behavior: POST /api/ciphers is personal-only
                // and strips collectionIds.
                let mut cipher = parsed;
                if let Some(obj) = cipher.as_object_mut() {
                    obj.insert("collectionIds".to_string(), json!([]));
                }
                cipher
            };
            let id = Uuid::new_v4().to_string();
            let obj = val.as_object_mut().expect("cipher JSON object");
            obj.insert("id".to_string(), json!(id));
            obj.entry("creationDate".to_string())
                .or_insert_with(|| json!("2026-12-28T00:00:00.0000000Z"));
            obj.insert("edit".to_string(), json!(true));
            obj.insert("viewPassword".to_string(), json!(true));
            obj.insert(
                "permissions".to_string(),
                json!({ "delete": true, "edit": true, "viewPassword": true }),
            );
            let mut st = self.state.lock().expect("mock state lock");
            st.create_count += 1;
            st.ciphers.insert(id, val.clone());
            ResponseTemplate::new(200).set_body_json(val)
        }
    }

    struct UpdateOrDeleteCipherResponder {
        state: Arc<Mutex<MockServerState>>,
    }

    impl Respond for UpdateOrDeleteCipherResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let id = req
                .url
                .path_segments()
                .and_then(|mut s| s.next_back())
                .unwrap_or_default()
                .to_string();
            let mut st = self.state.lock().expect("mock state lock");
            match req.method.as_str() {
                "PUT" => {
                    let mut val: Value = match serde_json::from_slice(&req.body) {
                        Ok(v) => v,
                        Err(err) => {
                            return ResponseTemplate::new(400).set_body_string(err.to_string())
                        }
                    };
                    let prev = st.ciphers.get(&id).cloned();
                    let obj = val.as_object_mut().expect("cipher JSON object");
                    obj.insert("id".to_string(), json!(id));
                    if let Some(prev_obj) = prev.as_ref().and_then(Value::as_object) {
                        for k in [
                            "creationDate",
                            "edit",
                            "viewPassword",
                            "permissions",
                            "attachments",
                        ] {
                            if !obj.contains_key(k) {
                                if let Some(v) = prev_obj.get(k) {
                                    obj.insert(k.to_string(), v.clone());
                                }
                            }
                        }
                    }
                    st.update_count += 1;
                    st.ciphers.insert(id, val.clone());
                    ResponseTemplate::new(200).set_body_json(val)
                }
                "DELETE" => {
                    st.delete_count += 1;
                    st.ciphers.remove(&id);
                    ResponseTemplate::new(200)
                }
                _ => ResponseTemplate::new(405),
            }
        }
    }

    struct AttachmentInitResponder {
        base_url: String,
        state: Arc<Mutex<MockServerState>>,
    }

    impl Respond for AttachmentInitResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let segments: Vec<&str> = req
                .url
                .path_segments()
                .map(|s| s.collect())
                .unwrap_or_default();
            let cipher_id = segments.get(2).copied().unwrap_or_default().to_string();
            let body: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(err) => return ResponseTemplate::new(400).set_body_string(err.to_string()),
            };
            let att_id = Uuid::new_v4().to_string();
            let size = body.get("fileSize").and_then(Value::as_u64).unwrap_or(0);
            let mut st = self.state.lock().expect("mock state lock");
            let Some(cipher) = st.ciphers.get_mut(&cipher_id) else {
                return ResponseTemplate::new(404);
            };
            let cipher_obj = cipher.as_object_mut().expect("cipher object");
            let atts = cipher_obj
                .entry("attachments".to_string())
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .expect("attachments array");
            atts.push(json!({
                "id": att_id,
                "fileName": body.get("fileName").cloned().unwrap_or(json!("")),
                "key": body.get("key").cloned().unwrap_or(json!("")),
                "size": size.to_string(),
                "sizeName": format!("{size} bytes"),
            }));
            let updated_cipher = cipher.clone();
            st.attachment_upload_count += 1;
            let upload_url = format!("{}/blob/{cipher_id}/{att_id}", self.base_url);
            ResponseTemplate::new(200).set_body_json(json!({
                "attachmentId": att_id,
                "fileUploadType": 1,
                "url": upload_url,
                "cipherResponse": updated_cipher,
            }))
        }
    }

    struct AttachmentMetaResponder {
        base_url: String,
    }

    impl Respond for AttachmentMetaResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let segments: Vec<&str> = req
                .url
                .path_segments()
                .map(|s| s.collect())
                .unwrap_or_default();
            let cipher_id = segments.get(2).copied().unwrap_or_default();
            let att_id = segments.get(4).copied().unwrap_or_default();
            ResponseTemplate::new(200).set_body_json(json!({
                "url": format!("{}/blob/{cipher_id}/{att_id}", self.base_url),
            }))
        }
    }

    struct BlobStorageResponder {
        state: Arc<Mutex<MockServerState>>,
    }

    impl Respond for BlobStorageResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let segments: Vec<&str> = req
                .url
                .path_segments()
                .map(|s| s.collect())
                .unwrap_or_default();
            let cipher_id = segments.get(1).copied().unwrap_or_default().to_string();
            let att_id = segments.get(2).copied().unwrap_or_default().to_string();
            let mut st = self.state.lock().expect("mock state lock");
            match req.method.as_str() {
                "PUT" => {
                    st.attachment_blobs
                        .insert((cipher_id, att_id), req.body.clone());
                    ResponseTemplate::new(200)
                }
                "GET" => match st.attachment_blobs.get(&(cipher_id, att_id)) {
                    Some(bytes) => ResponseTemplate::new(200).set_body_bytes(bytes.clone()),
                    None => ResponseTemplate::new(404),
                },
                _ => ResponseTemplate::new(405),
            }
        }
    }

    async fn mount_stateful_mock_server(
        profile: Value,
        organizations: Vec<Value>,
        collections: Vec<Value>,
        enc_user_key: String,
    ) -> (MockServer, Arc<Mutex<MockServerState>>) {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(MockServerState::default()));
        let base_url = server.uri();

        Mock::given(method("POST"))
            .and(path("/identity/accounts/prelogin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "kdf": 0,
                "kdfIterations": MOCK_KDF_ITERATIONS,
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "mock-access-token",
                "refresh_token": "mock-refresh-token",
                "expires_in": 3600,
                "Key": enc_user_key,
                "Kdf": 0,
                "KdfIterations": MOCK_KDF_ITERATIONS,
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/sync"))
            .respond_with(SyncResponder {
                profile,
                organizations,
                collections,
                state: Arc::clone(&state),
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/ciphers"))
            .respond_with(CreateCipherResponder {
                state: Arc::clone(&state),
                org_create_envelope: false,
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/ciphers/create"))
            .respond_with(CreateCipherResponder {
                state: Arc::clone(&state),
                org_create_envelope: true,
            })
            .mount(&server)
            .await;

        Mock::given(method("PUT"))
            .and(path_regex("^/api/ciphers/[^/]+$"))
            .respond_with(UpdateOrDeleteCipherResponder {
                state: Arc::clone(&state),
            })
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path_regex("^/api/ciphers/[^/]+$"))
            .respond_with(UpdateOrDeleteCipherResponder {
                state: Arc::clone(&state),
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex("^/api/ciphers/[^/]+/attachment/v2$"))
            .respond_with(AttachmentInitResponder {
                base_url: base_url.clone(),
                state: Arc::clone(&state),
            })
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path_regex("^/api/ciphers/[^/]+/attachment/[^/]+$"))
            .respond_with(AttachmentMetaResponder { base_url })
            .mount(&server)
            .await;

        Mock::given(method("PUT"))
            .and(path_regex("^/blob/[^/]+/[^/]+$"))
            .respond_with(BlobStorageResponder {
                state: Arc::clone(&state),
            })
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path_regex("^/blob/[^/]+/[^/]+$"))
            .respond_with(BlobStorageResponder {
                state: Arc::clone(&state),
            })
            .mount(&server)
            .await;

        (server, state)
    }

    #[tokio::test]
    async fn test_mock_official_bitwarden_v2_personal_org_per_cipher_key_roundtrip() {
        let email = "mock-bw-v2@example.com";
        let password = "MockBwV2Password!123";
        let engine = DefaultCryptoEngine;
        let kdf = KdfConfig::Pbkdf2Sha256 {
            iterations: MOCK_KDF_ITERATIONS,
        };
        let mk: MasterKey = engine
            .derive_master_key(email, password, &kdf)
            .expect("derive master key");
        let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
        let enc_user_key = wrap_user_key_v2(&mk, &user_key, None)
            .expect("wrap v2 user key")
            .0;

        let (org_pub_key, org_priv_key) =
            generate_org_keypair_v2().expect("generate composite v2 org keypair");
        let enc_private_key = engine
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
            )
            .expect("encrypt composite private key")
            .0;

        let org_id = "org-mock-v2";
        let writable_col_id = "col-mock-v2-rw";
        let readonly_col_id = "col-mock-v2-ro";
        let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
        let enc_org_key = encapsulate_org_key_v2(&org_pub_key, &org_key, None)
            .expect("encapsulate v2 org key")
            .0;
        let enc_col_name = |name: &str| {
            engine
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
                )
                .expect("encrypt collection name")
                .0
        };

        let profile = json!({
            "id": "acct-mock-bw-v2",
            "email": email,
            "key": enc_user_key,
            "privateKey": enc_private_key,
            "encryptionProfileHint": "v2",
            "userDecryptionOptions": {
                "publicKey": STANDARD.encode(&org_pub_key),
            },
        });
        let organizations = vec![json!({
            "id": org_id,
            "name": "Mock V2 Org",
            "enabled": true,
            "key": enc_org_key,
        })];
        let collections = vec![
            json!({
                "id": writable_col_id,
                "organizationId": org_id,
                "name": enc_col_name("V2 Writable"),
                "readOnly": false,
            }),
            json!({
                "id": readonly_col_id,
                "organizationId": org_id,
                "name": enc_col_name("V2 ReadOnly"),
                "readOnly": true,
            }),
        ];

        let (server, state) =
            mount_stateful_mock_server(profile, organizations, collections, enc_user_key).await;
        let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).expect("endpoints");
        let temp_db = TempSqliteDb::new("mock_bw_v2");
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let mut core = build_core(endpoints.clone(), temp_db.path(), Arc::clone(&secrets))
            .expect("construct VaultCore");

        let mut created_ids = Vec::new();
        run_official_bitwarden_v2_interop(
            &mut core,
            &secrets,
            V2InteropConfig {
                endpoints,
                db_path: temp_db.path(),
                email,
                password,
                org_id,
                collection_id: writable_col_id,
            },
            &mut created_ids,
        )
        .await
        .expect("mock official Bitwarden v2 interop must pass");

        let st = state.lock().expect("mock state lock");
        assert!(
            st.ciphers.is_empty(),
            "expected all created ciphers deleted, found {}",
            st.ciphers.len()
        );
        assert_eq!(
            st.create_count, 2,
            "read-only collection write must be blocked locally before HTTP"
        );
        assert_eq!(st.update_count, 2);
        assert_eq!(st.delete_count, 2);
        assert_eq!(st.attachment_upload_count, 1);
    }

    #[tokio::test]
    async fn test_mock_vaultwarden_blob_cipher_roundtrip() {
        let email = "mock-vw-blob@example.com";
        let password = "MockVwBlobPassword!123";
        let engine = DefaultCryptoEngine;
        let kdf = KdfConfig::Pbkdf2Sha256 {
            iterations: MOCK_KDF_ITERATIONS,
        };
        let mk = engine
            .derive_master_key(email, password, &kdf)
            .expect("derive master key");
        let user_key = UserKey::new(vec![0x33u8; 64]);
        let enc_user_key = engine.wrap_user_key(&mk, &user_key).expect("wrap uk").0;

        let profile = json!({
            "id": "acct-mock-vw-blob",
            "email": email,
            "key": enc_user_key,
            "encryptionProfileHint": "v1",
        });

        let (server, state) =
            mount_stateful_mock_server(profile, Vec::new(), Vec::new(), enc_user_key).await;
        let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).expect("endpoints");

        run_vaultwarden_blob_cipher_roundtrip(endpoints, email, password)
            .await
            .expect("mock Vaultwarden blob cipher interop must pass");

        let st = state.lock().expect("mock state lock");
        assert!(
            st.ciphers.is_empty(),
            "expected blob cipher deleted, found {}",
            st.ciphers.len()
        );
        assert_eq!(st.create_count, 1);
        assert_eq!(st.update_count, 1);
        assert_eq!(st.delete_count, 1);
    }
}
