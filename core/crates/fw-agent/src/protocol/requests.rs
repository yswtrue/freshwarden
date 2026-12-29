use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

/// Two-factor verification payload carried over `fw-agent` IPC.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFactorDto {
    pub provider: u8,
    pub token: Zeroizing<String>,
    #[serde(default)]
    pub remember: bool,
}

impl Zeroize for TwoFactorDto {
    fn zeroize(&mut self) {
        self.token.zeroize();
    }
}

impl Drop for TwoFactorDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for TwoFactorDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwoFactorDto")
            .field("provider", &self.provider)
            .field("token", &"[REDACTED]")
            .field("remember", &self.remember)
            .finish()
    }
}

/// Request variants supported by the `fw-agent` IPC protocol.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentRequest {
    Status,
    LoginPassword {
        server_url: String,
        custom_ca_pem: Option<String>,
        email: String,
        password: Zeroizing<String>,
        two_factor: Option<TwoFactorDto>,
        new_device_otp: Option<Zeroizing<String>>,
    },
    LoginApiKey {
        server_url: String,
        custom_ca_pem: Option<String>,
        client_id: String,
        client_secret: Zeroizing<String>,
    },
    Logout,
    Unlock {
        account_id: String,
        password: Zeroizing<String>,
    },
    Lock,
    Sync,
    List,
    Search {
        query: String,
    },
    MatchUris {
        url: String,
    },
    RecordItemUse {
        id: String,
        #[serde(default)]
        used_at_ms: Option<i64>,
    },
    GetFillCredentials {
        id: String,
        url: String,
    },
    GetItemTotp {
        id: String,
        url: String,
    },
    CheckCredentialSave {
        url: String,
        username: String,
        password: Zeroizing<String>,
    },
    Get {
        id: String,
    },
    Create {
        item: Value,
    },
    Update {
        id: String,
        item: Value,
    },
    MoveToOrg {
        id: String,
        org_id: String,
        collection_ids: Vec<String>,
        confirm_v1_downgrade: bool,
    },
    Trash {
        id: String,
    },
    Restore {
        id: String,
    },
    Delete {
        id: String,
    },
    ListFolders,
    CreateFolder {
        name: String,
    },
    UpdateFolder {
        id: String,
        name: String,
    },
    DeleteFolder {
        id: String,
    },
    ListCollections,
    ListOrganizations,
    UploadAttachment {
        cipher_id: String,
        file_name: String,
        bytes_base64: Zeroizing<String>,
    },
    DownloadAttachment {
        cipher_id: String,
        attachment_id: String,
    },
    BiometricStatus,
    SetBiometricUnlock {
        enabled: bool,
    },
    /// Unlocks using a user-opted-in `SecretStore` envelope.
    ///
    /// **Security contract:** The `SecretStore` wrap-key envelope provides integrity, format, and
    /// profile-downgrade protection and is **not** a standalone OS biometric barrier. Desktop
    /// callers (`fw-frb` / Flutter shell) must gate this request behind genuine platform biometric
    /// verification (`LocalAuthentication` / Windows Hello / `fprintd`/Polkit) and must document
    /// Linux `fprintd`/Polkit as software-gated.
    UnlockWithBiometrics {
        account_id: String,
    },
    /// Unlocks locally with biometrics without blocking on online network reconnect.
    ///
    /// **Security contract:** Same as [`Self::UnlockWithBiometrics`] — desktop callers (`fw-frb` /
    /// Flutter shell) must gate this request behind genuine platform biometric verification
    /// (`LocalAuthentication` / Windows Hello / software-gated `fprintd`/Polkit).
    UnlockWithBiometricsLocal {
        account_id: String,
    },
    Totp {
        secret_or_uri: Zeroizing<String>,
    },
    GeneratePassword {
        opts: Value,
    },
    PasskeyList {
        rp_id: String,
        origin: String,
        #[serde(default)]
        allow_credential_ids: Vec<String>,
    },
    PasskeyCreateContext {
        rp_id: String,
        origin: String,
        #[serde(default)]
        exclude_credential_ids: Vec<String>,
    },
    PasskeyCreate {
        req: Value,
    },
    PasskeyAssert {
        req: Value,
    },
    PasskeyCancel {
        request_id: String,
        #[serde(default)]
        origin: Option<String>,
    },
    RequestDesktopEdit {
        draft: Value,
    },
    RequestDesktopUnlock {
        reason: String,
    },
    RespondPasskeyUv {
        request_id: String,
        approved: bool,
        uv_verified: bool,
        #[serde(default)]
        master_password: Option<Zeroizing<String>>,
    },
    RespondSshApproval {
        request_id: String,
        approved: bool,
        grace_seconds: u64,
        #[serde(default)]
        until_lock: bool,
    },
    SetAutoLockTimeout {
        idle_timeout_secs: u64,
    },
    SshAgentStatus,
    ExportVault {
        master_password: Zeroizing<String>,
        format: String,
        #[serde(default)]
        export_password: Option<Zeroizing<String>>,
    },
    ChangeMasterPassword {
        current_password: Zeroizing<String>,
        new_password: Zeroizing<String>,
        #[serde(default)]
        new_hint: Option<String>,
    },
    DeleteAccount {
        master_password: Zeroizing<String>,
    },
    SetDebugMode {
        enabled: bool,
    },
    GetDebugLogs {
        #[serde(default)]
        limit: Option<usize>,
    },
    ClearDebugLogs,
    SubscribeEvents,
    Shutdown,
}

impl AgentRequest {
    /// Returns a non-sensitive variant name safe for diagnostics and error messages.
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Status => "Status",
            Self::LoginPassword { .. } => "LoginPassword",
            Self::LoginApiKey { .. } => "LoginApiKey",
            Self::Logout => "Logout",
            Self::Unlock { .. } => "Unlock",
            Self::Lock => "Lock",
            Self::Sync => "Sync",
            Self::List => "List",
            Self::Search { .. } => "Search",
            Self::MatchUris { .. } => "MatchUris",
            Self::RecordItemUse { .. } => "RecordItemUse",
            Self::GetFillCredentials { .. } => "GetFillCredentials",
            Self::GetItemTotp { .. } => "GetItemTotp",
            Self::CheckCredentialSave { .. } => "CheckCredentialSave",
            Self::Get { .. } => "Get",
            Self::Create { .. } => "Create",
            Self::Update { .. } => "Update",
            Self::MoveToOrg { .. } => "MoveToOrg",
            Self::Trash { .. } => "Trash",
            Self::Restore { .. } => "Restore",
            Self::Delete { .. } => "Delete",
            Self::ListFolders => "ListFolders",
            Self::CreateFolder { .. } => "CreateFolder",
            Self::UpdateFolder { .. } => "UpdateFolder",
            Self::DeleteFolder { .. } => "DeleteFolder",
            Self::ListCollections => "ListCollections",
            Self::ListOrganizations => "ListOrganizations",
            Self::UploadAttachment { .. } => "UploadAttachment",
            Self::DownloadAttachment { .. } => "DownloadAttachment",
            Self::BiometricStatus => "BiometricStatus",
            Self::SetBiometricUnlock { .. } => "SetBiometricUnlock",
            Self::UnlockWithBiometrics { .. } => "UnlockWithBiometrics",
            Self::UnlockWithBiometricsLocal { .. } => "UnlockWithBiometricsLocal",
            Self::Totp { .. } => "Totp",
            Self::GeneratePassword { .. } => "GeneratePassword",
            Self::PasskeyList { .. } => "PasskeyList",
            Self::PasskeyCreateContext { .. } => "PasskeyCreateContext",
            Self::PasskeyCreate { .. } => "PasskeyCreate",
            Self::PasskeyAssert { .. } => "PasskeyAssert",
            Self::PasskeyCancel { .. } => "PasskeyCancel",
            Self::RequestDesktopEdit { .. } => "RequestDesktopEdit",
            Self::RequestDesktopUnlock { .. } => "RequestDesktopUnlock",
            Self::RespondPasskeyUv { .. } => "RespondPasskeyUv",
            Self::RespondSshApproval { .. } => "RespondSshApproval",
            Self::SetAutoLockTimeout { .. } => "SetAutoLockTimeout",
            Self::SshAgentStatus => "SshAgentStatus",
            Self::ExportVault { .. } => "ExportVault",
            Self::ChangeMasterPassword { .. } => "ChangeMasterPassword",
            Self::DeleteAccount { .. } => "DeleteAccount",
            Self::SetDebugMode { .. } => "SetDebugMode",
            Self::GetDebugLogs { .. } => "GetDebugLogs",
            Self::ClearDebugLogs => "ClearDebugLogs",
            Self::SubscribeEvents => "SubscribeEvents",
            Self::Shutdown => "Shutdown",
        }
    }
}

impl Drop for AgentRequest {
    fn drop(&mut self) {
        match self {
            Self::LoginPassword {
                password,
                two_factor,
                new_device_otp,
                ..
            } => {
                password.zeroize();
                two_factor.zeroize();
                new_device_otp.zeroize();
            }
            Self::LoginApiKey { client_secret, .. } => client_secret.zeroize(),
            Self::Unlock { password, .. } => password.zeroize(),
            Self::CheckCredentialSave { password, .. } => password.zeroize(),
            Self::UploadAttachment { bytes_base64, .. } => bytes_base64.zeroize(),
            Self::Totp { secret_or_uri } => secret_or_uri.zeroize(),
            Self::ExportVault {
                master_password,
                export_password,
                ..
            } => {
                master_password.zeroize();
                export_password.zeroize();
            }
            Self::ChangeMasterPassword {
                current_password,
                new_password,
                new_hint,
            } => {
                current_password.zeroize();
                new_password.zeroize();
                new_hint.zeroize();
            }
            Self::DeleteAccount { master_password } => master_password.zeroize(),
            _ => {}
        }
    }
}

impl fmt::Debug for AgentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status => f.write_str("Status"),
            Self::LoginPassword {
                server_url,
                custom_ca_pem,
                email,
                two_factor,
                new_device_otp,
                ..
            } => f
                .debug_struct("LoginPassword")
                .field("server_url", server_url)
                .field(
                    "custom_ca_pem",
                    &custom_ca_pem.as_ref().map(|_| "[PRESENT]"),
                )
                .field("email", email)
                .field("password", &"[REDACTED]")
                .field("two_factor", two_factor)
                .field(
                    "new_device_otp",
                    &new_device_otp.as_ref().map(|_| "[REDACTED]"),
                )
                .finish(),
            Self::LoginApiKey {
                server_url,
                custom_ca_pem,
                client_id,
                ..
            } => f
                .debug_struct("LoginApiKey")
                .field("server_url", server_url)
                .field(
                    "custom_ca_pem",
                    &custom_ca_pem.as_ref().map(|_| "[PRESENT]"),
                )
                .field("client_id", client_id)
                .field("client_secret", &"[REDACTED]")
                .finish(),
            Self::Logout => f.write_str("Logout"),
            Self::Unlock { account_id, .. } => f
                .debug_struct("Unlock")
                .field("account_id", account_id)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Lock => f.write_str("Lock"),
            Self::Sync => f.write_str("Sync"),
            Self::List => f.write_str("List"),
            Self::Search { query } => f.debug_struct("Search").field("query", query).finish(),
            Self::MatchUris { url } => f.debug_struct("MatchUris").field("url", url).finish(),
            Self::RecordItemUse { id, used_at_ms } => f
                .debug_struct("RecordItemUse")
                .field("id", id)
                .field("used_at_ms", used_at_ms)
                .finish(),
            Self::GetFillCredentials { id, url } => f
                .debug_struct("GetFillCredentials")
                .field("id", id)
                .field("url", url)
                .finish(),
            Self::GetItemTotp { id, url } => f
                .debug_struct("GetItemTotp")
                .field("id", id)
                .field("url", url)
                .finish(),
            Self::CheckCredentialSave { url, username, .. } => f
                .debug_struct("CheckCredentialSave")
                .field("url", url)
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Get { id } => f.debug_struct("Get").field("id", id).finish(),
            Self::Create { .. } => f
                .debug_struct("Create")
                .field("item", &"[REDACTED]")
                .finish(),
            Self::Update { id, .. } => f
                .debug_struct("Update")
                .field("id", id)
                .field("item", &"[REDACTED]")
                .finish(),
            Self::MoveToOrg {
                id,
                org_id,
                collection_ids,
                confirm_v1_downgrade,
            } => f
                .debug_struct("MoveToOrg")
                .field("id", id)
                .field("org_id", org_id)
                .field("collection_ids", collection_ids)
                .field("confirm_v1_downgrade", confirm_v1_downgrade)
                .finish(),
            Self::Trash { id } => f.debug_struct("Trash").field("id", id).finish(),
            Self::Restore { id } => f.debug_struct("Restore").field("id", id).finish(),
            Self::Delete { id } => f.debug_struct("Delete").field("id", id).finish(),
            Self::ListFolders => f.write_str("ListFolders"),
            Self::CreateFolder { name } => {
                f.debug_struct("CreateFolder").field("name", name).finish()
            }
            Self::UpdateFolder { id, name } => f
                .debug_struct("UpdateFolder")
                .field("id", id)
                .field("name", name)
                .finish(),
            Self::DeleteFolder { id } => f.debug_struct("DeleteFolder").field("id", id).finish(),
            Self::ListCollections => f.write_str("ListCollections"),
            Self::ListOrganizations => f.write_str("ListOrganizations"),
            Self::UploadAttachment {
                cipher_id,
                file_name,
                ..
            } => f
                .debug_struct("UploadAttachment")
                .field("cipher_id", cipher_id)
                .field("file_name", file_name)
                .field("bytes_base64", &"[REDACTED]")
                .finish(),
            Self::DownloadAttachment {
                cipher_id,
                attachment_id,
            } => f
                .debug_struct("DownloadAttachment")
                .field("cipher_id", cipher_id)
                .field("attachment_id", attachment_id)
                .finish(),
            Self::BiometricStatus => f.write_str("BiometricStatus"),
            Self::SetBiometricUnlock { enabled } => f
                .debug_struct("SetBiometricUnlock")
                .field("enabled", enabled)
                .finish(),
            Self::UnlockWithBiometrics { account_id } => f
                .debug_struct("UnlockWithBiometrics")
                .field("account_id", account_id)
                .finish(),
            Self::UnlockWithBiometricsLocal { account_id } => f
                .debug_struct("UnlockWithBiometricsLocal")
                .field("account_id", account_id)
                .finish(),
            Self::Totp { .. } => f
                .debug_struct("Totp")
                .field("secret_or_uri", &"[REDACTED]")
                .finish(),
            Self::GeneratePassword { opts } => f
                .debug_struct("GeneratePassword")
                .field("opts", opts)
                .finish(),
            Self::PasskeyList {
                rp_id,
                origin,
                allow_credential_ids,
            } => f
                .debug_struct("PasskeyList")
                .field("rp_id", rp_id)
                .field("origin", origin)
                .field("allow_credential_ids_len", &allow_credential_ids.len())
                .finish(),
            Self::PasskeyCreateContext {
                rp_id,
                origin,
                exclude_credential_ids,
            } => f
                .debug_struct("PasskeyCreateContext")
                .field("rp_id", rp_id)
                .field("origin", origin)
                .field("exclude_credential_ids_len", &exclude_credential_ids.len())
                .finish(),
            Self::PasskeyCreate { .. } => f
                .debug_struct("PasskeyCreate")
                .field("req", &"[REDACTED]")
                .finish(),
            Self::PasskeyAssert { .. } => f
                .debug_struct("PasskeyAssert")
                .field("req", &"[REDACTED]")
                .finish(),
            Self::PasskeyCancel { request_id, origin } => f
                .debug_struct("PasskeyCancel")
                .field("request_id", request_id)
                .field("origin", origin)
                .finish(),
            Self::RequestDesktopEdit { .. } => f
                .debug_struct("RequestDesktopEdit")
                .field("draft", &"[REDACTED]")
                .finish(),
            Self::RequestDesktopUnlock { reason } => f
                .debug_struct("RequestDesktopUnlock")
                .field("reason", reason)
                .finish(),
            Self::RespondPasskeyUv {
                request_id,
                approved,
                uv_verified,
                master_password,
            } => f
                .debug_struct("RespondPasskeyUv")
                .field("request_id", request_id)
                .field("approved", approved)
                .field("uv_verified", uv_verified)
                .field(
                    "master_password",
                    &master_password.as_ref().map(|_| "[REDACTED]"),
                )
                .finish(),
            Self::RespondSshApproval {
                request_id,
                approved,
                grace_seconds,
                until_lock,
            } => f
                .debug_struct("RespondSshApproval")
                .field("request_id", request_id)
                .field("approved", approved)
                .field("grace_seconds", grace_seconds)
                .field("until_lock", until_lock)
                .finish(),
            Self::SetAutoLockTimeout { idle_timeout_secs } => f
                .debug_struct("SetAutoLockTimeout")
                .field("idle_timeout_secs", idle_timeout_secs)
                .finish(),
            Self::SshAgentStatus => f.write_str("SshAgentStatus"),
            Self::ExportVault { format, .. } => f
                .debug_struct("ExportVault")
                .field("master_password", &"[REDACTED]")
                .field("format", format)
                .field("export_password", &"[REDACTED]")
                .finish(),
            Self::ChangeMasterPassword { .. } => f
                .debug_struct("ChangeMasterPassword")
                .field("current_password", &"[REDACTED]")
                .field("new_password", &"[REDACTED]")
                .field("new_hint", &"[REDACTED]")
                .finish(),
            Self::DeleteAccount { .. } => f
                .debug_struct("DeleteAccount")
                .field("master_password", &"[REDACTED]")
                .finish(),
            Self::SetDebugMode { enabled } => f
                .debug_struct("SetDebugMode")
                .field("enabled", enabled)
                .finish(),
            Self::GetDebugLogs { limit } => f
                .debug_struct("GetDebugLogs")
                .field("limit", limit)
                .finish(),
            Self::ClearDebugLogs => f.write_str("ClearDebugLogs"),
            Self::SubscribeEvents => f.write_str("SubscribeEvents"),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}
