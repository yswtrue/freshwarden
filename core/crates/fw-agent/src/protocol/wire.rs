use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use fw_api::{TwoFactorProvider, TwoFactorSubmission};
use fw_core::{
    AttachmentMeta, BankAccountData, BiometricStatus, CardData, CipherType, CollectionSummary,
    CoreError, CustomField, DriversLicenseData, Fido2Credential, FolderItem, IdentityData,
    LoginData, LoginUri, NewVaultItem, OrganizationSummary, PasskeyAssertionRequest,
    PasskeyAssertionResponse, PasskeyCreateContext, PasskeyCreateRequest, PasskeyCreateResponse,
    PasskeySummary, PassportData, PasswordGenOptions, SecureNoteData, SshKeyData, TotpCode,
    UriMatchType, VaultItem, VaultItemData, VaultItemSummary,
};
use fw_crypto::{EncryptionProfile, SignatureStatus};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{AgentResponse, TwoFactorDto, MAX_ATTACHMENT_BYTES, MAX_FRAME_LEN};

/// Maximum standard base64 string length for an attachment upload (`ceil(10 MiB / 3) * 4`).
const MAX_ATTACHMENT_BASE64_LEN: usize = MAX_ATTACHMENT_BYTES.div_ceil(3) * 4;
const MAX_CLIENT_REQUEST_ID_LEN: usize = 512;

fn normalize_client_request_id(raw: Option<String>) -> Result<Option<String>, CoreError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_CLIENT_REQUEST_ID_LEN || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CoreError::InvalidInput(
            "invalid `client_request_id` value".into(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

pub(crate) fn parse_two_factor_dto(dto: &TwoFactorDto) -> Result<TwoFactorSubmission, CoreError> {
    let provider = TwoFactorProvider::from_u8(dto.provider).ok_or_else(|| {
        CoreError::InvalidInput(format!(
            "unsupported two-factor provider code: {}",
            dto.provider
        ))
    })?;
    if dto.token.trim().is_empty() {
        return Err(CoreError::InvalidInput(
            "two-factor token cannot be empty".into(),
        ));
    }
    Ok(TwoFactorSubmission {
        provider,
        token: dto.token.as_str().to_string(),
        remember: dto.remember,
    })
}

pub(crate) fn decode_attachment_base64(input: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if input.len() > MAX_ATTACHMENT_BASE64_LEN {
        return Err(CoreError::InvalidInput(format!(
            "attachment base64 length exceeds maximum allowed size ({MAX_ATTACHMENT_BYTES} bytes decoded)"
        )));
    }
    if !input.len().is_multiple_of(4) {
        return Err(CoreError::InvalidInput(
            "invalid base64 length in `bytes_base64`".into(),
        ));
    }
    let decoded = STANDARD
        .decode(input.as_bytes())
        .map_err(|_| CoreError::InvalidInput("invalid base64 encoding in `bytes_base64`".into()))?;
    let decoded = Zeroizing::new(decoded);
    if decoded.len() > MAX_ATTACHMENT_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "attachment exceeds maximum allowed size ({MAX_ATTACHMENT_BYTES} bytes)"
        )));
    }
    Ok(decoded)
}

pub(crate) fn encode_attachment_base64(bytes: &[u8]) -> Result<Zeroizing<String>, AgentResponse> {
    let estimated = bytes.len().div_ceil(3).saturating_mul(4);
    if estimated > MAX_FRAME_LEN.saturating_sub(4096) {
        return Err(AgentResponse::err(
            "FRAME_TOO_LARGE",
            format!("encoded attachment size ({estimated} bytes) exceeds IPC frame limit"),
        ));
    }
    Ok(Zeroizing::new(STANDARD.encode(bytes)))
}

pub(crate) fn folder_to_json(folder: &FolderItem) -> Value {
    json!({
        "id": folder.id,
        "name": folder.name,
        "revision_date": folder.revision_date,
    })
}

pub(crate) fn collection_to_json(col: &CollectionSummary) -> Value {
    json!({
        "id": col.id,
        "organization_id": col.organization_id,
        "name": col.name,
        "read_only": col.read_only,
        "hide_passwords": col.hide_passwords,
        "manage": col.manage,
    })
}

pub(crate) fn organization_to_json(org: &OrganizationSummary) -> Value {
    json!({
        "id": org.id,
        "name": org.name,
        "profile": profile_to_json(&org.profile),
        "enabled": org.enabled,
    })
}

pub(crate) fn biometric_status_to_json(status: &BiometricStatus) -> Value {
    json!({
        "available": status.available,
        "enabled_by_user": status.enabled_by_user,
        "account_id": status.account_id,
    })
}

fn encode_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_b64(input: &str, field: &str) -> Result<Vec<u8>, CoreError> {
    URL_SAFE_NO_PAD
        .decode(input.as_bytes())
        .map_err(|_| CoreError::InvalidInput(format!("invalid base64url in `{field}`")))
}

pub(crate) fn profile_to_json(profile: &EncryptionProfile) -> Value {
    match profile {
        EncryptionProfile::V1 => json!("v1"),
        EncryptionProfile::V2 => json!("v2"),
        EncryptionProfile::Unknown(tag) => json!({ "unknown": tag }),
    }
}

pub(crate) fn profile_hint_to_json(hint: &str) -> Option<Value> {
    let trimmed = hint.trim();
    if trimmed.is_empty() {
        return None;
    }
    let profile = if trimmed.eq_ignore_ascii_case("v1") {
        EncryptionProfile::V1
    } else if trimmed.eq_ignore_ascii_case("v2") {
        EncryptionProfile::V2
    } else {
        EncryptionProfile::Unknown(trimmed.to_string())
    };
    Some(profile_to_json(&profile))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnknownProfileDto {
    unknown: String,
}

fn parse_profile_value(v: Value) -> Result<EncryptionProfile, CoreError> {
    match v {
        Value::String(s) if s == "v1" || s == "V1" => Ok(EncryptionProfile::V1),
        Value::String(s) if s == "v2" || s == "V2" => Ok(EncryptionProfile::V2),
        Value::Object(_) => {
            let dto: UnknownProfileDto = serde_json::from_value(v)
                .map_err(|e| CoreError::InvalidInput(format!("invalid profile: {e}")))?;
            Ok(EncryptionProfile::Unknown(dto.unknown))
        }
        _ => Err(CoreError::InvalidInput("invalid encryption profile".into())),
    }
}

fn signature_to_json(sig: &SignatureStatus) -> Value {
    match sig {
        SignatureStatus::Verified => json!({ "status": "verified" }),
        SignatureStatus::Missing => json!({ "status": "missing" }),
        SignatureStatus::Invalid(reason) => json!({ "status": "invalid", "reason": reason }),
    }
}

fn signature_from_dto(dto: SignatureDto) -> SignatureStatus {
    match dto {
        SignatureDto::Verified => SignatureStatus::Verified,
        SignatureDto::Missing => SignatureStatus::Missing,
        SignatureDto::Invalid { reason } => SignatureStatus::Invalid(reason),
    }
}

pub(crate) fn summary_to_json(summary: &VaultItemSummary) -> Value {
    json!({
        "id": summary.id,
        "cipher_type": summary.cipher_type.as_u8(),
        "name": summary.name,
        "subtitle": summary.subtitle,
        "uris": summary.uris,
        "folder_id": summary.folder_id,
        "organization_id": summary.organization_id,
        "collection_ids": summary.collection_ids,
        "favorite": summary.favorite,
        "revision_date": summary.revision_date,
        "deleted_date": summary.deleted_date,
        "last_used_utc": summary.last_used_utc,
        "has_totp": summary.has_totp,
        "has_passkey": summary.has_passkey,
        "profile": profile_to_json(&summary.profile),
        "signature": signature_to_json(&summary.signature),
    })
}

pub(crate) fn totp_to_json(code: &TotpCode) -> Value {
    json!({
        "code": code.code,
        "period": code.period,
        "remaining_secs": code.remaining_secs,
    })
}

pub(crate) fn vault_item_to_json(item: &VaultItem) -> Value {
    let data = match &item.data {
        VaultItemData::Login(login) => json!({
            "type": "login",
            "username": login.username,
            "password": login.password,
            "totp": login.totp,
            "uris": login.uris.iter().map(|u| json!({
                "uri": u.uri,
                "match_type": u.match_type.map(UriMatchType::to_code),
            })).collect::<Vec<_>>(),
            "fido2_credentials": login.fido2_credentials.iter().map(|c| json!({
                "credential_id": c.credential_id,
                "key_type": c.key_type,
                "key_algorithm": c.key_algorithm,
                "key_curve": c.key_curve,
                "key_value": c.key_value,
                "rp_id": c.rp_id,
                "rp_name": c.rp_name,
                "user_handle": c.user_handle,
                "user_name": c.user_name,
                "user_display_name": c.user_display_name,
                "counter": c.counter,
                "discoverable": c.discoverable,
                "creation_date": c.creation_date,
            })).collect::<Vec<_>>(),
        }),
        VaultItemData::SecureNote(note) => json!({
            "type": "secure_note",
            "note_type": note.note_type,
        }),
        VaultItemData::Card(card) => json!({
            "type": "card",
            "cardholder_name": card.cardholder_name,
            "brand": card.brand,
            "number": card.number,
            "exp_month": card.exp_month,
            "exp_year": card.exp_year,
            "code": card.code,
        }),
        VaultItemData::Identity(id) => json!({
            "type": "identity",
            "title": id.title,
            "first_name": id.first_name,
            "middle_name": id.middle_name,
            "last_name": id.last_name,
            "address1": id.address1,
            "address2": id.address2,
            "address3": id.address3,
            "city": id.city,
            "state": id.state,
            "postal_code": id.postal_code,
            "country": id.country,
            "company": id.company,
            "email": id.email,
            "phone": id.phone,
            "ssn": id.ssn,
            "username": id.username,
            "passport_number": id.passport_number,
            "license_number": id.license_number,
        }),
        VaultItemData::SshKey(ssh) => json!({
            "type": "ssh_key",
            "private_key": ssh.private_key,
            "public_key": ssh.public_key,
            "key_fingerprint": ssh.key_fingerprint,
        }),
        VaultItemData::BankAccount(bank) => json!({
            "type": "bank_account",
            "bank_name": bank.bank_name,
            "name_on_account": bank.name_on_account,
            "account_type": bank.account_type,
            "account_number": bank.account_number,
            "routing_number": bank.routing_number,
            "branch_number": bank.branch_number,
            "pin": bank.pin,
            "swift_code": bank.swift_code,
            "iban": bank.iban,
            "bank_contact_phone": bank.bank_contact_phone,
        }),
        VaultItemData::DriversLicense(dl) => json!({
            "type": "drivers_license",
            "first_name": dl.first_name,
            "middle_name": dl.middle_name,
            "last_name": dl.last_name,
            "date_of_birth": dl.date_of_birth,
            "license_number": dl.license_number,
            "issuing_country": dl.issuing_country,
            "issuing_state": dl.issuing_state,
            "issue_date": dl.issue_date,
            "expiration_date": dl.expiration_date,
            "issuing_authority": dl.issuing_authority,
            "license_class": dl.license_class,
        }),
        VaultItemData::Passport(passport) => json!({
            "type": "passport",
            "surname": passport.surname,
            "given_name": passport.given_name,
            "date_of_birth": passport.date_of_birth,
            "sex": passport.sex,
            "birth_place": passport.birth_place,
            "nationality": passport.nationality,
            "issuing_country": passport.issuing_country,
            "passport_number": passport.passport_number,
            "passport_type": passport.passport_type,
            "national_identification_number": passport.national_identification_number,
            "issuing_authority": passport.issuing_authority,
            "issue_date": passport.issue_date,
            "expiration_date": passport.expiration_date,
        }),
    };

    json!({
        "id": item.id,
        "cipher_type": item.data.cipher_type().as_u8(),
        "name": item.name,
        "notes": item.notes,
        "folder_id": item.folder_id,
        "organization_id": item.organization_id,
        "collection_ids": item.collection_ids,
        "favorite": item.favorite,
        "reprompt": item.reprompt,
        "revision_date": item.revision_date,
        "deleted_date": item.deleted_date,
        "fields": item.fields.iter().map(|f| json!({
            "field_type": f.field_type,
            "name": f.name,
            "value": f.value,
            "linked_id": f.linked_id,
        })).collect::<Vec<_>>(),
        "attachments": item.attachments.iter().map(|a| json!({
            "id": a.id,
            "file_name": a.file_name,
            "size": a.size,
            "key": a.key,
            "profile": profile_to_json(&a.profile),
        })).collect::<Vec<_>>(),
        "data": data,
        "profile": profile_to_json(&item.profile),
        "signature": signature_to_json(&item.signature),
    })
}

pub(crate) fn passkey_summary_to_json(summary: &PasskeySummary) -> Value {
    json!({
        "credential_id": summary.credential_id,
        "rp_id": summary.rp_id,
        "rp_name": summary.rp_name,
        "user_name": summary.user_name,
        "user_display_name": summary.user_display_name,
        "item_id": summary.item_id,
        "item_name": summary.item_name,
        "creation_date": summary.creation_date,
    })
}

pub(crate) fn passkey_create_context_to_json(ctx: &PasskeyCreateContext) -> Value {
    json!({
        "online": ctx.online,
        "excluded_match": ctx.excluded_match,
        "candidates": ctx.candidates.iter().map(|c| {
            json!({
                "id": c.id,
                "name": c.name,
                "username": c.username,
                "writable": c.writable,
                "reason": c.reason,
            })
        }).collect::<Vec<_>>(),
    })
}

pub(crate) fn passkey_create_response_to_json(resp: &PasskeyCreateResponse) -> Value {
    // Intentionally omit `credential.key_value` (PKCS#8 private key) from IPC responses.
    json!({
        "credential_id": resp.credential_id,
        "rp_id": resp.credential.rp_id,
        "rp_name": resp.credential.rp_name,
        "user_handle": resp.credential.user_handle,
        "user_name": resp.credential.user_name,
        "user_display_name": resp.credential.user_display_name,
        "counter": resp.credential.counter,
        "discoverable": resp.credential.discoverable,
        "creation_date": resp.credential.creation_date,
        "public_key_sec1": encode_b64(&resp.public_key_sec1),
        "public_key_cose": encode_b64(&resp.public_key_cose),
        "authenticator_data": encode_b64(&resp.authenticator_data),
        "attestation_object": encode_b64(&resp.attestation_object),
        "client_data_json": encode_b64(&resp.client_data_json),
    })
}

pub(crate) fn passkey_assertion_response_to_json(resp: &PasskeyAssertionResponse) -> Value {
    json!({
        "credential_id": resp.credential_id,
        "user_handle": encode_b64(&resp.user_handle),
        "authenticator_data": encode_b64(&resp.authenticator_data),
        "client_data_json": encode_b64(&resp.client_data_json),
        "signature": encode_b64(&resp.signature),
        "public_key_sec1": encode_b64(&resp.public_key_sec1),
    })
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum SignatureDto {
    Verified,
    Missing,
    Invalid { reason: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginUriDto {
    uri: String,
    #[serde(default)]
    match_type: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fido2CredentialDto {
    credential_id: String,
    key_type: String,
    key_algorithm: String,
    key_curve: String,
    key_value: String,
    rp_id: String,
    #[serde(default)]
    rp_name: Option<String>,
    user_handle: String,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    user_display_name: Option<String>,
    counter: u32,
    discoverable: bool,
    creation_date: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustomFieldDto {
    field_type: u8,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    linked_id: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentMetaDto {
    id: String,
    file_name: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    key: Option<String>,
    profile: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityDataDto {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    middle_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    address1: Option<String>,
    #[serde(default)]
    address2: Option<String>,
    #[serde(default)]
    address3: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    postal_code: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    company: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    ssn: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    passport_number: Option<String>,
    #[serde(default)]
    license_number: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum VaultItemDataDto {
    Login {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        totp: Option<String>,
        #[serde(default)]
        uris: Vec<LoginUriDto>,
        #[serde(default)]
        fido2_credentials: Vec<Fido2CredentialDto>,
    },
    SecureNote {
        #[serde(default)]
        note_type: u8,
    },
    Card {
        #[serde(default)]
        cardholder_name: Option<String>,
        #[serde(default)]
        brand: Option<String>,
        #[serde(default)]
        number: Option<String>,
        #[serde(default)]
        exp_month: Option<String>,
        #[serde(default)]
        exp_year: Option<String>,
        #[serde(default)]
        code: Option<String>,
    },
    Identity(Box<IdentityDataDto>),
    SshKey {
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        public_key: Option<String>,
        #[serde(default)]
        key_fingerprint: Option<String>,
    },
    BankAccount {
        #[serde(default)]
        bank_name: Option<String>,
        #[serde(default)]
        name_on_account: Option<String>,
        #[serde(default)]
        account_type: Option<String>,
        #[serde(default)]
        account_number: Option<String>,
        #[serde(default)]
        routing_number: Option<String>,
        #[serde(default)]
        branch_number: Option<String>,
        #[serde(default)]
        pin: Option<String>,
        #[serde(default)]
        swift_code: Option<String>,
        #[serde(default)]
        iban: Option<String>,
        #[serde(default)]
        bank_contact_phone: Option<String>,
    },
    DriversLicense {
        #[serde(default)]
        first_name: Option<String>,
        #[serde(default)]
        middle_name: Option<String>,
        #[serde(default)]
        last_name: Option<String>,
        #[serde(default)]
        date_of_birth: Option<String>,
        #[serde(default)]
        license_number: Option<String>,
        #[serde(default)]
        issuing_country: Option<String>,
        #[serde(default)]
        issuing_state: Option<String>,
        #[serde(default)]
        issue_date: Option<String>,
        #[serde(default)]
        expiration_date: Option<String>,
        #[serde(default)]
        issuing_authority: Option<String>,
        #[serde(default)]
        license_class: Option<String>,
    },
    Passport {
        #[serde(default)]
        surname: Option<String>,
        #[serde(default)]
        given_name: Option<String>,
        #[serde(default)]
        date_of_birth: Option<String>,
        #[serde(default)]
        sex: Option<String>,
        #[serde(default)]
        birth_place: Option<String>,
        #[serde(default)]
        nationality: Option<String>,
        #[serde(default)]
        issuing_country: Option<String>,
        #[serde(default)]
        passport_number: Option<String>,
        #[serde(default)]
        passport_type: Option<String>,
        #[serde(default)]
        national_identification_number: Option<String>,
        #[serde(default)]
        issuing_authority: Option<String>,
        #[serde(default)]
        issue_date: Option<String>,
        #[serde(default)]
        expiration_date: Option<String>,
    },
}

impl From<VaultItemDataDto> for VaultItemData {
    fn from(dto: VaultItemDataDto) -> Self {
        match dto {
            VaultItemDataDto::Login {
                username,
                password,
                totp,
                uris,
                fido2_credentials,
            } => VaultItemData::Login(LoginData {
                username,
                password,
                totp,
                uris: uris
                    .into_iter()
                    .map(|u| LoginUri {
                        uri: u.uri,
                        match_type: u.match_type.map(|code| UriMatchType::from_code(Some(code))),
                    })
                    .collect(),
                fido2_credentials: fido2_credentials
                    .into_iter()
                    .map(|c| Fido2Credential {
                        credential_id: c.credential_id,
                        key_type: c.key_type,
                        key_algorithm: c.key_algorithm,
                        key_curve: c.key_curve,
                        key_value: c.key_value,
                        rp_id: c.rp_id,
                        rp_name: c.rp_name,
                        user_handle: c.user_handle,
                        user_name: c.user_name,
                        user_display_name: c.user_display_name,
                        counter: c.counter,
                        discoverable: c.discoverable,
                        creation_date: c.creation_date,
                    })
                    .collect(),
            }),
            VaultItemDataDto::SecureNote { note_type } => {
                VaultItemData::SecureNote(SecureNoteData { note_type })
            }
            VaultItemDataDto::Card {
                cardholder_name,
                brand,
                number,
                exp_month,
                exp_year,
                code,
            } => VaultItemData::Card(CardData {
                cardholder_name,
                brand,
                number,
                exp_month,
                exp_year,
                code,
            }),
            VaultItemDataDto::Identity(id) => VaultItemData::Identity(Box::new(IdentityData {
                title: id.title,
                first_name: id.first_name,
                middle_name: id.middle_name,
                last_name: id.last_name,
                address1: id.address1,
                address2: id.address2,
                address3: id.address3,
                city: id.city,
                state: id.state,
                postal_code: id.postal_code,
                country: id.country,
                company: id.company,
                email: id.email,
                phone: id.phone,
                ssn: id.ssn,
                username: id.username,
                passport_number: id.passport_number,
                license_number: id.license_number,
            })),
            VaultItemDataDto::SshKey {
                private_key,
                public_key,
                key_fingerprint,
            } => VaultItemData::SshKey(SshKeyData {
                private_key,
                public_key,
                key_fingerprint,
            }),
            VaultItemDataDto::BankAccount {
                bank_name,
                name_on_account,
                account_type,
                account_number,
                routing_number,
                branch_number,
                pin,
                swift_code,
                iban,
                bank_contact_phone,
            } => VaultItemData::BankAccount(Box::new(BankAccountData {
                bank_name,
                name_on_account,
                account_type,
                account_number,
                routing_number,
                branch_number,
                pin,
                swift_code,
                iban,
                bank_contact_phone,
            })),
            VaultItemDataDto::DriversLicense {
                first_name,
                middle_name,
                last_name,
                date_of_birth,
                license_number,
                issuing_country,
                issuing_state,
                issue_date,
                expiration_date,
                issuing_authority,
                license_class,
            } => VaultItemData::DriversLicense(Box::new(DriversLicenseData {
                first_name,
                middle_name,
                last_name,
                date_of_birth,
                license_number,
                issuing_country,
                issuing_state,
                issue_date,
                expiration_date,
                issuing_authority,
                license_class,
            })),
            VaultItemDataDto::Passport {
                surname,
                given_name,
                date_of_birth,
                sex,
                birth_place,
                nationality,
                issuing_country,
                passport_number,
                passport_type,
                national_identification_number,
                issuing_authority,
                issue_date,
                expiration_date,
            } => VaultItemData::Passport(Box::new(PassportData {
                surname,
                given_name,
                date_of_birth,
                sex,
                birth_place,
                nationality,
                issuing_country,
                passport_number,
                passport_type,
                national_identification_number,
                issuing_authority,
                issue_date,
                expiration_date,
            })),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewVaultItemDto {
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    organization_id: Option<String>,
    #[serde(default)]
    collection_ids: Vec<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    reprompt: u8,
    #[serde(default)]
    fields: Vec<CustomFieldDto>,
    data: VaultItemDataDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultItemDto {
    id: String,
    #[allow(dead_code)]
    #[serde(default)]
    cipher_type: Option<u8>,
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    organization_id: Option<String>,
    #[serde(default)]
    collection_ids: Vec<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    reprompt: u8,
    #[serde(default)]
    revision_date: Option<String>,
    #[serde(default)]
    deleted_date: Option<String>,
    #[serde(default)]
    fields: Vec<CustomFieldDto>,
    #[serde(default)]
    attachments: Vec<AttachmentMetaDto>,
    data: VaultItemDataDto,
    profile: Value,
    #[serde(default)]
    signature: Option<SignatureDto>,
}

pub(crate) fn parse_new_vault_item(value: Value) -> Result<NewVaultItem, CoreError> {
    let dto: NewVaultItemDto = serde_json::from_value(value)
        .map_err(|e| CoreError::InvalidInput(format!("invalid new vault item: {e}")))?;
    Ok(NewVaultItem {
        name: dto.name,
        notes: dto.notes,
        folder_id: dto.folder_id,
        organization_id: dto.organization_id,
        collection_ids: dto.collection_ids,
        favorite: dto.favorite,
        reprompt: dto.reprompt,
        fields: dto
            .fields
            .into_iter()
            .map(|f| CustomField {
                field_type: f.field_type,
                name: f.name,
                value: f.value,
                linked_id: f.linked_id,
            })
            .collect(),
        data: dto.data.into(),
    })
}

pub(crate) fn parse_vault_item(value: Value) -> Result<VaultItem, CoreError> {
    let dto: VaultItemDto = serde_json::from_value(value)
        .map_err(|e| CoreError::InvalidInput(format!("invalid vault item: {e}")))?;
    let mut attachments = Vec::with_capacity(dto.attachments.len());
    for a in dto.attachments {
        attachments.push(AttachmentMeta {
            id: a.id,
            file_name: a.file_name,
            size: a.size,
            key: a.key,
            profile: parse_profile_value(a.profile)?,
        });
    }
    let profile = parse_profile_value(dto.profile)?;
    let signature = dto
        .signature
        .map(signature_from_dto)
        .unwrap_or(SignatureStatus::Missing);
    let data: VaultItemData = dto.data.into();
    if let Some(code) = dto.cipher_type {
        if CipherType::from_u8(code) != Some(data.cipher_type()) {
            return Err(CoreError::InvalidInput(
                "cipher_type does not match item data variant".into(),
            ));
        }
    }
    Ok(VaultItem {
        id: dto.id,
        name: dto.name,
        notes: dto.notes,
        folder_id: dto.folder_id,
        organization_id: dto.organization_id,
        collection_ids: dto.collection_ids,
        favorite: dto.favorite,
        reprompt: dto.reprompt,
        revision_date: dto.revision_date,
        deleted_date: dto.deleted_date,
        fields: dto
            .fields
            .into_iter()
            .map(|f| CustomField {
                field_type: f.field_type,
                name: f.name,
                value: f.value,
                linked_id: f.linked_id,
            })
            .collect(),
        attachments,
        data,
        profile,
        signature,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordGenOptionsDto {
    #[serde(default)]
    length: Option<usize>,
    #[serde(default)]
    uppercase: Option<bool>,
    #[serde(default)]
    lowercase: Option<bool>,
    #[serde(default)]
    numbers: Option<bool>,
    #[serde(default)]
    special: Option<bool>,
    #[serde(default)]
    min_numbers: Option<usize>,
    #[serde(default)]
    min_special: Option<usize>,
    #[serde(default)]
    avoid_ambiguous: Option<bool>,
}

pub(crate) fn parse_password_gen_options(value: Value) -> Result<PasswordGenOptions, CoreError> {
    let dto: PasswordGenOptionsDto = serde_json::from_value(value)
        .map_err(|e| CoreError::InvalidInput(format!("invalid password generator options: {e}")))?;
    let mut opts = PasswordGenOptions::default();
    if let Some(v) = dto.length {
        opts.length = v;
    }
    if let Some(v) = dto.uppercase {
        opts.uppercase = v;
    }
    if let Some(v) = dto.lowercase {
        opts.lowercase = v;
    }
    if let Some(v) = dto.numbers {
        opts.numbers = v;
    }
    if let Some(v) = dto.special {
        opts.special = v;
    }
    if let Some(v) = dto.min_numbers {
        opts.min_numbers = v;
    }
    if let Some(v) = dto.min_special {
        opts.min_special = v;
    }
    if let Some(v) = dto.avoid_ambiguous {
        opts.avoid_ambiguous = v;
    }
    Ok(opts)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyCreateRequestDto {
    rp_id: String,
    rp_name: String,
    user_id: String,
    user_name: String,
    user_display_name: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cipher_id: Option<String>,
    #[serde(default)]
    user_verification: Option<String>,
    #[serde(default)]
    uv_verified: bool,
    #[serde(default)]
    persist_mode: Option<String>,
    #[serde(default)]
    item_name: Option<String>,
    #[serde(default)]
    exclude_credential_ids: Vec<String>,
    #[serde(default)]
    client_request_id: Option<String>,
}

pub(crate) struct ParsedPasskeyCreateRequest {
    pub(crate) request: PasskeyCreateRequest,
    pub(crate) user_verification: Option<String>,
    pub(crate) persist_mode: Option<String>,
    pub(crate) item_name: Option<String>,
    pub(crate) client_request_id: Option<String>,
}

fn validate_persist_mode(mode: Option<&str>) -> Result<(), CoreError> {
    match mode {
        None | Some("ephemeral") | Some("create_new") | Some("attach_existing") => Ok(()),
        Some(other) => Err(CoreError::InvalidInput(format!(
            "invalid persist_mode value `{other}` (expected ephemeral, create_new, or attach_existing)"
        ))),
    }
}

fn validate_user_verification(uv: Option<&str>) -> Result<(), CoreError> {
    match uv {
        None => Ok(()),
        Some(v)
            if v.eq_ignore_ascii_case("required")
                || v.eq_ignore_ascii_case("preferred")
                || v.eq_ignore_ascii_case("discouraged") =>
        {
            Ok(())
        }
        Some(other) => Err(CoreError::InvalidInput(format!(
            "invalid user_verification value `{other}` (expected required, preferred, or discouraged)"
        ))),
    }
}

pub(crate) fn parse_passkey_create_request(
    value: Value,
) -> Result<ParsedPasskeyCreateRequest, CoreError> {
    let dto: PasskeyCreateRequestDto = serde_json::from_value(value)
        .map_err(|e| CoreError::InvalidInput(format!("invalid passkey create request: {e}")))?;
    validate_user_verification(dto.user_verification.as_deref())?;
    validate_persist_mode(dto.persist_mode.as_deref())?;
    let client_request_id = normalize_client_request_id(dto.client_request_id)?;
    Ok(ParsedPasskeyCreateRequest {
        request: PasskeyCreateRequest {
            rp_id: dto.rp_id,
            rp_name: dto.rp_name,
            user_id: decode_b64(&dto.user_id, "user_id")?,
            user_name: dto.user_name,
            user_display_name: dto.user_display_name,
            challenge: decode_b64(&dto.challenge, "challenge")?,
            origin: dto.origin,
            cipher_id: dto.cipher_id,
            uv_verified: dto.uv_verified,
            exclude_credential_ids: dto.exclude_credential_ids,
        },
        user_verification: dto.user_verification,
        persist_mode: dto.persist_mode,
        item_name: dto.item_name,
        client_request_id,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyAssertionRequestDto {
    rp_id: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    user_verification: Option<String>,
    #[serde(default)]
    uv_verified: bool,
    #[serde(default)]
    allow_credential_ids: Vec<String>,
    #[serde(default)]
    client_request_id: Option<String>,
}

pub(crate) struct ParsedPasskeyAssertionRequest {
    pub(crate) request: PasskeyAssertionRequest,
    pub(crate) user_verification: Option<String>,
    pub(crate) client_request_id: Option<String>,
}

pub(crate) fn parse_passkey_assertion_request(
    value: Value,
) -> Result<ParsedPasskeyAssertionRequest, CoreError> {
    let dto: PasskeyAssertionRequestDto = serde_json::from_value(value)
        .map_err(|e| CoreError::InvalidInput(format!("invalid passkey assertion request: {e}")))?;
    validate_user_verification(dto.user_verification.as_deref())?;
    let client_request_id = normalize_client_request_id(dto.client_request_id)?;
    Ok(ParsedPasskeyAssertionRequest {
        request: PasskeyAssertionRequest {
            rp_id: dto.rp_id,
            challenge: decode_b64(&dto.challenge, "challenge")?,
            origin: dto.origin,
            credential_id: dto.credential_id,
            uv_verified: dto.uv_verified,
            allow_credential_ids: dto.allow_credential_ids,
        },
        user_verification: dto.user_verification,
        client_request_id,
    })
}
