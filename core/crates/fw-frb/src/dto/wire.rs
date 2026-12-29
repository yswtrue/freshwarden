//! Wire JSON conversion helpers matching `fw-agent/src/protocol/wire.rs`.

use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::*;

pub(crate) fn profile_to_wire(profile: &EncryptionProfileDto) -> Value {
    match profile {
        EncryptionProfileDto::V1 => json!("v1"),
        EncryptionProfileDto::V2 => json!("v2"),
        EncryptionProfileDto::Unknown { tag } => json!({ "unknown": tag }),
    }
}

pub(crate) fn profile_from_wire(value: &Value) -> Result<EncryptionProfileDto, FrbError> {
    match value {
        Value::String(s) if s.eq_ignore_ascii_case("v1") => Ok(EncryptionProfileDto::V1),
        Value::String(s) if s.eq_ignore_ascii_case("v2") => Ok(EncryptionProfileDto::V2),
        Value::Object(map) => {
            if map.len() != 1 {
                return Err(invalid_wire("invalid encryption profile object"));
            }
            match map.get("unknown").and_then(Value::as_str) {
                Some(tag) => Ok(EncryptionProfileDto::Unknown {
                    tag: tag.to_string(),
                }),
                None => Err(invalid_wire("invalid encryption profile object")),
            }
        }
        _ => Err(invalid_wire("invalid encryption profile value")),
    }
}

pub(crate) fn signature_to_wire(sig: &SignatureStatusDto) -> Value {
    match sig {
        SignatureStatusDto::Verified => json!({ "status": "verified" }),
        SignatureStatusDto::Missing => json!({ "status": "missing" }),
        SignatureStatusDto::Invalid { reason } => {
            json!({ "status": "invalid", "reason": reason })
        }
    }
}

pub(crate) fn signature_from_wire(value: &Value) -> Result<SignatureStatusDto, FrbError> {
    let status = value
        .get("status")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_wire("signature missing status field"))?;
    match status {
        "verified" => Ok(SignatureStatusDto::Verified),
        "missing" => Ok(SignatureStatusDto::Missing),
        "invalid" => Ok(SignatureStatusDto::Invalid {
            reason: value
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
        }),
        other => Err(invalid_wire(&format!("unknown signature status: {other}"))),
    }
}

fn data_to_wire(data: &VaultItemDataDto) -> Value {
    match data {
        VaultItemDataDto::Login(login) => json!({
            "type": "login",
            "username": login.username,
            "password": login.password,
            "totp": login.totp,
            "uris": login.uris.iter().map(|u| json!({
                "uri": u.uri,
                "match_type": u.match_type.map(UriMatchTypeDto::to_code),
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
        VaultItemDataDto::SecureNote(note) => json!({
            "type": "secure_note",
            "note_type": note.note_type,
        }),
        VaultItemDataDto::Card(card) => json!({
            "type": "card",
            "cardholder_name": card.cardholder_name,
            "brand": card.brand,
            "number": card.number,
            "exp_month": card.exp_month,
            "exp_year": card.exp_year,
            "code": card.code,
        }),
        VaultItemDataDto::Identity(id) => json!({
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
        VaultItemDataDto::SshKey(ssh) => json!({
            "type": "ssh_key",
            "private_key": ssh.private_key,
            "public_key": ssh.public_key,
            "key_fingerprint": ssh.key_fingerprint,
        }),
        VaultItemDataDto::BankAccount(bank) => json!({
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
        VaultItemDataDto::DriversLicense(dl) => json!({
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
        VaultItemDataDto::Passport(passport) => json!({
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
    }
}

fn opt_str(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(ToString::to_string)
}

fn req_str(v: &Value, key: &str) -> Result<String, FrbError> {
    v.get(key)
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| invalid_wire(&format!("missing string field `{key}`")))
}

fn req_bool(v: &Value, key: &str) -> Result<bool, FrbError> {
    v.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid_wire(&format!("missing bool field `{key}`")))
}

fn opt_str_vec(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn invalid_wire(msg: &str) -> FrbError {
    FrbError::Internal {
        message: format!("invalid agent response payload: {msg}"),
    }
}

fn opt_u8(v: &Value, key: &str, default: u8) -> Result<u8, FrbError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(raw) => raw
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or_else(|| invalid_wire(&format!("invalid u8 field `{key}`"))),
    }
}

fn opt_u32(v: &Value, key: &str, default: u32) -> Result<u32, FrbError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(raw) => raw
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| invalid_wire(&format!("invalid u32 field `{key}`"))),
    }
}

fn opt_u32_none(v: &Value, key: &str) -> Result<Option<u32>, FrbError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(raw) => raw
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| invalid_wire(&format!("invalid optional u32 field `{key}`"))),
    }
}

fn data_from_wire(value: &Value) -> Result<VaultItemDataDto, FrbError> {
    let kind = req_str(value, "type")?;
    match kind.as_str() {
        "login" => {
            let uris = value
                .get("uris")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|u| {
                            let uri = u.get("uri").and_then(Value::as_str)?.to_string();
                            let match_type = u
                                .get("match_type")
                                .and_then(Value::as_u64)
                                .and_then(|c| u8::try_from(c).ok())
                                .map(UriMatchTypeDto::from_code);
                            Some(LoginUriDto { uri, match_type })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut fido2_credentials = Vec::new();
            if let Some(arr) = value.get("fido2_credentials").and_then(Value::as_array) {
                for c in arr {
                    fido2_credentials.push(Fido2CredentialDto {
                        credential_id: req_str(c, "credential_id")?,
                        key_type: req_str(c, "key_type")?,
                        key_algorithm: req_str(c, "key_algorithm")?,
                        key_curve: req_str(c, "key_curve")?,
                        key_value: req_str(c, "key_value")?,
                        rp_id: req_str(c, "rp_id")?,
                        rp_name: opt_str(c, "rp_name"),
                        user_handle: req_str(c, "user_handle")?,
                        user_name: opt_str(c, "user_name"),
                        user_display_name: opt_str(c, "user_display_name"),
                        counter: opt_u32(c, "counter", 0)?,
                        discoverable: c
                            .get("discoverable")
                            .and_then(Value::as_bool)
                            .unwrap_or(true),
                        creation_date: req_str(c, "creation_date")?,
                    });
                }
            }
            Ok(VaultItemDataDto::Login(LoginDataDto {
                username: opt_str(value, "username"),
                password: opt_str(value, "password"),
                totp: opt_str(value, "totp"),
                uris,
                fido2_credentials,
            }))
        }
        "secure_note" => Ok(VaultItemDataDto::SecureNote(SecureNoteDataDto {
            note_type: opt_u8(value, "note_type", 0)?,
        })),
        "card" => Ok(VaultItemDataDto::Card(CardDataDto {
            cardholder_name: opt_str(value, "cardholder_name"),
            brand: opt_str(value, "brand"),
            number: opt_str(value, "number"),
            exp_month: opt_str(value, "exp_month"),
            exp_year: opt_str(value, "exp_year"),
            code: opt_str(value, "code"),
        })),
        "identity" => Ok(VaultItemDataDto::Identity(IdentityDataDto {
            title: opt_str(value, "title"),
            first_name: opt_str(value, "first_name"),
            middle_name: opt_str(value, "middle_name"),
            last_name: opt_str(value, "last_name"),
            address1: opt_str(value, "address1"),
            address2: opt_str(value, "address2"),
            address3: opt_str(value, "address3"),
            city: opt_str(value, "city"),
            state: opt_str(value, "state"),
            postal_code: opt_str(value, "postal_code"),
            country: opt_str(value, "country"),
            company: opt_str(value, "company"),
            email: opt_str(value, "email"),
            phone: opt_str(value, "phone"),
            ssn: opt_str(value, "ssn"),
            username: opt_str(value, "username"),
            passport_number: opt_str(value, "passport_number"),
            license_number: opt_str(value, "license_number"),
        })),
        "ssh_key" => Ok(VaultItemDataDto::SshKey(SshKeyDataDto {
            private_key: opt_str(value, "private_key"),
            public_key: opt_str(value, "public_key"),
            key_fingerprint: opt_str(value, "key_fingerprint"),
        })),
        "bank_account" => Ok(VaultItemDataDto::BankAccount(BankAccountDataDto {
            bank_name: opt_str(value, "bank_name"),
            name_on_account: opt_str(value, "name_on_account"),
            account_type: opt_str(value, "account_type"),
            account_number: opt_str(value, "account_number"),
            routing_number: opt_str(value, "routing_number"),
            branch_number: opt_str(value, "branch_number"),
            pin: opt_str(value, "pin"),
            swift_code: opt_str(value, "swift_code"),
            iban: opt_str(value, "iban"),
            bank_contact_phone: opt_str(value, "bank_contact_phone"),
        })),
        "drivers_license" => Ok(VaultItemDataDto::DriversLicense(DriversLicenseDataDto {
            first_name: opt_str(value, "first_name"),
            middle_name: opt_str(value, "middle_name"),
            last_name: opt_str(value, "last_name"),
            date_of_birth: opt_str(value, "date_of_birth"),
            license_number: opt_str(value, "license_number"),
            issuing_country: opt_str(value, "issuing_country"),
            issuing_state: opt_str(value, "issuing_state"),
            issue_date: opt_str(value, "issue_date"),
            expiration_date: opt_str(value, "expiration_date"),
            issuing_authority: opt_str(value, "issuing_authority"),
            license_class: opt_str(value, "license_class"),
        })),
        "passport" => Ok(VaultItemDataDto::Passport(PassportDataDto {
            surname: opt_str(value, "surname"),
            given_name: opt_str(value, "given_name"),
            date_of_birth: opt_str(value, "date_of_birth"),
            sex: opt_str(value, "sex"),
            birth_place: opt_str(value, "birth_place"),
            nationality: opt_str(value, "nationality"),
            issuing_country: opt_str(value, "issuing_country"),
            passport_number: opt_str(value, "passport_number"),
            passport_type: opt_str(value, "passport_type"),
            national_identification_number: opt_str(value, "national_identification_number"),
            issuing_authority: opt_str(value, "issuing_authority"),
            issue_date: opt_str(value, "issue_date"),
            expiration_date: opt_str(value, "expiration_date"),
        })),
        other => Err(invalid_wire(&format!("unknown item data type: {other}"))),
    }
}

pub(crate) fn new_item_to_wire(item: &NewVaultItemDto) -> Value {
    json!({
        "name": item.name,
        "notes": item.notes,
        "folder_id": item.folder_id,
        "organization_id": item.organization_id,
        "collection_ids": item.collection_ids,
        "favorite": item.favorite,
        "reprompt": item.reprompt,
        "fields": item.fields.iter().map(|f| json!({
            "field_type": f.field_type,
            "name": f.name,
            "value": f.value,
            "linked_id": f.linked_id,
        })).collect::<Vec<_>>(),
        "data": data_to_wire(&item.data),
    })
}

pub(crate) fn item_to_wire(item: &VaultItemDto) -> Value {
    json!({
        "id": item.id,
        "cipher_type": item.data.cipher_type().to_code(),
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
            "profile": profile_to_wire(&a.profile),
        })).collect::<Vec<_>>(),
        "data": data_to_wire(&item.data),
        "profile": profile_to_wire(&item.profile),
        "signature": signature_to_wire(&item.signature),
    })
}

pub(crate) fn item_from_wire(value: &Value) -> Result<VaultItemDto, FrbError> {
    let mut fields = Vec::new();
    if let Some(arr) = value.get("fields").and_then(Value::as_array) {
        for f in arr {
            fields.push(CustomFieldDto {
                field_type: opt_u8(f, "field_type", 0)?,
                name: opt_str(f, "name"),
                value: opt_str(f, "value"),
                linked_id: opt_u32_none(f, "linked_id")?,
            });
        }
    }

    let mut attachments = Vec::new();
    if let Some(arr) = value.get("attachments").and_then(Value::as_array) {
        for a in arr {
            attachments.push(AttachmentMetaDto {
                id: req_str(a, "id")?,
                file_name: req_str(a, "file_name")?,
                size: a.get("size").and_then(Value::as_u64),
                key: opt_str(a, "key"),
                profile: profile_from_wire(
                    a.get("profile")
                        .ok_or_else(|| invalid_wire("attachment missing profile"))?,
                )?,
            });
        }
    }

    let data = data_from_wire(
        value
            .get("data")
            .ok_or_else(|| invalid_wire("item missing data"))?,
    )?;
    let profile = profile_from_wire(
        value
            .get("profile")
            .ok_or_else(|| invalid_wire("item missing profile"))?,
    )?;
    let signature = value
        .get("signature")
        .map(signature_from_wire)
        .transpose()?
        .unwrap_or(SignatureStatusDto::Missing);

    Ok(VaultItemDto {
        id: req_str(value, "id")?,
        name: req_str(value, "name")?,
        notes: opt_str(value, "notes"),
        folder_id: opt_str(value, "folder_id"),
        organization_id: opt_str(value, "organization_id"),
        collection_ids: opt_str_vec(value, "collection_ids"),
        favorite: value
            .get("favorite")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        reprompt: opt_u8(value, "reprompt", 0)?,
        revision_date: opt_str(value, "revision_date"),
        deleted_date: opt_str(value, "deleted_date"),
        fields,
        attachments,
        data,
        profile,
        signature,
    })
}

pub(crate) fn summary_from_wire(value: &Value) -> Result<VaultItemSummaryDto, FrbError> {
    let cipher_code_u64 = value
        .get("cipher_type")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid_wire("summary missing cipher_type"))?;
    let cipher_code = u8::try_from(cipher_code_u64)
        .map_err(|_| invalid_wire("summary cipher_type out of range"))?;
    Ok(VaultItemSummaryDto {
        id: req_str(value, "id")?,
        cipher_type: CipherTypeDto::from_code(cipher_code)?,
        name: req_str(value, "name")?,
        subtitle: opt_str(value, "subtitle"),
        uris: opt_str_vec(value, "uris"),
        folder_id: opt_str(value, "folder_id"),
        organization_id: opt_str(value, "organization_id"),
        collection_ids: opt_str_vec(value, "collection_ids"),
        favorite: value
            .get("favorite")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        revision_date: opt_str(value, "revision_date"),
        deleted_date: opt_str(value, "deleted_date"),
        last_used_utc: value.get("last_used_utc").and_then(Value::as_i64),
        has_totp: value
            .get("has_totp")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_passkey: value
            .get("has_passkey")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        profile: profile_from_wire(
            value
                .get("profile")
                .ok_or_else(|| invalid_wire("summary missing profile"))?,
        )?,
        signature: value
            .get("signature")
            .map(signature_from_wire)
            .transpose()?
            .unwrap_or(SignatureStatusDto::Missing),
    })
}

pub(crate) fn folder_from_wire(value: &Value) -> Result<FolderDto, FrbError> {
    Ok(FolderDto {
        id: req_str(value, "id")?,
        name: req_str(value, "name")?,
        revision_date: opt_str(value, "revision_date"),
    })
}

pub(crate) fn collection_from_wire(value: &Value) -> Result<CollectionDto, FrbError> {
    Ok(CollectionDto {
        id: req_str(value, "id")?,
        organization_id: req_str(value, "organization_id")?,
        name: req_str(value, "name")?,
        read_only: req_bool(value, "read_only")?,
        hide_passwords: req_bool(value, "hide_passwords")?,
        manage: req_bool(value, "manage")?,
    })
}

pub(crate) fn organization_from_wire(value: &Value) -> Result<OrganizationDto, FrbError> {
    Ok(OrganizationDto {
        id: req_str(value, "id")?,
        name: req_str(value, "name")?,
        profile: profile_from_wire(
            value
                .get("profile")
                .ok_or_else(|| invalid_wire("organization missing profile"))?,
        )?,
        enabled: req_bool(value, "enabled")?,
    })
}

pub(crate) fn biometric_status_from_wire(value: &Value) -> Result<BiometricStatusDto, FrbError> {
    Ok(BiometricStatusDto {
        available: req_bool(value, "available")?,
        enabled_by_user: req_bool(value, "enabled_by_user")?,
        account_id: opt_str(value, "account_id"),
    })
}

pub(crate) fn ssh_agent_status_from_wire(value: &Value) -> Result<SshAgentStatusDto, FrbError> {
    let running = req_bool(value, "running")?;
    let socket_path = opt_str(value, "socket_path");
    let using_fallback = value
        .get("using_fallback")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let key_count = value
        .get("keys_count")
        .or_else(|| value.get("key_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let notice = opt_str(value, "notice").or_else(|| {
        if using_fallback {
            Some(
                "Default SSH agent socket or pipe is already in use; FreshWarden is using a fallback endpoint."
                    .to_string(),
            )
        } else {
            None
        }
    });
    Ok(SshAgentStatusDto {
        running,
        socket_path,
        using_fallback,
        key_count,
        notice,
    })
}

pub(crate) fn totp_from_wire(value: &Value) -> Result<TotpCodeDto, FrbError> {
    Ok(TotpCodeDto {
        code: Zeroizing::new(req_str(value, "code")?),
        period: value
            .get("period")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid_wire("totp missing period"))?,
        remaining_secs: value
            .get("remaining_secs")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid_wire("totp missing remaining_secs"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wire_rejects_truncating_integers_and_extra_profile_keys() {
        assert!(profile_from_wire(&json!({ "unknown": "v3", "extra": true })).is_err());
        assert_eq!(
            profile_from_wire(&json!({ "unknown": "v3" })).expect("valid unknown"),
            EncryptionProfileDto::Unknown {
                tag: "v3".to_string()
            }
        );

        let bad_summary = json!({
            "id": "1",
            "cipher_type": 257,
            "name": "Test",
            "profile": "v1",
        });
        assert!(summary_from_wire(&bad_summary).is_err());

        let bad_item = json!({
            "id": "1",
            "name": "Test",
            "reprompt": 300,
            "data": { "type": "secure_note", "note_type": 0 },
            "profile": "v1",
        });
        assert!(item_from_wire(&bad_item).is_err());

        let bad_counter = json!({
            "id": "1",
            "name": "Test",
            "data": {
                "type": "login",
                "fido2_credentials": [{
                    "credential_id": "cid",
                    "key_type": "public-key",
                    "key_algorithm": "ECDSA",
                    "key_curve": "P-256",
                    "key_value": "kv",
                    "rp_id": "example.com",
                    "user_handle": "uh",
                    "counter": u64::from(u32::MAX) + 1,
                    "creation_date": "2026-01-01T00:00:00Z"
                }]
            },
            "profile": "v2",
        });
        assert!(item_from_wire(&bad_counter).is_err());
    }
}
