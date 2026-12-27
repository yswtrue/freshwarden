use std::collections::HashMap;

use fw_crypto::{encrypt_password_protected_export, DEFAULT_EXPORT_KDF_ITERATIONS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::models::{FolderItem, VaultItem, VaultItemData};

/// Supported vault export serialization formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// Unencrypted Bitwarden-compatible JSON export.
    Json,
    /// Unencrypted Bitwarden-compatible CSV export.
    Csv,
    /// Password-protected encrypted JSON export (`passwordProtected: true`).
    EncryptedJson,
}

impl ExportFormat {
    /// Parses a CLI/IPC format string (`json`, `csv`, `encrypted_json`, `encrypted-json`).
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "csv" => Ok(Self::Csv),
            "encrypted_json" | "encrypted-json" => Ok(Self::EncryptedJson),
            other => Err(CoreError::InvalidInput(format!(
                "unsupported export format '{other}' (expected json, csv, or encrypted_json)"
            ))),
        }
    }

    /// Returns the canonical wire format string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::EncryptedJson => "encrypted_json",
        }
    }
}

pub(crate) fn render_export(
    folders: &[&FolderItem],
    items: &[&VaultItem],
    format: ExportFormat,
    export_password: Option<&str>,
) -> Result<Zeroizing<String>, CoreError> {
    match format {
        ExportFormat::Json => render_json(folders, items),
        ExportFormat::Csv => render_csv(folders, items),
        ExportFormat::EncryptedJson => {
            let password = export_password.filter(|p| !p.is_empty()).ok_or_else(|| {
                CoreError::InvalidInput(
                    "export_password is required for encrypted_json exports".into(),
                )
            })?;
            let plaintext = render_json(folders, items)?;
            encrypt_password_protected_export(
                plaintext.as_bytes(),
                password,
                DEFAULT_EXPORT_KDF_ITERATIONS,
            )
            .map_err(CoreError::Crypto)
        }
    }
}

fn render_json(
    folders: &[&FolderItem],
    items: &[&VaultItem],
) -> Result<Zeroizing<String>, CoreError> {
    let folders_json: Vec<Value> = folders
        .iter()
        .map(|f| {
            json!({
                "id": f.id,
                "name": f.name,
            })
        })
        .collect();

    let items_json: Vec<Value> = items.iter().copied().map(item_to_json).collect();

    let root = json!({
        "encrypted": false,
        "folders": folders_json,
        "items": items_json,
    });

    let serialized = serde_json::to_string_pretty(&root).map_err(|err| {
        CoreError::InvalidInput(format!("failed to serialize export JSON: {err}"))
    })?;
    Ok(Zeroizing::new(serialized))
}

fn item_to_json(item: &VaultItem) -> Value {
    let fields: Vec<Value> = item
        .fields
        .iter()
        .map(|f| {
            json!({
                "name": f.name,
                "value": f.value,
                "type": f.field_type,
                "linkedId": f.linked_id,
            })
        })
        .collect();

    let mut obj = serde_json::Map::new();
    obj.insert("id".to_string(), json!(item.id));
    obj.insert("organizationId".to_string(), json!(item.organization_id));
    obj.insert("folderId".to_string(), json!(item.folder_id));
    obj.insert("type".to_string(), json!(item.data.cipher_type().as_u8()));
    obj.insert("reprompt".to_string(), json!(item.reprompt));
    obj.insert("name".to_string(), json!(item.name));
    obj.insert("notes".to_string(), json!(item.notes));
    obj.insert("favorite".to_string(), json!(item.favorite));
    obj.insert("fields".to_string(), Value::Array(fields));
    obj.insert("collectionIds".to_string(), json!(item.collection_ids));
    if let Some(ref rev) = item.revision_date {
        obj.insert("revisionDate".to_string(), json!(rev));
    }

    match &item.data {
        VaultItemData::Login(login) => {
            let uris: Vec<Value> = login
                .uris
                .iter()
                .map(|u| {
                    json!({
                        "match": u.match_type.map(|m| m.to_code()),
                        "uri": u.uri,
                    })
                })
                .collect();
            let fido2: Vec<Value> = login
                .fido2_credentials
                .iter()
                .map(|c| {
                    json!({
                        "credentialId": c.credential_id,
                        "keyType": c.key_type,
                        "keyAlgorithm": c.key_algorithm,
                        "keyCurve": c.key_curve,
                        "keyValue": c.key_value,
                        "rpId": c.rp_id,
                        "rpName": c.rp_name,
                        "userHandle": c.user_handle,
                        "userName": c.user_name,
                        "userDisplayName": c.user_display_name,
                        "counter": c.counter.to_string(),
                        "discoverable": c.discoverable.to_string(),
                        "creationDate": c.creation_date,
                    })
                })
                .collect();
            obj.insert(
                "login".to_string(),
                json!({
                    "fido2Credentials": fido2,
                    "uris": uris,
                    "username": login.username,
                    "password": login.password,
                    "totp": login.totp,
                }),
            );
        }
        VaultItemData::SecureNote(note) => {
            obj.insert("secureNote".to_string(), json!({ "type": note.note_type }));
        }
        VaultItemData::Card(card) => {
            obj.insert(
                "card".to_string(),
                json!({
                    "cardholderName": card.cardholder_name,
                    "brand": card.brand,
                    "number": card.number,
                    "expMonth": card.exp_month,
                    "expYear": card.exp_year,
                    "code": card.code,
                }),
            );
        }
        VaultItemData::Identity(identity) => {
            obj.insert(
                "identity".to_string(),
                json!({
                    "title": identity.title,
                    "firstName": identity.first_name,
                    "middleName": identity.middle_name,
                    "lastName": identity.last_name,
                    "address1": identity.address1,
                    "address2": identity.address2,
                    "address3": identity.address3,
                    "city": identity.city,
                    "state": identity.state,
                    "postalCode": identity.postal_code,
                    "country": identity.country,
                    "company": identity.company,
                    "email": identity.email,
                    "phone": identity.phone,
                    "ssn": identity.ssn,
                    "username": identity.username,
                    "passportNumber": identity.passport_number,
                    "licenseNumber": identity.license_number,
                }),
            );
        }
        VaultItemData::SshKey(ssh) => {
            obj.insert(
                "sshKey".to_string(),
                json!({
                    "privateKey": ssh.private_key,
                    "publicKey": ssh.public_key,
                    "keyFingerprint": ssh.key_fingerprint,
                }),
            );
        }
        VaultItemData::BankAccount(bank) => {
            obj.insert(
                "bankAccount".to_string(),
                json!({
                    "bankName": bank.bank_name,
                    "nameOnAccount": bank.name_on_account,
                    "accountType": bank.account_type,
                    "accountNumber": bank.account_number,
                    "routingNumber": bank.routing_number,
                    "branchNumber": bank.branch_number,
                    "pin": bank.pin,
                    "swiftCode": bank.swift_code,
                    "iban": bank.iban,
                    "bankContactPhone": bank.bank_contact_phone,
                }),
            );
        }
        VaultItemData::DriversLicense(dl) => {
            obj.insert(
                "driversLicense".to_string(),
                json!({
                    "firstName": dl.first_name,
                    "middleName": dl.middle_name,
                    "lastName": dl.last_name,
                    "dateOfBirth": dl.date_of_birth,
                    "licenseNumber": dl.license_number,
                    "issuingCountry": dl.issuing_country,
                    "issuingState": dl.issuing_state,
                    "issueDate": dl.issue_date,
                    "expirationDate": dl.expiration_date,
                    "issuingAuthority": dl.issuing_authority,
                    "licenseClass": dl.license_class,
                }),
            );
        }
        VaultItemData::Passport(passport) => {
            obj.insert(
                "passport".to_string(),
                json!({
                    "surname": passport.surname,
                    "givenName": passport.given_name,
                    "dateOfBirth": passport.date_of_birth,
                    "sex": passport.sex,
                    "birthPlace": passport.birth_place,
                    "nationality": passport.nationality,
                    "issuingCountry": passport.issuing_country,
                    "passportNumber": passport.passport_number,
                    "passportType": passport.passport_type,
                    "nationalIdentificationNumber": passport.national_identification_number,
                    "issuingAuthority": passport.issuing_authority,
                    "issueDate": passport.issue_date,
                    "expirationDate": passport.expiration_date,
                }),
            );
        }
    }

    Value::Object(obj)
}

fn render_csv(
    folders: &[&FolderItem],
    items: &[&VaultItem],
) -> Result<Zeroizing<String>, CoreError> {
    let folder_names: HashMap<&str, &str> = folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();

    let mut out = Zeroizing::new(String::from(
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n",
    ));

    for item in items {
        let folder = item
            .folder_id
            .as_deref()
            .and_then(|id| folder_names.get(id).copied())
            .unwrap_or("");
        let favorite = if item.favorite { "1" } else { "" };
        let item_type = match &item.data {
            VaultItemData::Login(_) => "login",
            VaultItemData::SecureNote(_) => "note",
            VaultItemData::Card(_) => "card",
            VaultItemData::Identity(_) => "identity",
            VaultItemData::SshKey(_) => "ssh_key",
            VaultItemData::BankAccount(_) => "bank_account",
            VaultItemData::DriversLicense(_) => "drivers_license",
            VaultItemData::Passport(_) => "passport",
        };

        let mut fields_lines: Vec<String> = item
            .fields
            .iter()
            .map(|f| {
                let name = f.name.as_deref().unwrap_or("");
                let value = f.value.as_deref().unwrap_or("");
                format!("{name}: {value}")
            })
            .collect();

        let (login_uri, login_username, login_password, login_totp) = match &item.data {
            VaultItemData::Login(login) => {
                let uris = login
                    .uris
                    .iter()
                    .map(|u| u.uri.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                (
                    uris,
                    login.username.as_deref().unwrap_or("").to_string(),
                    login.password.as_deref().unwrap_or("").to_string(),
                    login.totp.as_deref().unwrap_or("").to_string(),
                )
            }
            VaultItemData::SecureNote(_) => {
                (String::new(), String::new(), String::new(), String::new())
            }
            VaultItemData::Card(card) => {
                if let Some(ref v) = card.cardholder_name {
                    fields_lines.push(format!("Cardholder Name: {v}"));
                }
                if let Some(ref v) = card.brand {
                    fields_lines.push(format!("Brand: {v}"));
                }
                if let Some(ref v) = card.number {
                    fields_lines.push(format!("Number: {v}"));
                }
                if let Some(ref v) = card.exp_month {
                    fields_lines.push(format!("Exp Month: {v}"));
                }
                if let Some(ref v) = card.exp_year {
                    fields_lines.push(format!("Exp Year: {v}"));
                }
                if let Some(ref v) = card.code {
                    fields_lines.push(format!("Security Code: {v}"));
                }
                (String::new(), String::new(), String::new(), String::new())
            }
            VaultItemData::Identity(identity) => {
                for (label, value) in [
                    ("Title", &identity.title),
                    ("First Name", &identity.first_name),
                    ("Middle Name", &identity.middle_name),
                    ("Last Name", &identity.last_name),
                    ("Address 1", &identity.address1),
                    ("Address 2", &identity.address2),
                    ("Address 3", &identity.address3),
                    ("City", &identity.city),
                    ("State", &identity.state),
                    ("Postal Code", &identity.postal_code),
                    ("Country", &identity.country),
                    ("Company", &identity.company),
                    ("Email", &identity.email),
                    ("Phone", &identity.phone),
                    ("SSN", &identity.ssn),
                    ("Username", &identity.username),
                    ("Passport Number", &identity.passport_number),
                    ("License Number", &identity.license_number),
                ] {
                    if let Some(ref v) = value {
                        fields_lines.push(format!("{label}: {v}"));
                    }
                }
                (String::new(), String::new(), String::new(), String::new())
            }
            VaultItemData::SshKey(ssh) => {
                if let Some(ref v) = ssh.private_key {
                    fields_lines.push(format!("Private Key: {v}"));
                }
                if let Some(ref v) = ssh.public_key {
                    fields_lines.push(format!("Public Key: {v}"));
                }
                if let Some(ref v) = ssh.key_fingerprint {
                    fields_lines.push(format!("Fingerprint: {v}"));
                }
                (String::new(), String::new(), String::new(), String::new())
            }
            VaultItemData::BankAccount(bank) => {
                for (label, value) in [
                    ("Bank Name", &bank.bank_name),
                    ("Name on Account", &bank.name_on_account),
                    ("Account Type", &bank.account_type),
                    ("Account Number", &bank.account_number),
                    ("Routing Number", &bank.routing_number),
                    ("Branch Number", &bank.branch_number),
                    ("PIN", &bank.pin),
                    ("SWIFT Code", &bank.swift_code),
                    ("IBAN", &bank.iban),
                    ("Bank Contact Phone", &bank.bank_contact_phone),
                ] {
                    if let Some(ref v) = value {
                        fields_lines.push(format!("{label}: {v}"));
                    }
                }
                (String::new(), String::new(), String::new(), String::new())
            }
            VaultItemData::DriversLicense(dl) => {
                for (label, value) in [
                    ("First Name", &dl.first_name),
                    ("Middle Name", &dl.middle_name),
                    ("Last Name", &dl.last_name),
                    ("Date of Birth", &dl.date_of_birth),
                    ("License Number", &dl.license_number),
                    ("Issuing Country", &dl.issuing_country),
                    ("Issuing State", &dl.issuing_state),
                    ("Issue Date", &dl.issue_date),
                    ("Expiration Date", &dl.expiration_date),
                    ("Issuing Authority", &dl.issuing_authority),
                    ("License Class", &dl.license_class),
                ] {
                    if let Some(ref v) = value {
                        fields_lines.push(format!("{label}: {v}"));
                    }
                }
                (String::new(), String::new(), String::new(), String::new())
            }
            VaultItemData::Passport(passport) => {
                for (label, value) in [
                    ("Surname", &passport.surname),
                    ("Given Name", &passport.given_name),
                    ("Date of Birth", &passport.date_of_birth),
                    ("Sex", &passport.sex),
                    ("Birth Place", &passport.birth_place),
                    ("Nationality", &passport.nationality),
                    ("Issuing Country", &passport.issuing_country),
                    ("Passport Number", &passport.passport_number),
                    ("Passport Type", &passport.passport_type),
                    (
                        "National Identification Number",
                        &passport.national_identification_number,
                    ),
                    ("Issuing Authority", &passport.issuing_authority),
                    ("Issue Date", &passport.issue_date),
                    ("Expiration Date", &passport.expiration_date),
                ] {
                    if let Some(ref v) = value {
                        fields_lines.push(format!("{label}: {v}"));
                    }
                }
                (String::new(), String::new(), String::new(), String::new())
            }
        };

        let fields_joined = fields_lines.join("\n");
        let notes = item.notes.as_deref().unwrap_or("");
        let reprompt = item.reprompt.to_string();

        let row = [
            csv_escape(folder),
            csv_escape(favorite),
            csv_escape(item_type),
            csv_escape(&item.name),
            csv_escape(notes),
            csv_escape(&fields_joined),
            csv_escape(&reprompt),
            csv_escape(&login_uri),
            csv_escape(&login_username),
            csv_escape(&login_password),
            csv_escape(&login_totp),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }

    Ok(out)
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        let escaped = value.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        value.to_string()
    }
}
