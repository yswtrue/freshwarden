use std::collections::HashSet;

use chrono::{SecondsFormat, Utc};
use fw_crypto::{CryptoEngine, DecryptContext};
use serde_json::{Map, Value};

use super::get_str;
use crate::error::CoreError;
use crate::models::{
    BankAccountData, CardData, CipherType, CustomField, DriversLicenseData, Fido2Credential,
    IdentityData, LoginData, LoginUri, PassportData, SecureNoteData, SshKeyData, UriMatchType,
    VaultItem, VaultItemData,
};

fn get_opt_owned(obj: Option<&Map<String, Value>>, key: &str) -> Option<String> {
    obj.and_then(|o| get_str(o, key)).map(ToOwned::to_owned)
}

#[allow(clippy::type_complexity)]
pub(super) fn decrypt_cipher_blob_content(
    crypto: &dyn CryptoEngine,
    blob_str: &str,
    cipher_type: CipherType,
    dec_ctx: &DecryptContext<'_>,
) -> Result<(String, Option<String>, Vec<CustomField>, VaultItemData), CoreError> {
    let unsealed = crypto.unseal_cipher_blob(blob_str, dec_ctx)?;
    let content: Map<String, Value> = serde_json::from_slice(unsealed.as_slice())
        .map_err(|_| CoreError::InvalidInput("invalid cipher blob content JSON".into()))?;

    let name = get_str(&content, "name").unwrap_or_default().to_string();
    let notes = get_str(&content, "notes").map(ToOwned::to_owned);

    let mut fields = Vec::new();
    if let Some(Value::Array(arr)) = content.get("fields") {
        for val in arr {
            if let Some(obj) = val.as_object() {
                let field_type = obj.get("type").and_then(Value::as_u64).unwrap_or(0) as u8;
                let fname = get_str(obj, "name").map(ToOwned::to_owned);
                let fval = get_str(obj, "value").map(ToOwned::to_owned);
                let linked_id = obj
                    .get("linkedId")
                    .and_then(Value::as_u64)
                    .map(|n| n as u32);
                fields.push(CustomField {
                    field_type,
                    name: fname,
                    value: fval,
                    linked_id,
                });
            }
        }
    }

    let type_obj = content.get("typeData").and_then(Value::as_object);
    let data = match cipher_type {
        CipherType::Login => {
            let username = get_opt_owned(type_obj, "username");
            let password = get_opt_owned(type_obj, "password");
            let totp = get_opt_owned(type_obj, "totp");
            let mut uris = Vec::new();
            if let Some(Value::Array(arr)) = type_obj.and_then(|o| o.get("uris")) {
                for u in arr {
                    if let Some(uo) = u.as_object() {
                        if let Some(uri) = get_str(uo, "uri") {
                            let match_code =
                                uo.get("match").and_then(Value::as_u64).map(|n| n as u8);
                            uris.push(LoginUri {
                                uri: uri.to_string(),
                                match_type: match_code.map(|c| UriMatchType::from_code(Some(c))),
                            });
                        }
                    }
                }
            }
            let mut fido2_credentials = Vec::new();
            if let Some(Value::Array(arr)) = type_obj.and_then(|o| o.get("fido2Credentials")) {
                for c in arr {
                    if let Some(co) = c.as_object() {
                        let counter = co
                            .get("counter")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            .min(u64::from(u32::MAX)) as u32;
                        fido2_credentials.push(Fido2Credential {
                            credential_id: get_str(co, "credentialId")
                                .unwrap_or_default()
                                .to_string(),
                            key_type: get_str(co, "keyType").unwrap_or("public-key").to_string(),
                            key_algorithm: get_str(co, "keyAlgorithm")
                                .unwrap_or("ECDSA")
                                .to_string(),
                            key_curve: get_str(co, "keyCurve").unwrap_or("P-256").to_string(),
                            key_value: get_str(co, "keyValue").unwrap_or_default().to_string(),
                            rp_id: get_str(co, "rpId").unwrap_or_default().to_string(),
                            rp_name: get_str(co, "rpName").map(ToOwned::to_owned),
                            user_handle: get_str(co, "userHandle").unwrap_or_default().to_string(),
                            user_name: get_str(co, "userName").map(ToOwned::to_owned),
                            user_display_name: get_str(co, "userDisplayName")
                                .map(ToOwned::to_owned),
                            counter,
                            discoverable: co
                                .get("discoverable")
                                .and_then(Value::as_bool)
                                .unwrap_or(true),
                            creation_date: get_str(co, "creationDate")
                                .unwrap_or_default()
                                .to_string(),
                        });
                    }
                }
            }
            VaultItemData::Login(LoginData {
                username,
                password,
                totp,
                uris,
                fido2_credentials,
            })
        }
        CipherType::SecureNote => {
            let note_type = type_obj
                .and_then(|o| o.get("secureNoteType").or_else(|| o.get("type")))
                .and_then(Value::as_u64)
                .unwrap_or(0) as u8;
            VaultItemData::SecureNote(SecureNoteData { note_type })
        }
        CipherType::Card => VaultItemData::Card(CardData {
            cardholder_name: get_opt_owned(type_obj, "cardholderName"),
            brand: get_opt_owned(type_obj, "brand"),
            number: get_opt_owned(type_obj, "number"),
            exp_month: get_opt_owned(type_obj, "expMonth"),
            exp_year: get_opt_owned(type_obj, "expYear"),
            code: get_opt_owned(type_obj, "code"),
        }),
        CipherType::Identity => VaultItemData::Identity(Box::new(IdentityData {
            title: get_opt_owned(type_obj, "title"),
            first_name: get_opt_owned(type_obj, "firstName"),
            middle_name: get_opt_owned(type_obj, "middleName"),
            last_name: get_opt_owned(type_obj, "lastName"),
            address1: get_opt_owned(type_obj, "address1"),
            address2: get_opt_owned(type_obj, "address2"),
            address3: get_opt_owned(type_obj, "address3"),
            city: get_opt_owned(type_obj, "city"),
            state: get_opt_owned(type_obj, "state"),
            postal_code: get_opt_owned(type_obj, "postalCode"),
            country: get_opt_owned(type_obj, "country"),
            company: get_opt_owned(type_obj, "company"),
            email: get_opt_owned(type_obj, "email"),
            phone: get_opt_owned(type_obj, "phone"),
            ssn: get_opt_owned(type_obj, "ssn"),
            username: get_opt_owned(type_obj, "username"),
            passport_number: get_opt_owned(type_obj, "passportNumber"),
            license_number: get_opt_owned(type_obj, "licenseNumber"),
        })),
        CipherType::SshKey => VaultItemData::SshKey(SshKeyData {
            private_key: get_opt_owned(type_obj, "privateKey"),
            public_key: get_opt_owned(type_obj, "publicKey"),
            key_fingerprint: type_obj.and_then(|o| {
                get_str(o, "fingerprint")
                    .or_else(|| get_str(o, "keyFingerprint"))
                    .map(ToOwned::to_owned)
            }),
        }),
        CipherType::BankAccount => VaultItemData::BankAccount(Box::new(BankAccountData {
            bank_name: get_opt_owned(type_obj, "bankName"),
            name_on_account: get_opt_owned(type_obj, "nameOnAccount"),
            account_type: get_opt_owned(type_obj, "accountType"),
            account_number: get_opt_owned(type_obj, "accountNumber"),
            routing_number: get_opt_owned(type_obj, "routingNumber"),
            branch_number: get_opt_owned(type_obj, "branchNumber"),
            pin: get_opt_owned(type_obj, "pin"),
            swift_code: get_opt_owned(type_obj, "swiftCode"),
            iban: get_opt_owned(type_obj, "iban"),
            bank_contact_phone: get_opt_owned(type_obj, "bankContactPhone"),
        })),
        CipherType::DriversLicense => VaultItemData::DriversLicense(Box::new(DriversLicenseData {
            first_name: get_opt_owned(type_obj, "firstName"),
            middle_name: get_opt_owned(type_obj, "middleName"),
            last_name: get_opt_owned(type_obj, "lastName"),
            date_of_birth: get_opt_owned(type_obj, "dateOfBirth"),
            license_number: get_opt_owned(type_obj, "licenseNumber"),
            issuing_country: get_opt_owned(type_obj, "issuingCountry"),
            issuing_state: get_opt_owned(type_obj, "issuingState"),
            issue_date: get_opt_owned(type_obj, "issueDate"),
            expiration_date: get_opt_owned(type_obj, "expirationDate"),
            issuing_authority: get_opt_owned(type_obj, "issuingAuthority"),
            license_class: get_opt_owned(type_obj, "licenseClass"),
        })),
        CipherType::Passport => VaultItemData::Passport(Box::new(PassportData {
            surname: get_opt_owned(type_obj, "surname"),
            given_name: get_opt_owned(type_obj, "givenName"),
            date_of_birth: get_opt_owned(type_obj, "dateOfBirth"),
            sex: get_opt_owned(type_obj, "sex"),
            birth_place: get_opt_owned(type_obj, "birthPlace"),
            nationality: get_opt_owned(type_obj, "nationality"),
            issuing_country: get_opt_owned(type_obj, "issuingCountry"),
            passport_number: get_opt_owned(type_obj, "passportNumber"),
            passport_type: get_opt_owned(type_obj, "passportType"),
            national_identification_number: get_opt_owned(type_obj, "nationalIdentificationNumber"),
            issuing_authority: get_opt_owned(type_obj, "issuingAuthority"),
            issue_date: get_opt_owned(type_obj, "issueDate"),
            expiration_date: get_opt_owned(type_obj, "expirationDate"),
        })),
    };

    Ok((name, notes, fields, data))
}

fn set_opt_plain_field(obj: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    match value {
        Some(text) => {
            obj.insert(key.to_string(), Value::String(text.to_string()));
        }
        None => {
            obj.insert(key.to_string(), Value::Null);
        }
    }
}

fn set_opt_plain_fields(obj: &mut Map<String, Value>, fields: &[(&str, Option<&str>)]) {
    for &(key, value) in fields {
        set_opt_plain_field(obj, key, value);
    }
}

pub(in crate::crud) fn patch_cipher_blob_content(
    content: &mut Map<String, Value>,
    item: &VaultItem,
    old_item: Option<&VaultItem>,
) {
    content.insert("name".to_string(), Value::String(item.name.clone()));
    set_opt_plain_field(content, "notes", item.notes.as_deref());

    if item.fields.is_empty() {
        content.remove("fields");
    } else {
        let old_raw_fields = content
            .get("fields")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let old_field_raw_indices: Vec<usize> = old_raw_fields
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.is_object().then_some(i))
            .collect();
        let mut used_field_indices = HashSet::new();
        let mut arr = Vec::with_capacity(item.fields.len());
        for field in &item.fields {
            let mut obj = old_item
                .and_then(|old| {
                    old.fields
                        .iter()
                        .zip(old_field_raw_indices.iter().copied())
                        .find(|(of, raw_idx)| {
                            !used_field_indices.contains(raw_idx)
                                && of.field_type == field.field_type
                                && of.name == field.name
                        })
                        .map(|(_, raw_idx)| raw_idx)
                })
                .and_then(|raw_idx| {
                    used_field_indices.insert(raw_idx);
                    old_raw_fields.get(raw_idx)
                })
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            obj.insert("type".to_string(), Value::from(field.field_type));
            set_opt_plain_field(&mut obj, "name", field.name.as_deref());
            set_opt_plain_field(&mut obj, "value", field.value.as_deref());
            match field.linked_id {
                Some(linked) => {
                    obj.insert("linkedId".to_string(), Value::from(linked));
                }
                None => {
                    obj.insert("linkedId".to_string(), Value::Null);
                }
            }
            arr.push(Value::Object(obj));
        }
        content.insert("fields".to_string(), Value::Array(arr));
    }

    let expected_tag = match &item.data {
        VaultItemData::Login(_) => "login",
        VaultItemData::SecureNote(_) => "secureNote",
        VaultItemData::Card(_) => "card",
        VaultItemData::Identity(_) => "identity",
        VaultItemData::SshKey(_) => "sshKey",
        VaultItemData::BankAccount(_) => "bankAccount",
        VaultItemData::DriversLicense(_) => "driversLicense",
        VaultItemData::Passport(_) => "passport",
    };
    let mut type_obj = content
        .get("typeData")
        .and_then(Value::as_object)
        .filter(|o| o.get("type").and_then(Value::as_str) == Some(expected_tag))
        .cloned()
        .unwrap_or_default();
    type_obj.insert("type".to_string(), Value::String(expected_tag.to_string()));

    match &item.data {
        VaultItemData::Login(login) => {
            set_opt_plain_fields(
                &mut type_obj,
                &[
                    ("username", login.username.as_deref()),
                    ("password", login.password.as_deref()),
                    ("totp", login.totp.as_deref()),
                ],
            );
            let old_login = old_item.and_then(|old| match &old.data {
                VaultItemData::Login(l) => Some(l),
                _ => None,
            });
            if login.uris.is_empty() {
                type_obj.remove("uris");
            } else {
                let old_raw_uris = type_obj
                    .get("uris")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let old_uri_raw_indices: Vec<usize> = old_raw_uris
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| {
                        v.as_object()
                            .and_then(|o| o.get("uri"))
                            .and_then(Value::as_str)
                            .map(|_| i)
                    })
                    .collect();
                let mut used_uri_indices = HashSet::new();
                let mut uri_arr = Vec::with_capacity(login.uris.len());
                for u in &login.uris {
                    let mut uo = old_login
                        .and_then(|old| {
                            old.uris
                                .iter()
                                .zip(old_uri_raw_indices.iter().copied())
                                .find(|(ou, raw_idx)| {
                                    !used_uri_indices.contains(raw_idx) && ou.uri == u.uri
                                })
                                .map(|(_, raw_idx)| raw_idx)
                        })
                        .and_then(|raw_idx| {
                            used_uri_indices.insert(raw_idx);
                            old_raw_uris.get(raw_idx)
                        })
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    uo.insert("uri".to_string(), Value::String(u.uri.clone()));
                    match u.match_type {
                        Some(mt) => {
                            uo.insert("match".to_string(), Value::from(mt.to_code()));
                        }
                        None => {
                            uo.insert("match".to_string(), Value::Null);
                        }
                    }
                    uri_arr.push(Value::Object(uo));
                }
                type_obj.insert("uris".to_string(), Value::Array(uri_arr));
            }
            if login.fido2_credentials.is_empty() {
                type_obj.remove("fido2Credentials");
            } else {
                let old_raw_creds = type_obj
                    .get("fido2Credentials")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let old_cred_raw_indices: Vec<usize> = old_raw_creds
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| v.is_object().then_some(i))
                    .collect();
                let mut used_cred_indices = HashSet::new();
                let mut cred_arr = Vec::with_capacity(login.fido2_credentials.len());
                for cred in &login.fido2_credentials {
                    let mut co = old_login
                        .and_then(|old| {
                            old.fido2_credentials
                                .iter()
                                .zip(old_cred_raw_indices.iter().copied())
                                .find(|(oc, raw_idx)| {
                                    !used_cred_indices.contains(raw_idx)
                                        && crate::passkey::credential_ids_match(
                                            &oc.credential_id,
                                            &cred.credential_id,
                                        )
                                })
                                .map(|(_, raw_idx)| raw_idx)
                        })
                        .and_then(|raw_idx| {
                            used_cred_indices.insert(raw_idx);
                            old_raw_creds.get(raw_idx)
                        })
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    co.insert(
                        "credentialId".to_string(),
                        Value::String(cred.credential_id.clone()),
                    );
                    co.insert("keyType".to_string(), Value::String(cred.key_type.clone()));
                    co.insert(
                        "keyAlgorithm".to_string(),
                        Value::String(cred.key_algorithm.clone()),
                    );
                    co.insert(
                        "keyCurve".to_string(),
                        Value::String(cred.key_curve.clone()),
                    );
                    co.insert(
                        "keyValue".to_string(),
                        Value::String(cred.key_value.clone()),
                    );
                    co.insert("rpId".to_string(), Value::String(cred.rp_id.clone()));
                    set_opt_plain_fields(
                        &mut co,
                        &[
                            ("rpName", cred.rp_name.as_deref()),
                            (
                                "userHandle",
                                (!cred.user_handle.is_empty()).then_some(cred.user_handle.as_str()),
                            ),
                            ("userName", cred.user_name.as_deref()),
                            ("userDisplayName", cred.user_display_name.as_deref()),
                        ],
                    );
                    co.insert("counter".to_string(), Value::from(u64::from(cred.counter)));
                    co.insert("discoverable".to_string(), Value::Bool(cred.discoverable));
                    let creation_date = if cred.creation_date.is_empty() {
                        Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
                    } else {
                        cred.creation_date.clone()
                    };
                    co.insert("creationDate".to_string(), Value::String(creation_date));
                    cred_arr.push(Value::Object(co));
                }
                type_obj.insert("fido2Credentials".to_string(), Value::Array(cred_arr));
            }
        }
        VaultItemData::SecureNote(note) => {
            type_obj.insert("secureNoteType".to_string(), Value::from(note.note_type));
        }
        VaultItemData::Card(card) => {
            set_opt_plain_fields(
                &mut type_obj,
                &[
                    ("cardholderName", card.cardholder_name.as_deref()),
                    ("brand", card.brand.as_deref()),
                    ("number", card.number.as_deref()),
                    ("expMonth", card.exp_month.as_deref()),
                    ("expYear", card.exp_year.as_deref()),
                    ("code", card.code.as_deref()),
                ],
            );
        }
        VaultItemData::Identity(id) => {
            set_opt_plain_fields(
                &mut type_obj,
                &[
                    ("title", id.title.as_deref()),
                    ("firstName", id.first_name.as_deref()),
                    ("middleName", id.middle_name.as_deref()),
                    ("lastName", id.last_name.as_deref()),
                    ("address1", id.address1.as_deref()),
                    ("address2", id.address2.as_deref()),
                    ("address3", id.address3.as_deref()),
                    ("city", id.city.as_deref()),
                    ("state", id.state.as_deref()),
                    ("postalCode", id.postal_code.as_deref()),
                    ("country", id.country.as_deref()),
                    ("company", id.company.as_deref()),
                    ("email", id.email.as_deref()),
                    ("phone", id.phone.as_deref()),
                    ("ssn", id.ssn.as_deref()),
                    ("username", id.username.as_deref()),
                    ("passportNumber", id.passport_number.as_deref()),
                    ("licenseNumber", id.license_number.as_deref()),
                ],
            );
        }
        VaultItemData::SshKey(ssh) => {
            type_obj.insert(
                "privateKey".to_string(),
                Value::String(ssh.private_key.clone().unwrap_or_default()),
            );
            type_obj.insert(
                "publicKey".to_string(),
                Value::String(ssh.public_key.clone().unwrap_or_default()),
            );
            type_obj.insert(
                "fingerprint".to_string(),
                Value::String(ssh.key_fingerprint.clone().unwrap_or_default()),
            );
        }
        VaultItemData::BankAccount(bank) => {
            set_opt_plain_fields(
                &mut type_obj,
                &[
                    ("bankName", bank.bank_name.as_deref()),
                    ("nameOnAccount", bank.name_on_account.as_deref()),
                    ("accountType", bank.account_type.as_deref()),
                    ("accountNumber", bank.account_number.as_deref()),
                    ("routingNumber", bank.routing_number.as_deref()),
                    ("branchNumber", bank.branch_number.as_deref()),
                    ("pin", bank.pin.as_deref()),
                    ("swiftCode", bank.swift_code.as_deref()),
                    ("iban", bank.iban.as_deref()),
                    ("bankContactPhone", bank.bank_contact_phone.as_deref()),
                ],
            );
        }
        VaultItemData::DriversLicense(dl) => {
            set_opt_plain_fields(
                &mut type_obj,
                &[
                    ("firstName", dl.first_name.as_deref()),
                    ("middleName", dl.middle_name.as_deref()),
                    ("lastName", dl.last_name.as_deref()),
                    ("dateOfBirth", dl.date_of_birth.as_deref()),
                    ("licenseNumber", dl.license_number.as_deref()),
                    ("issuingCountry", dl.issuing_country.as_deref()),
                    ("issuingState", dl.issuing_state.as_deref()),
                    ("issueDate", dl.issue_date.as_deref()),
                    ("expirationDate", dl.expiration_date.as_deref()),
                    ("issuingAuthority", dl.issuing_authority.as_deref()),
                    ("licenseClass", dl.license_class.as_deref()),
                ],
            );
        }
        VaultItemData::Passport(passport) => {
            set_opt_plain_fields(
                &mut type_obj,
                &[
                    ("surname", passport.surname.as_deref()),
                    ("givenName", passport.given_name.as_deref()),
                    ("dateOfBirth", passport.date_of_birth.as_deref()),
                    ("sex", passport.sex.as_deref()),
                    ("birthPlace", passport.birth_place.as_deref()),
                    ("nationality", passport.nationality.as_deref()),
                    ("issuingCountry", passport.issuing_country.as_deref()),
                    ("passportNumber", passport.passport_number.as_deref()),
                    ("passportType", passport.passport_type.as_deref()),
                    (
                        "nationalIdentificationNumber",
                        passport.national_identification_number.as_deref(),
                    ),
                    ("issuingAuthority", passport.issuing_authority.as_deref()),
                    ("issueDate", passport.issue_date.as_deref()),
                    ("expirationDate", passport.expiration_date.as_deref()),
                ],
            );
        }
    }

    content.insert("typeData".to_string(), Value::Object(type_obj));
}
