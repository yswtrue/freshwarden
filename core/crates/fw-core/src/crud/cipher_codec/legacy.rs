use std::collections::HashSet;

use fw_api::RawCipherJson;
use fw_crypto::{CryptoEngine, EncryptContext};
use serde_json::{Map, Value};

use super::{ensure_object_mut, get_str, FieldDecryptor, FieldEncryptor};
use crate::error::CoreError;
use crate::models::{
    BankAccountData, CardData, CipherType, CustomField, DriversLicenseData, Fido2Credential,
    IdentityData, LoginData, LoginUri, PassportData, SecureNoteData, SshKeyData, UriMatchType,
    VaultItem, VaultItemData,
};

#[allow(clippy::type_complexity)]
pub(super) fn decrypt_legacy_cipher(
    dec: &mut FieldDecryptor<'_>,
    raw: &RawCipherJson,
    cipher_type: CipherType,
) -> Result<(String, Option<String>, Vec<CustomField>, VaultItemData), CoreError> {
    let name = dec.opt(raw.name.as_deref(), "name")?.unwrap_or_default();
    let notes = dec.opt(get_str(&raw.extra, "notes"), "notes")?;

    let mut fields = Vec::new();
    if let Some(Value::Array(arr)) = raw.extra.get("fields") {
        for (idx, val) in arr.iter().enumerate() {
            if let Some(obj) = val.as_object() {
                let field_type = obj.get("type").and_then(Value::as_u64).unwrap_or(0) as u8;
                let fname = dec.opt(get_str(obj, "name"), &format!("fields.{idx}.name"))?;
                let fval = dec.opt(get_str(obj, "value"), &format!("fields.{idx}.value"))?;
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

    let data = match cipher_type {
        CipherType::Login => {
            decrypt_login_data(dec, raw.extra.get("login").and_then(Value::as_object))?
        }
        CipherType::SecureNote => {
            let note_type = raw
                .extra
                .get("secureNote")
                .and_then(Value::as_object)
                .and_then(|o| o.get("type"))
                .and_then(Value::as_u64)
                .unwrap_or(0) as u8;
            VaultItemData::SecureNote(SecureNoteData { note_type })
        }
        CipherType::Card => {
            let obj = raw.extra.get("card").and_then(Value::as_object);
            VaultItemData::Card(CardData {
                cardholder_name: dec.obj_field(obj, "cardholderName", "card.cardholderName")?,
                brand: dec.obj_field(obj, "brand", "card.brand")?,
                number: dec.obj_field(obj, "number", "card.number")?,
                exp_month: dec.obj_field(obj, "expMonth", "card.expMonth")?,
                exp_year: dec.obj_field(obj, "expYear", "card.expYear")?,
                code: dec.obj_field(obj, "code", "card.code")?,
            })
        }
        CipherType::Identity => {
            let obj = raw.extra.get("identity").and_then(Value::as_object);
            VaultItemData::Identity(Box::new(IdentityData {
                title: dec.obj_field(obj, "title", "identity.title")?,
                first_name: dec.obj_field(obj, "firstName", "identity.firstName")?,
                middle_name: dec.obj_field(obj, "middleName", "identity.middleName")?,
                last_name: dec.obj_field(obj, "lastName", "identity.lastName")?,
                address1: dec.obj_field(obj, "address1", "identity.address1")?,
                address2: dec.obj_field(obj, "address2", "identity.address2")?,
                address3: dec.obj_field(obj, "address3", "identity.address3")?,
                city: dec.obj_field(obj, "city", "identity.city")?,
                state: dec.obj_field(obj, "state", "identity.state")?,
                postal_code: dec.obj_field(obj, "postalCode", "identity.postalCode")?,
                country: dec.obj_field(obj, "country", "identity.country")?,
                company: dec.obj_field(obj, "company", "identity.company")?,
                email: dec.obj_field(obj, "email", "identity.email")?,
                phone: dec.obj_field(obj, "phone", "identity.phone")?,
                ssn: dec.obj_field(obj, "ssn", "identity.ssn")?,
                username: dec.obj_field(obj, "username", "identity.username")?,
                passport_number: dec.obj_field(obj, "passportNumber", "identity.passportNumber")?,
                license_number: dec.obj_field(obj, "licenseNumber", "identity.licenseNumber")?,
            }))
        }
        CipherType::SshKey => {
            let obj = raw.extra.get("sshKey").and_then(Value::as_object);
            VaultItemData::SshKey(SshKeyData {
                private_key: dec.obj_field(obj, "privateKey", "sshKey.privateKey")?,
                public_key: dec.obj_field(obj, "publicKey", "sshKey.publicKey")?,
                key_fingerprint: dec.obj_field(obj, "keyFingerprint", "sshKey.keyFingerprint")?,
            })
        }
        CipherType::BankAccount => {
            let obj = raw.extra.get("bankAccount").and_then(Value::as_object);
            VaultItemData::BankAccount(Box::new(BankAccountData {
                bank_name: dec.obj_field(obj, "bankName", "bankAccount.bankName")?,
                name_on_account: dec.obj_field(
                    obj,
                    "nameOnAccount",
                    "bankAccount.nameOnAccount",
                )?,
                account_type: dec.obj_field(obj, "accountType", "bankAccount.accountType")?,
                account_number: dec.obj_field(obj, "accountNumber", "bankAccount.accountNumber")?,
                routing_number: dec.obj_field(obj, "routingNumber", "bankAccount.routingNumber")?,
                branch_number: dec.obj_field(obj, "branchNumber", "bankAccount.branchNumber")?,
                pin: dec.obj_field(obj, "pin", "bankAccount.pin")?,
                swift_code: dec.obj_field(obj, "swiftCode", "bankAccount.swiftCode")?,
                iban: dec.obj_field(obj, "iban", "bankAccount.iban")?,
                bank_contact_phone: dec.obj_field(
                    obj,
                    "bankContactPhone",
                    "bankAccount.bankContactPhone",
                )?,
            }))
        }
        CipherType::DriversLicense => {
            let obj = raw.extra.get("driversLicense").and_then(Value::as_object);
            VaultItemData::DriversLicense(Box::new(DriversLicenseData {
                first_name: dec.obj_field(obj, "firstName", "driversLicense.firstName")?,
                middle_name: dec.obj_field(obj, "middleName", "driversLicense.middleName")?,
                last_name: dec.obj_field(obj, "lastName", "driversLicense.lastName")?,
                date_of_birth: dec.obj_field(obj, "dateOfBirth", "driversLicense.dateOfBirth")?,
                license_number: dec.obj_field(
                    obj,
                    "licenseNumber",
                    "driversLicense.licenseNumber",
                )?,
                issuing_country: dec.obj_field(
                    obj,
                    "issuingCountry",
                    "driversLicense.issuingCountry",
                )?,
                issuing_state: dec.obj_field(obj, "issuingState", "driversLicense.issuingState")?,
                issue_date: dec.obj_field(obj, "issueDate", "driversLicense.issueDate")?,
                expiration_date: dec.obj_field(
                    obj,
                    "expirationDate",
                    "driversLicense.expirationDate",
                )?,
                issuing_authority: dec.obj_field(
                    obj,
                    "issuingAuthority",
                    "driversLicense.issuingAuthority",
                )?,
                license_class: dec.obj_field(obj, "licenseClass", "driversLicense.licenseClass")?,
            }))
        }
        CipherType::Passport => {
            let obj = raw.extra.get("passport").and_then(Value::as_object);
            VaultItemData::Passport(Box::new(PassportData {
                surname: dec.obj_field(obj, "surname", "passport.surname")?,
                given_name: dec.obj_field(obj, "givenName", "passport.givenName")?,
                date_of_birth: dec.obj_field(obj, "dateOfBirth", "passport.dateOfBirth")?,
                sex: dec.obj_field(obj, "sex", "passport.sex")?,
                birth_place: dec.obj_field(obj, "birthPlace", "passport.birthPlace")?,
                nationality: dec.obj_field(obj, "nationality", "passport.nationality")?,
                issuing_country: dec.obj_field(obj, "issuingCountry", "passport.issuingCountry")?,
                passport_number: dec.obj_field(obj, "passportNumber", "passport.passportNumber")?,
                passport_type: dec.obj_field(obj, "passportType", "passport.passportType")?,
                national_identification_number: dec.obj_field(
                    obj,
                    "nationalIdentificationNumber",
                    "passport.nationalIdentificationNumber",
                )?,
                issuing_authority: dec.obj_field(
                    obj,
                    "issuingAuthority",
                    "passport.issuingAuthority",
                )?,
                issue_date: dec.obj_field(obj, "issueDate", "passport.issueDate")?,
                expiration_date: dec.obj_field(obj, "expirationDate", "passport.expirationDate")?,
            }))
        }
    };

    Ok((name, notes, fields, data))
}

fn decrypt_login_data(
    dec: &mut FieldDecryptor<'_>,
    obj: Option<&Map<String, Value>>,
) -> Result<VaultItemData, CoreError> {
    let username = dec.obj_field(obj, "username", "login.username")?;
    let password = dec.obj_field(obj, "password", "login.password")?;
    let totp = dec.obj_field(obj, "totp", "login.totp")?;

    let mut uris = Vec::new();
    if let Some(Value::Array(arr)) = obj.and_then(|o| o.get("uris")) {
        for (idx, u) in arr.iter().enumerate() {
            if let Some(uo) = u.as_object() {
                if let Some(uri) = dec.opt(get_str(uo, "uri"), &format!("login.uris.{idx}.uri"))? {
                    let match_code = uo.get("match").and_then(Value::as_u64).map(|n| n as u8);
                    uris.push(LoginUri {
                        uri,
                        match_type: match_code.map(|c| UriMatchType::from_code(Some(c))),
                    });
                }
            }
        }
    }

    let mut fido2_credentials = Vec::new();
    if let Some(Value::Array(arr)) = obj.and_then(|o| o.get("fido2Credentials")) {
        for (idx, c) in arr.iter().enumerate() {
            if let Some(co) = c.as_object() {
                let prefix = format!("login.fido2Credentials.{idx}");
                let credential_id = dec
                    .fido2_compat(
                        get_str(co, "credentialId"),
                        &format!("{prefix}.credentialId"),
                    )?
                    .unwrap_or_default();
                let key_type = dec
                    .fido2_compat(get_str(co, "keyType"), &format!("{prefix}.keyType"))?
                    .unwrap_or_else(|| "public-key".to_string());
                let key_algorithm = dec
                    .fido2_compat(
                        get_str(co, "keyAlgorithm"),
                        &format!("{prefix}.keyAlgorithm"),
                    )?
                    .unwrap_or_else(|| "ECDSA".to_string());
                let key_curve = dec
                    .fido2_compat(get_str(co, "keyCurve"), &format!("{prefix}.keyCurve"))?
                    .unwrap_or_else(|| "P-256".to_string());
                let key_value = dec
                    .opt(get_str(co, "keyValue"), &format!("{prefix}.keyValue"))?
                    .unwrap_or_default();
                let rp_id = dec
                    .fido2_compat(get_str(co, "rpId"), &format!("{prefix}.rpId"))?
                    .unwrap_or_default();
                let rp_name =
                    dec.fido2_compat(get_str(co, "rpName"), &format!("{prefix}.rpName"))?;
                let user_handle = dec
                    .fido2_compat(get_str(co, "userHandle"), &format!("{prefix}.userHandle"))?
                    .unwrap_or_default();
                let user_name = dec.opt(get_str(co, "userName"), &format!("{prefix}.userName"))?;
                let user_display_name = dec.opt(
                    get_str(co, "userDisplayName"),
                    &format!("{prefix}.userDisplayName"),
                )?;
                let counter = match co.get("counter") {
                    Some(Value::String(s)) => dec
                        .fido2_compat(Some(s.as_str()), &format!("{prefix}.counter"))?
                        .and_then(|v| v.trim().parse::<u32>().ok())
                        .unwrap_or(0),
                    Some(Value::Number(n)) => {
                        n.as_u64().unwrap_or(0).min(u64::from(u32::MAX)) as u32
                    }
                    _ => 0,
                };
                let discoverable = match co.get("discoverable") {
                    Some(Value::String(s)) => dec
                        .fido2_compat(Some(s.as_str()), &format!("{prefix}.discoverable"))?
                        .map(|v| !v.trim().eq_ignore_ascii_case("false"))
                        .unwrap_or(true),
                    Some(Value::Bool(b)) => *b,
                    _ => true,
                };
                fido2_credentials.push(Fido2Credential {
                    credential_id,
                    key_type,
                    key_algorithm,
                    key_curve,
                    key_value,
                    rp_id,
                    rp_name,
                    user_handle,
                    user_name,
                    user_display_name,
                    counter,
                    discoverable,
                    creation_date: get_str(co, "creationDate").unwrap_or_default().to_string(),
                });
            }
        }
    }

    Ok(VaultItemData::Login(LoginData {
        username,
        password,
        totp,
        uris,
        fido2_credentials,
    }))
}

pub(in crate::crud) fn encode_item_into_raw(
    crypto: &dyn CryptoEngine,
    item: &VaultItem,
    old_item: Option<&VaultItem>,
    ctx: &EncryptContext<'_>,
    out: &mut RawCipherJson,
    sigs: &mut Map<String, Value>,
) -> Result<(), CoreError> {
    let mut enc = FieldEncryptor::new(crypto, ctx, sigs);
    out.name = Some(enc.wire(item.name.as_bytes(), "name")?);
    enc.set_opt(&mut out.extra, "notes", item.notes.as_deref(), "notes")?;

    if !item.fields.is_empty() || out.extra.contains_key("fields") {
        let old_raw_fields = out
            .extra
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
        for (idx, field) in item.fields.iter().enumerate() {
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
            enc.set_opt(
                &mut obj,
                "name",
                field.name.as_deref(),
                &format!("fields.{idx}.name"),
            )?;
            enc.set_opt(
                &mut obj,
                "value",
                field.value.as_deref(),
                &format!("fields.{idx}.value"),
            )?;
            if let Some(linked) = field.linked_id {
                obj.insert("linkedId".to_string(), Value::from(linked));
            } else {
                obj.insert("linkedId".to_string(), Value::Null);
            }
            arr.push(Value::Object(obj));
        }
        out.extra.insert("fields".to_string(), Value::Array(arr));
    }

    match &item.data {
        VaultItemData::Login(login) => {
            encode_login_data(&mut enc, &mut out.extra, login, old_item)?;
        }
        VaultItemData::SecureNote(note) => {
            let obj = ensure_object_mut(&mut out.extra, "secureNote");
            obj.insert("type".to_string(), Value::from(note.note_type));
        }
        VaultItemData::Card(card) => {
            let obj = ensure_object_mut(&mut out.extra, "card");
            enc.set_opt_fields(
                obj,
                "card",
                &[
                    ("cardholderName", card.cardholder_name.as_deref()),
                    ("brand", card.brand.as_deref()),
                    ("number", card.number.as_deref()),
                    ("expMonth", card.exp_month.as_deref()),
                    ("expYear", card.exp_year.as_deref()),
                    ("code", card.code.as_deref()),
                ],
            )?;
        }
        VaultItemData::Identity(id) => {
            let obj = ensure_object_mut(&mut out.extra, "identity");
            enc.set_opt_fields(
                obj,
                "identity",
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
            )?;
        }
        VaultItemData::SshKey(ssh) => {
            let obj = ensure_object_mut(&mut out.extra, "sshKey");
            enc.set_opt_fields(
                obj,
                "sshKey",
                &[
                    ("privateKey", ssh.private_key.as_deref()),
                    ("publicKey", ssh.public_key.as_deref()),
                    ("keyFingerprint", ssh.key_fingerprint.as_deref()),
                ],
            )?;
        }
        VaultItemData::BankAccount(bank) => {
            let obj = ensure_object_mut(&mut out.extra, "bankAccount");
            enc.set_opt_fields(
                obj,
                "bankAccount",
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
            )?;
        }
        VaultItemData::DriversLicense(dl) => {
            let obj = ensure_object_mut(&mut out.extra, "driversLicense");
            enc.set_opt_fields(
                obj,
                "driversLicense",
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
            )?;
        }
        VaultItemData::Passport(passport) => {
            let obj = ensure_object_mut(&mut out.extra, "passport");
            enc.set_opt_fields(
                obj,
                "passport",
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
            )?;
        }
    }

    Ok(())
}

fn encode_login_data(
    enc: &mut FieldEncryptor<'_>,
    extra: &mut Map<String, Value>,
    login: &LoginData,
    old_item: Option<&VaultItem>,
) -> Result<(), CoreError> {
    let obj = ensure_object_mut(extra, "login");
    enc.set_opt_fields(
        obj,
        "login",
        &[
            ("username", login.username.as_deref()),
            ("password", login.password.as_deref()),
            ("totp", login.totp.as_deref()),
        ],
    )?;

    let old_raw_uris = obj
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
    let old_login = old_item.and_then(|old| match &old.data {
        VaultItemData::Login(l) => Some(l),
        _ => None,
    });
    let mut used_uri_indices = HashSet::new();
    let mut uri_arr = Vec::with_capacity(login.uris.len());
    for (idx, u) in login.uris.iter().enumerate() {
        let mut uo = old_login
            .and_then(|old| {
                old.uris
                    .iter()
                    .zip(old_uri_raw_indices.iter().copied())
                    .find(|(ou, raw_idx)| !used_uri_indices.contains(raw_idx) && ou.uri == u.uri)
                    .map(|(_, raw_idx)| raw_idx)
            })
            .and_then(|raw_idx| {
                used_uri_indices.insert(raw_idx);
                old_raw_uris.get(raw_idx)
            })
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let enc_uri = enc.wire(u.uri.as_bytes(), &format!("login.uris.{idx}.uri"))?;
        uo.insert("uri".to_string(), Value::String(enc_uri));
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
    obj.insert("uris".to_string(), Value::Array(uri_arr));

    if !login.fido2_credentials.is_empty() || obj.contains_key("fido2Credentials") {
        let old_raw_creds = obj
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
        for (idx, cred) in login.fido2_credentials.iter().enumerate() {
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
            let prefix = format!("login.fido2Credentials.{idx}");
            for (json_key, value) in [
                ("credentialId", cred.credential_id.as_str()),
                ("keyType", cred.key_type.as_str()),
                ("keyAlgorithm", cred.key_algorithm.as_str()),
                ("keyCurve", cred.key_curve.as_str()),
                ("keyValue", cred.key_value.as_str()),
                ("rpId", cred.rp_id.as_str()),
                ("userHandle", cred.user_handle.as_str()),
            ] {
                let enc_val = enc.wire(value.as_bytes(), &format!("{prefix}.{json_key}"))?;
                co.insert(json_key.to_string(), Value::String(enc_val));
            }
            enc.set_opt_fields(
                &mut co,
                &prefix,
                &[
                    ("rpName", cred.rp_name.as_deref()),
                    ("userName", cred.user_name.as_deref()),
                    ("userDisplayName", cred.user_display_name.as_deref()),
                ],
            )?;
            let counter_str = cred.counter.to_string();
            let enc_counter = enc.wire(counter_str.as_bytes(), &format!("{prefix}.counter"))?;
            co.insert("counter".to_string(), Value::String(enc_counter));
            let disc_str = if cred.discoverable { "true" } else { "false" };
            let enc_discoverable =
                enc.wire(disc_str.as_bytes(), &format!("{prefix}.discoverable"))?;
            co.insert("discoverable".to_string(), Value::String(enc_discoverable));
            co.insert(
                "creationDate".to_string(),
                Value::String(cred.creation_date.clone()),
            );
            cred_arr.push(Value::Object(co));
        }
        obj.insert("fido2Credentials".to_string(), Value::Array(cred_arr));
    }

    Ok(())
}
