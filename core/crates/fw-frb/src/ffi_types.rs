//! `Drop`-free wire transfer structs for `flutter_rust_bridge` v2 codegen.
//!
//! FRB v2's generated `IntoDart` / `SseEncode` implementations move fields out of `self`,
//! which Rust forbids on types implementing `Drop`. Keeping dedicated wire structs here
//! preserves `Drop`-time zeroization on every internal `crate::dto::*Dto` type while
//! still providing redacted `Debug` output across the FFI boundary.

use std::fmt;

use crate::dto::{
    AttachmentMetaDto, BankAccountDataDto, CardDataDto, CustomFieldDto, DriversLicenseDataDto,
    EncryptionProfileDto, Fido2CredentialDto, IdentityDataDto, LoginDataDto, LoginUriDto,
    NewVaultItemDto, PassportDataDto, SecureNoteDataDto, SignatureStatusDto, SshKeyDataDto,
    VaultItemDataDto, VaultItemDto,
};

/// Wire representation of [`Fido2CredentialDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct Fido2CredentialFfi {
    pub credential_id: String,
    pub key_type: String,
    pub key_algorithm: String,
    pub key_curve: String,
    pub key_value: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: String,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub counter: u32,
    pub discoverable: bool,
    pub creation_date: String,
}

impl fmt::Debug for Fido2CredentialFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fido2CredentialFfi")
            .field("credential_id", &self.credential_id)
            .field("key_value", &"[REDACTED]")
            .field("rp_id", &self.rp_id)
            .finish()
    }
}

impl From<Fido2CredentialDto> for Fido2CredentialFfi {
    fn from(d: Fido2CredentialDto) -> Self {
        Self {
            credential_id: d.credential_id.clone(),
            key_type: d.key_type.clone(),
            key_algorithm: d.key_algorithm.clone(),
            key_curve: d.key_curve.clone(),
            key_value: d.key_value.clone(),
            rp_id: d.rp_id.clone(),
            rp_name: d.rp_name.clone(),
            user_handle: d.user_handle.clone(),
            user_name: d.user_name.clone(),
            user_display_name: d.user_display_name.clone(),
            counter: d.counter,
            discoverable: d.discoverable,
            creation_date: d.creation_date.clone(),
        }
    }
}

impl From<Fido2CredentialFfi> for Fido2CredentialDto {
    fn from(f: Fido2CredentialFfi) -> Self {
        Self {
            credential_id: f.credential_id,
            key_type: f.key_type,
            key_algorithm: f.key_algorithm,
            key_curve: f.key_curve,
            key_value: f.key_value,
            rp_id: f.rp_id,
            rp_name: f.rp_name,
            user_handle: f.user_handle,
            user_name: f.user_name,
            user_display_name: f.user_display_name,
            counter: f.counter,
            discoverable: f.discoverable,
            creation_date: f.creation_date,
        }
    }
}

/// Wire representation of [`LoginDataDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct LoginDataFfi {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Vec<LoginUriDto>,
    pub fido2_credentials: Vec<Fido2CredentialFfi>,
}

impl fmt::Debug for LoginDataFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginDataFfi")
            .field("username", &self.username.as_ref().map(|_| "[REDACTED]"))
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("totp", &self.totp.as_ref().map(|_| "[REDACTED]"))
            .field("uris_len", &self.uris.len())
            .field("fido2_credentials_len", &self.fido2_credentials.len())
            .finish()
    }
}

impl From<LoginDataDto> for LoginDataFfi {
    fn from(d: LoginDataDto) -> Self {
        Self {
            username: d.username.clone(),
            password: d.password.clone(),
            totp: d.totp.clone(),
            uris: d.uris.clone(),
            fido2_credentials: d
                .fido2_credentials
                .iter()
                .cloned()
                .map(Fido2CredentialFfi::from)
                .collect(),
        }
    }
}

impl From<LoginDataFfi> for LoginDataDto {
    fn from(f: LoginDataFfi) -> Self {
        Self {
            username: f.username,
            password: f.password,
            totp: f.totp,
            uris: f.uris,
            fido2_credentials: f
                .fido2_credentials
                .into_iter()
                .map(Fido2CredentialDto::from)
                .collect(),
        }
    }
}

/// Wire representation of [`CardDataDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct CardDataFfi {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

impl fmt::Debug for CardDataFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardDataFfi")
            .field("brand", &self.brand)
            .field("number", &self.number.as_ref().map(|_| "[REDACTED]"))
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl From<CardDataDto> for CardDataFfi {
    fn from(d: CardDataDto) -> Self {
        Self {
            cardholder_name: d.cardholder_name.clone(),
            brand: d.brand.clone(),
            number: d.number.clone(),
            exp_month: d.exp_month.clone(),
            exp_year: d.exp_year.clone(),
            code: d.code.clone(),
        }
    }
}

impl From<CardDataFfi> for CardDataDto {
    fn from(f: CardDataFfi) -> Self {
        Self {
            cardholder_name: f.cardholder_name,
            brand: f.brand,
            number: f.number,
            exp_month: f.exp_month,
            exp_year: f.exp_year,
            code: f.code,
        }
    }
}

/// Wire representation of [`IdentityDataDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct IdentityDataFfi {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

impl fmt::Debug for IdentityDataFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityDataFfi")
            .field("ssn", &self.ssn.as_ref().map(|_| "[REDACTED]"))
            .field(
                "passport_number",
                &self.passport_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "license_number",
                &self.license_number.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl From<IdentityDataDto> for IdentityDataFfi {
    fn from(d: IdentityDataDto) -> Self {
        Self {
            title: d.title.clone(),
            first_name: d.first_name.clone(),
            middle_name: d.middle_name.clone(),
            last_name: d.last_name.clone(),
            address1: d.address1.clone(),
            address2: d.address2.clone(),
            address3: d.address3.clone(),
            city: d.city.clone(),
            state: d.state.clone(),
            postal_code: d.postal_code.clone(),
            country: d.country.clone(),
            company: d.company.clone(),
            email: d.email.clone(),
            phone: d.phone.clone(),
            ssn: d.ssn.clone(),
            username: d.username.clone(),
            passport_number: d.passport_number.clone(),
            license_number: d.license_number.clone(),
        }
    }
}

impl From<IdentityDataFfi> for IdentityDataDto {
    fn from(f: IdentityDataFfi) -> Self {
        Self {
            title: f.title,
            first_name: f.first_name,
            middle_name: f.middle_name,
            last_name: f.last_name,
            address1: f.address1,
            address2: f.address2,
            address3: f.address3,
            city: f.city,
            state: f.state,
            postal_code: f.postal_code,
            country: f.country,
            company: f.company,
            email: f.email,
            phone: f.phone,
            ssn: f.ssn,
            username: f.username,
            passport_number: f.passport_number,
            license_number: f.license_number,
        }
    }
}

/// Wire representation of [`SshKeyDataDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SshKeyDataFfi {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
}

impl fmt::Debug for SshKeyDataFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeyDataFfi")
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("key_fingerprint", &self.key_fingerprint)
            .finish()
    }
}

impl From<SshKeyDataDto> for SshKeyDataFfi {
    fn from(d: SshKeyDataDto) -> Self {
        Self {
            private_key: d.private_key.clone(),
            public_key: d.public_key.clone(),
            key_fingerprint: d.key_fingerprint.clone(),
        }
    }
}

impl From<SshKeyDataFfi> for SshKeyDataDto {
    fn from(f: SshKeyDataFfi) -> Self {
        Self {
            private_key: f.private_key,
            public_key: f.public_key,
            key_fingerprint: f.key_fingerprint,
        }
    }
}

/// Wire representation of [`BankAccountDataDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct BankAccountDataFfi {
    pub bank_name: Option<String>,
    pub name_on_account: Option<String>,
    pub account_type: Option<String>,
    pub account_number: Option<String>,
    pub routing_number: Option<String>,
    pub branch_number: Option<String>,
    pub pin: Option<String>,
    pub swift_code: Option<String>,
    pub iban: Option<String>,
    pub bank_contact_phone: Option<String>,
}

impl fmt::Debug for BankAccountDataFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BankAccountDataFfi")
            .field("bank_name", &self.bank_name)
            .field("name_on_account", &self.name_on_account)
            .field("account_type", &self.account_type)
            .field(
                "account_number",
                &self.account_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "routing_number",
                &self.routing_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("pin", &self.pin.as_ref().map(|_| "[REDACTED]"))
            .field("iban", &self.iban.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl From<BankAccountDataDto> for BankAccountDataFfi {
    fn from(d: BankAccountDataDto) -> Self {
        Self {
            bank_name: d.bank_name.clone(),
            name_on_account: d.name_on_account.clone(),
            account_type: d.account_type.clone(),
            account_number: d.account_number.clone(),
            routing_number: d.routing_number.clone(),
            branch_number: d.branch_number.clone(),
            pin: d.pin.clone(),
            swift_code: d.swift_code.clone(),
            iban: d.iban.clone(),
            bank_contact_phone: d.bank_contact_phone.clone(),
        }
    }
}

impl From<BankAccountDataFfi> for BankAccountDataDto {
    fn from(f: BankAccountDataFfi) -> Self {
        Self {
            bank_name: f.bank_name,
            name_on_account: f.name_on_account,
            account_type: f.account_type,
            account_number: f.account_number,
            routing_number: f.routing_number,
            branch_number: f.branch_number,
            pin: f.pin,
            swift_code: f.swift_code,
            iban: f.iban,
            bank_contact_phone: f.bank_contact_phone,
        }
    }
}

/// Wire representation of [`DriversLicenseDataDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct DriversLicenseDataFfi {
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub date_of_birth: Option<String>,
    pub license_number: Option<String>,
    pub issuing_country: Option<String>,
    pub issuing_state: Option<String>,
    pub issue_date: Option<String>,
    pub expiration_date: Option<String>,
    pub issuing_authority: Option<String>,
    pub license_class: Option<String>,
}

impl fmt::Debug for DriversLicenseDataFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriversLicenseDataFfi")
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field(
                "license_number",
                &self.license_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("issuing_country", &self.issuing_country)
            .field("issuing_state", &self.issuing_state)
            .finish()
    }
}

impl From<DriversLicenseDataDto> for DriversLicenseDataFfi {
    fn from(d: DriversLicenseDataDto) -> Self {
        Self {
            first_name: d.first_name.clone(),
            middle_name: d.middle_name.clone(),
            last_name: d.last_name.clone(),
            date_of_birth: d.date_of_birth.clone(),
            license_number: d.license_number.clone(),
            issuing_country: d.issuing_country.clone(),
            issuing_state: d.issuing_state.clone(),
            issue_date: d.issue_date.clone(),
            expiration_date: d.expiration_date.clone(),
            issuing_authority: d.issuing_authority.clone(),
            license_class: d.license_class.clone(),
        }
    }
}

impl From<DriversLicenseDataFfi> for DriversLicenseDataDto {
    fn from(f: DriversLicenseDataFfi) -> Self {
        Self {
            first_name: f.first_name,
            middle_name: f.middle_name,
            last_name: f.last_name,
            date_of_birth: f.date_of_birth,
            license_number: f.license_number,
            issuing_country: f.issuing_country,
            issuing_state: f.issuing_state,
            issue_date: f.issue_date,
            expiration_date: f.expiration_date,
            issuing_authority: f.issuing_authority,
            license_class: f.license_class,
        }
    }
}

/// Wire representation of [`PassportDataDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct PassportDataFfi {
    pub surname: Option<String>,
    pub given_name: Option<String>,
    pub date_of_birth: Option<String>,
    pub sex: Option<String>,
    pub birth_place: Option<String>,
    pub nationality: Option<String>,
    pub issuing_country: Option<String>,
    pub passport_number: Option<String>,
    pub passport_type: Option<String>,
    pub national_identification_number: Option<String>,
    pub issuing_authority: Option<String>,
    pub issue_date: Option<String>,
    pub expiration_date: Option<String>,
}

impl fmt::Debug for PassportDataFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassportDataFfi")
            .field("surname", &self.surname)
            .field("given_name", &self.given_name)
            .field(
                "passport_number",
                &self.passport_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "national_identification_number",
                &self
                    .national_identification_number
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("issuing_country", &self.issuing_country)
            .finish()
    }
}

impl From<PassportDataDto> for PassportDataFfi {
    fn from(d: PassportDataDto) -> Self {
        Self {
            surname: d.surname.clone(),
            given_name: d.given_name.clone(),
            date_of_birth: d.date_of_birth.clone(),
            sex: d.sex.clone(),
            birth_place: d.birth_place.clone(),
            nationality: d.nationality.clone(),
            issuing_country: d.issuing_country.clone(),
            passport_number: d.passport_number.clone(),
            passport_type: d.passport_type.clone(),
            national_identification_number: d.national_identification_number.clone(),
            issuing_authority: d.issuing_authority.clone(),
            issue_date: d.issue_date.clone(),
            expiration_date: d.expiration_date.clone(),
        }
    }
}

impl From<PassportDataFfi> for PassportDataDto {
    fn from(f: PassportDataFfi) -> Self {
        Self {
            surname: f.surname,
            given_name: f.given_name,
            date_of_birth: f.date_of_birth,
            sex: f.sex,
            birth_place: f.birth_place,
            nationality: f.nationality,
            issuing_country: f.issuing_country,
            passport_number: f.passport_number,
            passport_type: f.passport_type,
            national_identification_number: f.national_identification_number,
            issuing_authority: f.issuing_authority,
            issue_date: f.issue_date,
            expiration_date: f.expiration_date,
        }
    }
}

/// Wire representation of [`CustomFieldDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct CustomFieldFfi {
    pub field_type: u8,
    pub name: Option<String>,
    pub value: Option<String>,
    pub linked_id: Option<u32>,
}

impl fmt::Debug for CustomFieldFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomFieldFfi")
            .field("field_type", &self.field_type)
            .field("name", &self.name)
            .field("value", &self.value.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl From<CustomFieldDto> for CustomFieldFfi {
    fn from(d: CustomFieldDto) -> Self {
        Self {
            field_type: d.field_type,
            name: d.name.clone(),
            value: d.value.clone(),
            linked_id: d.linked_id,
        }
    }
}

impl From<CustomFieldFfi> for CustomFieldDto {
    fn from(f: CustomFieldFfi) -> Self {
        Self {
            field_type: f.field_type,
            name: f.name,
            value: f.value,
            linked_id: f.linked_id,
        }
    }
}

/// Wire representation of [`AttachmentMetaDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentMetaFfi {
    pub id: String,
    pub file_name: String,
    pub size: Option<u64>,
    pub key: Option<String>,
    pub profile: EncryptionProfileDto,
}

impl fmt::Debug for AttachmentMetaFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentMetaFfi")
            .field("id", &self.id)
            .field("file_name", &self.file_name)
            .field("size", &self.size)
            .field("key", &self.key.as_ref().map(|_| "[REDACTED]"))
            .field("profile", &self.profile)
            .finish()
    }
}

impl From<AttachmentMetaDto> for AttachmentMetaFfi {
    fn from(d: AttachmentMetaDto) -> Self {
        Self {
            id: d.id.clone(),
            file_name: d.file_name.clone(),
            size: d.size,
            key: d.key.clone(),
            profile: d.profile.clone(),
        }
    }
}

impl From<AttachmentMetaFfi> for AttachmentMetaDto {
    fn from(f: AttachmentMetaFfi) -> Self {
        Self {
            id: f.id,
            file_name: f.file_name,
            size: f.size,
            key: f.key,
            profile: f.profile,
        }
    }
}

/// Wire representation of [`VaultItemDataDto`] without `Drop`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum VaultItemDataFfi {
    Login(LoginDataFfi),
    SecureNote(SecureNoteDataDto),
    Card(CardDataFfi),
    Identity(IdentityDataFfi),
    SshKey(SshKeyDataFfi),
    BankAccount(BankAccountDataFfi),
    DriversLicense(DriversLicenseDataFfi),
    Passport(PassportDataFfi),
}

impl From<VaultItemDataDto> for VaultItemDataFfi {
    fn from(d: VaultItemDataDto) -> Self {
        match d {
            VaultItemDataDto::Login(v) => Self::Login(LoginDataFfi::from(v)),
            VaultItemDataDto::SecureNote(v) => Self::SecureNote(v),
            VaultItemDataDto::Card(v) => Self::Card(CardDataFfi::from(v)),
            VaultItemDataDto::Identity(v) => Self::Identity(IdentityDataFfi::from(v)),
            VaultItemDataDto::SshKey(v) => Self::SshKey(SshKeyDataFfi::from(v)),
            VaultItemDataDto::BankAccount(v) => Self::BankAccount(BankAccountDataFfi::from(v)),
            VaultItemDataDto::DriversLicense(v) => {
                Self::DriversLicense(DriversLicenseDataFfi::from(v))
            }
            VaultItemDataDto::Passport(v) => Self::Passport(PassportDataFfi::from(v)),
        }
    }
}

impl From<VaultItemDataFfi> for VaultItemDataDto {
    fn from(f: VaultItemDataFfi) -> Self {
        match f {
            VaultItemDataFfi::Login(v) => Self::Login(LoginDataDto::from(v)),
            VaultItemDataFfi::SecureNote(v) => Self::SecureNote(v),
            VaultItemDataFfi::Card(v) => Self::Card(CardDataDto::from(v)),
            VaultItemDataFfi::Identity(v) => Self::Identity(IdentityDataDto::from(v)),
            VaultItemDataFfi::SshKey(v) => Self::SshKey(SshKeyDataDto::from(v)),
            VaultItemDataFfi::BankAccount(v) => Self::BankAccount(BankAccountDataDto::from(v)),
            VaultItemDataFfi::DriversLicense(v) => {
                Self::DriversLicense(DriversLicenseDataDto::from(v))
            }
            VaultItemDataFfi::Passport(v) => Self::Passport(PassportDataDto::from(v)),
        }
    }
}

/// Wire representation of [`VaultItemDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultItemFfi {
    pub id: String,
    pub name: String,
    pub notes: Option<String>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub favorite: bool,
    pub reprompt: u8,
    pub revision_date: Option<String>,
    pub deleted_date: Option<String>,
    pub fields: Vec<CustomFieldFfi>,
    pub attachments: Vec<AttachmentMetaFfi>,
    pub data: VaultItemDataFfi,
    pub profile: EncryptionProfileDto,
    pub signature: SignatureStatusDto,
}

impl fmt::Debug for VaultItemFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultItemFfi")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("profile", &self.profile)
            .field("signature", &self.signature)
            .finish()
    }
}

impl From<VaultItemDto> for VaultItemFfi {
    fn from(d: VaultItemDto) -> Self {
        Self {
            id: d.id.clone(),
            name: d.name.clone(),
            notes: d.notes.clone(),
            folder_id: d.folder_id.clone(),
            organization_id: d.organization_id.clone(),
            collection_ids: d.collection_ids.clone(),
            favorite: d.favorite,
            reprompt: d.reprompt,
            revision_date: d.revision_date.clone(),
            deleted_date: d.deleted_date.clone(),
            fields: d.fields.iter().cloned().map(CustomFieldFfi::from).collect(),
            attachments: d
                .attachments
                .iter()
                .cloned()
                .map(AttachmentMetaFfi::from)
                .collect(),
            data: VaultItemDataFfi::from(d.data.clone()),
            profile: d.profile.clone(),
            signature: d.signature.clone(),
        }
    }
}

impl From<VaultItemFfi> for VaultItemDto {
    fn from(f: VaultItemFfi) -> Self {
        Self {
            id: f.id,
            name: f.name,
            notes: f.notes,
            folder_id: f.folder_id,
            organization_id: f.organization_id,
            collection_ids: f.collection_ids,
            favorite: f.favorite,
            reprompt: f.reprompt,
            revision_date: f.revision_date,
            deleted_date: f.deleted_date,
            fields: f.fields.into_iter().map(CustomFieldDto::from).collect(),
            attachments: f
                .attachments
                .into_iter()
                .map(AttachmentMetaDto::from)
                .collect(),
            data: VaultItemDataDto::from(f.data),
            profile: f.profile,
            signature: f.signature,
        }
    }
}

/// Wire representation of [`NewVaultItemDto`] without `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct NewVaultItemFfi {
    pub name: String,
    pub notes: Option<String>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub favorite: bool,
    pub reprompt: u8,
    pub fields: Vec<CustomFieldFfi>,
    pub data: VaultItemDataFfi,
}

impl fmt::Debug for NewVaultItemFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewVaultItemFfi")
            .field("name", &self.name)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("fields_len", &self.fields.len())
            .finish()
    }
}

impl From<NewVaultItemFfi> for NewVaultItemDto {
    fn from(f: NewVaultItemFfi) -> Self {
        Self {
            name: f.name,
            notes: f.notes,
            folder_id: f.folder_id,
            organization_id: f.organization_id,
            collection_ids: f.collection_ids,
            favorite: f.favorite,
            reprompt: f.reprompt,
            fields: f.fields.into_iter().map(CustomFieldDto::from).collect(),
            data: VaultItemDataDto::from(f.data),
        }
    }
}
