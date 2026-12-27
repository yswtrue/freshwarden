use std::fmt;

use fw_crypto::{EncryptionProfile, SignatureStatus};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Bitwarden cipher type discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CipherType {
    Login = 1,
    SecureNote = 2,
    Card = 3,
    Identity = 4,
    SshKey = 5,
    BankAccount = 6,
    DriversLicense = 7,
    Passport = 8,
}

impl CipherType {
    /// Parses a numeric Bitwarden cipher type code.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Login),
            2 => Some(Self::SecureNote),
            3 => Some(Self::Card),
            4 => Some(Self::Identity),
            5 => Some(Self::SshKey),
            6 => Some(Self::BankAccount),
            7 => Some(Self::DriversLicense),
            8 => Some(Self::Passport),
            _ => None,
        }
    }

    /// Returns the numeric Bitwarden cipher type code.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// URI matching strategy mirroring Bitwarden's `UriMatchType` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UriMatchType {
    BaseDomain,
    Host,
    StartsWith,
    Exact,
    Regex,
    Never,
}

impl UriMatchType {
    /// Parses an optional Bitwarden URI match code (`None` defaults to `BaseDomain`).
    pub fn from_code(code: Option<u8>) -> Self {
        match code {
            Some(1) => Self::Host,
            Some(2) => Self::StartsWith,
            Some(3) => Self::Exact,
            Some(4) => Self::Regex,
            Some(5) => Self::Never,
            _ => Self::BaseDomain,
        }
    }

    /// Serializes this rule to Bitwarden's numeric code.
    pub fn to_code(self) -> u8 {
        match self {
            Self::BaseDomain => 0,
            Self::Host => 1,
            Self::StartsWith => 2,
            Self::Exact => 3,
            Self::Regex => 4,
            Self::Never => 5,
        }
    }
}

/// A single saved URI entry on a login cipher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginUri {
    pub uri: String,
    pub match_type: Option<UriMatchType>,
}

/// Stored WebAuthn / FIDO2 passkey credential attached to a login cipher.
#[derive(Clone, PartialEq, Eq)]
pub struct Fido2Credential {
    pub credential_id: String,
    pub key_type: String,
    pub key_algorithm: String,
    pub key_curve: String,
    /// PKCS#8 DER private key encoded with base64url (no padding).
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

impl Zeroize for Fido2Credential {
    fn zeroize(&mut self) {
        self.key_value.zeroize();
        self.user_handle.zeroize();
        self.user_name.zeroize();
        self.user_display_name.zeroize();
    }
}

impl Drop for Fido2Credential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Fido2Credential {}

impl fmt::Debug for Fido2Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fido2Credential")
            .field("credential_id", &self.credential_id)
            .field("rp_id", &self.rp_id)
            .field("key_value", &"[REDACTED]")
            .field("counter", &self.counter)
            .finish()
    }
}

/// Decrypted login payload.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct LoginData {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Vec<LoginUri>,
    pub fido2_credentials: Vec<Fido2Credential>,
}

impl Zeroize for LoginUri {
    fn zeroize(&mut self) {
        self.uri.zeroize();
    }
}

impl Zeroize for LoginData {
    fn zeroize(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.totp.zeroize();
        self.uris.zeroize();
        self.fido2_credentials.zeroize();
    }
}

impl Drop for LoginData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for LoginData {}

impl fmt::Debug for LoginData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginData")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("totp", &self.totp.as_ref().map(|_| "[REDACTED]"))
            .field("uris", &self.uris)
            .field("fido2_credentials", &self.fido2_credentials)
            .finish()
    }
}

/// Decrypted payment card payload.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct CardData {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

impl Zeroize for CardData {
    fn zeroize(&mut self) {
        self.cardholder_name.zeroize();
        self.brand.zeroize();
        self.number.zeroize();
        self.exp_month.zeroize();
        self.exp_year.zeroize();
        self.code.zeroize();
    }
}

impl Drop for CardData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CardData {}

impl fmt::Debug for CardData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardData")
            .field("cardholder_name", &self.cardholder_name)
            .field("brand", &self.brand)
            .field("number", &self.number.as_ref().map(|_| "[REDACTED]"))
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Decrypted identity payload.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct IdentityData {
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

impl Zeroize for IdentityData {
    fn zeroize(&mut self) {
        self.title.zeroize();
        self.first_name.zeroize();
        self.middle_name.zeroize();
        self.last_name.zeroize();
        self.address1.zeroize();
        self.address2.zeroize();
        self.address3.zeroize();
        self.city.zeroize();
        self.state.zeroize();
        self.postal_code.zeroize();
        self.country.zeroize();
        self.company.zeroize();
        self.email.zeroize();
        self.phone.zeroize();
        self.ssn.zeroize();
        self.username.zeroize();
        self.passport_number.zeroize();
        self.license_number.zeroize();
    }
}

impl Drop for IdentityData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IdentityData {}

impl fmt::Debug for IdentityData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityData")
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("email", &self.email)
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

/// Decrypted secure note payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SecureNoteData {
    pub note_type: u8,
}

/// Decrypted SSH key payload.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SshKeyData {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
}

impl Zeroize for SshKeyData {
    fn zeroize(&mut self) {
        self.private_key.zeroize();
        self.public_key.zeroize();
        self.key_fingerprint.zeroize();
    }
}

impl Drop for SshKeyData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SshKeyData {}

impl fmt::Debug for SshKeyData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeyData")
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("public_key", &self.public_key)
            .field("key_fingerprint", &self.key_fingerprint)
            .finish()
    }
}

/// Decrypted bank account payload (`CipherType = 6`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct BankAccountData {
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

impl Zeroize for BankAccountData {
    fn zeroize(&mut self) {
        self.bank_name.zeroize();
        self.name_on_account.zeroize();
        self.account_type.zeroize();
        self.account_number.zeroize();
        self.routing_number.zeroize();
        self.branch_number.zeroize();
        self.pin.zeroize();
        self.swift_code.zeroize();
        self.iban.zeroize();
        self.bank_contact_phone.zeroize();
    }
}

impl Drop for BankAccountData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for BankAccountData {}

impl fmt::Debug for BankAccountData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BankAccountData")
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
            .field("branch_number", &self.branch_number)
            .field("pin", &self.pin.as_ref().map(|_| "[REDACTED]"))
            .field("swift_code", &self.swift_code)
            .field("iban", &self.iban.as_ref().map(|_| "[REDACTED]"))
            .field("bank_contact_phone", &self.bank_contact_phone)
            .finish()
    }
}

/// Decrypted driver's license payload (`CipherType = 7`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct DriversLicenseData {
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

impl Zeroize for DriversLicenseData {
    fn zeroize(&mut self) {
        self.first_name.zeroize();
        self.middle_name.zeroize();
        self.last_name.zeroize();
        self.date_of_birth.zeroize();
        self.license_number.zeroize();
        self.issuing_country.zeroize();
        self.issuing_state.zeroize();
        self.issue_date.zeroize();
        self.expiration_date.zeroize();
        self.issuing_authority.zeroize();
        self.license_class.zeroize();
    }
}

impl Drop for DriversLicenseData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DriversLicenseData {}

impl fmt::Debug for DriversLicenseData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriversLicenseData")
            .field("first_name", &self.first_name)
            .field("middle_name", &self.middle_name)
            .field("last_name", &self.last_name)
            .field("date_of_birth", &self.date_of_birth)
            .field(
                "license_number",
                &self.license_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("issuing_country", &self.issuing_country)
            .field("issuing_state", &self.issuing_state)
            .field("issue_date", &self.issue_date)
            .field("expiration_date", &self.expiration_date)
            .field("issuing_authority", &self.issuing_authority)
            .field("license_class", &self.license_class)
            .finish()
    }
}

/// Decrypted passport payload (`CipherType = 8`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct PassportData {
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

impl Zeroize for PassportData {
    fn zeroize(&mut self) {
        self.surname.zeroize();
        self.given_name.zeroize();
        self.date_of_birth.zeroize();
        self.sex.zeroize();
        self.birth_place.zeroize();
        self.nationality.zeroize();
        self.issuing_country.zeroize();
        self.passport_number.zeroize();
        self.passport_type.zeroize();
        self.national_identification_number.zeroize();
        self.issuing_authority.zeroize();
        self.issue_date.zeroize();
        self.expiration_date.zeroize();
    }
}

impl Drop for PassportData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PassportData {}

impl fmt::Debug for PassportData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassportData")
            .field("surname", &self.surname)
            .field("given_name", &self.given_name)
            .field("date_of_birth", &self.date_of_birth)
            .field("sex", &self.sex)
            .field("birth_place", &self.birth_place)
            .field("nationality", &self.nationality)
            .field("issuing_country", &self.issuing_country)
            .field(
                "passport_number",
                &self.passport_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("passport_type", &self.passport_type)
            .field(
                "national_identification_number",
                &self
                    .national_identification_number
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("issuing_authority", &self.issuing_authority)
            .field("issue_date", &self.issue_date)
            .field("expiration_date", &self.expiration_date)
            .finish()
    }
}

/// Decrypted custom field on a vault item.
#[derive(Clone, PartialEq, Eq)]
pub struct CustomField {
    pub field_type: u8,
    pub name: Option<String>,
    pub value: Option<String>,
    pub linked_id: Option<u32>,
}

impl Zeroize for CustomField {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
    }
}

impl Drop for CustomField {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CustomField {}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.field_type == 1 {
            self.value.as_ref().map(|_| "[REDACTED]")
        } else {
            self.value.as_deref()
        };
        f.debug_struct("CustomField")
            .field("field_type", &self.field_type)
            .field("name", &self.name)
            .field("value", &value)
            .field("linked_id", &self.linked_id)
            .finish()
    }
}

/// Decrypted metadata for an encrypted attachment stored on a cipher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentMeta {
    pub id: String,
    pub file_name: String,
    pub size: Option<u64>,
    pub key: Option<String>,
    pub profile: EncryptionProfile,
}

/// Type-specific decrypted vault item payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultItemData {
    Login(LoginData),
    SecureNote(SecureNoteData),
    Card(CardData),
    Identity(Box<IdentityData>),
    SshKey(SshKeyData),
    BankAccount(Box<BankAccountData>),
    DriversLicense(Box<DriversLicenseData>),
    Passport(Box<PassportData>),
}

impl VaultItemData {
    /// Returns the corresponding [`CipherType`].
    pub fn cipher_type(&self) -> CipherType {
        match self {
            Self::Login(_) => CipherType::Login,
            Self::SecureNote(_) => CipherType::SecureNote,
            Self::Card(_) => CipherType::Card,
            Self::Identity(_) => CipherType::Identity,
            Self::SshKey(_) => CipherType::SshKey,
            Self::BankAccount(_) => CipherType::BankAccount,
            Self::DriversLicense(_) => CipherType::DriversLicense,
            Self::Passport(_) => CipherType::Passport,
        }
    }
}

/// Full decrypted vault item representation returned by `VaultCore`.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultItem {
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
    pub fields: Vec<CustomField>,
    pub attachments: Vec<AttachmentMeta>,
    pub data: VaultItemData,
    pub profile: EncryptionProfile,
    pub signature: SignatureStatus,
}

impl Zeroize for VaultItemData {
    fn zeroize(&mut self) {
        match self {
            Self::Login(login) => login.zeroize(),
            Self::SecureNote(_) => {}
            Self::Card(card) => card.zeroize(),
            Self::Identity(id) => id.zeroize(),
            Self::SshKey(ssh) => ssh.zeroize(),
            Self::BankAccount(bank) => bank.zeroize(),
            Self::DriversLicense(dl) => dl.zeroize(),
            Self::Passport(passport) => passport.zeroize(),
        }
    }
}

impl Zeroize for VaultItem {
    fn zeroize(&mut self) {
        self.notes.zeroize();
        self.fields.zeroize();
        self.data.zeroize();
    }
}

impl Drop for VaultItem {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultItem {}

impl fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultItem")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("folder_id", &self.folder_id)
            .field("organization_id", &self.organization_id)
            .field("collection_ids", &self.collection_ids)
            .field("favorite", &self.favorite)
            .field("deleted_date", &self.deleted_date)
            .field("profile", &self.profile)
            .field("signature", &self.signature)
            .field("data", &self.data)
            .finish()
    }
}

/// Payload used when creating a new vault item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVaultItem {
    pub name: String,
    pub notes: Option<String>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub favorite: bool,
    pub reprompt: u8,
    pub fields: Vec<CustomField>,
    pub data: VaultItemData,
}

/// Lightweight vault item projection for listing, search, and URI matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultItemSummary {
    pub id: String,
    pub cipher_type: CipherType,
    pub name: String,
    pub subtitle: Option<String>,
    pub uris: Vec<String>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub favorite: bool,
    pub revision_date: Option<String>,
    pub deleted_date: Option<String>,
    pub last_used_utc: Option<i64>,
    pub has_totp: bool,
    pub has_passkey: bool,
    pub profile: EncryptionProfile,
    pub signature: SignatureStatus,
}

impl VaultItem {
    /// Builds a non-secret summary view for list and search UIs.
    pub fn to_summary(&self) -> VaultItemSummary {
        self.to_summary_with_usage(None)
    }

    /// Builds a non-secret summary view enriched with the item's local last-used timestamp (ms).
    pub fn to_summary_with_usage(&self, last_used_utc: Option<i64>) -> VaultItemSummary {
        let (subtitle, uris, has_totp, has_passkey) = match &self.data {
            VaultItemData::Login(login) => (
                login.username.clone(),
                login.uris.iter().map(|u| u.uri.clone()).collect(),
                login.totp.as_deref().is_some_and(|s| !s.is_empty()),
                !login.fido2_credentials.is_empty(),
            ),
            VaultItemData::Card(card) => (card.brand.clone(), Vec::new(), false, false),
            VaultItemData::Identity(id) => (
                id.email
                    .clone()
                    .or_else(|| id.first_name.clone())
                    .or_else(|| id.last_name.clone()),
                Vec::new(),
                false,
                false,
            ),
            VaultItemData::SecureNote(_) => (None, Vec::new(), false, false),
            VaultItemData::SshKey(ssh) => (ssh.key_fingerprint.clone(), Vec::new(), false, false),
            VaultItemData::BankAccount(bank) => (
                bank.bank_name
                    .clone()
                    .or_else(|| bank.name_on_account.clone()),
                Vec::new(),
                false,
                false,
            ),
            VaultItemData::DriversLicense(dl) => {
                let full_name = [dl.first_name.as_deref(), dl.last_name.as_deref()]
                    .into_iter()
                    .flatten()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                let subtitle = if !full_name.is_empty() {
                    Some(full_name)
                } else {
                    dl.issuing_state
                        .clone()
                        .or_else(|| dl.issuing_country.clone())
                };
                (subtitle, Vec::new(), false, false)
            }
            VaultItemData::Passport(passport) => {
                let full_name = [passport.given_name.as_deref(), passport.surname.as_deref()]
                    .into_iter()
                    .flatten()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                let subtitle = if !full_name.is_empty() {
                    Some(full_name)
                } else {
                    passport
                        .nationality
                        .clone()
                        .or_else(|| passport.issuing_country.clone())
                };
                (subtitle, Vec::new(), false, false)
            }
        };

        VaultItemSummary {
            id: self.id.clone(),
            cipher_type: self.data.cipher_type(),
            name: self.name.clone(),
            subtitle,
            uris,
            folder_id: self.folder_id.clone(),
            organization_id: self.organization_id.clone(),
            collection_ids: self.collection_ids.clone(),
            favorite: self.favorite,
            revision_date: self.revision_date.clone(),
            deleted_date: self.deleted_date.clone(),
            last_used_utc,
            has_totp,
            has_passkey,
            profile: self.profile.clone(),
            signature: self.signature.clone(),
        }
    }
}

/// Decrypted folder metadata returned by `VaultCore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderItem {
    pub id: String,
    pub name: String,
    pub revision_date: Option<String>,
}

/// Organization collection metadata with permissions and decrypted name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionSummary {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub read_only: bool,
    pub hide_passwords: bool,
    pub manage: bool,
}

/// Organization metadata including its detected encryption profile (`V1` / `V2` / `Unknown`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationSummary {
    pub id: String,
    pub name: String,
    pub profile: EncryptionProfile,
    pub enabled: bool,
}

/// Per-account biometric quick-unlock opt-in state backed by `SecretStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiometricStatus {
    pub available: bool,
    pub enabled_by_user: bool,
    pub account_id: Option<String>,
}

/// Non-secret metadata for the active or sole local account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountMetadata {
    pub account_id: String,
    pub email: String,
    pub server_url: String,
    pub encryption_profile_hint: String,
    pub last_sync_utc: Option<i64>,
}

/// Snapshot of `VaultCore` lock status and dual-clock idle activity timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultActivityState {
    pub unlocked: bool,
    pub idle_timeout_secs: u64,
    pub last_monotonic: Option<std::time::Instant>,
    pub last_wall: Option<i64>,
}
