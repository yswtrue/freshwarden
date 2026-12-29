use fw_crypto::SignatureStatus;
use zeroize::Zeroizing;

use super::VaultCore;
use crate::error::CoreError;
use crate::export::{self, ExportFormat};
use crate::generator::{self, PassphraseGenOptions, PasswordGenOptions, UsernameGenOptions};
use crate::models::{FolderItem, VaultItem, VaultItemData, VaultItemSummary};
use crate::totp::{self, OtpAuthSpec, TotpCode};
use crate::uri_match;

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Orders URI-matching summaries by most recently used first, then favorites, name, and ID.
pub(crate) fn compare_match_summaries(
    a: &VaultItemSummary,
    b: &VaultItemSummary,
) -> std::cmp::Ordering {
    b.last_used_utc
        .cmp(&a.last_used_utc)
        .then_with(|| b.favorite.cmp(&a.favorite))
        .then_with(|| a.name.cmp(&b.name))
        .then_with(|| a.id.cmp(&b.id))
}

impl VaultCore {
    /// Records a local last-used timestamp (ms) for `id` without touching the remote server.
    ///
    /// Works both online and offline. Returns the persisted monotonic timestamp (ms).
    pub fn record_item_use(&mut self, id: &str, used_at_ms: Option<i64>) -> Result<i64, CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let account_id = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            if !session.items.contains_key(id) {
                return Err(CoreError::NotFound);
            }
            session.account_id.clone()
        };
        let ts = used_at_ms
            .filter(|&v| v > 0)
            .unwrap_or_else(|| self.clock.wall_now_ms());
        let persisted = self.store.record_cipher_use(&account_id, id, ts)?;
        if let Some(session) = self.session.as_mut() {
            session.item_usage.insert(id.to_string(), persisted);
        }
        self.lock_policy.touch(self.clock.as_ref());
        Ok(persisted)
    }

    /// Lists lightweight summaries for all decrypted items in the unlocked vault.
    pub fn list_items(&self) -> Result<Vec<VaultItemSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let mut summaries: Vec<VaultItemSummary> = session
            .items
            .values()
            .map(|item| item.to_summary_with_usage(session.item_usage.get(&item.id).copied()))
            .collect();
        summaries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(summaries)
    }

    /// Searches decrypted item names, usernames/subtitles, URIs, and notes (case-insensitive).
    pub fn search_items(&self, query: &str) -> Result<Vec<VaultItemSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let needle = query.trim().to_ascii_lowercase();
        let mut matches: Vec<VaultItemSummary> = session
            .items
            .values()
            .filter(|item| {
                if needle.is_empty() {
                    return true;
                }
                if contains_ascii_case_insensitive(&item.name, &needle) {
                    return true;
                }
                if item
                    .notes
                    .as_deref()
                    .is_some_and(|n| contains_ascii_case_insensitive(n, &needle))
                {
                    return true;
                }
                match &item.data {
                    VaultItemData::Login(login) => {
                        login
                            .username
                            .as_deref()
                            .is_some_and(|u| contains_ascii_case_insensitive(u, &needle))
                            || login
                                .uris
                                .iter()
                                .any(|u| contains_ascii_case_insensitive(&u.uri, &needle))
                    }
                    VaultItemData::Card(card) => {
                        card.brand
                            .as_deref()
                            .is_some_and(|b| contains_ascii_case_insensitive(b, &needle))
                            || card
                                .cardholder_name
                                .as_deref()
                                .is_some_and(|c| contains_ascii_case_insensitive(c, &needle))
                    }
                    VaultItemData::Identity(id) => {
                        id.email
                            .as_deref()
                            .is_some_and(|e| contains_ascii_case_insensitive(e, &needle))
                            || id
                                .first_name
                                .as_deref()
                                .is_some_and(|f| contains_ascii_case_insensitive(f, &needle))
                            || id
                                .last_name
                                .as_deref()
                                .is_some_and(|l| contains_ascii_case_insensitive(l, &needle))
                    }
                    VaultItemData::SshKey(ssh) => ssh
                        .key_fingerprint
                        .as_deref()
                        .is_some_and(|fp| contains_ascii_case_insensitive(fp, &needle)),
                    VaultItemData::BankAccount(bank) => {
                        bank.bank_name
                            .as_deref()
                            .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                            || bank
                                .name_on_account
                                .as_deref()
                                .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                            || bank
                                .account_type
                                .as_deref()
                                .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                    }
                    VaultItemData::DriversLicense(dl) => {
                        dl.first_name
                            .as_deref()
                            .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                            || dl
                                .last_name
                                .as_deref()
                                .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                            || dl
                                .issuing_state
                                .as_deref()
                                .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                            || dl
                                .issuing_country
                                .as_deref()
                                .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                    }
                    VaultItemData::Passport(passport) => {
                        passport
                            .given_name
                            .as_deref()
                            .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                            || passport
                                .surname
                                .as_deref()
                                .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                            || passport
                                .nationality
                                .as_deref()
                                .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                            || passport
                                .issuing_country
                                .as_deref()
                                .is_some_and(|v| contains_ascii_case_insensitive(v, &needle))
                    }
                    VaultItemData::SecureNote(_) => false,
                }
            })
            .map(|item| item.to_summary_with_usage(session.item_usage.get(&item.id).copied()))
            .collect();
        matches.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(matches)
    }

    /// Returns summaries for login items matching `url` under Bitwarden URI match rules,
    /// ranked by most recently used first, then favorites, then name and ID.
    pub fn match_uris(&self, url: &str) -> Result<Vec<VaultItemSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let target = uri_match::TargetUri::parse(url);
        let mut matches = Vec::new();
        for item in session.items.values() {
            if item.deleted_date.is_some() || matches!(item.signature, SignatureStatus::Invalid(_))
            {
                continue;
            }
            if let VaultItemData::Login(login) = &item.data {
                if login
                    .uris
                    .iter()
                    .any(|u| target.matches(&u.uri, u.match_type, &self.extra_equivalent_domains))
                {
                    matches.push(
                        item.to_summary_with_usage(session.item_usage.get(&item.id).copied()),
                    );
                }
            }
        }
        matches.sort_by(compare_match_summaries);
        Ok(matches)
    }

    /// Retrieves a single decrypted vault item by ID.
    ///
    /// Fails closed with [`CoreError::SignatureInvalid`] if the item's signature failed
    /// verification. Use [`Self::get_item_for_inspection`] when displaying a tampered item's
    /// warning state and deletion controls in UI.
    pub fn get_item(&self, id: &str) -> Result<VaultItem, CoreError> {
        let session = self.require_unlocked()?;
        let item = session.items.get(id).ok_or(CoreError::NotFound)?;
        if matches!(item.signature, SignatureStatus::Invalid(_)) {
            return Err(CoreError::SignatureInvalid);
        }
        Ok(item.clone())
    }

    /// Retrieves a single decrypted vault item by ID for UI inspection, including items whose
    /// signature failed verification ([`SignatureStatus::Invalid`]).
    pub fn get_item_for_inspection(&self, id: &str) -> Result<VaultItem, CoreError> {
        let session = self.require_unlocked()?;
        session.items.get(id).cloned().ok_or(CoreError::NotFound)
    }

    /// Computes an RFC 6238 TOTP code from a Base32 secret, `otpauth://`, or `otpauth-migration://` URI.
    pub fn compute_totp(&self, secret_or_uri: &str, unix_time: i64) -> Result<TotpCode, CoreError> {
        totp::compute_totp(secret_or_uri, unix_time)
    }

    /// Parses an `otpauth://` or `otpauth-migration://` URI.
    pub fn parse_otpauth_uri(&self, uri: &str) -> Result<OtpAuthSpec, CoreError> {
        totp::parse_otpauth_uri(uri)
    }

    /// Generates a random password matching `opts`.
    pub fn generate_password(&self, opts: &PasswordGenOptions) -> String {
        generator::generate_password(opts)
    }

    /// Generates a random Diceware-style passphrase matching `opts`.
    pub fn generate_passphrase(&self, opts: &PassphraseGenOptions) -> String {
        generator::generate_passphrase(opts)
    }

    /// Generates a username offline according to `opts`.
    pub fn generate_username(&self, opts: &UsernameGenOptions) -> String {
        generator::generate_username(opts)
    }

    /// Exports the unlocked vault after re-verifying the user's master password locally.
    ///
    /// Works both online and offline. When `format` is [`ExportFormat::EncryptedJson`],
    /// `export_password` must be non-empty.
    pub fn export_vault(
        &mut self,
        master_password: &str,
        format: ExportFormat,
        export_password: Option<&str>,
    ) -> Result<Zeroizing<String>, CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let _verified = self.verify_master_password_for_active_session(master_password)?;
        let session = self.require_unlocked()?;

        let mut folders: Vec<&FolderItem> = session.folders.values().collect();
        folders.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

        let mut items: Vec<&VaultItem> = session
            .items
            .values()
            .filter(|i| {
                if i.deleted_date.is_some() || i.organization_id.is_some() {
                    return false;
                }
                let in_hidden_collection = i.collection_ids.iter().any(|col_id| {
                    session
                        .collections
                        .get(col_id)
                        .is_some_and(|col| col.hide_passwords)
                });
                !in_hidden_collection
            })
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

        let exported = export::render_export(&folders, &items, format, export_password)?;
        self.lock_policy.touch(self.clock.as_ref());
        Ok(exported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_contains_ascii_case_insensitive() {
        assert!(contains_ascii_case_insensitive("Hello World", ""));
        assert!(contains_ascii_case_insensitive("Hello World", "hello"));
        assert!(contains_ascii_case_insensitive("Hello World", "world"));
        assert!(!contains_ascii_case_insensitive("Hi", "hello"));
        assert!(contains_ascii_case_insensitive("密码AbC", "密码abc"));
        assert!(!contains_ascii_case_insensitive("密码AbC", "密码xyz"));
    }
}
