use zeroize::Zeroizing;

use super::VaultCore;
use crate::error::CoreError;
use crate::export::{self, ExportFormat};
use crate::generator::{self, PassphraseGenOptions, PasswordGenOptions, UsernameGenOptions};
use crate::models::{FolderItem, VaultItem, VaultItemData, VaultItemSummary};
use crate::totp::{self, OtpAuthSpec, TotpCode};
use crate::uri_match;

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
                if item.name.to_ascii_lowercase().contains(&needle) {
                    return true;
                }
                if item
                    .notes
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
                {
                    return true;
                }
                match &item.data {
                    VaultItemData::Login(login) => {
                        login
                            .username
                            .as_deref()
                            .is_some_and(|u| u.to_ascii_lowercase().contains(&needle))
                            || login
                                .uris
                                .iter()
                                .any(|u| u.uri.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::Card(card) => {
                        card.brand
                            .as_deref()
                            .is_some_and(|b| b.to_ascii_lowercase().contains(&needle))
                            || card
                                .cardholder_name
                                .as_deref()
                                .is_some_and(|c| c.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::Identity(id) => {
                        id.email
                            .as_deref()
                            .is_some_and(|e| e.to_ascii_lowercase().contains(&needle))
                            || id
                                .first_name
                                .as_deref()
                                .is_some_and(|f| f.to_ascii_lowercase().contains(&needle))
                            || id
                                .last_name
                                .as_deref()
                                .is_some_and(|l| l.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::SshKey(ssh) => ssh
                        .key_fingerprint
                        .as_deref()
                        .is_some_and(|fp| fp.to_ascii_lowercase().contains(&needle)),
                    VaultItemData::BankAccount(bank) => {
                        bank.bank_name
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || bank
                                .name_on_account
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || bank
                                .account_type
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::DriversLicense(dl) => {
                        dl.first_name
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || dl
                                .last_name
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || dl
                                .issuing_state
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || dl
                                .issuing_country
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::Passport(passport) => {
                        passport
                            .given_name
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || passport
                                .surname
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || passport
                                .nationality
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || passport
                                .issuing_country
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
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
            if item.deleted_date.is_some() {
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
    pub fn get_item(&self, id: &str) -> Result<VaultItem, CoreError> {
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
