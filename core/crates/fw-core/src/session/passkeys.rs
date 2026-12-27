use std::collections::HashMap;

use super::state::UnlockedSession;
use super::VaultCore;
use crate::crud;
use crate::error::CoreError;
use crate::models::{
    CipherType, Fido2Credential, LoginData, LoginUri, NewVaultItem, VaultItem, VaultItemData,
};
use crate::passkey::{
    self, PasskeyAssertionRequest, PasskeyAssertionResponse, PasskeyCreateCandidate,
    PasskeyCreateContext, PasskeyCreateRequest, PasskeyCreateResponse, PasskeySummary,
};

impl VaultCore {
    /// Validates lock state, RP/origin binding, excluded credentials, and target item guards
    /// before prompting for UV.
    pub fn check_passkey_create_preconditions(
        &self,
        req: &PasskeyCreateRequest,
    ) -> Result<(), CoreError> {
        let session = self.require_unlocked()?;
        let rp_id = passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
        if has_excluded_passkey(session, &rp_id, &req.exclude_credential_ids) {
            return Err(CoreError::CredentialExcluded);
        }
        if let Some(ref cipher_id) = req.cipher_id {
            check_passkey_target_item(session, cipher_id)?;
        }
        Ok(())
    }

    /// Validates preconditions for a persisted passkey creation (`create_new` or `attach_existing`)
    /// before prompting desktop approval. Returns the existing item's name when attaching.
    pub fn check_passkey_create_persist_preconditions(
        &self,
        req: &PasskeyCreateRequest,
        cipher_id: Option<&str>,
    ) -> Result<Option<String>, CoreError> {
        let session = self.require_unlocked()?;
        if !session.online || session.access_token.is_none() {
            return Err(CoreError::NetworkRequired);
        }
        let rp_id = passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
        if has_excluded_passkey(session, &rp_id, &req.exclude_credential_ids) {
            return Err(CoreError::CredentialExcluded);
        }
        if let Some(cid) = cipher_id {
            check_passkey_target_item(session, cid)?;
            let name = session
                .items
                .get(cid)
                .map(|i| i.name.clone())
                .ok_or(CoreError::NotFound)?;
            Ok(Some(name))
        } else {
            Ok(None)
        }
    }

    /// Lists non-secret metadata for passkeys matching `rp_id`, `origin`, and optional
    /// `allow_credential_ids` (fails closed on invalid signatures of matching items).
    pub fn list_matching_passkeys(
        &self,
        rp_id: &str,
        origin: &str,
        allow_credential_ids: &[String],
    ) -> Result<Vec<PasskeySummary>, CoreError> {
        let session = self.require_unlocked()?;
        let normalized_rp = passkey::validate_rp_and_origin(rp_id, origin)?;
        let mut persisted = Vec::new();
        for item in session.items.values() {
            if item.deleted_date.is_some() {
                continue;
            }
            if let VaultItemData::Login(login) = &item.data {
                for cred in &login.fido2_credentials {
                    let allow_match = allow_credential_ids.is_empty()
                        || allow_credential_ids.iter().any(|allowed| {
                            passkey::credential_ids_match(allowed, &cred.credential_id)
                        });
                    if allow_match && cred.rp_id.eq_ignore_ascii_case(&normalized_rp) {
                        if matches!(item.signature, fw_crypto::SignatureStatus::Invalid(_)) {
                            return Err(CoreError::SignatureInvalid);
                        }
                        persisted.push(PasskeySummary {
                            credential_id: passkey::credential_id_to_base64url(&cred.credential_id),
                            rp_id: cred.rp_id.clone(),
                            rp_name: cred.rp_name.clone(),
                            user_name: cred.user_name.clone(),
                            user_display_name: cred.user_display_name.clone(),
                            item_id: Some(item.id.clone()),
                            item_name: Some(item.name.clone()),
                            creation_date: cred.creation_date.clone(),
                        });
                    }
                }
            }
        }
        persisted.sort_by(|a, b| {
            b.creation_date
                .cmp(&a.creation_date)
                .then_with(|| a.item_name.cmp(&b.item_name))
                .then_with(|| a.credential_id.cmp(&b.credential_id))
                .then_with(|| a.item_id.cmp(&b.item_id))
        });

        let mut ephemeral = Vec::new();
        for cred in &session.ephemeral_passkeys {
            let allow_match = allow_credential_ids.is_empty()
                || allow_credential_ids
                    .iter()
                    .any(|allowed| passkey::credential_ids_match(allowed, &cred.credential_id));
            if allow_match && cred.rp_id.eq_ignore_ascii_case(&normalized_rp) {
                ephemeral.push(PasskeySummary {
                    credential_id: passkey::credential_id_to_base64url(&cred.credential_id),
                    rp_id: cred.rp_id.clone(),
                    rp_name: cred.rp_name.clone(),
                    user_name: cred.user_name.clone(),
                    user_display_name: cred.user_display_name.clone(),
                    item_id: None,
                    item_name: None,
                    creation_date: cred.creation_date.clone(),
                });
            }
        }
        ephemeral.sort_by(|a, b| {
            b.creation_date
                .cmp(&a.creation_date)
                .then_with(|| a.credential_id.cmp(&b.credential_id))
        });

        persisted.extend(ephemeral);
        Ok(persisted)
    }

    /// Computes authoritative pre-creation context (online status, `excludeCredentials` conflict,
    /// and URI-matched Login items with writeability flags) for browser Passkey registration.
    pub fn passkey_create_context(
        &self,
        rp_id: &str,
        origin: &str,
        exclude_credential_ids: &[String],
    ) -> Result<PasskeyCreateContext, CoreError> {
        let session = self.require_unlocked()?;
        let normalized_rp = passkey::validate_rp_and_origin(rp_id, origin)?;
        let online = session.online && session.access_token.is_some();
        let excluded_match = has_excluded_passkey(session, &normalized_rp, exclude_credential_ids);
        let summaries = self.match_uris(origin)?;
        let mut candidates = Vec::new();
        for summary in summaries {
            if summary.cipher_type != CipherType::Login {
                continue;
            }
            let (writable, reason) = match check_passkey_target_item(session, &summary.id) {
                Ok(()) => (true, None),
                Err(CoreError::ReadOnlyCollection) => (false, Some("read_only".to_string())),
                Err(CoreError::SignatureInvalid) => (false, Some("signature_invalid".to_string())),
                Err(CoreError::DowngradeConfirmationRequired { .. }) => {
                    (false, Some("downgrade_confirmation_required".to_string()))
                }
                Err(CoreError::Crypto(_)) => (false, Some("unsupported_encryption".to_string())),
                Err(_) => (false, Some("unavailable".to_string())),
            };
            candidates.push(PasskeyCreateCandidate {
                id: summary.id,
                name: summary.name,
                username: summary.subtitle,
                writable,
                reason,
            });
        }
        Ok(PasskeyCreateContext {
            online,
            excluded_match,
            candidates,
        })
    }

    /// Atomically generates a passkey and persists it inside a newly created Login item.
    /// Returns the WebAuthn attestation response only after server + SQLite persistence succeed.
    pub async fn passkey_create_and_persist_new(
        &mut self,
        req: PasskeyCreateRequest,
        item_name: Option<String>,
    ) -> Result<(PasskeyCreateResponse, VaultItem), CoreError> {
        self.check_passkey_create_persist_preconditions(&req, None)?;
        let response = passkey::create_passkey(&req)?;
        let name = item_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if !req.rp_name.trim().is_empty() {
                    req.rp_name.trim().to_string()
                } else {
                    req.rp_id.trim().to_string()
                }
            });
        let new_item = NewVaultItem {
            name,
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: Vec::new(),
            favorite: false,
            reprompt: 0,
            fields: Vec::new(),
            data: VaultItemData::Login(LoginData {
                username: (!req.user_name.is_empty()).then(|| req.user_name.clone()),
                password: None,
                totp: None,
                uris: vec![LoginUri {
                    uri: req.origin.clone(),
                    match_type: None,
                }],
                fido2_credentials: vec![response.credential.clone()],
            }),
        };
        let created = self.create_item(new_item).await?;
        Ok((response, created))
    }

    /// Atomically generates a passkey and attaches it to an existing writable Login item.
    /// Never mutates `session.items` unless `update_item` succeeds.
    pub async fn passkey_create_and_attach(
        &mut self,
        req: PasskeyCreateRequest,
        cipher_id: &str,
    ) -> Result<(PasskeyCreateResponse, VaultItem), CoreError> {
        self.check_passkey_create_persist_preconditions(&req, Some(cipher_id))?;
        let response = passkey::create_passkey(&req)?;
        let mut patched = {
            let session = self.require_unlocked()?;
            session
                .items
                .get(cipher_id)
                .cloned()
                .ok_or(CoreError::NotFound)?
        };
        match &mut patched.data {
            VaultItemData::Login(login) => {
                login.fido2_credentials.push(response.credential.clone());
            }
            _ => {
                return Err(CoreError::InvalidInput(
                    "passkeys can only attach to Login items".into(),
                ));
            }
        }
        let updated = self.update_item(cipher_id, patched).await?;
        Ok((response, updated))
    }

    /// Validates lock state, RP/origin binding, and matching credential existence before UV prompt.
    pub fn check_passkey_assert_preconditions(
        &self,
        req: &PasskeyAssertionRequest,
    ) -> Result<(), CoreError> {
        let session = self.require_unlocked()?;
        passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
        let _ = find_matching_passkey(&session.items, &session.ephemeral_passkeys, req)?;
        Ok(())
    }

    /// Creates a WebAuthn ES256 passkey credential inside the unlocked session.
    ///
    /// When `cipher_id` is `None`, stores the passkey in `session.ephemeral_passkeys` (never
    /// polluting `list_items()`/`get_item()` or writing to SQLite; persist via `create_item` or
    /// `update_item`). When `cipher_id` is `Some`, verifies the item exists, has no invalid
    /// signature, belongs to writable collections, and is a Login item before generating key material.
    pub fn passkey_create(
        &mut self,
        req: PasskeyCreateRequest,
    ) -> Result<PasskeyCreateResponse, CoreError> {
        {
            let session = self.require_unlocked_mut()?;
            let rp_id = passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
            if has_excluded_passkey(session, &rp_id, &req.exclude_credential_ids) {
                return Err(CoreError::CredentialExcluded);
            }
            if let Some(ref cipher_id) = req.cipher_id {
                check_passkey_target_item(session, cipher_id)?;
            }
        }

        let response = passkey::create_passkey(&req)?;
        let session = self.require_unlocked_mut()?;

        if let Some(ref cipher_id) = req.cipher_id {
            let item = session
                .items
                .get_mut(cipher_id)
                .ok_or(CoreError::NotFound)?;
            match &mut item.data {
                VaultItemData::Login(login) => {
                    login.fido2_credentials.push(response.credential.clone());
                }
                _ => {
                    return Err(CoreError::InvalidInput(
                        "passkeys can only attach to Login items".into(),
                    ));
                }
            }
        } else {
            session.ephemeral_passkeys.push(response.credential.clone());
        }

        self.lock_policy.touch(self.clock.as_ref());
        Ok(response)
    }

    /// Signs a WebAuthn ES256 assertion using a matching passkey in the unlocked session.
    pub fn passkey_get_assertion(
        &mut self,
        req: PasskeyAssertionRequest,
    ) -> Result<PasskeyAssertionResponse, CoreError> {
        let (response, _) = self.passkey_get_assertion_with_usage(req)?;
        Ok(response)
    }

    /// Signs a WebAuthn ES256 assertion and returns any matched vault cipher ID plus its
    /// recorded local last-used timestamp (ms) so agents can broadcast `ItemUsed`.
    pub fn passkey_get_assertion_with_usage(
        &mut self,
        req: PasskeyAssertionRequest,
    ) -> Result<(PasskeyAssertionResponse, Option<(String, i64)>), CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let (response, used_item_id) = {
            let session = self.require_unlocked()?;
            passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
            let (cred, item) =
                find_matching_passkey(&session.items, &session.ephemeral_passkeys, &req)?;
            let resp = passkey::sign_assertion(cred, &req)?;
            (resp, item.map(|v| v.id.clone()))
        };
        let used = used_item_id.and_then(|cipher_id| {
            self.record_item_use(&cipher_id, None)
                .ok()
                .map(|ts| (cipher_id, ts))
        });
        self.lock_policy.touch(self.clock.as_ref());
        Ok((response, used))
    }
}

fn check_passkey_target_item(session: &UnlockedSession, cipher_id: &str) -> Result<(), CoreError> {
    let item = session.items.get(cipher_id).ok_or(CoreError::NotFound)?;
    if matches!(item.signature, fw_crypto::SignatureStatus::Invalid(_)) {
        return Err(CoreError::SignatureInvalid);
    }
    crud::check_item_writable_for_update(session, cipher_id)?;
    if !matches!(item.data, VaultItemData::Login(_)) {
        return Err(CoreError::InvalidInput(
            "passkeys can only attach to Login items".into(),
        ));
    }
    Ok(())
}

fn has_excluded_passkey(
    session: &UnlockedSession,
    rp_id: &str,
    exclude_credential_ids: &[String],
) -> bool {
    if exclude_credential_ids.is_empty() {
        return false;
    }
    for item in session.items.values() {
        if item.deleted_date.is_some() {
            continue;
        }
        if let VaultItemData::Login(login) = &item.data {
            if login.fido2_credentials.iter().any(|cred| {
                cred.rp_id.eq_ignore_ascii_case(rp_id)
                    && exclude_credential_ids.iter().any(|excluded| {
                        passkey::credential_ids_match(excluded, &cred.credential_id)
                    })
            }) {
                return true;
            }
        }
    }
    session.ephemeral_passkeys.iter().any(|cred| {
        cred.rp_id.eq_ignore_ascii_case(rp_id)
            && exclude_credential_ids
                .iter()
                .any(|excluded| passkey::credential_ids_match(excluded, &cred.credential_id))
    })
}

fn find_matching_passkey_filtered<'a, F>(
    items: &'a HashMap<String, VaultItem>,
    ephemeral_passkeys: &'a [Fido2Credential],
    rp_id: &str,
    mut matches_cred: F,
) -> Result<(&'a Fido2Credential, Option<&'a VaultItem>), CoreError>
where
    F: FnMut(&Fido2Credential) -> bool,
{
    let mut persisted: Vec<(&'a Fido2Credential, &'a VaultItem, String)> = Vec::new();
    for item in items.values() {
        if item.deleted_date.is_some() {
            continue;
        }
        if let VaultItemData::Login(login) = &item.data {
            for cred in &login.fido2_credentials {
                if cred.rp_id.eq_ignore_ascii_case(rp_id) && matches_cred(cred) {
                    if matches!(item.signature, fw_crypto::SignatureStatus::Invalid(_)) {
                        return Err(CoreError::SignatureInvalid);
                    }
                    persisted.push((
                        cred,
                        item,
                        passkey::credential_id_to_base64url(&cred.credential_id),
                    ));
                }
            }
        }
    }
    if !persisted.is_empty() {
        persisted.sort_by(|(cred_a, item_a, cid_a), (cred_b, item_b, cid_b)| {
            cred_b
                .creation_date
                .cmp(&cred_a.creation_date)
                .then_with(|| item_a.name.cmp(&item_b.name))
                .then_with(|| cid_a.cmp(cid_b))
                .then_with(|| item_a.id.cmp(&item_b.id))
        });
        let (cred, item, _) = persisted[0];
        return Ok((cred, Some(item)));
    }

    let mut ephemeral: Vec<(&'a Fido2Credential, String)> = Vec::new();
    for cred in ephemeral_passkeys {
        if cred.rp_id.eq_ignore_ascii_case(rp_id) && matches_cred(cred) {
            ephemeral.push((
                cred,
                passkey::credential_id_to_base64url(&cred.credential_id),
            ));
        }
    }
    if !ephemeral.is_empty() {
        ephemeral.sort_by(|(cred_a, cid_a), (cred_b, cid_b)| {
            cred_b
                .creation_date
                .cmp(&cred_a.creation_date)
                .then_with(|| cid_a.cmp(cid_b))
        });
        return Ok((ephemeral[0].0, None));
    }

    Err(CoreError::NotFound)
}

pub(crate) fn find_matching_passkey<'a>(
    items: &'a HashMap<String, VaultItem>,
    ephemeral_passkeys: &'a [Fido2Credential],
    req: &PasskeyAssertionRequest,
) -> Result<(&'a Fido2Credential, Option<&'a VaultItem>), CoreError> {
    let normalized_rp = passkey::validate_rp_id(&req.rp_id)?;
    if let Some(wanted) = req.credential_id.as_deref() {
        if !req.allow_credential_ids.is_empty()
            && !req
                .allow_credential_ids
                .iter()
                .any(|allowed| passkey::credential_ids_match(allowed, wanted))
        {
            return Err(CoreError::NotFound);
        }
        return find_matching_passkey_by_rp(
            items,
            ephemeral_passkeys,
            &normalized_rp,
            Some(wanted),
        );
    }
    if !req.allow_credential_ids.is_empty() {
        return find_matching_passkey_filtered(items, ephemeral_passkeys, &normalized_rp, |cred| {
            req.allow_credential_ids
                .iter()
                .any(|allowed| passkey::credential_ids_match(allowed, &cred.credential_id))
        });
    }
    find_matching_passkey_by_rp(items, ephemeral_passkeys, &normalized_rp, None)
}

pub(crate) fn find_matching_passkey_by_rp<'a>(
    items: &'a HashMap<String, VaultItem>,
    ephemeral_passkeys: &'a [Fido2Credential],
    rp_id: &str,
    credential_id: Option<&str>,
) -> Result<(&'a Fido2Credential, Option<&'a VaultItem>), CoreError> {
    find_matching_passkey_filtered(items, ephemeral_passkeys, rp_id, |cred| {
        credential_id
            .is_none_or(|wanted| passkey::credential_ids_match(wanted, &cred.credential_id))
    })
}
