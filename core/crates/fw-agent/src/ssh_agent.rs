use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fw_core::{CipherType, VaultCore, VaultItemData};
use rsa::pkcs1v15;
use rsa::signature::{SignatureEncoding as _, Signer as _};
use rsa::traits::PublicKeyParts as _;
use rsa::PrivateKey as RsaPrivateKey;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use ssh_key::private::{EcdsaKeypair, KeypairData};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey, Signature};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, oneshot, watch, Mutex};
use zeroize::Zeroizing;

use crate::protocol::{AgentError, AgentEvent};
use crate::server::SessionGuardState;
use crate::ssh_transport;
use crate::transport::LocalStream;

/// OpenSSH agent protocol failure response code.
pub const SSH_AGENT_FAILURE: u8 = 5;
/// OpenSSH agent request for loaded public identities.
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
/// OpenSSH agent response containing loaded public identities.
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
/// OpenSSH agent request to sign a payload with a loaded identity.
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
/// OpenSSH agent signature response code.
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// OpenSSH agent sign flag requesting `rsa-sha2-256`.
pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
/// OpenSSH agent sign flag requesting `rsa-sha2-512`.
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

const SUPPORTED_SIGN_FLAGS: u32 = SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512;
const MAX_SSH_AGENT_MSG_LEN: usize = 256 * 1024;
const MAX_IDENTITIES_COUNT: usize = 1024;
const MIN_RSA_KEY_BITS: usize = 2048;
const MAX_RSA_KEY_BITS: usize = 8192;
const MAX_PENDING_SSH_APPROVALS: usize = 16;
const MAX_SSH_GRACE_SECS: u64 = 3600;
const SSH_UNLOCK_REQUEST_DEBOUNCE: Duration = Duration::from_secs(2);
const MAX_HINT_LEN: usize = 128;

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";

/// Cached per-key SSH signing grant cleared whenever the vault locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SshGraceGrant {
    Until(Instant),
    UntilLock,
}

impl SshGraceGrant {
    pub(crate) fn is_active(&self, now: Instant) -> bool {
        match self {
            Self::Until(until) => *until > now,
            Self::UntilLock => true,
        }
    }
}

enum SshGrantedPolicy {
    Once,
    TimedSecs(u64),
    UntilLock,
}

/// Approval decision delivered by a `PrimaryUser` IPC client for an SSH signing request.
pub(crate) struct SshApprovalDecision {
    pub(crate) approved: bool,
    pub(crate) grace_seconds: u64,
    pub(crate) until_lock: bool,
}

/// Cached non-secret SSH identity metadata derived from unlocked vault SSH key items.
#[derive(Debug, Clone)]
pub(crate) struct CachedSshIdentity {
    pub(crate) item_id: String,
    pub(crate) key_name: String,
    pub(crate) comment: String,
    pub(crate) blob: Vec<u8>,
    pub(crate) grace_key: String,
    pub(crate) is_rsa: bool,
}

/// Per-session cache of parsed SSH public identities keyed by `(session_epoch, summary_fingerprint)`.
#[derive(Debug, Clone)]
pub(crate) struct SshIdentityCache {
    session_epoch: u64,
    summary_fingerprint: Vec<(String, String, Option<String>)>,
    identities: Vec<CachedSshIdentity>,
}

/// Non-secret summary of an SSH identity exposed by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshIdentitySummary {
    pub key_type: String,
    pub fingerprint: String,
    pub comment: String,
    pub public_key: String,
}

struct PendingSshApprovalGuard {
    session_state: Arc<Mutex<SessionGuardState>>,
    request_id: String,
    armed: bool,
}

impl Drop for PendingSshApprovalGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let request_id = std::mem::take(&mut self.request_id);
        if let Ok(mut state) = self.session_state.try_lock() {
            state.pending_ssh_approvals.remove(&request_id);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let session_state = self.session_state.clone();
            handle.spawn(async move {
                session_state
                    .lock()
                    .await
                    .pending_ssh_approvals
                    .remove(&request_id);
            });
        }
    }
}

struct WireReader<'a> {
    buf: &'a [u8],
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let (&byte, rest) = self.buf.split_first()?;
        self.buf = rest;
        Some(byte)
    }

    fn read_u32(&mut self) -> Option<u32> {
        if self.buf.len() < 4 {
            return None;
        }
        let (head, rest) = self.buf.split_at(4);
        self.buf = rest;
        Some(u32::from_be_bytes(head.try_into().ok()?))
    }

    fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.read_u32()?).ok()?;
        if self.buf.len() < len {
            return None;
        }
        let (head, rest) = self.buf.split_at(len);
        self.buf = rest;
        Some(head)
    }

    fn finish(self) -> Option<()> {
        self.buf.is_empty().then_some(())
    }
}

fn push_ssh_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn is_supported_algorithm(alg: &Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::Ed25519
            | Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384
            }
            | Algorithm::Rsa { .. }
    )
}

fn parse_public_key_for_item(
    public_key_str: Option<&str>,
    private_key_str: Option<&str>,
) -> Option<PublicKey> {
    if let Some(raw_pub) = public_key_str.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(pk) = PublicKey::from_openssh(raw_pub) {
            if is_supported_algorithm(&pk.algorithm()) {
                return Some(pk);
            }
        }
    }
    if let Some(raw_priv) = private_key_str.map(str::trim).filter(|s| !s.is_empty()) {
        let pem = Zeroizing::new(raw_priv.to_string());
        if let Ok(sk) = PrivateKey::from_openssh(pem.as_bytes()) {
            let pk = sk.public_key().clone();
            if is_supported_algorithm(&pk.algorithm()) {
                return Some(pk);
            }
        }
    }
    None
}

fn build_ssh_identity_cache(core: &VaultCore, session_epoch: u64) -> Option<SshIdentityCache> {
    let summaries = core.list_items().ok()?;
    let mut ssh_summaries = Vec::new();
    let mut summary_fingerprint = Vec::new();
    for summary in summaries {
        if summary.deleted_date.is_some() || summary.cipher_type != CipherType::SshKey {
            continue;
        }
        summary_fingerprint.push((
            summary.id.clone(),
            summary.name.clone(),
            summary.revision_date.clone(),
        ));
        ssh_summaries.push(summary);
    }

    let mut identities = Vec::with_capacity(ssh_summaries.len());
    for summary in ssh_summaries {
        let Ok(item) = core.get_item(&summary.id) else {
            continue;
        };
        let VaultItemData::SshKey(ssh) = &item.data else {
            continue;
        };
        let Some(pk) =
            parse_public_key_for_item(ssh.public_key.as_deref(), ssh.private_key.as_deref())
        else {
            continue;
        };
        let Ok(blob) = pk.to_bytes() else {
            continue;
        };
        if !can_sign_item_with_flags(ssh.private_key.as_deref(), &blob, SUPPORTED_SIGN_FLAGS) {
            continue;
        }
        let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
        let comment = if !item.name.is_empty() {
            item.name.clone()
        } else {
            pk.comment().to_string()
        };
        let key_name = if !item.name.is_empty() {
            item.name.clone()
        } else if !pk.comment().is_empty() {
            pk.comment().to_string()
        } else {
            fingerprint.clone()
        };
        let grace_key = format!("{}:{fingerprint}", item.id);
        let is_rsa = matches!(pk.algorithm(), Algorithm::Rsa { .. });
        identities.push(CachedSshIdentity {
            item_id: item.id.clone(),
            key_name,
            comment,
            blob,
            grace_key,
            is_rsa,
        });
    }

    Some(SshIdentityCache {
        session_epoch,
        summary_fingerprint,
        identities,
    })
}

fn ensure_ssh_identity_cache<'a>(
    core: &VaultCore,
    state: &'a mut SessionGuardState,
) -> &'a [CachedSshIdentity] {
    let Ok(summaries) = core.list_items() else {
        state.ssh_identity_cache = None;
        return &[];
    };
    let fingerprint: Vec<(String, String, Option<String>)> = summaries
        .into_iter()
        .filter(|s| s.deleted_date.is_none() && s.cipher_type == CipherType::SshKey)
        .map(|s| (s.id, s.name, s.revision_date))
        .collect();

    let cache_valid = state.ssh_identity_cache.as_ref().is_some_and(|cache| {
        cache.session_epoch == state.session_epoch && cache.summary_fingerprint == fingerprint
    });
    if !cache_valid {
        state.ssh_identity_cache = build_ssh_identity_cache(core, state.session_epoch);
    }
    state
        .ssh_identity_cache
        .as_ref()
        .map(|c| c.identities.as_slice())
        .unwrap_or(&[])
}

fn collect_identities_cached(
    core: &VaultCore,
    state: &mut SessionGuardState,
) -> Vec<(Vec<u8>, String)> {
    ensure_ssh_identity_cache(core, state)
        .iter()
        .map(|entry| (entry.blob.clone(), entry.comment.clone()))
        .collect()
}

/// Counts valid, non-deleted SSH keys available while the vault is unlocked using the session cache.
pub(crate) fn count_available_ssh_keys_cached(
    core: &VaultCore,
    state: &mut SessionGuardState,
) -> usize {
    if !core.is_unlocked() {
        return 0;
    }
    ensure_ssh_identity_cache(core, state).len()
}

struct MatchedKeyMeta {
    item_id: String,
    key_name: String,
    grace_key: String,
}

fn serialize_identities_response(identities: Vec<(Vec<u8>, String)>) -> Vec<u8> {
    let mut resp = Vec::new();
    resp.push(SSH_AGENT_IDENTITIES_ANSWER);
    resp.extend_from_slice(&0u32.to_be_bytes());
    let mut count: u32 = 0;
    for (blob, comment) in identities {
        if (count as usize) >= MAX_IDENTITIES_COUNT {
            break;
        }
        let comment_bytes = comment.as_bytes();
        let entry_len = match 8usize
            .checked_add(blob.len())
            .and_then(|n| n.checked_add(comment_bytes.len()))
        {
            Some(n) => n,
            None => continue,
        };
        if resp
            .len()
            .checked_add(entry_len)
            .is_none_or(|total| total > MAX_SSH_AGENT_MSG_LEN)
        {
            break;
        }
        push_ssh_bytes(&mut resp, &blob);
        push_ssh_bytes(&mut resp, comment_bytes);
        count += 1;
    }
    resp[1..5].copy_from_slice(&count.to_be_bytes());
    resp
}

fn validate_rsa_keypair(
    keypair: &ssh_key::private::RsaKeypair,
    flags: u32,
) -> Option<(RsaPrivateKey, HashAlg)> {
    let hash_alg = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
        HashAlg::Sha512
    } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
        HashAlg::Sha256
    } else {
        // Reject legacy SHA-1 `ssh-rsa` signing requests.
        return None;
    };

    // `ssh-key` 0.7+ passes `[p, q]` properly in `TryFrom<&RsaKeypair> for rsa::PrivateKey`.
    let rsa_key = RsaPrivateKey::try_from(keypair).ok()?;
    let bits = rsa_key.size().saturating_mul(8);
    if !(MIN_RSA_KEY_BITS..=MAX_RSA_KEY_BITS).contains(&bits) {
        return None;
    }
    Some((rsa_key, hash_alg))
}

fn can_sign_item_with_flags(private_key_str: Option<&str>, target_blob: &[u8], flags: u32) -> bool {
    let Some(raw_priv) = private_key_str.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let pem = Zeroizing::new(raw_priv.to_string());
    let Ok(private_key) = PrivateKey::from_openssh(pem.as_bytes()) else {
        return false;
    };
    if private_key.is_encrypted() {
        return false;
    }
    if private_key.public_key().to_bytes().ok().as_deref() != Some(target_blob) {
        return false;
    }
    match private_key.key_data() {
        KeypairData::Ed25519(_) => true,
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 { .. } | EcdsaKeypair::NistP384 { .. }) => true,
        KeypairData::Rsa(kp) => validate_rsa_keypair(kp, flags).is_some(),
        _ => false,
    }
}

fn find_matching_key_meta_cached(
    core: &VaultCore,
    state: &mut SessionGuardState,
    target_blob: &[u8],
    flags: u32,
) -> Option<MatchedKeyMeta> {
    let entries = ensure_ssh_identity_cache(core, state);
    for entry in entries {
        if entry.blob != target_blob {
            continue;
        }
        // Reject legacy SHA-1 `ssh-rsa` signing requests (RSA requires RSA-SHA2 flags).
        if entry.is_rsa && (flags & SUPPORTED_SIGN_FLAGS) == 0 {
            continue;
        }
        return Some(MatchedKeyMeta {
            item_id: entry.item_id.clone(),
            key_name: entry.key_name.clone(),
            grace_key: entry.grace_key.clone(),
        });
    }
    None
}

fn sanitize_hint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(MAX_HINT_LEN)
        .collect();
    let cleaned = cleaned.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

/// Safely extracts a human-readable context hint from an OpenSSH `SSHSIG` or
/// `SSH_MSG_USERAUTH_REQUEST` signing payload without failing on arbitrary blobs.
fn extract_host_hint(data: &[u8]) -> String {
    if let Some(rest) = data.strip_prefix(SSHSIG_MAGIC) {
        let mut cur = WireReader::new(rest);
        if let Some(ns_bytes) = cur.read_bytes() {
            if let Ok(ns) = std::str::from_utf8(ns_bytes) {
                if let Some(clean) = sanitize_hint(ns) {
                    return format!("sshsig:{clean}");
                }
            }
        }
    }

    let mut cur = WireReader::new(data);
    if cur.read_bytes().is_some() && cur.read_u8() == Some(SSH_MSG_USERAUTH_REQUEST) {
        let user = cur.read_bytes().and_then(|b| std::str::from_utf8(b).ok());
        let service = cur.read_bytes();
        let method = cur.read_bytes();
        let has_sig = cur.read_u8();
        if service == Some(b"ssh-connection")
            && method.is_some_and(|m| m.starts_with(b"publickey"))
            && has_sig == Some(1)
        {
            if let Some(clean) = user.and_then(sanitize_hint) {
                return format!("user:{clean}");
            }
        }
    }

    "unknown".to_string()
}

fn sign_rsa_with_flags(
    keypair: &ssh_key::private::RsaKeypair,
    data: &[u8],
    flags: u32,
) -> Option<Signature> {
    let (rsa_key, hash_alg) = validate_rsa_keypair(keypair, flags)?;
    let sig_bytes = match hash_alg {
        HashAlg::Sha512 => pkcs1v15::SigningKey::<Sha512>::new(rsa_key)
            .try_sign(data)
            .ok()?
            .to_vec(),
        HashAlg::Sha256 => pkcs1v15::SigningKey::<Sha256>::new(rsa_key)
            .try_sign(data)
            .ok()?
            .to_vec(),
        _ => return None,
    };
    Signature::new(
        Algorithm::Rsa {
            hash: Some(hash_alg),
        },
        sig_bytes,
    )
    .ok()
}

fn sign_with_private_key(pem: &Zeroizing<String>, data: &[u8], flags: u32) -> Option<Vec<u8>> {
    if flags & !SUPPORTED_SIGN_FLAGS != 0 {
        return None;
    }
    let private_key = PrivateKey::from_openssh(pem.as_bytes()).ok()?;
    if private_key.is_encrypted() {
        return None;
    }
    let signature = match private_key.key_data() {
        KeypairData::Ed25519(kp) => kp.try_sign(data).ok()?,
        KeypairData::Ecdsa(
            ec @ (EcdsaKeypair::NistP256 { .. } | EcdsaKeypair::NistP384 { .. }),
        ) => ec.try_sign(data).ok()?,
        KeypairData::Rsa(kp) => sign_rsa_with_flags(kp, data, flags)?,
        _ => return None,
    };
    Vec::try_from(signature).ok()
}

async fn read_message(
    stream: &mut LocalStream,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<Option<Vec<u8>>, AgentError> {
    let mut len_buf = [0u8; 4];
    tokio::select! {
        _ = shutdown_rx.changed() => return Ok(None),
        res = stream.read(&mut len_buf[..1]) => match res {
            Ok(0) => return Ok(None),
            Ok(1) => {}
            Ok(_) => unreachable!("single-byte slice read cannot exceed 1"),
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(AgentError::Io(err)),
        }
    }

    let read_rest = async {
        match stream.read_exact(&mut len_buf[1..]).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(AgentError::Io(err)),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_SSH_AGENT_MSG_LEN {
            return Err(AgentError::InvalidFrame(format!(
                "invalid SSH agent message length {len}"
            )));
        }
        let mut payload = vec![0u8; len];
        match stream.read_exact(&mut payload).await {
            Ok(_) => Ok(Some(payload)),
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
            Err(err) => Err(AgentError::Io(err)),
        }
    };

    read_message_after_first_byte(read_rest, shutdown_rx, SSH_READ_TIMEOUT).await
}

async fn read_message_after_first_byte<F>(
    read_rest: F,
    shutdown_rx: &mut watch::Receiver<bool>,
    timeout_duration: Duration,
) -> Result<Option<Vec<u8>>, AgentError>
where
    F: std::future::Future<Output = Result<Option<Vec<u8>>, AgentError>>,
{
    tokio::select! {
        _ = shutdown_rx.changed() => Ok(None),
        timed = tokio::time::timeout(timeout_duration, read_rest) => match timed {
            Ok(res) => res,
            Err(_) => Err(AgentError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out reading SSH agent message",
            ))),
        }
    }
}

const SSH_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SSH_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

async fn write_message(stream: &mut LocalStream, payload: &[u8]) -> Result<(), AgentError> {
    let len = (payload.len() as u32).to_be_bytes();
    let write_fut = async {
        stream.write_all(&len).await?;
        stream.write_all(payload).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    };
    match tokio::time::timeout(SSH_WRITE_TIMEOUT, write_fut).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(AgentError::Io(err)),
        Err(_) => Err(AgentError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out writing SSH agent response",
        ))),
    }
}

async fn write_failure(stream: &mut LocalStream) -> Result<(), AgentError> {
    write_message(stream, &[SSH_AGENT_FAILURE]).await
}

/// Serves a single authenticated OpenSSH agent connection until EOF or shutdown.
fn maybe_emit_ssh_unlock_request(
    state: &mut SessionGuardState,
    events_tx: &broadcast::Sender<AgentEvent>,
    reason: &str,
) -> bool {
    if state.primary_subscribers == 0 {
        return false;
    }
    let should_emit = state
        .last_ssh_unlock_request
        .is_none_or(|last| last.elapsed() >= SSH_UNLOCK_REQUEST_DEBOUNCE);
    if should_emit {
        state.last_ssh_unlock_request = Some(Instant::now());
        let _ = events_tx.send(AgentEvent::DesktopUnlockRequested {
            reason: reason.to_string(),
        });
    }
    true
}

async fn await_vault_unlock_for_ssh(
    stream: &mut LocalStream,
    events_rx: &mut broadcast::Receiver<AgentEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> Result<bool, bool> {
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    let mut probe = [0u8; 1];

    loop {
        tokio::select! {
            ev = events_rx.recv() => match ev {
                Ok(AgentEvent::Unlocked) => return Ok(true),
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return Ok(false),
            },
            read_res = stream.read(&mut probe) => match read_res {
                Ok(0) | Err(_) | Ok(_) => return Err(true),
            },
            _ = &mut deadline => return Ok(false),
            _ = shutdown_rx.changed() => return Err(true),
        }
    }
}

pub(crate) async fn handle_ssh_connection(
    mut stream: LocalStream,
    core: Arc<Mutex<VaultCore>>,
    session_state: Arc<Mutex<SessionGuardState>>,
    events_tx: broadcast::Sender<AgentEvent>,
    approval_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), AgentError> {
    loop {
        if *shutdown_rx.borrow_and_update() {
            return Ok(());
        }
        let Some(msg) = read_message(&mut stream, shutdown_rx).await? else {
            return Ok(());
        };
        let Some((&msg_type, body)) = msg.split_first() else {
            write_failure(&mut stream).await?;
            continue;
        };

        match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                if !body.is_empty() {
                    write_failure(&mut stream).await?;
                    continue;
                }
                let (mut identities, newly_locked, wait_rx) = {
                    let mut guard = core.lock().await;
                    let newly_locked = guard.check_idle_timeout();
                    let mut state = session_state.lock().await;
                    if newly_locked {
                        state.reset_on_lock();
                    }
                    state.sync_activity(guard.activity_state());
                    if !newly_locked && guard.is_unlocked() {
                        (collect_identities_cached(&guard, &mut state), false, None)
                    } else {
                        let has_account = guard.active_account_id().is_some();
                        let rx = (state.primary_subscribers > 0 && has_account)
                            .then(|| events_tx.subscribe());
                        let has_primary = maybe_emit_ssh_unlock_request(
                            &mut state,
                            &events_tx,
                            "SSH agent requested vault unlock",
                        );
                        (
                            Vec::new(),
                            newly_locked,
                            if has_primary && has_account { rx } else { None },
                        )
                    }
                };
                if newly_locked {
                    let _ = events_tx.send(AgentEvent::Locked);
                }

                if let Some(mut rx) = wait_rx {
                    match await_vault_unlock_for_ssh(
                        &mut stream,
                        &mut rx,
                        shutdown_rx,
                        approval_timeout,
                    )
                    .await
                    {
                        Ok(true) => {
                            let (ids, relocked) = {
                                let mut guard = core.lock().await;
                                let relocked = guard.check_idle_timeout();
                                let mut state = session_state.lock().await;
                                if relocked {
                                    state.reset_on_lock();
                                    state.sync_activity(guard.activity_state());
                                    (Vec::new(), true)
                                } else {
                                    state.sync_activity(guard.activity_state());
                                    if guard.is_unlocked() {
                                        (collect_identities_cached(&guard, &mut state), false)
                                    } else {
                                        (Vec::new(), false)
                                    }
                                }
                            };
                            if relocked {
                                let _ = events_tx.send(AgentEvent::Locked);
                            }
                            identities = ids;
                        }
                        Ok(false) => {}
                        Err(true) => return Ok(()),
                        Err(false) => {}
                    }
                }

                let resp = serialize_identities_response(identities);
                write_message(&mut stream, &resp).await?;
            }
            SSH_AGENTC_SIGN_REQUEST => {
                let mut cur = WireReader::new(body);
                let (Some(key_blob), Some(data), Some(flags), Some(())) = (
                    cur.read_bytes(),
                    cur.read_bytes(),
                    cur.read_u32(),
                    cur.finish(),
                ) else {
                    write_failure(&mut stream).await?;
                    continue;
                };
                if flags & !SUPPORTED_SIGN_FLAGS != 0 {
                    write_failure(&mut stream).await?;
                    continue;
                }

                // Preserve global lock ordering (`core` -> `session_state`) and capture
                // `session_epoch` alongside grace-cache lookup and pre-approval key validation.
                let (meta_grace_epoch, newly_locked) = {
                    let mut guard = core.lock().await;
                    let newly_locked = guard.check_idle_timeout();
                    let mut state = session_state.lock().await;
                    if newly_locked {
                        state.reset_on_lock();
                        state.sync_activity(guard.activity_state());
                        maybe_emit_ssh_unlock_request(
                            &mut state,
                            &events_tx,
                            "SSH agent signing requires unlocking the vault",
                        );
                        (None, true)
                    } else if !guard.is_unlocked() {
                        state.sync_activity(guard.activity_state());
                        maybe_emit_ssh_unlock_request(
                            &mut state,
                            &events_tx,
                            "SSH agent signing requires unlocking the vault",
                        );
                        (None, false)
                    } else {
                        state.sync_activity(guard.activity_state());
                        let meta =
                            find_matching_key_meta_cached(&guard, &mut state, key_blob, flags);
                        let now = Instant::now();
                        state
                            .ssh_grace_grants
                            .retain(|_, grant| grant.is_active(now));
                        let epoch = state.session_epoch;
                        let grace_ok = meta.as_ref().is_some_and(|m| {
                            state
                                .ssh_grace_grants
                                .get(&m.grace_key)
                                .is_some_and(|grant| grant.is_active(now))
                        });
                        (meta.map(|m| (m, grace_ok, epoch)), false)
                    }
                };
                if newly_locked {
                    let _ = events_tx.send(AgentEvent::Locked);
                }
                let Some((meta, approved_via_grace, captured_epoch)) = meta_grace_epoch else {
                    write_failure(&mut stream).await?;
                    continue;
                };

                let granted_policy = if approved_via_grace {
                    SshGrantedPolicy::Once
                } else {
                    let host = extract_host_hint(data);
                    match await_ssh_approval(
                        &mut stream,
                        &session_state,
                        &events_tx,
                        shutdown_rx,
                        approval_timeout,
                        captured_epoch,
                        &meta.key_name,
                        &host,
                    )
                    .await
                    {
                        Ok(policy) => policy,
                        Err(close_conn) => {
                            let _ = write_failure(&mut stream).await;
                            if close_conn {
                                return Ok(());
                            }
                            continue;
                        }
                    }
                };

                // Re-acquire `core` before `session_state`, verify `session_epoch` is unchanged,
                // re-verify unlocked state & key match, and copy private key strictly inside `Zeroizing`.
                let (pem_opt, newly_locked) = {
                    let mut guard = core.lock().await;
                    let newly_locked = guard.check_idle_timeout();
                    let mut state = session_state.lock().await;
                    if newly_locked {
                        state.reset_on_lock();
                        state.sync_activity(guard.activity_state());
                        (None, true)
                    } else if !guard.is_unlocked() || state.session_epoch != captured_epoch {
                        state.sync_activity(guard.activity_state());
                        (None, false)
                    } else {
                        state.sync_activity(guard.activity_state());
                        let pem = guard.get_item(&meta.item_id).ok().and_then(|item| {
                            if item.deleted_date.is_some() {
                                return None;
                            }
                            let VaultItemData::SshKey(ssh) = &item.data else {
                                return None;
                            };
                            let pk = parse_public_key_for_item(
                                ssh.public_key.as_deref(),
                                ssh.private_key.as_deref(),
                            )?;
                            if pk.to_bytes().ok()?.as_slice() != key_blob {
                                return None;
                            }
                            let fp = pk.fingerprint(HashAlg::Sha256).to_string();
                            if format!("{}:{fp}", item.id) != meta.grace_key {
                                return None;
                            }
                            ssh.private_key
                                .as_deref()
                                .map(|raw| Zeroizing::new(raw.to_string()))
                        });
                        (pem, false)
                    }
                };
                if newly_locked {
                    let _ = events_tx.send(AgentEvent::Locked);
                }
                let Some(pem) = pem_opt else {
                    write_failure(&mut stream).await?;
                    continue;
                };

                // Offload OpenSSH PEM parsing and cryptographic signing (especially RSA)
                // to Tokio's blocking pool so async worker threads are never stalled.
                let data_owned = data.to_vec();
                let sig_blob = tokio::task::spawn_blocking(move || {
                    sign_with_private_key(&pem, &data_owned, flags)
                })
                .await
                .ok()
                .flatten();
                let Some(sig_blob) = sig_blob else {
                    write_failure(&mut stream).await?;
                    continue;
                };

                // Record grace expiry only after signing succeeds and only if the vault stayed
                // unlocked in the exact same `session_epoch`.
                let (session_valid, newly_locked) = {
                    let mut guard = core.lock().await;
                    let newly_locked = guard.check_idle_timeout();
                    let mut state = session_state.lock().await;
                    if newly_locked {
                        state.reset_on_lock();
                        state.sync_activity(guard.activity_state());
                        (false, true)
                    } else if !guard.is_unlocked() || state.session_epoch != captured_epoch {
                        state.sync_activity(guard.activity_state());
                        (false, false)
                    } else {
                        state.sync_activity(guard.activity_state());
                        match granted_policy {
                            SshGrantedPolicy::UntilLock => {
                                state
                                    .ssh_grace_grants
                                    .insert(meta.grace_key.clone(), SshGraceGrant::UntilLock);
                            }
                            SshGrantedPolicy::TimedSecs(secs) => {
                                let bounded = Duration::from_secs(secs.min(MAX_SSH_GRACE_SECS));
                                if let Some(expires_at) = Instant::now().checked_add(bounded) {
                                    state.ssh_grace_grants.insert(
                                        meta.grace_key.clone(),
                                        SshGraceGrant::Until(expires_at),
                                    );
                                }
                            }
                            SshGrantedPolicy::Once => {}
                        }
                        (true, false)
                    }
                };
                if newly_locked {
                    let _ = events_tx.send(AgentEvent::Locked);
                }
                if !session_valid {
                    write_failure(&mut stream).await?;
                    continue;
                }

                let mut resp = Vec::with_capacity(5 + sig_blob.len());
                resp.push(SSH_AGENT_SIGN_RESPONSE);
                push_ssh_bytes(&mut resp, &sig_blob);
                write_message(&mut stream, &resp).await?;
            }
            // Reject all mutating and unsupported agent operations.
            _ => {
                write_failure(&mut stream).await?;
            }
        }
    }
}

/// Waits for a `PrimaryUser` approval decision.
/// Returns `Ok(SshGrantedPolicy)` on approval, or `Err(close_connection)` on failure.
#[allow(clippy::too_many_arguments)]
async fn await_ssh_approval(
    stream: &mut LocalStream,
    session_state: &Arc<Mutex<SessionGuardState>>,
    events_tx: &broadcast::Sender<AgentEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
    approval_timeout: Duration,
    captured_epoch: u64,
    key_name: &str,
    host: &str,
) -> Result<SshGrantedPolicy, bool> {
    let (tx, mut rx) = oneshot::channel();
    let request_id = {
        let mut state = session_state.lock().await;
        if state.session_epoch != captured_epoch {
            return Err(false);
        }
        if state.primary_subscribers == 0 {
            return Err(false);
        }
        if state.pending_ssh_approvals.len() >= MAX_PENDING_SSH_APPROVALS {
            return Err(false);
        }
        state.next_ssh_request_id = state.next_ssh_request_id.wrapping_add(1);
        let id = format!("ssh-sign-{}", state.next_ssh_request_id);
        state.pending_ssh_approvals.insert(id.clone(), tx);
        let _ = events_tx.send(AgentEvent::SshApprovalRequested {
            request_id: id.clone(),
            key_name: key_name.to_string(),
            host: host.to_string(),
        });
        id
    };

    let mut guard = PendingSshApprovalGuard {
        session_state: session_state.clone(),
        request_id: request_id.clone(),
        armed: true,
    };
    let mut probe = [0u8; 1];

    tokio::select! {
        res = &mut rx => {
            guard.armed = false;
            match res {
                Ok(SshApprovalDecision {
                    approved: true,
                    until_lock: true,
                    ..
                }) => Ok(SshGrantedPolicy::UntilLock),
                Ok(SshApprovalDecision {
                    approved: true,
                    grace_seconds,
                    until_lock: false,
                }) if grace_seconds > 0 => Ok(SshGrantedPolicy::TimedSecs(grace_seconds)),
                Ok(SshApprovalDecision { approved: true, .. }) => Ok(SshGrantedPolicy::Once),
                Ok(SshApprovalDecision { approved: false, .. }) | Err(_) => Err(false),
            }
        }
        read_res = stream.read(&mut probe) => {
            session_state.lock().await.pending_ssh_approvals.remove(&request_id);
            guard.armed = false;
            match read_res {
                Ok(0) | Err(_) => Err(true),
                Ok(_) => Err(true),
            }
        }
        _ = tokio::time::sleep(approval_timeout) => {
            session_state.lock().await.pending_ssh_approvals.remove(&request_id);
            guard.armed = false;
            Err(false)
        }
        _ = shutdown_rx.changed() => {
            session_state.lock().await.pending_ssh_approvals.remove(&request_id);
            guard.armed = false;
            Err(true)
        }
    }
}

/// Queries a running local SSH agent endpoint using `SSH_AGENTC_REQUEST_IDENTITIES`.
pub async fn list_identities(path: &Path) -> Result<Vec<SshIdentitySummary>, AgentError> {
    let mut stream = ssh_transport::connect(path).await?;
    write_message(&mut stream, &[SSH_AGENTC_REQUEST_IDENTITIES]).await?;

    let buf = tokio::time::timeout(SSH_READ_TIMEOUT, async {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_SSH_AGENT_MSG_LEN {
            return Err(AgentError::InvalidFrame(format!(
                "invalid SSH agent response length {len}"
            )));
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        Ok::<Vec<u8>, AgentError>(buf)
    })
    .await
    .map_err(|_| {
        AgentError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out reading SSH agent identities response",
        ))
    })??;

    let Some((&msg_type, body)) = buf.split_first() else {
        return Err(AgentError::InvalidFrame(
            "empty SSH agent identities response".into(),
        ));
    };
    if msg_type != SSH_AGENT_IDENTITIES_ANSWER {
        return Err(AgentError::Remote {
            code: "SSH_AGENT_FAILURE".to_string(),
            message: format!("unexpected SSH agent response type {msg_type}"),
        });
    }

    let mut cur = WireReader::new(body);
    let count = usize::try_from(
        cur.read_u32()
            .ok_or_else(|| AgentError::InvalidFrame("missing identity count".into()))?,
    )
    .map_err(|_| AgentError::InvalidFrame("identity count overflow".into()))?;
    if count > MAX_IDENTITIES_COUNT {
        return Err(AgentError::InvalidFrame(format!(
            "SSH agent returned too many identities ({count})"
        )));
    }

    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let blob = cur
            .read_bytes()
            .ok_or_else(|| AgentError::InvalidFrame("truncated identity blob".into()))?;
        let comment_bytes = cur
            .read_bytes()
            .ok_or_else(|| AgentError::InvalidFrame("truncated identity comment".into()))?;
        let comment = String::from_utf8_lossy(comment_bytes).into_owned();
        let pk = PublicKey::from_bytes(blob)
            .map_err(|err| AgentError::InvalidFrame(format!("invalid public key blob: {err}")))?;
        let public_key = pk.to_openssh().map_err(|err| {
            AgentError::InvalidFrame(format!("failed to format public key: {err}"))
        })?;
        out.push(SshIdentitySummary {
            key_type: pk.algorithm().to_string(),
            fingerprint: pk.fingerprint(HashAlg::Sha256).to_string(),
            comment,
            public_key,
        });
    }
    cur.finish()
        .ok_or_else(|| AgentError::InvalidFrame("trailing bytes in identities response".into()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_host_hint_prefixes_user_and_sshsig() {
        let mut userauth = Vec::new();
        push_ssh_bytes(&mut userauth, b"session-id");
        userauth.push(SSH_MSG_USERAUTH_REQUEST);
        push_ssh_bytes(&mut userauth, b"alice");
        push_ssh_bytes(&mut userauth, b"ssh-connection");
        push_ssh_bytes(&mut userauth, b"publickey");
        userauth.push(1);
        assert_eq!(extract_host_hint(&userauth), "user:alice");

        let mut sshsig = SSHSIG_MAGIC.to_vec();
        push_ssh_bytes(&mut sshsig, b"git");
        assert_eq!(extract_host_hint(&sshsig), "sshsig:git");

        assert_eq!(extract_host_hint(b"arbitrary-bytes"), "unknown");
    }

    #[test]
    fn test_serialize_identities_response_enforces_count_and_size_caps() {
        let many: Vec<(Vec<u8>, String)> = (0..1100)
            .map(|i| (vec![1u8; 8], format!("k-{i}")))
            .collect();
        let resp = serialize_identities_response(many);
        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let count = u32::from_be_bytes(resp[1..5].try_into().unwrap()) as usize;
        assert_eq!(count, MAX_IDENTITIES_COUNT);
        assert!(resp.len() <= MAX_SSH_AGENT_MSG_LEN);

        let oversized: Vec<(Vec<u8>, String)> = (0..10)
            .map(|_| (vec![2u8; 64 * 1024], "big".to_string()))
            .collect();
        let resp = serialize_identities_response(oversized);
        let count = u32::from_be_bytes(resp[1..5].try_into().unwrap()) as usize;
        assert!(count < 4);
        assert!(resp.len() <= MAX_SSH_AGENT_MSG_LEN);
    }

    #[test]
    fn test_session_epoch_increments_on_lock() {
        let mut state = SessionGuardState::default();
        assert_eq!(state.session_epoch, 0);
        let (tx, _rx) = oneshot::channel();
        state.pending_ssh_approvals.insert("ssh-sign-1".into(), tx);
        state.ssh_grace_grants.insert(
            "k-timed".into(),
            SshGraceGrant::Until(Instant::now() + Duration::from_secs(30)),
        );
        state
            .ssh_grace_grants
            .insert("k-until-lock".into(), SshGraceGrant::UntilLock);
        state.reset_on_lock();
        assert_eq!(state.session_epoch, 1);
        assert!(state.pending_ssh_approvals.is_empty());
        assert!(state.ssh_grace_grants.is_empty());
    }

    #[tokio::test]
    async fn test_read_message_after_first_byte_times_out() {
        let (_tx, mut shutdown_rx) = watch::channel(false);
        let err = read_message_after_first_byte(
            std::future::pending(),
            &mut shutdown_rx,
            Duration::from_millis(40),
        )
        .await
        .expect_err("stalled SSH body must time out");
        match err {
            AgentError::Io(io_err) => assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected TimedOut, got {other:?}"),
        }
    }
}
