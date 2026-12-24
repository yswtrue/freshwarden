use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fw_core::{CipherType, VaultCore, VaultItemData};
use rsa::pkcs1v15;
use rsa::signature::{SignatureEncoding as _, Signer as _};
use rsa::traits::PublicKeyParts as _;
use rsa::{BigUint, RsaPrivateKey};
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
const MAX_PENDING_SSH_APPROVALS: usize = 16;
const MAX_SSH_GRACE_SECS: u64 = 3600;
const MAX_HINT_LEN: usize = 128;

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";

/// Approval decision delivered by a `PrimaryUser` IPC client for an SSH signing request.
pub(crate) struct SshApprovalDecision {
    pub(crate) approved: bool,
    pub(crate) grace_seconds: u64,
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

fn collect_identities(core: &VaultCore) -> Vec<(Vec<u8>, String)> {
    let Ok(summaries) = core.list_items() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for summary in summaries {
        if summary.deleted_date.is_some() || summary.cipher_type != CipherType::SshKey {
            continue;
        }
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
        let comment = if !item.name.is_empty() {
            item.name.clone()
        } else {
            pk.comment().to_string()
        };
        out.push((blob, comment));
    }
    out
}

/// Counts valid, non-deleted SSH keys available while the vault is unlocked.
pub(crate) fn count_available_ssh_keys(core: &VaultCore) -> usize {
    if !core.is_unlocked() {
        return 0;
    }
    collect_identities(core).len()
}

struct MatchedKeyMeta {
    item_id: String,
    key_name: String,
    grace_key: String,
}

fn find_matching_key_meta(core: &VaultCore, target_blob: &[u8]) -> Option<MatchedKeyMeta> {
    let summaries = core.list_items().ok()?;
    for summary in summaries {
        if summary.deleted_date.is_some() || summary.cipher_type != CipherType::SshKey {
            continue;
        }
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
        if blob == target_blob {
            let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
            let key_name = if !item.name.is_empty() {
                item.name.clone()
            } else if !pk.comment().is_empty() {
                pk.comment().to_string()
            } else {
                fingerprint.clone()
            };
            let grace_key = format!("{}:{fingerprint}", item.id);
            return Some(MatchedKeyMeta {
                item_id: item.id.clone(),
                key_name,
                grace_key,
            });
        }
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
                return clean;
            }
        }
    }

    "unknown".to_string()
}

fn positive_biguint(mpint: &ssh_key::Mpint) -> Option<BigUint> {
    let bytes = mpint.as_positive_bytes()?;
    (!bytes.is_empty()).then(|| BigUint::from_bytes_be(bytes))
}

fn sign_rsa_with_flags(
    keypair: &ssh_key::private::RsaKeypair,
    data: &[u8],
    flags: u32,
) -> Option<Signature> {
    // Construct `rsa::RsaPrivateKey` directly with `[p, q]` instead of calling
    // `ssh_key::private::RsaKeypair`'s `Signer` impl because `ssh-key 0.6.7`
    // passes `[p, p]` in its `TryFrom<&RsaKeypair>` conversion.
    let n = positive_biguint(&keypair.public.n)?;
    let e = positive_biguint(&keypair.public.e)?;
    let d = positive_biguint(&keypair.private.d)?;
    let p = positive_biguint(&keypair.private.p)?;
    let q = positive_biguint(&keypair.private.q)?;
    let rsa_key = RsaPrivateKey::from_components(n, e, d, vec![p, q]).ok()?;
    if rsa_key.size().saturating_mul(8) < 2048 {
        return None;
    }
    rsa_key.validate().ok()?;

    if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
        let sig = pkcs1v15::SigningKey::<Sha512>::new(rsa_key)
            .try_sign(data)
            .ok()?;
        Signature::new(
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            sig.to_vec(),
        )
        .ok()
    } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
        let sig = pkcs1v15::SigningKey::<Sha256>::new(rsa_key)
            .try_sign(data)
            .ok()?;
        Signature::new(
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            sig.to_vec(),
        )
        .ok()
    } else {
        // Reject legacy SHA-1 `ssh-rsa` signing requests.
        None
    }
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
        res = stream.read_exact(&mut len_buf) => match res {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(AgentError::Io(err)),
        }
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_SSH_AGENT_MSG_LEN {
        return Err(AgentError::InvalidFrame(format!(
            "invalid SSH agent message length {len}"
        )));
    }

    let mut payload = vec![0u8; len];
    tokio::select! {
        _ = shutdown_rx.changed() => Ok(None),
        res = stream.read_exact(&mut payload) => match res {
            Ok(_) => Ok(Some(payload)),
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
            Err(err) => Err(AgentError::Io(err)),
        }
    }
}

async fn write_message(stream: &mut LocalStream, payload: &[u8]) -> Result<(), AgentError> {
    let len = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_failure(stream: &mut LocalStream) -> Result<(), AgentError> {
    write_message(stream, &[SSH_AGENT_FAILURE]).await
}

/// Serves a single authenticated OpenSSH agent connection until EOF or shutdown.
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
                let (identities, newly_locked) = {
                    let mut guard = core.lock().await;
                    let newly_locked = guard.check_idle_timeout();
                    if newly_locked {
                        session_state.lock().await.reset_on_lock();
                    }
                    let ids = if newly_locked || !guard.is_unlocked() {
                        Vec::new()
                    } else {
                        collect_identities(&guard)
                    };
                    (ids, newly_locked)
                };
                if newly_locked {
                    let _ = events_tx.send(AgentEvent::Locked);
                }

                let mut resp = Vec::new();
                resp.push(SSH_AGENT_IDENTITIES_ANSWER);
                resp.extend_from_slice(&(identities.len() as u32).to_be_bytes());
                for (blob, comment) in identities {
                    push_ssh_bytes(&mut resp, &blob);
                    push_ssh_bytes(&mut resp, comment.as_bytes());
                }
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

                let (meta_and_grace, newly_locked) = {
                    let mut guard = core.lock().await;
                    let newly_locked = guard.check_idle_timeout();
                    if newly_locked {
                        session_state.lock().await.reset_on_lock();
                        (None, true)
                    } else if !guard.is_unlocked() {
                        (None, false)
                    } else {
                        let meta = find_matching_key_meta(&guard, key_blob);
                        let grace_ok = meta.as_ref().is_some_and(|m| {
                            let mut state = match session_state.try_lock() {
                                Ok(s) => s,
                                Err(_) => return false,
                            };
                            let now = Instant::now();
                            state.ssh_grace_until.retain(|_, until| *until > now);
                            state
                                .ssh_grace_until
                                .get(&m.grace_key)
                                .is_some_and(|until| *until > now)
                        });
                        (meta.map(|m| (m, grace_ok)), false)
                    }
                };
                if newly_locked {
                    let _ = events_tx.send(AgentEvent::Locked);
                }
                let Some((meta, mut approved_via_grace)) = meta_and_grace else {
                    write_failure(&mut stream).await?;
                    continue;
                };

                if !approved_via_grace {
                    let now = Instant::now();
                    let mut state = session_state.lock().await;
                    state.ssh_grace_until.retain(|_, until| *until > now);
                    approved_via_grace = state
                        .ssh_grace_until
                        .get(&meta.grace_key)
                        .is_some_and(|until| *until > now);
                }

                let grant_grace_secs = if approved_via_grace {
                    0
                } else {
                    let host = extract_host_hint(data);
                    match await_ssh_approval(
                        &mut stream,
                        &session_state,
                        &events_tx,
                        shutdown_rx,
                        approval_timeout,
                        &meta.key_name,
                        &host,
                    )
                    .await
                    {
                        Ok(secs) => secs,
                        Err(close_conn) => {
                            let _ = write_failure(&mut stream).await;
                            if close_conn {
                                return Ok(());
                            }
                            continue;
                        }
                    }
                };

                // Re-acquire `core` before `session_state` to preserve global lock ordering,
                // re-verify unlocked state & key match, record grace expiry if requested,
                // and copy private key material strictly inside `Zeroizing`.
                let (pem_opt, newly_locked) = {
                    let mut guard = core.lock().await;
                    let newly_locked = guard.check_idle_timeout();
                    if newly_locked {
                        session_state.lock().await.reset_on_lock();
                        (None, true)
                    } else if !guard.is_unlocked() {
                        (None, false)
                    } else {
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
                        if pem.is_some() && grant_grace_secs > 0 {
                            let bounded =
                                Duration::from_secs(grant_grace_secs.min(MAX_SSH_GRACE_SECS));
                            if let Some(expires_at) = Instant::now().checked_add(bounded) {
                                session_state
                                    .lock()
                                    .await
                                    .ssh_grace_until
                                    .insert(meta.grace_key.clone(), expires_at);
                            }
                        }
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

                let Some(sig_blob) = sign_with_private_key(&pem, data, flags) else {
                    write_failure(&mut stream).await?;
                    continue;
                };
                drop(pem);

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
/// Returns `Ok(grace_seconds)` on approval, or `Err(close_connection)` on failure.
async fn await_ssh_approval(
    stream: &mut LocalStream,
    session_state: &Arc<Mutex<SessionGuardState>>,
    events_tx: &broadcast::Sender<AgentEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
    approval_timeout: Duration,
    key_name: &str,
    host: &str,
) -> Result<u64, bool> {
    let (tx, mut rx) = oneshot::channel();
    let request_id = {
        let mut state = session_state.lock().await;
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
                Ok(SshApprovalDecision { approved: true, grace_seconds }) => Ok(grace_seconds),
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
