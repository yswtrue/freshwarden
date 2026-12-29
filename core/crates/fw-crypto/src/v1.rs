use std::{
    io::{self, Cursor},
    pin::Pin,
    str::FromStr,
    sync::{Arc, Mutex},
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use bitwarden_crypto::{
    key_slot_ids, BitwardenLegacyKeyBytes, EncString, KeyDecryptable, KeyEncryptable, KeyStore,
    MasterKey as BwMasterKey, OctetStreamBytes, Pkcs8PrivateKeyBytes, PrivateKey,
    StreamingAttachmentDecryptor, StreamingAttachmentEncryptor, SymmetricCryptoKey,
    SymmetricKeyAlgorithm, UnsignedSharedKey,
};
use bitwarden_crypto_primitives::hmac::{HashAlg, Hmac};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

use crate::{
    error::CryptoError,
    kdf::{self, KdfConfig},
    router,
    types::{
        CipherKey, DecryptContext, DecryptedPayload, EncryptContext, EncryptedBlob,
        EncryptionProfile, MasterKey, OrgKey, SignatureStatus, UserKey, VerifyingKeyHandle,
    },
    v2,
};

const V1_SYMMETRIC_KEY_LEN: usize = 64;
const V1_ENC_KEY_LEN: usize = 32;
const V1_ATTACHMENT_DISCRIMINATOR: u8 = 0x02;
const V1_ATTACHMENT_IV_LEN: usize = 16;
const V1_ATTACHMENT_MAC_LEN: usize = 32;
const V1_ATTACHMENT_HEADER_LEN: usize = 1 + V1_ATTACHMENT_IV_LEN + V1_ATTACHMENT_MAC_LEN;

key_slot_ids! {
    #[symmetric]
    pub(crate) enum AttachmentSymmSlot {
        #[local]
        Local(LocalId),
    }

    #[private]
    pub(crate) enum AttachmentPrivateSlot {
        #[local]
        Local(LocalId),
    }

    #[signing]
    pub(crate) enum AttachmentSigningSlot {
        #[local]
        Local(LocalId),
    }

    pub(crate) AttachmentIds => AttachmentSymmSlot, AttachmentPrivateSlot, AttachmentSigningSlot;
}
pub(crate) use AttachmentIds as KeyStoreIds;

/// Abstract cryptographic engine isolating `fw-core` from `bitwarden-crypto`.
pub trait CryptoEngine: Send + Sync {
    fn derive_master_key(
        &self,
        email: &str,
        password: &str,
        kdf: &KdfConfig,
    ) -> Result<MasterKey, CryptoError>;

    fn hash_master_password(
        &self,
        password: &str,
        master_key: &MasterKey,
    ) -> Result<String, CryptoError>;

    fn unwrap_user_key(
        &self,
        master_key: &MasterKey,
        encrypted_key: &EncryptedBlob,
    ) -> Result<UserKey, CryptoError>;

    fn wrap_user_key(
        &self,
        master_key: &MasterKey,
        user_key: &UserKey,
    ) -> Result<EncryptedBlob, CryptoError>;

    fn unwrap_org_key_rsa(
        &self,
        private_key_der: &[u8],
        encrypted_org_key: &EncryptedBlob,
    ) -> Result<OrgKey, CryptoError>;

    fn encrypt_v1(&self, plaintext: &[u8], key: &[u8]) -> Result<EncryptedBlob, CryptoError>;

    fn decrypt_v1(
        &self,
        blob: &EncryptedBlob,
        key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError>;

    fn encrypt_attachment_v1(&self, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError>;

    fn decrypt_attachment_v1(
        &self,
        data: &[u8],
        key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError>;

    fn unwrap_user_key_v2(
        &self,
        master_key: &MasterKey,
        encrypted_key: &EncryptedBlob,
        verifying_key: Option<&VerifyingKeyHandle>,
    ) -> Result<(UserKey, SignatureStatus), CryptoError>;

    fn unwrap_org_key_v2(
        &self,
        user_key: &UserKey,
        private_key_bytes: &[u8],
        encrypted_org_key: &EncryptedBlob,
        verifying_key: Option<&VerifyingKeyHandle>,
    ) -> Result<(OrgKey, SignatureStatus), CryptoError>;

    fn generate_cipher_key(&self, profile: &EncryptionProfile) -> Result<CipherKey, CryptoError>;

    fn encrypt_for_container(
        &self,
        plaintext: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<EncryptedBlob, CryptoError>;

    fn decrypt_auto(
        &self,
        blob: &EncryptedBlob,
        ctx: &DecryptContext<'_>,
    ) -> Result<DecryptedPayload, CryptoError>;

    fn unwrap_cipher_key(
        &self,
        blob: &EncryptedBlob,
        ctx: &DecryptContext<'_>,
    ) -> Result<(CipherKey, SignatureStatus), CryptoError>;

    fn unseal_cipher_blob(
        &self,
        opaque_blob: &str,
        ctx: &DecryptContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError>;

    fn seal_cipher_blob(
        &self,
        content_json: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<String, CryptoError>;

    fn encrypt_attachment_auto(
        &self,
        data: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<Vec<u8>, CryptoError>;

    fn decrypt_attachment_auto(
        &self,
        data: &[u8],
        profile: &EncryptionProfile,
        ctx: &DecryptContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

/// Default [`CryptoEngine`] backed by the pinned `bitwarden-crypto` crate.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultCryptoEngine;

fn symmetric_key_from_v1_bytes(key: &[u8]) -> Result<SymmetricCryptoKey, CryptoError> {
    if key.len() != V1_SYMMETRIC_KEY_LEN {
        return Err(CryptoError::InvalidKey);
    }
    SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(key))
        .map_err(|_| CryptoError::InvalidKey)
}

fn verify_hmac_sha256(
    mac_key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    expected_mac: &[u8],
) -> Result<(), CryptoError> {
    let mut hmac = Hmac::new(HashAlg::Sha256, mac_key);
    hmac.update(iv);
    hmac.update(ciphertext);
    hmac.verify(expected_mac)
        .map_err(|_| CryptoError::InvalidMac)
}

fn noop_waker() -> Waker {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn wake(_: *const ()) {}
    fn wake_by_ref(_: *const ()) {}
    fn drop(_: *const ()) {}

    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
    // SAFETY: The vtable functions are no-ops and do not dereference the null data pointer.
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

struct SharedSink(Arc<Mutex<Vec<u8>>>);

impl AsyncWrite for SharedSink {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Ok(mut guard) = self.0.lock() else {
            return Poll::Ready(Err(io::Error::other("attachment sink mutex poisoned")));
        };
        guard.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl CryptoEngine for DefaultCryptoEngine {
    fn derive_master_key(
        &self,
        email: &str,
        password: &str,
        kdf: &KdfConfig,
    ) -> Result<MasterKey, CryptoError> {
        kdf::derive_master_key(email, password, kdf)
    }

    fn hash_master_password(
        &self,
        password: &str,
        master_key: &MasterKey,
    ) -> Result<String, CryptoError> {
        kdf::hash_master_password(password, master_key)
    }

    fn unwrap_user_key(
        &self,
        master_key: &MasterKey,
        encrypted_key: &EncryptedBlob,
    ) -> Result<UserKey, CryptoError> {
        let bw_mk = BwMasterKey::try_from(master_key.as_bytes().to_vec())
            .map_err(|_| CryptoError::InvalidKey)?;

        let Some((prefix, _)) = encrypted_key.0.split_once('.') else {
            return Err(CryptoError::DecryptionFailed);
        };
        if prefix != "0" && prefix != "2" {
            return Err(CryptoError::UnsupportedEncryptionVersion(
                prefix.to_string(),
            ));
        }

        let enc =
            EncString::parse_strict(&encrypted_key.0).map_err(|_| CryptoError::DecryptionFailed)?;
        let sym_key = bw_mk
            .decrypt_user_key(enc)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(UserKey::new(sym_key.to_encoded().as_ref().to_vec()))
    }

    fn wrap_user_key(
        &self,
        master_key: &MasterKey,
        user_key: &UserKey,
    ) -> Result<EncryptedBlob, CryptoError> {
        let bw_mk = BwMasterKey::try_from(master_key.as_bytes().to_vec())
            .map_err(|_| CryptoError::InvalidKey)?;
        let sym_key =
            SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(user_key.as_bytes()))
                .map_err(|_| CryptoError::InvalidKey)?;
        if matches!(sym_key, SymmetricCryptoKey::Aes256CbcKey(_)) {
            return Err(CryptoError::InvalidKey);
        }
        let enc = bw_mk
            .encrypt_user_key(&sym_key)
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(EncryptedBlob(enc.to_string()))
    }

    fn unwrap_org_key_rsa(
        &self,
        private_key_der: &[u8],
        encrypted_org_key: &EncryptedBlob,
    ) -> Result<OrgKey, CryptoError> {
        let private_key = PrivateKey::from_der(&Pkcs8PrivateKeyBytes::from(private_key_der))
            .map_err(|_| CryptoError::InvalidKey)?;

        let Some((prefix, _)) = encrypted_org_key.0.split_once('.') else {
            return Err(CryptoError::UnsupportedEncryptionVersion(
                "unknown".to_string(),
            ));
        };
        if prefix != "3" && prefix != "4" {
            return Err(CryptoError::UnsupportedEncryptionVersion(
                prefix.to_string(),
            ));
        }

        let shared_key = UnsignedSharedKey::from_str(&encrypted_org_key.0)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        match shared_key {
            UnsignedSharedKey::Rsa2048_OaepSha256_B64 { .. }
            | UnsignedSharedKey::Rsa2048_OaepSha1_B64 { .. } => {}
            _ => {
                return Err(CryptoError::UnsupportedEncryptionVersion(
                    prefix.to_string(),
                ));
            }
        }

        #[allow(deprecated)]
        let sym_key = shared_key
            .decapsulate_key_unsigned(&private_key)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(OrgKey::new(sym_key.to_encoded().as_ref().to_vec()))
    }

    fn encrypt_v1(&self, plaintext: &[u8], key: &[u8]) -> Result<EncryptedBlob, CryptoError> {
        let sym_key = symmetric_key_from_v1_bytes(key)?;
        let enc = (&OctetStreamBytes::from(plaintext))
            .encrypt_with_key(&sym_key)
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(EncryptedBlob(enc.to_string()))
    }

    fn decrypt_v1(
        &self,
        blob: &EncryptedBlob,
        key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let sym_key = symmetric_key_from_v1_bytes(key)?;

        let Some((prefix, _)) = blob.0.split_once('.') else {
            return Err(CryptoError::DecryptionFailed);
        };
        if prefix != "2" {
            return Err(CryptoError::UnsupportedEncryptionVersion(
                prefix.to_string(),
            ));
        }

        let enc = EncString::parse_strict(&blob.0).map_err(|_| CryptoError::DecryptionFailed)?;
        match &enc {
            EncString::Aes256Cbc_HmacSha256_B64 { iv, mac, data } => {
                verify_hmac_sha256(&key[V1_ENC_KEY_LEN..], iv, data, mac)?;
            }
            _ => {
                return Err(CryptoError::UnsupportedEncryptionVersion(
                    prefix.to_string(),
                ))
            }
        }

        let plaintext: Vec<u8> = enc
            .decrypt_with_key(&sym_key)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(Zeroizing::new(plaintext))
    }

    fn encrypt_attachment_v1(&self, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sym_key = symmetric_key_from_v1_bytes(key)?;
        let shared = Arc::new(Mutex::new(Vec::new()));
        let sink = SharedSink(Arc::clone(&shared));

        let key_store: KeyStore<AttachmentIds> = KeyStore::default();
        let mut ctx = key_store.context_mut();
        let slot = ctx.add_local_symmetric_key(sym_key);
        let mut encryptor = StreamingAttachmentEncryptor::new(slot, ctx, sink, data.len())
            .map_err(|_| CryptoError::InvalidKey)?;

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut offset = 0;
        while offset < data.len() {
            match Pin::new(&mut encryptor).poll_write(&mut cx, &data[offset..]) {
                Poll::Ready(Ok(0)) => return Err(CryptoError::InvalidKey),
                Poll::Ready(Ok(n)) => offset += n,
                Poll::Ready(Err(_)) | Poll::Pending => return Err(CryptoError::InvalidKey),
            }
        }

        match Pin::new(&mut encryptor).poll_shutdown(&mut cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) | Poll::Pending => return Err(CryptoError::InvalidKey),
        }

        drop(encryptor);
        let out = Arc::try_unwrap(shared)
            .map_err(|_| CryptoError::InvalidKey)?
            .into_inner()
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(out)
    }

    fn decrypt_attachment_v1(
        &self,
        data: &[u8],
        key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let sym_key = symmetric_key_from_v1_bytes(key)?;

        let Some(&discriminator) = data.first() else {
            return Err(CryptoError::DecryptionFailed);
        };
        if discriminator != V1_ATTACHMENT_DISCRIMINATOR {
            return Err(CryptoError::UnsupportedEncryptionVersion(format!(
                "0x{discriminator:02x}"
            )));
        }
        if data.len() < V1_ATTACHMENT_HEADER_LEN {
            return Err(CryptoError::DecryptionFailed);
        }

        let iv = &data[1..1 + V1_ATTACHMENT_IV_LEN];
        let mac = &data[1 + V1_ATTACHMENT_IV_LEN..V1_ATTACHMENT_HEADER_LEN];
        let ciphertext = &data[V1_ATTACHMENT_HEADER_LEN..];
        verify_hmac_sha256(&key[V1_ENC_KEY_LEN..], iv, ciphertext, mac)?;

        let key_store: KeyStore<AttachmentIds> = KeyStore::default();
        let mut ctx = key_store.context_mut();
        let slot = ctx.add_local_symmetric_key(sym_key);
        let mut decryptor = StreamingAttachmentDecryptor::new(slot, ctx, Cursor::new(data))
            .map_err(|_| CryptoError::InvalidKey)?;

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        // PKCS#7 plaintext is always shorter than ciphertext, so pre-allocating avoids
        // reallocating and freeing unzeroized intermediate plaintext heap buffers.
        let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        let mut chunk = Zeroizing::new([0u8; 8192]);

        loop {
            let mut read_buf = ReadBuf::new(chunk.as_mut_slice());
            match Pin::new(&mut decryptor).poll_read(&mut cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        break;
                    }
                    out.extend_from_slice(filled);
                }
                Poll::Ready(Err(_)) | Poll::Pending => return Err(CryptoError::DecryptionFailed),
            }
        }

        Ok(out)
    }

    fn unwrap_user_key_v2(
        &self,
        master_key: &MasterKey,
        encrypted_key: &EncryptedBlob,
        verifying_key: Option<&VerifyingKeyHandle>,
    ) -> Result<(UserKey, SignatureStatus), CryptoError> {
        v2::unwrap_user_key_v2(master_key, encrypted_key, verifying_key)
    }

    fn unwrap_org_key_v2(
        &self,
        user_key: &UserKey,
        private_key_bytes: &[u8],
        encrypted_org_key: &EncryptedBlob,
        verifying_key: Option<&VerifyingKeyHandle>,
    ) -> Result<(OrgKey, SignatureStatus), CryptoError> {
        v2::unwrap_org_key_v2(
            user_key,
            private_key_bytes,
            encrypted_org_key,
            verifying_key,
        )
    }

    fn generate_cipher_key(&self, profile: &EncryptionProfile) -> Result<CipherKey, CryptoError> {
        match profile {
            EncryptionProfile::V1 => {
                let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
                Ok(CipherKey::new(key.to_encoded().as_ref().to_vec()))
            }
            EncryptionProfile::V2 => Ok(v2::generate_xaes256_gcm_key()),
            EncryptionProfile::Unknown(tag) => {
                Err(CryptoError::UnsupportedEncryptionVersion(tag.clone()))
            }
        }
    }

    fn encrypt_for_container(
        &self,
        plaintext: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<EncryptedBlob, CryptoError> {
        router::encrypt_for_container(self, plaintext, ctx)
    }

    fn decrypt_auto(
        &self,
        blob: &EncryptedBlob,
        ctx: &DecryptContext<'_>,
    ) -> Result<DecryptedPayload, CryptoError> {
        router::decrypt_auto(self, blob, ctx)
    }

    fn encrypt_attachment_auto(
        &self,
        data: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        router::encrypt_attachment_auto(self, data, ctx)
    }

    fn decrypt_attachment_auto(
        &self,
        data: &[u8],
        profile: &EncryptionProfile,
        ctx: &DecryptContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        router::decrypt_attachment_auto(self, data, profile, ctx)
    }

    fn unwrap_cipher_key(
        &self,
        blob: &EncryptedBlob,
        ctx: &DecryptContext<'_>,
    ) -> Result<(CipherKey, SignatureStatus), CryptoError> {
        router::unwrap_cipher_key_auto(self, blob, ctx)
    }

    fn unseal_cipher_blob(
        &self,
        opaque_blob: &str,
        ctx: &DecryptContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        router::unseal_cipher_blob_auto(opaque_blob, ctx)
    }

    fn seal_cipher_blob(
        &self,
        content_json: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<String, CryptoError> {
        router::seal_cipher_blob_auto(content_json, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_user_key_roundtrips_v1_and_v2_cose_keys() {
        let engine = DefaultCryptoEngine;
        let mk_old = engine
            .derive_master_key(
                "alice@example.com",
                "old-pass",
                &KdfConfig::Pbkdf2Sha256 { iterations: 5_000 },
            )
            .expect("derive old mk");
        let mk_new = engine
            .derive_master_key(
                "alice@example.com",
                "new-pass",
                &KdfConfig::Pbkdf2Sha256 { iterations: 5_000 },
            )
            .expect("derive new mk");

        let v1_user_key = UserKey::new(
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac)
                .to_encoded()
                .as_ref()
                .to_vec(),
        );
        let wrapped_v1 = engine
            .wrap_user_key(&mk_new, &v1_user_key)
            .expect("wrap v1");
        assert!(wrapped_v1.0.starts_with("2."));
        let unwrapped_v1 = engine
            .unwrap_user_key(&mk_new, &wrapped_v1)
            .expect("unwrap v1");
        assert_eq!(unwrapped_v1.as_bytes(), v1_user_key.as_bytes());
        assert!(engine.unwrap_user_key(&mk_old, &wrapped_v1).is_err());

        let v2_user_key = UserKey::new(v2::generate_xaes256_gcm_key().as_bytes().to_vec());
        let wrapped_v2 = engine
            .wrap_user_key(&mk_new, &v2_user_key)
            .expect("wrap v2");
        assert!(wrapped_v2.0.starts_with("2."));
        let unwrapped_v2 = engine
            .unwrap_user_key(&mk_new, &wrapped_v2)
            .expect("unwrap v2");
        assert_eq!(unwrapped_v2.as_bytes(), v2_user_key.as_bytes());
        assert_eq!(
            v2::classify_symmetric_key(unwrapped_v2.as_bytes()),
            EncryptionProfile::V2
        );
        assert!(engine.unwrap_user_key(&mk_old, &wrapped_v2).is_err());
    }

    #[test]
    fn test_v1_type0_user_key_allowed_but_cipher_field_rejected() {
        use crate::types::ContainerKey;
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let engine = DefaultCryptoEngine;
        // Official Bitwarden SDK test vector (bitwarden-crypto/src/keys/master_key.rs::test_decrypt_cbc256)
        let mk_bytes = STANDARD
            .decode("hvBMMb1t79YssFZkpetYsM3deyVuQv4r88Uj9gvYe08=")
            .expect("valid base64 master key");
        let mk = MasterKey::new(mk_bytes);
        let type0_blob = EncryptedBlob(
            "0.tn/heK4HLbbEe+yEkC+kvw==|8QM94f7aVTtjm/bmvRdVxOxiLiiZtHYYO7+oBdjFCkilncesx0iVrXPl+tMKqW+Jo7+FtZdPNsTrL6RdoG7i5QbCRVwK+9010+xm7MTQY8s="
                .to_string(),
        );

        let user_key = engine
            .unwrap_user_key(&mk, &type0_blob)
            .expect("legacy Type 0 user key unwrap should remain supported");
        let mut expected_user_key = vec![
            116, 170, 187, 43, 80, 212, 193, 202, 234, 181, 57, 66, 151, 249, 59, 47, 70, 16, 57,
            4, 170, 78, 85, 241, 152, 232, 91, 57, 9, 87, 209, 245,
        ];
        expected_user_key.extend_from_slice(&[
            40, 245, 106, 140, 2, 225, 138, 213, 98, 223, 92, 168, 135, 208, 22, 194, 31, 21, 178,
            252, 203, 198, 35, 174, 53, 218, 254, 151, 235, 57, 7, 98,
        ]);
        assert_eq!(user_key.as_bytes(), expected_user_key.as_slice());

        // Type 0 (unauthenticated AES-256-CBC) must be rejected for cipher fields.
        assert_eq!(
            engine
                .decrypt_v1(&type0_blob, user_key.as_bytes())
                .unwrap_err(),
            CryptoError::UnsupportedEncryptionVersion("0".to_string())
        );

        let dec_ctx = DecryptContext {
            container_key: ContainerKey::User(&user_key),
            cipher_key: None,
            verifying_key: None,
            require_signature_if_present: false,
        };
        assert_eq!(
            engine.decrypt_auto(&type0_blob, &dec_ctx).unwrap_err(),
            CryptoError::UnsupportedEncryptionVersion("0".to_string())
        );
    }
}
