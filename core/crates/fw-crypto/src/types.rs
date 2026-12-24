use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Encryption format profile detected for a payload or account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptionProfile {
    V1,
    V2,
    Unknown(String),
}

/// Signature verification status for a decrypted payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    Verified,
    Missing,
    Invalid(String),
}

macro_rules! secret_key_wrapper {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name(Zeroizing<Vec<u8>>);

        impl $name {
            /// Wraps raw key bytes in a zeroizing container.
            pub fn new(bytes: Vec<u8>) -> Self {
                Self(Zeroizing::new(bytes))
            }

            /// Returns a read-only slice of the key bytes.
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_slice()
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.as_bytes()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[REDACTED]")
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }

        impl ZeroizeOnDrop for $name {}
    };
}

secret_key_wrapper!(
    /// Master key derived from the user's email, password, and KDF configuration.
    MasterKey
);
secret_key_wrapper!(
    /// Symmetric user key unlocked by the master key.
    UserKey
);
secret_key_wrapper!(
    /// Symmetric organization key unwrapped by the user's RSA private key.
    OrgKey
);
secret_key_wrapper!(
    /// Per-cipher symmetric encryption key.
    CipherKey
);
secret_key_wrapper!(
    /// COSE-encoded ML-DSA-44 signing private key.
    SigningKeyHandle
);

// Compile-time check that the backing buffer itself zeroizes on drop.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<Zeroizing<Vec<u8>>>();
    assert_zeroize_on_drop::<MasterKey>();
    assert_zeroize_on_drop::<UserKey>();
    assert_zeroize_on_drop::<OrgKey>();
    assert_zeroize_on_drop::<CipherKey>();
    assert_zeroize_on_drop::<SigningKeyHandle>();
};

/// COSE-encoded ML-DSA-44 verifying public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyingKeyHandle(Vec<u8>);

impl VerifyingKeyHandle {
    /// Wraps COSE-encoded verifying key bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Returns a read-only slice of the encoded verifying key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl AsRef<[u8]> for VerifyingKeyHandle {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Container-level symmetric key used to encrypt or decrypt items when no per-cipher key overrides it.
pub enum ContainerKey<'a> {
    User(&'a UserKey),
    Org(&'a OrgKey),
}

impl<'a> ContainerKey<'a> {
    /// Returns the raw encoded bytes of the referenced container key.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            ContainerKey::User(key) => key.as_bytes(),
            ContainerKey::Org(key) => key.as_bytes(),
        }
    }
}

impl fmt::Debug for ContainerKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContainerKey::User(_) => f.write_str("ContainerKey::User([REDACTED])"),
            ContainerKey::Org(_) => f.write_str("ContainerKey::Org([REDACTED])"),
        }
    }
}

/// Encryption policy and key context for container-scoped writes.
#[derive(Debug)]
pub struct EncryptContext<'a> {
    pub container_profile: EncryptionProfile,
    pub container_key: ContainerKey<'a>,
    pub existing_item_profile: Option<EncryptionProfile>,
    pub cipher_key: Option<&'a CipherKey>,
    pub signing_key: Option<&'a SigningKeyHandle>,
    pub allow_explicit_org_v1_downgrade: bool,
}

/// Decryption key and signature-verification context for automatic dispatch.
#[derive(Debug)]
pub struct DecryptContext<'a> {
    pub container_key: ContainerKey<'a>,
    pub cipher_key: Option<&'a CipherKey>,
    pub verifying_key: Option<&'a VerifyingKeyHandle>,
    pub require_signature_if_present: bool,
}

/// Serialized Bitwarden encrypted string (e.g. `2.<iv>|<ct>|<mac>` or `4.<ct>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedBlob(pub String);

/// Decrypted plaintext paired with its detected encryption profile and signature state.
pub struct DecryptedPayload {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub profile: EncryptionProfile,
    pub signature: SignatureStatus,
}

impl fmt::Debug for DecryptedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedPayload")
            .field("plaintext", &"[REDACTED]")
            .field("profile", &self.profile)
            .field("signature", &self.signature)
            .finish()
    }
}
