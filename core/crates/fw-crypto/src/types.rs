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

// Compile-time check that the backing buffer itself zeroizes on drop.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<Zeroizing<Vec<u8>>>();
    assert_zeroize_on_drop::<MasterKey>();
    assert_zeroize_on_drop::<UserKey>();
    assert_zeroize_on_drop::<OrgKey>();
    assert_zeroize_on_drop::<CipherKey>();
};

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
